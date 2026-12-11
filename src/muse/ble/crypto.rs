// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/pairing.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Device side of Muse Gadget BLE pairing, protocol version 5.
//!
//! Community mode only: `pairing_auth` is `"none"` (no manufacturer proof) and
//! the policy is `confirm_app`, so a valid client-finished record confirms the
//! session without a physical button. The wire format, transcript, key
//! schedule and record encryption match the ESP32 reference firmware, so the
//! existing Muse apps pair with it unchanged. [`build_transcript`] also builds
//! the official (fleet-signed, `confirm_press`) transcripts, so every vector in
//! `link_pairing_v5.json` is checked; the device never plays that role.
//!
//! Community pairing protects setup secrets from passive observers. It does
//! not authenticate the ECDH peer, so it cannot stop an active
//! man-in-the-middle.
//!
//! Built on RustCrypto: `p256` (ECDH), `hkdf`/`hmac`/`sha2`, `aes-gcm`. Secrets
//! (session keys, the SDK token) live in [`Zeroizing`] buffers and the ECDH
//! key zeroizes on drop. Nothing here logs key material.
//!
//! One deviation from `pairing.py`: JSON text this module produces is compact
//! UTF-8, where Python's `json.dumps` escapes non-ASCII as `\uXXXX`. Both are
//! the same JSON to the phone.

use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PAIRING_VERSION: u32 = 5;
pub const PAIRING_MODEL: &str = "hatch_link";
pub const PAIRING_SUITE: &str = "p256-hkdf-sha256-aes-gcm-v1";
pub const POLICY_BUTTON: &str = "confirm_press";
pub const POLICY_APP: &str = "confirm_app";
pub const AUTH_OFFICIAL: &str = "fleet_ecdsa_p256_v1";
pub const AUTH_COMMUNITY: &str = "none";
pub const BUTTON_CONFIRM_TIMEOUT_S: u64 = 60;

pub const RECORD_LABEL: &str = "hatch-link ble setup v1";
pub const SESSION_ID_LABEL: &[u8] = b"hatch-link session id v1";

/// How long a hello may wait for the client-finished record.
pub const CLIENT_FINISHED_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a confirmed session may wait for provisioning to start.
pub const CONFIRMED_TIMEOUT: Duration = Duration::from_secs(120);
/// How long provisioning may run (extended on each retry).
pub const PROVISIONING_TIMEOUT: Duration = Duration::from_secs(120);

/// Plaintext status sent when a hello is refused.
pub const ERROR_INVALID_HELLO: &str = "error_pairing_invalid_hello";
/// Plaintext status sent when a record can't be opened.
pub const ERROR_DECRYPT: &str = "error_pairing_decrypt";

const P256_POINT_BYTES: usize = 65;
const NONCE_BYTES: usize = 16;
const SESSION_ID_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const MAX_B64_CHARS: usize = 4096;
const MAX_CIPHERTEXT_B64_CHARS: usize = 16384;
const TO_DEVICE: u8 = 0;
const FROM_DEVICE: u8 = 1;

/// A handshake step failed; [`PairingError::status`] is the wire error to
/// report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    #[error("error_pairing_invalid_hello")]
    InvalidHello,
    #[error("error_pairing_decrypt")]
    Decrypt,
}

impl PairingError {
    pub fn status(self) -> &'static str {
        match self {
            PairingError::InvalidHello => ERROR_INVALID_HELLO,
            PairingError::Decrypt => ERROR_DECRYPT,
        }
    }
}

/// Why [`build_transcript`] refused its inputs (the SDK raises `ValueError`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TranscriptError {
    #[error("unsupported pairing policy: {0:?}")]
    UnsupportedPolicy(String),
    #[error("invalid auth epoch: {0}")]
    InvalidAuthEpoch(i64),
    #[error("transcript fields must be non-empty")]
    EmptyField,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    Idle,
    WaitClientFinished,
    Ready,
    Provisioning,
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

/// Unpadded base64url. Decoding ignores non-canonical trailing bits, as
/// Python's `urlsafe_b64decode` does.
const B64URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

pub fn b64url_encode(data: &[u8]) -> String {
    B64URL.encode(data)
}

/// Decode unpadded base64url, rejecting anything the firmware rejects: empty
/// text, more than `max_chars` characters, padding, other alphabets, and a
/// length that is 1 mod 4.
pub fn b64url_decode(text: &str, max_chars: usize) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > max_chars || text.len() % 4 == 1 {
        return None;
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    B64URL.decode(text).ok()
}

/// A record counter: ASCII digits only, below 2^64. `None` for anything else
/// (a sign, a space, a decimal point, empty text, overflow).
pub fn parse_counter(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

// ---------------------------------------------------------------------------
// Transcript and key schedule
// ---------------------------------------------------------------------------

/// Everything the v5 transcript names.
#[derive(Debug, Clone, Copy)]
pub struct TranscriptInput<'a> {
    pub community: bool,
    pub auth_epoch: i64,
    pub policy: &'a str,
    pub device_id: &'a str,
    pub node_id: &'a str,
    pub mac: &'a str,
    pub firmware_version: &'a str,
    pub mobile_pub: &'a str,
    pub device_pub: &'a str,
    pub mobile_nonce: &'a str,
    pub device_nonce: &'a str,
}

/// Canonical v5 transcript; SHA-256 of it is the `transcript_hash`.
pub fn build_transcript(t: &TranscriptInput<'_>) -> Result<String, TranscriptError> {
    let button = t.policy == POLICY_BUTTON;
    if !(button || (t.community && t.policy == POLICY_APP)) {
        return Err(TranscriptError::UnsupportedPolicy(t.policy.to_string()));
    }
    let epoch_bad = if t.community {
        t.auth_epoch != 0
    } else {
        t.auth_epoch <= 0
    };
    if epoch_bad {
        return Err(TranscriptError::InvalidAuthEpoch(t.auth_epoch));
    }
    let fields = [
        t.device_id,
        t.node_id,
        t.mac,
        t.firmware_version,
        t.mobile_pub,
        t.device_pub,
        t.mobile_nonce,
        t.device_nonce,
    ];
    if fields.iter().any(|f| f.is_empty()) {
        return Err(TranscriptError::EmptyField);
    }
    let auth = if t.community {
        AUTH_COMMUNITY
    } else {
        AUTH_OFFICIAL
    };
    let confirm = if button { BUTTON_CONFIRM_TIMEOUT_S } else { 0 };
    Ok([
        format!("hatch-link-pairing-v{PAIRING_VERSION}"),
        format!("version={PAIRING_VERSION}"),
        "initiator_role=mobile".to_string(),
        "responder_role=link".to_string(),
        format!("device_id={}", t.device_id),
        format!("node_id={}", t.node_id),
        format!("mac={}", t.mac),
        format!("model={PAIRING_MODEL}"),
        format!("firmware_version={}", t.firmware_version),
        format!("selected_cipher_suite={PAIRING_SUITE}"),
        format!("pairing_auth={auth}"),
        format!("pairing_auth_epoch={}", t.auth_epoch),
        format!("pairing_policy={}", t.policy),
        format!("confirm_timeout_seconds={confirm}"),
        format!("mobile_pub={}", t.mobile_pub),
        format!("device_pub={}", t.device_pub),
        format!("mobile_nonce={}", t.mobile_nonce),
        format!("device_nonce={}", t.device_nonce),
    ]
    .join("\n"))
}

/// The keys and id one handshake yields.
pub struct SessionKeys {
    /// Decrypts records the device receives (the phone's transmit key).
    pub mobile_tx: Zeroizing<[u8; 32]>,
    /// Encrypts records the device sends (the phone's receive key).
    pub mobile_rx: Zeroizing<[u8; 32]>,
    pub session_id: [u8; SESSION_ID_BYTES],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKeys(<redacted>)")
    }
}

/// HKDF-SHA256 key schedule (`derive_session_keys`).
pub fn derive_session_keys(
    ecdh_secret: &[u8],
    mobile_nonce: &[u8],
    device_nonce: &[u8],
    transcript_hash: &[u8],
) -> SessionKeys {
    let mut salt_input = Vec::with_capacity(mobile_nonce.len() + device_nonce.len() + 32);
    salt_input.extend_from_slice(mobile_nonce);
    salt_input.extend_from_slice(device_nonce);
    salt_input.extend_from_slice(transcript_hash);
    let salt = Sha256::digest(&salt_input);

    let mut session_secret = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), ecdh_secret)
        .expand(RECORD_LABEL.as_bytes(), &mut *session_secret)
        .expect("32 bytes is a valid HKDF-SHA256 length");

    // The session secret is a pseudorandom key already: expand only.
    let expand = Hkdf::<Sha256>::from_prk(&*session_secret)
        .expect("a 32-byte key is a valid HKDF-SHA256 PRK");
    let mut mobile_tx = Zeroizing::new([0u8; 32]);
    let mut mobile_rx = Zeroizing::new([0u8; 32]);
    expand
        .expand(b"mobile->device", &mut *mobile_tx)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    expand
        .expand(b"device->mobile", &mut *mobile_rx)
        .expect("32 bytes is a valid HKDF-SHA256 length");

    let mut hasher = Sha256::new();
    hasher.update(SESSION_ID_LABEL);
    hasher.update(transcript_hash);
    hasher.update(ecdh_secret);
    let mut session_id = [0u8; SESSION_ID_BYTES];
    session_id.copy_from_slice(&hasher.finalize()[..SESSION_ID_BYTES]);
    SessionKeys {
        mobile_tx,
        mobile_rx,
        session_id,
    }
}

/// AES-GCM nonce: the direction byte, three zero bytes, the counter big-endian.
pub fn record_nonce(direction: u8, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// Additional data bound to each record.
pub fn record_aad(session_id_b64: &str, direction: u8, counter: u64) -> Vec<u8> {
    let arrow = if direction == TO_DEVICE { "m2d" } else { "d2m" };
    format!("{RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}").into_bytes()
}

fn seal(
    key: &[u8; 32],
    direction: u8,
    counter: u64,
    session_id_b64: &str,
    plain: &[u8],
) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .encrypt(
            Nonce::from_slice(&record_nonce(direction, counter)),
            Payload {
                msg: plain,
                aad: &record_aad(session_id_b64, direction, counter),
            },
        )
        .expect("AES-GCM encryption of a short record cannot fail")
}

fn open(
    key: &[u8; 32],
    direction: u8,
    counter: u64,
    session_id_b64: &str,
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(
            Nonce::from_slice(&record_nonce(direction, counter)),
            Payload {
                msg: sealed,
                aad: &record_aad(session_id_b64, direction, counter),
            },
        )
        .ok()
        .map(Zeroizing::new)
}

// ---------------------------------------------------------------------------
// Wire messages
// ---------------------------------------------------------------------------

/// The pairing fields of the `get_device_info` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairingInfo {
    pub device_id: String,
    pub mac: String,
    pub model: &'static str,
    pub pairing_protocol: u32,
    pub pairing_auth: &'static str,
    pub pairing_auth_epoch: u32,
    pub pairing_policy: &'static str,
}

/// The device's answer to `pairing_client_hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairingReady {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub version: u32,
    pub device_id: String,
    pub node_id: String,
    pub mac: String,
    pub model: &'static str,
    pub firmware_version: String,
    pub pairing_auth: &'static str,
    pub pairing_auth_epoch: u32,
    pub pairing_policy: &'static str,
    pub device_pub: String,
    pub device_nonce: String,
    pub transcript_hash: String,
    pub session_id: String,
}

/// One sealed device-to-phone record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EncryptedRecord {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub session_id: String,
    /// Decimal text, as on the wire.
    pub counter: String,
    pub ciphertext: String,
    pub tag: String,
}

#[derive(Serialize)]
struct StatusMessage<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sdk_token: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// PairingSession
// ---------------------------------------------------------------------------

/// Fills a buffer with random bytes.
pub type RandomFill = dyn Fn(&mut [u8]) + Send + Sync;

/// Injectable sources of time and randomness (tests pin them to vectors).
pub struct Sources {
    /// A monotonic clock: time since any fixed origin.
    pub clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// A fresh P-256 key for each hello.
    pub generate_key: Box<dyn Fn() -> SecretKey + Send + Sync>,
    /// Fill the buffer with random bytes (the device nonce).
    pub random_bytes: Box<RandomFill>,
}

impl Default for Sources {
    fn default() -> Self {
        let origin = Instant::now();
        Sources {
            clock: Box::new(move || origin.elapsed()),
            generate_key: Box::new(|| {
                loop {
                    // Rejection sampling: a random 32-byte string is a valid
                    // scalar except with probability about 2^-32.
                    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
                    if let Ok(key) = SecretKey::from_slice(&*bytes) {
                        return key;
                    }
                }
            }),
            random_bytes: Box::new(|buf| rand::fill(buf)),
        }
    }
}

struct Inner {
    state: PairingState,
    deadline: Duration,
    rx_key: Option<Zeroizing<[u8; 32]>>,
    tx_key: Option<Zeroizing<[u8; 32]>>,
    session_id_b64: String,
    rx_counter: u64,
    tx_counter: u64,
    generation: u64,
}

impl Inner {
    fn advance_generation(&mut self) {
        self.generation += 1;
    }

    fn reset(&mut self) {
        self.advance_generation();
        self.clear();
    }

    fn clear(&mut self) {
        self.state = PairingState::Idle;
        self.deadline = Duration::ZERO;
        self.rx_key = None;
        self.tx_key = None;
        self.session_id_b64.clear();
        self.rx_counter = 0;
        self.tx_counter = 0;
    }

    /// True if the session had a deadline and it passed (the keys are then
    /// dropped but the generation kept, so the owner of the expired session
    /// can still recognise it and close the connection).
    fn expire(&mut self, now: Duration) -> bool {
        if self.state == PairingState::Idle || now <= self.deadline {
            return false;
        }
        self.clear();
        true
    }

    fn provisioning_valid(&mut self, generation: u64, now: Duration) -> bool {
        generation != 0
            && generation == self.generation
            && !self.expire(now)
            && self.state == PairingState::Provisioning
    }

    /// Open a to-device record against the current counter; the caller
    /// resets the session on `None`.
    fn open_record(&self, envelope: &Value) -> Option<Zeroizing<String>> {
        let key = self.rx_key.as_ref()?;
        if envelope.get("session_id")?.as_str()? != self.session_id_b64 {
            return None;
        }
        let counter = parse_counter(envelope.get("counter")?.as_str()?)?;
        if counter != self.rx_counter {
            return None;
        }
        let ciphertext = b64url_decode(
            envelope.get("ciphertext")?.as_str()?,
            MAX_CIPHERTEXT_B64_CHARS,
        )?;
        let tag = b64url_decode(envelope.get("tag")?.as_str()?, MAX_B64_CHARS)?;
        if tag.len() != TAG_BYTES {
            return None;
        }
        let mut sealed = ciphertext;
        sealed.extend_from_slice(&tag);
        let plain = open(key, TO_DEVICE, counter, &self.session_id_b64, &sealed)?;
        String::from_utf8(plain.to_vec()).ok().map(Zeroizing::new)
    }
}

/// One device's pairing state; safe to share between tasks.
///
/// Methods that advance the handshake return a nonzero *generation* token.
/// Deferred work (provisioning) holds on to it and checks
/// [`PairingSession::is_current`] before acting, so work from an abandoned
/// attempt can't act on a newer one.
pub struct PairingSession {
    node_id: String,
    device_id: String,
    mac: String,
    firmware_version: String,
    sdk_token: Option<Zeroizing<String>>,
    sources: Sources,
    inner: Mutex<Inner>,
}

impl fmt::Debug for PairingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingSession")
            .field("node_id", &self.node_id)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl PairingSession {
    pub fn new(
        node_id: impl Into<String>,
        device_id: impl Into<String>,
        mac: impl Into<String>,
        firmware_version: &str,
        sdk_token: Option<String>,
    ) -> Self {
        Self::with_sources(
            node_id,
            device_id,
            mac,
            firmware_version,
            sdk_token,
            Sources::default(),
        )
    }

    pub fn with_sources(
        node_id: impl Into<String>,
        device_id: impl Into<String>,
        mac: impl Into<String>,
        firmware_version: &str,
        sdk_token: Option<String>,
        sources: Sources,
    ) -> Self {
        let mut inner = Inner {
            state: PairingState::Idle,
            deadline: Duration::ZERO,
            rx_key: None,
            tx_key: None,
            session_id_b64: String::new(),
            rx_counter: 0,
            tx_counter: 0,
            generation: 0,
        };
        inner.reset();
        PairingSession {
            node_id: node_id.into(),
            device_id: device_id.into(),
            mac: mac.into(),
            firmware_version: if firmware_version.is_empty() {
                "unknown".to_string()
            } else {
                firmware_version.to_string()
            },
            sdk_token: sdk_token.map(Zeroizing::new),
            sources,
            inner: Mutex::new(inner),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock can't leave a half-open session
        // usable: every path that mutates it keeps it consistent, so carry on.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> Duration {
        (self.sources.clock)()
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn has_sdk_token(&self) -> bool {
        self.sdk_token.as_ref().is_some_and(|t| !t.is_empty())
    }

    /// Pairing fields for the `get_device_info` response.
    pub fn device_info(&self) -> PairingInfo {
        PairingInfo {
            device_id: self.device_id.clone(),
            mac: self.mac.clone(),
            model: PAIRING_MODEL,
            pairing_protocol: PAIRING_VERSION,
            pairing_auth: AUTH_COMMUNITY,
            pairing_auth_epoch: 0,
            pairing_policy: POLICY_APP,
        }
    }

    pub fn state(&self) -> PairingState {
        let now = self.now();
        let mut inner = self.lock();
        inner.expire(now);
        inner.state
    }

    /// Confirmed by the app (ready, or past it into provisioning).
    pub fn confirmed(&self) -> bool {
        matches!(
            self.state(),
            PairingState::Ready | PairingState::Provisioning
        )
    }

    pub fn is_current(&self, generation: u64) -> bool {
        generation != 0 && generation == self.lock().generation
    }

    pub fn reset(&self) {
        self.lock().reset();
    }

    /// Start a session from `pairing_client_hello`; returns `pairing_ready`.
    ///
    /// A hello that fails the version/auth/policy check leaves the current
    /// session alone; one that fails the key-material check clears it, as in
    /// the SDK.
    pub fn handle_hello(&self, message: &Value) -> Result<PairingReady, PairingError> {
        let version_ok = matches!(
            message.get("version"),
            Some(Value::Number(n)) if n.as_f64() == Some(f64::from(PAIRING_VERSION))
        );
        if !version_ok
            || message.get("pairing_auth").and_then(Value::as_str) != Some(AUTH_COMMUNITY)
            || message.get("pairing_policy").and_then(Value::as_str) != Some(POLICY_APP)
        {
            return Err(PairingError::InvalidHello);
        }

        let mut inner = self.lock();
        inner.reset();
        let fail = |inner: &mut Inner| {
            inner.reset();
            PairingError::InvalidHello
        };

        let decode = |key: &str| {
            message
                .get(key)
                .and_then(Value::as_str)
                .and_then(|t| b64url_decode(t, MAX_B64_CHARS))
        };
        let (Some(mobile_pub), Some(mobile_nonce)) = (decode("mobile_pub"), decode("mobile_nonce"))
        else {
            return Err(fail(&mut inner));
        };
        if mobile_pub.len() != P256_POINT_BYTES
            || mobile_pub[0] != 0x04
            || mobile_nonce.len() != NONCE_BYTES
        {
            return Err(fail(&mut inner));
        }
        let Ok(peer) = PublicKey::from_sec1_bytes(&mobile_pub) else {
            return Err(fail(&mut inner));
        };

        let device_key = (self.sources.generate_key)();
        let device_pub = device_key.public_key().to_encoded_point(false);
        let mut device_nonce = [0u8; NONCE_BYTES];
        (self.sources.random_bytes)(&mut device_nonce);

        let mobile_pub_b64 = b64url_encode(&mobile_pub);
        let device_pub_b64 = b64url_encode(device_pub.as_bytes());
        let mobile_nonce_b64 = b64url_encode(&mobile_nonce);
        let device_nonce_b64 = b64url_encode(&device_nonce);
        let transcript = build_transcript(&TranscriptInput {
            community: true,
            auth_epoch: 0,
            policy: POLICY_APP,
            device_id: &self.device_id,
            node_id: &self.node_id,
            mac: &self.mac,
            firmware_version: &self.firmware_version,
            mobile_pub: &mobile_pub_b64,
            device_pub: &device_pub_b64,
            mobile_nonce: &mobile_nonce_b64,
            device_nonce: &device_nonce_b64,
        })
        // Fields are non-empty by construction, except a caller-supplied
        // empty identity: refuse rather than start a session.
        .map_err(|_| fail(&mut inner))?;
        let transcript_hash = Sha256::digest(transcript.as_bytes());

        let shared = p256::ecdh::diffie_hellman(device_key.to_nonzero_scalar(), peer.as_affine());
        let keys = derive_session_keys(
            shared.raw_secret_bytes(),
            &mobile_nonce,
            &device_nonce,
            &transcript_hash,
        );

        // The device decrypts what the phone transmits and encrypts what the
        // phone receives.
        inner.rx_key = Some(keys.mobile_tx.clone());
        inner.tx_key = Some(keys.mobile_rx.clone());
        inner.session_id_b64 = b64url_encode(&keys.session_id);
        inner.rx_counter = 0;
        inner.tx_counter = 0;
        inner.state = PairingState::WaitClientFinished;
        inner.deadline = self.now() + CLIENT_FINISHED_TIMEOUT;
        Ok(PairingReady {
            kind: "pairing_ready",
            version: PAIRING_VERSION,
            device_id: self.device_id.clone(),
            node_id: self.node_id.clone(),
            mac: self.mac.clone(),
            model: PAIRING_MODEL,
            firmware_version: self.firmware_version.clone(),
            pairing_auth: AUTH_COMMUNITY,
            pairing_auth_epoch: 0,
            pairing_policy: POLICY_APP,
            device_pub: device_pub_b64,
            device_nonce: device_nonce_b64,
            transcript_hash: b64url_encode(&transcript_hash),
            session_id: inner.session_id_b64.clone(),
        })
    }

    /// Open one phone-to-device `pairing_encrypted` record.
    ///
    /// Any failure (wrong session, skipped or replayed counter, bad tag,
    /// expiry) clears the session, as the firmware does.
    pub fn decrypt(&self, envelope: &Value) -> Result<Zeroizing<String>, PairingError> {
        let now = self.now();
        let mut inner = self.lock();
        if inner.expire(now) || inner.state == PairingState::Idle {
            inner.reset();
            return Err(PairingError::Decrypt);
        }
        match inner.open_record(envelope) {
            Some(plain) => {
                inner.rx_counter += 1;
                Ok(plain)
            }
            None => {
                inner.reset();
                Err(PairingError::Decrypt)
            }
        }
    }

    /// Confirm the session after the first decrypted record.
    ///
    /// `command` must be exactly `{"action": "pairing_client_finished"}` and
    /// must have been the first record. Under `confirm_app` the app already
    /// collected consent, so this confirms directly. Returns the new
    /// generation, or 0 (after clearing the session) if the record is invalid.
    pub fn handle_client_finished(&self, command: &Value) -> u64 {
        let now = self.now();
        let mut inner = self.lock();
        let exact = command.as_object().is_some_and(|m| {
            m.len() == 1
                && m.get("action").and_then(Value::as_str) == Some("pairing_client_finished")
        });
        let ok = exact
            && !inner.expire(now)
            && inner.state == PairingState::WaitClientFinished
            && inner.rx_counter == 1;
        if !ok {
            inner.reset();
            return 0;
        }
        inner.advance_generation();
        inner.state = PairingState::Ready;
        inner.deadline = now + CONFIRMED_TIMEOUT;
        inner.generation
    }

    /// Enter provisioning from a confirmed session; returns its generation
    /// (0 if the session isn't confirmed).
    pub fn mark_provisioning(&self) -> u64 {
        let now = self.now();
        let mut inner = self.lock();
        if !inner.expire(now) && inner.state == PairingState::Ready {
            inner.advance_generation();
            inner.state = PairingState::Provisioning;
            inner.deadline = now + PROVISIONING_TIMEOUT;
        }
        if inner.state == PairingState::Provisioning {
            inner.generation
        } else {
            0
        }
    }

    pub fn extend_provisioning(&self, generation: u64) -> bool {
        let now = self.now();
        let mut inner = self.lock();
        let valid = inner.provisioning_valid(generation, now);
        if valid {
            inner.deadline = now + PROVISIONING_TIMEOUT;
        }
        valid
    }

    /// Run `commit` under the pairing lock if the session is still valid.
    ///
    /// `commit` must only persist local state: no network or BLE calls, and
    /// no calls back into this session.
    pub fn commit_provisioning(&self, generation: u64, commit: impl FnOnce() -> bool) -> bool {
        let now = self.now();
        let mut inner = self.lock();
        inner.provisioning_valid(generation, now) && commit()
    }

    /// Seal a device-to-phone record.
    ///
    /// Returns `None` when there is no active session, or when a nonzero
    /// `generation` no longer matches (the work it belongs to is stale).
    pub fn encrypt_json(&self, plaintext: &str, generation: u64) -> Option<EncryptedRecord> {
        let now = self.now();
        let mut inner = self.lock();
        if (generation != 0 && generation != inner.generation)
            || inner.expire(now)
            || inner.state == PairingState::Idle
        {
            return None;
        }
        let counter = inner.tx_counter;
        let sealed = seal(
            inner.tx_key.as_ref()?,
            FROM_DEVICE,
            counter,
            &inner.session_id_b64,
            plaintext.as_bytes(),
        );
        inner.tx_counter += 1;
        let split = sealed.len() - TAG_BYTES;
        Some(EncryptedRecord {
            kind: "pairing_encrypted",
            session_id: inner.session_id_b64.clone(),
            counter: counter.to_string(),
            ciphertext: b64url_encode(&sealed[..split]),
            tag: b64url_encode(&sealed[split..]),
        })
    }

    /// Seal a `{"type":"status","status":...}` message. `pairing_confirmed`
    /// also carries the SDK token when one is set (apps read only type and
    /// status, so older ones ignore it).
    pub fn encrypt_status(&self, status: &str, generation: u64) -> Option<EncryptedRecord> {
        let sdk_token = self
            .sdk_token
            .as_ref()
            .filter(|t| !t.is_empty() && status == "pairing_confirmed")
            .map(|t| t.as_str());
        let message = Zeroizing::new(
            serde_json::to_string(&StatusMessage {
                kind: "status",
                status,
                sdk_token,
            })
            .ok()?,
        );
        self.encrypt_json(&message, generation)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The phone half of v5, for tests: it derives keys through the same
/// [`derive_session_keys`] but builds and checks records on its own.
#[cfg(test)]
pub(crate) mod mobile {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub struct MobileClient {
        secret: SecretKey,
        mobile_pub_b64: String,
        mobile_nonce: [u8; 16],
        tx: Option<Zeroizing<[u8; 32]>>,
        rx: Option<Zeroizing<[u8; 32]>>,
        pub session_id: String,
        pub tx_counter: u64,
    }

    impl MobileClient {
        pub fn new(secret: SecretKey, mobile_nonce: [u8; 16]) -> Self {
            let public = secret.public_key().to_encoded_point(false);
            MobileClient {
                mobile_pub_b64: b64url_encode(public.as_bytes()),
                secret,
                mobile_nonce,
                tx: None,
                rx: None,
                session_id: String::new(),
                tx_counter: 0,
            }
        }

        pub fn from_scalar_hex(hex: &str, nonce_b64: &str) -> Self {
            let bytes = unhex(hex);
            let nonce: [u8; 16] = b64url_decode(nonce_b64, 64).unwrap().try_into().unwrap();
            Self::new(SecretKey::from_slice(&bytes).unwrap(), nonce)
        }

        pub fn hello(&self) -> Value {
            json!({
                "action": "pairing_client_hello",
                "version": 5,
                "pairing_auth": "none",
                "pairing_policy": "confirm_app",
                "mobile_pub": self.mobile_pub_b64,
                "mobile_nonce": b64url_encode(&self.mobile_nonce),
            })
        }

        /// Check `pairing_ready` against the transcript this side computes
        /// and derive the session keys.
        pub fn accept_ready(&mut self, ready: &Value) {
            let text = |k: &str| ready[k].as_str().unwrap().to_string();
            let device_pub_b64 = text("device_pub");
            let device_nonce_b64 = text("device_nonce");
            let transcript = build_transcript(&TranscriptInput {
                community: true,
                auth_epoch: 0,
                policy: POLICY_APP,
                device_id: &text("device_id"),
                node_id: &text("node_id"),
                mac: &text("mac"),
                firmware_version: &text("firmware_version"),
                mobile_pub: &self.mobile_pub_b64,
                device_pub: &device_pub_b64,
                mobile_nonce: &b64url_encode(&self.mobile_nonce),
                device_nonce: &device_nonce_b64,
            })
            .unwrap();
            let hash = Sha256::digest(transcript.as_bytes());
            assert_eq!(text("transcript_hash"), b64url_encode(&hash));
            let device_pub =
                PublicKey::from_sec1_bytes(&b64url_decode(&device_pub_b64, MAX_B64_CHARS).unwrap())
                    .unwrap();
            let shared =
                p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), device_pub.as_affine());
            let keys = derive_session_keys(
                shared.raw_secret_bytes(),
                &self.mobile_nonce,
                &b64url_decode(&device_nonce_b64, MAX_B64_CHARS).unwrap(),
                &hash,
            );
            assert_eq!(text("session_id"), b64url_encode(&keys.session_id));
            self.session_id = text("session_id");
            self.tx = Some(keys.mobile_tx.clone());
            self.rx = Some(keys.mobile_rx.clone());
            self.tx_counter = 0;
        }

        /// Take the keys of a published vector instead of running the handshake.
        pub fn use_vector_keys(&mut self, tx_hex: &str, rx_hex: &str, session_id: &str) {
            self.tx = Some(Zeroizing::new(unhex(tx_hex).try_into().unwrap()));
            self.rx = Some(Zeroizing::new(unhex(rx_hex).try_into().unwrap()));
            self.session_id = session_id.to_string();
        }

        pub fn tx_key_for_test(&self) -> Zeroizing<[u8; 32]> {
            self.tx.clone().unwrap()
        }

        pub fn seal_at(&self, command: &Value, counter: u64) -> Value {
            let plain = serde_json::to_vec(command).unwrap();
            let cipher = Aes256Gcm::new(self.tx.as_ref().unwrap().as_slice().into());
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&counter.to_be_bytes());
            let aad = format!("hatch-link ble setup v1|{}|m2d|{counter}", self.session_id);
            let sealed = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &plain,
                        aad: aad.as_bytes(),
                    },
                )
                .unwrap();
            let split = sealed.len() - 16;
            json!({
                "action": "pairing_encrypted",
                "session_id": self.session_id,
                "counter": counter.to_string(),
                "ciphertext": b64url_encode(&sealed[..split]),
                "tag": b64url_encode(&sealed[split..]),
            })
        }

        /// Seal at the next counter.
        pub fn seal(&mut self, command: &Value) -> Value {
            let record = self.seal_at(command, self.tx_counter);
            self.tx_counter += 1;
            record
        }

        /// Open a device-to-phone record (any counter) and parse its JSON.
        pub fn open(&self, envelope: &Value) -> Value {
            assert_eq!(envelope["type"], "pairing_encrypted");
            assert_eq!(envelope["session_id"], self.session_id.as_str());
            let counter: u64 = envelope["counter"].as_str().unwrap().parse().unwrap();
            let mut sealed =
                b64url_decode(envelope["ciphertext"].as_str().unwrap(), 16384).unwrap();
            sealed.extend(b64url_decode(envelope["tag"].as_str().unwrap(), 64).unwrap());
            let cipher = Aes256Gcm::new(self.rx.as_ref().unwrap().as_slice().into());
            let mut nonce = [0u8; 12];
            nonce[0] = 1;
            nonce[4..].copy_from_slice(&counter.to_be_bytes());
            let aad = format!("hatch-link ble setup v1|{}|d2m|{counter}", self.session_id);
            let plain = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &sealed,
                        aad: aad.as_bytes(),
                    },
                )
                .unwrap();
            serde_json::from_slice(&plain).unwrap()
        }
    }

    /// A fake clock in milliseconds.
    #[derive(Clone)]
    pub struct FakeClock(Arc<AtomicU64>);

    impl FakeClock {
        pub fn new() -> Self {
            FakeClock(Arc::new(AtomicU64::new(1_000_000)))
        }
        pub fn advance(&self, secs: f64) {
            self.0.fetch_add((secs * 1000.0) as u64, Ordering::SeqCst);
        }
        pub fn source(&self) -> Box<dyn Fn() -> Duration + Send + Sync> {
            let inner = self.0.clone();
            Box::new(move || Duration::from_millis(inner.load(Ordering::SeqCst)))
        }
    }

    pub const VECTORS_JSON: &str = include_str!("../../../tests/vectors/muse/link_pairing_v5.json");

    pub fn vectors() -> Vec<Value> {
        serde_json::from_str::<Value>(VECTORS_JSON).unwrap()["vectors"]
            .as_array()
            .unwrap()
            .clone()
    }

    pub fn vector(name: &str) -> Value {
        vectors().into_iter().find(|v| v["name"] == name).unwrap()
    }

    pub fn s(v: &Value, key: &str) -> String {
        v[key].as_str().unwrap().to_string()
    }

    pub fn unb64(text: &str) -> Vec<u8> {
        b64url_decode(text, 1 << 20).unwrap()
    }

    pub fn sources_for(v: &Value, clock: &FakeClock) -> Sources {
        let scalar = unhex(&s(v, "device_private_scalar_hex"));
        let nonce = unb64(&s(v, "device_nonce"));
        Sources {
            clock: clock.source(),
            generate_key: Box::new(move || SecretKey::from_slice(&scalar).unwrap()),
            random_bytes: Box::new(move |buf| buf.copy_from_slice(&nonce)),
        }
    }

    pub fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::mobile::{
        FakeClock, MobileClient, VECTORS_JSON, hex, s, sources_for, unb64, unhex, vector, vectors,
    };
    use super::*;
    use serde_json::json;
    const GENERATED_JSON: &str = include_str!("../../../tests/vectors/muse/pairing_v1.json");

    fn generated() -> Value {
        serde_json::from_str(GENERATED_JSON).unwrap()
    }

    fn device_for(v: &Value, clock: &FakeClock, token: Option<&str>) -> PairingSession {
        PairingSession::with_sources(
            s(v, "node_id"),
            s(v, "device_id"),
            s(v, "mac"),
            &s(v, "firmware_version"),
            token.map(str::to_string),
            sources_for(v, clock),
        )
    }

    fn app() -> Value {
        vector("community_app_v5")
    }

    fn hello_for(v: &Value) -> Value {
        json!({
            "action": "pairing_client_hello",
            "version": 5,
            "pairing_auth": "none",
            "pairing_policy": "confirm_app",
            "mobile_pub": v["mobile_pub"],
            "mobile_nonce": v["mobile_nonce"],
        })
    }

    fn client_finished_record(v: &Value) -> Value {
        json!({
            "action": "pairing_encrypted",
            "session_id": v["session_id"],
            "counter": "0",
            "ciphertext": v["client_finished_ciphertext"],
            "tag": v["client_finished_tag"],
        })
    }

    /// A phone paired with the vector's device: keys from the same vector.
    fn mobile_for(v: &Value) -> MobileClient {
        let mut m = MobileClient::from_scalar_hex(
            &s(v, "mobile_private_scalar_hex"),
            &s(v, "mobile_nonce"),
        );
        m.use_vector_keys(
            &s(v, "mobile_tx_key_hex"),
            &s(v, "mobile_rx_key_hex"),
            &s(v, "session_id"),
        );
        m
    }

    fn confirmed_device(clock: &FakeClock) -> (PairingSession, MobileClient, u64) {
        let v = app();
        let device = device_for(&v, clock, None);
        let mut mobile = mobile_for(&v);
        let ready = serde_json::to_value(device.handle_hello(&hello_for(&v)).unwrap()).unwrap();
        mobile.accept_ready(&ready);
        let plain = device.decrypt(&client_finished_record(&v)).unwrap();
        let generation = device.handle_client_finished(&serde_json::from_str(&plain).unwrap());
        assert_ne!(generation, 0);
        mobile.tx_counter = 1;
        (device, mobile, generation)
    }

    // -- vector conformance (link_pairing_v5.json) --------------------------

    #[test]
    fn five_vectors_are_present() {
        let names: Vec<String> = vectors().iter().map(|v| s(v, "name")).collect();
        assert_eq!(
            names,
            [
                "community_v5",
                "official_v5",
                "community_app_v5",
                "community_gadget_v5",
                "community_app_gadget_v5"
            ]
        );
    }

    #[test]
    fn transcript_matches_every_vector() {
        for v in vectors() {
            let transcript = build_transcript(&TranscriptInput {
                community: v["community"].as_bool().unwrap(),
                auth_epoch: v["pairing_auth_epoch"].as_i64().unwrap(),
                policy: v["pairing_policy"].as_str().unwrap(),
                device_id: v["device_id"].as_str().unwrap(),
                node_id: v["node_id"].as_str().unwrap(),
                mac: v["mac"].as_str().unwrap(),
                firmware_version: v["firmware_version"].as_str().unwrap(),
                mobile_pub: v["mobile_pub"].as_str().unwrap(),
                device_pub: v["device_pub"].as_str().unwrap(),
                mobile_nonce: v["mobile_nonce"].as_str().unwrap(),
                device_nonce: v["device_nonce"].as_str().unwrap(),
            })
            .unwrap();
            assert_eq!(transcript, s(&v, "transcript"), "{}", v["name"]);
            assert_eq!(
                b64url_encode(&Sha256::digest(transcript.as_bytes())),
                s(&v, "transcript_hash"),
                "{}",
                v["name"]
            );
        }
    }

    #[test]
    fn ecdh_and_key_schedule_match_every_vector() {
        for v in vectors() {
            let mobile =
                SecretKey::from_slice(&unhex(&s(&v, "mobile_private_scalar_hex"))).unwrap();
            let device =
                SecretKey::from_slice(&unhex(&s(&v, "device_private_scalar_hex"))).unwrap();
            let device_pub = PublicKey::from_sec1_bytes(&unb64(&s(&v, "device_pub"))).unwrap();
            let mobile_pub = PublicKey::from_sec1_bytes(&unb64(&s(&v, "mobile_pub"))).unwrap();
            assert_eq!(device.public_key(), device_pub);
            assert_eq!(mobile.public_key(), mobile_pub);
            let shared =
                p256::ecdh::diffie_hellman(mobile.to_nonzero_scalar(), device_pub.as_affine());
            let shared2 =
                p256::ecdh::diffie_hellman(device.to_nonzero_scalar(), mobile_pub.as_affine());
            assert_eq!(shared.raw_secret_bytes(), shared2.raw_secret_bytes());
            assert_eq!(hex(shared.raw_secret_bytes()), s(&v, "ecdh_secret_hex"));

            let keys = derive_session_keys(
                &unhex(&s(&v, "ecdh_secret_hex")),
                &unb64(&s(&v, "mobile_nonce")),
                &unb64(&s(&v, "device_nonce")),
                &unb64(&s(&v, "transcript_hash")),
            );
            assert_eq!(
                hex(&*keys.mobile_tx),
                s(&v, "mobile_tx_key_hex"),
                "{}",
                v["name"]
            );
            assert_eq!(
                hex(&*keys.mobile_rx),
                s(&v, "mobile_rx_key_hex"),
                "{}",
                v["name"]
            );
            assert_eq!(b64url_encode(&keys.session_id), s(&v, "session_id"));
        }
    }

    #[test]
    fn client_finished_record_matches_every_vector() {
        for v in vectors() {
            let keys = derive_session_keys(
                &unhex(&s(&v, "ecdh_secret_hex")),
                &unb64(&s(&v, "mobile_nonce")),
                &unb64(&s(&v, "device_nonce")),
                &unb64(&s(&v, "transcript_hash")),
            );
            let sid = s(&v, "session_id");
            assert_eq!(
                String::from_utf8(record_aad(&sid, TO_DEVICE, 0)).unwrap(),
                s(&v, "client_finished_aad")
            );
            assert_eq!(record_nonce(TO_DEVICE, 0), [0u8; 12]);
            let mut sealed = unb64(&s(&v, "client_finished_ciphertext"));
            sealed.extend(unb64(&s(&v, "client_finished_tag")));
            let plain = open(&keys.mobile_tx, TO_DEVICE, 0, &sid, &sealed).unwrap();
            assert_eq!(
                String::from_utf8(plain.to_vec()).unwrap(),
                s(&v, "client_finished_plaintext")
            );
            // Sealing the same plaintext reproduces the vector.
            let again = seal(
                &keys.mobile_tx,
                TO_DEVICE,
                0,
                &sid,
                s(&v, "client_finished_plaintext").as_bytes(),
            );
            assert_eq!(again, sealed);
            // Wrong nonce, AAD or key fail.
            assert!(open(&keys.mobile_tx, TO_DEVICE, 1, &sid, &sealed).is_none());
            assert!(open(&keys.mobile_tx, FROM_DEVICE, 0, &sid, &sealed).is_none());
            assert!(open(&keys.mobile_rx, TO_DEVICE, 0, &sid, &sealed).is_none());
            assert!(open(&keys.mobile_tx, TO_DEVICE, 0, "other", &sealed).is_none());
        }
    }

    #[test]
    fn official_vector_device_proof_verifies() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use p256::ecdsa::{Signature, VerifyingKey};
        let v = vector("official_v5");
        let key = VerifyingKey::from_sec1_bytes(&unb64(&s(&v, "auth_public_key"))).unwrap();
        let sig = Signature::from_slice(&unb64(&s(&v, "device_proof"))).unwrap();
        key.verify_prehash(&unb64(&s(&v, "transcript_hash")), &sig)
            .unwrap();
        // And it is a signature over this transcript only.
        let other = vector("community_v5");
        assert!(
            key.verify_prehash(&unb64(&s(&other, "transcript_hash")), &sig)
                .is_err()
        );
    }

    /// The copy under `tests/vectors/muse/` is Meta's file byte for byte.
    #[test]
    #[ignore = "needs MUSE_SDK_PATH (the pinned SDK checkout)"]
    fn copied_vectors_match_the_sdk_file() {
        let sdk = std::env::var("MUSE_SDK_PATH").expect("MUSE_SDK_PATH");
        let path = std::path::Path::new(&sdk).join("esp32/tests/vectors/link_pairing_v5.json");
        let theirs = std::fs::read_to_string(path).unwrap();
        assert_eq!(theirs, VECTORS_JSON);
    }

    /// Every vector, loaded from the SDK checkout rather than the copy.
    #[test]
    #[ignore = "needs MUSE_SDK_PATH (the pinned SDK checkout)"]
    fn sdk_vectors_pass_the_session() {
        let sdk = std::env::var("MUSE_SDK_PATH").expect("MUSE_SDK_PATH");
        let path = std::path::Path::new(&sdk).join("esp32/tests/vectors/link_pairing_v5.json");
        let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for v in all["vectors"].as_array().unwrap() {
            if !(v["community"] == true && v["pairing_policy"] == "confirm_app") {
                continue;
            }
            let clock = FakeClock::new();
            let device = device_for(v, &clock, None);
            let ready = device.handle_hello(&hello_for(v)).unwrap();
            assert_eq!(ready.transcript_hash, s(v, "transcript_hash"));
            assert_eq!(ready.session_id, s(v, "session_id"));
            let plain = device.decrypt(&client_finished_record(v)).unwrap();
            assert_eq!(&*plain, &s(v, "client_finished_plaintext"));
        }
    }

    #[test]
    fn transcript_rejects_bad_inputs() {
        let base = TranscriptInput {
            community: false,
            auth_epoch: 1,
            policy: POLICY_APP,
            device_id: "d",
            node_id: "n",
            mac: "m",
            firmware_version: "1",
            mobile_pub: "a",
            device_pub: "b",
            mobile_nonce: "c",
            device_nonce: "e",
        };
        assert_eq!(
            build_transcript(&base),
            Err(TranscriptError::UnsupportedPolicy(POLICY_APP.into()))
        );
        let official_ok = TranscriptInput {
            policy: POLICY_BUTTON,
            ..base
        };
        assert!(build_transcript(&official_ok).is_ok());
        assert_eq!(
            build_transcript(&TranscriptInput {
                auth_epoch: 0,
                ..official_ok
            }),
            Err(TranscriptError::InvalidAuthEpoch(0))
        );
        assert_eq!(
            build_transcript(&TranscriptInput {
                community: true,
                auth_epoch: 1,
                policy: POLICY_APP,
                ..base
            }),
            Err(TranscriptError::InvalidAuthEpoch(1))
        );
        assert_eq!(
            build_transcript(&TranscriptInput {
                node_id: "",
                ..official_ok
            }),
            Err(TranscriptError::EmptyField)
        );
    }

    // -- ports of test_pairing.py -------------------------------------------

    #[test]
    fn device_info_advertises_community_app_confirmation() {
        let v = app();
        let info =
            serde_json::to_value(device_for(&v, &FakeClock::new(), None).device_info()).unwrap();
        assert_eq!(
            info,
            json!({
                "device_id": v["device_id"],
                "mac": v["mac"],
                "model": "hatch_link",
                "pairing_protocol": 5,
                "pairing_auth": "none",
                "pairing_auth_epoch": 0,
                "pairing_policy": "confirm_app",
            })
        );
    }

    #[test]
    fn hello_produces_the_vector_pairing_ready() {
        for name in ["community_app_v5", "community_app_gadget_v5"] {
            let v = vector(name);
            let ready = device_for(&v, &FakeClock::new(), None)
                .handle_hello(&hello_for(&v))
                .unwrap();
            assert_eq!(
                serde_json::to_value(&ready).unwrap(),
                json!({
                    "type": "pairing_ready",
                    "version": 5,
                    "device_id": v["device_id"],
                    "node_id": v["node_id"],
                    "mac": v["mac"],
                    "model": "hatch_link",
                    "firmware_version": v["firmware_version"],
                    "pairing_auth": "none",
                    "pairing_auth_epoch": 0,
                    "pairing_policy": "confirm_app",
                    "device_pub": v["device_pub"],
                    "device_nonce": v["device_nonce"],
                    "transcript_hash": v["transcript_hash"],
                    "session_id": v["session_id"],
                })
            );
        }
    }

    #[test]
    fn pairing_ready_serializes_in_sdk_field_order() {
        let v = app();
        let ready = device_for(&v, &FakeClock::new(), None)
            .handle_hello(&hello_for(&v))
            .unwrap();
        let text = serde_json::to_string(&ready).unwrap();
        assert!(text.starts_with(r#"{"type":"pairing_ready","version":5,"device_id":"#));
        assert!(text.ends_with(&format!(r#","session_id":"{}"}}"#, s(&v, "session_id"))));
    }

    #[test]
    fn full_app_confirmed_handshake() {
        let v = app();
        let clock = FakeClock::new();
        let device = device_for(&v, &clock, None);
        device.handle_hello(&hello_for(&v)).unwrap();
        assert_eq!(device.state(), PairingState::WaitClientFinished);

        let plain = device.decrypt(&client_finished_record(&v)).unwrap();
        assert_eq!(&*plain, &s(&v, "client_finished_plaintext"));
        let generation = device.handle_client_finished(&serde_json::from_str(&plain).unwrap());
        assert_ne!(generation, 0);
        assert!(device.confirmed());

        let mut mobile = mobile_for(&v);
        let record = device
            .encrypt_status("pairing_confirmed", generation)
            .unwrap();
        assert_eq!(
            mobile.open(&serde_json::to_value(record).unwrap()),
            json!({"type": "status", "status": "pairing_confirmed"})
        );
        let scan = device
            .decrypt(&mobile.seal_at(&json!({"action": "wifi_scan"}), 1))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&scan).unwrap(),
            json!({"action": "wifi_scan"})
        );
        mobile.tx_counter = 2;
    }

    #[test]
    fn full_handshake_with_a_random_phone_key() {
        let clock = FakeClock::new();
        let device = PairingSession::with_sources(
            "gadget-aabbcc",
            "hatch-link:02:00:00:aa:bb:cc",
            "02:00:00:aa:bb:cc",
            "1.2.3",
            None,
            Sources {
                clock: clock.source(),
                ..Sources::default()
            },
        );
        let mut phone =
            MobileClient::new(Sources::default().generate_key.as_ref()(), rand::random());
        let ready = device.handle_hello(&phone.hello()).unwrap();
        phone.accept_ready(&serde_json::to_value(ready).unwrap());
        let finished = phone.seal(&json!({"action": "pairing_client_finished"}));
        let plain = device.decrypt(&finished).unwrap();
        assert_ne!(
            device.handle_client_finished(&serde_json::from_str(&plain).unwrap()),
            0
        );
    }

    #[test]
    fn pairing_confirmed_carries_the_sdk_token() {
        let v = app();
        let token = format!("mgst_{}", "A".repeat(43));
        let device = device_for(&v, &FakeClock::new(), Some(&token));
        device.handle_hello(&hello_for(&v)).unwrap();
        let plain = device.decrypt(&client_finished_record(&v)).unwrap();
        let generation = device.handle_client_finished(&serde_json::from_str(&plain).unwrap());
        let mobile = mobile_for(&v);
        let open = |r| mobile.open(&serde_json::to_value(r).unwrap());
        assert_eq!(
            open(
                device
                    .encrypt_status("pairing_confirmed", generation)
                    .unwrap()
            ),
            json!({"type": "status", "status": "pairing_confirmed", "sdk_token": token})
        );
        assert_eq!(
            open(
                device
                    .encrypt_status("wifi_connecting", generation)
                    .unwrap()
            ),
            json!({"type": "status", "status": "wifi_connecting"})
        );
    }

    #[test]
    fn device_records_count_up_from_zero() {
        let clock = FakeClock::new();
        let (device, mobile, generation) = confirmed_device(&clock);
        let first = device
            .encrypt_status("pairing_confirmed", generation)
            .unwrap();
        let second = device
            .encrypt_json(r#"{"type":"wifi_scan_result","networks":[]}"#, generation)
            .unwrap();
        assert_eq!(
            (first.counter.as_str(), second.counter.as_str()),
            ("0", "1")
        );
        assert_eq!(
            mobile.open(&serde_json::to_value(second).unwrap()),
            json!({"type": "wifi_scan_result", "networks": []})
        );
    }

    #[test]
    fn hello_rejects_invalid_input() {
        let v = app();
        let b64 = |b: &[u8]| Value::from(b64url_encode(b));
        let mut bad_point = vec![0x04u8];
        bad_point.extend([0u8; 64]);
        let mut compressed = vec![0x02u8];
        compressed.extend([0u8; 32]);
        let cases: Vec<(&str, Value)> = vec![
            ("version", json!(4)),
            ("version", json!("5")),
            ("version", json!(true)),
            ("pairing_auth", json!("fleet_ecdsa_p256_v1")),
            ("pairing_policy", json!("confirm_press")),
            ("pairing_policy", Value::Null),
            ("mobile_pub", json!("")),
            ("mobile_pub", b64(&bad_point)),
            ("mobile_pub", b64(&compressed)),
            ("mobile_pub", json!(format!("{}=", s(&v, "mobile_pub")))),
            ("mobile_nonce", b64(&[0u8; 15])),
            ("mobile_nonce", json!(7)),
        ];
        for (key, value) in cases {
            let device = device_for(&v, &FakeClock::new(), None);
            let mut hello = hello_for(&v);
            hello[key] = value.clone();
            assert_eq!(
                device.handle_hello(&hello).unwrap_err(),
                PairingError::InvalidHello,
                "{key}={value}"
            );
            assert_eq!(device.state(), PairingState::Idle);
        }
    }

    #[test]
    fn version_float_five_is_accepted_and_missing_fields_refused() {
        let v = app();
        let device = device_for(&v, &FakeClock::new(), None);
        let mut hello = hello_for(&v);
        hello["version"] = json!(5.0);
        assert!(device.handle_hello(&hello).is_ok());
        let mut missing = hello_for(&v);
        missing.as_object_mut().unwrap().remove("mobile_nonce");
        assert!(device.handle_hello(&missing).is_err());
    }

    #[test]
    fn a_hello_that_fails_the_header_check_keeps_the_session() {
        let clock = FakeClock::new();
        let (device, _, generation) = confirmed_device(&clock);
        let mut bad = hello_for(&app());
        bad["version"] = json!(4);
        assert!(device.handle_hello(&bad).is_err());
        assert!(device.is_current(generation));
        assert!(device.confirmed());
        // Bad key material clears it.
        let mut bad = hello_for(&app());
        bad["mobile_nonce"] = json!("AAAA");
        assert!(device.handle_hello(&bad).is_err());
        assert!(!device.is_current(generation));
    }

    #[test]
    fn new_hello_replaces_the_previous_session() {
        let clock = FakeClock::new();
        let (device, _, generation) = confirmed_device(&clock);
        device.handle_hello(&hello_for(&app())).unwrap();
        assert!(!device.is_current(generation));
        assert_eq!(device.state(), PairingState::WaitClientFinished);
    }

    fn expect_decrypt_failure(device: &PairingSession, envelope: &Value) {
        assert_eq!(device.decrypt(envelope).unwrap_err(), PairingError::Decrypt);
        assert_eq!(device.state(), PairingState::Idle);
    }

    #[test]
    fn replayed_record_clears_the_session() {
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let record = mobile.seal(&json!({"action": "wifi_scan"}));
        device.decrypt(&record).unwrap();
        expect_decrypt_failure(&device, &record);
    }

    #[test]
    fn skipped_counter_clears_the_session() {
        let (device, mobile, _) = confirmed_device(&FakeClock::new());
        expect_decrypt_failure(&device, &mobile.seal_at(&json!({"action": "wifi_scan"}), 2));
    }

    #[test]
    fn malformed_counter_clears_the_session() {
        for counter in [
            json!("-1"),
            json!("+1"),
            json!(" 1"),
            json!("1.0"),
            json!(""),
            json!("18446744073709551616"),
            json!(1),
        ] {
            let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
            let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
            record["counter"] = counter.clone();
            assert_eq!(
                device.decrypt(&record).unwrap_err(),
                PairingError::Decrypt,
                "{counter}"
            );
            assert_eq!(device.state(), PairingState::Idle);
        }
    }

    #[test]
    fn counter_with_leading_zeros_is_the_same_counter() {
        // The SDK reads the digits as an integer; the AAD uses the integer.
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
        record["counter"] = json!("01");
        assert!(device.decrypt(&record).is_ok());
    }

    #[test]
    fn tampered_ciphertext_clears_the_session() {
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
        let mut raw = unb64(record["ciphertext"].as_str().unwrap());
        raw[0] ^= 1;
        record["ciphertext"] = json!(b64url_encode(&raw));
        expect_decrypt_failure(&device, &record);
    }

    #[test]
    fn wrong_session_id_clears_the_session() {
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
        record["session_id"] = json!(b64url_encode(&[0u8; 16]));
        expect_decrypt_failure(&device, &record);
    }

    #[test]
    fn short_tag_clears_the_session() {
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
        let tag = record["tag"].as_str().unwrap().to_string();
        record["tag"] = json!(&tag[..tag.len() - 2]);
        expect_decrypt_failure(&device, &record);
    }

    #[test]
    fn missing_or_mistyped_record_fields_clear_the_session() {
        for key in ["session_id", "counter", "ciphertext", "tag"] {
            for replacement in [None, Some(json!(5))] {
                let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
                let mut record = mobile.seal(&json!({"action": "wifi_scan"}));
                match replacement {
                    None => {
                        record.as_object_mut().unwrap().remove(key);
                    }
                    Some(v) => record[key] = v,
                }
                expect_decrypt_failure(&device, &record);
            }
        }
    }

    #[test]
    fn non_utf8_plaintext_clears_the_session() {
        let (device, mobile, _) = confirmed_device(&FakeClock::new());
        // Seal raw invalid UTF-8 at counter 1 with the phone's key.
        let key = mobile.tx_key_for_test();
        let sid = mobile.session_id.clone();
        let sealed = seal(&key, TO_DEVICE, 1, &sid, &[0xff, 0xfe]);
        let split = sealed.len() - 16;
        let record = json!({
            "action": "pairing_encrypted",
            "session_id": sid,
            "counter": "1",
            "ciphertext": b64url_encode(&sealed[..split]),
            "tag": b64url_encode(&sealed[split..]),
        });
        expect_decrypt_failure(&device, &record);
    }

    #[test]
    fn decrypt_without_session_fails() {
        let v = app();
        let device = device_for(&v, &FakeClock::new(), None);
        expect_decrypt_failure(&device, &client_finished_record(&v));
    }

    #[test]
    fn first_record_must_be_exact_client_finished() {
        let v = app();
        for command in [
            json!({"action": "wifi_scan"}),
            json!({"action": "pairing_client_finished", "extra": true}),
            json!({"action": "provision_v2", "ssid": "x"}),
            json!("pairing_client_finished"),
        ] {
            let device = device_for(&v, &FakeClock::new(), None);
            let mut mobile = mobile_for(&v);
            let ready = device.handle_hello(&hello_for(&v)).unwrap();
            mobile.accept_ready(&serde_json::to_value(ready).unwrap());
            let plain = device.decrypt(&mobile.seal(&command)).unwrap();
            let parsed: Value = serde_json::from_str(&plain).unwrap();
            assert_eq!(device.handle_client_finished(&parsed), 0, "{command}");
            assert_eq!(device.state(), PairingState::Idle);
        }
    }

    #[test]
    fn client_finished_only_counts_as_the_first_record() {
        let (device, mut mobile, _) = confirmed_device(&FakeClock::new());
        let plain = device
            .decrypt(&mobile.seal(&json!({"action": "pairing_client_finished"})))
            .unwrap();
        assert_eq!(
            device.handle_client_finished(&serde_json::from_str(&plain).unwrap()),
            0
        );
        assert_eq!(device.state(), PairingState::Idle);
    }

    #[test]
    fn client_finished_times_out_after_60_seconds() {
        let v = app();
        let clock = FakeClock::new();
        let device = device_for(&v, &clock, None);
        device.handle_hello(&hello_for(&v)).unwrap();
        clock.advance(60.5);
        expect_decrypt_failure(&device, &client_finished_record(&v));
    }

    #[test]
    fn confirmed_session_expires_after_120_seconds() {
        let clock = FakeClock::new();
        let (device, _, generation) = confirmed_device(&clock);
        clock.advance(119.0);
        assert!(device.confirmed());
        clock.advance(2.0);
        assert!(!device.confirmed());
        assert!(device.encrypt_status("wifi_connected", 0).is_none());
        // The expired session keeps its generation, so its owner recognises it.
        assert!(device.is_current(generation));
    }

    #[test]
    fn stale_generation_cannot_encrypt() {
        let (device, mobile, generation) = confirmed_device(&FakeClock::new());
        let provisioning = device.mark_provisioning();
        assert!(provisioning != 0 && provisioning != generation);
        assert!(
            device
                .encrypt_status("wifi_connecting", generation)
                .is_none()
        );
        let record = device
            .encrypt_status("wifi_connecting", provisioning)
            .unwrap();
        assert_eq!(
            mobile.open(&serde_json::to_value(record).unwrap()),
            json!({"type": "status", "status": "wifi_connecting"})
        );
    }

    #[test]
    fn provisioning_requires_confirmation() {
        let v = app();
        let device = device_for(&v, &FakeClock::new(), None);
        device.handle_hello(&hello_for(&v)).unwrap();
        assert_eq!(device.mark_provisioning(), 0);
        // Idle sessions don't provision either.
        assert_eq!(
            device_for(&v, &FakeClock::new(), None).mark_provisioning(),
            0
        );
    }

    #[test]
    fn commit_runs_only_for_the_current_provisioning_session() {
        let clock = FakeClock::new();
        let (device, _, _) = confirmed_device(&clock);
        let generation = device.mark_provisioning();
        let mut committed = vec![];
        assert!(!device.commit_provisioning(generation + 1, || {
            committed.push(1);
            true
        }));
        assert!(device.commit_provisioning(generation, || {
            committed.push(2);
            true
        }));
        assert_eq!(committed, [2]);
        // A commit that reports failure is a failed commit.
        assert!(!device.commit_provisioning(generation, || false));

        clock.advance(119.0);
        assert!(device.extend_provisioning(generation));
        clock.advance(119.0);
        assert!(device.commit_provisioning(generation, || true));
        clock.advance(2.0);
        assert!(!device.commit_provisioning(generation, || true));
        assert!(!device.extend_provisioning(generation));
    }

    #[test]
    fn generation_zero_is_never_current() {
        let device = device_for(&app(), &FakeClock::new(), None);
        assert!(!device.is_current(0));
        assert!(!device.extend_provisioning(0));
        assert!(!device.commit_provisioning(0, || true));
    }

    #[test]
    fn reset_clears_keys_and_invalidates_generations() {
        let (device, _, generation) = confirmed_device(&FakeClock::new());
        device.reset();
        assert!(!device.is_current(generation));
        assert!(device.encrypt_status("x", 0).is_none());
        assert_eq!(device.state(), PairingState::Idle);
    }

    #[test]
    fn debug_output_names_no_secret() {
        let v = app();
        let device = device_for(&v, &FakeClock::new(), Some("mgst_secretvalue"));
        let ready = device.handle_hello(&hello_for(&v)).unwrap();
        let keys = derive_session_keys(&[1; 32], &[2; 16], &[3; 16], &[4; 32]);
        let text = format!("{device:?} {keys:?} {ready:?}");
        assert!(!text.contains("mgst_secretvalue"));
        assert!(text.contains("<redacted>"));
    }

    // -- encoding helpers ---------------------------------------------------

    #[test]
    fn b64url_decode_rejects_what_the_firmware_rejects() {
        for text in ["", "a", "ab=c", "ab+c", "ab/c", "a b", "ab\n", "é"] {
            assert!(b64url_decode(text, MAX_B64_CHARS).is_none(), "{text:?}");
        }
        assert!(b64url_decode(&"A".repeat(4097), MAX_B64_CHARS).is_none());
        assert!(b64url_decode(&"A".repeat(4096), MAX_B64_CHARS).is_some());
        // Padding is refused; trailing bits are not checked (Python parity).
        assert!(b64url_decode("-_8=", MAX_B64_CHARS).is_none());
        assert_eq!(b64url_decode("AB", MAX_B64_CHARS), Some(vec![0]));
    }

    #[test]
    fn b64url_round_trip_is_unpadded() {
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8", MAX_B64_CHARS), Some(vec![0xfb, 0xff]));
    }

    #[test]
    fn parse_counter_accepts_digits_only() {
        assert_eq!(parse_counter("0"), Some(0));
        assert_eq!(parse_counter("18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_counter("18446744073709551616"), None);
        for bad in ["", "-1", "+1", " 1", "1 ", "1.0", "0x1", "١"] {
            assert_eq!(parse_counter(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn record_nonce_and_aad_layout() {
        assert_eq!(
            record_nonce(1, 0x0102),
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]
        );
        assert_eq!(
            record_aad("SID", TO_DEVICE, 7),
            b"hatch-link ble setup v1|SID|m2d|7"
        );
        assert_eq!(
            record_aad("SID", FROM_DEVICE, 7),
            b"hatch-link ble setup v1|SID|d2m|7"
        );
    }

    // -- vectors generated from the SDK's own pairing.py ---------------------

    #[test]
    fn generated_vectors_pin_the_sdk_commit() {
        assert_eq!(generated()["sdk_commit"], crate::muse::MUSE_SDK_COMMIT);
    }

    #[test]
    fn generated_b64url_and_counter_cases() {
        let g = generated();
        for case in g["b64url_decode"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let max = case["max_chars"].as_u64().unwrap() as usize;
            let got = b64url_decode(input, max).map(|b| hex(&b));
            assert_eq!(got.as_deref(), case["hex"].as_str(), "{input:?}");
        }
        for case in g["parse_counter"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let got = parse_counter(input).map(|n| n.to_string());
            assert_eq!(got.as_deref(), case["value"].as_str(), "{input:?}");
        }
    }

    #[test]
    fn generated_transcript_errors() {
        for case in generated()["transcript_errors"].as_array().unwrap() {
            let p = &case["params"];
            let got = build_transcript(&TranscriptInput {
                community: p["community"].as_bool().unwrap(),
                auth_epoch: p["auth_epoch"].as_i64().unwrap(),
                policy: p["policy"].as_str().unwrap(),
                device_id: p["device_id"].as_str().unwrap(),
                node_id: p["node_id"].as_str().unwrap(),
                mac: p["mac"].as_str().unwrap(),
                firmware_version: p["firmware_version"].as_str().unwrap(),
                mobile_pub: p["mobile_pub"].as_str().unwrap(),
                device_pub: p["device_pub"].as_str().unwrap(),
                mobile_nonce: p["mobile_nonce"].as_str().unwrap(),
                device_nonce: p["device_nonce"].as_str().unwrap(),
            });
            assert_eq!(
                got.is_err(),
                case["error"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn generated_hello_cases() {
        let g = generated();
        let session = &g["session"];
        for case in g["hello_cases"].as_array().unwrap() {
            let clock = FakeClock::new();
            let device = device_for(&app(), &clock, None);
            let result = device.handle_hello(&case["message"]);
            assert_eq!(
                result.is_err(),
                case["error"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
            if let Ok(ready) = result {
                assert_eq!(ready.session_id, session["session_id"].as_str().unwrap());
            }
        }
    }

    /// The device's records and the phone's records, byte for byte, for a
    /// session with the SDK token set.
    #[test]
    fn generated_record_sequences() {
        let g = generated();
        let session = &g["session"];
        let v = app();
        let clock = FakeClock::new();
        let device = device_for(&v, &clock, session["sdk_token"].as_str());
        let ready = device.handle_hello(&hello_for(&v)).unwrap();
        assert_eq!(ready.session_id, session["session_id"].as_str().unwrap());
        assert_eq!(
            ready.transcript_hash,
            session["transcript_hash"].as_str().unwrap()
        );

        // Phone to device: each plaintext sealed under the phone's key at
        // its counter must be what the device opens.
        let mut generation = 0;
        for (i, rec) in g["mobile_records"].as_array().unwrap().iter().enumerate() {
            let envelope = json!({
                "action": "pairing_encrypted",
                "session_id": session["session_id"],
                "counter": i.to_string(),
                "ciphertext": rec["ciphertext"],
                "tag": rec["tag"],
            });
            let plain = device.decrypt(&envelope).unwrap();
            assert_eq!(&*plain, rec["plaintext"].as_str().unwrap());
            if i == 0 {
                generation = device.handle_client_finished(&serde_json::from_str(&plain).unwrap());
                assert_ne!(generation, 0);
            }
        }

        // Device to phone: byte-identical records.
        for (i, rec) in g["device_records"].as_array().unwrap().iter().enumerate() {
            let status = rec["status"].as_str().unwrap();
            let sealed = if let Some(raw) = rec["json"].as_str() {
                device.encrypt_json(raw, generation)
            } else {
                device.encrypt_status(status, generation)
            }
            .unwrap();
            assert_eq!(sealed.counter, i.to_string());
            assert_eq!(
                sealed.ciphertext,
                rec["ciphertext"].as_str().unwrap(),
                "record {i}"
            );
            assert_eq!(sealed.tag, rec["tag"].as_str().unwrap(), "record {i}");
        }
    }

    /// Time rules, with the SDK's own clock semantics.
    #[test]
    fn generated_timeouts() {
        let g = generated();
        let t = &g["timeouts"];
        assert_eq!(t["client_finished_s"], CLIENT_FINISHED_TIMEOUT.as_secs());
        assert_eq!(t["confirmed_s"], CONFIRMED_TIMEOUT.as_secs());
        assert_eq!(t["provisioning_s"], PROVISIONING_TIMEOUT.as_secs());
        // Exactly at the deadline still counts; just past it does not.
        let v = app();
        let clock = FakeClock::new();
        let device = device_for(&v, &clock, None);
        device.handle_hello(&hello_for(&v)).unwrap();
        clock.advance(60.0);
        assert_eq!(device.state(), PairingState::WaitClientFinished);
        clock.advance(0.001);
        assert_eq!(device.state(), PairingState::Idle);
    }
}
