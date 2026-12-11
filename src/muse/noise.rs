// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/noise/noise_xx.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! `Noise_XX_25519_AESGCM_SHA256` for the Muse link: initiator, responder and
//! the transport [`CipherState`].
//!
//! # Library choice: hand-rolled on RustCrypto primitives, not `snow`
//!
//! `snow` implements the same Noise pattern, but the SDK layers rules on top
//! of the spec that `snow` cannot express without wrapping most of it:
//!
//! * a nonce cap of `2^53 - 1` (the Python/JS safe-integer bound) that also
//!   poisons the cipher, where `snow` stops at `u64::MAX`;
//! * a fixed list of X25519 low-order public keys that are rejected before the
//!   DH, plus rejection of an all-zero DH output;
//! * a cipher that is poisoned for good after the first decrypt failure;
//! * exact phase errors and minimum message lengths (`MIN_MSG2_LEN`,
//!   `MIN_MSG3_LEN`), with the handshake marked dead on any failure.
//!
//! Tracking the counter ourselves next to `snow`'s would mean two nonce
//! counters per direction, and `snow` hides its handshake state. A faithful
//! port of `noise_xx.py` is about 300 lines on `x25519-dalek`, `aes-gcm`,
//! `sha2` and `hmac`, gives exact control and is checked byte for byte against
//! SDK-generated vectors (`tests/vectors/muse/noise_v1.json`).
//!
//! The nonce is 4 zero bytes followed by the 8-byte big-endian counter (Noise
//! spec section 12.4 for AESGCM). The prologue is empty, the protocol name is
//! zero-padded to 32 bytes (it is shorter than the hash length), handshake
//! payloads are empty from the initiator and caller-chosen from the responder,
//! and the link layer always uses empty associated data for transport frames.
//!
//! The API is synchronous and transport-agnostic: bytes in, bytes out. Both
//! handshake types are built fresh per handshake (a fresh static key each
//! time, as the SDK does) and one [`split`](NoiseXxInitiator::split) yields
//! `(send, recv)` cipher states from that side's point of view.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_AESGCM_SHA256";
pub const DH_KEY_LEN: usize = 32;
pub const AEAD_TAG_LEN: usize = 16;
/// `e (32) || enc(s) (32 + 16) || enc(payload) (16)`.
pub const MIN_MSG2_LEN: usize = DH_KEY_LEN + (DH_KEY_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN;
/// `enc(s) (32 + 16) || enc(payload) (16)`.
pub const MIN_MSG3_LEN: usize = DH_KEY_LEN + AEAD_TAG_LEN + AEAD_TAG_LEN;
/// Nonces at or above this value poison the cipher state (`2^53 - 1`).
pub const MAX_SAFE_NONCE: u64 = (1 << 53) - 1;

const EMPTY_AD: &[u8] = &[];

/// X25519 low-order points the SDK refuses as peer public keys.
pub const X25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    [0; 32],
    {
        let mut p = [0u8; 32];
        p[0] = 1;
        p
    },
    [
        0xE0, 0xEB, 0x7A, 0x7C, 0x3B, 0x41, 0xB8, 0xAE, 0x16, 0x56, 0xE3, 0xFA, 0xF1, 0x9F, 0xC4,
        0x6A, 0xDA, 0x09, 0x8D, 0xEB, 0x9C, 0x32, 0xB1, 0xFD, 0x86, 0x62, 0x05, 0x16, 0x5F, 0x49,
        0xB8, 0x00,
    ],
    [
        0x5F, 0x9C, 0x95, 0xBC, 0xA3, 0x50, 0x8C, 0x24, 0xB1, 0xD0, 0xB1, 0x55, 0x9C, 0x83, 0xEF,
        0x5B, 0x04, 0x44, 0x5C, 0xC4, 0x58, 0x1C, 0x8E, 0x86, 0xD8, 0x22, 0x4E, 0xDD, 0xD0, 0x9F,
        0x11, 0x57,
    ],
    high_point(0xEC),
    high_point(0xED),
    high_point(0xEE),
];

const fn high_point(first: u8) -> [u8; 32] {
    let mut p = [0xFFu8; 32];
    p[0] = first;
    p[31] = 0x7F;
    p
}

/// Errors from the Noise state machines. After any error the handshake (or
/// cipher state) is dead and must be discarded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoiseError {
    #[error("NoiseXX: {method} called on dead handshake")]
    Dead { method: &'static str },
    #[error("NoiseXX: {method} called in wrong phase")]
    WrongPhase { method: &'static str },
    #[error("NoiseXX: message {which} too short ({got} < {min})")]
    MessageTooShort { which: u8, got: usize, min: usize },
    #[error("x25519: invalid public key length")]
    InvalidPublicKeyLength,
    #[error("x25519: rejected low-order public key")]
    LowOrderPoint,
    #[error("x25519: DH produced all-zeros output")]
    AllZeroDh,
    #[error("CipherState: decrypt failed")]
    DecryptFailed,
    #[error("CipherState: encrypt failed")]
    EncryptFailed,
    #[error("CipherState: nonce exhausted")]
    NonceExhausted,
    #[error("CipherState: poisoned after prior failure")]
    Poisoned,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Noise HKDF returning two outputs (the only counts this protocol uses).
fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_sha256(chaining_key, ikm);
    let o1 = hmac_sha256(&temp, &[1]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&o1);
    buf[32] = 2;
    let o2 = hmac_sha256(&temp, &buf);
    (o1, o2)
}

/// AES-256-GCM with a Noise counter nonce and the SDK's poisoning rules.
pub struct CipherState {
    aead: Option<Aes256Gcm>,
    nonce: u64,
    poisoned: bool,
}

impl std::fmt::Debug for CipherState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherState")
            .field("keyed", &self.aead.is_some())
            .field("nonce", &self.nonce)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl CipherState {
    fn unkeyed() -> Self {
        Self {
            aead: None,
            nonce: 0,
            poisoned: false,
        }
    }

    fn keyed(key: &[u8; 32]) -> Self {
        Self {
            aead: Some(Aes256Gcm::new_from_slice(key).expect("32-byte key")),
            nonce: 0,
            poisoned: false,
        }
    }

    /// Test-only: a cipher state with an explicit key.
    #[doc(hidden)]
    pub fn from_key_for_test(key: &[u8; 32]) -> Self {
        Self::keyed(key)
    }

    /// Test-only: move the counter (e.g. close to [`MAX_SAFE_NONCE`]).
    #[doc(hidden)]
    pub fn set_nonce_for_test(&mut self, nonce: u64) {
        self.nonce = nonce;
    }

    pub fn has_key(&self) -> bool {
        self.aead.is_some()
    }

    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], NoiseError> {
        if self.nonce >= MAX_SAFE_NONCE {
            self.poisoned = true;
            return Err(NoiseError::NonceExhausted);
        }
        let mut iv = [0u8; 12];
        iv[4..].copy_from_slice(&self.nonce.to_be_bytes());
        self.nonce += 1;
        Ok(iv)
    }

    /// Encrypt one frame. An unkeyed state passes the plaintext through
    /// without touching the counter (handshake behaviour in the SDK).
    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.poisoned {
            return Err(NoiseError::Poisoned);
        }
        if self.aead.is_none() {
            return Ok(plaintext.to_vec());
        }
        let iv = self.next_nonce()?;
        let out = self.aead.as_ref().expect("keyed").encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        );
        out.map_err(|_| {
            self.poisoned = true;
            NoiseError::EncryptFailed
        })
    }

    /// Decrypt one frame; any failure poisons the state permanently.
    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.poisoned {
            return Err(NoiseError::Poisoned);
        }
        if self.aead.is_none() {
            return Ok(ciphertext.to_vec());
        }
        let iv = self.next_nonce()?;
        let out = self.aead.as_ref().expect("keyed").decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        );
        out.map_err(|_| {
            self.poisoned = true;
            NoiseError::DecryptFailed
        })
    }

    /// Transport frame encrypt: empty associated data, as `NoiseTransport` does.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.encrypt_with_ad(EMPTY_AD, plaintext)
    }

    /// Transport frame decrypt: empty associated data.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.decrypt_with_ad(EMPTY_AD, ciphertext)
    }
}

struct KeyPair {
    private: StaticSecret,
    public: [u8; 32],
}

impl KeyPair {
    fn from_private(bytes: [u8; 32]) -> Self {
        let private = StaticSecret::from(bytes);
        let public = PublicKey::from(&private).to_bytes();
        Self { private, public }
    }

    fn generate() -> Self {
        Self::from_private(rand::random::<[u8; 32]>())
    }
}

fn x25519_dh(private: &StaticSecret, public: &[u8]) -> Result<[u8; 32], NoiseError> {
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| NoiseError::InvalidPublicKeyLength)?;
    for low in &X25519_LOW_ORDER_POINTS {
        if bool::from(public.ct_eq(low)) {
            return Err(NoiseError::LowOrderPoint);
        }
    }
    let shared = private.diffie_hellman(&PublicKey::from(public)).to_bytes();
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(NoiseError::AllZeroDh);
    }
    Ok(shared)
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    cipher: CipherState,
}

impl SymmetricState {
    /// Protocol name zero-padded to 32 bytes, then an empty prologue.
    fn initialize() -> Self {
        let mut h = [0u8; 32];
        h[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
        let mut s = Self {
            ck: h,
            h,
            cipher: CipherState::unkeyed(),
        };
        s.mix_hash(&[]);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8; 32]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cipher = CipherState::keyed(&k);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let h = self.h;
        let ct = self.cipher.encrypt_with_ad(&h, plaintext)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let h = self.h;
        let pt = self.cipher.decrypt_with_ad(&h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&mut self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        self.ck = [0; 32];
        self.h = [0; 32];
        (CipherState::keyed(&k1), CipherState::keyed(&k2))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Initialized,
    Msg1Sent,
    Msg2Read,
    Msg3Sent,
    Split,
    Dead,
}

fn require_phase(actual: Phase, expected: Phase, method: &'static str) -> Result<(), NoiseError> {
    if actual == Phase::Dead {
        Err(NoiseError::Dead { method })
    } else if actual != expected {
        Err(NoiseError::WrongPhase { method })
    } else {
        Ok(())
    }
}

/// Noise XX initiator (the Muse gadget side).
pub struct NoiseXxInitiator {
    ss: SymmetricState,
    e: KeyPair,
    s: Option<KeyPair>,
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
    phase: Phase,
}

impl Default for NoiseXxInitiator {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseXxInitiator {
    /// Fresh handshake with a random ephemeral key (the static key is
    /// generated at message 3, as in the SDK).
    pub fn new() -> Self {
        Self::build(KeyPair::generate(), None)
    }

    /// Test-only: explicit ephemeral and static private keys.
    #[doc(hidden)]
    pub fn with_keys_for_test(e_private: [u8; 32], s_private: [u8; 32]) -> Self {
        Self::build(
            KeyPair::from_private(e_private),
            Some(KeyPair::from_private(s_private)),
        )
    }

    fn build(e: KeyPair, s: Option<KeyPair>) -> Self {
        Self {
            ss: SymmetricState::initialize(),
            e,
            s,
            re: None,
            rs: None,
            phase: Phase::Initialized,
        }
    }

    fn die<T>(&mut self, r: Result<T, NoiseError>) -> Result<T, NoiseError> {
        if r.is_err() {
            self.phase = Phase::Dead;
        }
        r
    }

    /// `-> e`: returns the 32-byte ephemeral public key.
    pub fn write_message1(&mut self) -> Result<Vec<u8>, NoiseError> {
        require_phase(self.phase, Phase::Initialized, "write_message1")?;
        let e_pub = self.e.public;
        self.ss.mix_hash(&e_pub);
        let r = self.ss.encrypt_and_hash(&[]);
        self.die(r)?;
        self.phase = Phase::Msg1Sent;
        Ok(e_pub.to_vec())
    }

    /// `<- e, ee, s, es`: returns the responder's (decrypted) payload.
    pub fn read_message2(&mut self, msg: &[u8]) -> Result<Vec<u8>, NoiseError> {
        require_phase(self.phase, Phase::Msg1Sent, "read_message2")?;
        if msg.len() < MIN_MSG2_LEN {
            self.phase = Phase::Dead;
            return Err(NoiseError::MessageTooShort {
                which: 2,
                got: msg.len(),
                min: MIN_MSG2_LEN,
            });
        }
        let r = self.read_message2_inner(msg);
        let payload = self.die(r)?;
        self.phase = Phase::Msg2Read;
        Ok(payload)
    }

    fn read_message2_inner(&mut self, msg: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let re: [u8; 32] = msg[..DH_KEY_LEN].try_into().expect("length checked");
        self.re = Some(re);
        self.ss.mix_hash(&re);
        let ee = x25519_dh(&self.e.private, &re)?;
        self.ss.mix_key(&ee);
        let end = DH_KEY_LEN + DH_KEY_LEN + AEAD_TAG_LEN;
        let rs_bytes = self.ss.decrypt_and_hash(&msg[DH_KEY_LEN..end])?;
        let rs: [u8; 32] = rs_bytes
            .as_slice()
            .try_into()
            .map_err(|_| NoiseError::InvalidPublicKeyLength)?;
        self.rs = Some(rs);
        let es = x25519_dh(&self.e.private, &rs)?;
        self.ss.mix_key(&es);
        self.ss.decrypt_and_hash(&msg[end..])
    }

    /// `-> s, se`: returns message 3 (empty payload).
    pub fn write_message3(&mut self) -> Result<Vec<u8>, NoiseError> {
        require_phase(self.phase, Phase::Msg2Read, "write_message3")?;
        let r = self.write_message3_inner();
        let out = self.die(r)?;
        self.phase = Phase::Msg3Sent;
        Ok(out)
    }

    fn write_message3_inner(&mut self) -> Result<Vec<u8>, NoiseError> {
        let s = self.s.get_or_insert_with(KeyPair::generate);
        let (s_pub, s_priv) = (s.public, &s.private);
        let enc_s = self.ss.encrypt_and_hash(&s_pub)?;
        let re = self.re.expect("set in read_message2");
        let se = x25519_dh(s_priv, &re)?;
        self.ss.mix_key(&se);
        let enc_payload = self.ss.encrypt_and_hash(&[])?;
        Ok([enc_s, enc_payload].concat())
    }

    /// Returns `(send, recv)` for the initiator. Valid once, after message 3.
    pub fn split(&mut self) -> Result<(CipherState, CipherState), NoiseError> {
        require_phase(self.phase, Phase::Msg3Sent, "split")?;
        self.phase = Phase::Split;
        let out = self.ss.split();
        self.s = None;
        self.re = None;
        self.rs = None;
        Ok(out)
    }

    /// Abandon the handshake.
    pub fn destroy(&mut self) {
        self.s = None;
        self.re = None;
        self.rs = None;
        self.phase = Phase::Dead;
    }

    pub fn remote_static_public_key(&self) -> Option<[u8; 32]> {
        self.rs
    }

    /// Handshake hash (all zeros once split, as in the SDK).
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.ss.h
    }
}

/// Noise XX responder. The SDK has it for tests; here it backs fake-VM tests.
pub struct NoiseXxResponder {
    ss: SymmetricState,
    e: KeyPair,
    s: KeyPair,
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
    payload: Vec<u8>,
    phase: Phase,
}

impl NoiseXxResponder {
    /// Fresh handshake with random ephemeral and static keys; `payload` is
    /// sent (encrypted) in message 2.
    pub fn new(payload: &[u8]) -> Self {
        Self::build(KeyPair::generate(), KeyPair::generate(), payload)
    }

    /// Test-only: explicit ephemeral and static private keys.
    #[doc(hidden)]
    pub fn with_keys_for_test(e_private: [u8; 32], s_private: [u8; 32], payload: &[u8]) -> Self {
        Self::build(
            KeyPair::from_private(e_private),
            KeyPair::from_private(s_private),
            payload,
        )
    }

    fn build(e: KeyPair, s: KeyPair, payload: &[u8]) -> Self {
        Self {
            ss: SymmetricState::initialize(),
            e,
            s,
            re: None,
            rs: None,
            payload: payload.to_vec(),
            phase: Phase::Initialized,
        }
    }

    /// Reads message 1 and returns message 2.
    pub fn read_message1_and_write_message2(&mut self, msg1: &[u8]) -> Result<Vec<u8>, NoiseError> {
        require_phase(
            self.phase,
            Phase::Initialized,
            "read_message1_and_write_message2",
        )?;
        if msg1.len() < DH_KEY_LEN {
            self.phase = Phase::Dead;
            return Err(NoiseError::MessageTooShort {
                which: 1,
                got: msg1.len(),
                min: DH_KEY_LEN,
            });
        }
        match self.msg1_inner(msg1) {
            Ok(out) => {
                self.phase = Phase::Msg2Read;
                Ok(out)
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    fn msg1_inner(&mut self, msg1: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let re: [u8; 32] = msg1[..DH_KEY_LEN].try_into().expect("length checked");
        self.re = Some(re);
        self.ss.mix_hash(&re);
        self.ss.decrypt_and_hash(&msg1[DH_KEY_LEN..])?;
        let e_pub = self.e.public;
        self.ss.mix_hash(&e_pub);
        let ee = x25519_dh(&self.e.private, &re)?;
        self.ss.mix_key(&ee);
        let enc_s = self.ss.encrypt_and_hash(&self.s.public)?;
        let es = x25519_dh(&self.s.private, &re)?;
        self.ss.mix_key(&es);
        let payload = std::mem::take(&mut self.payload);
        let enc_payload = self.ss.encrypt_and_hash(&payload)?;
        self.payload = payload;
        Ok([e_pub.to_vec(), enc_s, enc_payload].concat())
    }

    /// Reads message 3 (the initiator's static key and payload).
    pub fn read_message3(&mut self, msg3: &[u8]) -> Result<(), NoiseError> {
        require_phase(self.phase, Phase::Msg2Read, "read_message3")?;
        if msg3.len() < MIN_MSG3_LEN {
            self.phase = Phase::Dead;
            return Err(NoiseError::MessageTooShort {
                which: 3,
                got: msg3.len(),
                min: MIN_MSG3_LEN,
            });
        }
        match self.msg3_inner(msg3) {
            Ok(()) => {
                self.phase = Phase::Msg3Sent;
                Ok(())
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    fn msg3_inner(&mut self, msg3: &[u8]) -> Result<(), NoiseError> {
        let end = DH_KEY_LEN + AEAD_TAG_LEN;
        let rs_bytes = self.ss.decrypt_and_hash(&msg3[..end])?;
        let rs: [u8; 32] = rs_bytes
            .as_slice()
            .try_into()
            .map_err(|_| NoiseError::InvalidPublicKeyLength)?;
        self.rs = Some(rs);
        let se = x25519_dh(&self.e.private, &rs)?;
        self.ss.mix_key(&se);
        self.ss.decrypt_and_hash(&msg3[end..])?;
        Ok(())
    }

    /// Returns `(send, recv)` for the responder (swapped relative to the
    /// raw split, so the initiator's send matches this side's recv).
    pub fn split(&mut self) -> Result<(CipherState, CipherState), NoiseError> {
        require_phase(self.phase, Phase::Msg3Sent, "split")?;
        self.phase = Phase::Split;
        let (c1, c2) = self.ss.split();
        self.re = None;
        Ok((c2, c1))
    }

    pub fn remote_static_public_key(&self) -> Option<[u8; 32]> {
        self.rs
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.ss.h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn key(v: &Value) -> [u8; 32] {
        unhex(v.as_str().unwrap()).try_into().unwrap()
    }

    fn pattern(n: usize, salt: u64) -> Vec<u8> {
        (0..n)
            .map(|i| ((i as u64 * 7 + 3 + salt) & 0xFF) as u8)
            .collect()
    }

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/muse/noise_v1.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(v["sdk_commit"], crate::muse::MUSE_SDK_COMMIT);
        v
    }

    fn check_record(rec: &Value, ct: &[u8]) {
        assert_eq!(ct.len() as u64, rec["ciphertext_len"].as_u64().unwrap());
        assert_eq!(
            hex(&sha2::Sha256::digest(ct)),
            rec["ciphertext_sha256"].as_str().unwrap()
        );
        if let Some(full) = rec.get("ciphertext") {
            assert_eq!(hex(ct), full.as_str().unwrap());
        }
    }

    fn initiator(h: &Value) -> NoiseXxInitiator {
        NoiseXxInitiator::with_keys_for_test(key(&h["init_e_priv"]), key(&h["init_s_priv"]))
    }

    fn responder(h: &Value) -> NoiseXxResponder {
        NoiseXxResponder::with_keys_for_test(
            key(&h["resp_e_priv"]),
            key(&h["resp_s_priv"]),
            &unhex(h["responder_payload"].as_str().unwrap()),
        )
    }

    #[test]
    fn golden_handshakes_and_transport() {
        let v = vectors();
        let hs_list = v["handshakes"].as_array().unwrap();
        assert!(hs_list.len() >= 4);
        for h in hs_list {
            let msg1 = unhex(h["msg1"].as_str().unwrap());
            let msg2 = unhex(h["msg2"].as_str().unwrap());
            let msg3 = unhex(h["msg3"].as_str().unwrap());
            let payload = unhex(h["responder_payload"].as_str().unwrap());

            // Rust initiator against the Python responder's recorded msg2.
            let mut ini = initiator(h);
            assert_eq!(ini.write_message1().unwrap(), msg1);
            assert_eq!(ini.read_message2(&msg2).unwrap(), payload);
            assert_eq!(ini.write_message3().unwrap(), msg3);
            assert_eq!(hex(&ini.handshake_hash()), h["handshake_hash"]);
            assert_eq!(
                ini.remote_static_public_key().unwrap(),
                key(&h["resp_s_pub"])
            );
            let (mut isend, mut irecv) = ini.split().unwrap();

            // Rust responder reproduces msg2 and accepts msg3.
            let mut res = responder(h);
            assert_eq!(res.read_message1_and_write_message2(&msg1).unwrap(), msg2);
            res.read_message3(&msg3).unwrap();
            assert_eq!(hex(&res.handshake_hash()), h["handshake_hash"]);
            assert_eq!(
                res.remote_static_public_key().unwrap(),
                key(&h["init_s_pub"])
            );
            let (mut rsend, mut rrecv) = res.split().unwrap();

            for rec in h["initiator_to_responder"].as_array().unwrap() {
                let n = rec["plaintext_len"].as_u64().unwrap() as usize;
                let pt = pattern(n, rec["plaintext_salt"].as_u64().unwrap());
                let ct = isend.encrypt(&pt).unwrap();
                check_record(rec, &ct);
                assert_eq!(rrecv.decrypt(&ct).unwrap(), pt);
            }
            for rec in h["responder_to_initiator"].as_array().unwrap() {
                let n = rec["plaintext_len"].as_u64().unwrap() as usize;
                let pt = pattern(n, rec["plaintext_salt"].as_u64().unwrap());
                let ct = rsend.encrypt(&pt).unwrap();
                check_record(rec, &ct);
                assert_eq!(irecv.decrypt(&ct).unwrap(), pt);
            }
        }
    }

    #[test]
    fn python_ciphertexts_decrypt() {
        // Small recorded ciphertexts (from the SDK) decrypt in both directions.
        let v = vectors();
        for h in v["handshakes"].as_array().unwrap() {
            let mut ini = initiator(h);
            let mut res = responder(h);
            let m1 = ini.write_message1().unwrap();
            let m2 = res.read_message1_and_write_message2(&m1).unwrap();
            ini.read_message2(&m2).unwrap();
            res.read_message3(&ini.write_message3().unwrap()).unwrap();
            let (_, mut irecv) = ini.split().unwrap();
            let (_, mut rrecv) = res.split().unwrap();
            for (recs, side) in [
                (&h["initiator_to_responder"], &mut rrecv),
                (&h["responder_to_initiator"], &mut irecv),
            ] {
                for rec in recs.as_array().unwrap() {
                    let n = rec["plaintext_len"].as_u64().unwrap() as usize;
                    if let Some(ct) = rec.get("ciphertext") {
                        let pt = side.decrypt(&unhex(ct.as_str().unwrap())).unwrap();
                        assert_eq!(pt, pattern(n, rec["plaintext_salt"].as_u64().unwrap()));
                    } else {
                        // Keep the counter in step for large records.
                        side.set_nonce_for_test(side.nonce() + 1);
                    }
                }
            }
        }
    }

    fn kind(e: &NoiseError) -> &'static str {
        match e {
            NoiseError::MessageTooShort { .. } => "short_message",
            NoiseError::LowOrderPoint => "low_order",
            NoiseError::AllZeroDh => "all_zero_dh",
            NoiseError::DecryptFailed => "decrypt_failed",
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn golden_negative_cases() {
        let v = vectors();
        let negs = v["negatives"].as_array().unwrap();
        assert!(negs.len() >= 30);
        for n in negs {
            let h = v["handshakes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|h| h["id"] == n["handshake"])
                .unwrap();
            let input = unhex(n["input"].as_str().unwrap());
            let msg1 = unhex(h["msg1"].as_str().unwrap());
            let msg2 = unhex(h["msg2"].as_str().unwrap());
            let msg3 = unhex(h["msg3"].as_str().unwrap());
            let desc = n["description"].as_str().unwrap();
            let target = n["target"].as_str().unwrap();
            let err = match target {
                "initiator_read_message2" => {
                    let mut ini = initiator(h);
                    ini.write_message1().unwrap();
                    let e = ini.read_message2(&input).unwrap_err();
                    // A failed handshake stays dead.
                    assert!(matches!(ini.write_message3(), Err(NoiseError::Dead { .. })));
                    e
                }
                "responder_read_message1" => {
                    let mut res = responder(h);
                    res.read_message1_and_write_message2(&input).unwrap_err()
                }
                "responder_read_message3" => {
                    let mut res = responder(h);
                    res.read_message1_and_write_message2(&msg1).unwrap();
                    res.read_message3(&input).unwrap_err()
                }
                "transport_decrypt_first_initiator_to_responder" => {
                    let mut ini = initiator(h);
                    let mut res = responder(h);
                    ini.write_message1().unwrap();
                    ini.read_message2(&msg2).unwrap();
                    ini.write_message3().unwrap();
                    res.read_message1_and_write_message2(&msg1).unwrap();
                    res.read_message3(&msg3).unwrap();
                    let (_, mut rrecv) = res.split().unwrap();
                    let e = rrecv.decrypt(&input).unwrap_err();
                    assert!(rrecv.is_poisoned());
                    assert_eq!(rrecv.decrypt(&[0; 20]), Err(NoiseError::Poisoned));
                    e
                }
                other => panic!("unknown target {other}"),
            };
            assert_eq!(kind(&err), n["expect_kind"], "{desc}");
        }
    }

    #[test]
    fn golden_nonce_cap() {
        let v = vectors();
        let c = &v["nonce_cap"];
        assert_eq!(c["max_safe_nonce"].as_u64().unwrap(), MAX_SAFE_NONCE);
        let mut cs = CipherState::from_key_for_test(&key(&c["key"]));
        cs.set_nonce_for_test(c["nonce_before_last_ok"].as_u64().unwrap());
        let ct = cs
            .encrypt(&unhex(c["plaintext"].as_str().unwrap()))
            .unwrap();
        assert_eq!(hex(&ct), c["last_ok_ciphertext"]);
        assert_eq!(cs.encrypt(b"x"), Err(NoiseError::NonceExhausted));
        assert!(cs.is_poisoned());
    }

    #[test]
    fn random_round_trip() {
        for _ in 0..8 {
            let mut ini = NoiseXxInitiator::new();
            let mut res = NoiseXxResponder::new(b"hi");
            let m1 = ini.write_message1().unwrap();
            let m2 = res.read_message1_and_write_message2(&m1).unwrap();
            assert_eq!(ini.read_message2(&m2).unwrap(), b"hi");
            let m3 = ini.write_message3().unwrap();
            assert_eq!(m1.len(), 32);
            assert_eq!(m3.len(), MIN_MSG3_LEN);
            res.read_message3(&m3).unwrap();
            assert_eq!(ini.handshake_hash(), res.handshake_hash());
            let (mut is, mut ir) = ini.split().unwrap();
            let (mut rs, mut rr) = res.split().unwrap();
            assert_eq!(rr.decrypt(&is.encrypt(b"ping").unwrap()).unwrap(), b"ping");
            assert_eq!(ir.decrypt(&rs.encrypt(b"").unwrap()).unwrap(), b"");
            // Wrong-direction use fails.
            let ct = is.encrypt(b"x").unwrap();
            assert!(ir.decrypt(&ct).is_err());
        }
    }

    #[test]
    fn fresh_static_keys_per_handshake() {
        let run = || {
            let mut ini = NoiseXxInitiator::new();
            let mut res = NoiseXxResponder::new(b"");
            let m1 = ini.write_message1().unwrap();
            let m2 = res.read_message1_and_write_message2(&m1).unwrap();
            ini.read_message2(&m2).unwrap();
            res.read_message3(&ini.write_message3().unwrap()).unwrap();
            res.remote_static_public_key().unwrap()
        };
        assert_ne!(run(), run());
    }

    #[test]
    fn phase_errors() {
        let mut ini = NoiseXxInitiator::new();
        assert!(matches!(
            ini.write_message3(),
            Err(NoiseError::WrongPhase { .. })
        ));
        ini.write_message1().unwrap();
        assert!(matches!(
            ini.write_message1(),
            Err(NoiseError::WrongPhase { .. })
        ));
        ini.destroy();
        assert!(matches!(ini.split(), Err(NoiseError::Dead { .. })));
    }

    #[test]
    fn nonce_cap_poisons() {
        let mut cs = CipherState::from_key_for_test(&[7; 32]);
        cs.set_nonce_for_test(MAX_SAFE_NONCE - 2);
        cs.encrypt(b"a").unwrap();
        cs.encrypt(b"b").unwrap();
        assert_eq!(cs.nonce(), MAX_SAFE_NONCE);
        assert_eq!(cs.encrypt(b"c"), Err(NoiseError::NonceExhausted));
        assert_eq!(cs.encrypt(b"d"), Err(NoiseError::Poisoned));
        assert_eq!(cs.decrypt(&[0; 32]), Err(NoiseError::Poisoned));

        let mut cs = CipherState::from_key_for_test(&[7; 32]);
        cs.set_nonce_for_test(MAX_SAFE_NONCE);
        assert_eq!(cs.decrypt(&[0; 32]), Err(NoiseError::NonceExhausted));
        assert!(cs.is_poisoned());
    }

    #[test]
    fn nonce_layout_is_big_endian_after_four_zero_bytes() {
        // Same key and counter 1 must equal a manual AES-GCM with that IV.
        let key = [9u8; 32];
        let mut cs = CipherState::from_key_for_test(&key);
        cs.encrypt(b"first").unwrap();
        let ct = cs.encrypt(b"second").unwrap();
        let mut iv = [0u8; 12];
        iv[11] = 1;
        let aead = Aes256Gcm::new_from_slice(&key).unwrap();
        assert_eq!(
            aead.encrypt(Nonce::from_slice(&iv), &b"second"[..])
                .unwrap(),
            ct
        );
    }

    #[test]
    fn low_order_points_rejected_everywhere() {
        let secret = StaticSecret::from([5u8; 32]);
        for p in &X25519_LOW_ORDER_POINTS {
            assert_eq!(x25519_dh(&secret, p), Err(NoiseError::LowOrderPoint));
        }
        assert_eq!(
            x25519_dh(&secret, &[1; 31]),
            Err(NoiseError::InvalidPublicKeyLength)
        );
        // Initiator side: msg2 with a low-order ephemeral.
        for p in &X25519_LOW_ORDER_POINTS {
            let mut ini = NoiseXxInitiator::new();
            ini.write_message1().unwrap();
            let mut msg2 = vec![0u8; MIN_MSG2_LEN];
            msg2[..32].copy_from_slice(p);
            assert_eq!(ini.read_message2(&msg2), Err(NoiseError::LowOrderPoint));
            // Responder side: msg1 with a low-order ephemeral.
            let mut res = NoiseXxResponder::new(b"");
            assert_eq!(
                res.read_message1_and_write_message2(p),
                Err(NoiseError::LowOrderPoint)
            );
        }
    }

    #[test]
    fn short_messages_rejected() {
        let mut ini = NoiseXxInitiator::new();
        ini.write_message1().unwrap();
        assert_eq!(
            ini.read_message2(&[0; MIN_MSG2_LEN - 1]),
            Err(NoiseError::MessageTooShort {
                which: 2,
                got: MIN_MSG2_LEN - 1,
                min: MIN_MSG2_LEN
            })
        );
        let mut res = NoiseXxResponder::new(b"");
        let m1 = NoiseXxInitiator::new().write_message1().unwrap();
        res.read_message1_and_write_message2(&m1).unwrap();
        assert!(matches!(
            res.read_message3(&[0; MIN_MSG3_LEN - 1]),
            Err(NoiseError::MessageTooShort { which: 3, .. })
        ));
        assert!(matches!(
            NoiseXxResponder::new(b"").read_message1_and_write_message2(&[0; 31]),
            Err(NoiseError::MessageTooShort { which: 1, .. })
        ));
    }
}
