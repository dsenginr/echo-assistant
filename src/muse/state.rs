// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/identity.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! The Muse state store: device identity, the pairing record and dotdot's own
//! chat id, all under one directory (`/var/lib/dotdot/muse` by default).
//!
//! Ports `identity.py` and the parts of `config.py` a device needs
//! (`config.py` is the other SDK source: `load_json`, `save_json`,
//! `pairing_problem`, `owner_lock`, `forget_owner`, the SDK token checks).
//!
//! Layout and permissions: the directory is created `0700`; every file is
//! written `0600` through a temp file in the same directory (fsync, rename,
//! fsync of the directory), so a crash leaves the old file or the new one,
//! never a partial one.
//!
//! * `identity.json`: a random locally administered MAC, made once and kept
//!   across unpairing. Everything else about the device's name derives from it.
//! * `pairing.json`: the device tokens and servers, with the SDK's exact field
//!   names, so a pairing made by Meta's own `musegadget pair` can be copied in.
//! * `dot.json`: new to dotdot; the dedicated Muse chat id.
//! * `.owner.lock`: the advisory lock ordering writers of `pairing.json`.
//!
//! Adaptations from the SDK, deliberately: the state directory carries no
//! "owned" marker and unpairing never sweeps unknown files (dotdot owns its
//! directory and only ever deletes the files named here); the temp file name is
//! unique per write instead of a fixed `.tmp` (two writers can't truncate each
//! other's temp file).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::api::TOKEN_REFRESH_AGE;

/// Default state directory on the Dot.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/dotdot/muse";
pub const IDENTITY_FILE: &str = "identity.json";
pub const PAIRING_FILE: &str = "pairing.json";
pub const DOT_FILE: &str = "dot.json";
pub const OWNER_LOCK_FILE: &str = ".owner.lock";

pub const NODE_ID_PREFIX: &str = "gadget-";
pub const BLE_NAME_PREFIX: &str = "MuseGadget";

/// `config.NO_NODE_ID`.
pub const NO_NODE_ID: &str = "Saved pairing has no node id (it was made by an earlier version).";
const NO_TOKENS: &str = "Saved pairing lacks device tokens.";
const BAD_TIMESTAMP: &str = "Saved pairing has an invalid token timestamp.";

/// State store failure. Messages carry paths and OS errors, never file
/// contents (and so never tokens).
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: io::Error,
    },
    #[error("could not encode {0}")]
    Encode(&'static str),
}

fn io_err(what: impl Into<String>) -> impl FnOnce(io::Error) -> StateError {
    let what = what.into();
    move |source| StateError::Io { what, source }
}

type Result<T> = std::result::Result<T, StateError>;

// ---------------------------------------------------------------------------
// Validation helpers (config.py, identity.py)
// ---------------------------------------------------------------------------

/// A node id as a pairing stores it (`NODE_ID_RE = [a-z]+-[0-9a-f]{6}`, whole
/// string).
pub fn node_id_valid(id: &str) -> bool {
    match id.split_once('-') {
        Some((prefix, suffix)) => {
            !prefix.is_empty()
                && prefix.bytes().all(|b| b.is_ascii_lowercase())
                && suffix.len() == 6
                && suffix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }
        None => false,
    }
}

/// `[0-9a-f]{2}(:[0-9a-f]{2}){5}`, whole string.
pub fn mac_valid(mac: &str) -> bool {
    let b = mac.as_bytes();
    b.len() == 17
        && b.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b':'
            } else {
                matches!(c, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}

/// A locally administered unicast MAC from six random bytes: bit 0 of the first
/// octet cleared (unicast), bit 1 set (locally administered).
pub fn mac_from_bytes(mut octets: [u8; 6]) -> String {
    octets[0] = (octets[0] & 0xFC) | 0x02;
    octets
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A fresh random MAC.
pub fn generate_mac() -> String {
    mac_from_bytes(rand::random::<[u8; 6]>())
}

/// Check an SDK token the way `config.sdk_token` does: `mgst_` plus 43
/// canonical base64url characters (the last one carries only 4 bits). Resolve
/// the value itself with `config::resolve_secret`; this only validates it.
pub fn sdk_token_valid(token: &str) -> bool {
    // config.sdk_token strips surrounding whitespace first (a .env line, a file).
    let token = token.trim();
    let Some(body) = token.strip_prefix("mgst_") else {
        return false;
    };
    let b = body.as_bytes();
    b.len() == 43
        && b[..42]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        && b"AEIMQUYcgkosw048".contains(&b[42])
}

/// The part of an SDK token gadgets.muse.ai shows (its first 12 characters), or
/// `"none"`. Kept in the root-only pairing file to tell which token pairing
/// used; never printed or logged.
pub fn sdk_token_hint(token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => t.chars().take(12).collect(),
        _ => "none".to_string(),
    }
}

/// What output may show of an SDK token: `none`, or its length and a SHA-256
/// prefix (`48 chars, sha256 1a2b3c4d`), never any of its characters.
pub fn sdk_token_fingerprint(token: Option<&str>) -> String {
    match token {
        Some(t) if !t.is_empty() => {
            let digest = Sha256::digest(t.as_bytes());
            let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
            format!("{} chars, sha256 {hex}", t.chars().count())
        }
        _ => "none".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Pairing record
// ---------------------------------------------------------------------------

/// A saved pairing: `pairing.json` with the SDK's field names.
///
/// Fields the SDK writes (`pair.py` `_verify_and_save`): `access_token`,
/// `refresh_token`, `token_type` (`"device"`), `username`, `api_url`,
/// `api_url_v2`, `noise_host`, `access_token_saved_at`, `sdk_token_hint`,
/// `node_id`, and `preferred_vm_id` when setup named one. Anything else in the
/// file is kept in [`Pairing::extra`] and written back unchanged, as the SDK's
/// `{**pairing, ...}` merge does.
///
/// Reading is as tolerant as the SDK's: a field of the wrong type reads as
/// absent (a token that isn't text is "lacks device tokens", a host that isn't
/// text is the default), and [`Pairing::problem`] says whether the record is
/// usable. `Debug` redacts every credential.
#[derive(Clone, PartialEq, Default)]
pub struct Pairing {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: Option<String>,
    pub username: Option<String>,
    pub api_url: Option<String>,
    pub api_url_v2: Option<String>,
    pub noise_host: Option<String>,
    /// Seconds since the Unix epoch, as the SDK stores it (an integer; a float
    /// is read too). `None`: an older record, refreshed on first use. Anything
    /// else (a string, a bool, a negative number) is kept as read so that
    /// [`Pairing::problem`] can report it.
    pub access_token_saved_at: Option<Value>,
    pub sdk_token_hint: Option<String>,
    pub node_id: Option<String>,
    pub preferred_vm_id: Option<String>,
    /// Fields this code doesn't know, preserved verbatim.
    pub extra: Map<String, Value>,
}

const KNOWN_FIELDS: [&str; 11] = [
    "access_token",
    "refresh_token",
    "token_type",
    "username",
    "api_url",
    "api_url_v2",
    "noise_host",
    "access_token_saved_at",
    "sdk_token_hint",
    "node_id",
    "preferred_vm_id",
];

impl Pairing {
    /// A new device pairing, as `_verify_and_save` builds one: `token_type`
    /// `"device"`, saved now. Hosts are left to the caller.
    pub fn new(
        access_token: impl Into<String>,
        refresh_token: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Self {
        Pairing {
            access_token: access_token.into(),
            refresh_token: refresh_token.into(),
            token_type: Some("device".to_string()),
            node_id: Some(node_id.into()),
            access_token_saved_at: Some(Value::from(unix_now())),
            ..Pairing::default()
        }
    }

    /// Read a record from a JSON object, tolerantly.
    pub fn from_map(mut map: Map<String, Value>) -> Self {
        let mut text = |key: &str| match map.remove(key) {
            Some(Value::String(s)) => Some(s),
            _ => None,
        };
        let access_token = text("access_token").unwrap_or_default();
        let refresh_token = text("refresh_token").unwrap_or_default();
        let token_type = text("token_type");
        let username = text("username");
        let api_url = text("api_url");
        let api_url_v2 = text("api_url_v2");
        let noise_host = text("noise_host");
        let sdk_token_hint = text("sdk_token_hint");
        let node_id = text("node_id");
        let preferred_vm_id = text("preferred_vm_id");
        // A wrong-typed text field was dropped above; put non-text values of
        // the known keys back nowhere (they read as absent), but keep the
        // timestamp as read.
        let saved_at = map.remove("access_token_saved_at");
        for key in KNOWN_FIELDS {
            map.remove(key);
        }
        Pairing {
            access_token,
            refresh_token,
            token_type,
            username,
            api_url,
            api_url_v2,
            noise_host,
            access_token_saved_at: saved_at,
            sdk_token_hint,
            node_id,
            preferred_vm_id,
            extra: map,
        }
    }

    /// The record as a JSON object, ready to write.
    pub fn to_map(&self) -> Map<String, Value> {
        let mut map = self.extra.clone();
        map.insert("access_token".into(), self.access_token.clone().into());
        map.insert("refresh_token".into(), self.refresh_token.clone().into());
        let mut put = |key: &str, value: &Option<String>| {
            if let Some(v) = value {
                map.insert(key.into(), v.clone().into());
            }
        };
        put("token_type", &self.token_type);
        put("username", &self.username);
        put("api_url", &self.api_url);
        put("api_url_v2", &self.api_url_v2);
        put("noise_host", &self.noise_host);
        put("sdk_token_hint", &self.sdk_token_hint);
        put("node_id", &self.node_id);
        put("preferred_vm_id", &self.preferred_vm_id);
        if let Some(v) = &self.access_token_saved_at {
            map.insert("access_token_saved_at".into(), v.clone());
        }
        map
    }

    /// `config.pairing_problem`: why this record can't be used, without
    /// including any credential value.
    pub fn problem(&self) -> Option<&'static str> {
        if self.access_token.trim().is_empty() || self.refresh_token.trim().is_empty() {
            return Some(NO_TOKENS);
        }
        // Older records omit the timestamp and are refreshed on first use.
        if self.saved_at_secs().is_none() {
            return Some(BAD_TIMESTAMP);
        }
        match &self.node_id {
            Some(id) if node_id_valid(id) => None,
            _ => Some(NO_NODE_ID),
        }
    }

    /// The token timestamp: 0 when absent, `None` when present but not a
    /// non-negative finite number.
    fn saved_at_secs(&self) -> Option<f64> {
        match &self.access_token_saved_at {
            None => Some(0.0),
            Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite() && *f >= 0.0),
            Some(_) => None,
        }
    }

    /// Whether the device token is due for rotation at `now`: unless it was
    /// saved within [`TOKEN_REFRESH_AGE`] (a record without a usable timestamp
    /// is always due).
    pub fn token_refresh_due(&self, now: SystemTime) -> bool {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let saved = self.saved_at_secs().unwrap_or(0.0);
        saved <= now - TOKEN_REFRESH_AGE.as_secs_f64()
    }

    /// The VM the Muse app was on during setup, if setup named one.
    pub fn preferred_vm_id(&self) -> Option<&str> {
        self.preferred_vm_id.as_deref().filter(|s| !s.is_empty())
    }

    /// The saved `api_url_v2` as text, `""` for none (the default).
    pub fn api_url_v2(&self) -> &str {
        self.api_url_v2.as_deref().unwrap_or("")
    }

    /// The saved `noise_host` as text, `""` for none (the default).
    pub fn noise_host(&self) -> &str {
        self.noise_host.as_deref().unwrap_or("")
    }
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |s: &Option<String>| s.as_ref().map(|_| "<redacted>");
        f.debug_struct("Pairing")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("username", &shown(&self.username))
            .field("api_url", &self.api_url)
            .field("api_url_v2", &self.api_url_v2)
            .field("noise_host", &self.noise_host)
            .field("access_token_saved_at", &self.access_token_saved_at)
            .field("sdk_token_hint", &shown(&self.sdk_token_hint))
            .field("node_id", &self.node_id)
            .field("preferred_vm_id", &self.preferred_vm_id)
            .field("extra_keys", &self.extra.keys().collect::<Vec<_>>())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

/// The device's stable identity.
///
/// The MAC is random and locally administered, made once and kept across
/// upgrades and unpairing; it is not read from a network interface. The node
/// id and the BLE name end in the same six hex digits, as the Muse apps expect.
///
/// A new pairing offers [`Identity::setup_node_id`] and stores it with the
/// tokens, which are issued for it; the stored id is the one in use until the
/// device is paired again ([`Identity::for_pairing`]). A stored id is never
/// renamed. A pairing made before ids were stored names none and isn't used
/// ([`Pairing::problem`]).
#[derive(Clone, Debug)]
pub struct Identity {
    mac: String,
    /// The node id of the pairing this identity was loaded with.
    paired: Option<String>,
}

/// The same device: equality is the MAC alone, as in the SDK.
impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.mac == other.mac
    }
}
impl Eq for Identity {}

impl Identity {
    /// An identity for `mac`, not paired. Does not validate; use
    /// [`Identity::load_or_create`] for stored ones.
    pub fn new(mac: impl Into<String>) -> Self {
        Identity {
            mac: mac.into(),
            paired: None,
        }
    }

    pub fn mac(&self) -> &str {
        &self.mac
    }

    /// The last six hex digits of the MAC.
    pub fn suffix(&self) -> String {
        let hex: String = self.mac.chars().filter(|c| *c != ':').collect();
        hex[hex.len().saturating_sub(6)..].to_string()
    }

    /// The id Muse knows the device by: its pairing's, else a new pairing's.
    pub fn node_id(&self) -> String {
        self.paired.clone().unwrap_or_else(|| self.setup_node_id())
    }

    /// The node id a new pairing offers and stores.
    pub fn setup_node_id(&self) -> String {
        format!("{NODE_ID_PREFIX}{}", self.suffix())
    }

    /// The node id stored with `pairing`'s tokens, or `None` if it names none.
    pub fn paired_node_id(pairing: &Pairing) -> Option<String> {
        pairing.node_id.clone().filter(|id| node_id_valid(id))
    }

    /// This identity with `pairing`'s node id (none: not paired).
    pub fn for_pairing(&self, pairing: Option<&Pairing>) -> Identity {
        Identity {
            mac: self.mac.clone(),
            paired: pairing.and_then(Self::paired_node_id),
        }
    }

    /// `hatch-link:` plus the MAC: the id the pairing handshake reports.
    pub fn device_id(&self) -> String {
        format!("hatch-link:{}", self.mac)
    }

    /// `MuseGadget` plus the six digits in upper case, no separator: the apps
    /// compare the text after the prefix with the six hex digits that end the
    /// node id.
    pub fn ble_name(&self) -> String {
        format!("{BLE_NAME_PREFIX}{}", self.suffix().to_uppercase())
    }
}

// ---------------------------------------------------------------------------
// dot.json
// ---------------------------------------------------------------------------

/// dotdot's own state, in `dot.json`: new to dotdot, not from the SDK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotState {
    /// The dedicated Muse chat id: a UUID v4, made once and kept.
    pub chat_id: String,
}

impl DotState {
    fn from_map(map: &Map<String, Value>) -> Option<Self> {
        let id = map.get("chat_id")?.as_str()?;
        let parsed = uuid::Uuid::parse_str(id).ok()?;
        (parsed.get_version_num() == 4).then(|| DotState {
            chat_id: parsed.hyphenated().to_string(),
        })
    }

    fn to_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("chat_id".into(), self.chat_id.clone().into());
        map
    }
}

// ---------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------

/// What [`StateStore::rotate_tokens`] did.
#[derive(Clone, Debug, PartialEq)]
pub enum RotateOutcome {
    /// The new tokens were saved; here is the record as written.
    Rotated(Box<Pairing>),
    /// `pairing.json` is no longer what the rotation started from (paired
    /// again, or unpaired, meanwhile): nothing was written, and the caller
    /// should read the pairing there is now.
    PairingChanged,
}

/// The state directory and everything stored in it.
///
/// Methods block on file I/O and (for the locked ones) on the owner lock; call
/// them from `spawn_blocking` inside async code. They are cheap, but the lock
/// can wait on another process.
#[derive(Clone, Debug)]
pub struct StateStore {
    dir: PathBuf,
}

impl StateStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        StateStore { dir: dir.into() }
    }

    /// The store at [`DEFAULT_STATE_DIR`].
    pub fn at_default_dir() -> Self {
        Self::new(DEFAULT_STATE_DIR)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn make_dir(&self) -> Result<()> {
        if self.dir.is_dir() {
            return Ok(());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .map_err(io_err(format!("creating {}", self.dir.display())))
    }

    // -- JSON files ----------------------------------------------------------

    /// Read a JSON object. Missing, unreadable (other than permission denied),
    /// corrupt, undecodable and non-object files all read as `None`; a file
    /// that can't be read for lack of permission is an error, so a caller
    /// doesn't mint a new identity over one it merely can't read.
    pub fn load_json(&self, name: &str) -> Result<Option<Map<String, Value>>> {
        let path = self.dir.join(name);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(StateError::Io {
                    what: format!("reading {}", path.display()),
                    source: e,
                });
            }
            Err(_) => return Ok(None),
        };
        Ok(match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        })
    }

    /// Atomically write `data`, readable only by the owner (`0600`, in a
    /// `0700` directory made if missing).
    pub fn save_json(&self, name: &str, data: &Map<String, Value>) -> Result<()> {
        self.make_dir()?;
        let bytes =
            serde_json::to_vec_pretty(data).map_err(|_| StateError::Encode("state file"))?;
        write_atomic(&self.dir.join(name), &bytes, || Ok(()))
    }

    /// Remove a state file; a missing one is fine.
    pub fn delete_json(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.dir.join(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StateError::Io {
                what: format!("removing {name}"),
                source: e,
            }),
        }
    }

    // -- owner lock ----------------------------------------------------------

    /// Take the advisory owner lock (`flock`, exclusive), waiting for any other
    /// holder, in this process or another. Held while a pairing is saved or its
    /// owner forgotten, so one never runs inside the other. Released on drop.
    pub fn lock_owner(&self) -> Result<OwnerLock> {
        self.make_dir()?;
        let path = self.dir.join(OWNER_LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(io_err(format!("opening {}", path.display())))?;
        loop {
            // SAFETY: flock on a file descriptor this function owns.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(OwnerLock { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(StateError::Io {
                    what: "locking the state directory".into(),
                    source: err,
                });
            }
        }
    }

    // -- identity -------------------------------------------------------------

    /// The device's identity, with the node id of its current pairing, if any.
    /// Makes and saves a new MAC when none (or a corrupt one) is stored.
    pub fn identity(&self) -> Result<Identity> {
        self.identity_with(generate_mac)
    }

    /// [`StateStore::identity`] with the MAC source injected (tests).
    pub fn identity_with(&self, new_mac: impl FnOnce() -> String) -> Result<Identity> {
        let stored = |store: &Self| -> Result<Option<String>> {
            Ok(store
                .load_json(IDENTITY_FILE)?
                .and_then(|m| m.get("mac").and_then(Value::as_str).map(str::to_string))
                .filter(|mac| mac_valid(mac)))
        };
        let mac = match stored(self)? {
            Some(mac) => mac,
            None => {
                // Two processes starting together must agree on one MAC.
                let _lock = self.lock_owner()?;
                match stored(self)? {
                    Some(mac) => mac,
                    None => {
                        let mac = new_mac();
                        let mut map = Map::new();
                        map.insert("mac".into(), mac.clone().into());
                        self.save_json(IDENTITY_FILE, &map)?;
                        mac
                    }
                }
            }
        };
        let pairing = self.load_pairing()?;
        Ok(Identity::new(mac).for_pairing(pairing.as_ref()))
    }

    // -- pairing --------------------------------------------------------------

    /// The saved pairing, if `pairing.json` holds a JSON object. Whether it is
    /// usable is [`Pairing::problem`].
    pub fn load_pairing(&self) -> Result<Option<Pairing>> {
        Ok(self.load_json(PAIRING_FILE)?.map(Pairing::from_map))
    }

    /// Save a new pairing, first or over another, under the owner lock. When it
    /// belongs to a different account than the one it replaces, the old
    /// owner's `dot.json` goes with it.
    pub fn save_pairing(&self, pairing: &Pairing) -> Result<()> {
        let _lock = self.lock_owner()?;
        if let Some(old) = self.load_pairing()?
            && let (Some(a), Some(b)) = (&old.username, &pairing.username)
            && !a.is_empty()
            && !b.is_empty()
            && a != b
        {
            self.delete_json(DOT_FILE)?;
        }
        self.save_json(PAIRING_FILE, &pairing.to_map())
    }

    /// Replace the rotated token pair, but only if `pairing.json` is still
    /// exactly `expected` (what the rotation started from). `_maybe_refresh`'s
    /// "pairing changed while its token rotated" check, as a compare-and-swap
    /// under the owner lock: a concurrent re-pair is never clobbered.
    ///
    /// `now` stamps `access_token_saved_at`.
    pub fn rotate_tokens(
        &self,
        expected: &Pairing,
        access_token: &str,
        refresh_token: &str,
        now: SystemTime,
    ) -> Result<RotateOutcome> {
        let _lock = self.lock_owner()?;
        if self.load_pairing()?.as_ref() != Some(expected) {
            return Ok(RotateOutcome::PairingChanged);
        }
        let mut rotated = expected.clone();
        rotated.access_token = access_token.to_string();
        rotated.refresh_token = refresh_token.to_string();
        let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        rotated.access_token_saved_at = Some(Value::from(secs));
        self.save_json(PAIRING_FILE, &rotated.to_map())?;
        Ok(RotateOutcome::Rotated(Box::new(rotated)))
    }

    /// Unpair: delete `pairing.json`, keep `identity.json` (and `dot.json`; see
    /// [`StateStore::forget_owner_of`] for the account-change case).
    pub fn forget_pairing(&self) -> Result<()> {
        let _lock = self.lock_owner()?;
        self.delete_json(PAIRING_FILE)
    }

    /// The owner of `pairing` is gone (the server revoked it): their state goes
    /// (`pairing.json` last, so a cut-short run still reads as paired and the
    /// next one finishes it), unless the device was paired again while the
    /// session that heard it ran. Returns `false` in that case and leaves the
    /// new pairing alone. `identity.json` always stays.
    pub fn forget_owner_of(&self, pairing: &Pairing) -> Result<bool> {
        if !self.dir.is_dir() {
            return Ok(true);
        }
        let _lock = self.lock_owner()?;
        if self.load_pairing()?.as_ref() != Some(pairing) {
            return Ok(false);
        }
        self.delete_json(DOT_FILE)?;
        self.delete_json(PAIRING_FILE)?;
        Ok(true)
    }

    // -- dot.json -------------------------------------------------------------

    /// The saved dotdot state, if `dot.json` holds a valid one.
    pub fn load_dot_state(&self) -> Result<Option<DotState>> {
        Ok(self
            .load_json(DOT_FILE)?
            .and_then(|m| DotState::from_map(&m)))
    }

    /// The dedicated Muse chat id, made (a UUID v4) and saved on first use and
    /// kept after that. A corrupt `dot.json` is replaced.
    pub fn dot_state(&self) -> Result<DotState> {
        if let Some(state) = self.load_dot_state()? {
            return Ok(state);
        }
        let _lock = self.lock_owner()?;
        if let Some(state) = self.load_dot_state()? {
            return Ok(state);
        }
        let state = DotState {
            chat_id: uuid::Uuid::new_v4().hyphenated().to_string(),
        };
        self.save_json(DOT_FILE, &state.to_map())?;
        Ok(state)
    }
}

/// The exclusive owner lock. Dropping it closes the file and releases the lock.
#[derive(Debug)]
pub struct OwnerLock {
    _file: File,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Write `bytes` to `path` through a uniquely named temp file in the same
/// directory (`0600`, fsync), rename it into place and fsync the directory.
/// `before_rename` runs after the temp file is durable and before it replaces
/// anything (tests make it fail). On any failure the temp file is removed and
/// the previous file, if any, is untouched.
fn write_atomic(
    path: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce() -> io::Result<()>,
) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let tmp = dir.join(format!(
        ".{name}.{}.{:08x}.tmp",
        std::process::id(),
        rand::random::<u32>()
    ));
    let what = format!("writing {}", path.display());
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        before_rename()?;
        fs::rename(&tmp, path)?;
        // Make the rename itself durable.
        File::open(dir)?.sync_all()
    })();
    if let Err(source) = result {
        let _ = fs::remove_file(&tmp);
        return Err(StateError::Io { what, source });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/muse/api_v1.json")).unwrap()
    }

    fn store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("muse"));
        (dir, store)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn pairing(access: &str) -> Pairing {
        let mut p = Pairing::new(access, "refresh-1", "gadget-abcdef");
        p.username = Some("someone".into());
        p.api_url_v2 = Some("https://api.muse.ai".into());
        p.noise_host = Some("hatch.metaaivm.com".into());
        p.access_token_saved_at = Some(json!(1_700_000_000));
        p
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    // -- identity.py ---------------------------------------------------------

    #[test]
    fn names_share_the_suffix() {
        let ident = Identity::new("02:00:00:ab:cd:ef");
        assert_eq!(ident.node_id(), "gadget-abcdef"); // not paired: a new pairing's
        assert_eq!(ident.setup_node_id(), "gadget-abcdef");
        assert_eq!(ident.device_id(), "hatch-link:02:00:00:ab:cd:ef");
        assert_eq!(ident.ble_name(), "MuseGadgetABCDEF");
    }

    #[test]
    fn identity_names_match_the_sdk() {
        for case in vectors()["identity"].as_array().unwrap() {
            let raw = hex_to_6(case["random_hex"].as_str().unwrap());
            let mac = mac_from_bytes(raw);
            assert_eq!(mac, case["mac"].as_str().unwrap());
            let ident = Identity::new(mac);
            assert_eq!(ident.suffix(), case["suffix"].as_str().unwrap());
            assert_eq!(
                ident.setup_node_id(),
                case["setup_node_id"].as_str().unwrap()
            );
            assert_eq!(ident.device_id(), case["device_id"].as_str().unwrap());
            assert_eq!(ident.ble_name(), case["ble_name"].as_str().unwrap());
        }
    }

    fn hex_to_6(hex: &str) -> [u8; 6] {
        let mut out = [0u8; 6];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn generated_mac_is_locally_administered_unicast() {
        let mac = mac_from_bytes([0xff; 6]);
        assert_eq!(mac, "fe:ff:ff:ff:ff:ff");
        let first = u8::from_str_radix(&mac[..2], 16).unwrap();
        assert_eq!(first & 0x01, 0);
        assert_eq!(first & 0x02, 2);
        for _ in 0..50 {
            let mac = generate_mac();
            assert!(mac_valid(&mac), "{mac}");
            let first = u8::from_str_radix(&mac[..2], 16).unwrap();
            assert_eq!(first & 0x03, 0x02);
        }
    }

    #[test]
    fn identity_persists_with_owner_only_permissions() {
        let (_tmp, store) = store();
        let first = store.identity().unwrap();
        assert_eq!(store.identity().unwrap(), first);
        assert_eq!(mode(&store.dir().join(IDENTITY_FILE)), 0o600);
        assert_eq!(mode(store.dir()), 0o700);
    }

    #[test]
    fn a_corrupt_identity_is_replaced() {
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        fs::write(store.dir().join(IDENTITY_FILE), r#"{"mac": "nope"}"#).unwrap();
        let ident = store
            .identity_with(|| mac_from_bytes([0, 1, 2, 3, 4, 5]))
            .unwrap();
        assert_eq!(ident.mac(), "02:01:02:03:04:05");
        // And the replacement is what is stored now.
        assert_eq!(
            store.identity_with(|| unreachable!()).unwrap().mac(),
            "02:01:02:03:04:05"
        );
        // Upper case or short MACs are corrupt too.
        for bad in [
            "02:01:02:03:04:0A",
            "02:01:02:03:04",
            "02-01-02-03-04-05",
            "02:01:02:03:04:05\n",
        ] {
            fs::write(
                store.dir().join(IDENTITY_FILE),
                json!({"mac": bad}).to_string(),
            )
            .unwrap();
            let again = store.identity_with(|| "02:aa:aa:aa:aa:aa".into()).unwrap();
            assert_eq!(again.mac(), "02:aa:aa:aa:aa:aa", "{bad}");
        }
    }

    #[test]
    fn the_node_id_is_the_pairings() {
        let ident = Identity::new("02:00:00:ab:cd:ef");
        let with_id = |id: &str| Pairing {
            access_token: "a".into(),
            node_id: Some(id.into()),
            ..Pairing::default()
        };
        assert_eq!(
            ident.for_pairing(Some(&with_id("gadget-abcdef"))).node_id(),
            "gadget-abcdef"
        );
        assert_eq!(
            ident
                .for_pairing(Some(&with_id("homelink-abcdef")))
                .node_id(),
            "homelink-abcdef"
        );
        let no_id = Pairing {
            access_token: "a".into(),
            ..Pairing::default()
        };
        assert_eq!(Identity::paired_node_id(&no_id), None);
        assert_eq!(ident.for_pairing(Some(&no_id)).node_id(), "gadget-abcdef");
        for bad in ["", "gadget-ABCDEF", "gadget-abc", "gadget-abcdef\n"] {
            assert_eq!(Identity::paired_node_id(&with_id(bad)), None, "{bad:?}");
        }
        assert_eq!(ident.for_pairing(None).node_id(), "gadget-abcdef");
        // The same device whichever pairing it carries.
        assert_eq!(ident.for_pairing(Some(&with_id("homelink-abcdef"))), ident);
    }

    #[test]
    fn node_ids_match_the_sdk() {
        for case in vectors()["node_id"].as_array().unwrap() {
            let v = case["value"].as_str().unwrap();
            assert_eq!(node_id_valid(v), case["valid"].as_bool().unwrap(), "{v:?}");
        }
    }

    #[test]
    fn load_reads_the_pairings_node_id() {
        let (_tmp, store) = store();
        let first = store.identity().unwrap();
        assert_eq!(first.node_id(), first.setup_node_id());
        let save = |node_id: Option<&str>| {
            let mut m = Map::new();
            m.insert("access_token".into(), "a".into());
            if let Some(id) = node_id {
                m.insert("node_id".into(), id.into());
            }
            store.save_json(PAIRING_FILE, &m).unwrap();
        };
        save(None);
        assert_eq!(store.identity().unwrap().node_id(), first.setup_node_id());
        save(Some("homelink-abcdef"));
        assert_eq!(store.identity().unwrap().node_id(), "homelink-abcdef");
        save(Some(&first.setup_node_id()));
        assert_eq!(store.identity().unwrap().node_id(), first.setup_node_id());
    }

    #[test]
    fn unpairing_keeps_the_identity_and_the_stored_id_is_never_renamed() {
        let (_tmp, store) = store();
        let ident = store.identity().unwrap();
        let mut p = pairing("a1");
        p.node_id = Some("homelink-123456".into());
        store.save_pairing(&p).unwrap();
        assert_eq!(store.identity().unwrap().node_id(), "homelink-123456");
        store.forget_pairing().unwrap();
        let after = store.identity().unwrap();
        assert_eq!(after.mac(), ident.mac());
        assert_eq!(after.node_id(), ident.setup_node_id());
        assert!(store.load_pairing().unwrap().is_none());
    }

    // -- config.py: sdk token, load_json, pairing_problem ----------------------

    #[test]
    fn sdk_tokens_match_the_sdk() {
        for case in vectors()["sdk_token"].as_array().unwrap() {
            let t = case["token"].as_str().unwrap();
            assert_eq!(
                sdk_token_valid(t),
                case["valid"].as_bool().unwrap(),
                "{t:?}"
            );
        }
        for case in vectors()["sdk_token_hint"].as_array().unwrap() {
            let t = case["token"].as_str();
            assert_eq!(sdk_token_hint(t), case["hint"].as_str().unwrap());
            assert_eq!(
                sdk_token_fingerprint(t),
                case["fingerprint"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn pairing_problems_match_the_sdk() {
        for case in vectors()["pairing_problem"].as_array().unwrap() {
            let map = case["pairing"].as_object().unwrap().clone();
            let got = Pairing::from_map(map).problem();
            assert_eq!(got, case["problem"].as_str(), "{}", case["pairing"]);
        }
    }

    #[test]
    fn load_json_treats_undecodable_or_odd_files_as_missing() {
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        let path = store.dir().join(PAIRING_FILE);
        assert!(store.load_json(PAIRING_FILE).unwrap().is_none()); // missing
        fs::write(&path, [0xff, 0xfe, b'{', b'}']).unwrap();
        assert!(store.load_json(PAIRING_FILE).unwrap().is_none());
        for text in ["", "not json", "[1, 2]", "\"x\"", "null", "{\"a\": "] {
            fs::write(&path, text).unwrap();
            assert!(store.load_json(PAIRING_FILE).unwrap().is_none(), "{text:?}");
        }
        fs::write(&path, "{}").unwrap();
        assert_eq!(store.load_json(PAIRING_FILE).unwrap(), Some(Map::new()));
        // A directory where the file should be reads as missing too.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(store.load_json(PAIRING_FILE).unwrap().is_none());
    }

    #[test]
    fn load_json_does_not_mistake_permission_denied_for_missing() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads anything
        }
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        let path = store.dir().join(IDENTITY_FILE);
        fs::write(&path, r#"{"mac": "x"}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o0)).unwrap();
        assert!(store.load_json(IDENTITY_FILE).is_err());
        assert!(store.identity().is_err()); // never mints a new identity over it
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // -- files: permissions and atomicity ---------------------------------------

    #[test]
    fn the_directory_is_0700_and_files_are_0600() {
        let (_tmp, store) = store();
        store.save_pairing(&pairing("a1")).unwrap();
        store.dot_state().unwrap();
        store.identity().unwrap();
        assert_eq!(mode(store.dir()), 0o700);
        for name in [PAIRING_FILE, DOT_FILE, IDENTITY_FILE, OWNER_LOCK_FILE] {
            assert_eq!(mode(&store.dir().join(name)), 0o600, "{name}");
        }
        // Rewrites stay 0600 even under a loose umask-independent mode.
        store.save_pairing(&pairing("a2")).unwrap();
        assert_eq!(mode(&store.dir().join(PAIRING_FILE)), 0o600);
        // No temp files are left behind.
        let names: Vec<String> = fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    }

    #[test]
    fn parents_are_created_with_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("a/b/muse"));
        store.identity().unwrap();
        assert_eq!(mode(store.dir()), 0o700);
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_temp_file() {
        let (_tmp, store) = store();
        store.save_pairing(&pairing("old")).unwrap();
        let path = store.dir().join(PAIRING_FILE);
        let before = fs::read(&path).unwrap();
        let err = write_atomic(&path, b"{\"partial\":", || {
            Err(io::Error::other("simulated crash before rename"))
        });
        assert!(err.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(store.load_pairing().unwrap().unwrap().access_token, "old");
        let leftovers: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn a_failed_rename_leaves_the_old_file_too() {
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        // A non-empty directory in the way: the rename fails.
        let path = store.dir().join(PAIRING_FILE);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("x"), "y").unwrap();
        assert!(store.save_pairing(&pairing("a")).is_err());
        assert!(path.is_dir());
        assert!(
            !fs::read_dir(store.dir())
                .unwrap()
                .any(|e| { e.unwrap().file_name().to_string_lossy().ends_with(".tmp") })
        );
    }

    // -- pairing record ---------------------------------------------------------

    /// What Meta's own `musegadget pair` writes (`pair._verify_and_save`),
    /// with synthetic values.
    fn sdk_pairing_json() -> Value {
        json!({
            "access_token": "sdk-access",
            "refresh_token": "hatch_refresh:sdk-refresh",
            "token_type": "device",
            "username": "someone",
            "api_url": "https://hatch-api.meta.ai",
            "api_url_v2": "https://api.muse.ai",
            "noise_host": "hatch.metaaivm.com",
            "access_token_saved_at": 1_700_000_123,
            "sdk_token_hint": "mgst_AAAAAAA",
            "node_id": "gadget-0a1b2c",
            "preferred_vm_id": "vm-9",
            "future_field": {"kept": [1, 2, 3]}
        })
    }

    #[test]
    fn an_sdk_pairing_can_be_imported_and_survives_a_rotation_unchanged() {
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        let original = sdk_pairing_json();
        fs::write(
            store.dir().join(PAIRING_FILE),
            serde_json::to_vec_pretty(&original).unwrap(),
        )
        .unwrap();

        let p = store.load_pairing().unwrap().unwrap();
        assert_eq!(p.problem(), None);
        assert_eq!(p.access_token, "sdk-access");
        assert_eq!(p.refresh_token, "hatch_refresh:sdk-refresh");
        assert_eq!(p.token_type.as_deref(), Some("device"));
        assert_eq!(p.api_url_v2(), "https://api.muse.ai");
        assert_eq!(p.noise_host(), "hatch.metaaivm.com");
        assert_eq!(p.preferred_vm_id(), Some("vm-9"));
        assert_eq!(p.extra["future_field"], json!({"kept": [1, 2, 3]}));
        assert_eq!(Value::Object(p.to_map()), original);
        assert_eq!(store.identity().unwrap().node_id(), "gadget-0a1b2c");

        let out = store
            .rotate_tokens(&p, "rot-a", "rot-r", at(1_700_001_000))
            .unwrap();
        assert!(matches!(out, RotateOutcome::Rotated(_)));
        let disk: Value =
            serde_json::from_slice(&fs::read(store.dir().join(PAIRING_FILE)).unwrap()).unwrap();
        let mut expected = original;
        expected["access_token"] = "rot-a".into();
        expected["refresh_token"] = "rot-r".into();
        expected["access_token_saved_at"] = 1_700_001_000.into();
        assert_eq!(
            disk, expected,
            "every other field, including unknown ones, is untouched"
        );
    }

    #[test]
    fn a_pairing_round_trips_through_the_store_with_only_its_own_fields() {
        let (_tmp, store) = store();
        let mut p = pairing("a1");
        p.preferred_vm_id = None;
        store.save_pairing(&p).unwrap();
        let disk: Value =
            serde_json::from_slice(&fs::read(store.dir().join(PAIRING_FILE)).unwrap()).unwrap();
        let keys: Vec<&str> = disk
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for k in [
            "access_token",
            "refresh_token",
            "token_type",
            "username",
            "api_url_v2",
            "noise_host",
            "access_token_saved_at",
            "node_id",
        ] {
            assert!(keys.contains(&k), "{k}");
        }
        assert!(!keys.contains(&"preferred_vm_id"));
        assert_eq!(store.load_pairing().unwrap().unwrap(), p);
    }

    #[test]
    fn wrong_typed_fields_read_as_the_sdk_reads_them() {
        let p = Pairing::from_map(
            json!({"access_token": "a", "refresh_token": "r", "node_id": "gadget-abcdef",
                   "api_url_v2": 7, "noise_host": ["x"], "preferred_vm_id": 3})
            .as_object()
            .unwrap()
            .clone(),
        );
        assert_eq!(p.problem(), None);
        assert_eq!(p.api_url_v2(), ""); // not text: the default
        assert_eq!(p.noise_host(), "");
        assert_eq!(p.preferred_vm_id(), None);
        let p = Pairing::from_map(
            json!({"access_token": 5, "refresh_token": "r"})
                .as_object()
                .unwrap()
                .clone(),
        );
        assert_eq!(p.problem(), Some(NO_TOKENS));
    }

    #[test]
    fn the_token_is_due_after_three_hours() {
        let mut p = pairing("a");
        p.access_token_saved_at = Some(json!(1_000_000));
        assert!(!p.token_refresh_due(at(1_000_000 + 3 * 3600 - 1)));
        assert!(p.token_refresh_due(at(1_000_000 + 3 * 3600)));
        p.access_token_saved_at = None; // an older record: refreshed on first use
        assert!(p.token_refresh_due(at(1_000_000)));
        p.access_token_saved_at = Some(json!("bad"));
        assert!(p.token_refresh_due(at(1_000_000)));
    }

    #[test]
    fn debug_never_shows_a_credential() {
        let mut p = pairing("SECRET-ACCESS");
        p.refresh_token = "SECRET-REFRESH".into();
        p.sdk_token_hint = Some("mgst_SECRET12".into());
        p.username = Some("SECRET-USER".into());
        p.extra.insert("future".into(), json!("SECRET-EXTRA"));
        let shown = format!("{p:?}");
        for secret in [
            "SECRET-ACCESS",
            "SECRET-REFRESH",
            "mgst_SECRET12",
            "SECRET-USER",
            "SECRET-EXTRA",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("<redacted>"));
        assert!(shown.contains("gadget-abcdef"));
        let outcome = format!("{:?}", RotateOutcome::Rotated(Box::new(p)));
        assert!(!outcome.contains("SECRET"), "{outcome}");
    }

    #[test]
    fn errors_never_carry_file_contents() {
        let (_tmp, store) = store();
        store.make_dir().unwrap();
        // A pairing.json that is a directory fails to be replaced; the message
        // names paths only.
        let path = store.dir().join(PAIRING_FILE);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("x"), "SECRET").unwrap();
        let err = store
            .save_pairing(&pairing("SECRET-ACCESS"))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("SECRET"), "{err}");
    }

    // -- rotation and the owner lock ----------------------------------------------

    #[test]
    fn rotating_tokens_saves_them_when_the_pairing_is_unchanged() {
        let (_tmp, store) = store();
        let p = pairing("old-access");
        store.save_pairing(&p).unwrap();
        let out = store
            .rotate_tokens(&p, "new-access", "new-refresh", at(1_700_005_000))
            .unwrap();
        let RotateOutcome::Rotated(rotated) = out else {
            panic!("expected a rotation");
        };
        assert_eq!(rotated.access_token, "new-access");
        assert_eq!(rotated.refresh_token, "new-refresh");
        assert_eq!(rotated.access_token_saved_at, Some(json!(1_700_005_000)));
        assert_eq!(rotated.node_id, p.node_id);
        assert_eq!(rotated.api_url_v2, p.api_url_v2);
        assert_eq!(store.load_pairing().unwrap().unwrap(), *rotated);
        // The stale `expected` no longer matches: a second rotation from it is refused.
        let again = store
            .rotate_tokens(&p, "x", "y", at(1_700_006_000))
            .unwrap();
        assert_eq!(again, RotateOutcome::PairingChanged);
        assert_eq!(store.load_pairing().unwrap().unwrap(), *rotated);
    }

    #[test]
    fn a_pairing_saved_meanwhile_is_not_clobbered_by_a_rotation() {
        let (_tmp, store) = store();
        let old = pairing("old-access");
        store.save_pairing(&old).unwrap();
        // Re-paired while the refresh request was in flight.
        let mut new = pairing("brand-new");
        new.refresh_token = "brand-new-r".into();
        new.node_id = Some("gadget-ffffff".into());
        store.save_pairing(&new).unwrap();
        let out = store
            .rotate_tokens(&old, "rotated", "rotated-r", at(1_700_005_000))
            .unwrap();
        assert_eq!(out, RotateOutcome::PairingChanged);
        assert_eq!(store.load_pairing().unwrap().unwrap(), new);
        // Unpaired meanwhile: nothing is resurrected.
        store.forget_pairing().unwrap();
        let out = store
            .rotate_tokens(&new, "x", "y", at(1_700_005_000))
            .unwrap();
        assert_eq!(out, RotateOutcome::PairingChanged);
        assert!(store.load_pairing().unwrap().is_none());
    }

    #[test]
    fn forgetting_the_owner_of_a_revoked_pairing() {
        let (_tmp, store) = store();
        let ident = store.identity().unwrap();
        let old = pairing("old");
        store.save_pairing(&old).unwrap();
        let chat = store.dot_state().unwrap();
        // Paired again meanwhile: the new owner's state stays.
        let mut new = pairing("new");
        new.refresh_token = "other".into();
        store.save_pairing(&new).unwrap();
        assert!(!store.forget_owner_of(&old).unwrap());
        assert_eq!(store.load_pairing().unwrap().unwrap(), new);
        assert_eq!(store.load_dot_state().unwrap().unwrap(), chat);
        // The current owner: pairing and dot state go, the identity stays.
        assert!(store.forget_owner_of(&new).unwrap());
        assert!(store.load_pairing().unwrap().is_none());
        assert!(store.load_dot_state().unwrap().is_none());
        assert_eq!(store.identity().unwrap().mac(), ident.mac());
        // A directory that was never made has nothing to forget.
        let (_tmp2, empty) = self::store();
        assert!(empty.forget_owner_of(&new).unwrap());
        assert!(!empty.dir().exists());
    }

    #[test]
    fn forget_pairing_is_idempotent_and_keeps_the_rest() {
        let (_tmp, store) = store();
        store.forget_pairing().unwrap();
        store.save_pairing(&pairing("a")).unwrap();
        let chat = store.dot_state().unwrap();
        let ident = store.identity().unwrap();
        store.forget_pairing().unwrap();
        store.forget_pairing().unwrap();
        assert!(!store.dir().join(PAIRING_FILE).exists());
        assert_eq!(store.dot_state().unwrap(), chat);
        assert_eq!(store.identity().unwrap().mac(), ident.mac());
    }

    #[test]
    fn pairing_a_different_account_starts_a_new_chat() {
        let (_tmp, store) = store();
        let mut a = pairing("a");
        a.username = Some("alice".into());
        store.save_pairing(&a).unwrap();
        let chat = store.dot_state().unwrap();
        // The same account paired again keeps its chat.
        store.save_pairing(&a).unwrap();
        assert_eq!(store.dot_state().unwrap(), chat);
        let mut b = pairing("b");
        b.username = Some("bob".into());
        store.save_pairing(&b).unwrap();
        assert_ne!(store.dot_state().unwrap(), chat);
    }

    #[test]
    fn the_owner_lock_orders_writers_across_holders() {
        let (_tmp, store) = store();
        let guard = store.lock_owner().unwrap();
        let acquired = Arc::new(AtomicBool::new(false));
        let handle = {
            let (store, acquired) = (store.clone(), acquired.clone());
            std::thread::spawn(move || {
                let _lock = store.lock_owner().unwrap(); // a second open file description
                acquired.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !acquired.load(Ordering::SeqCst),
            "the lock was not exclusive"
        );
        drop(guard);
        handle.join().unwrap();
        assert!(acquired.load(Ordering::SeqCst));
    }

    #[test]
    fn concurrent_rotations_from_the_same_pairing_apply_once() {
        let (_tmp, store) = store();
        let p = pairing("a0");
        store.save_pairing(&p).unwrap();
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (store, p) = (store.clone(), p.clone());
                std::thread::spawn(move || {
                    store
                        .rotate_tokens(
                            &p,
                            &format!("a{}", i + 1),
                            &format!("r{i}"),
                            at(1_700_005_000),
                        )
                        .unwrap()
                })
            })
            .collect();
        let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let rotated = outcomes
            .iter()
            .filter(|o| matches!(o, RotateOutcome::Rotated(_)))
            .count();
        assert_eq!(rotated, 1);
        assert_eq!(outcomes.len() - rotated, 7);
    }

    // -- dot.json ----------------------------------------------------------------

    #[test]
    fn the_chat_id_is_a_uuid_v4_made_once_and_kept() {
        let (_tmp, store) = store();
        assert!(store.load_dot_state().unwrap().is_none());
        let first = store.dot_state().unwrap();
        let parsed = uuid::Uuid::parse_str(&first.chat_id).unwrap();
        assert_eq!(parsed.get_version_num(), 4);
        assert_eq!(first.chat_id, first.chat_id.to_lowercase());
        assert_eq!(store.dot_state().unwrap(), first);
        assert_eq!(store.load_dot_state().unwrap().unwrap(), first);
        assert_eq!(mode(&store.dir().join(DOT_FILE)), 0o600);
        let disk: Value =
            serde_json::from_slice(&fs::read(store.dir().join(DOT_FILE)).unwrap()).unwrap();
        assert_eq!(disk, json!({"chat_id": first.chat_id}));
    }

    #[test]
    fn a_corrupt_or_foreign_chat_id_is_replaced() {
        let (_tmp, store) = store();
        let first = store.dot_state().unwrap();
        for bad in [
            json!({"chat_id": "nope"}),
            json!({"chat_id": 5}),
            json!({}),
            // A valid UUID of another version isn't one we made.
            json!({"chat_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}),
        ] {
            fs::write(store.dir().join(DOT_FILE), bad.to_string()).unwrap();
            let fresh = store.dot_state().unwrap();
            assert_ne!(fresh, first, "{bad}");
            assert_eq!(
                uuid::Uuid::parse_str(&fresh.chat_id)
                    .unwrap()
                    .get_version_num(),
                4
            );
        }
        // Upper-case input is normalized, not replaced.
        let id = uuid::Uuid::new_v4();
        fs::write(
            store.dir().join(DOT_FILE),
            json!({"chat_id": id.hyphenated().to_string().to_uppercase()}).to_string(),
        )
        .unwrap();
        assert_eq!(
            store.dot_state().unwrap().chat_id,
            id.hyphenated().to_string()
        );
    }

    #[test]
    fn two_threads_creating_the_chat_id_agree() {
        let (_tmp, store) = store();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || store.dot_state().unwrap())
            })
            .collect();
        let ids: Vec<_> = threads
            .into_iter()
            .map(|t| t.join().unwrap().chat_id)
            .collect();
        assert!(ids.iter().all(|i| i == &ids[0]), "{ids:?}");
    }
}
