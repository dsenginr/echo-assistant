// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/ble_setup.py
// (and `pair.py`'s `_verify_and_save` and `pair`, `network.py`'s connectivity checks).
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! The BLE setup commands: the protocol logic behind the GATT characteristics.
//!
//! Independent of BlueZ: the radio side hands over [`BleEvent`]s (raw writes
//! and disconnects) and takes framed notifications through a
//! [`BleTransport`]. A [`SetupController`] handles one phone at a time:
//!
//! * `get_device_info`, answered in plaintext at any point;
//! * `pairing_client_hello` / `pairing_encrypted`: the v5 handshake
//!   ([`super::crypto`]);
//! * encrypted commands: `pairing_client_finished`, `wifi_scan` (reports the
//!   network the Dot is already on; the Dot never joins one) and
//!   `provision_v2` (checks the named servers against the allowlist, checks
//!   the device token with `fetch_vms`, then saves the pairing under the
//!   owner lock).
//!
//! Messages are handled one at a time, in arrival order, by the task that
//! calls [`SetupController::run`]; provisioning runs on its own task, so
//! the phone can keep asking for device info while it works. Every send takes
//! one lock, so encrypted record counters reach the phone in order.
//!
//! # Driving a pairing window
//!
//! The CLI calls [`preflight`] (identity, "already paired", SDK token), builds
//! a [`SetupController`], shows [`SetupController::window`] to the user,
//! starts the radio (`gatt`) and runs [`run_window`] with the radio's event
//! receiver. Its result is a [`PairOutcome`].
//!
//! # Deviations from `ble_setup.py`
//!
//! * `unpair` is a recognized sensitive action (plaintext gets
//!   `error_encryption_required`) but, as in the Linux SDK, is not
//!   implemented: an encrypted `unpair` gets `error_unknown_action`. The
//!   Dot is unpaired with `dotdot muse unpair`.
//! * Threads became tasks: the worker thread is the caller's task, the
//!   provisioning thread a spawned one, and blocking state-store work runs
//!   on the blocking pool.
//! * `Network::is_online` connects straight to the Muse API host on port 443;
//!   unlike `network.py` it does not honour `https_proxy` (the Dot has none).
//! * The current SSID is read without root (see [`SystemNetwork`]).
//! * Logs name actions and statuses only, never message bodies.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Map, Value};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::crypto::{ERROR_DECRYPT, ERROR_INVALID_HELLO, PairingInfo, PairingSession};
use super::framing::{ChunkAssembler, encode_chunks};
use super::{BleEvent, BleTransport};
use crate::muse::api::{self, server_hosts};
use crate::muse::service::Account;
use crate::muse::state::{
    Identity, PAIRING_FILE, Pairing, StateError, StateStore, sdk_token_hint, sdk_token_valid,
};

/// How long setup stays open.
pub const SETUP_WINDOW: Duration = Duration::from_secs(600);
/// How long the radio stays up after setup completes, so the last status
/// notification gets out.
pub const BLE_SHUTDOWN_DELAY: Duration = Duration::from_millis(1500);
/// Disconnect delay after a decrypt failure.
pub const DISCONNECT_AFTER_ERROR: Duration = Duration::from_millis(300);
/// Disconnect delay after a failed provision.
pub const DISCONNECT_AFTER_PROVISION_FAILURE: Duration = Duration::from_millis(500);

/// Actions that must arrive encrypted.
pub const SENSITIVE_ACTIONS: [&str; 8] = [
    "provision",
    "provision_v2",
    "wifi_scan",
    "ota",
    "device.ota",
    "unpair",
    "set_wifi",
    "set_auth",
];
/// Statuses that may go out in plaintext, when there is no session to seal
/// them.
pub const PLAINTEXT_STATUSES: [&str; 4] = [
    "error_encryption_required",
    ERROR_INVALID_HELLO,
    "error_pairing_unavailable",
    ERROR_DECRYPT,
];

/// The VM id length limit (the ESP32's `DEVICE_KEY_VM_ID_MAX`).
pub const VM_ID_MAX: usize = 64;
/// What the single scan entry is called when the SSID can't be read.
pub const CURRENT_CONNECTION_LABEL: &str = "Use current connection";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// One entry of `wifi_scan_result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WifiEntry {
    pub ssid: String,
    pub rssi: i32,
    pub secure: bool,
}

impl WifiEntry {
    /// The single scan entry offered when the device is already online.
    ///
    /// It is marked open so the apps skip the password field; the device
    /// ignores whatever credentials come back. Using the real SSID lets the
    /// app preselect it when the phone is on the same network.
    pub fn current(ssid: Option<String>) -> Self {
        WifiEntry {
            ssid: ssid
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| CURRENT_CONNECTION_LABEL.to_string()),
            rssi: -40,
            secure: false,
        }
    }
}

/// Connectivity, as setup needs it (`ble_setup.Network`).
pub trait Network: Send + Sync {
    /// Whether the Muse API is reachable.
    fn is_online(&self) -> BoxFuture<'_, bool>;
    /// The scan entry for the network the device is on.
    fn current_connection(&self) -> BoxFuture<'_, WifiEntry>;
}

/// [`Network`] on a Linux host.
///
/// `is_online` opens a TCP connection to the Muse API host on port 443 (5 s
/// timeout). The SSID comes from whichever of these answers first, none of
/// them needing root: `nmcli` (NetworkManager), `iw dev <if> link`,
/// `iwgetid -r`, `wpa_cli status` (which only answers for users that may talk
/// to the supplicant socket). When none does, the entry is called
/// "Use current connection", as in the SDK.
#[derive(Debug, Clone)]
pub struct SystemNetwork {
    host: String,
}

impl Default for SystemNetwork {
    fn default() -> Self {
        SystemNetwork {
            host: api::API_BASE
                .trim_start_matches("https://")
                .trim_end_matches('/')
                .to_string(),
        }
    }
}

const TOOL_TIMEOUT: Duration = Duration::from_secs(5);

async fn tool_output(program: &str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(TOOL_TIMEOUT, command.output())
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn wireless_interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("wireless").is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        // Interface names go to a command line: allow only what the kernel does.
        .filter(|n| {
            !n.is_empty()
                && n.len() <= 15
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .collect();
    names.sort();
    names
}

impl SystemNetwork {
    async fn current_ssid(&self) -> Option<String> {
        if let Some(out) = tool_output(
            "nmcli",
            &[
                "-t",
                "-f",
                "ACTIVE,SSID",
                "device",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
        )
        .await
            && let Some(ssid) = ssid_from_nmcli(&out)
        {
            return Some(ssid);
        }
        for iface in wireless_interfaces() {
            if let Some(out) = tool_output("iw", &["dev", &iface, "link"]).await
                && let Some(ssid) = ssid_from_iw_link(&out)
            {
                return Some(ssid);
            }
        }
        if let Some(out) = tool_output("iwgetid", &["-r"]).await {
            let ssid = out.strip_suffix('\n').unwrap_or(&out);
            if !ssid.is_empty() {
                return Some(ssid.to_string());
            }
        }
        for iface in wireless_interfaces() {
            if let Some(out) = tool_output("wpa_cli", &["-i", &iface, "status"]).await
                && let Some(ssid) = ssid_from_wpa_status(&out)
            {
                return Some(ssid);
            }
        }
        None
    }
}

impl Network for SystemNetwork {
    fn is_online(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let connect = tokio::net::TcpStream::connect((self.host.as_str(), 443));
            matches!(tokio::time::timeout(TOOL_TIMEOUT, connect).await, Ok(Ok(_)))
        })
    }

    fn current_connection(&self) -> BoxFuture<'_, WifiEntry> {
        Box::pin(async move { WifiEntry::current(self.current_ssid().await) })
    }
}

/// The active SSID in `nmcli -t -f ACTIVE,SSID device wifi list` output. In
/// terse mode nmcli escapes the SSID's colons and backslashes with a
/// backslash, and the first colon ends the ACTIVE field.
pub fn ssid_from_nmcli(output: &str) -> Option<String> {
    for line in output.lines() {
        let (active, ssid) = line.split_once(':')?;
        if active == "yes" && !ssid.is_empty() {
            let mut out = String::new();
            let mut chars = ssid.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next() {
                        Some(next) => out.push(next),
                        None => out.push('\\'),
                    }
                } else {
                    out.push(c);
                }
            }
            return Some(out);
        }
    }
    None
}

/// The SSID in `iw dev <if> link` output (`\tSSID: name`); `None` when the
/// interface is "Not connected."
pub fn ssid_from_iw_link(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("SSID: "))
        .filter(|s| !s.is_empty())
        .map(wpa_unescape)
}

/// The SSID in `wpa_cli status` output, when the state is COMPLETED.
pub fn ssid_from_wpa_status(output: &str) -> Option<String> {
    let mut state = "";
    let mut ssid = None;
    for line in output.lines() {
        match line.split_once('=') {
            Some(("wpa_state", v)) => state = v.trim(),
            // Not trimmed: an SSID can start or end with a space.
            Some(("ssid", v)) => ssid = Some(wpa_unescape(v)),
            _ => {}
        }
    }
    ssid.filter(|s| !s.is_empty() && state == "COMPLETED")
}

/// An SSID as wpa_supplicant (and `iw`) print it, decoded.
///
/// `printf_encode()` writes the SSID's bytes as `\xNN`, except printable
/// ASCII, and `\"`, `\\`, `\e`, `\n`, `\r` and `\t`. SSIDs are bytes, nearly
/// always UTF-8; others get replacement characters.
pub fn wpa_unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let simple = match bytes[i + 1] {
                b'\\' => Some(0x5C),
                b'"' => Some(0x22),
                b'e' => Some(0x1B),
                b'n' => Some(0x0A),
                b'r' => Some(0x0D),
                b't' => Some(0x09),
                _ => None,
            };
            if let Some(b) = simple {
                raw.push(b);
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'x'
                && i + 3 < bytes.len()
                && bytes[i + 2].is_ascii_hexdigit()
                && bytes[i + 3].is_ascii_hexdigit()
                && let Some(b) = std::str::from_utf8(&bytes[i + 2..i + 4])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                raw.push(b);
                i += 4;
                continue;
            }
        }
        raw.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&raw).into_owned()
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/// What `provision_v2` delivers. Tokens are zeroized on drop and redacted in
/// `Debug`.
pub struct Credentials {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Zeroizing<String>,
    pub username: String,
    pub api_url: String,
    pub api_url_v2: String,
    pub noise_host: String,
    /// The VM the Muse app was connected to during setup, or "" ([`preferred_vm`]).
    pub preferred_vm_id: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("api_url", &self.api_url)
            .field("api_url_v2", &self.api_url_v2)
            .field("noise_host", &self.noise_host)
            .field("preferred_vm_id", &self.preferred_vm_id)
            .finish_non_exhaustive()
    }
}

/// `provision_v2`'s `preferred_vm_id` when it is a VM id, else "".
///
/// A VM id is 1 to 64 printable ASCII characters with no spaces, as on the
/// ESP32. It is only a hint, so anything else is dropped rather than refusing
/// the setup.
pub fn preferred_vm(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if s.is_empty() => String::new(),
        Some(Value::String(s))
            if s.len() <= VM_ID_MAX && s.bytes().all(|b| (b'!'..=b'~').contains(&b)) =>
        {
            s.clone()
        }
        _ => {
            tracing::warn!("setup's preferred_vm_id isn't a VM id; ignored");
            String::new()
        }
    }
}

/// Setup could not finish; `status` is what the app is told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{status}")]
pub struct ProvisionFailed {
    pub status: &'static str,
}

fn failed(status: &'static str) -> ProvisionFailed {
    ProvisionFailed { status }
}

// ---------------------------------------------------------------------------
// Before the window opens
// ---------------------------------------------------------------------------

/// How a pairing attempt ended (`pair.PairOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairOutcome {
    Paired,
    /// A pairing is saved; pass `force` to pair again.
    AlreadyPaired,
    /// The SDK token isn't a well-formed `mgst_` token.
    InvalidSdkToken,
    /// The setup window ended without pairing.
    WindowClosed,
}

/// What the user needs once Bluetooth setup is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupWindow {
    /// The device to choose in the Muse app.
    pub ble_name: String,
    /// How long setup stays open.
    pub timeout: Duration,
    /// `false`: the device pairs now, but gadgets without a token will stop
    /// pairing.
    pub has_sdk_token: bool,
}

/// What [`preflight`] found.
#[derive(Debug)]
pub enum Preflight {
    /// Open the window for this identity.
    Ready(Identity),
    /// Don't: this outcome says why.
    Blocked(PairOutcome),
}

/// The checks `pair.pair()` makes before opening setup: an existing pairing
/// (unless `force`), the SDK token's shape, and the device identity (made and
/// saved on first use). Blocking: it reads and may write the state directory.
pub fn preflight(
    store: &StateStore,
    sdk_token: Option<&str>,
    force: bool,
) -> Result<Preflight, StateError> {
    if !force
        && store
            .load_json(PAIRING_FILE)?
            .is_some_and(|m| !m.is_empty())
    {
        return Ok(Preflight::Blocked(PairOutcome::AlreadyPaired));
    }
    if let Some(token) = sdk_token
        && !token.trim().is_empty()
        && !sdk_token_valid(token)
    {
        return Ok(Preflight::Blocked(PairOutcome::InvalidSdkToken));
    }
    Ok(Preflight::Ready(store.identity()?))
}

// ---------------------------------------------------------------------------
// The controller
// ---------------------------------------------------------------------------

/// Everything a [`SetupController`] is made of.
pub struct SetupConfig {
    pub store: StateStore,
    pub identity: Identity,
    /// The firmware version the device reports.
    pub version: String,
    /// The SDK token handed to the phone with `pairing_confirmed` and kept
    /// (as a 12-character hint) in the pairing.
    pub sdk_token: Option<String>,
    /// Lift the server allowlist (`DOTDOT_MUSE_CUSTOM_SERVER_HOSTS=1`).
    pub custom_server_hosts: bool,
    /// How long the window stays open.
    pub window: Duration,
    /// How long to wait after completion before [`run_window`] returns.
    pub shutdown_delay: Duration,
    /// Whether the device is paired already (the flag [`SetupController::paired`]
    /// starts from).
    pub paired: bool,
}

impl SetupConfig {
    pub fn new(store: StateStore, identity: Identity, version: impl Into<String>) -> Self {
        SetupConfig {
            store,
            identity,
            version: version.into(),
            sdk_token: None,
            custom_server_hosts: server_hosts::custom_server_hosts(),
            window: SETUP_WINDOW,
            shutdown_delay: BLE_SHUTDOWN_DELAY,
            paired: false,
        }
    }
}

#[derive(Serialize)]
struct DeviceInfo<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    node_id: String,
    version: &'a str,
    #[serde(flatten)]
    pairing: PairingInfo,
    build_sha: &'static str,
    network_ready: bool,
}

#[derive(Serialize)]
struct WifiScanResult {
    #[serde(rename = "type")]
    kind: &'static str,
    networks: Vec<WifiEntry>,
}

#[derive(Default)]
struct State {
    assembler: ChunkAssembler,
    plaintext_blocked: bool,
    provisioning: bool,
}

/// One step of dispatching a message.
enum Step {
    Done,
    /// A record opened: dispatch its plaintext as a decrypted command.
    Decrypted(Zeroizing<String>),
}

/// Handles one BLE setup client at a time.
pub struct SetupController<A: Account + 'static> {
    pairing: Arc<PairingSession>,
    identity: Identity,
    version: String,
    store: StateStore,
    custom_server_hosts: bool,
    window: Duration,
    shutdown_delay: Duration,
    sdk_token_hint: String,
    transport: Arc<dyn BleTransport>,
    network: Arc<dyn Network>,
    account: Arc<A>,
    state: Mutex<State>,
    tx_lock: Mutex<()>,
    has_sdk_token: bool,
    completed: watch::Sender<bool>,
    paired: watch::Sender<bool>,
    provision_task: Mutex<Option<JoinHandle<()>>>,
}

impl<A: Account + 'static> fmt::Debug for SetupController<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupController")
            .field("node_id", &self.identity.setup_node_id())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn compact<T: Serialize + ?Sized>(value: &T) -> Option<String> {
    serde_json::to_string(value).ok()
}

/// A short, printable form of an action name for logs.
fn loggable(action: &str) -> String {
    action
        .chars()
        .take(32)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

impl<A: Account + 'static> SetupController<A> {
    pub fn new(
        config: SetupConfig,
        account: Arc<A>,
        network: Arc<dyn Network>,
        transport: Arc<dyn BleTransport>,
    ) -> Arc<Self> {
        let sdk_token = config
            .sdk_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        let pairing = Arc::new(PairingSession::new(
            config.identity.setup_node_id(),
            config.identity.device_id(),
            config.identity.mac(),
            &config.version,
            sdk_token,
        ));
        Self::with_pairing(config, pairing, account, network, transport)
    }

    /// [`SetupController::new`] over a given [`PairingSession`] (tests pin its
    /// keys). `config.sdk_token` is only used for the saved hint here; the
    /// session holds the token it sends.
    pub fn with_pairing(
        config: SetupConfig,
        pairing: Arc<PairingSession>,
        account: Arc<A>,
        network: Arc<dyn Network>,
        transport: Arc<dyn BleTransport>,
    ) -> Arc<Self> {
        let token = config
            .sdk_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        let (completed, _) = watch::channel(false);
        let (paired, _) = watch::channel(config.paired);
        Arc::new(SetupController {
            has_sdk_token: pairing.has_sdk_token(),
            sdk_token_hint: sdk_token_hint(token),
            pairing,
            identity: config.identity,
            version: config.version,
            store: config.store,
            custom_server_hosts: config.custom_server_hosts,
            window: config.window,
            shutdown_delay: config.shutdown_delay,
            transport,
            network,
            account,
            state: Mutex::new(State::default()),
            tx_lock: Mutex::new(()),
            completed,
            paired,
            provision_task: Mutex::new(None),
        })
    }

    /// What to tell the user before the radio opens.
    pub fn window(&self) -> SetupWindow {
        SetupWindow {
            ble_name: self.identity.ble_name(),
            timeout: self.window,
            has_sdk_token: self.has_sdk_token,
        }
    }

    /// The pairing handshake state (tests, status displays).
    pub fn pairing(&self) -> &Arc<PairingSession> {
        &self.pairing
    }

    /// Whether the device is paired: true from the start when a pairing was
    /// already saved, and once setup completes. The radio's advertisement
    /// reads this for its manufacturer data.
    pub fn is_paired(&self) -> bool {
        *self.paired.borrow()
    }

    /// A watch on [`SetupController::is_paired`].
    pub fn paired(&self) -> watch::Receiver<bool> {
        self.paired.subscribe()
    }

    /// Whether setup has completed (`auth_ok` was sent).
    pub fn is_complete(&self) -> bool {
        *self.completed.borrow()
    }

    // -- Radio callbacks ----------------------------------------------------

    /// Feed one radio event; handles any complete message. Events must be
    /// delivered in order, one at a time.
    pub async fn handle_event(self: &Arc<Self>, event: BleEvent) {
        match event {
            BleEvent::Write(packet) => self.on_write(&packet).await,
            BleEvent::Disconnected => self.on_disconnect(),
        }
    }

    async fn on_write(self: &Arc<Self>, packet: &[u8]) {
        let message = lock(&self.state).assembler.feed(packet);
        if let Some(message) = message {
            self.handle_message(&message).await;
        }
    }

    pub fn on_disconnect(&self) {
        tracing::info!("BLE client disconnected; clearing pairing session");
        {
            let mut state = lock(&self.state);
            state.assembler.reset();
            state.plaintext_blocked = false;
        }
        self.pairing.reset();
    }

    /// Process events until the receiver closes.
    pub async fn run(self: &Arc<Self>, mut events: mpsc::Receiver<BleEvent>) {
        while let Some(event) = events.recv().await {
            self.handle_event(event).await;
        }
    }

    // -- Dispatch -----------------------------------------------------------

    /// Handle one complete (reassembled) message from the phone.
    pub async fn handle_message(self: &Arc<Self>, raw: &[u8]) {
        let mut step = self.dispatch(raw, false).await;
        // A record opens into one more dispatch; its plaintext can't open
        // another (`pairing_encrypted` is refused when already decrypted).
        if let Step::Decrypted(plain) = &mut step {
            let plain = std::mem::take(plain);
            self.dispatch(plain.as_bytes(), true).await;
        }
    }

    async fn dispatch(self: &Arc<Self>, raw: &[u8], decrypted: bool) -> Step {
        let Ok(command) = serde_json::from_slice::<Value>(raw) else {
            tracing::warn!(bytes = raw.len(), "invalid command JSON");
            self.send_status("error_invalid_command", 0);
            return Step::Done;
        };
        let Value::Object(command) = command else {
            self.send_status("error_invalid_command", 0);
            return Step::Done;
        };
        let action = command
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        tracing::info!(
            "RX action: {}{}",
            if action.is_empty() {
                "?".to_string()
            } else {
                loggable(&action)
            },
            if decrypted { " (encrypted)" } else { "" }
        );
        let plaintext_blocked = lock(&self.state).plaintext_blocked;
        let sensitive = SENSITIVE_ACTIONS.contains(&action.as_str());

        if !decrypted && action == "pairing_client_hello" {
            self.handle_hello(&command);
        } else if !decrypted && action == "pairing_encrypted" {
            return self.handle_record(&command);
        } else if action == "get_device_info" {
            // Public metadata, safe in plaintext at any point. Apps re-read
            // it when they restart a handshake on the same connection.
            self.send_device_info().await;
        } else if !decrypted && plaintext_blocked {
            tracing::warn!(
                "plaintext command ignored after pairing started: {}",
                loggable(&action)
            );
        } else if !decrypted && sensitive {
            self.send_status("error_encryption_required", 0);
        } else if decrypted && action == "pairing_client_finished" {
            self.handle_client_finished(&command);
        } else if decrypted && sensitive && !self.pairing.confirmed() {
            self.send_status("error_pairing_confirm_required", 0);
        } else if decrypted && action == "wifi_scan" {
            self.handle_wifi_scan().await;
        } else if decrypted && action == "provision_v2" {
            self.handle_provision(&command);
        } else {
            self.send_status("error_unknown_action", 0);
        }
        Step::Done
    }

    async fn send_device_info(&self) {
        let info = DeviceInfo {
            kind: "device_info",
            node_id: self.identity.setup_node_id(),
            version: &self.version,
            pairing: self.pairing.device_info(),
            build_sha: "",
            network_ready: self.network.is_online().await,
        };
        self.send_json(&info);
    }

    fn handle_hello(&self, command: &Map<String, Value>) {
        // The session takes the message as the JSON object it arrived as.
        let message = Value::Object(command.clone());
        match self.pairing.handle_hello(&message) {
            Ok(ready) => {
                lock(&self.state).plaintext_blocked = true;
                self.send_json(&ready);
            }
            Err(err) => {
                self.send_status(err.status(), 0);
            }
        }
    }

    fn handle_record(&self, envelope: &Map<String, Value>) -> Step {
        let envelope = Value::Object(envelope.clone());
        match self.pairing.decrypt(&envelope) {
            Ok(plain) => Step::Decrypted(plain),
            Err(err) => {
                self.send_status(err.status(), 0);
                self.transport.disconnect(DISCONNECT_AFTER_ERROR);
                Step::Done
            }
        }
    }

    fn handle_client_finished(&self, command: &Map<String, Value>) {
        let generation = self
            .pairing
            .handle_client_finished(&Value::Object(command.clone()));
        if generation == 0 {
            self.send_status(ERROR_DECRYPT, 0);
            self.transport.disconnect(DISCONNECT_AFTER_ERROR);
            return;
        }
        tracing::info!("pairing confirmed (app consent)");
        self.send_status("pairing_confirmed", generation);
    }

    async fn handle_wifi_scan(&self) {
        let networks = if self.network.is_online().await {
            vec![self.network.current_connection().await]
        } else {
            vec![]
        };
        self.send_encrypted_json(
            &WifiScanResult {
                kind: "wifi_scan_result",
                networks,
            },
            0,
        );
    }

    fn handle_provision(self: &Arc<Self>, command: &Map<String, Value>) {
        let text = |key: &str| {
            command
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let is_text = |key: &str| command.get(key).is_some_and(Value::is_string);
        if !is_text("ssid")
            || !is_text("password")
            || text("access_token").is_empty()
            || text("refresh_token").is_empty()
            || text("token_type") != "device"
        {
            self.send_status("error_missing_credentials", 0);
            return;
        }
        // Setup may name the servers the device sends its credentials to; one
        // this client doesn't allow refuses the whole command before any of
        // it is applied.
        if !server_hosts::provision_hosts_allowed(
            &text("api_url"),
            &text("api_url_v2"),
            &text("noise_host"),
            self.custom_server_hosts,
        ) {
            tracing::warn!("setup named a server this client doesn't allow");
            self.send_status("error_invalid_host", 0);
            return;
        }
        let (generation, refusal) = {
            let mut state = lock(&self.state);
            if state.provisioning {
                (0, Some("error_operation_in_progress"))
            } else {
                let generation = self.pairing.mark_provisioning();
                state.provisioning = generation != 0;
                (
                    generation,
                    (generation == 0).then_some("error_pairing_confirm_required"),
                )
            }
        };
        // Sent after the lock is released: sending reads the state lock too.
        if let Some(status) = refusal {
            self.send_status(status, 0);
            return;
        }
        // The Wi-Fi fields are deliberately dropped: this device only sets up
        // when it is already online.
        let credentials = Credentials {
            access_token: Zeroizing::new(text("access_token")),
            refresh_token: Zeroizing::new(text("refresh_token")),
            username: text("username"),
            api_url: text("api_url"),
            api_url_v2: text("api_url_v2"),
            noise_host: text("noise_host"),
            preferred_vm_id: preferred_vm(command.get("preferred_vm_id")),
        };
        let this = Arc::clone(self);
        let task = tokio::spawn(async move {
            this.run_provision(credentials, generation).await;
            lock(&this.state).provisioning = false;
        });
        *lock(&self.provision_task) = Some(task);
    }

    async fn run_provision(self: &Arc<Self>, credentials: Credentials, generation: u64) {
        self.send_status("wifi_connecting", generation);
        if !self.network.is_online().await {
            // Stay in provisioning so the app can retry, as the firmware does.
            self.pairing.extend_provisioning(generation);
            self.send_status("wifi_failed", generation);
            return;
        }
        self.send_status("wifi_connected", generation);
        if let Err(err) = self.verify_and_save(credentials, generation).await {
            tracing::warn!("provisioning failed: {}", err.status);
            self.send_status(err.status, generation);
            self.transport
                .disconnect(DISCONNECT_AFTER_PROVISION_FAILURE);
            return;
        }
        self.send_status("auth_ok", generation);
        tracing::info!("setup complete");
        self.paired.send_replace(true);
        self.completed.send_replace(true);
    }

    /// `pair._verify_and_save`: check the device token with `fetch_vms`, then
    /// save the pairing under the pairing lock and the owner lock.
    async fn verify_and_save(
        &self,
        credentials: Credentials,
        generation: u64,
    ) -> Result<(), ProvisionFailed> {
        if !api::clock_is_sane_now() {
            tracing::warn!("the system clock looks wrong; the token check may fail");
        }
        let https_only = |url: &str| {
            if url.starts_with("https://") {
                url.to_string()
            } else {
                String::new()
            }
        };
        let api_url = https_only(&credentials.api_url);
        let api_url_v2 = https_only(&credentials.api_url_v2);
        let root = api::api_root(&api_url_v2, self.custom_server_hosts);
        let (vms, status) = self
            .account
            .fetch_vms(&credentials.access_token, &root)
            .await;
        if vms.is_empty() {
            tracing::warn!(
                status = ?status,
                vms = vms.len(),
                "device token check failed"
            );
            return Err(failed("auth_failed"));
        }

        let mut record = Pairing::new(
            credentials.access_token.as_str(),
            credentials.refresh_token.as_str(),
            self.identity.setup_node_id(),
        );
        record.username = Some(credentials.username.clone());
        record.api_url = Some(api_url);
        record.api_url_v2 = Some(api_url_v2);
        record.noise_host = Some(credentials.noise_host.clone());
        // Muse records the SDK token only at pairing; see the service.
        record.sdk_token_hint = Some(self.sdk_token_hint.clone());
        // The VM the Muse app was on during setup: the service connects to it
        // while `fetch_vms` lists it.
        if !credentials.preferred_vm_id.is_empty() {
            record.preferred_vm_id = Some(credentials.preferred_vm_id.clone());
        }

        let pairing = Arc::clone(&self.pairing);
        let store = self.store.clone();
        let saved = tokio::task::spawn_blocking(move || {
            pairing.commit_provisioning(generation, || match store.save_pairing(&record) {
                Ok(()) => true,
                Err(err) => {
                    tracing::error!("saving the pairing failed: {err}");
                    false
                }
            })
        })
        .await
        .unwrap_or(false);
        if saved {
            Ok(())
        } else {
            Err(failed("error_storage"))
        }
    }

    // -- Sending ------------------------------------------------------------

    /// Seal and send a status. With no session to seal it, a few statuses go
    /// out in plaintext (and only before a handshake started on this
    /// connection); the rest are dropped.
    pub fn send_status(&self, status: &str, generation: u64) {
        let _tx = lock(&self.tx_lock);
        if let Some(record) = self.pairing.encrypt_status(status, generation) {
            if let Some(text) = compact(&record) {
                self.send_locked(&text);
                tracing::info!("TX status (encrypted #{}): {status}", record.counter);
            }
            return;
        }
        let blocked = lock(&self.state).plaintext_blocked;
        if generation != 0 || blocked || !PLAINTEXT_STATUSES.contains(&status) {
            tracing::info!("TX status suppressed: {status}");
            return;
        }
        self.transport
            .send_packets(vec![status.as_bytes().to_vec()]);
        tracing::info!("TX status: {status}");
    }

    fn send_json(&self, value: &(impl Serialize + ?Sized)) {
        let _tx = lock(&self.tx_lock);
        if let Some(text) = compact(value) {
            self.send_locked(&text);
        }
    }

    fn send_encrypted_json(&self, value: &impl Serialize, generation: u64) {
        let _tx = lock(&self.tx_lock);
        let Some(text) = compact(value).map(Zeroizing::new) else {
            return;
        };
        let Some(record) = self.pairing.encrypt_json(&text, generation) else {
            tracing::info!("TX suppressed: no session");
            return;
        };
        if let Some(sealed) = compact(&record) {
            self.send_locked(&sealed);
            tracing::info!("TX (encrypted #{})", record.counter);
        }
    }

    fn send_locked(&self, text: &str) {
        let mtu = self.transport.mtu();
        match encode_chunks(text.as_bytes(), mtu) {
            Ok(packets) => {
                tracing::debug!(
                    bytes = text.len(),
                    packets = packets.len(),
                    mtu,
                    "TX message"
                );
                self.transport.send_packets(packets);
            }
            Err(err) => tracing::error!("message not sent: {err}"),
        }
    }
}

impl<A: Account + 'static> Drop for SetupController<A> {
    fn drop(&mut self) {
        if let Some(task) = lock(&self.provision_task).take() {
            task.abort();
        }
    }
}

/// Open the setup window: handle `events` until the Muse app pairs this
/// device ([`PairOutcome::Paired`], after [`SetupConfig::shutdown_delay`] so
/// the last notification gets out), the window passes
/// ([`PairOutcome::WindowClosed`]), or the radio goes away (the event channel
/// closes, also `WindowClosed`). The session is cleared and any provisioning
/// task stopped on the way out.
pub async fn run_window<A: Account + 'static>(
    controller: &Arc<SetupController<A>>,
    mut events: mpsc::Receiver<BleEvent>,
) -> PairOutcome {
    let mut completed = controller.completed.subscribe();
    let done = async {
        // The guard `wait_for` returns is not `Send`; drop it before awaiting.
        let _ = completed.wait_for(|c| *c).await;
    };
    tokio::pin!(done);
    let window = tokio::time::sleep(controller.window);
    tokio::pin!(window);

    let outcome = loop {
        tokio::select! {
            biased;
            _ = &mut done => {
                tokio::time::sleep(controller.shutdown_delay).await;
                break PairOutcome::Paired;
            }
            _ = &mut window => break PairOutcome::WindowClosed,
            event = events.recv() => match event {
                Some(event) => controller.handle_event(event).await,
                None => break PairOutcome::WindowClosed,
            },
        }
    };
    controller.pairing.reset();
    if let Some(task) = lock(&controller.provision_task).take() {
        task.abort();
    }
    outcome
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::api::{DeviceTokens, Vm};
    use crate::muse::ble::crypto::mobile::{FakeClock, MobileClient, s, sources_for, vector};
    use crate::muse::ble::framing::ChunkAssembler;
    use crate::muse::state::{PAIRING_FILE, StateStore};
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    /// A new pairing offers gadget-000001, so the transcript the app checks
    /// carries it: the gadget vector.
    fn app() -> Value {
        vector("community_app_gadget_v5")
    }

    #[derive(Debug, Clone, PartialEq)]
    enum Sent {
        Json(Value),
        Plain(String),
    }

    struct FakeTransport {
        mtu: u16,
        sent: Mutex<Vec<Sent>>,
        assembler: Mutex<ChunkAssembler>,
        disconnects: Mutex<Vec<Duration>>,
        notify: Notify,
    }

    impl FakeTransport {
        fn new(mtu: u16) -> Arc<Self> {
            Arc::new(FakeTransport {
                mtu,
                sent: Mutex::default(),
                assembler: Mutex::default(),
                disconnects: Mutex::default(),
                notify: Notify::new(),
            })
        }
        fn messages(&self) -> Vec<Sent> {
            lock(&self.sent).clone()
        }
        fn disconnects(&self) -> Vec<Duration> {
            lock(&self.disconnects).clone()
        }
    }

    impl BleTransport for FakeTransport {
        fn send_packets(&self, packets: Vec<Vec<u8>>) {
            for packet in packets {
                assert!(packet.len() <= usize::from(self.mtu.saturating_sub(3)).max(20));
                let message = lock(&self.assembler).feed(&packet);
                let Some(message) = message else { continue };
                let sent = if packet[0] == 0xFE {
                    Sent::Json(serde_json::from_slice(&message).unwrap())
                } else {
                    Sent::Plain(String::from_utf8(message).unwrap())
                };
                lock(&self.sent).push(sent);
            }
            self.notify.notify_waiters();
        }
        fn mtu(&self) -> u16 {
            self.mtu
        }
        fn disconnect(&self, delay: Duration) {
            lock(&self.disconnects).push(delay);
            self.notify.notify_waiters();
        }
    }

    struct FakeNetwork {
        online: AtomicBool,
    }

    impl Network for FakeNetwork {
        fn is_online(&self) -> BoxFuture<'_, bool> {
            Box::pin(async move { self.online.load(Ordering::SeqCst) })
        }
        fn current_connection(&self) -> BoxFuture<'_, WifiEntry> {
            Box::pin(async { WifiEntry::current(Some("HomeNet".into())) })
        }
    }

    fn vm() -> Vm {
        Vm {
            vm_url: "wss://vm.example".into(),
            vm_auth_token: "vm-secret".into(),
            vm_name: "main".into(),
            vm_id: "vm-1".into(),
            is_default: true,
        }
    }

    struct FakeAccount {
        reply: Mutex<(Vec<Vm>, Option<u16>)>,
        calls: Mutex<Vec<(String, String)>>,
        gate: Mutex<Option<Arc<Notify>>>,
        entered: Notify,
    }

    impl FakeAccount {
        fn new() -> Arc<Self> {
            Arc::new(FakeAccount {
                reply: Mutex::new((vec![vm()], Some(200))),
                calls: Mutex::default(),
                gate: Mutex::default(),
                entered: Notify::new(),
            })
        }
    }

    impl Account for FakeAccount {
        async fn fetch_vms(&self, access_token: &str, root: &str) -> (Vec<Vm>, Option<u16>) {
            lock(&self.calls).push((access_token.to_string(), root.to_string()));
            let gate = lock(&self.gate).clone();
            self.entered.notify_one();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            lock(&self.reply).clone()
        }

        async fn refresh_device_token(
            &self,
            _refresh_token: &str,
            _device_id: &str,
            _root: &str,
            _sdk_token: Option<&str>,
        ) -> (Option<DeviceTokens>, Option<u16>) {
            (None, None)
        }
    }

    struct Harness {
        controller: Arc<SetupController<FakeAccount>>,
        transport: Arc<FakeTransport>,
        network: Arc<FakeNetwork>,
        account: Arc<FakeAccount>,
        store: StateStore,
        clock: FakeClock,
        mobile: MobileClient,
        _dir: tempfile::TempDir,
    }

    struct Options {
        online: bool,
        mtu: u16,
        sdk_token: Option<String>,
        custom_hosts: bool,
        broken_store: bool,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                online: true,
                mtu: 185,
                sdk_token: None,
                custom_hosts: false,
                broken_store: false,
            }
        }
    }

    impl Harness {
        fn new() -> Self {
            Self::with(Options::default())
        }

        fn with(opts: Options) -> Self {
            let v = app();
            let dir = tempfile::tempdir().unwrap();
            let store = if opts.broken_store {
                // A directory that can't be made: its parent is a file.
                let file = dir.path().join("file");
                std::fs::write(&file, b"x").unwrap();
                StateStore::new(file.join("state"))
            } else {
                StateStore::new(dir.path().join("state"))
            };
            let clock = FakeClock::new();
            let identity = Identity::new(s(&v, "mac"));
            let pairing = Arc::new(PairingSession::with_sources(
                identity.setup_node_id(),
                identity.device_id(),
                identity.mac(),
                &s(&v, "firmware_version"),
                opts.sdk_token.clone(),
                sources_for(&v, &clock),
            ));
            let transport = FakeTransport::new(opts.mtu);
            let network = Arc::new(FakeNetwork {
                online: AtomicBool::new(opts.online),
            });
            let account = FakeAccount::new();
            let mut config = SetupConfig::new(store.clone(), identity, s(&v, "firmware_version"));
            config.sdk_token = opts.sdk_token;
            config.custom_server_hosts = opts.custom_hosts;
            config.shutdown_delay = Duration::from_millis(10);
            let controller = SetupController::with_pairing(
                config,
                pairing,
                account.clone(),
                network.clone(),
                transport.clone(),
            );
            Harness {
                controller,
                transport,
                network,
                account,
                store,
                clock,
                mobile: MobileClient::from_scalar_hex(
                    &s(&v, "mobile_private_scalar_hex"),
                    &s(&v, "mobile_nonce"),
                ),
                _dir: dir,
            }
        }

        async fn send(&self, value: &Value) {
            self.controller
                .handle_message(&serde_json::to_vec(value).unwrap())
                .await;
        }

        async fn send_encrypted(&mut self, command: &Value) {
            let record = self.mobile.seal(command);
            self.send(&record).await;
        }

        /// Hello, then the client-finished record.
        async fn pair(&mut self) {
            self.send(&self.mobile.hello()).await;
            let ready = self.last_json();
            assert_eq!(ready["type"], "pairing_ready");
            self.mobile.accept_ready(&ready);
            self.send_encrypted(&json!({"action": "pairing_client_finished"}))
                .await;
        }

        fn last_json(&self) -> Value {
            match self.transport.messages().last().unwrap() {
                Sent::Json(v) => v.clone(),
                other => panic!("not JSON: {other:?}"),
            }
        }

        /// Everything the device sealed, opened.
        fn opened(&self) -> Vec<Value> {
            self.transport
                .messages()
                .iter()
                .filter_map(|m| match m {
                    Sent::Json(v) if v["type"] == "pairing_encrypted" => Some(self.mobile.open(v)),
                    _ => None,
                })
                .collect()
        }

        fn statuses(&self) -> Vec<String> {
            self.opened()
                .iter()
                .filter(|m| m["type"] == "status")
                .map(|m| m["status"].as_str().unwrap().to_string())
                .collect()
        }

        async fn wait_for_status(&self, status: &str) {
            let wait = async {
                loop {
                    let notified = self.transport.notify.notified();
                    if self.statuses().iter().any(|s| s == status) {
                        return;
                    }
                    notified.await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), wait)
                .await
                .unwrap_or_else(|_| panic!("no {status}; got {:?}", self.statuses()));
        }

        fn saved(&self) -> Option<Pairing> {
            self.store.load_pairing().unwrap()
        }
    }

    fn provision() -> Value {
        json!({
            "action": "provision_v2",
            "ssid": "HomeNet",
            "password": "",
            "access_token": "device-access",
            "refresh_token": "device-refresh",
            "token_type": "device",
            "username": "someone",
            "api_url": "https://hatch-api.meta.ai",
            "api_url_v2": "https://api.muse.ai",
            "noise_host": "hatch.metaaivm.com",
        })
    }

    // -- ports of test_ble_setup.py -----------------------------------------

    #[tokio::test]
    async fn device_info_matches_the_pairing_transcript_fields() {
        let h = Harness::new();
        h.send(&json!({"action": "get_device_info"})).await;
        let info = h.last_json();
        let v = app();
        assert_eq!(info["type"], "device_info");
        assert_eq!(info["node_id"], v["node_id"]);
        assert_eq!(info["version"], v["firmware_version"]);
        assert_eq!(info["device_id"], v["device_id"]);
        assert_eq!(info["mac"], v["mac"]);
        assert_eq!(info["model"], "hatch_link");
        assert_eq!(info["pairing_protocol"], 5);
        assert_eq!(info["pairing_auth"], "none");
        assert_eq!(info["pairing_auth_epoch"], 0);
        assert_eq!(info["pairing_policy"], "confirm_app");
        assert_eq!(info["build_sha"], "");
        assert_eq!(info["network_ready"], true);
    }

    #[tokio::test]
    async fn device_info_reports_an_offline_network() {
        let h = Harness::with(Options {
            online: false,
            ..Options::default()
        });
        h.send(&json!({"action": "get_device_info"})).await;
        assert_eq!(h.last_json()["network_ready"], false);
    }

    #[tokio::test]
    async fn device_info_keeps_the_sdk_field_order() {
        let h = Harness::new();
        let info = DeviceInfo {
            kind: "device_info",
            node_id: "n".into(),
            version: "v",
            pairing: h.controller.pairing().device_info(),
            build_sha: "",
            network_ready: true,
        };
        let text = serde_json::to_string(&info).unwrap();
        assert!(
            text.starts_with(r#"{"type":"device_info","node_id":"n","version":"v","device_id":"#)
        );
        assert!(text.ends_with(r#","build_sha":"","network_ready":true}"#));
    }

    #[tokio::test]
    async fn hello_returns_pairing_ready_in_chunks_at_minimum_mtu() {
        let h = Harness::with(Options {
            mtu: 23,
            ..Options::default()
        });
        h.send(&h.mobile.hello()).await;
        let ready = h.last_json();
        assert_eq!(ready["type"], "pairing_ready");
        assert_eq!(ready["session_id"], app()["session_id"]);
        // The test transport checks every packet fits 20 bytes.
        assert!(h.transport.messages().len() == 1);
    }

    #[tokio::test]
    async fn full_setup_flow() {
        let mut h = Harness::new();
        h.pair().await;
        assert_eq!(h.statuses(), ["pairing_confirmed"]);

        h.send_encrypted(&json!({"action": "wifi_scan"})).await;
        assert_eq!(
            h.opened().last().unwrap(),
            &json!({"type": "wifi_scan_result",
                    "networks": [{"ssid": "HomeNet", "rssi": -40, "secure": false}]})
        );

        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_ok").await;
        assert_eq!(
            h.statuses(),
            [
                "pairing_confirmed",
                "wifi_connecting",
                "wifi_connected",
                "auth_ok"
            ]
        );
        assert!(h.controller.is_complete());
        assert!(h.controller.is_paired());
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Provisioning
        );
        assert!(h.transport.disconnects().is_empty());

        // The token was checked against the named API server.
        assert_eq!(
            *lock(&h.account.calls),
            [(
                "device-access".to_string(),
                "https://api.muse.ai".to_string()
            )]
        );

        // The pairing is saved with the SDK's field names, before auth_ok.
        let raw = h.store.load_json(PAIRING_FILE).unwrap().unwrap();
        let keys: Vec<&str> = raw.keys().map(String::as_str).collect();
        for key in [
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
        ] {
            assert!(keys.contains(&key), "missing {key}");
        }
        assert!(!keys.contains(&"preferred_vm_id"));
        let saved = h.saved().unwrap();
        assert_eq!(saved.access_token, "device-access");
        assert_eq!(saved.refresh_token, "device-refresh");
        assert_eq!(saved.token_type.as_deref(), Some("device"));
        assert_eq!(saved.username.as_deref(), Some("someone"));
        assert_eq!(saved.api_url.as_deref(), Some("https://hatch-api.meta.ai"));
        assert_eq!(saved.api_url_v2.as_deref(), Some("https://api.muse.ai"));
        assert_eq!(saved.noise_host.as_deref(), Some("hatch.metaaivm.com"));
        assert_eq!(saved.node_id.as_deref(), Some("gadget-000001"));
        assert_eq!(saved.sdk_token_hint.as_deref(), Some("none"));
        assert!(raw["access_token_saved_at"].is_u64());
        assert_eq!(saved.problem(), None);
    }

    #[tokio::test]
    async fn setup_commands_need_encryption() {
        let h = Harness::new();
        h.send(&json!({"action": "wifi_scan"})).await;
        h.send(&provision()).await;
        assert_eq!(
            h.transport.messages(),
            [
                Sent::Plain("error_encryption_required".into()),
                Sent::Plain("error_encryption_required".into())
            ]
        );
    }

    #[tokio::test]
    async fn every_sensitive_action_needs_encryption() {
        let h = Harness::new();
        for action in SENSITIVE_ACTIONS {
            h.send(&json!({"action": action})).await;
        }
        assert_eq!(h.transport.messages().len(), SENSITIVE_ACTIONS.len());
        assert!(
            h.transport
                .messages()
                .iter()
                .all(|m| *m == Sent::Plain("error_encryption_required".into()))
        );
    }

    #[tokio::test]
    async fn plaintext_is_ignored_once_pairing_starts() {
        let h = Harness::new();
        h.send(&h.mobile.hello()).await;
        h.send(&json!({"action": "wifi_scan"})).await;
        assert_eq!(h.transport.messages().len(), 1);
    }

    #[tokio::test]
    async fn device_info_is_answered_mid_session_and_a_new_hello_restarts() {
        let mut h = Harness::new();
        h.pair().await;
        h.send(&json!({"action": "get_device_info"})).await;
        assert_eq!(h.last_json()["type"], "device_info");
        assert!(h.controller.pairing().confirmed());
        h.send(&h.mobile.hello()).await;
        assert_eq!(h.last_json()["type"], "pairing_ready");
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::WaitClientFinished
        );
    }

    #[tokio::test]
    async fn bad_hello_gets_a_plaintext_error() {
        let h = Harness::new();
        let mut hello = h.mobile.hello();
        hello["pairing_policy"] = json!("confirm_press");
        h.send(&hello).await;
        assert_eq!(
            h.transport.messages(),
            [Sent::Plain("error_pairing_invalid_hello".into())]
        );
        // A bad hello leaves plaintext open: the next hello still works.
        h.send(&h.mobile.hello()).await;
        assert_eq!(h.last_json()["type"], "pairing_ready");
    }

    #[tokio::test]
    async fn decrypt_failure_disconnects_without_a_plaintext_reply() {
        let h = Harness::new();
        h.send(&h.mobile.hello()).await;
        let v = app();
        h.send(&json!({
            "action": "pairing_encrypted",
            "session_id": v["session_id"],
            "counter": "1",
            "ciphertext": v["client_finished_ciphertext"],
            "tag": v["client_finished_tag"],
        }))
        .await;
        assert_eq!(h.transport.messages().len(), 1); // just pairing_ready
        assert_eq!(h.transport.disconnects(), [DISCONNECT_AFTER_ERROR]);
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Idle
        );
    }

    #[tokio::test]
    async fn the_vector_client_finished_record_confirms() {
        let h = Harness::new();
        h.send(&h.mobile.hello()).await;
        let v = app();
        h.send(&json!({
            "action": "pairing_encrypted",
            "session_id": v["session_id"],
            "counter": "0",
            "ciphertext": v["client_finished_ciphertext"],
            "tag": v["client_finished_tag"],
        }))
        .await;
        assert!(h.controller.pairing().confirmed());
    }

    #[tokio::test]
    async fn provision_requires_device_tokens() {
        for (key, value) in [
            ("refresh_token", json!("")),
            ("token_type", json!("user")),
            ("access_token", Value::Null),
            ("password", Value::Null),
            ("ssid", json!(5)),
        ] {
            let mut h = Harness::new();
            h.pair().await;
            let mut command = provision();
            command[key] = value.clone();
            h.send_encrypted(&command).await;
            assert_eq!(
                h.statuses().last().unwrap(),
                "error_missing_credentials",
                "{key}"
            );
            assert_eq!(
                h.controller.pairing().state(),
                crate::muse::ble::crypto::PairingState::Ready
            );
        }
    }

    #[tokio::test]
    async fn provision_passes_on_the_vm_the_app_named() {
        // preferred_vm_id is the VM the Muse app was connected to during
        // setup. It is only a hint: a value that isn't a VM id is dropped,
        // never refused.
        let long = "x".repeat(64);
        let too_long = "x".repeat(65);
        let cases: Vec<(Option<Value>, &str)> = vec![
            (
                Some(json!("4e024627-69ec-4c83-a7fa-9ff8b8d73c61")),
                "4e024627-69ec-4c83-a7fa-9ff8b8d73c61",
            ),
            (Some(json!(long)), &long),
            (None, ""),
            (Some(json!("")), ""),
            (Some(json!("vm one")), ""),
            (Some(json!(too_long)), ""),
            (Some(json!(42)), ""),
            (Some(json!("caf\u{e9}")), ""),
        ];
        for (value, kept) in cases {
            let mut h = Harness::new();
            h.pair().await;
            let mut command = provision();
            if let Some(value) = value.clone() {
                command["preferred_vm_id"] = value;
            }
            h.send_encrypted(&command).await;
            h.wait_for_status("auth_ok").await;
            let saved = h.saved().unwrap();
            assert_eq!(
                saved.preferred_vm_id.as_deref().unwrap_or(""),
                kept,
                "{value:?}"
            );
        }
    }

    #[tokio::test]
    async fn offline_device_reports_wifi_failure_and_can_retry() {
        let mut h = Harness::with(Options {
            online: false,
            ..Options::default()
        });
        h.pair().await;
        h.send_encrypted(&json!({"action": "wifi_scan"})).await;
        assert_eq!(h.opened().last().unwrap()["networks"], json!([]));

        h.send_encrypted(&provision()).await;
        h.wait_for_status("wifi_failed").await;
        assert!(h.transport.disconnects().is_empty());
        assert!(h.saved().is_none());

        h.network.online.store(true, Ordering::SeqCst);
        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_ok").await;
        assert!(h.saved().is_some());
    }

    #[tokio::test]
    async fn rejected_token_reports_auth_failed_and_disconnects() {
        let mut h = Harness::new();
        *lock(&h.account.reply) = (vec![], Some(401));
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_failed").await;
        assert_eq!(
            h.transport.disconnects(),
            [DISCONNECT_AFTER_PROVISION_FAILURE]
        );
        assert!(!h.controller.is_complete());
        assert!(!h.controller.is_paired());
        assert!(h.saved().is_none());
        assert!(!h.statuses().contains(&"auth_ok".to_string()));
    }

    #[tokio::test]
    async fn an_unreachable_api_reports_auth_failed_too() {
        let mut h = Harness::new();
        *lock(&h.account.reply) = (vec![], None);
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_failed").await;
        assert!(h.saved().is_none());
    }

    #[tokio::test]
    async fn disconnect_clears_the_session() {
        let mut h = Harness::new();
        h.pair().await;
        h.controller.on_disconnect();
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Idle
        );
        h.send(&json!({"action": "wifi_scan"})).await;
        assert_eq!(
            h.transport.messages().last().unwrap(),
            &Sent::Plain("error_encryption_required".into())
        );
    }

    #[tokio::test]
    async fn writes_are_reassembled_before_dispatch() {
        let h = Harness::new();
        let (tx, rx) = mpsc::channel(16);
        let controller = h.controller.clone();
        let task = tokio::spawn(async move { controller.run(rx).await });
        let hello = serde_json::to_vec(&h.mobile.hello()).unwrap();
        for packet in encode_chunks(&hello, 23).unwrap() {
            tx.send(BleEvent::Write(packet)).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.transport.messages().is_empty() {
                h.transport.notify.notified().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(h.last_json()["type"], "pairing_ready");
        tx.send(BleEvent::Disconnected).await.unwrap();
        drop(tx);
        task.await.unwrap();
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Idle
        );
    }

    // -- beyond the SDK's cases ---------------------------------------------

    #[tokio::test]
    async fn invalid_json_and_non_objects_are_refused() {
        let mut h = Harness::new();
        // No session: the refusal isn't a plaintext status, so it is dropped.
        h.controller.handle_message(b"{not json").await;
        h.controller.handle_message(b"[1,2]").await;
        h.controller.handle_message(&[0xff, 0xfe]).await;
        assert!(h.transport.messages().is_empty());
        // With a session it goes out sealed.
        h.pair().await;
        h.controller.handle_message(b"{not json").await;
        assert_eq!(h.statuses().last().unwrap(), "error_invalid_command");
    }

    #[tokio::test]
    async fn invalid_json_inside_a_record_is_refused_sealed() {
        let mut h = Harness::new();
        h.pair().await;
        // Seal text that is not JSON.
        let record = h.mobile.seal(&json!("just a string"));
        h.send(&record).await;
        assert_eq!(h.statuses().last().unwrap(), "error_invalid_command");
    }

    #[tokio::test]
    async fn unknown_actions() {
        let mut h = Harness::new();
        h.send(&json!({"action": "reboot"})).await;
        h.send(&json!({})).await;
        assert!(h.transport.messages().is_empty());
        h.pair().await;
        h.send_encrypted(&json!({"action": "reboot"})).await;
        assert_eq!(h.statuses().last().unwrap(), "error_unknown_action");
        // As in the Linux SDK, unpair is sensitive but not implemented.
        h.send_encrypted(&json!({"action": "unpair"})).await;
        assert_eq!(h.statuses().last().unwrap(), "error_unknown_action");
    }

    #[tokio::test]
    async fn a_record_cannot_carry_a_record() {
        let mut h = Harness::new();
        h.pair().await;
        let inner = h.mobile.seal_at(&json!({"action": "wifi_scan"}), 99);
        h.send_encrypted(&inner).await;
        assert_eq!(h.statuses().last().unwrap(), "error_unknown_action");
        assert!(h.opened().iter().all(|m| m["type"] != "wifi_scan_result"));
    }

    #[tokio::test]
    async fn sensitive_commands_before_confirmation_are_refused() {
        let mut h = Harness::new();
        h.send(&h.mobile.hello()).await;
        let ready = h.last_json();
        h.mobile.accept_ready(&ready);
        h.send_encrypted(&json!({"action": "wifi_scan"})).await;
        assert_eq!(h.statuses(), ["error_pairing_confirm_required"]);
        // The record counter moved on, but the session can never confirm:
        // client-finished must be the first record.
        h.send_encrypted(&json!({"action": "pairing_client_finished"}))
            .await;
        assert_eq!(h.transport.disconnects(), [DISCONNECT_AFTER_ERROR]);
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Idle
        );
    }

    #[tokio::test]
    async fn disallowed_server_refuses_the_whole_command() {
        for (key, value) in [
            ("api_url", "https://evil.example"),
            ("api_url_v2", "https://evil.example"),
            ("noise_host", "evil.example"),
        ] {
            let mut h = Harness::new();
            h.pair().await;
            let mut command = provision();
            command[key] = json!(value);
            h.send_encrypted(&command).await;
            assert_eq!(h.statuses().last().unwrap(), "error_invalid_host", "{key}");
            assert!(lock(&h.account.calls).is_empty());
            assert!(h.saved().is_none());
            assert_eq!(
                h.controller.pairing().state(),
                crate::muse::ble::crypto::PairingState::Ready
            );
        }
    }

    #[tokio::test]
    async fn custom_servers_need_the_development_switch() {
        let mut h = Harness::with(Options {
            custom_hosts: true,
            ..Options::default()
        });
        h.pair().await;
        let mut command = provision();
        command["api_url_v2"] = json!("https://vm.example");
        command["noise_host"] = json!("noise.example");
        h.send_encrypted(&command).await;
        h.wait_for_status("auth_ok").await;
        assert_eq!(lock(&h.account.calls)[0].1, "https://vm.example");
        assert_eq!(
            h.saved().unwrap().noise_host.as_deref(),
            Some("noise.example")
        );
    }

    #[tokio::test]
    async fn non_https_api_urls_are_saved_empty() {
        let mut h = Harness::with(Options {
            custom_hosts: true,
            ..Options::default()
        });
        h.pair().await;
        let mut command = provision();
        command["api_url"] = json!("http://hatch-api.example");
        command["api_url_v2"] = json!("http://api.example");
        h.send_encrypted(&command).await;
        h.wait_for_status("auth_ok").await;
        let saved = h.saved().unwrap();
        assert_eq!(saved.api_url.as_deref(), Some(""));
        assert_eq!(saved.api_url_v2.as_deref(), Some(""));
        // The default API was used for the check.
        assert_eq!(lock(&h.account.calls)[0].1, api::API_BASE);
    }

    #[tokio::test]
    async fn empty_hosts_mean_the_defaults() {
        let mut h = Harness::new();
        h.pair().await;
        let command = json!({
            "action": "provision_v2", "ssid": "", "password": "",
            "access_token": "a", "refresh_token": "r", "token_type": "device",
        });
        h.send_encrypted(&command).await;
        h.wait_for_status("auth_ok").await;
        let saved = h.saved().unwrap();
        assert_eq!(saved.username.as_deref(), Some(""));
        assert_eq!(saved.noise_host.as_deref(), Some(""));
        assert_eq!(lock(&h.account.calls)[0].1, api::API_BASE);
    }

    #[tokio::test]
    async fn a_second_provision_while_one_runs_is_refused() {
        let mut h = Harness::new();
        let gate = Arc::new(Notify::new());
        *lock(&h.account.gate) = Some(gate.clone());
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.account.entered.notified().await;
        h.send_encrypted(&provision()).await;
        assert_eq!(h.statuses().last().unwrap(), "error_operation_in_progress");
        gate.notify_one();
        h.wait_for_status("auth_ok").await;
        assert_eq!(lock(&h.account.calls).len(), 1);
    }

    #[tokio::test]
    async fn a_failed_save_reports_error_storage() {
        let mut h = Harness::with(Options {
            broken_store: true,
            ..Options::default()
        });
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.wait_for_status("error_storage").await;
        assert_eq!(
            h.transport.disconnects(),
            [DISCONNECT_AFTER_PROVISION_FAILURE]
        );
        assert!(!h.controller.is_paired());
        assert!(!h.statuses().contains(&"auth_ok".to_string()));
    }

    #[tokio::test]
    async fn a_session_that_ends_mid_provision_saves_nothing() {
        let mut h = Harness::new();
        let gate = Arc::new(Notify::new());
        *lock(&h.account.gate) = Some(gate.clone());
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.account.entered.notified().await;
        // The phone goes away while the token is being checked.
        h.controller.on_disconnect();
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.transport.disconnects().is_empty() {
                h.transport.notify.notified().await;
            }
        })
        .await
        .unwrap();
        assert!(h.saved().is_none());
        assert!(!h.controller.is_complete());
        assert!(!h.statuses().contains(&"auth_ok".to_string()));
    }

    #[tokio::test]
    async fn an_expired_confirmation_is_refused_with_a_disconnect() {
        let mut h = Harness::new();
        h.pair().await;
        h.clock.advance(121.0);
        h.send_encrypted(&provision()).await;
        assert_eq!(h.transport.disconnects(), [DISCONNECT_AFTER_ERROR]);
        assert!(h.saved().is_none());
        assert!(lock(&h.account.calls).is_empty());
    }

    #[tokio::test]
    async fn the_sdk_token_reaches_the_phone_and_leaves_a_hint() {
        let token = format!("mgst_{}", "A".repeat(43));
        let mut h = Harness::with(Options {
            sdk_token: Some(token.clone()),
            ..Options::default()
        });
        assert!(h.controller.window().has_sdk_token);
        h.pair().await;
        assert_eq!(h.opened()[0]["sdk_token"], token.as_str());
        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_ok").await;
        // Later statuses don't repeat it, and the file keeps only a hint.
        assert!(h.opened()[1..].iter().all(|m| m.get("sdk_token").is_none()));
        let saved = h.saved().unwrap();
        assert_eq!(saved.sdk_token_hint.as_deref(), Some("mgst_AAAAAAA"));
        let on_disk = std::fs::read_to_string(h.store.dir().join(PAIRING_FILE)).unwrap();
        assert!(!on_disk.contains(&token));
        // Nothing the controller prints holds a secret.
        assert!(!format!("{:?}", h.controller).contains(&token));
    }

    #[tokio::test]
    async fn no_sdk_token_is_reported_in_the_window() {
        let h = Harness::new();
        let window = h.controller.window();
        assert!(!window.has_sdk_token);
        assert_eq!(window.ble_name, "MuseGadget000001");
        assert_eq!(window.timeout, SETUP_WINDOW);
    }

    #[tokio::test]
    async fn a_pairing_replaces_an_earlier_one_for_the_same_device() {
        let mut h = Harness::new();
        let mut old = Pairing::new("old-a", "old-r", "gadget-000001");
        old.username = Some("someone".into());
        h.store.save_pairing(&old).unwrap();
        h.pair().await;
        h.send_encrypted(&provision()).await;
        h.wait_for_status("auth_ok").await;
        assert_eq!(h.saved().unwrap().access_token, "device-access");
    }

    #[tokio::test]
    async fn paired_flag_starts_from_the_config_and_watchers_see_the_change() {
        let mut h = Harness::new();
        let mut watch = h.controller.paired();
        assert!(!*watch.borrow());
        h.pair().await;
        h.send_encrypted(&provision()).await;
        tokio::time::timeout(Duration::from_secs(5), watch.wait_for(|p| *p))
            .await
            .unwrap()
            .unwrap();
        assert!(h.controller.is_paired());
    }

    #[test]
    fn credentials_debug_redacts_tokens() {
        let c = Credentials {
            access_token: Zeroizing::new("tok-a".into()),
            refresh_token: Zeroizing::new("tok-r".into()),
            username: "u".into(),
            api_url: String::new(),
            api_url_v2: String::new(),
            noise_host: String::new(),
            preferred_vm_id: String::new(),
        };
        let text = format!("{c:?}");
        assert!(!text.contains("tok-a") && !text.contains("tok-r"));
    }

    #[test]
    fn preferred_vm_accepts_only_vm_ids() {
        assert_eq!(preferred_vm(Some(&json!("abc-123"))), "abc-123");
        assert_eq!(preferred_vm(Some(&json!("a b"))), "");
        assert_eq!(preferred_vm(Some(&json!(["x"]))), "");
        assert_eq!(preferred_vm(None), "");
    }

    // -- run_window ---------------------------------------------------------

    #[tokio::test]
    async fn run_window_ends_paired_after_a_full_setup() {
        let mut h = Harness::new();
        let (tx, rx) = mpsc::channel(64);
        let controller = h.controller.clone();
        let window = tokio::spawn(async move { run_window(&controller, rx).await });

        let send = |tx: &mpsc::Sender<BleEvent>, v: Value| {
            let tx = tx.clone();
            async move {
                for packet in encode_chunks(&serde_json::to_vec(&v).unwrap(), 185).unwrap() {
                    tx.send(BleEvent::Write(packet)).await.unwrap();
                }
            }
        };
        send(&tx, h.mobile.hello()).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while h.transport.messages().is_empty() {
                h.transport.notify.notified().await;
            }
        })
        .await
        .unwrap();
        let ready = h.last_json();
        h.mobile.accept_ready(&ready);
        let finished = h.mobile.seal(&json!({"action": "pairing_client_finished"}));
        send(&tx, finished).await;
        h.wait_for_status("pairing_confirmed").await;
        let provision = h.mobile.seal(&provision());
        send(&tx, provision).await;
        h.wait_for_status("auth_ok").await;

        let outcome = tokio::time::timeout(Duration::from_secs(5), window)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome, PairOutcome::Paired);
        assert!(h.saved().is_some());
        // The session is cleared on the way out.
        assert_eq!(
            h.controller.pairing().state(),
            crate::muse::ble::crypto::PairingState::Idle
        );
    }

    #[tokio::test]
    async fn run_window_closes_on_timeout() {
        let h = Harness::new();
        let (_tx, rx) = mpsc::channel(1);
        // Rebuild with a short window.
        let mut config = SetupConfig::new(h.store.clone(), Identity::new(s(&app(), "mac")), "1");
        config.window = Duration::from_millis(50);
        let controller = SetupController::new(
            config,
            h.account.clone(),
            h.network.clone(),
            h.transport.clone(),
        );
        assert_eq!(run_window(&controller, rx).await, PairOutcome::WindowClosed);
    }

    #[tokio::test]
    async fn run_window_closes_when_the_radio_goes_away() {
        let h = Harness::new();
        let (tx, rx) = mpsc::channel::<BleEvent>(1);
        drop(tx);
        assert_eq!(
            run_window(&h.controller, rx).await,
            PairOutcome::WindowClosed
        );
    }

    // -- preflight ----------------------------------------------------------

    fn temp_store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("state"));
        (dir, store)
    }

    #[test]
    fn preflight_makes_an_identity_and_allows_pairing() {
        let (_dir, store) = temp_store();
        let Preflight::Ready(identity) = preflight(&store, None, false).unwrap() else {
            panic!("blocked");
        };
        assert!(identity.ble_name().starts_with("MuseGadget"));
        // The same identity next time.
        let Preflight::Ready(again) = preflight(&store, None, false).unwrap() else {
            panic!("blocked");
        };
        assert_eq!(identity, again);
    }

    #[test]
    fn preflight_stops_at_an_existing_pairing_unless_forced() {
        let (_dir, store) = temp_store();
        store
            .save_pairing(&Pairing::new("a", "r", "gadget-000001"))
            .unwrap();
        assert!(matches!(
            preflight(&store, None, false).unwrap(),
            Preflight::Blocked(PairOutcome::AlreadyPaired)
        ));
        assert!(matches!(
            preflight(&store, None, true).unwrap(),
            Preflight::Ready(_)
        ));
    }

    #[test]
    fn preflight_checks_the_sdk_token() {
        let (_dir, store) = temp_store();
        assert!(matches!(
            preflight(&store, Some("not-a-token"), false).unwrap(),
            Preflight::Blocked(PairOutcome::InvalidSdkToken)
        ));
        let good = format!("mgst_{}", "A".repeat(43));
        assert!(matches!(
            preflight(&store, Some(&good), false).unwrap(),
            Preflight::Ready(_)
        ));
        assert!(matches!(
            preflight(&store, Some("  "), false).unwrap(),
            Preflight::Ready(_)
        ));
    }

    // -- network helpers ----------------------------------------------------

    #[test]
    fn ssid_from_nmcli_reads_the_active_row() {
        assert_eq!(
            ssid_from_nmcli("no:Other\nyes:HomeNet\nno:Third\n").as_deref(),
            Some("HomeNet")
        );
        assert_eq!(ssid_from_nmcli("no:Other\n"), None);
        assert_eq!(ssid_from_nmcli("yes:\n"), None);
        // Terse mode escapes colons and backslashes.
        assert_eq!(
            ssid_from_nmcli(r"yes:Caf\:e\\net").as_deref(),
            Some(r"Caf:e\net")
        );
    }

    #[test]
    fn ssid_from_iw_link_reads_the_ssid() {
        let linked = "Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Home Net\n\tfreq: 5180\n";
        assert_eq!(ssid_from_iw_link(linked).as_deref(), Some("Home Net"));
        assert_eq!(ssid_from_iw_link("Not connected.\n"), None);
        assert_eq!(
            ssid_from_iw_link("\tSSID: Caf\\xc3\\xa9\n").as_deref(),
            Some("Caf\u{e9}")
        );
    }

    #[test]
    fn ssid_from_wpa_status_needs_a_completed_association() {
        let up = "bssid=aa\nssid= Home \nwpa_state=COMPLETED\n";
        assert_eq!(ssid_from_wpa_status(up).as_deref(), Some(" Home "));
        let scanning = "ssid=Home\nwpa_state=SCANNING\n";
        assert_eq!(ssid_from_wpa_status(scanning), None);
        assert_eq!(ssid_from_wpa_status("wpa_state=COMPLETED\n"), None);
    }

    #[test]
    fn wpa_unescape_decodes_printf_encode_output() {
        assert_eq!(wpa_unescape("plain"), "plain");
        assert_eq!(wpa_unescape("a\\\\b\\\"c"), "a\\b\"c");
        assert_eq!(wpa_unescape(r"\e\n\r\t"), "\u{1b}\n\r\t");
        assert_eq!(wpa_unescape(r"\xe2\x82\xac"), "\u{20ac}");
        // Invalid UTF-8 and stray escapes don't panic.
        assert_eq!(wpa_unescape(r"\xff"), "\u{fffd}");
        assert_eq!(wpa_unescape(r"\x4"), r"\x4");
        assert_eq!(wpa_unescape(r"\q"), r"\q");
        assert_eq!(wpa_unescape("end\\"), "end\\");
    }

    #[test]
    fn the_current_connection_entry_is_open_with_the_sdk_defaults() {
        assert_eq!(
            WifiEntry::current(None),
            WifiEntry {
                ssid: CURRENT_CONNECTION_LABEL.into(),
                rssi: -40,
                secure: false
            }
        );
        assert_eq!(
            WifiEntry::current(Some(String::new())).ssid,
            CURRENT_CONNECTION_LABEL
        );
        assert_eq!(WifiEntry::current(Some("x".into())).ssid, "x");
    }
}
