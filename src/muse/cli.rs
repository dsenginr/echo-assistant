// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): the `info`, `pair`,
// `unpair` and `send-user-msg` commands of linux/src/musegadget/cli.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! `dotdot muse status | pair | unpair | ask`.
//!
//! Each command returns a [`Report`] (text for stdout and stderr, and an exit
//! code), so what the command says is testable without capturing a process.
//! Exit codes follow the SDK's CLI: `0` success, `1` a failure (nothing, or
//! maybe nothing, was delivered), `2` a usage error (clap, in `main.rs`) and
//! `3` a message that was sent but got no (complete) answer.
//!
//! Nothing here prints a token. `status` shows the SDK token only as its
//! length and a hash prefix, and the account name with its middle hidden.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use super::api::{TOKEN_REFRESH_AGE, clock_is_sane};
use super::ask::{Answer, AskError, Outgoing, fetch_tts, send_and_wait};
use super::ble::BleEvent;
use super::ble::gatt::GattServer;
use super::ble::setup::{
    PairOutcome, Preflight, SetupConfig, SetupController, SetupWindow, SystemNetwork, preflight,
    run_window,
};
use super::link::{CommandHandler, MAX_VOICE_BYTES};
use super::service::{
    Account, HttpAccount, LinkServe, MuseService, NoCommands, Service, ServiceConfig,
};
use super::state::{Identity, PAIRING_FILE, Pairing, StateStore, sdk_token_fingerprint};
use crate::config::{MuseChat, MuseConfig};
use crate::protocol::SessionState;
use crate::satellite::hardware::RingController;
use crate::satellite::{BLUEZ_MAIN_CONF, check_exchange_mtu};

/// Success.
pub const EXIT_OK: u8 = 0;
/// A failure: nothing (or maybe nothing) was delivered.
pub const EXIT_FAILURE: u8 = 1;
/// Sent, but no complete answer.
pub const EXIT_NO_ANSWER: u8 = 3;

/// Longest the CLI waits for reply audio after the answer.
const TTS_WAIT: Duration = Duration::from_secs(60);

/// What a command says and how it ends.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
}

impl Report {
    fn failure(stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: ensure_newline(stderr.into()),
            code: EXIT_FAILURE,
        }
    }

    /// Write the report to the real stdout and stderr.
    pub fn print(&self) {
        if !self.stdout.is_empty() {
            print!("{}", self.stdout);
        }
        if !self.stderr.is_empty() {
            eprint!("{}", self.stderr);
        }
    }
}

fn ensure_newline(mut s: String) -> String {
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

/// How the pairing looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingStatus {
    NotPaired,
    /// `pairing.json` exists but cannot be used.
    Unusable(&'static str),
    Paired {
        /// The account name, middle hidden.
        account: Option<String>,
        /// Time since the device token was saved (`None`: unknown).
        token_age: Option<Duration>,
        refresh_due: bool,
        /// Paired with an SDK token other than the configured one.
        other_sdk_token: bool,
        preferred_vm: Option<String>,
    },
}

/// What `dotdot muse status` shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    pub version: String,
    pub node_id: String,
    pub state_dir: PathBuf,
    pub sdk_token: String,
    pub pairing: PairingStatus,
    pub clock_sane: bool,
    pub chat: &'static str,
}

/// `user@example.com` as `u***@example.com`; a name without `@` keeps its
/// first two characters.
pub fn redact_username(name: &str) -> String {
    let keep = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    match name.split_once('@') {
        Some((local, domain)) if !local.is_empty() => {
            format!("{}***@{domain}", keep(local, 1))
        }
        _ if name.is_empty() => "(unknown)".to_string(),
        _ => format!("{}***", keep(name, 2)),
    }
}

fn saved_at(pairing: &Pairing) -> Option<u64> {
    match pairing.access_token_saved_at.as_ref()? {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        _ => None,
    }
}

/// Gather the facts `status` shows. Reads state, never writes it (an identity
/// is made if the device has none yet).
pub fn status_report(
    store: &StateStore,
    sdk_token: Option<&str>,
    chat: MuseChat,
    now: SystemTime,
) -> Result<StatusReport, super::state::StateError> {
    let identity: Identity = store.identity()?;
    let pairing = store.load_pairing()?;
    let status = match pairing {
        None => PairingStatus::NotPaired,
        Some(p) => match p.problem() {
            Some(problem) => PairingStatus::Unusable(problem),
            None => {
                let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                PairingStatus::Paired {
                    account: p.username.as_deref().map(redact_username),
                    token_age: saved_at(&p)
                        .filter(|at| *at > 0)
                        .map(|at| Duration::from_secs(now_secs.saturating_sub(at))),
                    refresh_due: p.token_refresh_due(now),
                    other_sdk_token: p
                        .sdk_token_hint
                        .as_deref()
                        .is_some_and(|h| h != super::state::sdk_token_hint(sdk_token)),
                    preferred_vm: p.preferred_vm_id().map(str::to_string),
                }
            }
        },
    };
    Ok(StatusReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        node_id: identity.node_id(),
        state_dir: store.dir().to_path_buf(),
        sdk_token: sdk_token_fingerprint(sdk_token),
        pairing: status,
        clock_sane: clock_is_sane(now),
        chat: chat.as_str(),
    })
}

fn human_age(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        _ => format!("{}h {}m", s / 3600, (s % 3600) / 60),
    }
}

/// The text of `dotdot muse status`.
pub fn render_status(r: &StatusReport) -> String {
    let mut out = String::new();
    let mut line = |label: &str, value: String| {
        out.push_str(&format!("{label:<13} {value}\n"));
    };
    line("version:", r.version.clone());
    line("state dir:", r.state_dir.display().to_string());
    line("node id:", r.node_id.clone());
    line("SDK token:", r.sdk_token.clone());
    match &r.pairing {
        PairingStatus::NotPaired => {
            line(
                "paired:",
                "no. Pair the device first (`dotdot muse pair`).".into(),
            );
        }
        PairingStatus::Unusable(problem) => {
            line(
                "paired:",
                format!("no. {problem} Pair the device again (`dotdot muse pair --force`)."),
            );
        }
        PairingStatus::Paired {
            account,
            token_age,
            refresh_due,
            other_sdk_token,
            preferred_vm,
        } => {
            line(
                "paired:",
                if *other_sdk_token {
                    "yes, with another SDK token; pair again to use the configured one".into()
                } else {
                    "yes".into()
                },
            );
            line(
                "account:",
                account.clone().unwrap_or_else(|| "(unknown)".into()),
            );
            line(
                "token age:",
                match token_age {
                    Some(age) => format!(
                        "{} (rotates at {}){}",
                        human_age(*age),
                        human_age(TOKEN_REFRESH_AGE),
                        if *refresh_due { ", due now" } else { "" }
                    ),
                    None => "unknown (rotates on the next connect)".into(),
                },
            );
            line(
                "preferred VM:",
                preferred_vm
                    .clone()
                    .unwrap_or_else(|| "(the account default)".into()),
            );
        }
    }
    line(
        "clock:",
        if r.clock_sane {
            "set".into()
        } else {
            "not set (before 2026): the service will not contact Muse until it is".into()
        },
    );
    line("chat:", r.chat.to_string());
    out
}

/// Build the production service for `config`'s state.
pub fn build_service(
    store: StateStore,
    config: &MuseConfig,
    sdk_token: Option<String>,
) -> Result<MuseService<NoCommands>, String> {
    let identity = store.identity().map_err(|e| e.to_string())?;
    let mut svc = ServiceConfig::new(store);
    svc.sdk_token = sdk_token;
    svc.display_name = config.display_name.clone();
    svc.model_id = config.model_id.clone();
    svc.model_name = config.model_name.clone();
    let account = HttpAccount::new(super::api::ApiClient::new().map_err(|e| e.to_string())?);
    Service::new(svc, identity, account, LinkServe::new(Arc::new(NoCommands)))
        .map_err(|e| e.to_string())
}

/// `dotdot muse status`; with `live`, also connect once and check that Muse
/// accepts the registration (do not do that beside a running service).
pub async fn status(
    store: StateStore,
    config: &MuseConfig,
    sdk_token: Option<String>,
    live: bool,
) -> Report {
    let blocking_store = store.clone();
    let token = sdk_token.clone();
    let chat = config.chat;
    let report = tokio::task::spawn_blocking(move || {
        status_report(&blocking_store, token.as_deref(), chat, SystemTime::now())
    })
    .await
    .expect("status does not panic");
    let report = match report {
        Ok(r) => r,
        Err(e) => return Report::failure(format!("Could not read the Muse state: {e}")),
    };
    let mut out = render_status(&report);
    if live {
        match build_service(store, config, sdk_token) {
            Err(e) => return Report::failure(format!("{out}live:         {e}")),
            Ok(service) => out.push_str(&live_line(&service).await),
        }
    }
    Report {
        stdout: out,
        stderr: String::new(),
        code: EXIT_OK,
    }
}

/// Connect once and describe how it went, in `status`'s format.
pub async fn live_line<H: CommandHandler>(service: &MuseService<H>) -> String {
    match service.open_session().await {
        Ok(session) => {
            let mut name = None;
            for _ in 0..50 {
                name = session.muse_name();
                if name.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            session.stop().await;
            match name {
                Some(n) => format!(
                    "live:         registered (Muse: {})\n",
                    super::link::printable(&n)
                ),
                None => "live:         registered\n".to_string(),
            }
        }
        Err(e) => format!("live:         not registered: {e}\n"),
    }
}

// ---------------------------------------------------------------------------
// pair
// ---------------------------------------------------------------------------

/// What `dotdot muse pair` was asked.
#[derive(Debug, Clone)]
pub struct PairArgs {
    /// Pair again even if a saved pairing already exists.
    pub force: bool,
    /// How long the Bluetooth LE setup window stays open.
    pub timeout: Duration,
    /// Nura LED ring FIFO path (silently ignored on hosts without it).
    pub ring_control_fifo: PathBuf,
}

/// Instructions printed as soon as Bluetooth LE advertising starts.
pub fn render_pair_banner(window: &SetupWindow) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Advertising over Bluetooth LE as {} for {}.\n",
        window.ble_name,
        human_age(window.timeout)
    ));
    out.push_str(
        "In the Muse app, enable Settings > Devices > Developer mode > Allow community devices,\n\
         then add a device and select the name above.\n",
    );
    if !window.has_sdk_token {
        out.push_str(
            "Warning: no SDK token is configured (MUSE_SDK_TOKEN); gadgets without one may be\n\
             rejected. Create one at https://gadgets.muse.ai and place it in .env.\n",
        );
    }
    out.push_str("Press Ctrl-C to cancel.\n");
    out
}

/// Final user-facing report for a pairing outcome.
pub fn pair_outcome_report(outcome: PairOutcome, ble_name: Option<&str>) -> Report {
    match outcome {
        PairOutcome::Paired => Report {
            stdout: match ble_name {
                Some(name) => format!(
                    "Paired as {name}. Run `dotdot muse status` to inspect the saved pairing.\n"
                ),
                None => "Paired. Run `dotdot muse status` to inspect the saved pairing.\n".into(),
            },
            stderr: String::new(),
            code: EXIT_OK,
        },
        PairOutcome::AlreadyPaired => Report::failure(
            "Already paired. Pass --force to pair again, or run `dotdot muse unpair` first.",
        ),
        PairOutcome::InvalidSdkToken => Report::failure(
            "Invalid SDK token: expected a well-formed `mgst_...` token from https://gadgets.muse.ai.",
        ),
        PairOutcome::WindowClosed => {
            Report::failure("Pairing window closed without completing pairing.")
        }
    }
}

/// RAII guard that starts the pairing animation on Nura's LED ring and clears
/// it on drop, even on timeout, cancellation or error.
struct RingGuard {
    ring: RingController,
}

impl RingGuard {
    fn start(fifo_path: &Path) -> Self {
        let ring = RingController::new(fifo_path);
        if let Err(err) = ring.set_state(SessionState::Connecting) {
            tracing::debug!(error = %err, "Could not start pairing ring animation");
        }
        Self { ring }
    }
}

impl Drop for RingGuard {
    fn drop(&mut self) {
        if let Err(err) = self.ring.clear() {
            tracing::debug!(error = %err, "Could not clear pairing ring animation");
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

/// Drive an open pairing window until pairing finishes, times out, or `cancel`
/// resolves, forwarding advertisement paired-flag transitions to `on_paired`.
async fn drive_pair_window<A, F, Fut, C>(
    controller: &Arc<SetupController<A>>,
    events: tokio::sync::mpsc::Receiver<BleEvent>,
    mut on_paired: F,
    cancel: C,
) -> Option<PairOutcome>
where
    A: Account + 'static,
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = ()>,
    C: Future<Output = ()>,
{
    let mut paired_rx = controller.paired();
    let mut paired_open = true;
    let window_fut = run_window(controller, events);
    tokio::pin!(window_fut);
    tokio::pin!(cancel);

    loop {
        tokio::select! {
            biased;
            outcome = &mut window_fut => return Some(outcome),
            _ = &mut cancel => return None,
            changed = paired_rx.changed(), if paired_open => {
                if changed.is_ok() {
                    let is_paired = *paired_rx.borrow_and_update();
                    on_paired(is_paired).await;
                } else {
                    paired_open = false;
                }
            }
        }
    }
}

/// `dotdot muse pair`: advertise over Bluetooth LE and run the Muse pairing v5
/// setup flow until the phone completes provisioning, the window expires, or
/// the user cancels with Ctrl-C.
pub async fn pair(store: StateStore, sdk_token: Option<String>, args: &PairArgs) -> Report {
    let blocking_store = store.clone();
    let token_for_preflight = sdk_token.clone();
    let force = args.force;
    let preflight_res = tokio::task::spawn_blocking(move || {
        let already_paired = blocking_store
            .load_json(PAIRING_FILE)?
            .is_some_and(|m| !m.is_empty());
        let pre = preflight(&blocking_store, token_for_preflight.as_deref(), force)?;
        Ok::<_, super::state::StateError>((pre, already_paired))
    })
    .await
    .expect("preflight does not panic");

    let (identity, already_paired) = match preflight_res {
        Err(e) => return Report::failure(format!("Could not read the Muse state: {e}")),
        Ok((Preflight::Blocked(outcome), _)) => return pair_outcome_report(outcome, None),
        Ok((Preflight::Ready(identity), already_paired)) => (identity, already_paired),
    };

    let api = match super::api::ApiClient::new() {
        Ok(client) => client,
        Err(e) => return Report::failure(format!("Could not initialize the Muse API client: {e}")),
    };

    let (mtu_status, mtu_detail) = check_exchange_mtu(Path::new(BLUEZ_MAIN_CONF));
    if mtu_status != "OK" {
        eprintln!("Warning: {mtu_detail}");
    }
    if !clock_is_sane(SystemTime::now()) {
        eprintln!(
            "Warning: the system clock is before 2026; token verification over HTTPS may fail until NTP syncs."
        );
    }

    let ble_name = identity.ble_name();
    let conn = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            return Report::failure(format!(
                "Could not connect to the system D-Bus (is dbus running?): {e}"
            ));
        }
    };
    let (server, events) = match GattServer::start(conn, &ble_name, already_paired).await {
        Ok(started) => started,
        Err(e) => return Report::failure(format!("Could not start Bluetooth LE pairing: {e}")),
    };

    let mut setup_cfg = SetupConfig::new(store, identity, env!("CARGO_PKG_VERSION"));
    setup_cfg.sdk_token = sdk_token;
    setup_cfg.window = args.timeout;
    setup_cfg.paired = already_paired;
    let controller = SetupController::new(
        setup_cfg,
        Arc::new(HttpAccount::new(api)),
        Arc::new(SystemNetwork::default()),
        Arc::new(server.handle()),
    );

    let window = controller.window();
    print!("{}", render_pair_banner(&window));
    let ring = RingGuard::start(&args.ring_control_fifo);

    let server_ref = &server;
    let outcome = drive_pair_window(
        &controller,
        events,
        |is_paired| async move {
            if let Err(err) = server_ref.set_paired(is_paired).await {
                tracing::warn!("could not update advertisement paired flag: {err}");
            }
        },
        shutdown_signal(),
    )
    .await;

    if outcome.is_none() {
        controller.pairing().reset();
    }
    drop(controller);
    server.stop().await;
    drop(ring);

    match outcome {
        Some(outcome) => pair_outcome_report(outcome, Some(&window.ble_name)),
        None => Report::failure("Pairing cancelled."),
    }
}

// ---------------------------------------------------------------------------
// unpair
// ---------------------------------------------------------------------------

/// `dotdot muse unpair`: remove the pairing and the owner's data
/// (`dot.json`); the device identity stays. Muse is not told: remove the
/// device in the Muse app too. A running service is not signalled either, as
/// in the SDK.
pub fn unpair(store: &StateStore) -> Report {
    match store.load_pairing() {
        Err(e) => Report::failure(format!("Could not read the pairing: {e}")),
        Ok(None) => Report {
            stdout: "Not paired; nothing to remove.\n".into(),
            ..Report::default()
        },
        Ok(Some(pairing)) => match store.forget_owner_of(&pairing) {
            Ok(_) => Report {
                stdout: "Pairing and the owner's data removed. The device identity is kept.\n\
                         Also remove the device in the Muse app to revoke its tokens.\n"
                    .into(),
                ..Report::default()
            },
            Err(e) => Report::failure(format!("Could not remove the pairing: {e}")),
        },
    }
}

// ---------------------------------------------------------------------------
// ask
// ---------------------------------------------------------------------------

/// What `dotdot muse ask` was asked.
#[derive(Debug, Clone)]
pub struct AskArgs {
    /// The question, or a caption for the voice note.
    pub text: Option<String>,
    /// A WAV voice note to send.
    pub wav: Option<PathBuf>,
    /// Where to write the reply's MP3 (asks Muse for a voice reply).
    pub out: Option<PathBuf>,
    pub wait: Duration,
}

/// The report for a finished wait, without the audio.
pub fn answer_report(result: &Result<Answer, AskError>) -> Report {
    match result {
        Err(e) => Report::failure(if e.maybe_delivered() {
            format!("May not have been delivered: {e}")
        } else {
            format!("Not delivered: {e}")
        }),
        Ok(answer) => match &answer.reply {
            None => Report {
                stderr: format!(
                    "Sent to your Muse, but got no answer: {}\n",
                    answer.detail.as_deref().unwrap_or("no detail")
                ),
                code: EXIT_NO_ANSWER,
                ..Report::default()
            },
            Some(text) => {
                let mut report = Report::default();
                if text.is_empty() {
                    report
                        .stderr
                        .push_str("Muse finished without a text answer.\n");
                } else {
                    report.stdout = ensure_newline(text.clone());
                }
                if answer.partial {
                    report.stderr.push_str(&format!(
                        "Muse was still answering: {}\n",
                        answer.detail.as_deref().unwrap_or("no detail")
                    ));
                    report.code = EXIT_NO_ANSWER;
                }
                report
            }
        },
    }
}

fn read_wav(path: &Path) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() == 0 {
        return Err(format!("{} is empty", path.display()));
    }
    if meta.len() > MAX_VOICE_BYTES as u64 {
        return Err(format!(
            "{} is {} bytes; a voice note may be at most {} bytes (2 MiB of WAV)",
            path.display(),
            meta.len(),
            MAX_VOICE_BYTES
        ));
    }
    let wav = std::fs::read(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    if !(wav.len() >= 12 && &wav[..4] == b"RIFF" && &wav[8..12] == b"WAVE") {
        return Err(format!("{} is not a WAV file", path.display()));
    }
    Ok(wav)
}

/// `dotdot muse ask`: connect once, send, wait for the answer, disconnect.
///
/// Do not run it beside a running service: Muse knows the device by one node
/// id, so the two links would take turns.
pub async fn ask<H: CommandHandler>(
    service: &MuseService<H>,
    chat: MuseChat,
    args: &AskArgs,
) -> Report {
    let caption = args.text.clone().unwrap_or_default();
    let voice_reply = args.out.is_some();
    let outgoing = match &args.wav {
        Some(path) => {
            let wav = match read_wav(path) {
                Ok(w) => w,
                Err(e) => return Report::failure(e),
            };
            Outgoing::Voice {
                wav,
                message: caption,
                modality: voice_reply.then(|| "voice".to_string()),
                device: None,
            }
        }
        None => {
            if caption.trim().is_empty() {
                return Report::failure("Nothing to send: give a question or --wav.");
            }
            Outgoing::Text {
                message: caption,
                modality: if voice_reply { "voice" } else { "text" }.to_string(),
                device: None,
            }
        }
    };

    let session = match service.open_session().await {
        Ok(s) => s,
        Err(e) => return Report::failure(format!("Could not connect to Muse: {e}")),
    };
    let session_id = match chat {
        MuseChat::Main => None,
        MuseChat::Dedicated => {
            let store = service.config().state.clone();
            match tokio::task::spawn_blocking(move || store.dot_state())
                .await
                .expect("dot_state does not panic")
            {
                Ok(state) => Some(state.chat_id),
                Err(e) => {
                    session.stop().await;
                    return Report::failure(format!("Could not read the chat id: {e}"));
                }
            }
        }
    };

    let result = send_and_wait(&session, &outgoing, session_id.as_deref(), args.wait).await;
    let mut report = answer_report(&result);
    if let (Some(out), Ok(answer)) = (&args.out, &result)
        && answer.reply.is_some()
    {
        let audio = match &answer.reply_message_id {
            None => Err("Muse's answer has no message to speak".to_string()),
            Some(id) => fetch_tts(&session, id, TTS_WAIT)
                .await
                .map_err(|e| e.to_string()),
        };
        match audio {
            Ok(bytes) if !bytes.is_empty() => match std::fs::write(out, &bytes) {
                Ok(()) => report.stderr.push_str(&format!(
                    "Wrote {} bytes of audio to {}\n",
                    bytes.len(),
                    out.display()
                )),
                Err(e) => {
                    report
                        .stderr
                        .push_str(&format!("Could not write {}: {e}\n", out.display()));
                    report.code = report.code.max(EXIT_FAILURE);
                }
            },
            Ok(_) => {
                report
                    .stderr
                    .push_str("Muse sent no audio for the answer.\n");
                report.code = report.code.max(EXIT_NO_ANSWER);
            }
            Err(e) => {
                report
                    .stderr
                    .push_str(&format!("Could not get the spoken answer: {e}\n"));
                report.code = report.code.max(EXIT_NO_ANSWER);
            }
        }
    }
    session.stop().await;
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::state::{Identity, Pairing};

    const NOW: u64 = 1_796_947_200;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }

    fn store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("muse"));
        store.identity_with(|| "02:00:00:ab:cd:ef".into()).unwrap();
        (dir, store)
    }

    fn paired(store: &StateStore, age_secs: u64) -> Pairing {
        let mut p = Pairing::new("SECRET-ACCESS", "SECRET-REFRESH", "gadget-abcdef");
        p.username = Some("someone@example.com".into());
        p.access_token_saved_at = Some(Value::from(NOW - age_secs));
        p.preferred_vm_id = Some("vm-7".into());
        store.save_pairing(&p).unwrap();
        p
    }

    /// Collapse runs of spaces, so tests do not depend on column widths.
    fn squash(text: &str) -> String {
        text.split(' ')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn usernames_are_redacted() {
        assert_eq!(redact_username("someone@example.com"), "s***@example.com");
        assert_eq!(redact_username("someone"), "so***");
        assert_eq!(redact_username("@odd"), "@o***");
        assert_eq!(redact_username(""), "(unknown)");
    }

    #[test]
    fn status_of_an_unpaired_device() {
        let (_d, store) = store();
        let r = status_report(&store, None, MuseChat::Dedicated, now()).unwrap();
        assert_eq!(r.pairing, PairingStatus::NotPaired);
        assert_eq!(r.node_id, "gadget-abcdef");
        let text = squash(&render_status(&r));
        assert!(text.contains("node id: gadget-abcdef"), "{text}");
        assert!(text.contains("paired: no."), "{text}");
        assert!(text.contains("SDK token: none"), "{text}");
        assert!(text.contains("clock: set"), "{text}");
    }

    #[test]
    fn status_of_a_paired_device_shows_no_secret() {
        let (_d, store) = store();
        paired(&store, 3 * 3600 + 120);
        let token = "mgst_0123456789abcdefghijklmnopqrstuvwxyz0123";
        let r = status_report(&store, Some(token), MuseChat::Main, now()).unwrap();
        let text = squash(&render_status(&r));
        for secret in ["SECRET-ACCESS", "SECRET-REFRESH", "someone@", token] {
            assert!(!text.contains(secret), "{secret} leaked:\n{text}");
        }
        assert!(text.contains("s***@example.com"), "{text}");
        assert!(text.contains("3h 2m (rotates at 3h 0m), due now"), "{text}");
        assert!(text.contains("preferred VM: vm-7"), "{text}");
        assert!(text.contains("chat: main"), "{text}");
        assert!(text.contains("chars, sha256"), "{text}");
        // Not enough of the token for anyone to use.
        assert!(!text.contains(&token[..8]));
    }

    #[test]
    fn status_notes_a_stale_sdk_token_an_unusable_pairing_and_a_wrong_clock() {
        let (_d, store) = store();
        let mut p = paired(&store, 60);
        p.sdk_token_hint = Some(crate::muse::state::sdk_token_hint(Some("mgst_oldoldold")));
        store.save_pairing(&p).unwrap();
        let r = status_report(&store, Some("mgst_newnewnew"), MuseChat::Dedicated, now()).unwrap();
        assert!(render_status(&r).contains("yes, with another SDK token"));

        let mut bad = Pairing::new("a", "r", "gadget-abcdef");
        bad.node_id = None;
        store.save_pairing(&bad).unwrap();
        let r = status_report(&store, None, MuseChat::Dedicated, now()).unwrap();
        let text = squash(&render_status(&r));
        assert!(text.contains("no. Saved pairing has no node id"), "{text}");

        let r = status_report(
            &store,
            None,
            MuseChat::Dedicated,
            UNIX_EPOCH + Duration::from_secs(1_262_304_000),
        )
        .unwrap();
        assert!(render_status(&r).contains("not set (before 2026)"));
    }

    #[test]
    fn unpair_removes_the_owner_and_keeps_the_identity() {
        let (_d, store) = store();
        paired(&store, 10);
        store.dot_state().unwrap();
        let report = unpair(&store);
        assert_eq!(report.code, EXIT_OK);
        assert!(
            report
                .stdout
                .contains("Pairing and the owner's data removed")
        );
        assert!(store.load_pairing().unwrap().is_none());
        assert!(store.load_dot_state().unwrap().is_none());
        let id: Identity = store.identity().unwrap();
        assert_eq!(id.mac(), "02:00:00:ab:cd:ef");
        // Twice is fine.
        let again = unpair(&store);
        assert_eq!(again.code, EXIT_OK);
        assert!(again.stdout.contains("Not paired"));
    }

    fn answer(reply: Option<&str>, partial: bool, detail: Option<&str>) -> Answer {
        Answer {
            reply: reply.map(str::to_string),
            partial,
            detail: detail.map(str::to_string),
            reply_message_id: None,
        }
    }

    #[test]
    fn answers_map_to_the_sdks_exit_codes() {
        let cases: Vec<(Result<Answer, AskError>, u8, &str, &str)> = vec![
            (Ok(answer(Some("Four."), false, None)), 0, "Four.\n", ""),
            (
                Ok(answer(Some(""), false, None)),
                0,
                "",
                "Muse finished without a text answer.\n",
            ),
            (
                Ok(answer(Some("Fo"), true, Some("no answer within 5 seconds"))),
                3,
                "Fo\n",
                "Muse was still answering: no answer within 5 seconds\n",
            ),
            (
                Ok(answer(None, false, Some("Muse closed the reply stream"))),
                3,
                "",
                "Sent to your Muse, but got no answer: Muse closed the reply stream\n",
            ),
            (
                Err(AskError::NotSent("could not follow".into())),
                1,
                "",
                "Not delivered: could not follow\n",
            ),
            (
                Err(AskError::Rejected("HTTP 400".into())),
                1,
                "",
                "Not delivered: HTTP 400\n",
            ),
            (
                Err(AskError::SentUnknown("no ack".into())),
                1,
                "",
                "May not have been delivered: no ack\n",
            ),
        ];
        for (result, code, stdout, stderr) in cases {
            let r = answer_report(&result);
            assert_eq!(
                (r.code, r.stdout.as_str(), r.stderr.as_str()),
                (code, stdout, stderr)
            );
        }
    }

    #[test]
    fn a_voice_file_is_checked_before_anything_is_sent() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("q.wav");
        assert!(read_wav(&p).unwrap_err().starts_with("Could not read"));
        std::fs::write(&p, b"").unwrap();
        assert!(read_wav(&p).unwrap_err().ends_with("is empty"));
        std::fs::write(&p, b"not a wav file at all").unwrap();
        assert!(read_wav(&p).unwrap_err().ends_with("is not a WAV file"));
        std::fs::write(&p, vec![0u8; MAX_VOICE_BYTES + 1]).unwrap();
        assert!(read_wav(&p).unwrap_err().contains("at most"));
        let mut wav = b"RIFF\0\0\0\0WAVEfmt ".to_vec();
        wav.extend_from_slice(&[0; 32]);
        std::fs::write(&p, &wav).unwrap();
        assert_eq!(read_wav(&p).unwrap(), wav);
        assert!(
            read_wav(dir.path())
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    #[test]
    fn pair_banner_shows_ble_name_timeout_and_missing_token_warning() {
        let with_token = SetupWindow {
            ble_name: "MuseGadgetabcdef".into(),
            timeout: Duration::from_secs(600),
            has_sdk_token: true,
        };
        let text = render_pair_banner(&with_token);
        assert!(text.contains("MuseGadgetabcdef"), "{text}");
        assert!(text.contains("10m"), "{text}");
        assert!(!text.contains("Warning: no SDK token"), "{text}");

        let without_token = SetupWindow {
            has_sdk_token: false,
            ..with_token
        };
        let warn_text = render_pair_banner(&without_token);
        assert!(warn_text.contains("Warning: no SDK token"), "{warn_text}");
    }

    #[test]
    fn pair_outcomes_map_to_reports_and_exit_codes() {
        let paired = pair_outcome_report(PairOutcome::Paired, Some("MuseGadgetabcdef"));
        assert_eq!(paired.code, EXIT_OK);
        assert!(paired.stdout.contains("MuseGadgetabcdef"));
        assert!(paired.stderr.is_empty());

        let already = pair_outcome_report(PairOutcome::AlreadyPaired, None);
        assert_eq!(already.code, EXIT_FAILURE);
        assert!(already.stderr.contains("--force"));

        let bad_token = pair_outcome_report(PairOutcome::InvalidSdkToken, None);
        assert_eq!(bad_token.code, EXIT_FAILURE);
        assert!(bad_token.stderr.contains("mgst_"));

        let closed = pair_outcome_report(PairOutcome::WindowClosed, Some("MuseGadgetabcdef"));
        assert_eq!(closed.code, EXIT_FAILURE);
        assert!(closed.stderr.contains("closed"));
    }

    #[tokio::test]
    async fn pair_preflight_blocks_when_already_paired_or_token_invalid() {
        let (_d, store) = store();
        let args = PairArgs {
            force: false,
            timeout: Duration::from_secs(60),
            ring_control_fifo: store.dir().join("missing-ring"),
        };

        let bad = pair(store.clone(), Some("not-a-valid-token".into()), &args).await;
        assert_eq!(bad.code, EXIT_FAILURE);
        assert!(bad.stderr.contains("Invalid SDK token"), "{}", bad.stderr);

        paired(&store, 10);
        let already = pair(store, None, &args).await;
        assert_eq!(already.code, EXIT_FAILURE);
        assert!(already.stderr.contains("--force"), "{}", already.stderr);
    }

    #[tokio::test(start_paused = true)]
    async fn drive_pair_window_cancels_cleanly_and_times_out() {
        use crate::muse::api::{DeviceTokens, Vm};
        use crate::muse::ble::BleTransport;
        use crate::muse::ble::setup::{BoxFuture, Network, WifiEntry};

        struct DummyAccount;
        impl Account for DummyAccount {
            async fn fetch_vms(&self, _access_token: &str, _root: &str) -> (Vec<Vm>, Option<u16>) {
                (vec![], Some(500))
            }

            async fn refresh_device_token(
                &self,
                _refresh_token: &str,
                _device_id: &str,
                _root: &str,
                _sdk_token: Option<&str>,
            ) -> (Option<DeviceTokens>, Option<u16>) {
                (None, Some(500))
            }
        }

        struct DummyNetwork;
        impl Network for DummyNetwork {
            fn is_online(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn current_connection(&self) -> BoxFuture<'_, WifiEntry> {
                Box::pin(async { WifiEntry::current(Some("TestNet".into())) })
            }
        }

        struct DummyTransport;
        impl BleTransport for DummyTransport {
            fn send_packets(&self, _packets: Vec<Vec<u8>>) {}
            fn mtu(&self) -> u16 {
                163
            }
            fn disconnect(&self, _delay: Duration) {}
        }

        let (_d, store) = store();
        let identity = store.identity().unwrap();
        let mut cfg = SetupConfig::new(store, identity, "0.1.1");
        cfg.window = Duration::from_secs(5);
        let controller = SetupController::new(
            cfg,
            Arc::new(DummyAccount),
            Arc::new(DummyNetwork),
            Arc::new(DummyTransport),
        );

        // Cancellation returns None before the timeout expires.
        let (_tx1, rx1) = tokio::sync::mpsc::channel(4);
        let cancelled = drive_pair_window(
            &controller,
            rx1,
            |_| async {},
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
            },
        )
        .await;
        assert_eq!(cancelled, None);

        // Letting the window expire returns Some(PairOutcome::WindowClosed).
        let (_tx2, rx2) = tokio::sync::mpsc::channel(4);
        let timed_out =
            drive_pair_window(&controller, rx2, |_| async {}, std::future::pending()).await;
        assert_eq!(timed_out, Some(PairOutcome::WindowClosed));
    }

    #[test]
    fn ring_guard_starts_and_clears_animation_on_fifo() {
        use std::ffi::CString;
        use std::fs::OpenOptions;
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("control");
        let c_path = CString::new(fifo_path.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");

        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_path)
            .unwrap();

        {
            let _guard = RingGuard::start(&fifo_path);
            let mut buf = [0u8; 64];
            let n = reader.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"play act_thinking\n");
        }

        let mut after = [0u8; 256];
        let n = reader.read(&mut after).unwrap();
        let text = std::str::from_utf8(&after[..n]).unwrap();
        assert!(text.contains("stop act_thinking\n"), "{text}");
    }
}
