// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/link_client.py
// and linux/src/musegadget/device_guide.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! The Muse link session: what a gadget says and does on top of a
//! [`Connection`].
//!
//! [`connection`](super::connection) carries HTTP over the Noise session. This
//! module adds the link semantics of the SDK's `LinkSession`:
//!
//! * [`DeviceDescription`]: the model checks of `protocols/DEVICE.md`, the
//!   `link.register` parameters and the optional `device.guide`;
//! * the control stream (`POST /api/gadget/control` on the gadget service):
//!   `link.register`, the registration reply, `link.invoke` dispatch (at most
//!   [`MAX_CONCURRENT_INVOKES`] at once, answered with `link.result`),
//!   `link.unpaired`, and the final [`Outcome`];
//! * the Muse's name from `GET /api/gadget/me`, read once after registering;
//! * device-originated requests: [`LinkSession::send_chat`],
//!   [`LinkSession::send_voice`], [`acknowledgement`],
//!   [`LinkSession::open_side_chat`], [`LinkSession::subscribe_chat`] and
//!   [`LinkSession::stream_tts`].
//!
//! Logging never includes parameters, payloads, chat text or tokens at info
//! level: only command names (through [`printable`]) and how an invoke ended.
//!
//! A session owns its [`Connection`]: when the link ends, whatever the reason,
//! the control stream is closed and then the connection, so a service that
//! reconnects builds a fresh session each time.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::Stream;
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinSet;

use super::connection::{
    ConnectError, ConnectOptions, Connection, Endpoint, HttpStream, HttpStreamOptions,
    REQUEST_TIMEOUT, RequestError, StreamLimits, StreamingRequest, quote_component,
};
use super::envelope::{Header, ServiceType};
use super::transport::{
    CONTROL_PATH, CONTROL_SERVICE, ChatEventDecoder, ControlError, ControlMessageDecoder,
    MAX_INBOUND_MESSAGE, MAX_SEND_BYTES, NdjsonError, encode_control_message,
};

pub const CHAT_PATH: &str = "/chat/stream";
/// The Gadget API's discovery call, which carries the Muse's name.
pub const GADGET_ME_PATH: &str = "/api/gadget/me";
pub const APP_ID: &str = "musegadget";
pub const MAX_CONCURRENT_INVOKES: usize = 4;
/// Largest chat event line from a subscription.
pub const MAX_CHAT_EVENT_BYTES: usize = super::transport::MAX_CHAT_EVENT_BYTES;
pub const MAX_TTS_BUFFER_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_VOICE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_MODEL_NAME_BYTES: usize = 128;
pub const DEVICE_GUIDE_COMMAND: &str = "device.guide";
pub const DEVICE_GUIDE_MAX_BYTES: usize = 4096;
/// Keeps a non-JSON reply's text to this many characters, like the SDK.
const MAX_REPLY_TEXT_CHARS: usize = 2000;
/// Matches JavaScript's `encodeURIComponent`, as the firmware does.
const COMMAND_FAILED: &str = "command failed";

// ---------------------------------------------------------------------------
// Errors and outcomes
// ---------------------------------------------------------------------------

/// How a link session ended (SDK `Outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The connection ended; reconnect normally.
    Closed,
    /// The edge refused the VM bearer; fetch the VMs again.
    AuthRejected,
    /// Authenticated but not allowed right now.
    Forbidden,
    /// The Muse removed this device.
    Unpaired,
    /// [`LinkSession::stop`] (or dropping every handle) ended it.
    Stopped,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "closed",
            Self::AuthRejected => "auth_rejected",
            Self::Forbidden => "forbidden",
            Self::Unpaired => "unpaired",
            Self::Stopped => "stopped",
        })
    }
}

/// Why a device description was refused (SDK `ValueError` from `check_model`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceError {
    #[error("model_id must be 1 to 64 lowercase letters, digits and hyphens")]
    ModelId,
    #[error("model_id must not start with muse- or esp-link: those are reserved")]
    ModelIdReserved,
    #[error(
        "model_name must be 1 to {MAX_MODEL_NAME_BYTES} printable ASCII characters, without \" or \\"
    )]
    ModelName,
    #[error("device guide is {0} bytes; it must be 1 to {DEVICE_GUIDE_MAX_BYTES}")]
    Guide(usize),
    #[error("commands must be a JSON object")]
    Commands,
}

/// Why a link operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("Muse session is not connected")]
    NotConnected,
    #[error(transparent)]
    Request(#[from] RequestError),
    /// A non-success status from a streamed request (SDK `HttpStreamError`).
    /// The response body is deliberately not kept.
    #[error("Muse request {path} failed: HTTP {status}")]
    Http { status: u16, path: String },
    /// Muse refused a `send_chat` or `send_voice` (SDK `RequestRejected`).
    #[error("Muse rejected conversation request: HTTP {}", .status.map_or("?".to_string(), |s| s.to_string()))]
    Rejected { status: Option<u16> },
    #[error("Muse did not acknowledge the request")]
    NoAcknowledgement,
    #[error("link.register exceeds the VM's control message budget")]
    RegisterTooLarge,
    #[error("link registration rejected")]
    RegistrationRejected,
    #[error("session ended before registration")]
    EndedBeforeRegistration,
    #[error("timed out")]
    Timeout,
    #[error("voice note must contain at most 2 MiB of WAV audio")]
    VoiceSize,
    #[error("Muse chat event exceeds 256 KiB")]
    ChatEventTooLarge,
}

/// Why [`LinkSession::connect`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectFailure {
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error(transparent)]
    Link(#[from] LinkError),
}

impl ConnectFailure {
    /// The [`Outcome`] a service loop acts on: a 401 on the upgrade is
    /// [`Outcome::AuthRejected`], a 403 is [`Outcome::Forbidden`], anything
    /// else [`Outcome::Closed`].
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Connect(ConnectError::AuthRejected) => Outcome::AuthRejected,
            Self::Connect(ConnectError::Forbidden) => Outcome::Forbidden,
            _ => Outcome::Closed,
        }
    }
}

// ---------------------------------------------------------------------------
// Device description
// ---------------------------------------------------------------------------

fn valid_model_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Printable ASCII (space to `~`) without `"` and `\`, so JSON never escapes it.
fn valid_model_name(name: &str) -> bool {
    (1..=MAX_MODEL_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && b != b'"' && b != b'\\')
}

/// The `device.guide` rules: 1 to 4096 bytes of UTF-8.
pub fn check_guide(guide: &str) -> Result<(), DeviceError> {
    if (1..=DEVICE_GUIDE_MAX_BYTES).contains(&guide.len()) {
        Ok(())
    } else {
        Err(DeviceError::Guide(guide.len()))
    }
}

/// Check a model id, model name and optional guide against `protocols/DEVICE.md`
/// (SDK `check_model`). Ids starting with `muse-` or `esp-link` are reserved
/// for Muse and the SDK's own boards.
pub fn check_model(
    model_id: &str,
    model_name: &str,
    guide: Option<&str>,
) -> Result<(), DeviceError> {
    if !valid_model_id(model_id) {
        return Err(DeviceError::ModelId);
    }
    if model_id.starts_with("muse-") || model_id.starts_with("esp-link") {
        return Err(DeviceError::ModelIdReserved);
    }
    if !valid_model_name(model_name) {
        return Err(DeviceError::ModelName);
    }
    if let Some(g) = guide {
        check_guide(g)?;
    }
    Ok(())
}

/// What `device.guide` is called in `commands_v2`.
fn guide_spec() -> Value {
    json!({
        "description": "This device's usage guide (Markdown): what it is, its controls and limits.",
        "required": {},
        "optional": {},
    })
}

/// The `link.register` identity of a gadget (SDK `DeviceDescription`).
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceDescription {
    node_id: String,
    display_name: String,
    version: String,
    commands: Map<String, Value>,
    model_id: String,
    model_name: String,
    guide: Option<String>,
}

impl DeviceDescription {
    /// `commands` is the `commands_v2` object (command name to spec). The
    /// model id and name are checked with [`check_model`].
    pub fn new(
        node_id: impl Into<String>,
        display_name: impl Into<String>,
        version: impl Into<String>,
        commands: Value,
        model_id: impl Into<String>,
        model_name: impl Into<String>,
    ) -> Result<Self, DeviceError> {
        let Value::Object(commands) = commands else {
            return Err(DeviceError::Commands);
        };
        let (model_id, model_name) = (model_id.into(), model_name.into());
        check_model(&model_id, &model_name, None)?;
        Ok(Self {
            node_id: node_id.into(),
            display_name: display_name.into(),
            version: version.into(),
            commands,
            model_id,
            model_name,
            guide: None,
        })
    }

    /// Add a `device.guide` (Markdown, 1 to 4096 bytes), answered locally.
    pub fn with_guide(mut self, guide: impl Into<String>) -> Result<Self, DeviceError> {
        let guide = guide.into();
        check_guide(&guide)?;
        self.guide = Some(guide);
        Ok(self)
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn guide(&self) -> Option<&str> {
        self.guide.as_deref()
    }

    /// The `params` of `link.register`.
    pub fn register_params(&self) -> Value {
        let mut commands = self.commands.clone();
        if self.guide.is_some() {
            commands.insert(DEVICE_GUIDE_COMMAND.into(), guide_spec());
        }
        json!({
            "node_id": self.node_id,
            "display_name": self.display_name,
            "platform": "linux",
            "version": self.version,
            "device_family": "gadget",
            "model_id": self.model_id,
            "metadata": {"model_name": self.model_name},
            "is_wakeup_supported": false,
            "commands_v2": commands,
        })
    }

    pub fn register_message(&self, request_id: &str) -> Value {
        json!({
            "type": "req", "id": request_id, "method": "link.register",
            "params": self.register_params(),
        })
    }

    /// The register message as sent on the control stream, or
    /// [`LinkError::RegisterTooLarge`] over the 256 KiB control budget.
    pub fn register_frame(&self, request_id: &str) -> Result<Vec<u8>, LinkError> {
        encode_control_message(&self.register_message(request_id))
            .map_err(|_: ControlError| LinkError::RegisterTooLarge)
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// Runs the commands Muse invokes on this device.
///
/// The result is a JSON object with `ok` and then `payload` or `error`. It is
/// sent back as `link.result` (its `method` and `id` are always the invoke's).
/// A panic, or a result that is not an object, becomes
/// `{"ok": false, "error": "command failed"}`: nothing about the failure
/// reaches Muse or the log.
///
/// `device.guide` is answered by the session when the description has a
/// guide and never reaches the handler.
pub trait CommandHandler: Send + Sync + 'static {
    fn run_command(
        &self,
        name: String,
        params: Value,
        timeout_ms: Option<u64>,
    ) -> impl Future<Output = Value> + Send;
}

// ---------------------------------------------------------------------------
// Replies
// ---------------------------------------------------------------------------

/// A buffered reply (SDK `request` result): `response` is the decoded JSON,
/// the text of a non-JSON reply (at most 2000 characters), or `null` when empty.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub ok: bool,
    pub status: u16,
    pub response: Value,
}

fn decode_reply(status: u16, body: &[u8]) -> Reply {
    let response = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body).unwrap_or_else(|_| {
            Value::String(
                String::from_utf8_lossy(body)
                    .chars()
                    .take(MAX_REPLY_TEXT_CHARS)
                    .collect(),
            )
        })
    };
    Reply {
        ok: (200..300).contains(&status),
        status,
        response,
    }
}

/// Muse's acknowledgement in a `send_chat` or `send_voice` reply: the reply
/// object. [`LinkError::Rejected`] when Muse refused, and
/// [`LinkError::NoAcknowledgement`] when it accepted without an object.
pub fn acknowledgement(reply: &Reply) -> Result<&Map<String, Value>, LinkError> {
    if !reply.ok {
        return Err(LinkError::Rejected {
            status: Some(reply.status),
        });
    }
    reply
        .response
        .as_object()
        .ok_or(LinkError::NoAcknowledgement)
}

/// Whether Muse has a side chat (SDK `SideChat`). When `exists` is false the
/// first `send_chat` to the id creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideChat {
    pub session_id: String,
    pub exists: bool,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// `text` with control and other non-printing characters replaced by `?`, so
/// it cannot forge log lines (SDK `printable`; this approximates Python's
/// `str.isprintable` with controls, separators other than a space, format
/// characters, private use and noncharacters).
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if is_printable(c) { c } else { '?' })
        .collect()
}

fn is_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    let n = c as u32;
    !(c.is_control()
        || c.is_whitespace()
        || matches!(n, 0xAD | 0x61C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E
            | 0x2060..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0xD800..=0xF8FF
            | 0xFDD0..=0xFDEF | 0xE0000..=0xE0FFF | 0xF0000..=0x10FFFF)
        || n & 0xFFFE == 0xFFFE)
}

/// Whether Python would call `value` true (an invoke's `id`, a register
/// reply's `error`).
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// How an invoke ended, for the log. Never its parameters, output or error,
/// which can echo them (SDK `describe_result`).
pub fn describe_result(result: &Value) -> String {
    if result.get("ok") != Some(&Value::Bool(true)) {
        return "failed".into();
    }
    if let Some(code) = result
        .get("payload")
        .and_then(|p| p.get("exit_code"))
        .and_then(Value::as_i64)
    {
        let timed_out = result
            .get("payload")
            .and_then(|p| p.get("timed_out"))
            .is_some_and(truthy);
        return format!(
            "ok, exit {code}{}",
            if timed_out { ", timed out" } else { "" }
        );
    }
    "ok".into()
}

/// The SDK's `_http_headers`: the caller's headers, a fresh `x-request-id`
/// and `x-app-id`.
pub fn http_headers(extra: &[Header]) -> Vec<Header> {
    let mut h = extra.to_vec();
    h.push(Header::new(
        "x-request-id",
        uuid::Uuid::new_v4().to_string(),
    ));
    h.push(Header::new("x-app-id", APP_ID));
    h
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

/// Registration progress, as [`LinkSession::wait_registered`] sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registration {
    Pending,
    Registered,
    Rejected,
    /// The session ended without a registration reply.
    Ended,
}

struct Shared {
    registration: watch::Sender<Registration>,
    muse_name: StdMutex<Option<String>>,
    subscribers: AtomicUsize,
}

/// Options of a [`LinkSession`].
#[derive(Clone, Default)]
pub struct LinkOptions {
    /// The invoke slots to use, so a service can share them across
    /// reconnects (a command still running when a session ends keeps its slot
    /// until it finishes). Default: a fresh [`MAX_CONCURRENT_INVOKES`].
    pub invoke_slots: Option<Arc<Semaphore>>,
}

struct Inner {
    conn: Connection,
    shared: Arc<Shared>,
    node_id: String,
    stop: watch::Sender<bool>,
    outcome: watch::Receiver<Option<Outcome>>,
}

/// A running link: the control stream on one [`Connection`] plus the
/// device-originated requests. Cheap to clone; the session ends when
/// [`stop`](Self::stop) is called or the last clone is dropped.
#[derive(Clone)]
pub struct LinkSession {
    inner: Arc<Inner>,
}

impl fmt::Debug for LinkSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkSession")
            .field("node_id", &self.inner.node_id)
            .field("outcome", &*self.inner.outcome.borrow())
            .finish()
    }
}

struct Ctx<H> {
    conn: Connection,
    device: DeviceDescription,
    handler: Arc<H>,
    shared: Arc<Shared>,
    slots: Arc<Semaphore>,
    control: StreamingRequest,
    send_lock: Mutex<()>,
    register_id: String,
}

impl LinkSession {
    /// Connect to the VM (upgrade, Noise handshake), then [`start`](Self::start).
    /// Failures map to outcomes through [`ConnectFailure::outcome`].
    pub async fn connect<H: CommandHandler>(
        endpoint: &Endpoint,
        vm_auth_token: &str,
        connect_opts: ConnectOptions,
        device: DeviceDescription,
        handler: Arc<H>,
        opts: LinkOptions,
    ) -> Result<Self, ConnectFailure> {
        // Refuse an oversized register before touching the network.
        device.register_frame(&uuid::Uuid::new_v4().to_string())?;
        let conn = Connection::connect(endpoint, vm_auth_token, connect_opts).await?;
        Ok(Self::start(conn, device, handler, opts).await?)
    }

    /// Run the link over an established connection: open the control stream
    /// and send `link.register`. The session takes over the connection and
    /// closes it when the link ends.
    pub async fn start<H: CommandHandler>(
        conn: Connection,
        device: DeviceDescription,
        handler: Arc<H>,
        opts: LinkOptions,
    ) -> Result<Self, LinkError> {
        let register_id = uuid::Uuid::new_v4().to_string();
        let frame = device.register_frame(&register_id)?;
        let control = conn
            .stream_request(
                "POST",
                CONTROL_PATH,
                &[],
                CONTROL_SERVICE,
                // A 4 MiB inbound message may sit unread for a moment.
                StreamLimits {
                    max_buffer_bytes: MAX_INBOUND_MESSAGE + 64 * 1024,
                    max_buffer_chunks: 1024,
                },
            )
            .await?;
        let (registration, _) = watch::channel(Registration::Pending);
        let shared = Arc::new(Shared {
            registration,
            muse_name: StdMutex::new(None),
            subscribers: AtomicUsize::new(0),
        });
        let node_id = device.node_id.clone();
        let ctx = Arc::new(Ctx {
            conn: conn.clone(),
            device,
            handler,
            shared: shared.clone(),
            slots: opts
                .invoke_slots
                .unwrap_or_else(|| Arc::new(Semaphore::new(MAX_CONCURRENT_INVOKES))),
            control,
            send_lock: Mutex::new(()),
            register_id,
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let (outcome_tx, outcome_rx) = watch::channel(None);
        tokio::spawn(async move {
            let outcome = run(ctx.clone(), frame, stop_rx).await;
            ctx.shared.registration.send_if_modified(|r| {
                let pending = *r == Registration::Pending;
                if pending {
                    *r = Registration::Ended;
                }
                pending
            });
            let _ = outcome_tx.send(Some(outcome));
        });
        Ok(Self {
            inner: Arc::new(Inner {
                conn,
                shared,
                node_id,
                stop: stop_tx,
                outcome: outcome_rx,
            }),
        })
    }

    /// The underlying connection, for requests this module does not wrap.
    pub fn connection(&self) -> &Connection {
        &self.inner.conn
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    /// The Muse's name, read once after registration. `None` until then, or
    /// when the VM did not answer with one.
    pub fn muse_name(&self) -> Option<String> {
        self.inner
            .shared
            .muse_name
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Whether a [`subscribe_chat`](Self::subscribe_chat) stream is open.
    pub fn is_chat_subscribed(&self) -> bool {
        self.inner.shared.subscribers.load(Ordering::Acquire) > 0
    }

    /// `Some` once the link has ended.
    pub fn outcome(&self) -> Option<Outcome> {
        *self.inner.outcome.borrow()
    }

    /// Wait until the link ends and say how.
    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    pub async fn wait(&self) -> Outcome {
        let mut rx = self.inner.outcome.clone();
        loop {
            if let Some(o) = *rx.borrow_and_update() {
                return o;
            }
            if rx.changed().await.is_err() {
                return Outcome::Closed;
            }
        }
    }

    /// End the link ([`Outcome::Stopped`] unless it ended some other way
    /// first) and wait for the connection to close.
    pub async fn stop(&self) -> Outcome {
        let _ = self.inner.stop.send(true);
        self.wait().await
    }

    /// Wait for the registration reply, not merely an open connection.
    pub async fn wait_registered(&self, timeout: Duration) -> Result<(), LinkError> {
        let mut rx = self.inner.shared.registration.subscribe();
        let wait = async {
            loop {
                let state = *rx.borrow_and_update();
                match state {
                    Registration::Registered => return Ok(()),
                    Registration::Rejected => return Err(LinkError::RegistrationRejected),
                    Registration::Ended => return Err(LinkError::EndedBeforeRegistration),
                    Registration::Pending => {}
                }
                if rx.changed().await.is_err() {
                    return Err(LinkError::EndedBeforeRegistration);
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| LinkError::Timeout)?
    }

    fn check_live(&self) -> Result<(), LinkError> {
        if self.inner.conn.is_closed() || self.outcome().is_some() {
            Err(LinkError::NotConnected)
        } else {
            Ok(())
        }
    }

    // -- Device-originated requests -------------------------------------------

    /// A buffered request for small JSON replies (SDK `request`), on
    /// `service` (the daemon for chat, the gadget API for `/api/gadget/`).
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &[Header],
        timeout: Duration,
        service: ServiceType,
    ) -> Result<Reply, LinkError> {
        let r = self
            .inner
            .conn
            .request(method, path, headers, body, service, timeout)
            .await?;
        Ok(decode_reply(r.status, &r.body))
    }

    async fn post_chat(&self, body: Value) -> Result<Reply, LinkError> {
        self.check_live()?;
        let body = serde_json::to_vec(&body).expect("a JSON value serializes");
        self.request(
            "POST",
            CHAT_PATH,
            &body,
            &http_headers(&[Header::new("Content-Type", "application/json")]),
            REQUEST_TIMEOUT,
            ServiceType::Daemon,
        )
        .await
    }

    /// Post a user message to the Muse as coming from this device (SDK
    /// `send_chat`). `session_id` targets a side chat (an id Muse has not seen
    /// starts one); without it the message goes to the main chat. Pass
    /// `output_modality` `"voice"` for a reply [`stream_tts`](Self::stream_tts)
    /// can speak; `device` `Some("mcu-wearable")` asks for short plain
    /// sentences for this request only.
    pub async fn send_chat(
        &self,
        message: &str,
        session_id: Option<&str>,
        output_modality: &str,
        device: Option<&str>,
    ) -> Result<Reply, LinkError> {
        let mut body = json!({
            "message": message,
            "output_modality": output_modality,
            "device_id": self.inner.node_id,
        });
        add_optional(&mut body, session_id, device);
        self.post_chat(body).await
    }

    /// Post a WAV voice note (at most 2 MiB), with `message` as a text item
    /// before the audio when it is not blank (SDK `send_voice`). Muse picks
    /// its usual reply format unless `output_modality` is set.
    pub async fn send_voice(
        &self,
        wav: &[u8],
        session_id: Option<&str>,
        message: &str,
        output_modality: Option<&str>,
        device: Option<&str>,
    ) -> Result<Reply, LinkError> {
        if wav.is_empty() || wav.len() > MAX_VOICE_BYTES {
            return Err(LinkError::VoiceSize);
        }
        let voice = json!({
            "type": "file", "mime_type": "audio/wav", "filename": "voice_note.wav",
            "data_base64": base64::engine::general_purpose::STANDARD.encode(wav),
        });
        let mut items = Vec::new();
        if !message.trim().is_empty() {
            items.push(json!({"type": "text", "text": message}));
        }
        items.push(voice);
        let mut body = json!({
            "message": message,
            "device_id": self.inner.node_id,
            "items": items,
        });
        if let Some(m) = output_modality {
            body["output_modality"] = json!(m);
        }
        add_optional(&mut body, session_id, device);
        self.post_chat(body).await
    }

    /// Look up the side chat `session_id` without reading its events: 2xx
    /// means it exists, 404 that it does not, anything else is
    /// [`LinkError::Http`].
    pub async fn open_side_chat(&self, session_id: &str) -> Result<SideChat, LinkError> {
        let stream = self
            .stream_subscribe(json!({"session_id": session_id}))
            .await?;
        let exists = match stream.status() {
            200..=299 => true,
            404 => false,
            status => return Err(http_error(status, SUBSCRIBE_PATH)),
        };
        drop(stream);
        Ok(SideChat {
            session_id: session_id.into(),
            exists,
        })
    }

    async fn stream_subscribe(&self, body: Value) -> Result<HttpStream, LinkError> {
        self.check_live()?;
        let body = serde_json::to_vec(&body).expect("a JSON value serializes");
        Ok(self
            .inner
            .conn
            .stream_http(
                "POST",
                SUBSCRIBE_PATH,
                &http_headers(&[
                    Header::new("Content-Type", "application/json"),
                    Header::new("Accept", "application/x-ndjson"),
                ]),
                &body,
                ServiceType::Daemon,
                HttpStreamOptions::default(),
            )
            .await?)
    }

    /// Open Muse's NDJSON chat subscription (SDK `subscribe_chat`). It returns
    /// once Muse has accepted the subscription, so events from then on reach
    /// the stream (the SDK's `opened` signal); a non-2xx status is
    /// [`LinkError::Http`]. Only `type == "event"` objects are yielded.
    pub async fn subscribe_chat(
        &self,
        session_id: Option<&str>,
    ) -> Result<ChatSubscription, LinkError> {
        let body = match session_id {
            Some(id) if !id.is_empty() => json!({"session_id": id}),
            _ => json!({}),
        };
        let stream = self.stream_subscribe(body).await?;
        if !(200..300).contains(&stream.status()) {
            return Err(http_error(stream.status(), SUBSCRIBE_PATH));
        }
        self.inner.shared.subscribers.fetch_add(1, Ordering::AcqRel);
        Ok(ChatSubscription {
            stream,
            decoder: ChatEventDecoder::new(),
            queue: VecDeque::new(),
            failed: None,
            done: false,
            _guard: SubscribedGuard(self.inner.shared.clone()),
        })
    }

    /// MP3 for a voice-modality assistant reply (SDK `stream_tts`): tries
    /// `/api/voice/tts-stream`, and `/voice/tts-stream` after a 404. At most
    /// 8 MiB may sit unread.
    pub async fn stream_tts(&self, message_id: &str) -> Result<TtsStream, LinkError> {
        self.check_live()?;
        let encoded = quote_component(message_id);
        let opts = HttpStreamOptions {
            max_buffer_bytes: MAX_TTS_BUFFER_BYTES,
            ..Default::default()
        };
        for prefix in ["/api/voice/tts-stream", "/voice/tts-stream"] {
            let path = format!("{prefix}?message_id={encoded}");
            let stream = self
                .inner
                .conn
                .stream_http(
                    "GET",
                    &path,
                    &http_headers(&[Header::new("Accept", "audio/mpeg")]),
                    b"",
                    ServiceType::Daemon,
                    opts,
                )
                .await?;
            if stream.status() == 404 && prefix == "/api/voice/tts-stream" {
                continue;
            }
            if !(200..300).contains(&stream.status()) {
                return Err(http_error(stream.status(), prefix));
            }
            return Ok(TtsStream { stream });
        }
        unreachable!("the fallback path returns or errors")
    }

    /// Open a bidirectional NDJSON realtime voice stream
    /// (`POST /voice/realtime?call_id=...`, M8).
    pub async fn open_voice_realtime(&self, call_id: &str) -> Result<StreamingRequest, LinkError> {
        self.check_live()?;
        let encoded = quote_component(call_id);
        let path = format!("/voice/realtime?call_id={encoded}");
        Ok(self
            .inner
            .conn
            .stream_request(
                "POST",
                &path,
                &http_headers(&[Header::new(
                    "Content-Type",
                    "application/x-ndjson; charset=utf-8",
                )]),
                ServiceType::Daemon,
                StreamLimits::default(),
            )
            .await?)
    }

    /// Explicitly close a realtime voice call (`POST /voice/end-call`, M8).
    pub async fn end_voice_call(
        &self,
        body: &Value,
        timeout: Duration,
    ) -> Result<Reply, LinkError> {
        let raw = serde_json::to_vec(body).expect("a JSON value serializes");
        self.request(
            "POST",
            "/voice/end-call",
            &raw,
            &http_headers(&[Header::new("Content-Type", "application/json")]),
            timeout,
            ServiceType::Daemon,
        )
        .await
    }
}

const SUBSCRIBE_PATH: &str = "/chat/subscribe";

fn http_error(status: u16, path: &str) -> LinkError {
    LinkError::Http {
        status,
        path: path.into(),
    }
}

fn add_optional(body: &mut Value, session_id: Option<&str>, device: Option<&str>) {
    if let Some(id) = session_id.filter(|s| !s.is_empty()) {
        body["session_id"] = json!(id);
    }
    if let Some(d) = device {
        body["device"] = json!(d);
    }
}

struct SubscribedGuard(Arc<Shared>);

impl Drop for SubscribedGuard {
    fn drop(&mut self) {
        self.0.subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Chat events from [`LinkSession::subscribe_chat`]. Dropping it cancels the
/// subscription.
pub struct ChatSubscription {
    stream: HttpStream,
    decoder: ChatEventDecoder,
    queue: VecDeque<Value>,
    failed: Option<LinkError>,
    done: bool,
    _guard: SubscribedGuard,
}

impl ChatSubscription {
    /// The next event, `Ok(None)` when Muse ended the subscription. An event
    /// line over 256 KiB is [`LinkError::ChatEventTooLarge`].
    pub async fn next_event(&mut self) -> Result<Option<Value>, LinkError> {
        loop {
            if let Some(e) = self.queue.pop_front() {
                return Ok(Some(e));
            }
            if let Some(err) = self.failed.take() {
                self.done = true;
                return Err(err);
            }
            if self.done {
                return Ok(None);
            }
            match self.stream.next_chunk().await? {
                Some(chunk) => {
                    let batch = self.decoder.feed(&chunk);
                    self.queue.extend(batch.items);
                    if let Some(NdjsonError::ChatEventTooLarge) = batch.error {
                        self.failed = Some(LinkError::ChatEventTooLarge);
                    }
                }
                None => {
                    self.done = true;
                    self.queue.extend(self.decoder.finish());
                }
            }
        }
    }

    pub fn into_stream(self) -> impl Stream<Item = Result<Value, LinkError>> {
        futures_util::stream::unfold(Some(self), |s| async move {
            let mut s = s?;
            match s.next_event().await {
                Ok(Some(e)) => Some((Ok(e), Some(s))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        })
    }
}

/// MP3 chunks from [`LinkSession::stream_tts`]. Dropping it cancels the request.
pub struct TtsStream {
    stream: HttpStream,
}

impl TtsStream {
    /// The next chunk (up to 16 KiB), `Ok(None)` at the end.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, LinkError> {
        Ok(self.stream.next_chunk().await?)
    }

    pub fn into_stream(self) -> impl Stream<Item = Result<Vec<u8>, LinkError>> {
        futures_util::stream::unfold(Some(self), |s| async move {
            let mut s = s?;
            match s.next_chunk().await {
                Ok(Some(c)) => Some((Ok(c), Some(s))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Control stream
// ---------------------------------------------------------------------------

async fn stopped(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return; // every handle is gone
        }
    }
}

async fn run<H: CommandHandler>(
    ctx: Arc<Ctx<H>>,
    register: Vec<u8>,
    mut stop: watch::Receiver<bool>,
) -> Outcome {
    let mut tasks = JoinSet::new();
    let outcome = control_loop(&ctx, register, &mut stop, &mut tasks).await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    ctx.control.close().await;
    ctx.conn.close().await;
    outcome
}

async fn control_loop<H: CommandHandler>(
    ctx: &Arc<Ctx<H>>,
    register: Vec<u8>,
    stop: &mut watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> Outcome {
    // A failed send is not the end yet: the read below says why (a refused
    // control stream is Forbidden, a reset or a closed connection is Closed).
    match send_raw(ctx, &register).await {
        Ok(()) => tracing::info!("sent link.register as {}", printable(ctx.device.node_id())),
        Err(e) => tracing::warn!("could not send link.register: {e}"),
    }
    let mut decoder = ControlMessageDecoder::new();
    let mut registered = false;
    loop {
        let read = tokio::select! {
            biased;
            _ = stopped(stop) => return Outcome::Stopped,
            r = ctx.control.read() => r,
        };
        if let Some(status) = ctx.control.status()
            && !(200..300).contains(&status)
        {
            tracing::warn!("{CONTROL_PATH} refused: HTTP {status}");
            return if status == 403 {
                Outcome::Forbidden
            } else {
                Outcome::Closed
            };
        }
        let chunk = match read {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                tracing::info!("control stream ended by VM");
                return Outcome::Closed;
            }
            Err(e) => {
                tracing::info!("control connection closed: {e}");
                return Outcome::Closed;
            }
        };
        let messages = match decoder.feed(&chunk) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!("control stream broken: {e}");
                return Outcome::Closed;
            }
        };
        for message in messages {
            if let Some(outcome) = handle(ctx, message, &mut registered, tasks) {
                return outcome;
            }
        }
    }
}

fn handle<H: CommandHandler>(
    ctx: &Arc<Ctx<H>>,
    message: Value,
    registered: &mut bool,
    tasks: &mut JoinSet<()>,
) -> Option<Outcome> {
    let is_reply = message.get("id").and_then(Value::as_str) == Some(ctx.register_id.as_str())
        && message.get("method").is_none_or(Value::is_null);
    if is_reply {
        if message.get("error").is_some_and(truthy)
            || message.get("ok") == Some(&Value::Bool(false))
        {
            ctx.shared.registration.send_replace(Registration::Rejected);
            tracing::error!("link.register rejected");
            return Some(Outcome::Forbidden);
        }
        tracing::info!("registered with the Muse");
        ctx.shared
            .registration
            .send_replace(Registration::Registered);
        if !*registered {
            *registered = true;
            let ctx = ctx.clone();
            tasks.spawn(async move { read_muse_name(&ctx).await });
        }
        return None;
    }
    if matches!(
        message.get("event").and_then(Value::as_str),
        Some("link.unpaired" | "node.unpaired")
    ) {
        tracing::warn!("the Muse removed this device");
        return Some(Outcome::Unpaired);
    }
    if message.get("method").and_then(Value::as_str) == Some("link.invoke") {
        let ctx = ctx.clone();
        tasks.spawn(async move { invoke(&ctx, message).await });
    }
    None
}

/// Send one control message, split into pieces the connection takes. The lock
/// keeps pieces of concurrent messages from interleaving.
async fn send_raw<H>(ctx: &Ctx<H>, encoded: &[u8]) -> Result<(), RequestError> {
    let _guard = ctx.send_lock.lock().await;
    for part in encoded.chunks(MAX_SEND_BYTES) {
        ctx.control.send_body(part, false).await?;
    }
    Ok(())
}

async fn read_muse_name<H>(ctx: &Ctx<H>) {
    let reply = ctx
        .conn
        .request(
            "GET",
            GADGET_ME_PATH,
            &http_headers(&[]),
            b"",
            CONTROL_SERVICE,
            REQUEST_TIMEOUT,
        )
        .await;
    let reply = match reply {
        Ok(r) => decode_reply(r.status, &r.body),
        Err(e) => {
            tracing::warn!("could not read the Muse's name: {e}");
            return;
        }
    };
    let name = reply
        .response
        .get("result")
        .and_then(|r| r.get("muse_name"))
        .and_then(Value::as_str);
    if !reply.ok {
        tracing::warn!("could not read the Muse's name: HTTP {}", reply.status);
    } else if let Some(name) = name.filter(|n| !n.trim().is_empty()) {
        *ctx.shared
            .muse_name
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(name.to_owned());
        tracing::info!("the Muse is called {}", printable(name));
    } else {
        tracing::warn!("the VM's reply carried no name for the Muse");
    }
}

fn failure_result() -> Value {
    json!({"ok": false, "error": COMMAND_FAILED})
}

/// `{"method": "link.result", "id": id, ...result}`, or a failure when the
/// result is not an object or does not fit the control budget.
fn result_message(id: &Value, result: Value) -> (Vec<u8>, Value) {
    if let Value::Object(fields) = &result {
        let mut message = Map::new();
        message.insert("method".into(), json!("link.result"));
        message.insert("id".into(), id.clone());
        for (k, v) in fields {
            if k != "method" && k != "id" {
                message.insert(k.clone(), v.clone());
            }
        }
        if let Ok(bytes) = encode_control_message(&Value::Object(message)) {
            return (bytes, result);
        }
    }
    let failed = failure_result();
    let mut message = Map::new();
    message.insert("method".into(), json!("link.result"));
    message.insert("id".into(), id.clone());
    message.insert("ok".into(), json!(false));
    message.insert("error".into(), json!(COMMAND_FAILED));
    let bytes = encode_control_message(&Value::Object(message))
        .expect("a short failure result fits the control budget");
    (bytes, failed)
}

async fn invoke<H: CommandHandler>(ctx: &Ctx<H>, message: Value) {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    if !truthy(&id) {
        return;
    }
    let command = match message.get("command") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) if !truthy(other) => String::new(),
        Some(_) => {
            let (bytes, _) = result_message(
                &id,
                json!({"ok": false, "error": "command must be a string"}),
            );
            let _ = send_raw(ctx, &bytes).await;
            return;
        }
    };
    let params = match message.get("params") {
        Some(p @ Value::Object(_)) => p.clone(),
        _ => json!({}),
    };
    let timeout_ms = message
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .filter(|&t| t > 0);
    let shown = printable(&command);
    tracing::info!("invoke {shown}");

    if command == DEVICE_GUIDE_COMMAND
        && let Some(guide) = ctx.device.guide()
    {
        let result = json!({"ok": true, "payload": {"format": "markdown", "guide": guide}});
        tracing::info!("{shown} {} in 0 ms", describe_result(&result));
        let (bytes, _) = result_message(&id, result);
        let _ = send_raw(ctx, &bytes).await;
        return;
    }

    let Ok(permit) = ctx.slots.clone().acquire_owned().await else {
        return;
    };
    let started = Instant::now();
    // The command runs in its own task: a panic is caught there, and a command
    // still running when this session ends keeps its slot until it finishes.
    let handler = ctx.handler.clone();
    let worker = tokio::spawn(async move {
        let _slot = permit;
        handler.run_command(command, params, timeout_ms).await
    });
    let (summary, result) = match worker.await {
        Ok(result) => {
            let (_, result) = result_message(&id, result);
            (describe_result(&result), result)
        }
        // Log only that it failed: a panic's text can contain parameters.
        Err(_) => ("failed (panic)".to_string(), failure_result()),
    };
    tracing::info!("{shown} {summary} in {} ms", started.elapsed().as_millis());
    let (bytes, _) = result_message(&id, result);
    let _ = send_raw(ctx, &bytes).await;
}

// ---------------------------------------------------------------------------
// Tests (the pure parts; the session itself runs in tests/muse_conformance.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn commands() -> Value {
        json!({"system.run": {"description": "run", "required": {}, "optional": {}}})
    }

    fn device() -> DeviceDescription {
        DeviceDescription::new(
            "gadget-abcdef",
            "Echo Dot",
            "0.1.1",
            commands(),
            "acme-robot-2",
            "Acme Robot 2",
        )
        .unwrap()
    }

    #[test]
    fn model_checks() {
        let ok = |id: &str, name: &str| check_model(id, name, None);
        assert_eq!(ok("acme", "Acme"), Ok(()));
        assert_eq!(ok(&"a".repeat(64), "x"), Ok(()));
        for bad in ["", "Acme", "acme_robot", &"a".repeat(65), "caf\u{e9}"] {
            assert_eq!(ok(bad, "Acme"), Err(DeviceError::ModelId), "{bad:?}");
        }
        for reserved in ["muse-gadget-linux", "muse-", "esp-link", "esp-link-2"] {
            assert_eq!(ok(reserved, "Acme"), Err(DeviceError::ModelIdReserved));
        }
        assert_eq!(ok("muse", "Acme"), Ok(())); // only the `muse-` prefix is reserved
        for bad in [
            "",
            &"x".repeat(129),
            "Caf\u{e9}",
            "Acme\nRobot",
            "Acme\u{85}",
            "Acme \"Robot\"",
            "Acme\\Robot",
        ] {
            assert_eq!(ok("acme", bad), Err(DeviceError::ModelName), "{bad:?}");
        }
        assert_eq!(ok("acme", &"~".repeat(128)), Ok(()));
        let every: String = (0x20u8..0x7f)
            .map(char::from)
            .filter(|c| *c != '"' && *c != '\\')
            .collect();
        assert_eq!(ok("acme", &every), Ok(()));
    }

    #[test]
    fn guide_checks() {
        assert_eq!(check_guide(""), Err(DeviceError::Guide(0)));
        assert_eq!(check_guide("x"), Ok(()));
        assert_eq!(check_guide(&"x".repeat(4096)), Ok(()));
        assert_eq!(
            check_guide(&"x".repeat(4097)),
            Err(DeviceError::Guide(4097))
        );
        // Bytes, not characters.
        assert!(check_guide(&"\u{e9}".repeat(2049)).is_err());
        assert!(device().with_guide("").is_err());
        assert!(
            DeviceDescription::new("n", "d", "v", json!([]), "acme", "Acme").is_err(),
            "commands must be an object"
        );
    }

    #[test]
    fn register_params_match_the_sdk() {
        let p = device().register_params();
        assert_eq!(
            p,
            json!({
                "node_id": "gadget-abcdef", "display_name": "Echo Dot", "platform": "linux",
                "version": "0.1.1", "device_family": "gadget", "model_id": "acme-robot-2",
                "metadata": {"model_name": "Acme Robot 2"}, "is_wakeup_supported": false,
                "commands_v2": commands(),
            })
        );
        let guided = device().with_guide("# Acme\n").unwrap();
        let mut want = commands();
        want["device.guide"] = guide_spec();
        assert_eq!(guided.register_params()["commands_v2"], want);
        assert!(
            !device().register_params()["commands_v2"]
                .as_object()
                .unwrap()
                .contains_key("device.guide")
        );
        let m = guided.register_message("id-1");
        assert_eq!(
            (&m["type"], &m["id"], &m["method"]),
            (&json!("req"), &json!("id-1"), &json!("link.register"))
        );
    }

    #[test]
    fn register_budget() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(device().register_frame(&id).is_ok());
        let big = DeviceDescription::new(
            "n",
            "d",
            "v",
            json!({"c": {"description": "x".repeat(300 * 1024)}}),
            "acme",
            "Acme",
        )
        .unwrap();
        assert_eq!(big.register_frame(&id), Err(LinkError::RegisterTooLarge));
        let frame = device().register_frame(&id).unwrap();
        assert_eq!(
            u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
    }

    #[test]
    fn acknowledgements() {
        let reply = |status, body: &[u8]| decode_reply(status, body);
        let ok = reply(200, br#"{"accepted":true,"message_id":"m-1"}"#);
        assert_eq!(acknowledgement(&ok).unwrap()["message_id"], "m-1");
        assert_eq!(
            acknowledgement(&reply(500, b"{}")),
            Err(LinkError::Rejected { status: Some(500) })
        );
        for body in [&b"[1]"[..], b"\"text\"", b"", b"null", b"not json"] {
            assert_eq!(
                acknowledgement(&reply(200, body)),
                Err(LinkError::NoAcknowledgement),
                "{body:?}"
            );
        }
    }

    #[test]
    fn replies_decode_like_the_sdk() {
        assert_eq!(
            decode_reply(200, b"{\"a\":1}"),
            Reply {
                ok: true,
                status: 200,
                response: json!({"a": 1})
            }
        );
        assert_eq!(decode_reply(204, b"").response, Value::Null);
        assert!(!decode_reply(404, b"x").ok);
        let long = "y".repeat(5000);
        assert_eq!(
            decode_reply(502, long.as_bytes()).response,
            Value::String("y".repeat(2000))
        );
        assert_eq!(
            decode_reply(200, b"\xff\xfe").response,
            json!("\u{fffd}\u{fffd}")
        );
    }

    #[test]
    fn printable_replaces_control_characters() {
        assert_eq!(printable("system.run"), "system.run");
        assert_eq!(printable("a\nb\x1b[2Jc"), "a?b?[2Jc");
        assert_eq!(
            printable("tab\there\r\u{85}\u{2028}x\u{200b}"),
            "tab?here???x?"
        );
        assert_eq!(printable("h\u{e9}llo \u{1F600}"), "h\u{e9}llo \u{1F600}");
        assert_eq!(printable("a\u{a0}b"), "a?b");
    }

    #[test]
    fn describing_results() {
        assert_eq!(
            describe_result(&json!({"ok": false, "error": "secret"})),
            "failed"
        );
        assert_eq!(describe_result(&json!({})), "failed");
        assert_eq!(describe_result(&json!({"ok": true})), "ok");
        assert_eq!(
            describe_result(&json!({"ok": true, "payload": {"x": 1}})),
            "ok"
        );
        assert_eq!(
            describe_result(&json!({"ok": true, "payload": {"exit_code": 3}})),
            "ok, exit 3"
        );
        assert_eq!(
            describe_result(&json!({"ok": true, "payload": {"exit_code": 0, "timed_out": true}})),
            "ok, exit 0, timed out"
        );
        assert_eq!(
            describe_result(&json!({"ok": true, "payload": {"exit_code": "0"}})),
            "ok"
        );
    }

    #[test]
    fn result_messages_are_correlated_and_bounded() {
        let id = json!("inv-1");
        let (bytes, shown) = result_message(
            &id,
            json!({"ok": true, "payload": {"n": 1}, "method": "evil", "id": "other"}),
        );
        let decoded = ControlMessageDecoder::new().feed(&bytes).unwrap();
        assert_eq!(
            decoded,
            [json!({"method": "link.result", "id": "inv-1", "ok": true, "payload": {"n": 1}})]
        );
        assert_eq!(shown["ok"], true);
        for bad in [json!("text"), json!(null), json!([1])] {
            let (bytes, shown) = result_message(&id, bad);
            assert_eq!(shown, failure_result());
            assert_eq!(
                ControlMessageDecoder::new().feed(&bytes).unwrap(),
                [
                    json!({"method": "link.result", "id": "inv-1", "ok": false, "error": "command failed"})
                ]
            );
        }
        let (_, shown) = result_message(&id, json!({"ok": true, "payload": "x".repeat(300_000)}));
        assert_eq!(shown, failure_result());
    }

    #[test]
    fn uri_component_quoting() {
        assert_eq!(quote_component("m 1"), "m%201");
        assert_eq!(quote_component("a/b?c&d=e"), "a%2Fb%3Fc%26d%3De");
        assert_eq!(quote_component("-_.!~*'()"), "-_.!~*'()");
        assert_eq!(quote_component("\u{e9}"), "%C3%A9");
    }

    #[test]
    fn truthiness_follows_python() {
        for f in [
            json!(null),
            json!(false),
            json!(0),
            json!(""),
            json!([]),
            json!({}),
        ] {
            assert!(!truthy(&f), "{f}");
        }
        for t in [
            json!(true),
            json!(1),
            json!("a"),
            json!([0]),
            json!({"a": 1}),
        ] {
            assert!(truthy(&t), "{t}");
        }
    }

    #[test]
    fn connect_failures_map_to_outcomes() {
        let o = |e| ConnectFailure::Connect(e).outcome();
        assert_eq!(o(ConnectError::AuthRejected), Outcome::AuthRejected);
        assert_eq!(o(ConnectError::Forbidden), Outcome::Forbidden);
        assert_eq!(o(ConnectError::Rejected(500)), Outcome::Closed);
        assert_eq!(o(ConnectError::Closed), Outcome::Closed);
        assert_eq!(
            ConnectFailure::Link(LinkError::RegisterTooLarge).outcome(),
            Outcome::Closed
        );
    }
}
