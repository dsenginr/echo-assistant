// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/link_client.py
// (connection, request and stream handling) and linux/src/musegadget/streaming.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! A multiplexed HTTP-over-Noise connection to a Muse VM.
//!
//! This is the transport half of the SDK's `LinkSession`, without any link
//! semantics (`link.register`, invokes, chat events and token rotation are
//! M3's `link.rs`). It owns:
//!
//! * the WebSocket to `wss://{noise_host}/v1/noise?vm_id=...` with the VM bearer
//!   in `Authorization`, no compression, 128 KiB inbound messages, a ping
//!   every 20 s with a 20 s timeout, and a 20 s open timeout;
//! * the Noise XX handshake (20 s timeout) and the [`NoiseTransport`] around it;
//! * a writer task (the only place frames are encrypted, so ciphertext order
//!   equals nonce order) and a reader task that dispatches frames by stream id;
//! * three ways to use a stream, mirroring the SDK: a buffered
//!   [`Connection::request`], a bounded response stream
//!   [`Connection::stream_http`], and a duplex [`Connection::stream_request`]
//!   whose request body stays open (the control stream).
//!
//! Dropping a handle that has not finished its stream resets the stream;
//! dropping the last [`Connection`] clone closes the connection.
//!
//! Plain `ws://` is only reachable through [`Endpoint::insecure_ws`], meant for
//! tests and development against a local fake VM. Production code uses
//! [`Endpoint::new`], which always produces `wss://`.
//!
//! Logging never includes the bearer token, request or response bodies, or
//! header values.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, Stream, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};
use url::Url;

use super::envelope::{Header, ResetCode, ServiceType};
use super::noise::{NoiseError, NoiseXxInitiator};
use super::transport::{
    DecryptedBody, DecryptedFrame, MAX_BUFFER_BYTES, MAX_BUFFER_CHUNKS, MAX_ERROR_BYTES,
    MAX_SEND_BYTES, NoiseTransport, TransportError,
};

pub const NOISE_PATH: &str = "/v1/noise";
/// Default per-request timeout (SDK `REQUEST_TIMEOUT_S`).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap on a buffered response body (SDK `MAX_RESPONSE_BYTES`).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
pub const PING_INTERVAL: Duration = Duration::from_secs(20);
pub const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest inbound WebSocket message (SDK `max_size=128 * 1024`).
pub const MAX_WS_MESSAGE: usize = 128 * 1024;
/// Default byte budget of a [`HttpStream`] (SDK `MAX_STREAM_BUFFER_BYTES`).
pub const MAX_STREAM_BUFFER_BYTES: usize = 1024 * 1024;
/// [`HttpStream`] chunks are coalesced up to this size (SDK `STREAM_CHUNK_BYTES`).
pub const STREAM_CHUNK_BYTES: usize = 16 * 1024;
/// A buffered request body above this goes up in parts.
pub const MAX_INLINE_REQUEST_BYTES: usize = 64 * 1024;
pub const REQUEST_CHUNK_BYTES: usize = 16 * 1024;
/// Same-origin redirects followed during the upgrade (SDK `MAX_REDIRECTS`).
pub const MAX_REDIRECTS: usize = 5;
/// Requests queued ahead of the writer before senders wait.
const WRITE_QUEUE_SLOTS: usize = 64;
const CLOSE_GRACE: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Errors and outcomes
// ---------------------------------------------------------------------------

/// How a connected [`Connection`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The peer or the network closed the connection.
    Closed,
    /// This side closed it ([`Connection::close`] or the last handle dropped).
    Stopped,
    /// The peer stopped answering pings, or a write stalled.
    Timeout,
    /// The peer broke the protocol (bad ciphertext, bad frame, oversize message).
    ProtocolError(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("closed"),
            Self::Stopped => f.write_str("stopped"),
            Self::Timeout => f.write_str("timeout"),
            Self::ProtocolError(m) => write!(f, "protocol error: {m}"),
        }
    }
}

/// Which connect step timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectStage {
    /// TCP, TLS and the WebSocket upgrade.
    Open,
    /// The Noise handshake.
    Handshake,
}

/// Why [`Connection::connect`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// HTTP 401 on the upgrade: the edge refused the VM bearer. Fetch the VM
    /// list again instead of retrying with the same token.
    #[error("VM refused the bearer token (HTTP 401)")]
    AuthRejected,
    /// HTTP 403: authenticated but not allowed right now.
    #[error("VM refused the connection (HTTP 403)")]
    Forbidden,
    /// Any other non-101 answer, including a redirect that was not followed.
    #[error("VM refused the connection: HTTP {0}")]
    Rejected(u16),
    #[error("timed out ({0:?})")]
    Timeout(ConnectStage),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The peer closed before the handshake finished.
    #[error("connection closed during connect")]
    Closed,
    #[error("connect failed: {0}")]
    Io(String),
    #[error("invalid Noise URL: {0}")]
    InvalidUrl(String),
}

/// Why a request or stream operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("Muse session closed ({0})")]
    ConnectionClosed(Outcome),
    #[error("request timed out")]
    Timeout,
    #[error("response too large")]
    ResponseTooLarge,
    #[error("response stream buffer full")]
    BufferFull,
    /// The server reset the stream.
    #[error("stream reset: {0}")]
    StreamReset(String),
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// A non-2xx status on [`StreamingRequest::wait_response`]; the body is
    /// capped at [`MAX_ERROR_BYTES`] and must not be logged.
    #[error("request refused: HTTP {status}")]
    Status { status: u16, body: Vec<u8> },
    /// The local handle was closed.
    #[error("request stream closed")]
    StreamClosed,
    #[error("request body already closed")]
    BodyClosed,
    #[error("request chunk exceeds 64 KiB")]
    ChunkTooLarge,
}

// ---------------------------------------------------------------------------
// Endpoint and options
// ---------------------------------------------------------------------------

const URI_COMPONENT_SAFE: &str = "-_.!~*'()";

/// Percent-encode like Python's `urllib.parse.quote(s, safe=extra)`:
/// letters, digits and `_.-~` are always left alone.
fn quote(s: &str, extra_safe: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) || extra_safe.as_bytes().contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-encode like JavaScript's `encodeURIComponent` (the SDK's
/// `quote(s, safe="-_.!~*'()")`).
pub(crate) fn quote_component(s: &str) -> String {
    quote(s, URI_COMPONENT_SAFE)
}

/// A voice app id is fixed for the whole connection: a positive int64, or
/// `hatch-web`. Returns the canonical text.
pub fn validate_app_id(app_id: &str) -> Result<String, ConnectError> {
    if app_id == "hatch-web" {
        return Ok(app_id.to_string());
    }
    if !app_id.is_empty()
        && app_id.len() <= 19
        && app_id.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = app_id.parse::<u64>()
        && n > 0
        && n <= i64::MAX as u64
    {
        return Ok(n.to_string());
    }
    Err(ConnectError::InvalidUrl(
        "app ID must be a positive int64 or hatch-web".into(),
    ))
}

/// Where to connect: the Noise URL of one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: String,
}

impl Endpoint {
    /// `wss://{noise_host}/v1/noise?vm_id=<vm_id>[&app_id=<app_id>]`. The
    /// `vm_id` is encoded like JavaScript's `encodeURIComponent`, as the
    /// firmware does.
    pub fn new(noise_host: &str, vm_id: &str, app_id: Option<&str>) -> Result<Self, ConnectError> {
        Self::build("wss", noise_host, vm_id, app_id)
    }

    /// Plain `ws://host:port` for tests and local development against a fake
    /// VM. Never use this for a real VM: the bearer token would cross the
    /// network unencrypted.
    pub fn insecure_ws(
        host_port: &str,
        vm_id: &str,
        app_id: Option<&str>,
    ) -> Result<Self, ConnectError> {
        Self::build("ws", host_port, vm_id, app_id)
    }

    fn build(
        scheme: &str,
        host: &str,
        vm_id: &str,
        app_id: Option<&str>,
    ) -> Result<Self, ConnectError> {
        let mut url = format!(
            "{scheme}://{host}{NOISE_PATH}?vm_id={}",
            quote(vm_id, URI_COMPONENT_SAFE)
        );
        if let Some(app) = app_id {
            url.push_str("&app_id=");
            url.push_str(&quote(&validate_app_id(app)?, ""));
        }
        let parsed = Url::parse(&url).map_err(|e| ConnectError::InvalidUrl(e.to_string()))?;
        if parsed.host_str().is_none_or(str::is_empty)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != NOISE_PATH
            || parsed.scheme() != scheme
        {
            return Err(ConnectError::InvalidUrl("unusable Noise host".into()));
        }
        Ok(Self { url })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// Timeouts and limits of a connection; the defaults are the SDK's.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub open_timeout: Duration,
    pub handshake_timeout: Duration,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    pub max_message_size: usize,
    pub user_agent: String,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            open_timeout: OPEN_TIMEOUT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            ping_interval: PING_INTERVAL,
            ping_timeout: PING_TIMEOUT,
            max_message_size: MAX_WS_MESSAGE,
            user_agent: format!("dotdot/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// Limits of a [`StreamingRequest`]'s receive queue (SDK `stream_request`).
#[derive(Debug, Clone, Copy)]
pub struct StreamLimits {
    pub max_buffer_bytes: usize,
    pub max_buffer_chunks: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_buffer_bytes: MAX_BUFFER_BYTES,
            max_buffer_chunks: MAX_BUFFER_CHUNKS,
        }
    }
}

/// Options of [`Connection::stream_http`].
#[derive(Debug, Clone, Copy)]
pub struct HttpStreamOptions {
    /// Byte budget for unread response data (default 1 MiB). A consumer that
    /// falls further behind fails its own stream, never the connection.
    pub max_buffer_bytes: usize,
    /// How long to wait for the response head.
    pub head_timeout: Duration,
}

impl Default for HttpStreamOptions {
    fn default() -> Self {
        Self {
            max_buffer_bytes: MAX_STREAM_BUFFER_BYTES,
            head_timeout: REQUEST_TIMEOUT,
        }
    }
}

// ---------------------------------------------------------------------------
// Per-stream state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum StreamKind {
    Buffered,
    Http { max_bytes: usize },
    Streaming { max_bytes: usize, max_chunks: usize },
}

#[derive(Default)]
struct Inner {
    status: Option<u16>,
    headers: Vec<Header>,
    chunks: VecDeque<Vec<u8>>,
    bytes: usize,
    body: Vec<u8>,
    /// The server's end of response was seen.
    ended: bool,
    error: Option<RequestError>,
    /// The local handle closed.
    closed: bool,
    reset_requested: bool,
}

enum Reaction {
    None,
    Reset,
}

struct StreamState {
    service: ServiceType,
    kind: StreamKind,
    inner: StdMutex<Inner>,
    notify: tokio::sync::Notify,
}

impl StreamState {
    fn new(service: ServiceType, kind: StreamKind) -> Arc<Self> {
        Arc::new(Self {
            service,
            kind,
            inner: StdMutex::new(Inner::default()),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn fail_locked(&self, g: &mut Inner, error: RequestError) {
        // A cleanly finished buffered or HTTP stream stays finished.
        let finished = g.ended && !matches!(self.kind, StreamKind::Streaming { .. });
        if g.error.is_none() && !finished {
            g.error = Some(error);
        }
        g.chunks.clear();
        g.bytes = 0;
    }

    fn fail(&self, error: RequestError) {
        let mut g = self.lock();
        self.fail_locked(&mut g, error);
        drop(g);
        self.notify.notify_one();
    }

    fn on_frame(&self, frame: &DecryptedFrame) -> Reaction {
        let mut g = self.lock();
        let reaction = self.apply(&mut g, frame);
        drop(g);
        self.notify.notify_one();
        reaction
    }

    fn apply(&self, g: &mut Inner, frame: &DecryptedFrame) -> Reaction {
        match self.kind {
            StreamKind::Streaming { .. } => {
                if g.closed || g.error.is_some() {
                    return Reaction::None;
                }
                if g.ended {
                    self.fail_locked(
                        g,
                        RequestError::InvalidResponse("response data after EOF".into()),
                    );
                    return Reaction::None;
                }
            }
            _ => {
                if g.ended || g.error.is_some() {
                    return Reaction::None;
                }
            }
        }
        let (data, end): (&[u8], bool) = match &frame.body {
            DecryptedBody::Reset(r) => {
                self.fail_locked(g, RequestError::StreamReset(r.reason.clone()));
                return Reaction::None;
            }
            DecryptedBody::Response(r) => {
                if g.status.is_some() || !(100..=599).contains(&r.status) {
                    self.fail_locked(
                        g,
                        RequestError::InvalidResponse("invalid or duplicate response head".into()),
                    );
                    return Reaction::None;
                }
                g.status = Some(r.status as u16);
                g.headers = r.headers.clone();
                (&r.body, r.end_body)
            }
            DecryptedBody::BodyChunk(c) => {
                if g.status.is_none() {
                    self.fail_locked(
                        g,
                        RequestError::InvalidResponse("response body before head".into()),
                    );
                    return Reaction::None;
                }
                (&c.data, c.end_body)
            }
        };
        match self.kind {
            StreamKind::Buffered => {
                if g.body.len() + data.len() > MAX_RESPONSE_BYTES {
                    self.fail_locked(g, RequestError::ResponseTooLarge);
                    return Reaction::None;
                }
                g.body.extend_from_slice(data);
            }
            StreamKind::Http { max_bytes } => {
                if !data.is_empty() {
                    if g.bytes + data.len() > max_bytes {
                        self.fail_locked(g, RequestError::BufferFull);
                        g.reset_requested = true;
                        return Reaction::Reset;
                    }
                    g.bytes += data.len();
                    // Coalesce into STREAM_CHUNK_BYTES pieces, as the SDK does.
                    let mut offset = 0;
                    if let Some(last) = g.chunks.back_mut()
                        && last.len() < STREAM_CHUNK_BYTES
                    {
                        let take = data.len().min(STREAM_CHUNK_BYTES - last.len());
                        last.extend_from_slice(&data[..take]);
                        offset = take;
                    }
                    while offset < data.len() {
                        let end = (offset + STREAM_CHUNK_BYTES).min(data.len());
                        g.chunks.push_back(data[offset..end].to_vec());
                        offset = end;
                    }
                }
            }
            StreamKind::Streaming {
                max_bytes,
                max_chunks,
            } => {
                if !data.is_empty() {
                    if g.bytes + data.len() > max_bytes || g.chunks.len() >= max_chunks {
                        self.fail_locked(g, RequestError::BufferFull);
                        return Reaction::None;
                    }
                    g.bytes += data.len();
                    g.chunks.push_back(data.to_vec());
                }
            }
        }
        if end {
            g.ended = true;
        }
        Reaction::None
    }

    /// Whether dropping the handle must tell the server to forget the stream.
    fn needs_reset(&self) -> bool {
        let g = self.lock();
        !g.ended && !g.reset_requested && !matches!(g.error, Some(RequestError::StreamReset(_)))
    }

    async fn wait_head(&self) -> Result<(u16, Vec<Header>), RequestError> {
        loop {
            {
                let g = self.lock();
                // A response stream's head stays valid when a reset follows it
                // (the SDK's `ready` future); the others fail on any error.
                if matches!(self.kind, StreamKind::Http { .. })
                    && let Some(s) = g.status
                {
                    return Ok((s, g.headers.clone()));
                }
                if let Some(e) = &g.error {
                    return Err(e.clone());
                }
                if g.closed {
                    return Err(RequestError::StreamClosed);
                }
                if let Some(s) = g.status {
                    return Ok((s, g.headers.clone()));
                }
            }
            self.notify.notified().await;
        }
    }

    async fn wait_buffered(&self) -> Result<BufferedResponse, RequestError> {
        loop {
            {
                let mut g = self.lock();
                if let Some(e) = &g.error {
                    return Err(e.clone());
                }
                if g.ended {
                    return Ok(BufferedResponse {
                        status: g.status.unwrap_or(0),
                        headers: std::mem::take(&mut g.headers),
                        body: std::mem::take(&mut g.body),
                    });
                }
            }
            self.notify.notified().await;
        }
    }

    /// Next non-empty body chunk, or `None` at a clean end.
    async fn read_chunk(&self) -> Result<Option<Vec<u8>>, RequestError> {
        loop {
            {
                let mut g = self.lock();
                if let Some(e) = &g.error {
                    return Err(e.clone());
                }
                if g.closed {
                    return Err(RequestError::StreamClosed);
                }
                if let Some(c) = g.chunks.pop_front() {
                    g.bytes -= c.len();
                    return Ok(Some(c));
                }
                if g.ended {
                    return Ok(None);
                }
            }
            self.notify.notified().await;
        }
    }
}

// ---------------------------------------------------------------------------
// Shared connection state, writer and reader tasks
// ---------------------------------------------------------------------------

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

enum JobKind {
    Request {
        id: i64,
        method: String,
        path: String,
        headers: Vec<Header>,
        body: Vec<u8>,
        end_body: bool,
    },
    Body {
        stream_id: i64,
        data: Vec<u8>,
        end_body: bool,
    },
    Reset {
        stream_id: i64,
        reason: String,
    },
}

struct Job {
    kind: JobKind,
    service: ServiceType,
    /// Held until the writer is done with the job (bounds the queue).
    _permit: Option<OwnedSemaphorePermit>,
    done: Option<oneshot::Sender<Result<(), RequestError>>>,
}

enum Ctrl {
    Flush,
    PongReceived,
}

struct Table {
    next_id: i64,
    map: HashMap<i64, Arc<StreamState>>,
    closed: bool,
}

struct Shared {
    table: StdMutex<Table>,
    jobs: mpsc::UnboundedSender<Job>,
    ctrl: mpsc::UnboundedSender<Ctrl>,
    slots: Arc<Semaphore>,
    transport: StdMutex<NoiseTransport>,
    closed: watch::Sender<Option<Outcome>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    fn lock_table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn outcome(&self) -> Option<Outcome> {
        self.closed.borrow().clone()
    }

    fn closed_error(&self) -> RequestError {
        RequestError::ConnectionClosed(self.outcome().unwrap_or(Outcome::Closed))
    }

    /// End the connection; the first outcome wins.
    fn close(&self, outcome: Outcome) {
        let first = self.closed.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(outcome.clone());
                true
            } else {
                false
            }
        });
        if !first {
            return;
        }
        tracing::debug!(%outcome, "muse connection closed");
        self.slots.close();
        let streams: Vec<Arc<StreamState>> = {
            let mut t = self.lock_table();
            t.closed = true;
            t.map.values().cloned().collect()
        };
        for s in streams {
            s.fail(RequestError::ConnectionClosed(outcome.clone()));
        }
    }

    async fn acquire(&self) -> Result<OwnedSemaphorePermit, RequestError> {
        self.slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| self.closed_error())
    }

    /// Allocate the next stream id, register `state` under it and queue the
    /// request head, all atomically so ids match the transport's counter.
    #[allow(clippy::too_many_arguments)]
    fn enqueue_request(
        &self,
        permit: OwnedSemaphorePermit,
        service: ServiceType,
        method: &str,
        path: &str,
        headers: &[Header],
        body: Vec<u8>,
        end_body: bool,
        state: Option<Arc<StreamState>>,
    ) -> Result<(i64, oneshot::Receiver<Result<(), RequestError>>), RequestError> {
        let mut t = self.lock_table();
        if t.closed {
            return Err(self.closed_error());
        }
        let id = t.next_id;
        t.next_id += 1;
        if let Some(s) = state {
            t.map.insert(id, s);
        }
        let (tx, rx) = oneshot::channel();
        let job = Job {
            kind: JobKind::Request {
                id,
                method: method.to_string(),
                path: path.to_string(),
                headers: headers.to_vec(),
                body,
                end_body,
            },
            service,
            _permit: Some(permit),
            done: Some(tx),
        };
        if self.jobs.send(job).is_err() {
            t.map.remove(&id);
            return Err(self.closed_error());
        }
        Ok((id, rx))
    }

    fn enqueue_body(
        &self,
        permit: OwnedSemaphorePermit,
        service: ServiceType,
        stream_id: i64,
        data: Vec<u8>,
        end_body: bool,
    ) -> Result<oneshot::Receiver<Result<(), RequestError>>, RequestError> {
        // Hold the table lock so a body job never overtakes its closing.
        let t = self.lock_table();
        if t.closed {
            return Err(self.closed_error());
        }
        let (tx, rx) = oneshot::channel();
        let job = Job {
            kind: JobKind::Body {
                stream_id,
                data,
                end_body,
            },
            service,
            _permit: Some(permit),
            done: Some(tx),
        };
        self.jobs.send(job).map_err(|_| self.closed_error())?;
        drop(t);
        Ok(rx)
    }

    fn enqueue_reset(
        &self,
        service: ServiceType,
        stream_id: i64,
        reason: &str,
        done: Option<oneshot::Sender<Result<(), RequestError>>>,
    ) -> Result<(), RequestError> {
        let t = self.lock_table();
        if t.closed {
            return Err(self.closed_error());
        }
        let job = Job {
            kind: JobKind::Reset {
                stream_id,
                reason: reason.to_string(),
            },
            service,
            _permit: None,
            done,
        };
        self.jobs.send(job).map_err(|_| self.closed_error())?;
        drop(t);
        Ok(())
    }

    /// Queue a reset without waiting (used from `Drop`).
    fn reset_nowait(&self, service: ServiceType, stream_id: i64, reason: &str) {
        let _ = self.enqueue_reset(service, stream_id, reason, None);
    }

    async fn ack(
        &self,
        rx: oneshot::Receiver<Result<(), RequestError>>,
    ) -> Result<(), RequestError> {
        match rx.await {
            Ok(r) => r,
            Err(_) => Err(self.closed_error()),
        }
    }

    fn remove_stream(&self, id: i64) {
        self.lock_table().map.remove(&id);
    }

    fn dispatch(&self, frame: DecryptedFrame) {
        let state = self.lock_table().map.get(&frame.stream_id).cloned();
        let Some(state) = state else { return };
        if let Reaction::Reset = state.on_frame(&frame) {
            self.reset_nowait(state.service, frame.stream_id, "consumer fell behind");
        }
    }
}

fn encrypt_job(transport: &mut NoiseTransport, job: &Job) -> Result<Vec<Vec<u8>>, TransportError> {
    match &job.kind {
        JobKind::Request {
            id,
            method,
            path,
            headers,
            body,
            end_body,
        } => {
            let enc = if *end_body {
                transport.encrypt_http_request(method, path, body, job.service, headers)
            } else {
                transport.start_stream_request(method, path, job.service, headers)
            }?;
            if enc.stream_id != *id {
                // The table's counter and the transport's disagree: unrecoverable.
                return Err(TransportError::Dead);
            }
            Ok(enc.frames)
        }
        JobKind::Body {
            stream_id,
            data,
            end_body,
        } => transport.encrypt_body_chunk(*stream_id, data, job.service, *end_body),
        JobKind::Reset { stream_id, reason } => {
            transport.encrypt_reset(*stream_id, job.service, reason, ResetCode::Cancelled)
        }
    }
}

async fn writer_task(
    shared: Arc<Shared>,
    mut sink: SplitSink<Ws, Message>,
    mut jobs: mpsc::UnboundedReceiver<Job>,
    mut ctrl: mpsc::UnboundedReceiver<Ctrl>,
    opts: ConnectOptions,
) {
    let mut closed_rx = shared.closed.subscribe();
    let mut ticker =
        tokio::time::interval_at(Instant::now() + opts.ping_interval, opts.ping_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pong_deadline: Option<Instant> = None;
    let write_timeout = opts.ping_interval + opts.ping_timeout;

    'run: loop {
        let pong_wait = async {
            match pong_deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = closed_rx.changed() => break 'run,
            Some(c) = ctrl.recv() => match c {
                Ctrl::Flush => {
                    if sink.flush().await.is_err() {
                        shared.close(Outcome::Closed);
                        break 'run;
                    }
                }
                Ctrl::PongReceived => pong_deadline = None,
            },
            _ = pong_wait => {
                tracing::warn!("muse ping timed out");
                shared.close(Outcome::Timeout);
                break 'run;
            }
            _ = ticker.tick() => {
                if pong_deadline.is_none() {
                    match tokio::time::timeout(write_timeout, sink.send(Message::Ping(Vec::new().into()))).await {
                        Ok(Ok(())) => pong_deadline = Some(Instant::now() + opts.ping_timeout),
                        Ok(Err(_)) => { shared.close(Outcome::Closed); break 'run; }
                        Err(_) => { shared.close(Outcome::Timeout); break 'run; }
                    }
                }
            }
            job = jobs.recv() => {
                let Some(mut job) = job else { break 'run };
                let done = job.done.take();
                let frames = {
                    let mut t = shared.transport.lock().unwrap_or_else(|p| p.into_inner());
                    encrypt_job(&mut t, &job)
                };
                let frames = match frames {
                    Ok(f) => f,
                    Err(e) => {
                        // Delivery state is unknown or the cipher is dead: end the session.
                        shared.close(Outcome::ProtocolError(e.to_string()));
                        if let Some(d) = done { let _ = d.send(Err(shared.closed_error())); }
                        break 'run;
                    }
                };
                for f in frames {
                    match tokio::time::timeout(write_timeout, sink.send(Message::Binary(f.into()))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            shared.close(Outcome::Closed);
                            if let Some(d) = done { let _ = d.send(Err(shared.closed_error())); }
                            break 'run;
                        }
                        Err(_) => {
                            shared.close(Outcome::Timeout);
                            if let Some(d) = done { let _ = d.send(Err(shared.closed_error())); }
                            break 'run;
                        }
                    }
                }
                if let Some(d) = done { let _ = d.send(Ok(())); }
            }
        }
    }
    // Make sure the outcome is set, answer anything still queued, say goodbye.
    shared.close(Outcome::Closed);
    while let Ok(mut job) = jobs.try_recv() {
        if let Some(d) = job.done.take() {
            let _ = d.send(Err(shared.closed_error()));
        }
    }
    let _ = tokio::time::timeout(CLOSE_GRACE, async {
        let _ = sink
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            })))
            .await;
        let _ = sink.close().await;
    })
    .await;
}

fn outcome_for_ws_error(e: &tungstenite::Error) -> Outcome {
    use tungstenite::Error as E;
    match e {
        E::ConnectionClosed | E::AlreadyClosed | E::Io(_) => Outcome::Closed,
        E::Capacity(c) => Outcome::ProtocolError(c.to_string()),
        E::Protocol(p) => Outcome::ProtocolError(p.to_string()),
        _ => Outcome::Closed,
    }
}

async fn reader_task(shared: Arc<Shared>, mut stream: SplitStream<Ws>) {
    let mut closed_rx = shared.closed.subscribe();
    let mut since_yield = 0u32;
    let outcome = loop {
        let next = tokio::select! {
            _ = closed_rx.changed() => return,
            m = stream.next() => m,
        };
        match next {
            None => break Outcome::Closed,
            Some(Err(e)) => break outcome_for_ws_error(&e),
            Some(Ok(Message::Binary(data))) => {
                let decoded = {
                    let mut t = shared.transport.lock().unwrap_or_else(|p| p.into_inner());
                    t.decrypt_frame(&data)
                };
                match decoded {
                    Ok(Some(frame)) => shared.dispatch(frame),
                    Ok(None) => {}
                    Err(e) => break Outcome::ProtocolError(e.to_string()),
                }
            }
            Some(Ok(Message::Text(_))) => tracing::warn!("ignoring text frame on Noise connection"),
            Some(Ok(Message::Ping(_))) => {
                let _ = shared.ctrl.send(Ctrl::Flush);
            }
            Some(Ok(Message::Pong(_))) => {
                let _ = shared.ctrl.send(Ctrl::PongReceived);
            }
            Some(Ok(Message::Close(_))) => break Outcome::Closed,
            Some(Ok(Message::Frame(_))) => {}
        }
        since_yield += 1;
        if since_yield >= 32 {
            since_yield = 0;
            tokio::task::yield_now().await;
        }
    };
    shared.close(outcome);
}

// ---------------------------------------------------------------------------
// Connecting
// ---------------------------------------------------------------------------

fn origin(url: &str) -> Option<(String, String, u16)> {
    let u = Url::parse(url).ok()?;
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let scheme = u.scheme().to_ascii_lowercase();
    let port = u.port_or_known_default()?;
    Some((scheme, u.host_str()?.to_ascii_lowercase(), port))
}

/// True when `target` has `url`'s scheme, host and port (SDK `same_origin`).
fn same_origin(url: &str, target: &str) -> bool {
    match (origin(url), origin(target)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn ws_config(opts: &ConnectOptions) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(opts.max_message_size))
        .max_frame_size(Some(opts.max_message_size))
}

async fn open_ws(
    endpoint: &Endpoint,
    token: &str,
    opts: &ConnectOptions,
) -> Result<Ws, ConnectError> {
    let mut url = endpoint.url.clone();
    let mut followed = 0;
    loop {
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|e| ConnectError::InvalidUrl(e.to_string()))?;
        let mut auth = tungstenite::http::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| {
                ConnectError::InvalidUrl("bearer token is not a valid header value".into())
            })?;
        auth.set_sensitive(true);
        request.headers_mut().insert("Authorization", auth);
        if let Ok(ua) = tungstenite::http::HeaderValue::from_str(&opts.user_agent) {
            request.headers_mut().insert("User-Agent", ua);
        }
        match connect_async_with_config(request, Some(ws_config(opts)), true).await {
            Ok((ws, _)) => return Ok(ws),
            Err(tungstenite::Error::Http(resp)) => {
                let status = resp.status().as_u16();
                match status {
                    401 => return Err(ConnectError::AuthRejected),
                    403 => return Err(ConnectError::Forbidden),
                    301 | 302 | 303 | 307 | 308 => {
                        let target = resp
                            .headers()
                            .get("location")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|loc| Url::parse(&url).ok()?.join(loc).ok())
                            .map(String::from);
                        match target {
                            Some(t) if same_origin(&url, &t) && followed < MAX_REDIRECTS => {
                                followed += 1;
                                url = t;
                            }
                            _ => {
                                tracing::warn!(status, "not following redirect");
                                return Err(ConnectError::Rejected(status));
                            }
                        }
                    }
                    other => return Err(ConnectError::Rejected(other)),
                }
            }
            Err(e) => return Err(ConnectError::Io(ws_error_text(&e))),
        }
    }
}

/// A WebSocket error as text, without anything request-specific.
fn ws_error_text(e: &tungstenite::Error) -> String {
    use tungstenite::Error as E;
    match e {
        E::Io(io) => io.kind().to_string(),
        E::Tls(t) => format!("TLS error: {t}"),
        E::Url(u) => u.to_string(),
        E::Http(_) | E::HttpFormat(_) => "HTTP error".into(),
        other => other.to_string(),
    }
}

async fn recv_binary(ws: &mut Ws) -> Result<Vec<u8>, ConnectError> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Text(_))) => {
                return Err(ConnectError::Protocol(
                    "Noise handshake got a text frame".into(),
                ));
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Close(_))) | None => return Err(ConnectError::Closed),
            Some(Err(e)) => return Err(ConnectError::Io(ws_error_text(&e))),
        }
    }
}

fn noise_err(e: NoiseError) -> ConnectError {
    ConnectError::Protocol(e.to_string())
}

async fn handshake(ws: &mut Ws) -> Result<NoiseTransport, ConnectError> {
    let mut initiator = NoiseXxInitiator::new();
    let m1 = initiator.write_message1().map_err(noise_err)?;
    ws.send(Message::Binary(m1.into()))
        .await
        .map_err(|e| ConnectError::Io(ws_error_text(&e)))?;
    let m2 = recv_binary(ws).await?;
    initiator.read_message2(&m2).map_err(noise_err)?;
    // The bearer already authenticated us at the upgrade; message 3 carries an
    // empty payload.
    let m3 = initiator.write_message3().map_err(noise_err)?;
    ws.send(Message::Binary(m3.into()))
        .await
        .map_err(|e| ConnectError::Io(ws_error_text(&e)))?;
    let (send, recv) = initiator.split().map_err(noise_err)?;
    Ok(NoiseTransport::new(send, recv))
}

// ---------------------------------------------------------------------------
// Public handles
// ---------------------------------------------------------------------------

struct ConnInner {
    shared: Arc<Shared>,
}

impl Drop for ConnInner {
    fn drop(&mut self) {
        self.shared.close(Outcome::Stopped);
    }
}

/// An established, authenticated Noise session. Cheap to clone; all clones
/// share one connection, which closes when the last clone (and every stream
/// handle, which keeps one) is dropped.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<ConnInner>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("outcome", &self.inner.shared.outcome())
            .finish()
    }
}

/// A fully buffered response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferedResponse {
    pub status: u16,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

impl Connection {
    /// Open the WebSocket, run the Noise handshake and start the I/O tasks.
    pub async fn connect(
        endpoint: &Endpoint,
        vm_auth_token: &str,
        opts: ConnectOptions,
    ) -> Result<Connection, ConnectError> {
        let mut ws =
            tokio::time::timeout(opts.open_timeout, open_ws(endpoint, vm_auth_token, &opts))
                .await
                .map_err(|_| ConnectError::Timeout(ConnectStage::Open))??;
        let transport = tokio::time::timeout(opts.handshake_timeout, handshake(&mut ws))
            .await
            .map_err(|_| ConnectError::Timeout(ConnectStage::Handshake))??;
        tracing::info!("Noise session established");

        let (sink, stream) = ws.split();
        let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (closed_tx, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            table: StdMutex::new(Table {
                next_id: 1,
                map: HashMap::new(),
                closed: false,
            }),
            jobs: jobs_tx,
            ctrl: ctrl_tx,
            slots: Arc::new(Semaphore::new(WRITE_QUEUE_SLOTS)),
            transport: StdMutex::new(transport),
            closed: closed_tx,
            tasks: StdMutex::new(Vec::new()),
        });
        let writer = tokio::spawn(writer_task(shared.clone(), sink, jobs_rx, ctrl_rx, opts));
        let reader = tokio::spawn(reader_task(shared.clone(), stream));
        shared
            .tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend([writer, reader]);
        Ok(Connection {
            inner: Arc::new(ConnInner { shared }),
        })
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.inner.shared
    }

    /// `Some` once the connection has ended.
    pub fn outcome(&self) -> Option<Outcome> {
        self.shared().outcome()
    }

    pub fn is_closed(&self) -> bool {
        self.outcome().is_some()
    }

    /// Wait until the connection ends and say how.
    pub async fn wait_closed(&self) -> Outcome {
        let mut rx = self.shared().closed.subscribe();
        loop {
            if let Some(o) = rx.borrow_and_update().clone() {
                return o;
            }
            if rx.changed().await.is_err() {
                return Outcome::Closed;
            }
        }
    }

    /// Close the connection cleanly (a WebSocket close frame, then the tasks
    /// end). Open streams fail with `ConnectionClosed(Stopped)`.
    pub async fn close(&self) {
        self.shared().close(Outcome::Stopped);
        let tasks: Vec<_> = std::mem::take(
            &mut *self
                .shared()
                .tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
        );
        for mut t in tasks {
            if tokio::time::timeout(CLOSE_GRACE + Duration::from_millis(500), &mut t)
                .await
                .is_err()
            {
                t.abort();
            }
        }
    }

    /// Reset a stream explicitly (SDK `_reset_stream`).
    pub async fn reset(
        &self,
        stream_id: i64,
        service: ServiceType,
        reason: &str,
    ) -> Result<(), RequestError> {
        let state = self.shared().lock_table().map.get(&stream_id).cloned();
        if let Some(state) = state {
            // The handle must not send a second reset when it is closed.
            state.lock().reset_requested = true;
        }
        let (tx, rx) = oneshot::channel();
        self.shared()
            .enqueue_reset(service, stream_id, reason, Some(tx))?;
        self.shared().ack(rx).await
    }

    /// A buffered request for small replies, with a response cap of
    /// [`MAX_RESPONSE_BYTES`]. A body over 64 KiB is uploaded in 16 KiB parts.
    /// On timeout or cancellation the stream is reset.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[Header],
        body: &[u8],
        service: ServiceType,
        timeout: Duration,
    ) -> Result<BufferedResponse, RequestError> {
        let shared = self.shared();
        let state = StreamState::new(service, StreamKind::Buffered);
        let in_parts = body.len() > MAX_INLINE_REQUEST_BYTES;
        let permit = shared.acquire().await?;
        let (id, ack) = shared.enqueue_request(
            permit,
            service,
            method,
            path,
            headers,
            if in_parts { Vec::new() } else { body.to_vec() },
            !in_parts,
            Some(state.clone()),
        )?;
        let _guard = StreamGuard {
            conn: self.clone(),
            id,
            state: state.clone(),
        };
        shared.ack(ack).await?;
        if in_parts {
            let mut offset = 0;
            while offset < body.len() {
                let end = (offset + REQUEST_CHUNK_BYTES).min(body.len());
                let permit = shared.acquire().await?;
                let ack = shared.enqueue_body(
                    permit,
                    service,
                    id,
                    body[offset..end].to_vec(),
                    end == body.len(),
                )?;
                shared.ack(ack).await?;
                offset = end;
            }
        }
        match tokio::time::timeout(timeout, state.wait_buffered()).await {
            Ok(r) => r,
            Err(_) => Err(RequestError::Timeout),
        }
    }

    /// Open a bounded HTTP response stream. The head (status and headers) is
    /// available on return; body chunks follow without holding up other
    /// streams. A consumer that exceeds `opts.max_buffer_bytes` fails its own
    /// stream and the connection resets it. Dropping the stream before its end
    /// cancels the request.
    pub async fn stream_http(
        &self,
        method: &str,
        path: &str,
        headers: &[Header],
        body: &[u8],
        service: ServiceType,
        opts: HttpStreamOptions,
    ) -> Result<HttpStream, RequestError> {
        let shared = self.shared();
        let state = StreamState::new(
            service,
            StreamKind::Http {
                max_bytes: opts.max_buffer_bytes,
            },
        );
        let permit = shared.acquire().await?;
        let (id, ack) = shared.enqueue_request(
            permit,
            service,
            method,
            path,
            headers,
            body.to_vec(),
            true,
            Some(state.clone()),
        )?;
        let guard = StreamGuard {
            conn: self.clone(),
            id,
            state: state.clone(),
        };
        shared.ack(ack).await?;
        let (status, headers) =
            match tokio::time::timeout(opts.head_timeout, state.wait_head()).await {
                Ok(r) => r?,
                Err(_) => return Err(RequestError::Timeout),
            };
        Ok(HttpStream {
            _guard: guard,
            status,
            headers,
        })
    }

    /// Start a request whose body stays open: write with
    /// [`StreamingRequest::send_body`], finish with
    /// [`half_close`](StreamingRequest::half_close), read the response with
    /// [`read`](StreamingRequest::read). This is how the control stream runs.
    pub async fn stream_request(
        &self,
        method: &str,
        path: &str,
        headers: &[Header],
        service: ServiceType,
        limits: StreamLimits,
    ) -> Result<StreamingRequest, RequestError> {
        assert!(
            limits.max_buffer_bytes >= 1 && limits.max_buffer_chunks >= 1,
            "stream limits must be positive"
        );
        let shared = self.shared();
        let state = StreamState::new(
            service,
            StreamKind::Streaming {
                max_bytes: limits.max_buffer_bytes,
                max_chunks: limits.max_buffer_chunks,
            },
        );
        let permit = shared.acquire().await?;
        let (id, ack) = shared.enqueue_request(
            permit,
            service,
            method,
            path,
            headers,
            Vec::new(),
            false,
            Some(state.clone()),
        )?;
        let request = StreamingRequest {
            conn: self.clone(),
            id,
            service,
            state,
            send: StdMutex::new(SendFlags::default()),
            end_lock: tokio::sync::Mutex::new(()),
            close_complete: AtomicBool::new(false),
        };
        shared.ack(ack).await?;
        Ok(request)
    }
}

/// Removes a stream from the table when its handle is dropped, resetting it
/// first when the server has not finished or reset it.
struct StreamGuard {
    conn: Connection,
    id: i64,
    state: Arc<StreamState>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let shared = self.conn.shared();
        shared.remove_stream(self.id);
        if self.state.needs_reset() {
            self.state.lock().reset_requested = true;
            shared.reset_nowait(self.state.service, self.id, "request ended");
        }
    }
}

/// A response whose body arrives as bounded chunks.
pub struct HttpStream {
    _guard: StreamGuard,
    status: u16,
    headers: Vec<Header>,
}

impl fmt::Debug for HttpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpStream")
            .field("stream_id", &self._guard.id)
            .field("status", &self.status)
            .finish()
    }
}

impl HttpStream {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub fn stream_id(&self) -> i64 {
        self._guard.id
    }

    /// Next body chunk (up to 16 KiB), `Ok(None)` at a clean end.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, RequestError> {
        self._guard.state.read_chunk().await
    }

    /// The body as a `Stream` of chunks; it ends after the first error.
    pub fn into_stream(self) -> impl Stream<Item = Result<Vec<u8>, RequestError>> {
        futures_util::stream::unfold(Some(self), |s| async move {
            let mut s = s?;
            match s.next_chunk().await {
                Ok(Some(c)) => Some((Ok(c), Some(s))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        })
    }

    /// Cancel the request if it has not ended. (Dropping does the same.)
    pub fn close(self) {}
}

#[derive(Default)]
struct SendFlags {
    input_closed: bool,
    input_eof_sent: bool,
}

/// One request with independent input and output lifetimes; one reader.
///
/// `send_body` sends immediately, `half_close` ends only the upload,
/// `wait_response` validates the HTTP status, `read` yields response bytes as
/// they arrive. Receive queues and send chunks have hard bounds: an overflow
/// is an error, never silent loss. Call [`close`](Self::close) when done;
/// dropping an unfinished request resets it.
pub struct StreamingRequest {
    conn: Connection,
    id: i64,
    service: ServiceType,
    state: Arc<StreamState>,
    send: StdMutex<SendFlags>,
    end_lock: tokio::sync::Mutex<()>,
    close_complete: AtomicBool,
}

impl fmt::Debug for StreamingRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingRequest")
            .field("stream_id", &self.id)
            .finish()
    }
}

impl StreamingRequest {
    pub fn stream_id(&self) -> i64 {
        self.id
    }

    /// The response status once the head has arrived.
    pub fn status(&self) -> Option<u16> {
        self.state.lock().status
    }

    pub fn headers(&self) -> Vec<Header> {
        self.state.lock().headers.clone()
    }

    fn check(&self) -> Result<(), RequestError> {
        let g = self.state.lock();
        if let Some(e) = &g.error {
            return Err(e.clone());
        }
        if g.closed {
            return Err(RequestError::StreamClosed);
        }
        Ok(())
    }

    /// Wait for the response head. Any non-2xx status is an error carrying up
    /// to 64 KiB of the body.
    pub async fn wait_response(&self) -> Result<u16, RequestError> {
        let (status, _) = self.state.wait_head().await?;
        if !(200..300).contains(&status) {
            let mut body = Vec::new();
            while body.len() < MAX_ERROR_BYTES {
                match self.state.read_chunk().await? {
                    Some(c) => {
                        let take = c.len().min(MAX_ERROR_BYTES - body.len());
                        body.extend_from_slice(&c[..take]);
                    }
                    None => break,
                }
            }
            return Err(RequestError::Status { status, body });
        }
        Ok(status)
    }

    /// Next non-empty response chunk, or `None` at a clean end.
    pub async fn read(&self) -> Result<Option<Vec<u8>>, RequestError> {
        self.state.read_chunk().await
    }

    /// Send a body chunk (at most 64 KiB); `end_body` also closes the upload.
    pub async fn send_body(&self, data: &[u8], end_body: bool) -> Result<(), RequestError> {
        self.check()?;
        if self
            .send
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .input_closed
        {
            return Err(RequestError::BodyClosed);
        }
        if data.len() > MAX_SEND_BYTES {
            return Err(RequestError::ChunkTooLarge);
        }
        if end_body {
            self.send
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .input_closed = true;
            let _end = self.end_lock.lock().await;
            self.send_inner(data, true).await
        } else {
            self.send_inner(data, false).await
        }
    }

    async fn send_inner(&self, data: &[u8], end_body: bool) -> Result<(), RequestError> {
        self.check()?;
        if self
            .send
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .input_eof_sent
        {
            return Err(RequestError::BodyClosed);
        }
        let shared = self.conn.shared();
        let permit = shared.acquire().await?;
        let ack = shared.enqueue_body(permit, self.service, self.id, data.to_vec(), end_body)?;
        shared.ack(ack).await?;
        if end_body {
            self.send
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .input_eof_sent = true;
        }
        Ok(())
    }

    /// End only the upload; the response keeps flowing.
    pub async fn half_close(&self) -> Result<(), RequestError> {
        self.send
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .input_closed = true;
        let _end = self.end_lock.lock().await;
        self.check()?;
        let sent = self
            .send
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .input_eof_sent;
        if !sent {
            self.send_inner(&[], true).await?;
        }
        Ok(())
    }

    /// Close both directions: resets the stream unless both sides already
    /// finished, and forgets it. Safe to call twice.
    pub async fn close(&self) {
        if self.close_complete.load(Ordering::Acquire) {
            return;
        }
        {
            let mut g = self.state.lock();
            g.closed = true;
            g.chunks.clear();
            g.bytes = 0;
        }
        self.state.notify.notify_one();
        let _end = self.end_lock.lock().await;
        if self.close_complete.load(Ordering::Acquire) {
            return;
        }
        let finished = {
            let ended = self.state.lock().ended;
            let sent = self
                .send
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .input_eof_sent;
            (ended && sent) || self.state.lock().reset_requested
        };
        if !finished {
            let _ = tokio::time::timeout(
                CLOSE_GRACE,
                self.conn
                    .reset(self.id, self.service, "client closed stream"),
            )
            .await;
        }
        self.close_complete.store(true, Ordering::Release);
        self.conn.shared().remove_stream(self.id);
    }
}

impl Drop for StreamingRequest {
    fn drop(&mut self) {
        if self.close_complete.load(Ordering::Acquire) {
            return;
        }
        let shared = self.conn.shared();
        shared.remove_stream(self.id);
        let finished = {
            let ended = self.state.lock().ended;
            let sent = self.send.lock().map(|s| s.input_eof_sent).unwrap_or(false);
            ended && sent
        };
        if !finished && !self.state.lock().reset_requested {
            shared.reset_nowait(self.service, self.id, "client closed stream");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::envelope::{
        ApplicationResponse, BodyChunk, Reset, ServiceFrame, ServiceFrameBody,
    };
    use crate::muse::noise::NoiseXxResponder;
    use crate::muse::transport::test_peer::VmSide;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    const SHORT: Duration = Duration::from_millis(150);

    #[derive(Debug, Default, Clone)]
    struct Seen {
        path_and_query: String,
        authorization: Option<String>,
        extensions: Option<String>,
        user_agent: Option<String>,
    }

    struct TestVm {
        ws: WebSocketStream<TcpStream>,
        vm: VmSide,
        seen: Seen,
    }

    fn rejection(status: u16, location: Option<&str>) -> ErrorResponse {
        let mut b = tungstenite::http::Response::builder().status(status);
        if let Some(l) = location {
            b = b.header("Location", l);
        }
        b.body(None).unwrap()
    }

    /// Accept one TCP connection and upgrade it, or answer with `reject`.
    async fn accept_ws(
        listener: &TcpListener,
        reject: Option<ErrorResponse>,
    ) -> Option<(WebSocketStream<TcpStream>, Seen)> {
        let (tcp, _) = listener.accept().await.unwrap();
        let seen = Arc::new(StdMutex::new(Seen::default()));
        let seen2 = seen.clone();
        let cb = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            let h = req.headers();
            let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(String::from);
            *seen2.lock().unwrap() = Seen {
                path_and_query: req.uri().path_and_query().unwrap().to_string(),
                authorization: get("authorization"),
                extensions: get("sec-websocket-extensions"),
                user_agent: get("user-agent"),
            };
            match reject {
                Some(r) => Err(r),
                None => Ok(resp),
            }
        };
        let ws = accept_hdr_async(tcp, cb).await.ok()?;
        let s = seen.lock().unwrap().clone();
        Some((ws, s))
    }

    async fn vm_handshake(mut ws: WebSocketStream<TcpStream>, seen: Seen) -> TestVm {
        let mut responder = NoiseXxResponder::new(&[]);
        let m1 = ws.next().await.unwrap().unwrap().into_data();
        let m2 = responder.read_message1_and_write_message2(&m1).unwrap();
        ws.send(Message::Binary(m2.into())).await.unwrap();
        let m3 = ws.next().await.unwrap().unwrap().into_data();
        responder.read_message3(&m3).unwrap();
        let (send, recv) = responder.split().unwrap();
        TestVm {
            ws,
            vm: VmSide::new(send, recv),
            seen,
        }
    }

    impl TestVm {
        async fn recv(&mut self) -> (ServiceType, ServiceFrame) {
            loop {
                match self.ws.next().await.expect("socket open").expect("ws ok") {
                    Message::Binary(b) => {
                        if let Some(r) = self.vm.decode(&b) {
                            return r;
                        }
                    }
                    Message::Close(_) => panic!("client closed the socket"),
                    _ => {}
                }
            }
        }

        async fn try_recv(&mut self, within: Duration) -> Option<(ServiceType, ServiceFrame)> {
            tokio::time::timeout(within, self.recv()).await.ok()
        }

        async fn send(&mut self, frame: ServiceFrame) {
            for f in self.vm.frames(&frame) {
                self.ws.send(Message::Binary(f.into())).await.unwrap();
            }
        }

        async fn expect_reset(&mut self, id: i64) -> Reset {
            let (_, frame) = self.recv().await;
            assert_eq!(frame.stream_id, id);
            match frame.body {
                Some(ServiceFrameBody::Reset(r)) => r,
                other => panic!("expected reset, got {other:?}"),
            }
        }

        /// Read until the client's close frame (or EOF).
        async fn saw_close(&mut self) -> bool {
            loop {
                match tokio::time::timeout(Duration::from_secs(3), self.ws.next()).await {
                    Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return true,
                    Ok(Some(Ok(_))) => {}
                    Err(_) => return false,
                }
            }
        }
    }

    async fn bind() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        (l, addr)
    }

    async fn pair_with(opts: ConnectOptions) -> (Connection, TestVm) {
        let (l, addr) = bind().await;
        let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
        let server = async {
            let (ws, seen) = accept_ws(&l, None).await.unwrap();
            vm_handshake(ws, seen).await
        };
        let (conn, vm) = tokio::join!(Connection::connect(&ep, "secret-token", opts), server);
        (conn.unwrap(), vm)
    }

    async fn pair() -> (Connection, TestVm) {
        pair_with(ConnectOptions::default()).await
    }

    fn response(id: i64, status: i32, body: &[u8], end: bool) -> ServiceFrame {
        ServiceFrame::response(
            id,
            ApplicationResponse {
                status,
                headers: vec![Header::new("content-type", "text/plain")],
                body: body.to_vec(),
                end_body: end,
            },
        )
    }

    fn chunk(id: i64, data: &[u8], end: bool) -> ServiceFrame {
        ServiceFrame::body_chunk(
            id,
            BodyChunk {
                data: data.to_vec(),
                end_body: end,
            },
        )
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 131 + 7) % 251) as u8).collect()
    }

    /// Run a test body with a hard time limit.
    async fn limited<F: std::future::Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(20), f)
            .await
            .expect("test timed out")
    }

    // -- URL and origin helpers ------------------------------------------

    #[test]
    fn url_matches_the_sdk() {
        let e = Endpoint::new("vm.example", "test&vm", Some("hatch-web")).unwrap();
        assert_eq!(
            e.url(),
            "wss://vm.example/v1/noise?vm_id=test%26vm&app_id=hatch-web"
        );
        let e = Endpoint::new("vm.example", "it's (a)*!~ é/ _.-", Some("00042")).unwrap();
        assert_eq!(
            e.url(),
            "wss://vm.example/v1/noise?vm_id=it's%20(a)*!~%20%C3%A9%2F%20_.-&app_id=42"
        );
        assert_eq!(
            Endpoint::new("vm.example", "v", None).unwrap().url(),
            "wss://vm.example/v1/noise?vm_id=v"
        );
    }

    #[test]
    fn bad_app_ids_and_hosts_are_rejected() {
        for bad in [
            "",
            "0",
            "-1",
            "abc",
            "9223372036854775808",
            "12345678901234567890",
            "１２",
        ] {
            assert!(
                matches!(
                    Endpoint::new("vm.example", "v", Some(bad)),
                    Err(ConnectError::InvalidUrl(_))
                ),
                "{bad}"
            );
        }
        assert!(Endpoint::new("vm.example", "v", Some("9223372036854775807")).is_ok());
        for bad in ["", "a/b", "user@host", "host#x", "host?x"] {
            assert!(Endpoint::new(bad, "v", None).is_err(), "{bad}");
        }
        // Production endpoints are always wss.
        assert!(
            Endpoint::new("127.0.0.1:1", "v", None)
                .unwrap()
                .url()
                .starts_with("wss://")
        );
        assert!(
            Endpoint::insecure_ws("127.0.0.1:1", "v", None)
                .unwrap()
                .url()
                .starts_with("ws://")
        );
    }

    #[test]
    fn same_origin_rules() {
        assert!(same_origin("wss://a.example/x", "wss://A.example:443/y?z"));
        assert!(!same_origin("wss://a.example/x", "ws://a.example/x"));
        assert!(!same_origin("wss://a.example/x", "wss://a.example:444/x"));
        assert!(!same_origin("wss://a.example/x", "wss://b.example/x"));
        assert!(!same_origin("wss://a.example/x", "wss://user@a.example/x"));
        assert!(!same_origin("wss://a.example/x", "not a url"));
    }

    // -- connect ----------------------------------------------------------

    #[tokio::test]
    async fn connects_with_expected_url_headers_and_no_compression() {
        limited(async {
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "a b&c", Some("00042")).unwrap();
            let server = async {
                let (ws, seen) = accept_ws(&l, None).await.unwrap();
                vm_handshake(ws, seen).await
            };
            let (conn, vm) = tokio::join!(
                Connection::connect(&ep, "secret-token", ConnectOptions::default()),
                server
            );
            let conn = conn.unwrap();
            assert_eq!(
                vm.seen.path_and_query,
                "/v1/noise?vm_id=a%20b%26c&app_id=42"
            );
            assert_eq!(
                vm.seen.authorization.as_deref(),
                Some("Bearer secret-token")
            );
            assert_eq!(vm.seen.extensions, None);
            assert!(vm.seen.user_agent.unwrap().starts_with("dotdot/"));
            assert!(!conn.is_closed());
            assert!(!format!("{conn:?}").contains("secret-token"));
        })
        .await;
    }

    async fn connect_error(reject: ErrorResponse) -> ConnectError {
        let (l, addr) = bind().await;
        let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
        let server = async { accept_ws(&l, Some(reject)).await };
        let (r, _) = tokio::join!(
            Connection::connect(&ep, "t", ConnectOptions::default()),
            server
        );
        r.unwrap_err()
    }

    #[tokio::test]
    async fn upgrade_401_403_and_other_statuses_are_distinct() {
        limited(async {
            assert_eq!(
                connect_error(rejection(401, None)).await,
                ConnectError::AuthRejected
            );
            assert_eq!(
                connect_error(rejection(403, None)).await,
                ConnectError::Forbidden
            );
            assert_eq!(
                connect_error(rejection(503, None)).await,
                ConnectError::Rejected(503)
            );
        })
        .await;
    }

    #[tokio::test]
    async fn same_origin_redirect_is_followed_and_cross_origin_refused() {
        limited(async {
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
            let server = async {
                let _ = accept_ws(&l, Some(rejection(302, Some("/v1/noise?vm_id=moved")))).await;
                let (ws, seen) = accept_ws(&l, None).await.unwrap();
                vm_handshake(ws, seen).await
            };
            let (conn, vm) = tokio::join!(
                Connection::connect(&ep, "t", ConnectOptions::default()),
                server
            );
            conn.unwrap();
            assert_eq!(vm.seen.path_and_query, "/v1/noise?vm_id=moved");
            assert_eq!(vm.seen.authorization.as_deref(), Some("Bearer t"));

            // Another host: never followed, the bearer never leaves.
            let err = connect_error(rejection(302, Some("ws://127.0.0.2:1/v1/noise"))).await;
            assert_eq!(err, ConnectError::Rejected(302));
            // Another scheme on the same host and port.
            let err = connect_error(rejection(307, Some("wss://127.0.0.1/x"))).await;
            assert_eq!(err, ConnectError::Rejected(307));
        })
        .await;
    }

    #[tokio::test]
    async fn redirect_loops_stop_after_five() {
        limited(async {
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
            let server = async {
                for _ in 0..=MAX_REDIRECTS {
                    let _ = accept_ws(&l, Some(rejection(302, Some("/v1/noise?vm_id=loop")))).await;
                }
            };
            let (r, _) = tokio::join!(
                Connection::connect(&ep, "t", ConnectOptions::default()),
                server
            );
            assert_eq!(r.unwrap_err(), ConnectError::Rejected(302));
        })
        .await;
    }

    #[tokio::test]
    async fn handshake_and_open_timeouts() {
        limited(async {
            // Upgrade succeeds but the VM never speaks Noise.
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
            let opts = ConnectOptions {
                handshake_timeout: SHORT,
                ..Default::default()
            };
            let server = async {
                let (ws, _) = accept_ws(&l, None).await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                drop(ws);
            };
            let (r, _) = tokio::join!(Connection::connect(&ep, "t", opts), server);
            assert_eq!(
                r.unwrap_err(),
                ConnectError::Timeout(ConnectStage::Handshake)
            );

            // TCP accepted, but no HTTP answer.
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
            let opts = ConnectOptions {
                open_timeout: SHORT,
                ..Default::default()
            };
            let server = async {
                let (_tcp, _) = l.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
            };
            let (r, _) = tokio::join!(Connection::connect(&ep, "t", opts), server);
            assert_eq!(r.unwrap_err(), ConnectError::Timeout(ConnectStage::Open));
        })
        .await;
    }

    #[tokio::test]
    async fn handshake_text_frame_is_a_protocol_error() {
        limited(async {
            let (l, addr) = bind().await;
            let ep = Endpoint::insecure_ws(&addr, "vm-1", None).unwrap();
            let server = async {
                let (mut ws, _) = accept_ws(&l, None).await.unwrap();
                let _m1 = ws.next().await;
                ws.send(Message::Text("hello".into())).await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
            };
            let (r, _) = tokio::join!(
                Connection::connect(&ep, "t", ConnectOptions::default()),
                server
            );
            assert!(
                matches!(r.unwrap_err(), ConnectError::Protocol(m) if m.contains("text frame"))
            );
        })
        .await;
    }

    // -- buffered requests --------------------------------------------------

    #[tokio::test]
    async fn buffered_request_round_trip_and_multiplexing() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c1 = conn.clone();
            let t1 = tokio::spawn(async move {
                c1.request(
                    "GET",
                    "/one",
                    &[Header::new("x-app-id", "musegadget")],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (svc, f1) = vm.recv().await;
            assert_eq!((svc, f1.stream_id), (ServiceType::Daemon, 1));
            match &f1.body {
                Some(ServiceFrameBody::Request(r)) => {
                    assert_eq!((r.verb.as_str(), r.path.as_str()), ("GET", "/one"));
                    assert_eq!(r.headers, vec![Header::new("x-app-id", "musegadget")]);
                    assert!(r.end_body);
                }
                other => panic!("{other:?}"),
            }
            let c2 = conn.clone();
            let t2 = tokio::spawn(async move {
                c2.request(
                    "POST",
                    "/two",
                    &[],
                    b"{}",
                    ServiceType::Gadget,
                    Duration::from_secs(5),
                )
                .await
            });
            let (svc, f2) = vm.recv().await;
            assert_eq!((svc, f2.stream_id), (ServiceType::Gadget, 2));
            // Answer out of order; the second in two pieces.
            vm.send(response(2, 200, b"par", false)).await;
            vm.send(response(1, 404, b"nope", true)).await;
            vm.send(chunk(2, b"tial", true)).await;
            let r1 = t1.await.unwrap().unwrap();
            assert_eq!((r1.status, r1.body.as_slice()), (404, &b"nope"[..]));
            assert_eq!(r1.headers, vec![Header::new("content-type", "text/plain")]);
            let r2 = t2.await.unwrap().unwrap();
            assert_eq!((r2.status, r2.body.as_slice()), (200, &b"partial"[..]));
            // Completed requests send nothing further.
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn large_response_spans_websocket_messages() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/big",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(10),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            let body = pattern(500_000);
            vm.send(response(f.stream_id, 200, &body, true)).await;
            assert_eq!(t.await.unwrap().unwrap().body, body);
        })
        .await;
    }

    #[tokio::test]
    async fn oversize_response_fails_and_resets() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/big",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(10),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 200, &pattern(600_000), false))
                .await;
            vm.send(chunk(f.stream_id, &pattern(600_000), false)).await;
            assert_eq!(
                t.await.unwrap().unwrap_err(),
                RequestError::ResponseTooLarge
            );
            vm.expect_reset(f.stream_id).await;
        })
        .await;
    }

    #[tokio::test]
    async fn large_request_body_uploads_in_parts() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let body = pattern(100_000);
            let c = conn.clone();
            let b2 = body.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "POST",
                    "/up",
                    &[],
                    &b2,
                    ServiceType::Daemon,
                    Duration::from_secs(10),
                )
                .await
            });
            let (_, head) = vm.recv().await;
            match &head.body {
                Some(ServiceFrameBody::Request(r)) => {
                    assert!(!r.end_body);
                    assert!(r.body.is_empty());
                }
                other => panic!("{other:?}"),
            }
            let mut got = Vec::new();
            loop {
                let (svc, f) = vm.recv().await;
                assert_eq!((svc, f.stream_id), (ServiceType::Daemon, head.stream_id));
                match f.body {
                    Some(ServiceFrameBody::BodyChunk(c)) => {
                        assert!(c.data.len() <= REQUEST_CHUNK_BYTES);
                        got.extend_from_slice(&c.data);
                        if c.end_body {
                            break;
                        }
                    }
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(got, body);
            vm.send(response(head.stream_id, 200, b"ok", true)).await;
            assert_eq!(t.await.unwrap().unwrap().body, b"ok");
        })
        .await;
    }

    #[tokio::test]
    async fn server_reset_fails_request_without_a_reply_reset() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(ServiceFrame::reset(
                f.stream_id,
                Reset {
                    code: ResetCode::RefusedStream,
                    reason: "boom".into(),
                },
            ))
            .await;
            assert_eq!(
                t.await.unwrap().unwrap_err(),
                RequestError::StreamReset("boom".into())
            );
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn request_timeout_resets_the_stream() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let r = conn
                .request(
                    "GET",
                    "/slow",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_millis(100),
                )
                .await;
            assert_eq!(r.unwrap_err(), RequestError::Timeout);
            let (_, f) = vm.recv().await;
            assert_eq!(f.stream_id, 1);
            let reset = vm.expect_reset(1).await;
            assert_eq!(reset.reason, "request ended");
            assert_eq!(reset.code, ResetCode::Cancelled);
        })
        .await;
    }

    #[tokio::test]
    async fn cancelled_request_resets_the_stream() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(30),
                )
                .await
            });
            vm.recv().await;
            t.abort();
            let _ = t.await;
            vm.expect_reset(1).await;
        })
        .await;
    }

    #[tokio::test]
    async fn invalid_response_heads_are_rejected() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 99, b"", true)).await;
            assert!(matches!(
                t.await.unwrap().unwrap_err(),
                RequestError::InvalidResponse(_)
            ));
            vm.expect_reset(f.stream_id).await;

            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/y",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(chunk(f.stream_id, b"body before head", true)).await;
            assert!(matches!(
                t.await.unwrap().unwrap_err(),
                RequestError::InvalidResponse(m) if m == "response body before head"
            ));
        })
        .await;
    }

    // -- response streams ----------------------------------------------------

    #[tokio::test]
    async fn stream_http_exposes_head_and_chunks() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.stream_http(
                    "POST",
                    "/chat/subscribe",
                    &[Header::new("Accept", "application/x-ndjson")],
                    b"{\"session_id\":\"s\"}",
                    ServiceType::Daemon,
                    HttpStreamOptions::default(),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 200, b"a\n", false)).await;
            let mut s = t.await.unwrap().unwrap();
            assert_eq!(s.status(), 200);
            assert_eq!(s.headers(), &[Header::new("content-type", "text/plain")]);
            vm.send(chunk(f.stream_id, b"b\n", false)).await;
            vm.send(chunk(f.stream_id, b"", false)).await;
            vm.send(chunk(f.stream_id, b"c\n", true)).await;
            let mut all = Vec::new();
            while let Some(c) = s.next_chunk().await.unwrap() {
                assert!(!c.is_empty());
                all.extend(c);
            }
            assert_eq!(all, b"a\nb\nc\n");
            drop(s);
            // A finished stream is not reset on drop.
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn stream_http_into_stream_and_error_status() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.stream_http(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    HttpStreamOptions::default(),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 404, b"x", false)).await;
            let s = t.await.unwrap().unwrap();
            assert_eq!(s.status(), 404);
            vm.send(chunk(f.stream_id, b"y", false)).await;
            vm.send(ServiceFrame::reset(f.stream_id, Reset::default()))
                .await;
            let items: Vec<_> = s.into_stream().collect().await;
            // The reset may race ahead of the reads; either way the stream ends in an error.
            assert!(matches!(
                items.last(),
                Some(Err(RequestError::StreamReset(_)))
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn stream_http_buffer_overflow_fails_the_stream_and_resets_it() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.stream_http(
                    "GET",
                    "/audio",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    HttpStreamOptions {
                        max_buffer_bytes: 1000,
                        ..Default::default()
                    },
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 200, b"", false)).await;
            let mut s = t.await.unwrap().unwrap();
            vm.send(chunk(f.stream_id, &[1; 600], false)).await;
            vm.send(chunk(f.stream_id, &[2; 600], false)).await;
            vm.expect_reset(f.stream_id).await;
            assert_eq!(s.next_chunk().await.unwrap_err(), RequestError::BufferFull);
            // Other streams are unaffected.
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/ok",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (_, g) = vm.recv().await;
            vm.send(response(g.stream_id, 200, b"fine", true)).await;
            assert_eq!(t.await.unwrap().unwrap().body, b"fine");
            drop(s);
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn dropping_an_unfinished_http_stream_resets_it() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.stream_http(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    HttpStreamOptions::default(),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 200, b"partial", false)).await;
            let s = t.await.unwrap().unwrap();
            drop(s);
            let r = vm.expect_reset(f.stream_id).await;
            assert_eq!(r.reason, "request ended");
        })
        .await;
    }

    #[tokio::test]
    async fn stream_http_head_timeout() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let r = conn
                .stream_http(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    HttpStreamOptions {
                        head_timeout: Duration::from_millis(100),
                        ..Default::default()
                    },
                )
                .await;
            assert_eq!(r.unwrap_err(), RequestError::Timeout);
            vm.recv().await;
            vm.expect_reset(1).await;
        })
        .await;
    }

    // -- duplex streams (the control stream's shape) -----------------------------

    async fn open_control(conn: &Connection, vm: &mut TestVm) -> StreamingRequest {
        let c = conn.clone();
        let t = tokio::spawn(async move {
            c.stream_request(
                "POST",
                "/api/gadget/control",
                &[],
                ServiceType::Gadget,
                StreamLimits::default(),
            )
            .await
        });
        let (svc, f) = vm.recv().await;
        assert_eq!(svc, ServiceType::Gadget);
        match &f.body {
            Some(ServiceFrameBody::Request(r)) => {
                assert_eq!(r.path, "/api/gadget/control");
                assert!(!r.end_body, "the request body stays open");
            }
            other => panic!("{other:?}"),
        }
        t.await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn streaming_request_is_duplex() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let req = open_control(&conn, &mut vm).await;
            let id = req.stream_id();
            vm.send(response(id, 200, b"", false)).await;
            assert_eq!(req.wait_response().await.unwrap(), 200);

            req.send_body(b"hello", false).await.unwrap();
            let (svc, f) = vm.recv().await;
            assert_eq!(svc, ServiceType::Gadget);
            assert_eq!(
                f.body,
                Some(ServiceFrameBody::BodyChunk(BodyChunk {
                    data: b"hello".to_vec(),
                    end_body: false
                }))
            );
            vm.send(chunk(id, b"pong", false)).await;
            assert_eq!(req.read().await.unwrap().unwrap(), b"pong");

            req.half_close().await.unwrap();
            let (_, f) = vm.recv().await;
            assert_eq!(
                f.body,
                Some(ServiceFrameBody::BodyChunk(BodyChunk {
                    data: vec![],
                    end_body: true
                }))
            );
            assert_eq!(
                req.send_body(b"late", false).await.unwrap_err(),
                RequestError::BodyClosed
            );
            // The download is still open after the half close.
            vm.send(chunk(id, b"more", false)).await;
            assert_eq!(req.read().await.unwrap().unwrap(), b"more");
            vm.send(chunk(id, b"", true)).await;
            assert_eq!(req.read().await.unwrap(), None);
            // Both sides finished: closing sends nothing.
            req.close().await;
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn streaming_request_non_2xx_is_an_error_with_the_body() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let req = open_control(&conn, &mut vm).await;
            vm.send(response(req.stream_id(), 403, b"no", true)).await;
            assert_eq!(
                req.wait_response().await.unwrap_err(),
                RequestError::Status {
                    status: 403,
                    body: b"no".to_vec()
                }
            );
        })
        .await;
    }

    #[tokio::test]
    async fn streaming_request_close_resets_and_blocks_reads() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let req = open_control(&conn, &mut vm).await;
            vm.send(response(req.stream_id(), 200, b"", false)).await;
            req.wait_response().await.unwrap();
            req.close().await;
            let r = vm.expect_reset(req.stream_id()).await;
            assert_eq!(r.reason, "client closed stream");
            assert_eq!(req.read().await.unwrap_err(), RequestError::StreamClosed);
            req.close().await; // idempotent
            assert!(vm.try_recv(SHORT).await.is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn dropping_a_streaming_request_resets_it() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let req = open_control(&conn, &mut vm).await;
            let id = req.stream_id();
            drop(req);
            vm.expect_reset(id).await;
        })
        .await;
    }

    #[tokio::test]
    async fn streaming_request_limits() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let req = open_control(&conn, &mut vm).await;
            let id = req.stream_id();
            assert_eq!(
                req.send_body(&vec![0; MAX_SEND_BYTES + 1], false)
                    .await
                    .unwrap_err(),
                RequestError::ChunkTooLarge
            );
            req.send_body(&vec![0; MAX_SEND_BYTES], false)
                .await
                .unwrap();

            // A receive queue of two chunks overflows on the third.
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.stream_request(
                    "POST",
                    "/small",
                    &[],
                    ServiceType::Daemon,
                    StreamLimits {
                        max_buffer_bytes: 1 << 20,
                        max_buffer_chunks: 2,
                    },
                )
                .await
            });
            let small = loop {
                let (_, f) = vm.recv().await;
                if f.stream_id != id {
                    break f;
                }
            };
            let small_req = t.await.unwrap().unwrap();
            vm.send(response(small.stream_id, 200, b"1", false)).await;
            vm.send(chunk(small.stream_id, b"2", false)).await;
            vm.send(chunk(small.stream_id, b"3", false)).await;
            // Let the reader process everything before the first read.
            while small_req.state.lock().error.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                small_req.read().await.unwrap_err(),
                RequestError::BufferFull
            );

            // A reset from the server fails reads.
            vm.send(ServiceFrame::reset(id, Reset::default())).await;
            assert!(matches!(
                req.read().await.unwrap_err(),
                RequestError::StreamReset(_)
            ));
        })
        .await;
    }

    // -- connection lifetime --------------------------------------------------

    #[tokio::test]
    async fn server_request_frame_is_a_protocol_error() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            vm.recv().await;
            vm.send(ServiceFrame::request(
                7,
                crate::muse::envelope::ApplicationRequest {
                    verb: "GET".into(),
                    path: "/".into(),
                    ..Default::default()
                },
            ))
            .await;
            let outcome = conn.wait_closed().await;
            assert!(
                matches!(outcome, Outcome::ProtocolError(m) if m.contains("unexpected request"))
            );
            assert!(matches!(
                t.await.unwrap().unwrap_err(),
                RequestError::ConnectionClosed(Outcome::ProtocolError(_))
            ));
            // New work on a dead connection fails fast.
            assert!(matches!(
                conn.request("GET", "/y", &[], b"", ServiceType::Daemon, SHORT)
                    .await,
                Err(RequestError::ConnectionClosed(_))
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn tampered_ciphertext_is_a_protocol_error() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let mut frames = vm.vm.frames(&response(1, 200, b"x", true));
            frames[0][0] ^= 1;
            vm.ws
                .send(Message::Binary(frames.remove(0).into()))
                .await
                .unwrap();
            assert!(matches!(
                conn.wait_closed().await,
                Outcome::ProtocolError(_)
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn oversize_websocket_message_is_a_protocol_error() {
        limited(async {
            let (conn, mut vm) = pair().await;
            vm.ws
                .send(Message::Binary(vec![0u8; MAX_WS_MESSAGE + 1].into()))
                .await
                .unwrap();
            assert!(matches!(
                conn.wait_closed().await,
                Outcome::ProtocolError(_)
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn peer_close_ends_the_connection_and_pending_requests() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            vm.recv().await;
            vm.ws.close(None).await.unwrap();
            assert_eq!(conn.wait_closed().await, Outcome::Closed);
            assert_eq!(
                t.await.unwrap().unwrap_err(),
                RequestError::ConnectionClosed(Outcome::Closed)
            );
        })
        .await;
    }

    #[tokio::test]
    async fn local_close_is_clean() {
        limited(async {
            let (conn, mut vm) = pair().await;
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            vm.recv().await;
            conn.close().await;
            assert_eq!(conn.outcome(), Some(Outcome::Stopped));
            assert!(vm.saw_close().await);
            assert_eq!(
                t.await.unwrap().unwrap_err(),
                RequestError::ConnectionClosed(Outcome::Stopped)
            );
        })
        .await;
    }

    #[tokio::test]
    async fn dropping_the_last_handle_closes_the_connection() {
        limited(async {
            let (conn, mut vm) = pair().await;
            drop(conn);
            assert!(vm.saw_close().await);
        })
        .await;
    }

    #[tokio::test]
    async fn unanswered_pings_time_out() {
        limited(async {
            let opts = ConnectOptions {
                ping_interval: Duration::from_millis(80),
                ping_timeout: Duration::from_millis(80),
                ..Default::default()
            };
            let (conn, _vm) = pair_with(opts).await;
            // The test VM never reads, so it never answers.
            assert_eq!(conn.wait_closed().await, Outcome::Timeout);
        })
        .await;
    }

    #[tokio::test]
    async fn answered_pings_keep_the_connection_up_and_server_pings_get_pongs() {
        limited(async {
            let opts = ConnectOptions {
                ping_interval: Duration::from_millis(80),
                ping_timeout: Duration::from_millis(200),
                ..Default::default()
            };
            let (conn, mut vm) = pair_with(opts).await;
            vm.ws
                .send(Message::Ping(b"hi".to_vec().into()))
                .await
                .unwrap();
            let mut pongs = 0;
            let mut pings = 0;
            // Read for a while, answering nothing by hand: the library replies
            // to pings automatically while we read.
            let until = Instant::now() + Duration::from_millis(600);
            while Instant::now() < until {
                if let Ok(Some(Ok(m))) =
                    tokio::time::timeout(Duration::from_millis(50), vm.ws.next()).await
                {
                    match m {
                        Message::Pong(p) if p.as_ref() == b"hi" => pongs += 1,
                        Message::Ping(_) => pings += 1,
                        _ => {}
                    }
                }
            }
            assert!(pongs >= 1, "client must answer a server ping promptly");
            assert!(pings >= 2, "client keeps pinging");
            assert!(!conn.is_closed());
        })
        .await;
    }

    #[tokio::test]
    async fn text_frames_after_the_handshake_are_ignored() {
        limited(async {
            let (conn, mut vm) = pair().await;
            vm.ws.send(Message::Text("noise".into())).await.unwrap();
            let c = conn.clone();
            let t = tokio::spawn(async move {
                c.request(
                    "GET",
                    "/x",
                    &[],
                    b"",
                    ServiceType::Daemon,
                    Duration::from_secs(5),
                )
                .await
            });
            let (_, f) = vm.recv().await;
            vm.send(response(f.stream_id, 200, b"ok", true)).await;
            assert_eq!(t.await.unwrap().unwrap().body, b"ok");
        })
        .await;
    }
}
