// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/service.py
// (`Service.run`, `Backoff`, `_maybe_refresh`, `_session`; not its local socket).
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! The connect loop: keep the device linked to Muse.
//!
//! [`Service::run`] is the SDK's `Service.run`. Each pass of the loop:
//!
//! 1. loads `pairing.json`; none, or an unusable one, polls every
//!    [`UNPAIRED_POLL`];
//! 2. waits for a plausible clock ([`clock_is_sane`]), polling every
//!    [`CLOCK_POLL`] and logging once: TLS certificate checks fail on the
//!    Nura's reset 2010 clock with confusing errors;
//! 3. rotates the device tokens when they are [`TOKEN_REFRESH_AGE`] old (a
//!    failed refresh waits [`TOKEN_RETRY`] before the next try), as a
//!    compare-and-swap that never overwrites a pairing changed meanwhile;
//! 4. lists the leased VMs (`401` forces a refresh and a retry) and picks one;
//! 5. runs one link session on it ([`Serve`]) and acts on how it ended.
//!
//! Delays between attempts are [`Backoff`]: `min(2 * 2^failures, 60)` seconds
//! with no jitter, at least 15 s after a rejection until a session has been
//! registered for [`HEALTHY_SESSION`]. Every wait ends at once on [`Stop`].
//!
//! The account API ([`Account`]) and the session ([`Serve`]) are traits, so
//! the loop is tested against scripted ones on paused tokio time; the wall
//! clock behind the token age and the clock gate is injectable too
//! ([`Service::with_wall_clock`]).
//!
//! Differences from the SDK:
//!
//! * A **revoked** refresh token (`401` on a refresh) removes the owner's
//!   state and goes straight back to the unpaired poll. The SDK sleeps 300 s
//!   first when the refresh was forced by a rejected token.
//! * The **clock gate** is new: no refresh and no connection while the clock
//!   is before 2026.
//! * `describe()` is checked once at construction ([`Service::new`]), not at
//!   each run.
//! * The crash-report hook, the local socket and the executor are not ported;
//!   the registered device has no commands but `device.guide` until M6.
//! * Token rotation is a single owner-locked compare-and-swap
//!   ([`StateStore::rotate_tokens`]) rather than a re-read and a save.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use super::api::{
    ApiClient, DeviceTokens, TOKEN_RETRY, Vm, api_root, clock_is_sane, select_vm, server_hosts,
};
use super::connection::{ConnectOptions, Endpoint};
use super::link::{
    CommandHandler, ConnectFailure, DeviceDescription, DeviceError, LinkError, LinkOptions,
    LinkSession, MAX_CONCURRENT_INVOKES, Outcome,
};
use super::state::{Identity, Pairing, RotateOutcome, StateStore, sdk_token_hint};

/// Poll interval while not paired, or paired with an unusable record.
pub const UNPAIRED_POLL: Duration = Duration::from_secs(30);
/// Poll interval while the system clock is not set.
pub const CLOCK_POLL: Duration = Duration::from_secs(5);
/// The first reconnect delay (`BACKOFF_BASE_S`).
pub const BACKOFF_BASE: Duration = Duration::from_secs(2);
/// The longest reconnect delay (`BACKOFF_MAX_S`).
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// The least delay after the VM or the account API refused the device
/// (`AUTH_BACKOFF_MIN_S`).
pub const AUTH_BACKOFF_MIN: Duration = Duration::from_secs(15);
/// A session registered this long was healthy (`HEALTHY_SESSION_S`).
pub const HEALTHY_SESSION: Duration = Duration::from_secs(30);
/// The delay before reconnecting after a healthy session (`HEALTHY_RECONNECT_S`).
pub const HEALTHY_RECONNECT: Duration = Duration::from_secs(1);
/// How long a one-shot connection waits for registration.
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);

/// The model id dotdot registers with.
pub const DEFAULT_MODEL_ID: &str = "dotdot-echo-dot-2";
/// The model name dotdot registers with.
pub const DEFAULT_MODEL_NAME: &str = "Echo Dot (2nd gen) running dotdot";
/// The name the device registers under.
pub const DEFAULT_DISPLAY_NAME: &str = "Echo Dot";

/// The `device.guide` until M6 gives the device real commands.
pub const DEFAULT_GUIDE: &str = "\
# Echo Dot running dotdot

A smart speaker with a microphone and no screen. Whatever you send to it as a
chat reply is not spoken by the device itself unless the user asked for voice.

## Controls

- Action button, volume buttons and a mute button. Mute cannot be overridden.
- A 12-LED ring shows listening, thinking and speaking.

## Limits

- No commands yet: it only talks with the user.
- Keep replies short; they are heard aloud.
";

// ---------------------------------------------------------------------------
// Backoff
// ---------------------------------------------------------------------------

/// The reconnect delay (SDK `Backoff`): `min(2 * 2^min(failures, 16), 60)`
/// seconds, no jitter, and never below `floor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backoff {
    failures: u32,
    floor: Duration,
}

impl Backoff {
    pub fn new() -> Self {
        Self::default()
    }

    /// The delay to wait now; the next one is longer.
    pub fn next_delay(&mut self) -> Duration {
        let exp = self.failures.min(16);
        let delay =
            (BACKOFF_BASE.as_secs_f64() * 2f64.powi(exp as i32)).min(BACKOFF_MAX.as_secs_f64());
        self.failures = self.failures.saturating_add(1);
        Duration::from_secs_f64(delay).max(self.floor)
    }

    /// Never delay less than [`AUTH_BACKOFF_MIN`] again until [`reset`](Self::reset).
    pub fn raise_floor(&mut self) {
        self.floor = AUTH_BACKOFF_MIN;
    }

    /// A healthy session: start over, floor included.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

// ---------------------------------------------------------------------------
// Stopping
// ---------------------------------------------------------------------------

/// Asks a running [`Service`] to stop. Cheap to clone.
#[derive(Debug, Clone)]
pub struct StopHandle(Arc<watch::Sender<bool>>);

impl StopHandle {
    pub fn stop(&self) {
        self.0.send_replace(true);
    }
}

/// The receiving side of a [`StopHandle`].
#[derive(Debug, Clone)]
pub struct Stop(watch::Receiver<bool>);

impl Stop {
    pub fn is_stopped(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once stopped (immediately if it already is).
    pub async fn stopped(&mut self) {
        loop {
            if *self.0.borrow_and_update() {
                return;
            }
            if self.0.changed().await.is_err() {
                return;
            }
        }
    }
}

/// A new stop switch.
pub fn stop_channel() -> (StopHandle, Stop) {
    let (tx, rx) = watch::channel(false);
    (StopHandle(Arc::new(tx)), Stop(rx))
}

// ---------------------------------------------------------------------------
// The two collaborators
// ---------------------------------------------------------------------------

/// The account API: VM lookup and token rotation.
pub trait Account: Send + Sync {
    /// Leased VMs for the device token, plus the HTTP status if one arrived
    /// ([`ApiClient::fetch_vms`]).
    fn fetch_vms(
        &self,
        access_token: &str,
        root: &str,
    ) -> impl Future<Output = (Vec<Vm>, Option<u16>)> + Send;

    /// Rotate the token pair ([`ApiClient::refresh_device_token`]).
    fn refresh_device_token(
        &self,
        refresh_token: &str,
        device_id: &str,
        root: &str,
        sdk_token: Option<&str>,
    ) -> impl Future<Output = (Option<DeviceTokens>, Option<u16>)> + Send;
}

/// [`Account`] over HTTPS.
#[derive(Debug, Clone)]
pub struct HttpAccount {
    client: ApiClient,
}

impl HttpAccount {
    pub fn new(client: ApiClient) -> Self {
        Self { client }
    }
}

impl Account for HttpAccount {
    async fn fetch_vms(&self, access_token: &str, root: &str) -> (Vec<Vm>, Option<u16>) {
        self.client.fetch_vms(access_token, root).await
    }

    async fn refresh_device_token(
        &self,
        refresh_token: &str,
        device_id: &str,
        root: &str,
        sdk_token: Option<&str>,
    ) -> (Option<DeviceTokens>, Option<u16>) {
        self.client
            .refresh_device_token(refresh_token, device_id, root, sdk_token)
            .await
    }
}

/// What a session needs to run.
#[derive(Debug, Clone)]
pub struct SessionInput {
    pub vm: Vm,
    pub pairing: Pairing,
    pub device: DeviceDescription,
    /// Shared by every session of one service: a command still running when a
    /// session ends keeps its slot.
    pub slots: Arc<Semaphore>,
}

/// How a session went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    pub outcome: Outcome,
    /// How long the session was registered (zero if it never registered).
    pub lasted: Duration,
}

/// Runs one link session until it ends or `stop` fires (SDK `Service.serve`).
pub trait Serve: Send + Sync {
    fn serve(&self, input: SessionInput, stop: Stop) -> impl Future<Output = Served> + Send;
}

/// How the production [`LinkServe`] reaches the VM.
#[derive(Debug, Clone)]
enum Dial {
    /// `wss://{noise_host}`, the host from the pairing (allowlisted).
    Production { custom_server_hosts: bool },
    /// `ws://host:port`, for tests against a fake VM.
    InsecureWs(String),
}

/// [`Serve`] over a real [`LinkSession`].
pub struct LinkServe<H: CommandHandler> {
    handler: Arc<H>,
    dial: Dial,
    app_id: Option<String>,
    options: ConnectOptions,
    active: watch::Sender<Option<LinkSession>>,
}

impl<H: CommandHandler> LinkServe<H> {
    pub fn new(handler: Arc<H>) -> Self {
        let (active, _) = watch::channel(None);
        Self {
            handler,
            dial: Dial::Production {
                custom_server_hosts: server_hosts::custom_server_hosts(),
            },
            app_id: None,
            options: ConnectOptions::default(),
            active,
        }
    }

    /// Set the voice `app_id` query parameter on the Noise WebSocket upgrade
    /// (e.g. `"hatch-web"` for `/voice/realtime`, matching Meta's SDK CLI).
    pub fn with_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.app_id = Some(app_id.into());
        self
    }

    /// Watch the currently registered [`LinkSession`] (`None` while connecting
    /// or disconnected). Voice turns reuse this session instead of reconnecting.
    pub fn active_session(&self) -> watch::Receiver<Option<LinkSession>> {
        self.active.subscribe()
    }

    /// Dial `ws://host_port` instead of the Noise host. For tests against a
    /// fake VM only: the bearer token would cross the network unencrypted.
    pub fn insecure_ws_for_tests(mut self, host_port: impl Into<String>) -> Self {
        self.dial = Dial::InsecureWs(host_port.into());
        self
    }

    fn endpoint(&self, input: &SessionInput) -> Result<Endpoint, ConnectFailure> {
        let id = input.vm.connect_id();
        let endpoint = match &self.dial {
            Dial::Production {
                custom_server_hosts,
            } => {
                let host =
                    server_hosts::noise_host(input.pairing.noise_host(), *custom_server_hosts);
                Endpoint::new(&host, id, self.app_id.as_deref())
            }
            Dial::InsecureWs(host_port) => {
                Endpoint::insecure_ws(host_port, id, self.app_id.as_deref())
            }
        };
        Ok(endpoint?)
    }

    /// Connect and start a session, without waiting for registration.
    pub async fn connect(&self, input: &SessionInput) -> Result<LinkSession, ConnectFailure> {
        let endpoint = self.endpoint(input)?;
        LinkSession::connect(
            &endpoint,
            &input.vm.vm_auth_token,
            self.options.clone(),
            input.device.clone(),
            self.handler.clone(),
            LinkOptions {
                invoke_slots: Some(input.slots.clone()),
            },
        )
        .await
    }
}

impl<H: CommandHandler> Serve for LinkServe<H> {
    async fn serve(&self, input: SessionInput, mut stop: Stop) -> Served {
        let name = if input.vm.vm_name.is_empty() {
            input.vm.vm_id.clone()
        } else {
            input.vm.vm_name.clone()
        };
        tracing::info!(vm = %super::link::printable(&name), "connecting to Muse");
        let session = match self.connect(&input).await {
            Ok(session) => session,
            Err(failure) => {
                tracing::warn!(error = %failure, "Muse connection failed");
                return Served {
                    outcome: failure.outcome(),
                    lasted: Duration::ZERO,
                };
            }
        };
        let registered_at = Arc::new(Mutex::new(None::<Instant>));
        let watcher = {
            let session = session.clone();
            let registered_at = registered_at.clone();
            let active = self.active.clone();
            tokio::spawn(async move {
                if session
                    .wait_registered(Duration::from_secs(365 * 24 * 3600))
                    .await
                    .is_ok()
                {
                    *registered_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
                    let _ = active.send(Some(session));
                    tracing::info!("registered with Muse");
                }
            })
        };
        let outcome = tokio::select! {
            outcome = session.wait() => outcome,
            () = stop.stopped() => session.stop().await,
        };
        watcher.abort();
        let _ = watcher.await;
        let _ = self.active.send(None);
        let lasted = registered_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map_or(Duration::ZERO, |at| at.elapsed());
        Served { outcome, lasted }
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// Why a service could not start.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("invalid device description: {0}")]
    Device(#[from] DeviceError),
}

/// What the service registers and where its state lives.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub state: StateStore,
    /// The SDK token, sent with every token refresh. Never logged.
    pub sdk_token: Option<String>,
    pub display_name: String,
    pub model_id: String,
    pub model_name: String,
    pub version: String,
    /// The `device.guide` (`None`: the device has none).
    pub guide: Option<String>,
    /// The `commands_v2` object advertised in `link.register` (default `{}`).
    pub commands: Value,
    /// Lifts the server allowlist (`DOTDOT_MUSE_CUSTOM_SERVER_HOSTS=1`).
    pub custom_server_hosts: bool,
    api_root_for_tests: Option<String>,
}

impl ServiceConfig {
    pub fn new(state: StateStore) -> Self {
        Self {
            state,
            sdk_token: None,
            display_name: DEFAULT_DISPLAY_NAME.to_string(),
            model_id: DEFAULT_MODEL_ID.to_string(),
            model_name: DEFAULT_MODEL_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            guide: Some(DEFAULT_GUIDE.to_string()),
            commands: json!({}),
            custom_server_hosts: server_hosts::custom_server_hosts(),
            api_root_for_tests: None,
        }
    }

    /// Use this API root (an `http://` one included) whatever the pairing
    /// says. For tests against a fake account API only.
    pub fn insecure_api_root_for_tests(mut self, root: impl Into<String>) -> Self {
        self.api_root_for_tests = Some(root.into());
        self
    }
}

type WallClock = Arc<dyn Fn() -> SystemTime + Send + Sync>;
type SleepObserver = Arc<dyn Fn(Duration) + Send + Sync>;

/// The result of looking at the tokens' age (SDK `_maybe_refresh`).
#[derive(Debug, PartialEq)]
enum Refresh {
    /// Use this pairing: fresh, rotated, or a transient failure of a refresh
    /// that was not forced.
    Ready(Box<Pairing>),
    /// A forced refresh failed for a transient reason: the token must not be
    /// used again yet.
    Failed,
    /// The server revoked the pairing; the owner's state is gone.
    Revoked,
    /// `pairing.json` changed meanwhile: read it again.
    Changed,
}

/// Why [`Service::pick_vm`] found no VM to connect to.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PickError {
    #[error("not paired")]
    NotPaired,
    #[error("{0}")]
    BadPairing(&'static str),
    #[error("the system clock is not set yet")]
    ClockNotSet,
    #[error("Muse revoked this device's pairing; pair it again")]
    Revoked,
    #[error("the saved pairing changed meanwhile; try again")]
    PairingChanged,
    #[error("the device token was refused and could not be refreshed")]
    TokenRefused,
    #[error("Muse has no VM for this account (HTTP {})", .0.map_or("?".to_string(), |s| s.to_string()))]
    NoVm(Option<u16>),
    #[error("could not read the saved state: {0}")]
    State(String),
}

/// Why [`Service::open_session`] could not give a registered session.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error(transparent)]
    Pick(#[from] PickError),
    #[error(transparent)]
    Device(#[from] DeviceError),
    #[error("could not connect: {0}")]
    Connect(#[from] ConnectFailure),
    #[error("could not register: {0}")]
    Register(#[from] LinkError),
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("a state store task does not panic")
}

/// Keeps one device linked to Muse. See the module documentation.
pub struct Service<A: Account, S: Serve> {
    config: ServiceConfig,
    identity: Identity,
    account: A,
    serve: S,
    slots: Arc<Semaphore>,
    wall_clock: WallClock,
    observer: Option<SleepObserver>,
    stop_handle: StopHandle,
    stop: Stop,
    last_refresh_attempt: Mutex<Option<Instant>>,
    sdk_token_warned: AtomicBool,
    clock_warnings: AtomicUsize,
}

impl<A: Account, S: Serve> Service<A, S> {
    /// `identity` is the device's stored identity ([`StateStore::identity`]).
    pub fn new(
        config: ServiceConfig,
        identity: Identity,
        account: A,
        serve: S,
    ) -> Result<Self, ServiceError> {
        let (stop_handle, stop) = stop_channel();
        let service = Self {
            config,
            identity,
            account,
            serve,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_INVOKES)),
            wall_clock: Arc::new(SystemTime::now),
            observer: None,
            stop_handle,
            stop,
            last_refresh_attempt: Mutex::new(None),
            sdk_token_warned: AtomicBool::new(false),
            clock_warnings: AtomicUsize::new(0),
        };
        service.describe(&service.identity)?;
        Ok(service)
    }

    /// Read the time of day from `clock` instead of the system (tests).
    pub fn with_wall_clock(
        mut self,
        clock: impl Fn() -> SystemTime + Send + Sync + 'static,
    ) -> Self {
        self.wall_clock = Arc::new(clock);
        self
    }

    /// Call `observer` with every delay the loop is about to wait (tests and
    /// diagnostics).
    pub fn with_sleep_observer(
        mut self,
        observer: impl Fn(Duration) + Send + Sync + 'static,
    ) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// A handle that stops [`run`](Self::run).
    pub fn stop_handle(&self) -> StopHandle {
        self.stop_handle.clone()
    }

    /// The invoke slots every session of this service shares.
    pub fn invoke_slots(&self) -> &Arc<Semaphore> {
        &self.slots
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// What to register with Muse for `identity` (SDK `describe`).
    pub fn describe(&self, identity: &Identity) -> Result<DeviceDescription, DeviceError> {
        let mut device = DeviceDescription::new(
            identity.node_id(),
            self.config.display_name.clone(),
            self.config.version.clone(),
            self.config.commands.clone(),
            self.config.model_id.clone(),
            self.config.model_name.clone(),
        )?;
        if let Some(guide) = &self.config.guide {
            device = device.with_guide(guide.clone())?;
        }
        Ok(device)
    }

    fn now(&self) -> SystemTime {
        (self.wall_clock)()
    }

    fn root(&self, pairing: &Pairing) -> String {
        match &self.config.api_root_for_tests {
            Some(root) => root.clone(),
            None => api_root(pairing.api_url_v2(), self.config.custom_server_hosts),
        }
    }

    /// Wait `delay`, or less if stopped. Returns false once stopped.
    async fn sleep(&self, stop: &mut Stop, delay: Duration) -> bool {
        if let Some(observer) = &self.observer {
            observer(delay);
        }
        if stop.is_stopped() {
            return false;
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = stop.stopped() => {}
        }
        !stop.is_stopped()
    }

    async fn load_pairing(&self) -> Result<Option<Pairing>, String> {
        let store = self.config.state.clone();
        blocking(move || store.load_pairing())
            .await
            .map_err(|e| e.to_string())
    }

    async fn forget_owner_of(&self, pairing: &Pairing) {
        let store = self.config.state.clone();
        let pairing = pairing.clone();
        match blocking(move || store.forget_owner_of(&pairing)).await {
            Ok(true) => {}
            Ok(false) => tracing::info!("paired again meanwhile; keeping the new pairing"),
            Err(e) => tracing::error!(error = %e, "could not remove the pairing"),
        }
    }

    /// Warn (once) when the pairing was made with another SDK token than the
    /// one configured now. Returns whether it warned.
    fn warn_if_sdk_token_changed(&self, pairing: &Pairing) -> bool {
        let Some(paired) = pairing.sdk_token_hint.as_deref() else {
            return false;
        };
        if self.sdk_token_warned.load(Ordering::Relaxed)
            || paired == sdk_token_hint(self.config.sdk_token.as_deref())
        {
            return false;
        }
        self.sdk_token_warned.store(true, Ordering::Relaxed);
        tracing::warn!(
            "paired with another SDK token, not this one; pair again (`dotdot muse pair --force`) to use it"
        );
        true
    }

    /// Return the current pairing, rotating the tokens first if they are due
    /// (SDK `_maybe_refresh`). `node_id` is the id the pairing was made for.
    async fn maybe_refresh(&self, pairing: &Pairing, node_id: &str, force: bool) -> Refresh {
        if !force && !pairing.token_refresh_due(self.now()) {
            return Refresh::Ready(Box::new(pairing.clone()));
        }
        {
            let mut last = self
                .last_refresh_attempt
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !force && last.is_some_and(|at| at.elapsed() < TOKEN_RETRY) {
                return Refresh::Ready(Box::new(pairing.clone()));
            }
            *last = Some(Instant::now());
        }
        let (tokens, status) = self
            .account
            .refresh_device_token(
                &pairing.refresh_token,
                node_id,
                &self.root(pairing),
                self.config.sdk_token.as_deref(),
            )
            .await;
        if let Some(tokens) = tokens {
            let store = self.config.state.clone();
            let expected = pairing.clone();
            let now = self.now();
            let saved = blocking(move || {
                store.rotate_tokens(&expected, &tokens.access_token, &tokens.refresh_token, now)
            })
            .await;
            return match saved {
                Ok(RotateOutcome::Rotated(rotated)) => {
                    tracing::info!("device token rotated");
                    Refresh::Ready(rotated)
                }
                Ok(RotateOutcome::PairingChanged) => {
                    tracing::warn!(
                        "pairing changed while its token rotated; not saving the rotated one"
                    );
                    Refresh::Changed
                }
                Err(e) => {
                    tracing::error!(error = %e, "could not save the rotated device token");
                    if force {
                        Refresh::Failed
                    } else {
                        Refresh::Ready(Box::new(pairing.clone()))
                    }
                }
            };
        }
        if status == Some(401) {
            self.forget_owner_of(pairing).await;
            tracing::error!("pairing revoked; pair the device again");
            return Refresh::Revoked;
        }
        // Transient failure: keep using the current token while it still works.
        if force {
            Refresh::Failed
        } else {
            Refresh::Ready(Box::new(pairing.clone()))
        }
    }

    /// The loop. Returns [`Outcome::Stopped`] once stopped.
    pub async fn run(&self) -> Result<Outcome, ServiceError> {
        let mut stop = self.stop.clone();
        let mut backoff = Backoff::new();
        let mut token_rejected = false;
        let mut clock_warned = false;
        macro_rules! pause {
            ($delay:expr) => {
                if !self.sleep(&mut stop, $delay).await {
                    return Ok(Outcome::Stopped);
                }
            };
        }
        loop {
            if stop.is_stopped() {
                return Ok(Outcome::Stopped);
            }
            let pairing = match self.load_pairing().await {
                Ok(Some(pairing)) => pairing,
                Ok(None) => {
                    tracing::info!("not paired; run `dotdot muse pair` to set up");
                    pause!(UNPAIRED_POLL);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not read the pairing");
                    pause!(UNPAIRED_POLL);
                    continue;
                }
            };
            if let Some(problem) = pairing.problem() {
                tracing::warn!("{problem} Pair the device again (`dotdot muse pair --force`).");
                pause!(UNPAIRED_POLL);
                continue;
            }
            // The node id this pairing was made for: what describe() registers
            // and a token refresh names.
            let identity = self.identity.for_pairing(Some(&pairing));
            self.warn_if_sdk_token_changed(&pairing);

            if !clock_is_sane(self.now()) {
                if !clock_warned {
                    clock_warned = true;
                    self.clock_warnings.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        "the system clock is not set yet (before 2026); waiting before contacting Muse"
                    );
                }
                pause!(CLOCK_POLL);
                continue;
            }
            if clock_warned {
                clock_warned = false;
                tracing::info!("the system clock is set; continuing");
            }

            let node_id = identity.node_id();
            let pairing = match self.maybe_refresh(&pairing, &node_id, false).await {
                Refresh::Ready(pairing) => *pairing,
                Refresh::Changed | Refresh::Revoked => continue,
                Refresh::Failed => {
                    // Not reachable without `force`; keep the loop safe anyway.
                    pause!(TOKEN_RETRY);
                    continue;
                }
            };

            let (vms, status) = self
                .account
                .fetch_vms(&pairing.access_token, &self.root(&pairing))
                .await;
            if status == Some(401) {
                tracing::warn!("device token rejected by the API; refreshing");
                match self.maybe_refresh(&pairing, &node_id, true).await {
                    Refresh::Failed => pause!(TOKEN_RETRY),
                    Refresh::Ready(_) => {
                        if token_rejected {
                            // Allow one immediate retry with the first refreshed
                            // token. Repeated rejection must not spin through
                            // successful refreshes.
                            backoff.raise_floor();
                            pause!(backoff.next_delay());
                        }
                    }
                    // Revoked: the owner's state is gone; the next pass polls
                    // as unpaired at once (the SDK sleeps 300 s first).
                    // Changed: read the pairing there is now.
                    Refresh::Revoked | Refresh::Changed => {}
                }
                token_rejected = true;
                continue;
            }
            token_rejected = false;
            let Some(vm) = select_vm(&vms, pairing.preferred_vm_id()).cloned() else {
                pause!(backoff.next_delay());
                continue;
            };

            let device = self.describe(&identity)?;
            let input = SessionInput {
                vm,
                pairing: pairing.clone(),
                device,
                slots: self.slots.clone(),
            };
            let started = Instant::now();
            let served = self.serve.serve(input, stop.clone()).await;
            tracing::info!(
                outcome = %served.outcome,
                after_secs = started.elapsed().as_secs(),
                "session ended"
            );

            match served.outcome {
                Outcome::Stopped => return Ok(Outcome::Stopped),
                Outcome::Unpaired => {
                    self.forget_owner_of(&pairing).await;
                    tracing::warn!("pairing removed by Muse; pair the device again");
                    continue;
                }
                _ => {}
            }
            let healthy = served.lasted >= HEALTHY_SESSION;
            if healthy {
                backoff.reset();
            }
            if matches!(served.outcome, Outcome::AuthRejected | Outcome::Forbidden) {
                backoff.raise_floor();
            }
            let delay = if healthy && served.outcome == Outcome::Closed {
                HEALTHY_RECONNECT
            } else {
                backoff.next_delay()
            };
            tracing::info!(secs = delay.as_secs(), "reconnecting");
            pause!(delay);
        }
    }

    /// One pass of the loop up to the VM, without sleeping: the pairing, the
    /// clock, a token refresh if due, and the VM list (one forced refresh on a
    /// `401`). For one-shot commands that connect once themselves.
    pub async fn pick_vm(&self) -> Result<(Vm, Pairing, Identity), PickError> {
        let pairing = self
            .load_pairing()
            .await
            .map_err(PickError::State)?
            .ok_or(PickError::NotPaired)?;
        if let Some(problem) = pairing.problem() {
            return Err(PickError::BadPairing(problem));
        }
        if !clock_is_sane(self.now()) {
            return Err(PickError::ClockNotSet);
        }
        let identity = self.identity.for_pairing(Some(&pairing));
        let node_id = identity.node_id();
        let mut pairing = match self.maybe_refresh(&pairing, &node_id, false).await {
            Refresh::Ready(p) => *p,
            Refresh::Revoked => return Err(PickError::Revoked),
            Refresh::Changed | Refresh::Failed => return Err(PickError::PairingChanged),
        };
        let mut forced = false;
        loop {
            let (vms, status) = self
                .account
                .fetch_vms(&pairing.access_token, &self.root(&pairing))
                .await;
            if status == Some(401) {
                if forced {
                    return Err(PickError::TokenRefused);
                }
                forced = true;
                match self.maybe_refresh(&pairing, &node_id, true).await {
                    Refresh::Ready(p) => pairing = *p,
                    Refresh::Revoked => return Err(PickError::Revoked),
                    Refresh::Changed => return Err(PickError::PairingChanged),
                    Refresh::Failed => return Err(PickError::TokenRefused),
                }
                continue;
            }
            return match select_vm(&vms, pairing.preferred_vm_id()) {
                Some(vm) => Ok((vm.clone(), pairing, identity)),
                None => Err(PickError::NoVm(status)),
            };
        }
    }
}

impl<A: Account, H: CommandHandler> Service<A, LinkServe<H>> {
    /// Watch the currently registered [`LinkSession`] (`None` while unpaired,
    /// connecting, or reconnecting).
    pub fn active_session(&self) -> watch::Receiver<Option<LinkSession>> {
        self.serve.active_session()
    }

    /// Connect once and wait for the registration: a session for a one-shot
    /// command. Do not run it beside a running service: Muse knows the device
    /// by one node id.
    pub async fn open_session(&self) -> Result<LinkSession, OpenError> {
        let (vm, pairing, identity) = self.pick_vm().await?;
        let device = self.describe(&identity)?;
        let input = SessionInput {
            vm,
            pairing,
            device,
            slots: self.slots.clone(),
        };
        let session = self.serve.connect(&input).await?;
        if let Err(e) = session.wait_registered(REGISTER_TIMEOUT).await {
            session.stop().await;
            return Err(e.into());
        }
        Ok(session)
    }
}

/// The production service: HTTPS account API, real link sessions.
pub type MuseService<H> = Service<HttpAccount, LinkServe<H>>;

/// A handler for a device with no commands: everything is refused.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCommands;

impl CommandHandler for NoCommands {
    async fn run_command(&self, _name: String, _params: Value, _timeout_ms: Option<u64>) -> Value {
        json!({"ok": false, "error": "unknown command"})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::state::{DOT_FILE, IDENTITY_FILE, PAIRING_FILE};
    use std::collections::VecDeque;
    use std::time::UNIX_EPOCH;

    /// 2026-12-11T00:00:00Z.
    const NOW: u64 = 1_796_947_200;
    const HOUR: u64 = 3600;

    fn pairing_at(saved_at: u64, access: &str, refresh: &str) -> Pairing {
        let mut p = Pairing::new(access, refresh, "gadget-abcdef");
        p.username = Some("user@example.com".into());
        p.access_token_saved_at = Some(Value::from(saved_at));
        p
    }

    fn fresh_pairing() -> Pairing {
        pairing_at(NOW - HOUR, "access-1", "refresh-1")
    }

    fn vm(id: &str, default: bool) -> Vm {
        Vm {
            vm_url: format!("wss://{id}.example"),
            vm_auth_token: format!("vm-token-{id}"),
            vm_name: id.into(),
            vm_id: id.into(),
            is_default: default,
        }
    }

    fn tokens(n: &str) -> DeviceTokens {
        DeviceTokens {
            access_token: format!("new-{n}"),
            refresh_token: format!("newr-{n}"),
        }
    }

    struct Env {
        _dir: tempfile::TempDir,
        store: StateStore,
        clock: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Env {
        fn new(pairing: Option<Pairing>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = StateStore::new(dir.path().join("muse"));
            store.identity_with(|| "02:00:00:ab:cd:ef".into()).unwrap();
            if let Some(p) = pairing {
                store.save_pairing(&p).unwrap();
            }
            Self {
                _dir: dir,
                store,
                clock: Arc::new(std::sync::atomic::AtomicU64::new(NOW)),
            }
        }
    }

    #[derive(Default)]
    struct AccountLog {
        fetch_tokens: Vec<String>,
        refresh_calls: Vec<(String, String, Option<String>)>,
    }

    struct FakeAccount {
        fetches: Mutex<VecDeque<(Vec<Vm>, Option<u16>)>>,
        refreshes: Mutex<VecDeque<(Option<DeviceTokens>, Option<u16>)>>,
        fallback: (Vec<Vm>, Option<u16>),
        log: Mutex<AccountLog>,
        stop: Mutex<Option<StopHandle>>,
        on_refresh: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
        stop_when_drained: bool,
    }

    impl FakeAccount {
        fn new() -> Self {
            Self {
                fetches: Mutex::new(VecDeque::new()),
                refreshes: Mutex::new(VecDeque::new()),
                fallback: (vec![vm("a", true)], Some(200)),
                log: Mutex::new(AccountLog::default()),
                stop: Mutex::new(None),
                on_refresh: Mutex::new(None),
                stop_when_drained: false,
            }
        }

        fn fetch(self, items: Vec<(Vec<Vm>, Option<u16>)>) -> Self {
            *self.fetches.lock().unwrap() = items.into();
            self
        }

        fn refresh(self, items: Vec<(Option<DeviceTokens>, Option<u16>)>) -> Self {
            *self.refreshes.lock().unwrap() = items.into();
            self
        }

        fn fetch_count(&self) -> usize {
            self.log.lock().unwrap().fetch_tokens.len()
        }

        fn refresh_count(&self) -> usize {
            self.log.lock().unwrap().refresh_calls.len()
        }
    }

    impl Account for Arc<FakeAccount> {
        async fn fetch_vms(&self, access_token: &str, _root: &str) -> (Vec<Vm>, Option<u16>) {
            self.log
                .lock()
                .unwrap()
                .fetch_tokens
                .push(access_token.to_string());
            let next = self.fetches.lock().unwrap().pop_front();
            match next {
                Some(item) => item,
                None => {
                    if self.stop_when_drained
                        && let Some(stop) = self.stop.lock().unwrap().as_ref()
                    {
                        stop.stop();
                    }
                    self.fallback.clone()
                }
            }
        }

        async fn refresh_device_token(
            &self,
            refresh_token: &str,
            device_id: &str,
            _root: &str,
            sdk_token: Option<&str>,
        ) -> (Option<DeviceTokens>, Option<u16>) {
            self.log.lock().unwrap().refresh_calls.push((
                refresh_token.to_string(),
                device_id.to_string(),
                sdk_token.map(str::to_string),
            ));
            if let Some(hook) = self.on_refresh.lock().unwrap().as_ref() {
                hook();
            }
            self.refreshes
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((None, None))
        }
    }

    struct FakeServe {
        script: Mutex<VecDeque<(Outcome, f64)>>,
        inputs: Mutex<Vec<SessionInput>>,
        stop: Mutex<Option<StopHandle>>,
    }

    impl FakeServe {
        fn new(script: &[(Outcome, f64)]) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(script.iter().copied().collect()),
                inputs: Mutex::new(Vec::new()),
                stop: Mutex::new(None),
            })
        }
    }

    impl Serve for Arc<FakeServe> {
        async fn serve(&self, input: SessionInput, _stop: Stop) -> Served {
            self.inputs.lock().unwrap().push(input);
            let next = self.script.lock().unwrap().pop_front();
            match next {
                Some((outcome, lasted)) => Served {
                    outcome,
                    lasted: Duration::from_secs_f64(lasted),
                },
                None => Served {
                    outcome: Outcome::Stopped,
                    lasted: Duration::ZERO,
                },
            }
        }
    }

    type TestService = Service<Arc<FakeAccount>, Arc<FakeServe>>;

    type SleepHook = Arc<Mutex<Option<Box<dyn Fn(&[Duration]) + Send + Sync>>>>;

    struct Rig {
        env: Env,
        account: Arc<FakeAccount>,
        serve: Arc<FakeServe>,
        sleeps: Arc<Mutex<Vec<Duration>>>,
        hook: SleepHook,
        service: TestService,
    }

    fn rig(env: Env, account: FakeAccount, serve: Arc<FakeServe>, sdk_token: Option<&str>) -> Rig {
        let account = Arc::new(account);
        let mut config = ServiceConfig::new(env.store.clone());
        config.sdk_token = sdk_token.map(str::to_string);
        let identity = env.store.identity().unwrap();
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let hook: SleepHook = Arc::new(Mutex::new(None));
        let (observed, hooked) = (sleeps.clone(), hook.clone());
        let clock = env.clock.clone();
        let service = Service::new(config, identity, account.clone(), serve.clone())
            .unwrap()
            .with_wall_clock(move || UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::SeqCst)))
            .with_sleep_observer(move |d| {
                let seen = {
                    let mut all = observed.lock().unwrap();
                    all.push(d);
                    all.clone()
                };
                if let Some(hook) = hooked.lock().unwrap().as_ref() {
                    hook(&seen);
                }
            });
        *account.stop.lock().unwrap() = Some(service.stop_handle());
        *serve.stop.lock().unwrap() = Some(service.stop_handle());
        Rig {
            env,
            account,
            serve,
            sleeps,
            hook,
            service,
        }
    }

    impl Rig {
        /// Call `f` with every delay seen so far, each time the loop is about
        /// to wait. Lets a test change the world at a known point, with no
        /// timing involved.
        fn on_sleep(&self, f: impl Fn(&[Duration]) + Send + Sync + 'static) {
            *self.hook.lock().unwrap() = Some(Box::new(f));
        }

        async fn run(&self) -> Outcome {
            tokio::time::timeout(Duration::from_secs(10 * 24 * 3600), self.service.run())
                .await
                .expect("the loop ended")
                .unwrap()
        }

        fn sleeps(&self) -> Vec<f64> {
            self.sleeps
                .lock()
                .unwrap()
                .iter()
                .map(Duration::as_secs_f64)
                .collect()
        }

        fn paired(&self) -> Option<Pairing> {
            self.env.store.load_pairing().unwrap()
        }
    }

    fn secs(v: &[u64]) -> Vec<f64> {
        v.iter().map(|s| *s as f64).collect()
    }

    // ----- backoff ---------------------------------------------------------

    #[test]
    fn backoff_doubles_to_the_ceiling_and_stays_there() {
        let mut b = Backoff::new();
        let seq: Vec<u64> = (0..8).map(|_| b.next_delay().as_secs()).collect();
        assert_eq!(seq, [2, 4, 8, 16, 32, 60, 60, 60]);
        let mut b = Backoff::new();
        let mut last = Duration::ZERO;
        for _ in 0..1100 {
            last = b.next_delay();
        }
        assert_eq!(last, BACKOFF_MAX);
    }

    #[test]
    fn backoff_floor_is_sticky_until_reset() {
        let mut b = Backoff::new();
        b.raise_floor();
        let seq: Vec<u64> = (0..6).map(|_| b.next_delay().as_secs()).collect();
        assert_eq!(seq, [15, 15, 15, 16, 32, 60]);
        b.reset();
        assert_eq!(b.next_delay(), BACKOFF_BASE);
    }

    // ----- reconnect delays --------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn reconnect_delay_depends_on_registered_uptime() {
        use Outcome::{AuthRejected as Auth, Closed, Forbidden};
        type Case = (Vec<(Outcome, f64)>, Vec<u64>);
        let cases: Vec<Case> = vec![
            (
                vec![(Closed, 30.0), (Closed, 0.0), (Closed, 0.0)],
                vec![1, 2, 4],
            ),
            (
                vec![(Closed, 29.9), (Closed, 0.0), (Closed, 0.0)],
                vec![2, 4, 8],
            ),
            (
                vec![(Closed, 0.0), (Closed, 0.0), (Closed, 0.0)],
                vec![2, 4, 8],
            ),
            (vec![(Auth, 30.0), (Closed, 0.0)], vec![15, 15]),
            (vec![(Forbidden, 0.0), (Closed, 0.0)], vec![15, 15]),
            (
                vec![
                    (Closed, 0.0),
                    (Closed, 0.0),
                    (Closed, 0.0),
                    (Closed, 0.0),
                    (Closed, 0.0),
                    (Closed, 0.0),
                    (Closed, 30.0),
                    (Closed, 0.0),
                    (Closed, 0.0),
                ],
                vec![2, 4, 8, 16, 32, 60, 1, 2, 4],
            ),
        ];
        for (script, want) in cases {
            let rig = rig(
                Env::new(Some(fresh_pairing())),
                FakeAccount::new(),
                FakeServe::new(&script),
                None,
            );
            assert_eq!(rig.run().await, Outcome::Stopped);
            assert_eq!(rig.sleeps(), secs(&want), "{script:?}");
            assert_eq!(rig.serve.inputs.lock().unwrap().len(), script.len() + 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_auth_floor_survives_until_a_healthy_session() {
        use Outcome::{AuthRejected, Closed};
        let script = [
            (AuthRejected, 0.0),
            (Closed, 0.0),
            (Closed, 30.0),
            (Closed, 0.0),
        ];
        let r = rig(
            Env::new(Some(fresh_pairing())),
            FakeAccount::new(),
            FakeServe::new(&script),
            None,
        );
        r.run().await;
        // 15 (floor), 15 (4 raised), 1 (healthy: resets everything), 2 (no floor).
        assert_eq!(r.sleeps(), secs(&[15, 15, 1, 2]));
    }

    #[tokio::test(start_paused = true)]
    async fn no_vm_backs_off() {
        let mut account = FakeAccount::new().fetch(vec![
            (vec![], Some(200)),
            (vec![], Some(503)),
            (vec![], None),
            (vec![], Some(403)),
        ]);
        account.stop_when_drained = true;
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        assert_eq!(r.run().await, Outcome::Stopped);
        assert_eq!(r.sleeps(), secs(&[2, 4, 8, 16]));
        assert_eq!(r.account.refresh_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_interrupts_the_healthy_reconnect_delay() {
        let script = [(Outcome::Closed, 31.0), (Outcome::Closed, 31.0)];
        let r = rig(
            Env::new(Some(fresh_pairing())),
            FakeAccount::new(),
            FakeServe::new(&script),
            None,
        );
        let stop = r.service.stop_handle();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            stop.stop();
        });
        let started = Instant::now();
        assert_eq!(r.run().await, Outcome::Stopped);
        stopper.await.unwrap();
        assert!(started.elapsed() < HEALTHY_RECONNECT);
        assert_eq!(r.serve.inputs.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_long_delay_ends_the_run_without_more_calls() {
        let script = [(Outcome::AuthRejected, 0.0)];
        let r = rig(
            Env::new(Some(fresh_pairing())),
            FakeAccount::new(),
            FakeServe::new(&script),
            None,
        );
        let stop = r.service.stop_handle();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            stop.stop();
        });
        assert_eq!(r.run().await, Outcome::Stopped);
        stopper.await.unwrap();
        assert_eq!(r.account.fetch_count(), 1);
    }

    // ----- pairing state -------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn unpaired_polls_every_thirty_seconds_then_connects_once_paired() {
        let env = Env::new(None);
        let store = env.store.clone();
        let r = rig(env, FakeAccount::new(), FakeServe::new(&[]), None);
        // After two polls, a pairing appears.
        r.on_sleep(move |seen| {
            if seen.len() == 2 {
                store.save_pairing(&fresh_pairing()).unwrap();
            }
        });
        assert_eq!(r.run().await, Outcome::Stopped);
        assert_eq!(r.sleeps(), secs(&[30, 30]));
        assert_eq!(r.account.fetch_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_broken_pairing_waits_for_repair_without_any_request() {
        let mut bad: Vec<Pairing> = Vec::new();
        let mut no_refresh = fresh_pairing();
        no_refresh.refresh_token = String::new();
        bad.push(no_refresh);
        let mut bad_stamp = fresh_pairing();
        bad_stamp.access_token_saved_at = Some(json!("yesterday"));
        bad.push(bad_stamp);
        let mut no_node = fresh_pairing();
        no_node.node_id = None;
        bad.push(no_node);
        for pairing in bad {
            let env = Env::new(Some(pairing));
            let store = env.store.clone();
            let r = rig(env, FakeAccount::new(), FakeServe::new(&[]), None);
            r.on_sleep(move |seen| {
                if seen.len() == 2 {
                    store.save_pairing(&fresh_pairing()).unwrap();
                }
            });
            r.run().await;
            assert_eq!(r.sleeps(), secs(&[30, 30]));
            assert_eq!(r.account.refresh_count(), 0);
            // Once repaired, the fetch uses the repaired token.
            assert_eq!(r.account.log.lock().unwrap().fetch_tokens, ["access-1"]);
        }
    }

    // ----- clock gate -----------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn the_clock_gate_waits_logs_once_and_touches_nothing() {
        // A token saved in 2010, on the Dot's reset 2010 clock.
        let env = Env::new(Some(pairing_at(1_262_304_000, "a", "r")));
        env.clock.store(1_262_304_100, Ordering::SeqCst);
        let clock = env.clock.clone();
        let r = rig(env, FakeAccount::new(), FakeServe::new(&[]), None);
        let account = r.account.clone();
        r.on_sleep(move |seen| {
            // Nothing has been contacted while the clock was wrong.
            assert_eq!(account.fetch_count() + account.refresh_count(), 0);
            if seen.len() == 4 {
                clock.store(NOW, Ordering::SeqCst);
            }
        });
        r.run().await;
        assert_eq!(r.sleeps(), secs(&[5, 5, 5, 5]));
        assert_eq!(r.service.clock_warnings.load(Ordering::Relaxed), 1);
        // With a sane clock the old token is due, then the VMs are fetched.
        assert_eq!(r.account.refresh_count(), 1);
        assert_eq!(r.account.fetch_count(), 1);
    }

    // ----- token refresh -----------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn a_fresh_token_is_never_refreshed_with_or_without_an_sdk_token() {
        for sdk in [None, Some("mgst_example")] {
            let r = rig(
                Env::new(Some(fresh_pairing())),
                FakeAccount::new(),
                FakeServe::new(&[]),
                sdk,
            );
            r.run().await;
            assert_eq!(r.account.refresh_count(), 0);
            assert_eq!(r.account.fetch_count(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_three_hours_old_is_rotated_before_the_fetch() {
        let old = pairing_at(NOW - 3 * HOUR, "access-1", "refresh-1");
        let env = Env::new(Some(old));
        let account = FakeAccount::new().refresh(vec![(Some(tokens("a")), Some(200))]);
        let r = rig(env, account, FakeServe::new(&[]), Some("mgst_example"));
        r.run().await;
        let log = r.account.log.lock().unwrap();
        // The refresh names the pairing's node id and carries the SDK token.
        assert_eq!(
            log.refresh_calls,
            [(
                "refresh-1".to_string(),
                "gadget-abcdef".to_string(),
                Some("mgst_example".to_string())
            )]
        );
        assert_eq!(log.fetch_tokens, ["new-a"]);
        drop(log);
        let saved = r.paired().unwrap();
        assert_eq!(saved.access_token, "new-a");
        assert_eq!(saved.refresh_token, "newr-a");
        assert_eq!(saved.access_token_saved_at, Some(Value::from(NOW)));
        assert_eq!(saved.node_id.as_deref(), Some("gadget-abcdef"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_age_refresh_keeps_the_pairing_and_observes_the_cooldown() {
        let old = pairing_at(NOW - 4 * HOUR, "access-1", "refresh-1");
        let script = [(Outcome::Closed, 0.0), (Outcome::Closed, 0.0)];
        let account = FakeAccount::new().refresh(vec![(None, Some(503))]);
        let r = rig(
            Env::new(Some(old.clone())),
            account,
            FakeServe::new(&script),
            None,
        );
        r.run().await;
        // Three passes (two sessions, then the stopping one) used the old
        // token; only the first attempted a refresh (the cooldown is 300 s
        // and the delays between passes are 2 s and 4 s).
        assert_eq!(r.account.refresh_count(), 1);
        assert_eq!(
            r.account.log.lock().unwrap().fetch_tokens,
            ["access-1", "access-1", "access-1"]
        );
        assert_eq!(r.paired().unwrap(), old);
    }

    #[tokio::test(start_paused = true)]
    async fn the_cooldown_ends_after_three_hundred_seconds() {
        let old = pairing_at(NOW - 4 * HOUR, "access-1", "refresh-1");
        let mut account = FakeAccount::new().refresh(vec![(None, Some(503)), (None, Some(503))]);
        account.fallback = (vec![], Some(200)); // no VM: delays 2, 4, 8, 16, 32, 60, ...
        let r = rig(Env::new(Some(old)), account, FakeServe::new(&[]), None);
        let stop = r.service.stop_handle();
        r.on_sleep(move |seen| {
            if seen.iter().sum::<Duration>() > Duration::from_secs(400) {
                stop.stop();
            }
        });
        r.run().await;
        // At t=0, and again at the first pass 300 s or more later.
        assert_eq!(r.account.refresh_count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rotation_never_brings_back_a_pairing_changed_meanwhile() {
        let old = pairing_at(NOW - 4 * HOUR, "access-1", "refresh-1");
        let env = Env::new(Some(old));
        let store = env.store.clone();
        let account = FakeAccount::new().refresh(vec![(Some(tokens("a")), Some(200))]);
        *account.on_refresh.lock().unwrap() = Some(Box::new(move || {
            store.forget_pairing().unwrap(); // unpaired while the refresh ran
        }));
        let r = rig(env, account, FakeServe::new(&[]), None);
        let stop = r.service.stop_handle();
        r.on_sleep(move |_| stop.stop());
        r.run().await;
        assert!(r.paired().is_none());
        assert_eq!(r.account.fetch_count(), 0);
        // The pass after the change read "not paired": a 30 s poll, no 300 s.
        assert_eq!(r.sleeps(), secs(&[30]));
    }

    // ----- 401 handling -------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn a_temporary_rejection_retries_at_once_with_the_new_token() {
        let account = FakeAccount::new()
            .fetch(vec![(vec![], Some(401))])
            .refresh(vec![(Some(tokens("a")), Some(200))]);
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        r.run().await;
        assert_eq!(r.account.refresh_count(), 1);
        assert_eq!(
            r.account.log.lock().unwrap().fetch_tokens,
            ["access-1", "new-a"]
        );
        assert!(r.sleeps().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_rejection_after_refreshes_is_paced_and_bounded() {
        let rejections: Vec<_> = (0..10).map(|_| (vec![], Some(401))).collect();
        let refreshes: Vec<_> = (0..10)
            .map(|i| (Some(tokens(&i.to_string())), Some(200)))
            .collect();
        let mut account = FakeAccount::new().fetch(rejections).refresh(refreshes);
        account.stop_when_drained = true;
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        r.run().await;
        // Ten rejections: the first retries at once, each later one waits.
        let sleeps = r.sleeps();
        assert_eq!(sleeps.len(), 9);
        assert!(
            sleeps.iter().all(|s| (15.0..=60.0).contains(s)),
            "{sleeps:?}"
        );
        assert_eq!(*sleeps.last().unwrap(), 60.0);
        // Tokens never reach the log of delays.
        assert_eq!(r.account.refresh_count(), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_token_forgets_the_owner_and_polls_as_unpaired_at_once() {
        let env = Env::new(Some(fresh_pairing()));
        env.store.dot_state().unwrap(); // the owner's chat
        let account = FakeAccount::new()
            .fetch(vec![(vec![], Some(401))])
            .refresh(vec![(None, Some(401))]);
        let r = rig(env, account, FakeServe::new(&[]), None);
        let stop = r.service.stop_handle();
        r.on_sleep(move |_| stop.stop());
        r.run().await;
        assert!(r.paired().is_none());
        assert!(r.env.store.load_dot_state().unwrap().is_none());
        assert!(r.env.store.dir().join(IDENTITY_FILE).exists());
        // Deviation from the SDK: no 300 s sleep before the unpaired poll.
        assert_eq!(r.sleeps(), secs(&[30]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_transient_forced_refresh_failure_keeps_the_pairing_and_waits_300s() {
        let account = FakeAccount::new()
            .fetch(vec![(vec![], Some(401))])
            .refresh(vec![(None, Some(503))]);
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        r.run().await;
        assert!(r.paired().is_some());
        assert_eq!(r.sleeps(), secs(&[300]));
    }

    // ----- outcomes ----------------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn unpaired_by_muse_removes_the_owner_but_keeps_the_identity() {
        let env = Env::new(Some(fresh_pairing()));
        env.store.dot_state().unwrap();
        let script = [(Outcome::Unpaired, 5.0)];
        let r = rig(env, FakeAccount::new(), FakeServe::new(&script), None);
        let stop = r.service.stop_handle();
        r.on_sleep(move |_| stop.stop());
        r.run().await;
        assert!(r.paired().is_none());
        let dir = r.env.store.dir();
        assert!(!dir.join(PAIRING_FILE).exists());
        assert!(!dir.join(DOT_FILE).exists());
        assert!(dir.join(IDENTITY_FILE).exists());
        // No delay before noticing: the next pass is the 30 s unpaired poll.
        assert_eq!(r.sleeps(), secs(&[30]));
        assert_eq!(r.serve.inputs.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_unpaired_keeps_a_pairing_made_meanwhile() {
        let env = Env::new(Some(fresh_pairing()));
        let r = rig(env, FakeAccount::new(), FakeServe::new(&[]), None);
        let old = fresh_pairing();
        let mut newer = pairing_at(NOW - 10, "access-9", "refresh-9");
        newer.username = Some("other@example.com".into());
        r.env.store.save_pairing(&newer).unwrap();
        r.service.forget_owner_of(&old).await;
        assert_eq!(r.paired().unwrap(), newer);
    }

    // ----- what the session gets ---------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn the_session_gets_the_preferred_vm_shared_slots_and_the_paired_node_id() {
        let mut pairing = fresh_pairing();
        pairing.preferred_vm_id = Some("b".into());
        let account = FakeAccount::new().fetch(vec![
            (vec![vm("a", true), vm("b", false)], Some(200)),
            (vec![vm("a", true), vm("b", false)], Some(200)),
        ]);
        let script = [(Outcome::Closed, 0.0)];
        let r = rig(
            Env::new(Some(pairing)),
            account,
            FakeServe::new(&script),
            None,
        );
        r.run().await;
        let inputs = r.serve.inputs.lock().unwrap();
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0].vm.vm_id, "b");
        assert!(Arc::ptr_eq(&inputs[0].slots, &inputs[1].slots));
        assert!(Arc::ptr_eq(&inputs[0].slots, r.service.invoke_slots()));
        assert_eq!(inputs[0].slots.available_permits(), MAX_CONCURRENT_INVOKES);
        let params = inputs[0].device.register_params();
        assert_eq!(params["node_id"], "gadget-abcdef");
        assert_eq!(params["model_id"], DEFAULT_MODEL_ID);
    }

    #[tokio::test(start_paused = true)]
    async fn the_node_id_follows_the_pairing_not_the_mac() {
        let mut pairing = fresh_pairing();
        pairing.node_id = Some("homelink-0000a1".into());
        let r = rig(
            Env::new(Some(pairing)),
            FakeAccount::new().refresh(vec![]),
            FakeServe::new(&[]),
            None,
        );
        r.run().await;
        let inputs = r.serve.inputs.lock().unwrap();
        assert_eq!(inputs[0].device.node_id(), "homelink-0000a1");
    }

    #[tokio::test(start_paused = true)]
    async fn an_sdk_token_changed_since_pairing_warns_once() {
        let mut pairing = fresh_pairing();
        pairing.sdk_token_hint = Some(sdk_token_hint(Some("mgst_oldoldoldold")));
        let r = rig(
            Env::new(Some(pairing.clone())),
            FakeAccount::new(),
            FakeServe::new(&[]),
            Some("mgst_newnewnewnew"),
        );
        assert!(r.service.warn_if_sdk_token_changed(&pairing));
        assert!(!r.service.warn_if_sdk_token_changed(&pairing));

        // Nothing to say when the hints agree, or when the pairing has none.
        for (hint, token) in [
            (
                Some(sdk_token_hint(Some("mgst_samesamesame"))),
                Some("mgst_samesamesame"),
            ),
            (Some("none".to_string()), None),
            (None, Some("mgst_whatever")),
        ] {
            let mut p = fresh_pairing();
            p.sdk_token_hint = hint;
            let r = rig(
                Env::new(Some(p.clone())),
                FakeAccount::new(),
                FakeServe::new(&[]),
                token,
            );
            assert!(!r.service.warn_if_sdk_token_changed(&p));
        }
    }

    // ----- pick_vm ----------------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn pick_vm_reports_why_there_is_nothing_to_connect_to() {
        let r = rig(
            Env::new(None),
            FakeAccount::new(),
            FakeServe::new(&[]),
            None,
        );
        assert_eq!(r.service.pick_vm().await.unwrap_err(), PickError::NotPaired);

        let mut bad = fresh_pairing();
        bad.node_id = None;
        let r = rig(
            Env::new(Some(bad)),
            FakeAccount::new(),
            FakeServe::new(&[]),
            None,
        );
        assert!(matches!(
            r.service.pick_vm().await.unwrap_err(),
            PickError::BadPairing(_)
        ));

        let env = Env::new(Some(fresh_pairing()));
        env.clock.store(1_262_304_000, Ordering::SeqCst);
        let r = rig(env, FakeAccount::new(), FakeServe::new(&[]), None);
        assert_eq!(
            r.service.pick_vm().await.unwrap_err(),
            PickError::ClockNotSet
        );

        let account = FakeAccount::new().fetch(vec![(vec![], Some(503))]);
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        assert_eq!(
            r.service.pick_vm().await.unwrap_err(),
            PickError::NoVm(Some(503))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pick_vm_refreshes_once_on_a_401_and_gives_up_on_a_second() {
        let account = FakeAccount::new()
            .fetch(vec![(vec![], Some(401)), (vec![vm("a", true)], Some(200))])
            .refresh(vec![(Some(tokens("a")), Some(200))]);
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        let (picked, pairing, identity) = r.service.pick_vm().await.unwrap();
        assert_eq!(picked.vm_id, "a");
        assert_eq!(pairing.access_token, "new-a");
        assert_eq!(identity.node_id(), "gadget-abcdef");

        let account = FakeAccount::new()
            .fetch(vec![(vec![], Some(401)), (vec![], Some(401))])
            .refresh(vec![(Some(tokens("a")), Some(200))]);
        let r = rig(
            Env::new(Some(fresh_pairing())),
            account,
            FakeServe::new(&[]),
            None,
        );
        assert_eq!(
            r.service.pick_vm().await.unwrap_err(),
            PickError::TokenRefused
        );
    }

    #[test]
    fn the_default_description_is_valid_and_carries_the_guide() {
        let env = Env::new(None);
        let identity = env.store.identity().unwrap();
        let service = Service::new(
            ServiceConfig::new(env.store.clone()),
            identity.clone(),
            Arc::new(FakeAccount::new()),
            FakeServe::new(&[]),
        )
        .unwrap();
        let device = service.describe(&identity).unwrap();
        assert_eq!(device.node_id(), "gadget-abcdef");
        assert_eq!(device.guide(), Some(DEFAULT_GUIDE));
        assert!(device.register_frame("id").is_ok());
    }

    #[test]
    fn a_model_muse_would_not_take_is_refused_at_construction() {
        let env = Env::new(None);
        let identity = env.store.identity().unwrap();
        for (id, name) in [("has space", "ok"), ("ok-id", "quo\"te"), ("muse-x", "ok")] {
            let mut config = ServiceConfig::new(env.store.clone());
            config.model_id = id.into();
            config.model_name = name.into();
            let made = Service::new(
                config,
                identity.clone(),
                Arc::new(FakeAccount::new()),
                FakeServe::new(&[]),
            );
            assert!(matches!(made, Err(ServiceError::Device(_))), "{id} {name}");
        }
        let mut config = ServiceConfig::new(env.store.clone());
        config.guide = Some(String::new());
        assert!(
            Service::new(
                config,
                identity,
                Arc::new(FakeAccount::new()),
                FakeServe::new(&[])
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn no_commands_refuses_everything() {
        let out = NoCommands
            .run_command("system.run".into(), json!({}), None)
            .await;
        assert_eq!(out, json!({"ok": false, "error": "unknown command"}));
    }
}
