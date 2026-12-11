//! `dotdot muse pair`: open the Bluetooth setup window so the Muse app can
//! pair this device (the SDK's `cli.cmd_pair` around `pair.pair`).
//!
//! The radio, the LED ring and the earcons sit behind small traits ([`Radio`],
//! [`Indicator`]) so the flow is tested without hardware. Exit codes follow
//! the SDK: `0` paired, `1` anything else (already paired, bad SDK token,
//! window closed or interrupted, no radio), `2` a usage error (clap).
//!
//! A `dotdot run` service needs no stop and no restart: it polls for a
//! pairing every [`UNPAIRED_POLL`](super::service::UNPAIRED_POLL) seconds and
//! links as soon as `pairing.json` appears.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{debug, warn};

use super::ble::gatt::GattServer;
use super::ble::setup::{
    BoxFuture, Network, PairOutcome, Preflight, SetupConfig, SetupController, preflight, run_window,
};
use super::ble::{BleEvent, BleTransport};
use super::cli::{EXIT_FAILURE, EXIT_OK, Report};
use super::service::{Account, UNPAIRED_POLL};
use super::state::StateStore;
use crate::config::SatelliteConfig;
use crate::satellite::hardware::{EarconPlayer, RingController};

/// Shortest and longest setup window `--window` accepts, in seconds.
pub const MIN_WINDOW_SECS: u64 = 30;
pub const MAX_WINDOW_SECS: u64 = 3600;
/// The SDK's window.
pub const DEFAULT_WINDOW_SECS: u64 = 600;

/// How long to wait for the Bluetooth adapter to appear (`hci0` can show up
/// late after boot).
pub const ADAPTER_WAIT: Duration = Duration::from_secs(20);
const ADAPTER_POLL: Duration = Duration::from_secs(1);
const NO_ADAPTER: &str = "no Bluetooth adapter found";

/// What `dotdot muse pair` was asked.
#[derive(Debug, Clone, Copy)]
pub struct PairArgs {
    pub force: bool,
    pub window: Duration,
}

impl PairArgs {
    pub fn new(force: bool, window_secs: u64) -> Self {
        PairArgs {
            force,
            window: Duration::from_secs(window_secs.clamp(MIN_WINDOW_SECS, MAX_WINDOW_SECS)),
        }
    }
}

// ---------------------------------------------------------------------------
// The radio
// ---------------------------------------------------------------------------

/// A started radio: what the controller talks through, what feeds it, and how
/// to shut it down.
pub struct RadioSession {
    pub transport: Arc<dyn BleTransport>,
    pub events: mpsc::Receiver<BleEvent>,
    pub stop: Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>,
}

/// Starts the BLE peripheral advertising `ble_name`.
pub trait Radio: Send + Sync {
    fn start(&self, ble_name: String) -> BoxFuture<'_, Result<RadioSession, String>>;
}

/// The real radio: BlueZ over D-Bus ([`GattServer`]). The advertisement always
/// says "not paired", as the SDK's does.
pub struct GattRadio {
    conn: zbus::Connection,
    adapter_wait: Duration,
}

impl GattRadio {
    pub fn new(conn: zbus::Connection) -> Self {
        GattRadio {
            conn,
            adapter_wait: ADAPTER_WAIT,
        }
    }

    pub fn with_adapter_wait(mut self, wait: Duration) -> Self {
        self.adapter_wait = wait;
        self
    }
}

impl Radio for GattRadio {
    fn start(&self, ble_name: String) -> BoxFuture<'_, Result<RadioSession, String>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + self.adapter_wait;
            let mut announced = false;
            let (server, events) = loop {
                match GattServer::start(self.conn.clone(), &ble_name, false).await {
                    Ok(started) => break started,
                    Err(err) => {
                        let text = format!("{err:#}");
                        if text.contains(NO_ADAPTER) && tokio::time::Instant::now() < deadline {
                            if !announced {
                                eprintln!(
                                    "Waiting for the Bluetooth adapter (hci0 can appear late after boot)..."
                                );
                                announced = true;
                            }
                            tokio::time::sleep(ADAPTER_POLL).await;
                            continue;
                        }
                        return Err(if text.contains(NO_ADAPTER) {
                            format!(
                                "{text}; waited {}s for hci0. Check `rc-service bluetooth status` and `bluetoothctl list`",
                                self.adapter_wait.as_secs()
                            )
                        } else {
                            text
                        });
                    }
                }
            };
            let transport: Arc<dyn BleTransport> = Arc::new(server.handle());
            Ok(RadioSession {
                transport,
                events,
                stop: Box::new(move || Box::pin(server.stop())),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// The ring and the earcons
// ---------------------------------------------------------------------------

/// How the window ended, for the indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    Success,
    Failure,
    /// Ctrl-C or SIGTERM: stop, with no verdict.
    Cancelled,
}

/// What shows the user that setup is open (LED ring, sounds). Never fails:
/// a missing ring or sound is not a pairing problem.
pub trait Indicator: Send + Sync {
    fn opened(&self, window: Duration);
    fn finished(&self, how: Finish);
}

/// An indicator that does nothing.
pub struct NoIndicator;

impl Indicator for NoIndicator {
    fn opened(&self, _window: Duration) {}
    fn finished(&self, _how: Finish) {}
}

/// Nura's LED ring FIFO and `biscuit-earcon`.
pub struct RingIndicator {
    ring: RingController,
    earcon: EarconPlayer,
}

impl RingIndicator {
    pub fn new(cfg: &SatelliteConfig) -> Self {
        RingIndicator {
            ring: RingController::new(&cfg.ring_control_fifo),
            earcon: EarconPlayer::new(cfg.pipewire_runtime_dir.clone(), cfg.play_earcons),
        }
    }

    fn ring(&self, command: &str) {
        match self.ring.send_command(command) {
            Ok(_) => {}
            Err(err) => warn!(error = %err, "could not write to the LED ring"),
        }
    }
}

impl Indicator for RingIndicator {
    fn opened(&self, window: Duration) {
        self.earcon.play("bt_pairing");
        self.ring(&format!(
            "play act_bt_pairing {}\n",
            window.as_secs().max(1)
        ));
    }

    fn finished(&self, how: Finish) {
        self.ring("stop act_bt_pairing\n");
        match how {
            Finish::Success => {
                self.ring("play act_setup_success\n");
                self.earcon.play("setup_success");
            }
            Finish::Failure => {
                self.ring("play act_setup_error\n");
                self.earcon.play("setup_error");
            }
            Finish::Cancelled => {}
        }
        debug!(?how, "pairing indicator finished");
    }
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

fn minutes_or_seconds(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 120 && s.is_multiple_of(60) {
        format!("{} minutes", s / 60)
    } else {
        format!("{s} seconds")
    }
}

/// Run `dotdot muse pair`. `say` receives progress lines as they happen
/// (stdout in production); the returned report carries the verdict.
/// `shutdown` resolving closes the window cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn pair<A: Account + 'static>(
    args: PairArgs,
    store: StateStore,
    sdk_token: Option<String>,
    account: Arc<A>,
    network: Arc<dyn Network>,
    radio: &dyn Radio,
    indicator: &dyn Indicator,
    shutdown: impl Future<Output = ()>,
    say: &(dyn Fn(&str) + Sync),
) -> Report {
    let pre = {
        let store = store.clone();
        let token = sdk_token.clone();
        let force = args.force;
        tokio::task::spawn_blocking(move || preflight(&store, token.as_deref(), force))
            .await
            .expect("preflight does not panic")
    };
    let identity = match pre {
        Err(e) => return Report::failure(format!("Could not read the Muse state: {e}")),
        Ok(Preflight::Blocked(PairOutcome::AlreadyPaired)) => {
            return Report::failure(
                "Already paired. Run `dotdot muse unpair` first, or pass --force.",
            );
        }
        Ok(Preflight::Blocked(_)) => {
            return Report::failure(
                "Can't pair: the SDK token is not a valid `mgst_` token. Check the variable named by `sdk_token_env` (in .env).",
            );
        }
        Ok(Preflight::Ready(identity)) => identity,
    };

    let session = match radio.start(identity.ble_name()).await {
        Ok(s) => s,
        Err(e) => return Report::failure(format!("Could not start Bluetooth setup: {e}")),
    };
    let RadioSession {
        transport,
        events,
        stop,
    } = session;

    let mut config = SetupConfig::new(store, identity, env!("CARGO_PKG_VERSION"));
    config.sdk_token = sdk_token;
    config.window = args.window;
    let controller = SetupController::new(config, account, network, transport);
    let window = controller.window();

    if !window.has_sdk_token {
        say(
            "No SDK token yet. Get one at gadgets.muse.ai and put it in .env as MUSE_SDK_TOKEN (the variable named by `sdk_token_env`); gadgets without one will stop pairing.\n",
        );
    }
    say(&format!(
        "Setup open for {}. In the Muse app, add a device\nand choose {}.\n",
        minutes_or_seconds(window.timeout),
        window.ble_name
    ));
    indicator.opened(window.timeout);

    let outcome = tokio::select! {
        outcome = run_window(&controller, events) => Some(outcome),
        () = shutdown => None,
    };
    drop(controller);
    stop().await;

    let (how, report) = match outcome {
        Some(PairOutcome::Paired) => (
            Finish::Success,
            Report {
                stdout: format!(
                    "Paired.\nA running `dotdot run` picks the pairing up on its own within {} seconds; no restart is needed.\n",
                    UNPAIRED_POLL.as_secs()
                ),
                stderr: String::new(),
                code: EXIT_OK,
            },
        ),
        Some(_) => (
            Finish::Failure,
            Report::failure("Setup window closed without pairing."),
        ),
        None => (
            Finish::Cancelled,
            Report::failure("Interrupted; setup closed without pairing."),
        ),
    };
    indicator.finished(how);
    debug_assert!(report.code == EXIT_OK || report.code == EXIT_FAILURE);
    report
}

/// Resolves on Ctrl-C or SIGTERM.
pub async fn termination() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The production wiring: system bus, real account, real network, ring.
pub async fn run(
    args: PairArgs,
    store: StateStore,
    sdk_token: Option<String>,
    satellite: &SatelliteConfig,
) -> Report {
    let conn = match zbus::Connection::system().await {
        Ok(c) => c,
        Err(e) => {
            return Report::failure(format!(
                "Cannot reach the system D-Bus ({e}). Is dbus running (`rc-service dbus start`) and are you root?"
            ));
        }
    };
    let account = match super::api::ApiClient::new() {
        Ok(api) => Arc::new(super::service::HttpAccount::new(api)),
        Err(e) => return Report::failure(e.to_string()),
    };
    pair(
        args,
        store,
        sdk_token,
        account,
        Arc::new(super::ble::setup::SystemNetwork::default()),
        &GattRadio::new(conn),
        &RingIndicator::new(satellite),
        termination(),
        &|text| {
            print!("{text}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::muse::api::{DeviceTokens, Vm};
    use crate::muse::ble::setup::WifiEntry;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct NoAccount;

    impl Account for NoAccount {
        async fn fetch_vms(&self, _t: &str, _r: &str) -> (Vec<Vm>, Option<u16>) {
            (Vec::new(), None)
        }
        async fn refresh_device_token(
            &self,
            _r: &str,
            _d: &str,
            _root: &str,
            _s: Option<&str>,
        ) -> (Option<DeviceTokens>, Option<u16>) {
            (None, None)
        }
    }

    struct Online;

    impl Network for Online {
        fn is_online(&self) -> BoxFuture<'_, bool> {
            Box::pin(async { true })
        }
        fn current_connection(&self) -> BoxFuture<'_, WifiEntry> {
            Box::pin(async { WifiEntry::current(None) })
        }
    }

    struct Silent;

    impl BleTransport for Silent {
        fn send_packets(&self, _packets: Vec<Vec<u8>>) {}
        fn mtu(&self) -> u16 {
            23
        }
        fn disconnect(&self, _delay: Duration) {}
    }

    #[derive(Default)]
    struct FakeRadio {
        started: Mutex<Vec<String>>,
        stopped: Arc<AtomicBool>,
        fail: Option<&'static str>,
    }

    impl Radio for FakeRadio {
        fn start(&self, ble_name: String) -> BoxFuture<'_, Result<RadioSession, String>> {
            Box::pin(async move {
                self.started.lock().unwrap().push(ble_name);
                if let Some(e) = self.fail {
                    return Err(e.to_string());
                }
                let (tx, events) = mpsc::channel(4);
                // Keep the radio "alive" until the test ends.
                std::mem::forget(tx);
                let stopped = self.stopped.clone();
                let stop: Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send> =
                    Box::new(move || {
                        Box::pin(async move {
                            stopped.store(true, Ordering::SeqCst);
                        })
                    });
                Ok(RadioSession {
                    transport: Arc::new(Silent),
                    events,
                    stop,
                })
            })
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);

    impl Indicator for Recorder {
        fn opened(&self, window: Duration) {
            self.0
                .lock()
                .unwrap()
                .push(format!("opened {}", window.as_secs()));
        }
        fn finished(&self, how: Finish) {
            self.0.lock().unwrap().push(format!("{how:?}"));
        }
    }

    fn store() -> (tempfile::TempDir, StateStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("muse"));
        (dir, store)
    }

    async fn run_pair(
        store: &StateStore,
        args: PairArgs,
        sdk_token: Option<&str>,
        radio: &FakeRadio,
        indicator: &Recorder,
        shutdown: impl Future<Output = ()>,
    ) -> (Report, String) {
        let said = Mutex::new(String::new());
        let report = pair(
            args,
            store.clone(),
            sdk_token.map(str::to_string),
            Arc::new(NoAccount),
            Arc::new(Online),
            radio,
            indicator,
            shutdown,
            &|t| said.lock().unwrap().push_str(t),
        )
        .await;
        (report, said.into_inner().unwrap())
    }

    #[test]
    fn the_window_is_clamped() {
        assert_eq!(PairArgs::new(false, 1).window, Duration::from_secs(30));
        assert_eq!(PairArgs::new(false, 600).window, Duration::from_secs(600));
        assert_eq!(
            PairArgs::new(true, 99_999).window,
            Duration::from_secs(3600)
        );
    }

    #[tokio::test]
    async fn an_existing_pairing_needs_force() {
        let (_d, store) = store();
        let mut map = serde_json::Map::new();
        map.insert("access_token".into(), "x".into());
        store
            .save_json(crate::muse::state::PAIRING_FILE, &map)
            .unwrap();
        let radio = FakeRadio::default();
        let rec = Recorder::default();
        let (report, said) = run_pair(
            &store,
            PairArgs::new(false, 600),
            None,
            &radio,
            &rec,
            std::future::pending(),
        )
        .await;
        assert_eq!(report.code, EXIT_FAILURE);
        assert!(report.stderr.contains("--force"), "{}", report.stderr);
        assert!(report.stderr.contains("unpair"));
        assert!(radio.started.lock().unwrap().is_empty());
        assert!(rec.0.lock().unwrap().is_empty());
        assert!(said.is_empty());
    }

    #[tokio::test]
    async fn a_bad_sdk_token_is_refused_without_echoing_it() {
        let (_d, store) = store();
        let radio = FakeRadio::default();
        let rec = Recorder::default();
        let (report, _) = run_pair(
            &store,
            PairArgs::new(false, 600),
            Some("mgst_short-but-secret"),
            &radio,
            &rec,
            std::future::pending(),
        )
        .await;
        assert_eq!(report.code, EXIT_FAILURE);
        assert!(report.stderr.contains("SDK token"));
        assert!(!report.stderr.contains("secret"));
        assert!(radio.started.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_radio_that_will_not_start_is_reported() {
        let (_d, store) = store();
        let radio = FakeRadio {
            fail: Some("bluetoothd is not running"),
            ..FakeRadio::default()
        };
        let rec = Recorder::default();
        let (report, _) = run_pair(
            &store,
            PairArgs::new(false, 600),
            None,
            &radio,
            &rec,
            std::future::pending(),
        )
        .await;
        assert_eq!(report.code, EXIT_FAILURE);
        assert!(report.stderr.contains("bluetoothd is not running"));
        assert!(rec.0.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_that_passes_is_an_error_and_everything_is_stopped() {
        let (_d, store) = store();
        let radio = FakeRadio::default();
        let rec = Recorder::default();
        let (report, said) = run_pair(
            &store,
            PairArgs {
                force: false,
                window: Duration::from_secs(90),
            },
            None,
            &radio,
            &rec,
            std::future::pending(),
        )
        .await;
        assert_eq!(report.code, EXIT_FAILURE);
        assert_eq!(report.stderr, "Setup window closed without pairing.\n");
        assert!(radio.stopped.load(Ordering::SeqCst));
        assert_eq!(*rec.0.lock().unwrap(), ["opened 90", "Failure"]);
        let name = radio.started.lock().unwrap()[0].clone();
        assert!(name.starts_with("MuseGadget") && name.len() == 16);
        assert!(said.contains(&name), "{said}");
        assert!(said.contains("90 seconds"));
        assert!(said.contains("No SDK token"));
    }

    #[tokio::test(start_paused = true)]
    async fn an_interrupt_closes_the_window_cleanly() {
        let (_d, store) = store();
        let radio = FakeRadio::default();
        let rec = Recorder::default();
        let (report, said) = run_pair(
            &store,
            PairArgs::new(false, 600),
            Some(&format!("mgst_{}A", "b".repeat(42))),
            &radio,
            &rec,
            tokio::time::sleep(Duration::from_secs(5)),
        )
        .await;
        assert_eq!(report.code, EXIT_FAILURE);
        assert!(report.stderr.contains("Interrupted"));
        assert!(radio.stopped.load(Ordering::SeqCst));
        assert_eq!(*rec.0.lock().unwrap(), ["opened 600", "Cancelled"]);
        assert!(said.contains("10 minutes"));
        assert!(!said.contains("No SDK token"));
    }

    #[test]
    fn the_ring_gets_the_pairing_animations() {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("control");
        let c = CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let cfg = SatelliteConfig {
            ring_control_fifo: fifo.display().to_string(),
            play_earcons: false,
            ..SatelliteConfig::default()
        };
        let ring = RingIndicator::new(&cfg);
        ring.opened(Duration::from_secs(600));
        ring.finished(Finish::Success);
        ring.opened(Duration::from_secs(60));
        ring.finished(Finish::Failure);
        ring.finished(Finish::Cancelled);
        let mut got = String::new();
        reader.read_to_string(&mut got).unwrap();
        assert_eq!(
            got,
            "play act_bt_pairing 600\n\
             stop act_bt_pairing\nplay act_setup_success\n\
             play act_bt_pairing 60\n\
             stop act_bt_pairing\nplay act_setup_error\n\
             stop act_bt_pairing\n"
        );
    }

    #[test]
    fn a_missing_ring_is_silent() {
        let cfg = SatelliteConfig {
            ring_control_fifo: "/nonexistent/ring".into(),
            play_earcons: false,
            ..SatelliteConfig::default()
        };
        let ring = RingIndicator::new(&cfg);
        ring.opened(Duration::from_secs(30));
        ring.finished(Finish::Failure);
    }
}
