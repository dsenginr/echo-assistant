//! Allowlisted local Dot commands (`link.invoke`) and `device.guide` (M6).
//!
//! Muse's reach on the Echo Dot is strictly bounded to the explicit allowlist
//! defined in [`ALL_COMMANDS`]: no shell access, no arbitrary file access, no
//! microphone control, and no mute override. Commands work whether or not a
//! voice turn is active, so requests from the Muse phone app work too.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::api::clock_is_sane;
use super::link::{CommandHandler, check_guide};
use super::state::StateStore;

/// Nura's volume state file (reads `0`..`100`).
pub const DEFAULT_VOLUME_STATE_FILE: &str = "/run/biscuit-audio/volume";
/// Nura's audio control FIFO (writes `volume N\n`).
pub const DEFAULT_AUDIO_CONTROL_FIFO: &str = "/run/biscuit-audio/control";
/// Persisted timers and alarms inside [`StateStore`].
pub const SCHEDULES_FILE: &str = "schedules.json";
/// Earcon name played while a timer or alarm is ringing.
pub const EARCON_ALARM: &str = "alarm";

pub const CMD_STOP: &str = "dot.stop";
pub const CMD_GET_VOLUME: &str = "dot.get_volume";
pub const CMD_SET_VOLUME: &str = "dot.set_volume";
pub const CMD_TIMER_START: &str = "dot.timer_start";
pub const CMD_TIMER_LIST: &str = "dot.timer_list";
pub const CMD_TIMER_CANCEL: &str = "dot.timer_cancel";
pub const CMD_ALARM_SET: &str = "dot.alarm_set";
pub const CMD_ALARM_LIST: &str = "dot.alarm_list";
pub const CMD_ALARM_DELETE: &str = "dot.alarm_delete";

/// Every `link.invoke` command this device knows how to execute.
/// `device.guide` is answered locally by [`super::link::LinkSession`].
pub const ALL_COMMANDS: &[&str] = &[
    CMD_STOP,
    CMD_GET_VOLUME,
    CMD_SET_VOLUME,
    CMD_TIMER_START,
    CMD_TIMER_LIST,
    CMD_TIMER_CANCEL,
    CMD_ALARM_SET,
    CMD_ALARM_LIST,
    CMD_ALARM_DELETE,
];

const MAX_TIMER_DURATION_SEC: u64 = 24 * 3600;
const MAX_ALARM_HORIZON_SEC: u64 = 366 * 24 * 3600;
const MAX_TIMERS: usize = 32;
const MAX_ALARMS: usize = 32;
const MAX_LABEL_CHARS: usize = 64;
/// Past-due timers/alarms loaded within this window after a reboot still ring;
/// older expired entries are pruned so a long-unplugged Dot does not ring stale alerts.
const REBOOT_GRACE_SEC: u64 = 5 * 60;
/// Maximum time an unattended timer or alarm rings before auto-silencing.
const MAX_RING_DURATION: Duration = Duration::from_secs(5 * 60);
/// Interval between alarm earcon pulses while ringing.
const RING_INTERVAL: Duration = Duration::from_secs(3);
/// Scheduler wake interval for checking wall-clock timers and alarms.
const SCHEDULER_POLL: Duration = Duration::from_secs(1);

/// Whether `name` is one of the built-in allowlistable Dot commands.
pub fn is_known_command(name: &str) -> bool {
    ALL_COMMANDS.contains(&name)
}

/// Default command allowlist (all 9 built-in `dot.*` commands).
pub fn default_allowlist() -> Vec<String> {
    ALL_COMMANDS.iter().map(|s| (*s).to_string()).collect()
}

/// Build the `commands_v2` JSON object advertised in `link.register` for the
/// configured allowlist. Unknown names are ignored.
pub fn commands_v2_schema(allowlist: &[String]) -> Value {
    let enabled: HashSet<&str> = allowlist.iter().map(String::as_str).collect();
    let mut map = Map::new();
    for &cmd in ALL_COMMANDS {
        if enabled.contains(cmd) {
            map.insert(cmd.to_string(), command_spec(cmd));
        }
    }
    Value::Object(map)
}

fn command_spec(name: &str) -> Value {
    match name {
        CMD_STOP => json!({
            "description": "Stop speaking or silence any ringing timer or alarm on the Dot.",
            "required": {},
            "optional": {},
        }),
        CMD_GET_VOLUME => json!({
            "description": "Read the Dot's current speaker volume on a 0 to 10 scale.",
            "required": {},
            "optional": {},
        }),
        CMD_SET_VOLUME => json!({
            "description": "Set the Dot's speaker volume to an integer from 0 (muted/silent) to 10 (max).",
            "required": {
                "volume": "integer 0..10",
            },
            "optional": {},
        }),
        CMD_TIMER_START => json!({
            "description": "Start a countdown timer on the Dot (survives reboots and rings when done).",
            "required": {
                "duration_sec": "positive integer seconds (1 to 86400)",
            },
            "optional": {
                "label": "short optional label (up to 64 characters)",
            },
        }),
        CMD_TIMER_LIST => json!({
            "description": "List active and ringing countdown timers on the Dot.",
            "required": {},
            "optional": {},
        }),
        CMD_TIMER_CANCEL => json!({
            "description": "Cancel an active or ringing timer by id, label, or all=true.",
            "required": {},
            "optional": {
                "id": "timer id to cancel",
                "label": "cancel timers matching label",
                "all": "boolean; true cancels all timers",
            },
        }),
        CMD_ALARM_SET => json!({
            "description": "Set a wall-clock alarm on the Dot (requires a synced clock). Provide time_unix (UTC epoch seconds) or hour (0..23) and minute (0..59) in the Dot's local time.",
            "required": {},
            "optional": {
                "time_unix": "future UTC Unix timestamp in seconds",
                "hour": "local hour 0..23",
                "minute": "local minute 0..59",
                "label": "short optional label (up to 64 characters)",
            },
        }),
        CMD_ALARM_LIST => json!({
            "description": "List scheduled and ringing alarms on the Dot.",
            "required": {},
            "optional": {},
        }),
        CMD_ALARM_DELETE => json!({
            "description": "Delete a scheduled or ringing alarm by id, label, or all=true.",
            "required": {},
            "optional": {
                "id": "alarm id to delete",
                "label": "delete alarms matching label",
                "all": "boolean; true deletes all alarms",
            },
        }),
        _ => json!({
            "description": "Dot command.",
            "required": {},
            "optional": {},
        }),
    }
}

/// Build the built-in Markdown `device.guide` (guaranteed `<= 4096` bytes)
/// describing the Dot's hardware, controls, privacy limits, and enabled commands.
pub fn build_device_guide(allowlist: &[String]) -> String {
    let enabled: HashSet<&str> = allowlist.iter().map(String::as_str).collect();
    let mut guide = String::from(
        "# Echo Dot running dotdot\n\n\
         A smart speaker with a microphone and no screen. Replies are spoken aloud, \
         so keep answers short, direct, and free of markdown.\n\n\
         ## Controls and hardware\n\n\
         - 12-LED ring shows listening, thinking, speaking, and errors.\n\
         - Action button (starts/stops a turn or silences a ringing timer/alarm), \
           volume buttons, and a mute button.\n\
         - Mute cannot be overridden by software or by Muse.\n\
         - The microphone only opens after a local button press or wake word.\n\n\
         ## Available commands\n\n",
    );

    let mut any = false;
    for &(cmd, summary) in &[
        (CMD_STOP, "Stop speaking or silence a ringing timer/alarm."),
        (CMD_GET_VOLUME, "Read current speaker volume (0-10 scale)."),
        (CMD_SET_VOLUME, "Set speaker volume (integer 0-10)."),
        (
            CMD_TIMER_START,
            "Start a persistent countdown timer (duration_sec, optional label).",
        ),
        (CMD_TIMER_LIST, "List active and ringing timers."),
        (CMD_TIMER_CANCEL, "Cancel timers by id, label, or all=true."),
        (
            CMD_ALARM_SET,
            "Set a persistent alarm (time_unix or local hour/minute, optional label; requires synced clock).",
        ),
        (CMD_ALARM_LIST, "List scheduled and ringing alarms."),
        (CMD_ALARM_DELETE, "Delete alarms by id, label, or all=true."),
    ] {
        if enabled.contains(cmd) {
            guide.push_str(&format!("- `{cmd}`: {summary}\n"));
            any = true;
        }
    }
    if !any {
        guide.push_str("- No device commands are enabled; this Dot only talks with the user.\n");
    }

    guide.push_str(
        "\n## Limits\n\n\
         - No screen, no shell access, and no arbitrary file access.\n\
         - Only confirm a timer, alarm, or volume change after the command returns ok.\n",
    );
    debug_assert!(check_guide(&guide).is_ok());
    guide
}

// ---------------------------------------------------------------------------
// Hardware & backend traits (injectable for deterministic unit tests)
// ---------------------------------------------------------------------------

type BoxedFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Speaker volume read/write control (Nura's `/run/biscuit-audio/*` in production).
pub trait VolumeControl: Send + Sync {
    fn get_volume(&self) -> Result<u8, String>;
    fn set_volume(&self, volume: u8) -> Result<(), String>;
}

/// Nura audio daemon volume control (`/run/biscuit-audio/volume` and `/run/biscuit-audio/control`).
#[derive(Debug, Clone)]
pub struct NuraVolumeControl {
    volume_path: PathBuf,
    control_path: PathBuf,
}

impl Default for NuraVolumeControl {
    fn default() -> Self {
        Self::new(DEFAULT_VOLUME_STATE_FILE, DEFAULT_AUDIO_CONTROL_FIFO)
    }
}

impl NuraVolumeControl {
    pub fn new(volume_path: impl Into<PathBuf>, control_path: impl Into<PathBuf>) -> Self {
        Self {
            volume_path: volume_path.into(),
            control_path: control_path.into(),
        }
    }
}

impl VolumeControl for NuraVolumeControl {
    fn get_volume(&self) -> Result<u8, String> {
        let raw = std::fs::read_to_string(&self.volume_path).map_err(|e| {
            format!(
                "could not read volume ({}): {e}",
                self.volume_path.display()
            )
        })?;
        let trimmed = raw.trim();
        let val = trimmed
            .parse::<u8>()
            .map_err(|_| format!("invalid volume value in {}", self.volume_path.display()))?;
        if val > 100 {
            return Err("volume value out of range (0..=100)".to_string());
        }
        Ok(val)
    }

    fn set_volume(&self, volume: u8) -> Result<(), String> {
        if volume > 100 {
            return Err("volume must be between 0 and 100".to_string());
        }
        let mut file = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.control_path)
            .map_err(|e| {
                format!(
                    "could not open audio control ({}): {e}",
                    self.control_path.display()
                )
            })?;
        let cmd = format!("volume {volume}\n");
        file.write_all(cmd.as_bytes()).map_err(|e| {
            format!(
                "could not write volume command ({}): {e}",
                self.control_path.display()
            )
        })
    }
}

/// Stops an active spoken reply (`dot.stop`).
pub trait SpeechStopper: Send + Sync {
    /// Abort any active speech/turn and return whether a turn was stopped.
    fn stop_speech(&self) -> BoxedFuture<'_, bool>;
}

/// No-op stopper for standalone tests or contexts without active speech.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSpeechStopper;

impl SpeechStopper for NoopSpeechStopper {
    fn stop_speech(&self) -> BoxedFuture<'_, bool> {
        Box::pin(async { false })
    }
}

/// Delivers alarm/timer ringing notifications (earcon + LED ring).
pub trait AlertNotifier: Send + Sync {
    fn ring_tick(&self) -> BoxedFuture<'_, ()>;
    fn ring_clear(&self) -> BoxedFuture<'_, ()>;
}

// ---------------------------------------------------------------------------
// Persistent timers & alarms engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimerEntry {
    pub id: String,
    pub label: String,
    pub duration_sec: u64,
    pub created_at_unix: u64,
    pub fires_at_unix: u64,
    #[serde(skip)]
    pub ringing: bool,
    #[serde(skip)]
    ring_started_at: Option<Instant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlarmEntry {
    pub id: String,
    pub label: String,
    pub created_at_unix: u64,
    pub fires_at_unix: u64,
    #[serde(skip)]
    pub ringing: bool,
    #[serde(skip)]
    ring_started_at: Option<Instant>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSchedules {
    #[serde(default = "schedule_schema_version")]
    version: u32,
    #[serde(default)]
    timers: Vec<TimerEntry>,
    #[serde(default)]
    alarms: Vec<AlarmEntry>,
}

fn schedule_schema_version() -> u32 {
    1
}

struct AlertState {
    timers: Vec<TimerEntry>,
    alarms: Vec<AlarmEntry>,
    last_ring_tick: Option<Instant>,
    was_ringing: bool,
}

impl AlertState {
    fn any_ringing(&self) -> bool {
        self.timers.iter().any(|t| t.ringing) || self.alarms.iter().any(|a| a.ringing)
    }

    fn to_map(&self) -> Result<Map<String, Value>, String> {
        let doc = PersistedSchedules {
            version: 1,
            timers: self.timers.clone(),
            alarms: self.alarms.clone(),
        };
        match serde_json::to_value(doc) {
            Ok(Value::Object(map)) => Ok(map),
            _ => Err("failed to serialize schedules".to_string()),
        }
    }
}

/// Manages persistent countdown timers and wall-clock alarms, surviving reboots.
pub struct AlertEngine {
    store: StateStore,
    notifier: Arc<dyn AlertNotifier>,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    state: Mutex<AlertState>,
    wake: Notify,
}

impl AlertEngine {
    /// Load any persisted timers/alarms from `store` (`schedules.json`).
    pub fn load(
        store: StateStore,
        notifier: Arc<dyn AlertNotifier>,
        clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    ) -> Self {
        let now_unix = system_time_unix((clock)());
        let mut timers = Vec::new();
        let mut alarms = Vec::new();
        let mut pruned = false;

        match store.load_json(SCHEDULES_FILE) {
            Ok(Some(map)) => {
                if let Ok(doc) = serde_json::from_value::<PersistedSchedules>(Value::Object(map)) {
                    for t in doc.timers {
                        if t.fires_at_unix.saturating_add(REBOOT_GRACE_SEC) >= now_unix {
                            timers.push(t);
                        } else {
                            pruned = true;
                        }
                    }
                    for a in doc.alarms {
                        if a.fires_at_unix.saturating_add(REBOOT_GRACE_SEC) >= now_unix {
                            alarms.push(a);
                        } else {
                            pruned = true;
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                warn!(error = %err, "Could not read persisted Muse schedules");
            }
        }

        let state = AlertState {
            timers,
            alarms,
            last_ring_tick: None,
            was_ringing: false,
        };
        if pruned && let Ok(map) = state.to_map() {
            let _ = store.save_json(SCHEDULES_FILE, &map);
        }

        Self {
            store,
            notifier,
            clock,
            state: Mutex::new(state),
            wake: Notify::new(),
        }
    }

    fn now_system(&self) -> SystemTime {
        (self.clock)()
    }

    fn now_unix(&self) -> u64 {
        system_time_unix(self.now_system())
    }

    async fn persist_locked(&self, guard: &AlertState) -> Result<(), String> {
        let map = guard.to_map()?;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || store.save_json(SCHEDULES_FILE, &map))
            .await
            .map_err(|e| format!("schedule save task failed: {e}"))?
            .map_err(|e| format!("failed to persist schedules: {e}"))
    }

    /// Spawn the background scheduler loop until `shutdown` becomes `true`.
    pub fn spawn_scheduler(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                engine.poll_once().await;
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = engine.wake.notified() => {}
                    _ = tokio::time::sleep(SCHEDULER_POLL) => {}
                }
            }
            engine.notifier.ring_clear().await;
        })
    }

    /// Advance timer/alarm state once against the current clock (also callable directly in tests).
    pub async fn poll_once(&self) {
        let now_unix = self.now_unix();
        let now_mono = Instant::now();
        let (should_tick, should_clear) = {
            let mut guard = self.state.lock().await;
            let mut changed = false;

            for t in &mut guard.timers {
                if !t.ringing && t.fires_at_unix <= now_unix {
                    t.ringing = true;
                    t.ring_started_at = Some(now_mono);
                    info!(id = %t.id, "Muse timer expired; ringing");
                }
            }
            for a in &mut guard.alarms {
                if !a.ringing && a.fires_at_unix <= now_unix {
                    a.ringing = true;
                    a.ring_started_at = Some(now_mono);
                    info!(id = %a.id, "Muse alarm reached; ringing");
                }
            }

            // Auto-silence any alert that has been ringing past MAX_RING_DURATION.
            let expired_ring = |started: Option<Instant>| {
                started
                    .is_some_and(|at| now_mono.saturating_duration_since(at) >= MAX_RING_DURATION)
            };
            let prev_timers = guard.timers.len();
            guard
                .timers
                .retain(|t| !(t.ringing && expired_ring(t.ring_started_at)));
            let prev_alarms = guard.alarms.len();
            guard
                .alarms
                .retain(|a| !(a.ringing && expired_ring(a.ring_started_at)));
            if guard.timers.len() != prev_timers || guard.alarms.len() != prev_alarms {
                changed = true;
                info!("Auto-silenced unattended ringing timer/alarm");
            }

            if changed && let Err(err) = self.persist_locked(&guard).await {
                warn!(error = %err, "Failed to save schedules after auto-silence");
            }

            let ringing = guard.any_ringing();
            let should_tick = ringing
                && guard
                    .last_ring_tick
                    .is_none_or(|last| now_mono.saturating_duration_since(last) >= RING_INTERVAL);
            if should_tick {
                guard.last_ring_tick = Some(now_mono);
            }
            let should_clear = !ringing && guard.was_ringing;
            if !ringing {
                guard.last_ring_tick = None;
            }
            guard.was_ringing = ringing;
            (should_tick, should_clear)
        };

        if should_tick {
            self.notifier.ring_tick().await;
        } else if should_clear {
            self.notifier.ring_clear().await;
        }
    }

    /// Silence all currently ringing timers and alarms (Action button or `dot.stop`).
    /// Returns the number of silenced alerts.
    pub async fn silence_ringing(&self) -> usize {
        let silenced = {
            let mut guard = self.state.lock().await;
            let before_t = guard.timers.len();
            let before_a = guard.alarms.len();
            guard.timers.retain(|t| !t.ringing);
            guard.alarms.retain(|a| !a.ringing);
            let removed = (before_t - guard.timers.len()) + (before_a - guard.alarms.len());
            if removed > 0 {
                guard.last_ring_tick = None;
                guard.was_ringing = false;
                if let Err(err) = self.persist_locked(&guard).await {
                    warn!(error = %err, "Failed to persist schedules after silencing alert");
                }
            }
            removed
        };
        if silenced > 0 {
            info!(silenced, "Silenced ringing timer/alarm");
            self.notifier.ring_clear().await;
        }
        silenced
    }

    pub async fn start_timer(
        &self,
        duration_sec: u64,
        label: String,
    ) -> Result<TimerEntry, String> {
        if duration_sec == 0 || duration_sec > MAX_TIMER_DURATION_SEC {
            return Err(format!(
                "duration_sec must be between 1 and {MAX_TIMER_DURATION_SEC}"
            ));
        }
        let now_unix = self.now_unix();
        let entry = TimerEntry {
            id: short_id("tmr"),
            label: sanitize_label(&label),
            duration_sec,
            created_at_unix: now_unix,
            fires_at_unix: now_unix.saturating_add(duration_sec),
            ringing: false,
            ring_started_at: None,
        };
        let mut guard = self.state.lock().await;
        if guard.timers.len() >= MAX_TIMERS {
            return Err(format!("at most {MAX_TIMERS} active timers are allowed"));
        }
        guard.timers.push(entry.clone());
        if let Err(err) = self.persist_locked(&guard).await {
            guard.timers.pop();
            return Err(err);
        }
        drop(guard);
        self.wake.notify_one();
        Ok(entry)
    }

    pub async fn list_timers(&self) -> Vec<TimerEntry> {
        let guard = self.state.lock().await;
        guard.timers.clone()
    }

    pub async fn cancel_timers(
        &self,
        id: Option<&str>,
        label: Option<&str>,
        all: bool,
    ) -> Result<Vec<String>, String> {
        let mut guard = self.state.lock().await;
        let was_ringing = guard.any_ringing();
        let mut removed_ids = Vec::new();
        let label_lower = label.map(|l| l.trim().to_ascii_lowercase());

        guard.timers.retain(|t| {
            let matches = all
                || id.is_some_and(|want| t.id == want)
                || label_lower
                    .as_deref()
                    .is_some_and(|want| !want.is_empty() && t.label.to_ascii_lowercase() == want);
            if matches {
                removed_ids.push(t.id.clone());
                false
            } else {
                true
            }
        });

        if !removed_ids.is_empty() {
            if !guard.any_ringing() {
                guard.last_ring_tick = None;
                guard.was_ringing = false;
            }
            self.persist_locked(&guard).await?;
        }
        let should_clear = was_ringing && !guard.any_ringing();
        drop(guard);

        if should_clear {
            self.notifier.ring_clear().await;
        }
        Ok(removed_ids)
    }

    pub async fn set_alarm(
        &self,
        time_unix: Option<u64>,
        hour_minute: Option<(u8, u8)>,
        label: String,
    ) -> Result<AlarmEntry, String> {
        let now_sys = self.now_system();
        if !clock_is_sane(now_sys) {
            return Err("system clock is not set yet; cannot schedule alarm".to_string());
        }
        let now_unix = system_time_unix(now_sys);

        let fires_at_unix = match (time_unix, hour_minute) {
            (Some(ts), None) => {
                if ts <= now_unix {
                    return Err("time_unix must be in the future".to_string());
                }
                if ts > now_unix.saturating_add(MAX_ALARM_HORIZON_SEC) {
                    return Err("time_unix is too far in the future".to_string());
                }
                ts
            }
            (None, Some((hour, minute))) => next_local_alarm_unix(now_unix, hour, minute)?,
            (Some(_), Some(_)) => {
                return Err("provide either time_unix or hour/minute, not both".to_string());
            }
            (None, None) => {
                return Err("provide time_unix or hour and minute".to_string());
            }
        };

        let entry = AlarmEntry {
            id: short_id("alm"),
            label: sanitize_label(&label),
            created_at_unix: now_unix,
            fires_at_unix,
            ringing: false,
            ring_started_at: None,
        };
        let mut guard = self.state.lock().await;
        if guard.alarms.len() >= MAX_ALARMS {
            return Err(format!("at most {MAX_ALARMS} scheduled alarms are allowed"));
        }
        guard.alarms.push(entry.clone());
        if let Err(err) = self.persist_locked(&guard).await {
            guard.alarms.pop();
            return Err(err);
        }
        drop(guard);
        self.wake.notify_one();
        Ok(entry)
    }

    pub async fn list_alarms(&self) -> Vec<AlarmEntry> {
        let guard = self.state.lock().await;
        guard.alarms.clone()
    }

    pub async fn delete_alarms(
        &self,
        id: Option<&str>,
        label: Option<&str>,
        all: bool,
    ) -> Result<Vec<String>, String> {
        let mut guard = self.state.lock().await;
        let was_ringing = guard.any_ringing();
        let mut removed_ids = Vec::new();
        let label_lower = label.map(|l| l.trim().to_ascii_lowercase());

        guard.alarms.retain(|a| {
            let matches = all
                || id.is_some_and(|want| a.id == want)
                || label_lower
                    .as_deref()
                    .is_some_and(|want| !want.is_empty() && a.label.to_ascii_lowercase() == want);
            if matches {
                removed_ids.push(a.id.clone());
                false
            } else {
                true
            }
        });

        if !removed_ids.is_empty() {
            if !guard.any_ringing() {
                guard.last_ring_tick = None;
                guard.was_ringing = false;
            }
            self.persist_locked(&guard).await?;
        }
        let should_clear = was_ringing && !guard.any_ringing();
        drop(guard);

        if should_clear {
            self.notifier.ring_clear().await;
        }
        Ok(removed_ids)
    }
}

fn system_time_unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn short_id(prefix: &str) -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &raw[..8])
}

fn sanitize_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect()
}

fn next_local_alarm_unix(now_unix: u64, hour: u8, minute: u8) -> Result<u64, String> {
    if hour > 23 || minute > 59 {
        return Err("hour must be 0..=23 and minute must be 0..=59".to_string());
    }
    let now_t =
        libc::time_t::try_from(now_unix).map_err(|_| "system time out of range".to_string())?;
    // SAFETY: `libc::tm` is a plain C struct; `localtime_r` populates it safely.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::localtime_r(&now_t, &mut tm) };
    if ptr.is_null() {
        return Err("could not resolve local timezone".to_string());
    }
    tm.tm_hour = i32::from(hour);
    tm.tm_min = i32::from(minute);
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    // SAFETY: `tm` was initialized by `localtime_r` and modified with valid field values.
    let mut candidate = unsafe { libc::mktime(&mut tm) };
    if candidate < 0 {
        return Err("could not compute local alarm time".to_string());
    }
    if candidate <= now_t {
        tm.tm_mday += 1;
        tm.tm_isdst = -1;
        // SAFETY: `mktime` normalizes out-of-range `tm_mday` across month/year boundaries.
        candidate = unsafe { libc::mktime(&mut tm) };
        if candidate < 0 {
            return Err("could not compute next-day alarm time".to_string());
        }
    }
    u64::try_from(candidate).map_err(|_| "computed alarm time is invalid".to_string())
}

// ---------------------------------------------------------------------------
// Allowlisted CommandHandler
// ---------------------------------------------------------------------------

/// Executes allowlisted `dot.*` commands invoked by Muse over `link.invoke`.
pub struct DotCommandHandler {
    allowlist: HashSet<String>,
    volume: Arc<dyn VolumeControl>,
    alerts: Arc<AlertEngine>,
    speech_stopper: Arc<dyn SpeechStopper>,
}

impl DotCommandHandler {
    pub fn new(
        configured_allowlist: &[String],
        volume: Arc<dyn VolumeControl>,
        alerts: Arc<AlertEngine>,
        speech_stopper: Arc<dyn SpeechStopper>,
    ) -> Self {
        let allowlist = configured_allowlist
            .iter()
            .filter(|name| is_known_command(name))
            .cloned()
            .collect();
        Self {
            allowlist,
            volume,
            alerts,
            speech_stopper,
        }
    }

    pub fn is_allowed(&self, name: &str) -> bool {
        self.allowlist.contains(name)
    }

    async fn dispatch(&self, name: &str, params: &Value) -> Value {
        if !self.is_allowed(name) {
            debug!(command = %super::link::printable(name), "Refused non-allowlisted Muse command");
            return err_json("command not allowed");
        }
        let empty = Map::new();
        let obj = match params {
            Value::Null => &empty,
            Value::Object(map) => map,
            _ => return err_json("params must be a JSON object"),
        };

        match name {
            CMD_STOP => self.handle_stop().await,
            CMD_GET_VOLUME => self.handle_get_volume().await,
            CMD_SET_VOLUME => self.handle_set_volume(obj).await,
            CMD_TIMER_START => self.handle_timer_start(obj).await,
            CMD_TIMER_LIST => self.handle_timer_list().await,
            CMD_TIMER_CANCEL => self.handle_timer_cancel(obj).await,
            CMD_ALARM_SET => self.handle_alarm_set(obj).await,
            CMD_ALARM_LIST => self.handle_alarm_list().await,
            CMD_ALARM_DELETE => self.handle_alarm_delete(obj).await,
            _ => err_json("command not allowed"),
        }
    }

    async fn handle_stop(&self) -> Value {
        let stopped_speech = self.speech_stopper.stop_speech().await;
        let silenced_alerts = self.alerts.silence_ringing().await;
        ok_json(json!({
            "stopped_speech": stopped_speech,
            "silenced_alerts": silenced_alerts,
        }))
    }

    async fn handle_get_volume(&self) -> Value {
        let volume = Arc::clone(&self.volume);
        let res = tokio::task::spawn_blocking(move || volume.get_volume()).await;
        match res {
            Ok(Ok(pct)) => {
                let level = (pct.min(100) + 5) / 10;
                ok_json(json!({ "volume": level }))
            }
            Ok(Err(msg)) => err_json(&msg),
            Err(err) => err_json(&format!("volume task failed: {err}")),
        }
    }

    async fn handle_set_volume(&self, params: &Map<String, Value>) -> Value {
        let raw = params
            .get("volume")
            .or_else(|| params.get("level"))
            .or_else(|| params.get("percent"));
        let Some(raw) = raw else {
            warn!(
                keys = ?params.keys().collect::<Vec<_>>(),
                "dot.set_volume rejected: missing volume parameter"
            );
            return err_json("missing required parameter `volume` (integer 0..10)");
        };
        let parsed = if let Some(v) = raw.as_u64() {
            u8::try_from(v).ok()
        } else if let Some(f) = raw.as_f64() {
            if f.is_finite() && f.fract() == 0.0 && (0.0..=10.0).contains(&f) {
                Some(f as u8)
            } else {
                None
            }
        } else if let Some(s) = raw.as_str() {
            s.trim().parse::<u8>().ok().filter(|&v| v <= 10)
        } else {
            None
        };
        let Some(level) = parsed.filter(|&v| v <= 10) else {
            warn!("dot.set_volume rejected: invalid volume value (expected 0..10)");
            return err_json("`volume` must be an integer from 0 to 10");
        };
        let pct = level * 10;
        let volume = Arc::clone(&self.volume);
        let res = tokio::task::spawn_blocking(move || volume.set_volume(pct)).await;
        match res {
            Ok(Ok(())) => ok_json(json!({ "volume": level })),
            Ok(Err(msg)) => {
                warn!(error = %msg, "dot.set_volume failed");
                err_json(&msg)
            }
            Err(err) => {
                warn!(error = %err, "dot.set_volume task failed");
                err_json(&format!("volume task failed: {err}"))
            }
        }
    }

    async fn handle_timer_start(&self, params: &Map<String, Value>) -> Value {
        let Some(duration_sec) = params.get("duration_sec").and_then(Value::as_u64) else {
            return err_json("missing or invalid `duration_sec` (positive integer seconds)");
        };
        let label = match params.get("label") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return err_json("`label` must be a string"),
        };
        match self.alerts.start_timer(duration_sec, label).await {
            Ok(entry) => ok_json(json!({
                "id": entry.id,
                "label": entry.label,
                "duration_sec": entry.duration_sec,
                "remaining_sec": entry.duration_sec,
                "fires_at_unix": entry.fires_at_unix,
            })),
            Err(msg) => err_json(&msg),
        }
    }

    async fn handle_timer_list(&self) -> Value {
        let now_unix = self.alerts.now_unix();
        let timers: Vec<Value> = self
            .alerts
            .list_timers()
            .await
            .into_iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "label": t.label,
                    "duration_sec": t.duration_sec,
                    "remaining_sec": t.fires_at_unix.saturating_sub(now_unix),
                    "fires_at_unix": t.fires_at_unix,
                    "ringing": t.ringing,
                })
            })
            .collect();
        ok_json(json!({ "timers": timers }))
    }

    async fn handle_timer_cancel(&self, params: &Map<String, Value>) -> Value {
        let (id, label, all) = match parse_target_selector(params) {
            Ok(sel) => sel,
            Err(msg) => return err_json(&msg),
        };
        match self.alerts.cancel_timers(id, label, all).await {
            Ok(ids) if !ids.is_empty() || all => ok_json(json!({
                "cancelled": ids.len(),
                "ids": ids,
            })),
            Ok(_) => err_json("timer not found"),
            Err(msg) => err_json(&msg),
        }
    }

    async fn handle_alarm_set(&self, params: &Map<String, Value>) -> Value {
        let time_unix = match params.get("time_unix") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64() {
                Some(ts) => Some(ts),
                None => {
                    return err_json("`time_unix` must be a positive Unix timestamp in seconds");
                }
            },
        };
        let hour = match params.get("hour") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().and_then(|n| u8::try_from(n).ok()) {
                Some(h) if h <= 23 => Some(h),
                _ => return err_json("`hour` must be an integer from 0 to 23"),
            },
        };
        let minute = match params.get("minute") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().and_then(|n| u8::try_from(n).ok()) {
                Some(m) if m <= 59 => Some(m),
                _ => return err_json("`minute` must be an integer from 0 to 59"),
            },
        };
        let hour_minute = match (hour, minute) {
            (Some(h), Some(m)) => Some((h, m)),
            (Some(h), None) => Some((h, 0)),
            (None, Some(_)) => return err_json("`minute` requires `hour`"),
            (None, None) => None,
        };
        let label = match params.get("label") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return err_json("`label` must be a string"),
        };

        let now_unix = self.alerts.now_unix();
        match self.alerts.set_alarm(time_unix, hour_minute, label).await {
            Ok(entry) => ok_json(json!({
                "id": entry.id,
                "label": entry.label,
                "fires_at_unix": entry.fires_at_unix,
                "in_sec": entry.fires_at_unix.saturating_sub(now_unix),
            })),
            Err(msg) => err_json(&msg),
        }
    }

    async fn handle_alarm_list(&self) -> Value {
        let now_unix = self.alerts.now_unix();
        let alarms: Vec<Value> = self
            .alerts
            .list_alarms()
            .await
            .into_iter()
            .map(|a| {
                json!({
                    "id": a.id,
                    "label": a.label,
                    "fires_at_unix": a.fires_at_unix,
                    "in_sec": a.fires_at_unix.saturating_sub(now_unix),
                    "ringing": a.ringing,
                })
            })
            .collect();
        ok_json(json!({ "alarms": alarms }))
    }

    async fn handle_alarm_delete(&self, params: &Map<String, Value>) -> Value {
        let (id, label, all) = match parse_target_selector(params) {
            Ok(sel) => sel,
            Err(msg) => return err_json(&msg),
        };
        match self.alerts.delete_alarms(id, label, all).await {
            Ok(ids) if !ids.is_empty() || all => ok_json(json!({
                "deleted": ids.len(),
                "ids": ids,
            })),
            Ok(_) => err_json("alarm not found"),
            Err(msg) => err_json(&msg),
        }
    }
}

impl CommandHandler for DotCommandHandler {
    async fn run_command(&self, name: String, params: Value, _timeout_ms: Option<u64>) -> Value {
        self.dispatch(&name, &params).await
    }
}

fn parse_target_selector(
    params: &Map<String, Value>,
) -> Result<(Option<&str>, Option<&str>, bool), String> {
    let id = match params.get("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
        Some(_) => return Err("`id` must be a non-empty string".to_string()),
    };
    let label = match params.get("label") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim()),
        Some(_) => return Err("`label` must be a non-empty string".to_string()),
    };
    let all = match params.get("all") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("`all` must be a boolean".to_string()),
    };
    if id.is_none() && label.is_none() && !all {
        return Err("provide `id`, `label`, or `all: true`".to_string());
    }
    Ok((id, label, all))
}

fn ok_json(payload: Value) -> Value {
    json!({ "ok": true, "payload": payload })
}

fn err_json(error: &str) -> Value {
    json!({ "ok": false, "error": error })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::Read;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use tempfile::tempdir;

    /// 2026-12-11T12:00:00Z.
    const SANE_NOW: u64 = 1_796_990_400;
    /// 2010-01-01T00:00:00Z (Nura clock after power loss).
    const UNSANE_NOW: u64 = 1_262_304_000;

    struct FakeVolume(StdMutex<u8>);

    impl FakeVolume {
        fn new(initial: u8) -> Self {
            Self(StdMutex::new(initial))
        }
    }

    impl VolumeControl for FakeVolume {
        fn get_volume(&self) -> Result<u8, String> {
            Ok(*self.0.lock().unwrap())
        }

        fn set_volume(&self, volume: u8) -> Result<(), String> {
            *self.0.lock().unwrap() = volume;
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeNotifier {
        ticks: AtomicUsize,
        clears: AtomicUsize,
    }

    impl AlertNotifier for FakeNotifier {
        fn ring_tick(&self) -> BoxedFuture<'_, ()> {
            Box::pin(async {
                self.ticks.fetch_add(1, Ordering::SeqCst);
            })
        }

        fn ring_clear(&self) -> BoxedFuture<'_, ()> {
            Box::pin(async {
                self.clears.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    struct FakeStopper {
        active: AtomicBool,
        calls: AtomicUsize,
    }

    impl FakeStopper {
        fn new(active: bool) -> Self {
            Self {
                active: AtomicBool::new(active),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SpeechStopper for FakeStopper {
        fn stop_speech(&self) -> BoxedFuture<'_, bool> {
            Box::pin(async {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.active.swap(false, Ordering::SeqCst)
            })
        }
    }

    struct TestHarness {
        _dir: tempfile::TempDir,
        store: StateStore,
        clock: Arc<AtomicU64>,
        volume: Arc<FakeVolume>,
        notifier: Arc<FakeNotifier>,
        stopper: Arc<FakeStopper>,
        alerts: Arc<AlertEngine>,
        handler: DotCommandHandler,
    }

    fn make_harness(allowlist: &[&str], initial_epoch: u64) -> TestHarness {
        let dir = tempdir().unwrap();
        let store = StateStore::new(dir.path().join("muse"));
        let clock = Arc::new(AtomicU64::new(initial_epoch));
        let clock_ref = Arc::clone(&clock);
        let clock_fn: Arc<dyn Fn() -> SystemTime + Send + Sync> =
            Arc::new(move || UNIX_EPOCH + Duration::from_secs(clock_ref.load(Ordering::SeqCst)));
        let volume = Arc::new(FakeVolume::new(45));
        let notifier = Arc::new(FakeNotifier::default());
        let stopper = Arc::new(FakeStopper::new(true));
        let alerts = Arc::new(AlertEngine::load(
            store.clone(),
            Arc::clone(&notifier) as Arc<dyn AlertNotifier>,
            clock_fn,
        ));
        let allow: Vec<String> = allowlist.iter().map(|s| (*s).to_string()).collect();
        let handler = DotCommandHandler::new(
            &allow,
            Arc::clone(&volume) as Arc<dyn VolumeControl>,
            Arc::clone(&alerts),
            Arc::clone(&stopper) as Arc<dyn SpeechStopper>,
        );
        TestHarness {
            _dir: dir,
            store,
            clock,
            volume,
            notifier,
            stopper,
            alerts,
            handler,
        }
    }

    #[test]
    fn schema_and_guide_reflect_allowlist_only() {
        let full = default_allowlist();
        let schema = commands_v2_schema(&full);
        let obj = schema.as_object().unwrap();
        assert_eq!(obj.len(), ALL_COMMANDS.len());
        for cmd in ALL_COMMANDS {
            assert!(obj.contains_key(*cmd), "missing {cmd} in commands_v2");
        }

        let subset = vec![CMD_STOP.to_string(), "shell.exec".to_string()];
        let sub_schema = commands_v2_schema(&subset);
        let sub_obj = sub_schema.as_object().unwrap();
        assert_eq!(sub_obj.len(), 1);
        assert!(sub_obj.contains_key(CMD_STOP));
        assert!(!sub_obj.contains_key("shell.exec"));

        let guide = build_device_guide(&full);
        assert!(check_guide(&guide).is_ok());
        assert!(guide.contains("no screen"));
        assert!(guide.contains("Mute cannot be overridden"));
        assert!(guide.contains("dot.timer_start"));

        let empty_guide = build_device_guide(&[]);
        assert!(check_guide(&empty_guide).is_ok());
        assert!(empty_guide.contains("No device commands are enabled"));
    }

    #[tokio::test]
    async fn refuses_unknown_and_non_allowlisted_commands() {
        let h = make_harness(&[CMD_GET_VOLUME], SANE_NOW);

        // Allowed command succeeds.
        let ok = h
            .handler
            .run_command(CMD_GET_VOLUME.into(), json!({}), None)
            .await;
        assert_eq!(ok["ok"], json!(true));
        assert_eq!(ok["payload"]["volume"], json!(45));

        // Disabled built-in command and arbitrary commands are refused.
        for blocked in [
            CMD_SET_VOLUME,
            CMD_STOP,
            "shell.exec",
            "file.read",
            "system.run",
            "mic.open",
        ] {
            let res = h
                .handler
                .run_command(blocked.into(), json!({"volume": 80}), None)
                .await;
            assert_eq!(res["ok"], json!(false), "{blocked} must be refused");
            assert_eq!(res["error"], json!("command not allowed"));
        }
    }

    #[tokio::test]
    async fn volume_get_set_and_nura_fifo() {
        let h = make_harness(ALL_COMMANDS, SANE_NOW);

        let r = h
            .handler
            .run_command(CMD_SET_VOLUME.into(), json!({"volume": 7}), None)
            .await;
        assert_eq!(r, json!({"ok": true, "payload": {"volume": 7}}));
        assert_eq!(*h.volume.0.lock().unwrap(), 70);

        let g = h
            .handler
            .run_command(CMD_GET_VOLUME.into(), json!({}), None)
            .await;
        assert_eq!(g, json!({"ok": true, "payload": {"volume": 7}}));

        for bad in [
            json!({}),
            json!({"volume": -1}),
            json!({"volume": 11}),
            json!({"volume": 50}),
            json!({"volume": "loud"}),
            json!({"volume": 5.5}),
        ] {
            let err = h
                .handler
                .run_command(CMD_SET_VOLUME.into(), bad.clone(), None)
                .await;
            assert_eq!(err["ok"], json!(false), "must reject {bad}");
        }

        // Real POSIX FIFO test for NuraVolumeControl.
        let dir = tempdir().unwrap();
        let vol_file = dir.path().join("volume");
        let ctrl_fifo = dir.path().join("control");
        std::fs::write(&vol_file, "63\n").unwrap();
        let c_path = CString::new(ctrl_fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let nura = NuraVolumeControl::new(&vol_file, &ctrl_fifo);
        assert_eq!(nura.get_volume().unwrap(), 63);
        // Unread FIFO returns an error instead of blocking.
        assert!(nura.set_volume(50).is_err());

        let mut reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&ctrl_fifo)
            .unwrap();
        nura.set_volume(80).unwrap();
        let mut buf = [0u8; 32];
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"volume 80\n");
    }

    #[tokio::test(start_paused = true)]
    async fn timers_persist_across_reload_ring_and_silence_via_button_or_stop() {
        let h = make_harness(ALL_COMMANDS, SANE_NOW);

        let started = h
            .handler
            .run_command(
                CMD_TIMER_START.into(),
                json!({"duration_sec": 10, "label": "Pasta\n"}),
                None,
            )
            .await;
        assert_eq!(started["ok"], json!(true));
        let id = started["payload"]["id"].as_str().unwrap().to_string();
        assert_eq!(started["payload"]["label"], json!("Pasta"));
        assert_eq!(started["payload"]["fires_at_unix"], json!(SANE_NOW + 10));

        // Simulate a reboot: construct a brand-new AlertEngine from the same StateStore.
        let clock_ref = Arc::clone(&h.clock);
        let reloaded = Arc::new(AlertEngine::load(
            h.store.clone(),
            Arc::clone(&h.notifier) as Arc<dyn AlertNotifier>,
            Arc::new(move || UNIX_EPOCH + Duration::from_secs(clock_ref.load(Ordering::SeqCst))),
        ));
        let listed = reloaded.list_timers().await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(listed[0].label, "Pasta");

        // Advance clock past expiration and poll -> rings.
        h.clock.store(SANE_NOW + 10, Ordering::SeqCst);
        h.alerts.poll_once().await;
        assert_eq!(h.notifier.ticks.load(Ordering::SeqCst), 1);

        // Action button silences the ringing timer and removes it from persisted storage.
        assert_eq!(h.alerts.silence_ringing().await, 1);
        assert_eq!(h.notifier.clears.load(Ordering::SeqCst), 1);
        assert!(h.alerts.list_timers().await.is_empty());

        // Start another timer, let it ring, then stop both speech + ringing via `dot.stop`.
        let t2 = h
            .handler
            .run_command(CMD_TIMER_START.into(), json!({"duration_sec": 5}), None)
            .await;
        assert_eq!(t2["ok"], json!(true));
        h.clock.store(SANE_NOW + 20, Ordering::SeqCst);
        h.alerts.poll_once().await;

        let stop_res = h
            .handler
            .run_command(CMD_STOP.into(), json!({}), None)
            .await;
        assert_eq!(
            stop_res,
            json!({"ok": true, "payload": {"stopped_speech": true, "silenced_alerts": 1}})
        );
        assert_eq!(h.stopper.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn timer_cancel_supports_id_label_and_all() {
        let h = make_harness(ALL_COMMANDS, SANE_NOW);

        let t1 = h
            .handler
            .run_command(
                CMD_TIMER_START.into(),
                json!({"duration_sec": 60, "label": "Tea"}),
                None,
            )
            .await;
        let t2 = h
            .handler
            .run_command(
                CMD_TIMER_START.into(),
                json!({"duration_sec": 120, "label": "Oven"}),
                None,
            )
            .await;
        let id1 = t1["payload"]["id"].as_str().unwrap().to_string();
        assert_eq!(t2["ok"], json!(true));

        let by_id = h
            .handler
            .run_command(CMD_TIMER_CANCEL.into(), json!({"id": id1}), None)
            .await;
        assert_eq!(by_id["payload"]["cancelled"], json!(1));

        let by_label = h
            .handler
            .run_command(CMD_TIMER_CANCEL.into(), json!({"label": "oven"}), None)
            .await;
        assert_eq!(by_label["payload"]["cancelled"], json!(1));

        let missing = h
            .handler
            .run_command(CMD_TIMER_CANCEL.into(), json!({"id": "nope"}), None)
            .await;
        assert_eq!(missing["ok"], json!(false));

        let listed = h
            .handler
            .run_command(CMD_TIMER_LIST.into(), json!({}), None)
            .await;
        assert_eq!(listed["payload"]["timers"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn alarms_require_sane_clock_and_support_set_list_delete() {
        // 2010 clock -> alarm_set refused.
        let unsane = make_harness(ALL_COMMANDS, UNSANE_NOW);
        let refused = unsane
            .handler
            .run_command(
                CMD_ALARM_SET.into(),
                json!({"hour": 7, "minute": 30, "label": "Wake up"}),
                None,
            )
            .await;
        assert_eq!(refused["ok"], json!(false));
        assert!(
            refused["error"]
                .as_str()
                .unwrap()
                .contains("clock is not set")
        );

        // Sane clock -> both time_unix and local hour/minute work.
        let h = make_harness(ALL_COMMANDS, SANE_NOW);

        let a1 = h
            .handler
            .run_command(
                CMD_ALARM_SET.into(),
                json!({"time_unix": SANE_NOW + 3600, "label": "Meeting"}),
                None,
            )
            .await;
        assert_eq!(a1["ok"], json!(true));
        let id1 = a1["payload"]["id"].as_str().unwrap().to_string();

        let a2 = h
            .handler
            .run_command(
                CMD_ALARM_SET.into(),
                json!({"hour": 7, "minute": 30, "label": "Morning"}),
                None,
            )
            .await;
        assert_eq!(a2["ok"], json!(true));
        let fires2 = a2["payload"]["fires_at_unix"].as_u64().unwrap();
        assert!(fires2 > SANE_NOW && fires2 <= SANE_NOW + 25 * 3600);

        let list = h
            .handler
            .run_command(CMD_ALARM_LIST.into(), json!({}), None)
            .await;
        assert_eq!(list["payload"]["alarms"].as_array().unwrap().len(), 2);

        // Survives reload from StateStore.
        let reloaded = AlertEngine::load(
            h.store,
            h.notifier as Arc<dyn AlertNotifier>,
            Arc::new(|| UNIX_EPOCH + Duration::from_secs(SANE_NOW)),
        );
        assert_eq!(reloaded.list_alarms().await.len(), 2);

        let del1 = h
            .handler
            .run_command(CMD_ALARM_DELETE.into(), json!({"id": id1}), None)
            .await;
        assert_eq!(del1["payload"]["deleted"], json!(1));

        let del_all = h
            .handler
            .run_command(CMD_ALARM_DELETE.into(), json!({"all": true}), None)
            .await;
        assert_eq!(del_all["payload"]["deleted"], json!(1));
    }
}
