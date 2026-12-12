//! Muse voice backend (`backend = "muse"`): Q&A turns in Muse's own voice.
//!
//! Keeps a persistent [`MuseService`] link running in the background (reused across
//! calls with no handshake per question), captures each utterance via [`UtteranceVad`],
//! posts a WAV voice note with `output_modality: "voice"`, tracks the turn via
//! [`MuseTurn`] + [`ReplyReader`] + [`ReplayScope`], queues per-message MP3 fetches
//! from `/api/voice/tts-stream` as each reply message finishes, decodes MP3 with
//! `symphonia`, resamples to 16 kHz mono via a windowed-sinc filter, and streams paced
//! 20 ms frames to the satellite.

use std::collections::HashSet;
use std::f64::consts::PI;
use std::io::Cursor;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant as StdInstant, SystemTime};

use futures_util::StreamExt;
use serde_json::Value;
use symphonia::core::audio::SampleBuffer;
use symphonia::core::codecs::{CODEC_TYPE_NULL, DecoderOptions};
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::FormatOptions;
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;
use symphonia::core::probe::Hint;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::backends::modular::{PacedDownlink, UtteranceVad, VadState, wrap_pcm_as_wav};
use crate::backends::{BackendError, BackendEvent, BoxFuture, VoiceBackend};
use crate::config::{AppConfig, MuseChat, MuseMode};
use crate::muse::api::ApiClient;
use crate::muse::ask::{CLEANUP, ChatPort, EventStream, MAX_TTS_BYTES, Outgoing, REPLY_POLL};
use crate::muse::commands::{
    AlertEngine, AlertNotifier, DotCommandHandler, EARCON_ALARM, NuraVolumeControl, SpeechStopper,
    commands_v2_schema,
};
use crate::muse::link::{self, LinkError, LinkSession, MAX_VOICE_BYTES, Reply as LinkReply};
use crate::muse::service::{HttpAccount, LinkServe, MuseService, ServiceConfig, StopHandle};
use crate::muse::state::StateStore;
use crate::muse::turn::{MuseTurn, ReplayScope, ReplyReader, TurnOptions};
use crate::muse::voice_call::{
    AUDIBLE_RMS_THRESHOLD, PlaybackSync, RealtimeEvent, StreamingSincResampler, VOICE_SAMPLE_RATE,
    VoiceCallConfig, VoiceCallPort, run_realtime_call,
};
use crate::protocol::{SessionState, compute_pcm16_rms};
use crate::satellite::hardware::{MuteWatcher, RingController};

/// Earcon emitted when a Muse voice session starts listening.
pub const EARCON_WAKE: &str = "wake";
/// Earcon emitted if Muse is still working past `still_working_after_sec`.
pub const EARCON_STILL_WORKING: &str = "thinking";
/// Earcon emitted if `max_turn_sec` elapses with no answer ("check your phone").
pub const EARCON_TIMEOUT: &str = "timeout";
/// Earcon emitted on error or when Muse is unreachable.
pub const EARCON_ERROR: &str = "error";

/// How long each per-message MP3 TTS fetch may take before failing.
const TTS_FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Periodic refresh interval for `SessionState::Thinking` while `agent.status`
/// events arrive, keeping the bridge server's idle watchdog alive.
const THINKING_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Grace period to await a cancelled turn task so its drop guards run before returning.
const CANCEL_CLEANUP_TIMEOUT: Duration = Duration::from_millis(250);
/// Windowed-sinc half-width in input samples (32 taps total).
const SINC_HALF_TAPS: isize = 16;
/// Slight low-pass guard band when downsampling so the transition band clears Nyquist.
const SINC_CUTOFF_GUARD: f64 = 0.95;
/// Uplink blanking window after entering `Listening` so wake earcons,
/// `call.sock` DSP startup transients, and speaker reverb tails do not trigger VAD.
const VAD_BLANKING_AFTER_LISTEN: Duration = Duration::from_millis(750);
/// Minimum number of voiced (above-threshold) 20 ms frames required before a
/// captured turns-mode utterance is uploaded to Muse (~240 ms of speech).
const MIN_SPEECH_FRAMES: usize = 12;
/// Downstream speaker playback tail guard (satellite jitter prefill 100 ms +
/// PipeWire buffer margin + half-duplex settle 200 ms) so Muse's server VAD
/// does not self-interrupt on its own audio tail.
const REALTIME_PLAYBACK_TAIL_GUARD: Duration = Duration::from_millis(450);

// ---------------------------------------------------------------------------
// Audio decoding (symphonia MP3) and windowed-sinc resampling
// ---------------------------------------------------------------------------

/// Decoded audio returned by a TTS source before resampling to the satellite rate.
#[derive(Debug, Clone)]
pub(crate) enum TtsPayload {
    /// Raw MP3 bytes from `/api/voice/tts-stream`.
    Mp3(Vec<u8>),
    /// Already-decoded mono PCM16 samples + sample rate (used by unit tests).
    #[cfg(test)]
    Pcm { samples: Vec<i16>, sample_rate: u32 },
}

/// Decode an MP3 byte buffer into mono 16-bit signed PCM samples and its source
/// sample rate using pure-Rust `symphonia`.
pub fn decode_mp3_to_pcm_mono_s16le(mp3_bytes: Vec<u8>) -> Result<(Vec<i16>, u32), String> {
    if mp3_bytes.is_empty() {
        return Err("MP3 stream is empty".to_string());
    }

    let mss = MediaSourceStream::new(Box::new(Cursor::new(mp3_bytes)), Default::default());
    let mut hint = Hint::new();
    hint.with_extension("mp3");

    let probed = symphonia::default::get_probe()
        .format(
            &hint,
            mss,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )
        .map_err(|e| format!("MP3 probe failed: {e}"))?;

    let mut format = probed.format;
    let track = format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .ok_or_else(|| "MP3 stream has no decodable audio track".to_string())?;
    let track_id = track.id;
    let mut sample_rate = track.codec_params.sample_rate;

    let mut decoder = symphonia::default::get_codecs()
        .make(&track.codec_params, &DecoderOptions::default())
        .map_err(|e| format!("MP3 decoder init failed: {e}"))?;

    let mut mono_samples: Vec<i16> = Vec::new();
    let mut sample_buf: Option<SampleBuffer<i16>> = None;

    loop {
        let packet = match format.next_packet() {
            Ok(packet) => packet,
            Err(SymphoniaError::IoError(err))
                if err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(SymphoniaError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(err) => return Err(format!("MP3 read failed: {err}")),
        };

        if packet.track_id() != track_id {
            continue;
        }

        match decoder.decode(&packet) {
            Ok(decoded) => {
                let spec = *decoded.spec();
                sample_rate.get_or_insert(spec.rate);
                let channels = spec.channels.count().max(1);
                let frames = decoded.frames();
                if frames == 0 {
                    continue;
                }
                let needed = frames * channels;
                let buf = match &mut sample_buf {
                    Some(existing) if existing.capacity() >= needed => existing,
                    slot => slot.insert(SampleBuffer::<i16>::new(
                        decoded.capacity().max(frames) as u64,
                        spec,
                    )),
                };
                buf.copy_interleaved_ref(decoded);
                let interleaved = buf.samples();
                if channels == 1 {
                    mono_samples.extend_from_slice(interleaved);
                } else {
                    for frame in interleaved.chunks(channels) {
                        let sum: i64 = frame.iter().map(|&s| i64::from(s)).sum();
                        let avg = (sum / (frame.len() as i64))
                            .clamp(i64::from(i16::MIN), i64::from(i16::MAX))
                            as i16;
                        mono_samples.push(avg);
                    }
                }
            }
            Err(SymphoniaError::DecodeError(_)) => {
                // Skip isolated corrupt MP3 frames rather than aborting speech.
                continue;
            }
            Err(SymphoniaError::IoError(err))
                if err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(err) => return Err(format!("MP3 decode failed: {err}")),
        }
    }

    let rate = sample_rate.ok_or_else(|| "MP3 stream did not report a sample rate".to_string())?;
    Ok((mono_samples, rate))
}

#[inline]
fn sinc(x: f64) -> f64 {
    if x.abs() < 1e-12 {
        1.0
    } else {
        let px = PI * x;
        px.sin() / px
    }
}

#[inline]
fn blackman(u: f64) -> f64 {
    // Symmetric Blackman window for |u| <= 1.0 (u = 0 at window center).
    0.42 + 0.5 * (PI * u).cos() + 0.08 * (2.0 * PI * u).cos()
}

/// Resample mono 16-bit PCM using a Blackman-windowed sinc filter and encode as
/// little-endian s16le bytes.
///
/// Properly band-limits when downsampling (e.g. 44.1/48/24 kHz -> 16 kHz) to
/// prevent high-frequency aliasing.
pub fn resample_sinc_i16(samples: &[i16], src_rate: u32, dst_rate: u32) -> Vec<u8> {
    if samples.is_empty() {
        return Vec::new();
    }
    if src_rate == dst_rate || src_rate == 0 || dst_rate == 0 {
        let mut out = Vec::with_capacity(samples.len() * 2);
        for &s in samples {
            out.extend_from_slice(&s.to_le_bytes());
        }
        return out;
    }

    let step = (src_rate as f64) / (dst_rate as f64);
    let out_len = ((samples.len() as f64) / step).floor() as usize;
    if out_len == 0 {
        return Vec::new();
    }

    let cutoff = ((dst_rate as f64) / (src_rate as f64)).min(1.0) * SINC_CUTOFF_GUARD;
    let half = SINC_HALF_TAPS as f64;
    let max_idx = (samples.len() - 1) as isize;
    let mut out = Vec::with_capacity(out_len * 2);

    for i in 0..out_len {
        let pos = (i as f64) * step;
        let center = pos.floor() as isize;
        let start = (center - SINC_HALF_TAPS + 1).max(0);
        let end = (center + SINC_HALF_TAPS).min(max_idx);

        let mut acc = 0.0_f64;
        let mut weight_sum = 0.0_f64;

        for j in start..=end {
            let delta = pos - (j as f64);
            let u = delta / half;
            if u.abs() >= 1.0 {
                continue;
            }
            let w = sinc(delta * cutoff) * blackman(u);
            acc += (samples[j as usize] as f64) * w;
            weight_sum += w;
        }

        let val = if weight_sum.abs() > 1e-12 {
            acc / weight_sum
        } else {
            0.0
        };
        let clamped = val.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        out.extend_from_slice(&clamped.to_le_bytes());
    }

    out
}

async fn decode_and_resample(payload: TtsPayload, dst_rate: u32) -> Result<Vec<u8>, String> {
    tokio::task::spawn_blocking(move || match payload {
        TtsPayload::Mp3(bytes) => {
            let (samples, src_rate) = decode_mp3_to_pcm_mono_s16le(bytes)?;
            Ok(resample_sinc_i16(&samples, src_rate, dst_rate))
        }
        #[cfg(test)]
        TtsPayload::Pcm {
            samples,
            sample_rate,
        } => Ok(resample_sinc_i16(&samples, sample_rate, dst_rate)),
    })
    .await
    .map_err(|e| format!("audio decode task failed: {e}"))?
}

// ---------------------------------------------------------------------------
// Session abstraction (live LinkSession in production, scripted fake in tests)
// ---------------------------------------------------------------------------

type BoxedFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Everything a Q&A voice turn needs from an open Muse session.
pub(crate) trait MuseSessionPort: Send + Sync {
    fn subscribe<'a>(
        &'a self,
        session_id: Option<&'a str>,
    ) -> BoxedFuture<'a, Result<EventStream, LinkError>>;

    fn send<'a>(
        &'a self,
        outgoing: &'a Outgoing,
        session_id: Option<&'a str>,
    ) -> BoxedFuture<'a, Result<LinkReply, LinkError>>;

    fn fetch_tts_audio<'a>(
        &'a self,
        message_id: &'a str,
        timeout: Duration,
    ) -> BoxedFuture<'a, Result<TtsPayload, LinkError>>;
}

impl MuseSessionPort for LinkSession {
    fn subscribe<'a>(
        &'a self,
        session_id: Option<&'a str>,
    ) -> BoxedFuture<'a, Result<EventStream, LinkError>> {
        Box::pin(async move { ChatPort::subscribe(self, session_id).await })
    }

    fn send<'a>(
        &'a self,
        outgoing: &'a Outgoing,
        session_id: Option<&'a str>,
    ) -> BoxedFuture<'a, Result<LinkReply, LinkError>> {
        Box::pin(async move { ChatPort::send(self, outgoing, session_id).await })
    }

    fn fetch_tts_audio<'a>(
        &'a self,
        message_id: &'a str,
        timeout: Duration,
    ) -> BoxedFuture<'a, Result<TtsPayload, LinkError>> {
        Box::pin(async move {
            let read = async {
                let mut stream = self.stream_tts(message_id).await?;
                let mut audio = Vec::new();
                while let Some(chunk) = stream.next_chunk().await? {
                    if audio.len() + chunk.len() > MAX_TTS_BYTES {
                        break;
                    }
                    audio.extend_from_slice(&chunk);
                }
                Ok(TtsPayload::Mp3(audio))
            };
            tokio::time::timeout(timeout, read)
                .await
                .map_err(|_| LinkError::Timeout)?
        })
    }
}

/// Supplies the persistent Muse session, alerts, and target chat id to `MuseBackend`.
pub(crate) trait SessionRuntime: Send + Sync {
    fn start(
        &self,
        events: mpsc::Sender<BackendEvent>,
        speech_stopper: Arc<dyn SpeechStopper>,
    ) -> BoxedFuture<'_, Result<(), BackendError>>;
    fn current_session(&self) -> Option<Arc<dyn MuseSessionPort>>;
    fn current_voice_port(&self) -> Option<Arc<dyn VoiceCallPort>>;
    fn resolve_chat_id(&self) -> BoxedFuture<'_, Result<Option<String>, String>>;
    fn silence_alert(&self) -> BoxedFuture<'_, bool>;
    fn shutdown(&self) -> BoxedFuture<'_, ()>;
}

struct NuraAlertNotifier {
    events: mpsc::Sender<BackendEvent>,
    ring: RingController,
    mute_watcher: MuteWatcher,
}

impl AlertNotifier for NuraAlertNotifier {
    fn ring_tick(&self) -> BoxedFuture<'_, ()> {
        Box::pin(async {
            let _ = self
                .events
                .send(BackendEvent::Earcon(EARCON_ALARM.to_string()))
                .await;
            // Never overwrite Nura's hardware red mute LED while muted.
            if !self.mute_watcher.read_muted() {
                let _ = self.ring.set_state(SessionState::Speaking);
            }
        })
    }

    fn ring_clear(&self) -> BoxedFuture<'_, ()> {
        Box::pin(async {
            if !self.mute_watcher.read_muted() {
                let _ = self.ring.clear();
            }
        })
    }
}

struct LiveRuntimeInner {
    active_rx: Option<watch::Receiver<Option<LinkSession>>>,
    stop: Option<StopHandle>,
    task: Option<JoinHandle<()>>,
    alerts: Option<Arc<AlertEngine>>,
    alert_shutdown: Option<watch::Sender<bool>>,
    alert_task: Option<JoinHandle<()>>,
}

struct LiveMuseRuntime {
    config: AppConfig,
    dotenv_path: Option<PathBuf>,
    store: StateStore,
    inner: std::sync::Mutex<LiveRuntimeInner>,
}

impl LiveMuseRuntime {
    fn new(config: AppConfig, dotenv_path: Option<PathBuf>) -> Self {
        let store = StateStore::new(config.backends.muse.state_path());
        Self {
            config,
            dotenv_path,
            store,
            inner: std::sync::Mutex::new(LiveRuntimeInner {
                active_rx: None,
                stop: None,
                task: None,
                alerts: None,
                alert_shutdown: None,
                alert_task: None,
            }),
        }
    }
}

impl SessionRuntime for LiveMuseRuntime {
    fn start(
        &self,
        events: mpsc::Sender<BackendEvent>,
        speech_stopper: Arc<dyn SpeechStopper>,
    ) -> BoxedFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let muse_cfg = &self.config.backends.muse;
            let guide = muse_cfg.resolve_guide().map_err(BackendError::Runtime)?;

            let store = self.store.clone();
            let identity = tokio::task::spawn_blocking(move || store.identity())
                .await
                .map_err(|e| BackendError::Runtime(format!("Muse identity task failed: {e}")))?
                .map_err(|e| BackendError::Runtime(format!("Muse identity failed: {e}")))?;

            let notifier: Arc<dyn AlertNotifier> = Arc::new(NuraAlertNotifier {
                events,
                ring: RingController::new(&self.config.satellite.ring_control_fifo),
                mute_watcher: MuteWatcher::new(&self.config.satellite.mute_state_file),
            });
            let alert_store = self.store.clone();
            let alerts = Arc::new(
                tokio::task::spawn_blocking(move || {
                    AlertEngine::load(alert_store, notifier, Arc::new(SystemTime::now))
                })
                .await
                .map_err(|e| BackendError::Runtime(format!("Muse alert init failed: {e}")))?,
            );
            let (alert_tx, alert_rx) = watch::channel(false);
            let alert_task = alerts.spawn_scheduler(alert_rx);

            let handler = Arc::new(DotCommandHandler::new(
                &muse_cfg.commands,
                Arc::new(NuraVolumeControl::default()),
                Arc::clone(&alerts),
                speech_stopper,
            ));

            let api = ApiClient::new()
                .map_err(|e| BackendError::Runtime(format!("Muse API client init failed: {e}")))?;
            let account = HttpAccount::new(api);

            let mut svc_cfg = ServiceConfig::new(self.store.clone());
            svc_cfg.sdk_token = muse_cfg.resolve_sdk_token(self.dotenv_path.as_deref());
            svc_cfg.display_name = muse_cfg.display_name.clone();
            svc_cfg.model_id = muse_cfg.model_id.clone();
            svc_cfg.model_name = muse_cfg.model_name.clone();
            svc_cfg.guide = Some(guide);
            svc_cfg.commands = commands_v2_schema(&muse_cfg.commands);

            let mut serve = LinkServe::new(handler);
            if muse_cfg.mode == MuseMode::Realtime {
                serve = serve.with_app_id("hatch-web");
            }
            let service = MuseService::new(svc_cfg, identity, account, serve)
                .map_err(|e| BackendError::Runtime(format!("Muse service config invalid: {e}")))?;
            let active_rx = service.active_session();
            let stop = service.stop_handle();

            let task = tokio::spawn(async move {
                match service.run().await {
                    Ok(outcome) => info!(%outcome, "Muse link service exited"),
                    Err(err) => warn!(error = %err, "Muse link service failed"),
                }
            });

            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(prev_stop) = guard.stop.replace(stop) {
                prev_stop.stop();
            }
            if let Some(prev_task) = guard.task.replace(task) {
                prev_task.abort();
            }
            if let Some(prev_alert_tx) = guard.alert_shutdown.replace(alert_tx) {
                let _ = prev_alert_tx.send(true);
            }
            if let Some(prev_alert_task) = guard.alert_task.replace(alert_task) {
                prev_alert_task.abort();
            }
            guard.alerts = Some(alerts);
            guard.active_rx = Some(active_rx);
            Ok(())
        })
    }

    fn current_session(&self) -> Option<Arc<dyn MuseSessionPort>> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let session = guard.active_rx.as_ref()?.borrow().clone()?;
        Some(Arc::new(session))
    }

    fn current_voice_port(&self) -> Option<Arc<dyn VoiceCallPort>> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let session = guard.active_rx.as_ref()?.borrow().clone()?;
        Some(Arc::new(session))
    }

    fn resolve_chat_id(&self) -> BoxedFuture<'_, Result<Option<String>, String>> {
        Box::pin(async move {
            match self.config.backends.muse.chat {
                MuseChat::Main => Ok(None),
                MuseChat::Dedicated => {
                    let store = self.store.clone();
                    let dot = tokio::task::spawn_blocking(move || store.dot_state())
                        .await
                        .map_err(|e| format!("failed to read dot.json: {e}"))?
                        .map_err(|e| format!("failed to read dot.json: {e}"))?;
                    Ok(Some(dot.chat_id))
                }
            }
        })
    }

    fn silence_alert(&self) -> BoxedFuture<'_, bool> {
        Box::pin(async move {
            let alerts = {
                let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                guard.alerts.clone()
            };
            match alerts {
                Some(engine) => engine.silence_ringing().await > 0,
                None => false,
            }
        })
    }

    fn shutdown(&self) -> BoxedFuture<'_, ()> {
        Box::pin(async move {
            let (stop, task, alert_tx, alert_task) = {
                let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                guard.active_rx = None;
                guard.alerts = None;
                (
                    guard.stop.take(),
                    guard.task.take(),
                    guard.alert_shutdown.take(),
                    guard.alert_task.take(),
                )
            };
            if let Some(tx) = alert_tx {
                let _ = tx.send(true);
            }
            if let Some(t) = alert_task {
                let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
            }
            if let Some(stop) = stop {
                stop.stop();
            }
            if let Some(task) = task
                && tokio::time::timeout(Duration::from_secs(2), task)
                    .await
                    .is_err()
            {
                warn!("Timed out waiting for Muse link service shutdown");
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Turn helpers (adapted from src/muse/ask.rs with per-message streaming TTS)
// ---------------------------------------------------------------------------

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<JoinHandle<T>> {
        self.0.take()
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Ensures [`MuseTurn::retire`] runs even when a turn is cancelled mid-flight.
struct RetireOnDrop {
    reader: ReplyReader,
}

impl RetireOnDrop {
    fn new(reader: ReplyReader) -> Self {
        Self { reader }
    }
}

impl Drop for RetireOnDrop {
    fn drop(&mut self) {
        self.reader.turn().retire();
    }
}

struct TurnClock {
    std: StdInstant,
    tokio: Instant,
}

impl TurnClock {
    fn new() -> Self {
        Self {
            std: StdInstant::now(),
            tokio: Instant::now(),
        }
    }

    fn now(&self) -> StdInstant {
        self.std + Instant::now().saturating_duration_since(self.tokio)
    }
}

enum Feed {
    Item(Result<Value, LinkError>),
    End,
}

struct Follower {
    rx: mpsc::Receiver<Feed>,
    task: AbortOnDrop<()>,
}

impl Follower {
    fn spawn(mut stream: EventStream) -> Self {
        let (tx, rx) = mpsc::channel(256);
        let task = tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                let failed = item.is_err();
                if tx.send(Feed::Item(item)).await.is_err() || failed {
                    return;
                }
            }
            let _ = tx.send(Feed::End).await;
        });
        Self {
            rx,
            task: AbortOnDrop::new(task),
        }
    }

    async fn finish(mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
            let _ = tokio::time::timeout(CLEANUP, handle).await;
        }
    }
}

struct Following {
    follower: Option<Follower>,
    problem: Option<String>,
}

impl Following {
    fn open(stream: EventStream) -> Self {
        Self {
            follower: Some(Follower::spawn(stream)),
            problem: None,
        }
    }

    fn closed(problem: String) -> Self {
        Self {
            follower: None,
            problem: Some(problem),
        }
    }

    fn done(&self) -> bool {
        self.follower.is_none()
    }

    async fn next(&mut self, reader: &mut ReplyReader, clock: &TurnClock) -> bool {
        let Some(follower) = self.follower.as_mut() else {
            std::future::pending::<()>().await;
            return false;
        };
        let (changed, end) = match follower.rx.recv().await {
            Some(Feed::Item(Ok(event))) => match reader.take(&event, clock.now()) {
                Ok(routed) => (routed, None),
                Err(e) => (false, Some(e.to_string())),
            },
            Some(Feed::Item(Err(e))) => (false, Some(problem_text(&e))),
            Some(Feed::End) | None => (false, Some("Muse closed the reply stream".to_string())),
        };
        if let Some(problem) = end {
            self.problem = Some(problem);
            if let Some(f) = self.follower.take() {
                f.finish().await;
            }
        }
        changed
    }

    async fn finish(&mut self) {
        if let Some(f) = self.follower.take() {
            f.finish().await;
        }
    }
}

fn problem_text(err: &LinkError) -> String {
    match err {
        LinkError::Http { status, .. } => format!("HTTP {status}"),
        LinkError::ChatEventTooLarge => err.to_string(),
        LinkError::NotConnected => "Muse disconnected".to_string(),
        _ => "the reply stream failed".to_string(),
    }
}

fn enqueue_finished_replies(
    turn: &MuseTurn,
    enqueued: &mut HashSet<String>,
    tts_tx: &mpsc::UnboundedSender<String>,
) {
    for reply in turn.replies() {
        if reply.done && !reply.text.trim().is_empty() && enqueued.insert(reply.message_id.clone())
        {
            let _ = tts_tx.send(reply.message_id.clone());
        }
    }
}

enum TurnOutcome {
    /// Normal completion (may have spoken 0 or more messages); ready for follow-up.
    Completed,
    /// `max_turn_sec` elapsed before Muse produced any reply.
    TimedOutNoAnswer,
    /// A step failed visibly.
    Failed {
        step: &'static str,
        code: &'static str,
        detail: String,
    },
}

// ---------------------------------------------------------------------------
// MuseBackend
// ---------------------------------------------------------------------------

struct MuseState {
    events: Option<mpsc::Sender<BackendEvent>>,
    call_active: bool,
    call_gen: u64,
    muted: bool,
    busy: bool,
    speech_seen: bool,
    voiced_frames: usize,
    in_follow_up: bool,
    ignore_uplink_until: Option<Instant>,
    vad: UtteranceVad,
    replay_scope: ReplayScope,
    turn_task: Option<JoinHandle<()>>,
    listen_timer: Option<JoinHandle<()>>,
    realtime_uplink: Option<mpsc::Sender<Vec<u8>>>,
    realtime_stop: Option<watch::Sender<bool>>,
    uplink_resampler: StreamingSincResampler,
}

/// Muse Q&A voice backend implementing [`VoiceBackend`].
pub struct MuseBackend {
    config: AppConfig,
    runtime: Arc<dyn SessionRuntime>,
    state: Arc<Mutex<MuseState>>,
    vad_blanking: Duration,
    min_speech_frames: usize,
}

impl MuseBackend {
    pub fn new(config: AppConfig, dotenv_path: Option<PathBuf>) -> Self {
        let runtime = Arc::new(LiveMuseRuntime::new(config.clone(), dotenv_path));
        let mut backend = Self::with_runtime(config, runtime);
        backend.vad_blanking = VAD_BLANKING_AFTER_LISTEN;
        backend.min_speech_frames = MIN_SPEECH_FRAMES;
        backend
    }

    pub(crate) fn with_runtime(config: AppConfig, runtime: Arc<dyn SessionRuntime>) -> Self {
        let m = &config.backends.muse;
        let sample_rate = config.pipewire.sample_rate;
        let vad = UtteranceVad::new(
            m.vad_rms_threshold,
            m.vad_silence_ms,
            m.max_utterance_sec,
            sample_rate,
            config.pipewire.channels,
        );
        Self {
            config,
            runtime,
            state: Arc::new(Mutex::new(MuseState {
                events: None,
                call_active: false,
                call_gen: 0,
                muted: false,
                busy: false,
                speech_seen: false,
                voiced_frames: 0,
                in_follow_up: false,
                ignore_uplink_until: None,
                vad,
                replay_scope: ReplayScope::default(),
                turn_task: None,
                listen_timer: None,
                realtime_uplink: None,
                realtime_stop: None,
                uplink_resampler: StreamingSincResampler::new(sample_rate, VOICE_SAMPLE_RATE),
            })),
            vad_blanking: Duration::ZERO,
            min_speech_frames: 0,
        }
    }

    fn spawn_listen_timeout(
        state: Arc<Mutex<MuseState>>,
        events: Option<mpsc::Sender<BackendEvent>>,
        call_gen: u64,
        timeout: Duration,
        reason: &'static str,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let should_end = {
                let mut guard = state.lock().await;
                if guard.call_gen == call_gen
                    && guard.call_active
                    && !guard.busy
                    && !guard.speech_seen
                {
                    guard.call_active = false;
                    guard.vad.reset();
                    guard.listen_timer = None;
                    true
                } else {
                    false
                }
            };
            if should_end {
                info!(reason, "Muse listening window timed out; ending session");
                if let Some(tx) = events {
                    let _ = tx
                        .send(BackendEvent::State {
                            state: SessionState::Idle,
                            reason: Some(reason.to_string()),
                        })
                        .await;
                }
            }
        })
    }

    async fn emit_failure(
        events: Option<&mpsc::Sender<BackendEvent>>,
        step: &'static str,
        code: &'static str,
        detail: &str,
    ) {
        warn!(step, code, error = %detail, "Muse voice turn failed");
        if let Some(tx) = events {
            let _ = tx
                .send(BackendEvent::Error {
                    code: code.to_string(),
                    message: format!("{step}: {detail}"),
                })
                .await;
            let _ = tx
                .send(BackendEvent::Earcon(EARCON_ERROR.to_string()))
                .await;
            let _ = tx
                .send(BackendEvent::State {
                    state: SessionState::Error,
                    reason: Some(step.to_string()),
                })
                .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_turn(
        config: AppConfig,
        runtime: Arc<dyn SessionRuntime>,
        state: Arc<Mutex<MuseState>>,
        call_gen: u64,
        vad_blanking: Duration,
        utterance_pcm: Vec<u8>,
        replay_scope: ReplayScope,
        events: Option<mpsc::Sender<BackendEvent>>,
    ) {
        let outcome = Self::execute_turn(
            &config,
            &runtime,
            &utterance_pcm,
            replay_scope,
            events.as_ref(),
        )
        .await;

        match outcome {
            TurnOutcome::Completed => {
                let follow_up_sec = config.backends.muse.follow_up_sec;
                let mut guard = state.lock().await;
                if guard.call_gen != call_gen || !guard.call_active {
                    return;
                }
                guard.busy = false;
                guard.vad.reset();
                guard.speech_seen = false;
                guard.voiced_frames = 0;
                guard.in_follow_up = true;
                guard.ignore_uplink_until = if vad_blanking.is_zero() {
                    None
                } else {
                    Some(Instant::now() + vad_blanking)
                };
                if let Some(prev) = guard.listen_timer.take() {
                    prev.abort();
                }

                if follow_up_sec <= 0.0 {
                    guard.call_active = false;
                    drop(guard);
                    if let Some(tx) = &events {
                        let _ = tx
                            .send(BackendEvent::State {
                                state: SessionState::Idle,
                                reason: Some("turn_complete".to_string()),
                            })
                            .await;
                    }
                } else {
                    guard.listen_timer = Some(Self::spawn_listen_timeout(
                        Arc::clone(&state),
                        events.clone(),
                        call_gen,
                        Duration::from_secs_f64(follow_up_sec),
                        "follow_up_timeout",
                    ));
                    drop(guard);
                    if let Some(tx) = &events {
                        let _ = tx
                            .send(BackendEvent::State {
                                state: SessionState::Listening,
                                reason: None,
                            })
                            .await;
                    }
                }
            }
            TurnOutcome::TimedOutNoAnswer => {
                {
                    let mut guard = state.lock().await;
                    if guard.call_gen != call_gen {
                        return;
                    }
                    guard.call_active = false;
                    guard.busy = false;
                    guard.speech_seen = false;
                    guard.vad.reset();
                    if let Some(prev) = guard.listen_timer.take() {
                        prev.abort();
                    }
                }
                warn!(
                    step = "wait_reply",
                    max_turn_sec = config.backends.muse.max_turn_sec,
                    "Muse did not answer before max_turn_sec; check your phone"
                );
                if let Some(tx) = &events {
                    let _ = tx
                        .send(BackendEvent::Earcon(EARCON_TIMEOUT.to_string()))
                        .await;
                    let _ = tx
                        .send(BackendEvent::State {
                            state: SessionState::Idle,
                            reason: Some("turn_timeout".to_string()),
                        })
                        .await;
                }
            }
            TurnOutcome::Failed { step, code, detail } => {
                {
                    let mut guard = state.lock().await;
                    if guard.call_gen != call_gen {
                        return;
                    }
                    guard.call_active = false;
                    guard.busy = false;
                    guard.speech_seen = false;
                    guard.vad.reset();
                    if let Some(prev) = guard.listen_timer.take() {
                        prev.abort();
                    }
                }
                Self::emit_failure(events.as_ref(), step, code, &detail).await;
            }
        }
    }

    async fn execute_turn(
        config: &AppConfig,
        runtime: &Arc<dyn SessionRuntime>,
        utterance_pcm: &[u8],
        replay_scope: ReplayScope,
        events: Option<&mpsc::Sender<BackendEvent>>,
    ) -> TurnOutcome {
        let muse_cfg = &config.backends.muse;

        // 1. Immediately enter Thinking so the ring and watchdog reflect active work.
        if let Some(tx) = events {
            let _ = tx
                .send(BackendEvent::State {
                    state: SessionState::Thinking,
                    reason: None,
                })
                .await;
        }

        let turn_start = Instant::now();
        let deadline = turn_start + Duration::from_secs_f64(muse_cfg.max_turn_sec);
        let still_working_at = (muse_cfg.still_working_after_sec > 0.0)
            .then(|| turn_start + Duration::from_secs_f64(muse_cfg.still_working_after_sec));

        // 2. Encode WAV voice note and check the 2 MiB ceiling.
        let wav = wrap_pcm_as_wav(
            utterance_pcm,
            config.pipewire.sample_rate,
            config.pipewire.channels,
        );
        if wav.is_empty() || wav.len() > MAX_VOICE_BYTES {
            return TurnOutcome::Failed {
                step: "encode_wav",
                code: "voice_size",
                detail: format!(
                    "encoded WAV is {} bytes (limit is {MAX_VOICE_BYTES})",
                    wav.len()
                ),
            };
        }

        // 3. Reuse the open persistent Muse session and resolve the chat id.
        let Some(port) = runtime.current_session() else {
            return TurnOutcome::Failed {
                step: "connect",
                code: "muse_unreachable",
                detail: "Muse link is not registered".to_string(),
            };
        };

        let session_id = match runtime.resolve_chat_id().await {
            Ok(id) => id,
            Err(err) => {
                return TurnOutcome::Failed {
                    step: "chat_state",
                    code: "state_error",
                    detail: err,
                };
            }
        };
        let owns_chat = matches!(muse_cfg.chat, MuseChat::Dedicated) && session_id.is_some();

        let outgoing = Outgoing::Voice {
            wav,
            message: String::new(),
            modality: Some("voice".to_string()),
            device: muse_cfg.spoken_hint().map(str::to_string),
        };

        let clock = TurnClock::new();
        let options = if owns_chat {
            TurnOptions {
                owns_chat: true,
                replay_scope: Some(replay_scope),
                ..TurnOptions::default()
            }
        } else {
            TurnOptions::default()
        };
        let mut guard_reader = RetireOnDrop::new(ReplyReader::new(MuseTurn::new(
            session_id.clone(),
            options,
            clock.now(),
        )));

        // 4. Open chat subscription before sending so no reply event is missed.
        let mut fresh = false;
        let mut stream =
            match tokio::time::timeout_at(deadline, port.subscribe(session_id.as_deref())).await {
                Ok(Ok(ev_stream)) => Following::open(ev_stream),
                Ok(Err(LinkError::Http { status: 404, .. })) if session_id.is_some() => {
                    fresh = true;
                    Following::closed(String::new())
                }
                Ok(Err(e)) => {
                    return TurnOutcome::Failed {
                        step: "subscribe",
                        code: "muse_subscribe_failed",
                        detail: problem_text(&e),
                    };
                }
                Err(_) => return TurnOutcome::TimedOutNoAnswer,
            };

        let mut still_working_sent = false;
        let mut last_thinking_ping = turn_start;

        // 5. Post the WAV voice note while holding any early chat events.
        let sent = {
            let sending = port.send(&outgoing, session_id.as_deref());
            tokio::pin!(sending);
            loop {
                let sw_sleep = async {
                    match still_working_at {
                        Some(at) if !still_working_sent => tokio::time::sleep_until(at).await,
                        _ => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    res = &mut sending => break Ok(res),
                    _ = tokio::time::sleep_until(deadline) => break Err(()),
                    _ = sw_sleep => {
                        still_working_sent = true;
                        if let Some(tx) = events {
                            let _ = tx
                                .send(BackendEvent::Earcon(EARCON_STILL_WORKING.to_string()))
                                .await;
                        }
                    }
                    _ = stream.next(&mut guard_reader.reader, &clock) => {}
                }
            }
        };

        let reply = match sent {
            Err(()) => {
                stream.finish().await;
                return TurnOutcome::TimedOutNoAnswer;
            }
            Ok(Ok(reply)) if reply.ok => reply,
            Ok(Ok(reply)) => {
                stream.finish().await;
                let detail = link::acknowledgement(&reply)
                    .err()
                    .map_or_else(|| "Muse rejected the voice note".into(), |e| e.to_string());
                return TurnOutcome::Failed {
                    step: "send_voice",
                    code: "muse_rejected",
                    detail,
                };
            }
            Ok(Err(e)) => {
                stream.finish().await;
                return TurnOutcome::Failed {
                    step: "send_voice",
                    code: "muse_send_failed",
                    detail: e.to_string(),
                };
            }
        };

        let ack = match link::acknowledgement(&reply) {
            Ok(map) => Value::Object(map.clone()),
            Err(e) => {
                stream.finish().await;
                return TurnOutcome::Failed {
                    step: "acknowledge",
                    code: "muse_bad_ack",
                    detail: e.to_string(),
                };
            }
        };
        if let Err(e) = guard_reader.reader.acknowledge(&ack, fresh, clock.now()) {
            stream.finish().await;
            return TurnOutcome::Failed {
                step: "acknowledge",
                code: "muse_bad_ack",
                detail: e.to_string(),
            };
        }

        // 6. If this message created a new side chat, subscribe now.
        if fresh {
            stream = match tokio::time::timeout_at(deadline, port.subscribe(session_id.as_deref()))
                .await
            {
                Ok(Ok(ev_stream)) => Following::open(ev_stream),
                Ok(Err(e)) => {
                    return TurnOutcome::Failed {
                        step: "subscribe_fresh",
                        code: "muse_subscribe_failed",
                        detail: problem_text(&e),
                    };
                }
                Err(_) => return TurnOutcome::TimedOutNoAnswer,
            };
        }

        // 7. Spawn the per-message TTS worker so speech begins as soon as the
        //    first reply message finishes.
        let (tts_tx, mut tts_rx) = mpsc::unbounded_channel::<String>();
        let speaking_started = Arc::new(AtomicBool::new(false));
        let tts_speaking = Arc::clone(&speaking_started);
        let tts_port = Arc::clone(&port);
        let tts_events = events.cloned();
        let dst_rate = config.pipewire.sample_rate;
        let frame_bytes = config.pipewire.frame_bytes();
        let frame_interval = Duration::from_millis(u64::from(config.pipewire.frame_ms));

        let mut tts_worker = AbortOnDrop::new(tokio::spawn(async move {
            let mut paced = PacedDownlink::new(frame_bytes, frame_interval);
            let mut any_audio = false;

            while let Some(message_id) = tts_rx.recv().await {
                let payload = tts_port
                    .fetch_tts_audio(&message_id, TTS_FETCH_TIMEOUT)
                    .await
                    .map_err(|e| ("tts_fetch", "muse_tts_failed", e.to_string()))?;

                let pcm = decode_and_resample(payload, dst_rate)
                    .await
                    .map_err(|e| ("tts_decode", "audio_decode_failed", e))?;

                if pcm.is_empty() {
                    debug!("Muse TTS returned empty audio for reply message; skipping");
                    continue;
                }

                if !tts_speaking.swap(true, Ordering::AcqRel)
                    && let Some(tx) = &tts_events
                {
                    let _ = tx
                        .send(BackendEvent::State {
                            state: SessionState::Speaking,
                            reason: None,
                        })
                        .await;
                }
                any_audio = true;

                if !paced.push(tts_events.as_ref(), &pcm).await {
                    return Ok::<(), (&'static str, &'static str, String)>(());
                }
            }

            if any_audio {
                paced.flush(tts_events.as_ref()).await;
            }
            Ok::<(), (&'static str, &'static str, String)>(())
        }));

        // 8. Drive the reply event stream, queueing finished reply messages for TTS.
        let mut enqueued = HashSet::<String>::new();
        enqueue_finished_replies(guard_reader.reader.turn(), &mut enqueued, &tts_tx);
        let mut last_turn_activity = guard_reader.reader.turn().last_activity();
        let mut stream_failure: Option<String> = None;
        let mut timed_out = false;

        loop {
            let now = clock.now();
            let turn = guard_reader.reader.turn();
            let text = guard_reader.reader.reply_text();
            enqueue_finished_replies(turn, &mut enqueued, &tts_tx);

            if turn.settled(now) || (!text.is_empty() && turn.complete(now)) {
                break;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if stream.done() {
                if enqueued.is_empty() {
                    stream_failure = Some(
                        stream
                            .problem
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "Muse closed the reply stream".to_string()),
                    );
                }
                break;
            }
            if remaining.is_zero() {
                if enqueued.is_empty() {
                    timed_out = true;
                }
                break;
            }

            let sw_sleep = async {
                match still_working_at {
                    Some(at)
                        if !still_working_sent && !speaking_started.load(Ordering::Acquire) =>
                    {
                        tokio::time::sleep_until(at).await
                    }
                    _ => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = sw_sleep => {
                    if !speaking_started.load(Ordering::Acquire) {
                        still_working_sent = true;
                        if let Some(tx) = events {
                            let _ = tx
                                .send(BackendEvent::Earcon(EARCON_STILL_WORKING.to_string()))
                                .await;
                        }
                    }
                }
                routed = stream.next(&mut guard_reader.reader, &clock) => {
                    if routed {
                        let cur_activity = guard_reader.reader.turn().last_activity();
                        if cur_activity > last_turn_activity {
                            last_turn_activity = cur_activity;
                            if !speaking_started.load(Ordering::Acquire)
                                && last_thinking_ping.elapsed() >= THINKING_KEEPALIVE_INTERVAL
                            {
                                last_thinking_ping = Instant::now();
                                if let Some(tx) = events {
                                    let _ = tx
                                        .send(BackendEvent::State {
                                            state: SessionState::Thinking,
                                            reason: None,
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(remaining.min(REPLY_POLL)) => {}
            }
        }

        // Final sweep in case a reply finished right as we exited the loop.
        enqueue_finished_replies(guard_reader.reader.turn(), &mut enqueued, &tts_tx);
        drop(tts_tx);
        stream.finish().await;

        if timed_out {
            drop(tts_worker);
            return TurnOutcome::TimedOutNoAnswer;
        }
        if let Some(detail) = stream_failure {
            drop(tts_worker);
            return TurnOutcome::Failed {
                step: "reply_stream",
                code: "muse_stream_failed",
                detail,
            };
        }

        // 9. Wait for queued TTS playback to finish.
        if let Some(handle) = tts_worker.take() {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err((step, code, detail))) => {
                    return TurnOutcome::Failed { step, code, detail };
                }
                Err(err) => {
                    return TurnOutcome::Failed {
                        step: "tts_playback",
                        code: "tts_task_failed",
                        detail: err.to_string(),
                    };
                }
            }
        }

        if enqueued.is_empty() {
            info!("Muse finished turn with no spoken reply");
        }
        TurnOutcome::Completed
    }
}

struct MuseSpeechStopper {
    state: Arc<Mutex<MuseState>>,
}

impl SpeechStopper for MuseSpeechStopper {
    fn stop_speech(&self) -> BoxedFuture<'_, bool> {
        Box::pin(async move {
            let (was_active, events, turn_task, rt_stop) = {
                let mut guard = self.state.lock().await;
                let was_active = guard.call_active || guard.busy || guard.turn_task.is_some();
                if !was_active {
                    return false;
                }
                guard.call_gen = guard.call_gen.wrapping_add(1);
                let turn_task = guard.turn_task.take();
                let rt_stop = guard.realtime_stop.take();
                guard.realtime_uplink = None;
                if let Some(timer) = guard.listen_timer.take() {
                    timer.abort();
                }
                guard.call_active = false;
                guard.busy = false;
                guard.speech_seen = false;
                guard.vad.reset();
                (true, guard.events.clone(), turn_task, rt_stop)
            };

            if let Some(stop) = rt_stop {
                let _ = stop.send(true);
            }
            if let Some(task) = turn_task
                && tokio::time::timeout(Duration::from_secs(2), task)
                    .await
                    .is_err()
            {
                debug!("Timed out waiting for stopped Muse turn task");
            }
            if let Some(tx) = events {
                let _ = tx
                    .send(BackendEvent::State {
                        state: SessionState::Idle,
                        reason: Some("dot.stop".to_string()),
                    })
                    .await;
            }
            was_active
        })
    }
}

impl MuseBackend {
    #[allow(clippy::too_many_arguments)]
    async fn run_realtime_session(
        config: AppConfig,
        runtime: Arc<dyn SessionRuntime>,
        state: Arc<Mutex<MuseState>>,
        call_gen: u64,
        port: Arc<dyn VoiceCallPort>,
        uplink_rx: mpsc::Receiver<Vec<u8>>,
        stop_rx: watch::Receiver<bool>,
        events: Option<mpsc::Sender<BackendEvent>>,
    ) {
        let m = &config.backends.muse;
        let thread_id = match m.chat {
            MuseChat::Main => None,
            MuseChat::Dedicated => runtime.resolve_chat_id().await.ok().flatten(),
        };
        info!(
            has_thread_id = thread_id.is_some(),
            half_duplex = m.realtime_half_duplex,
            "Starting Muse realtime voice call"
        );
        let playback_sync = Arc::new(PlaybackSync::new());
        let vc_cfg = VoiceCallConfig {
            thread_id,
            half_duplex: m.realtime_half_duplex,
            idle_timeout: Duration::from_secs_f64(m.realtime_idle_timeout_sec),
            overall_timeout: Duration::from_secs_f64(m.realtime_overall_timeout_sec),
            playback_sync: Some(Arc::clone(&playback_sync)),
            ..VoiceCallConfig::default()
        };

        let (rt_ev_tx, mut rt_ev_rx) = mpsc::channel::<RealtimeEvent>(128);
        let frame_bytes = config.pipewire.frame_bytes().max(2);
        let dst_rate = config.pipewire.sample_rate;
        let ev_tx = events.clone();
        let consumer_sync = Arc::clone(&playback_sync);

        let mut consumer = AbortOnDrop::new(tokio::spawn(async move {
            let mut pending = Vec::<u8>::new();
            let mut resampler = StreamingSincResampler::new(VOICE_SAMPLE_RATE, dst_rate);
            let mut speaking = false;
            let mut seen_flush = consumer_sync.flush_gen();

            async fn send_frames(
                pending: &mut Vec<u8>,
                pcm: &[u8],
                frame_bytes: usize,
                ev_tx: Option<&mpsc::Sender<BackendEvent>>,
                sync: &PlaybackSync,
                seen_flush: u64,
            ) -> bool {
                pending.extend_from_slice(pcm);
                while pending.len() >= frame_bytes {
                    if sync.flush_gen() != seen_flush {
                        pending.clear();
                        return true;
                    }
                    let frame: Vec<u8> = pending.drain(..frame_bytes).collect();
                    if compute_pcm16_rms(&frame) >= AUDIBLE_RMS_THRESHOLD {
                        sync.note_paced_audible(REALTIME_PLAYBACK_TAIL_GUARD);
                    }
                    if let Some(tx) = ev_tx
                        && tx.send(BackendEvent::DownlinkPcm(frame)).await.is_err()
                    {
                        return false;
                    }
                }
                true
            }

            async fn flush_frames(
                pending: &mut Vec<u8>,
                frame_bytes: usize,
                ev_tx: Option<&mpsc::Sender<BackendEvent>>,
            ) {
                if pending.is_empty() {
                    return;
                }
                let mut frame = std::mem::take(pending);
                frame.resize(frame_bytes, 0);
                if let Some(tx) = ev_tx {
                    let _ = tx.send(BackendEvent::DownlinkPcm(frame)).await;
                }
            }

            while let Some(ev) = rt_ev_rx.recv().await {
                let current_flush = consumer_sync.flush_gen();
                if current_flush != seen_flush && !matches!(ev, RealtimeEvent::PlaybackFlushed) {
                    if matches!(ev, RealtimeEvent::Audio24k(_)) {
                        // Drop stale audio queued before an out-of-band barge-in flush.
                        continue;
                    }
                    seen_flush = current_flush;
                    resampler.reset();
                    pending.clear();
                }
                match ev {
                    RealtimeEvent::Ready { .. } => {
                        speaking = false;
                        resampler.reset();
                        pending.clear();
                        consumer_sync.clear_playback();
                        if let Some(tx) = &ev_tx {
                            let _ = tx
                                .send(BackendEvent::State {
                                    state: SessionState::Listening,
                                    reason: None,
                                })
                                .await;
                        }
                    }
                    RealtimeEvent::Working(true) => {
                        if !speaking && let Some(tx) = &ev_tx {
                            let _ = tx
                                .send(BackendEvent::State {
                                    state: SessionState::Thinking,
                                    reason: None,
                                })
                                .await;
                        }
                    }
                    RealtimeEvent::Working(false) => {
                        if speaking {
                            let tail = resampler.flush();
                            if !tail.is_empty() {
                                let _ = send_frames(
                                    &mut pending,
                                    &tail,
                                    frame_bytes,
                                    ev_tx.as_ref(),
                                    &consumer_sync,
                                    seen_flush,
                                )
                                .await;
                            }
                            flush_frames(&mut pending, frame_bytes, ev_tx.as_ref()).await;
                            speaking = false;
                        }
                        if let Some(tx) = &ev_tx {
                            let _ = tx
                                .send(BackendEvent::State {
                                    state: SessionState::Listening,
                                    reason: None,
                                })
                                .await;
                        }
                    }
                    RealtimeEvent::Audio24k(pcm_24k) => {
                        let pcm_16k = resampler.push(&pcm_24k);
                        if pcm_16k.is_empty() {
                            continue;
                        }
                        if !speaking {
                            speaking = true;
                            if let Some(tx) = &ev_tx {
                                let _ = tx
                                    .send(BackendEvent::State {
                                        state: SessionState::Speaking,
                                        reason: None,
                                    })
                                    .await;
                            }
                        }
                        if !send_frames(
                            &mut pending,
                            &pcm_16k,
                            frame_bytes,
                            ev_tx.as_ref(),
                            &consumer_sync,
                            seen_flush,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    RealtimeEvent::PlaybackFlushed => {
                        seen_flush = consumer_sync.flush_gen();
                        speaking = false;
                        resampler.reset();
                        pending.clear();
                        if let Some(tx) = &ev_tx {
                            let _ = tx
                                .send(BackendEvent::State {
                                    state: SessionState::Listening,
                                    reason: Some("barge_in".to_string()),
                                })
                                .await;
                        }
                    }
                }
            }
            if speaking && consumer_sync.flush_gen() == seen_flush {
                let tail = resampler.flush();
                if !tail.is_empty() {
                    let _ = send_frames(
                        &mut pending,
                        &tail,
                        frame_bytes,
                        ev_tx.as_ref(),
                        &consumer_sync,
                        seen_flush,
                    )
                    .await;
                }
                flush_frames(&mut pending, frame_bytes, ev_tx.as_ref()).await;
            }
        }));

        let result = run_realtime_call(port, vc_cfg, uplink_rx, rt_ev_tx, stop_rx).await;
        // On local stop or error, abort the consumer immediately so no stale
        // audio drains after teardown. On clean remote end, allow a short drain.
        if matches!(&result, Ok(summary) if summary.reason == "remote_end" || summary.reason == "end_call_stop")
            && let Some(handle) = consumer.take()
        {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
        drop(consumer);

        let still_same = {
            let mut guard = state.lock().await;
            if guard.call_gen != call_gen {
                false
            } else {
                guard.call_active = false;
                guard.busy = false;
                guard.realtime_uplink = None;
                guard.realtime_stop = None;
                true
            }
        };
        if !still_same {
            return;
        }

        match result {
            Ok(summary) => {
                if let Some(tx) = &events {
                    let _ = tx
                        .send(BackendEvent::State {
                            state: SessionState::Idle,
                            reason: Some(summary.reason),
                        })
                        .await;
                }
            }
            Err(err) => {
                Self::emit_failure(
                    events.as_ref(),
                    "realtime_call",
                    "muse_realtime_failed",
                    &err.to_string(),
                )
                .await;
            }
        }
    }
}

impl VoiceBackend for MuseBackend {
    fn name(&self) -> &'static str {
        "muse"
    }

    fn start(&self, events: mpsc::Sender<BackendEvent>) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            self.state.lock().await.events = Some(events.clone());
            let stopper: Arc<dyn SpeechStopper> = Arc::new(MuseSpeechStopper {
                state: Arc::clone(&self.state),
            });
            self.runtime.start(events, stopper).await
        })
    }

    fn start_call(&self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            if self.config.backends.muse.mode == MuseMode::Realtime {
                let Some(voice_port) = self.runtime.current_voice_port() else {
                    let events = self.state.lock().await.events.clone();
                    warn!(
                        step = "connect",
                        "Muse link is not registered; refusing to start realtime voice call"
                    );
                    if let Some(tx) = events {
                        let _ = tx
                            .send(BackendEvent::Earcon(EARCON_ERROR.to_string()))
                            .await;
                    }
                    return Err(BackendError::Unavailable(
                        "Muse is not connected (check `dotdot muse status`)".to_string(),
                    ));
                };

                let (events, prev_turn, prev_stop) = {
                    let mut guard = self.state.lock().await;
                    if guard.call_active {
                        return Ok(());
                    }
                    let prev_turn = guard.turn_task.take();
                    let prev_stop = guard.realtime_stop.take();
                    if let Some(prev_timer) = guard.listen_timer.take() {
                        prev_timer.abort();
                    }
                    guard.call_gen = guard.call_gen.wrapping_add(1);
                    let call_gen = guard.call_gen;
                    guard.call_active = true;
                    guard.busy = false;
                    guard.uplink_resampler.reset();
                    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(64);
                    let (stop_tx, stop_rx) = watch::channel(false);
                    guard.realtime_uplink = Some(uplink_tx);
                    guard.realtime_stop = Some(stop_tx);
                    let events = guard.events.clone();
                    let config = self.config.clone();
                    let runtime = Arc::clone(&self.runtime);
                    let state = Arc::clone(&self.state);
                    let ev_clone = events.clone();
                    guard.turn_task = Some(tokio::spawn(async move {
                        Self::run_realtime_session(
                            config, runtime, state, call_gen, voice_port, uplink_rx, stop_rx,
                            ev_clone,
                        )
                        .await;
                    }));
                    (events, prev_turn, prev_stop)
                };

                if let Some(stop) = prev_stop {
                    let _ = stop.send(true);
                }
                if let Some(prev) = prev_turn {
                    prev.abort();
                    let _ = tokio::time::timeout(CANCEL_CLEANUP_TIMEOUT, prev).await;
                }
                if let Some(tx) = events {
                    let _ = tx.send(BackendEvent::Earcon(EARCON_WAKE.to_string())).await;
                    let _ = tx
                        .send(BackendEvent::State {
                            state: SessionState::Connecting,
                            reason: None,
                        })
                        .await;
                }
                return Ok(());
            }

            if self.runtime.current_session().is_none() {
                let events = self.state.lock().await.events.clone();
                warn!(
                    step = "connect",
                    "Muse link is not registered; refusing to start voice call"
                );
                if let Some(tx) = events {
                    let _ = tx
                        .send(BackendEvent::Earcon(EARCON_ERROR.to_string()))
                        .await;
                }
                return Err(BackendError::Unavailable(
                    "Muse is not connected (check `dotdot muse status`)".to_string(),
                ));
            }

            let (events, prev_turn) = {
                let mut guard = self.state.lock().await;
                if guard.call_active {
                    return Ok(());
                }
                let prev_turn = guard.turn_task.take();
                if let Some(prev_timer) = guard.listen_timer.take() {
                    prev_timer.abort();
                }
                guard.call_gen = guard.call_gen.wrapping_add(1);
                let call_gen = guard.call_gen;
                guard.call_active = true;
                guard.busy = false;
                guard.speech_seen = false;
                guard.voiced_frames = 0;
                guard.in_follow_up = false;
                guard.ignore_uplink_until = if self.vad_blanking.is_zero() {
                    None
                } else {
                    Some(Instant::now() + self.vad_blanking)
                };
                guard.vad.reset();
                let events = guard.events.clone();
                let no_speech =
                    Duration::from_secs_f64(self.config.backends.muse.no_speech_timeout_sec);
                guard.listen_timer = Some(Self::spawn_listen_timeout(
                    Arc::clone(&self.state),
                    events.clone(),
                    call_gen,
                    no_speech,
                    "no_speech_timeout",
                ));
                (events, prev_turn)
            };

            if let Some(prev) = prev_turn {
                prev.abort();
                let _ = tokio::time::timeout(CANCEL_CLEANUP_TIMEOUT, prev).await;
            }

            if let Some(tx) = events {
                let _ = tx.send(BackendEvent::Earcon(EARCON_WAKE.to_string())).await;
                let _ = tx
                    .send(BackendEvent::State {
                        state: SessionState::Listening,
                        reason: None,
                    })
                    .await;
            }
            Ok(())
        })
    }

    fn stop_call(&self, reason: String) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let (events, turn_task, rt_stop) = {
                let mut guard = self.state.lock().await;
                guard.call_gen = guard.call_gen.wrapping_add(1);
                let turn_task = guard.turn_task.take();
                let rt_stop = guard.realtime_stop.take();
                guard.realtime_uplink = None;
                if let Some(timer) = guard.listen_timer.take() {
                    timer.abort();
                }
                guard.call_active = false;
                guard.busy = false;
                guard.speech_seen = false;
                guard.vad.reset();
                (guard.events.clone(), turn_task, rt_stop)
            };

            if let Some(stop) = rt_stop {
                let _ = stop.send(true);
                if let Some(task) = turn_task
                    && tokio::time::timeout(Duration::from_secs(2), task)
                        .await
                        .is_err()
                {
                    debug!("Timed out waiting for realtime voice call end-call cleanup");
                }
            } else if let Some(task) = turn_task {
                task.abort();
                let _ = tokio::time::timeout(CANCEL_CLEANUP_TIMEOUT, task).await;
            }

            if let Some(tx) = events {
                let _ = tx
                    .send(BackendEvent::State {
                        state: SessionState::Idle,
                        reason: Some(reason),
                    })
                    .await;
            }
            Ok(())
        })
    }

    fn send_uplink_pcm(&self, pcm: Vec<u8>) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            if self.config.backends.muse.mode == MuseMode::Realtime {
                let (tx, pcm_24k) = {
                    let mut guard = self.state.lock().await;
                    if !guard.call_active || guard.muted {
                        return Ok(());
                    }
                    let pcm_24k = guard.uplink_resampler.push(&pcm);
                    (guard.realtime_uplink.clone(), pcm_24k)
                };
                if let Some(tx) = tx
                    && !pcm_24k.is_empty()
                {
                    let _ = tx.try_send(pcm_24k);
                }
                return Ok(());
            }

            let mut guard = self.state.lock().await;
            if !guard.call_active || guard.muted || guard.busy {
                return Ok(());
            }
            if let Some(until) = guard.ignore_uplink_until {
                if Instant::now() < until {
                    return Ok(());
                }
                guard.ignore_uplink_until = None;
            }
            if compute_pcm16_rms(&pcm) >= self.config.backends.muse.vad_rms_threshold {
                guard.voiced_frames = guard.voiced_frames.saturating_add(1);
            }
            let utterance = guard.vad.push_frame(&pcm);
            if guard.vad.state() == VadState::Collecting && !guard.speech_seen {
                guard.speech_seen = true;
                if let Some(timer) = guard.listen_timer.take() {
                    timer.abort();
                }
            }
            if let Some(utterance_pcm) = utterance {
                let voiced_frames = guard.voiced_frames;
                guard.voiced_frames = 0;
                if voiced_frames < self.min_speech_frames {
                    debug!(
                        voiced_frames,
                        min_speech_frames = self.min_speech_frames,
                        "Discarding brief noise burst below minimum speech duration"
                    );
                    guard.speech_seen = false;
                    guard.vad.reset();
                    let call_gen = guard.call_gen;
                    let events = guard.events.clone();
                    let (timeout_sec, reason) = if guard.in_follow_up {
                        (self.config.backends.muse.follow_up_sec, "follow_up_timeout")
                    } else {
                        (
                            self.config.backends.muse.no_speech_timeout_sec,
                            "no_speech_timeout",
                        )
                    };
                    if timeout_sec > 0.0 {
                        guard.listen_timer = Some(Self::spawn_listen_timeout(
                            Arc::clone(&self.state),
                            events,
                            call_gen,
                            Duration::from_secs_f64(timeout_sec),
                            reason,
                        ));
                    }
                    return Ok(());
                }
                let bytes_per_sec = u64::from(self.config.pipewire.sample_rate)
                    * u64::from(self.config.pipewire.channels)
                    * 2;
                let utterance_ms = (utterance_pcm.len() as u64)
                    .saturating_mul(1000)
                    .checked_div(bytes_per_sec)
                    .unwrap_or(0);
                info!(
                    utterance_ms,
                    voiced_frames,
                    pcm_bytes = utterance_pcm.len(),
                    "Captured Muse voice utterance"
                );
                guard.busy = true;
                guard.speech_seen = true;
                if let Some(timer) = guard.listen_timer.take() {
                    timer.abort();
                }
                let call_gen = guard.call_gen;
                let events = guard.events.clone();
                let replay_scope = guard.replay_scope.clone();
                let config = self.config.clone();
                let runtime = Arc::clone(&self.runtime);
                let state = Arc::clone(&self.state);
                let vad_blanking = self.vad_blanking;
                guard.turn_task = Some(tokio::spawn(async move {
                    Self::run_turn(
                        config,
                        runtime,
                        state,
                        call_gen,
                        vad_blanking,
                        utterance_pcm,
                        replay_scope,
                        events,
                    )
                    .await;
                }));
            }
            Ok(())
        })
    }

    fn set_muted(&self, muted: bool) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            guard.muted = muted;
            if muted {
                guard.voiced_frames = 0;
                guard.vad.reset();
            }
            Ok(())
        })
    }

    fn silence_alert(&self) -> BoxFuture<'_, bool> {
        self.runtime.silence_alert()
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let (turn_task, rt_stop) = {
                let mut guard = self.state.lock().await;
                guard.call_gen = guard.call_gen.wrapping_add(1);
                let turn_task = guard.turn_task.take();
                let rt_stop = guard.realtime_stop.take();
                guard.realtime_uplink = None;
                if let Some(timer) = guard.listen_timer.take() {
                    timer.abort();
                }
                guard.call_active = false;
                guard.busy = false;
                guard.speech_seen = false;
                guard.vad.reset();
                (turn_task, rt_stop)
            };
            if let Some(stop) = rt_stop {
                let _ = stop.send(true);
            }
            if let Some(task) = turn_task {
                task.abort();
                let _ = tokio::time::timeout(CANCEL_CLEANUP_TIMEOUT, task).await;
            }
            self.runtime.shutdown().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::Notify;

    // -----------------------------------------------------------------------
    // Audio helpers & tests (MP3 decode + windowed-sinc resampler)
    // -----------------------------------------------------------------------

    /// Construct `count` valid silent MPEG-1 Layer III 128 kbps 44.1 kHz frames.
    fn synthetic_mp3(frames: usize, stereo: bool) -> Vec<u8> {
        // 0xFF 0xFB: sync + MPEG-1 + Layer III + no CRC
        // 0x90: 128 kbps + 44100 Hz + no padding + private=0 -> 417 bytes/frame
        // 0xC0 = mono, 0x00 = stereo
        let mode_byte = if stereo { 0x00 } else { 0xC0 };
        let frame_len = 417;
        let mut out = Vec::with_capacity(frames * frame_len);
        for _ in 0..frames {
            out.extend_from_slice(&[0xFF, 0xFB, 0x90, mode_byte]);
            out.resize(out.len() + frame_len - 4, 0x00);
        }
        out
    }

    #[test]
    fn decodes_valid_mono_and_stereo_mp3_frames() {
        let (mono, rate) = decode_mp3_to_pcm_mono_s16le(synthetic_mp3(3, false)).unwrap();
        assert_eq!(rate, 44_100);
        assert!(
            mono.len() >= 1152,
            "expected decoded samples, got {}",
            mono.len()
        );

        let (downmixed, stereo_rate) =
            decode_mp3_to_pcm_mono_s16le(synthetic_mp3(3, true)).unwrap();
        assert_eq!(stereo_rate, 44_100);
        assert_eq!(downmixed.len(), mono.len());
    }

    #[test]
    fn rejects_empty_and_garbage_mp3() {
        assert!(decode_mp3_to_pcm_mono_s16le(Vec::new()).is_err());
        assert!(decode_mp3_to_pcm_mono_s16le(b"not an mp3 at all".to_vec()).is_err());
    }

    #[test]
    fn sinc_resampler_identity_and_dc_preservation() {
        let input: Vec<i16> = vec![1234, -5678, 9000, 0, -32000, 32000];
        let same = resample_sinc_i16(&input, 16_000, 16_000);
        let decoded: Vec<i16> = same
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect();
        assert_eq!(decoded, input);

        // Constant DC signal resampled from 44.1 kHz -> 16 kHz stays constant.
        let dc = vec![10_000i16; 4_410];
        let out = resample_sinc_i16(&dc, 44_100, 16_000);
        let samples: Vec<i16> = out
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect();
        assert_eq!(samples.len(), 1_600);
        for s in &samples {
            assert!((*s - 10_000).abs() <= 2, "DC drift: {s}");
        }
    }

    #[test]
    fn sinc_resampler_attenuates_aliasing_tones_and_preserves_speech_band() {
        let src_rate = 44_100u32;
        let dst_rate = 16_000u32;
        let n = 4_410usize; // 100 ms

        let make_sine = |freq: f64| -> Vec<i16> {
            (0..n)
                .map(|i| {
                    let t = (i as f64) / (src_rate as f64);
                    (20_000.0 * (2.0 * PI * freq * t).sin()).round() as i16
                })
                .collect()
        };

        let rms = |bytes: &[u8]| -> f64 {
            let s: Vec<i16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| i16::from_le_bytes(*c))
                .collect();
            // Trim edge transients.
            let inner = &s[32..s.len() - 32];
            let mean_sq = inner
                .iter()
                .map(|&v| f64::from(v) * f64::from(v))
                .sum::<f64>()
                / (inner.len() as f64);
            mean_sq.sqrt()
        };

        // 1 kHz tone (well inside 8 kHz Nyquist) passes with near-unity amplitude.
        let pass = resample_sinc_i16(&make_sine(1_000.0), src_rate, dst_rate);
        let pass_rms = rms(&pass);
        let expected_rms = 20_000.0 / 2.0_f64.sqrt();
        assert!(
            (pass_rms - expected_rms).abs() < 400.0,
            "1 kHz RMS should be ~{expected_rms:.0}, got {pass_rms:.0}"
        );

        // 15 kHz tone (above 8 kHz Nyquist; linear interpolation aliases this into 1 kHz)
        // must be heavily attenuated by the windowed-sinc low-pass filter.
        let stop = resample_sinc_i16(&make_sine(15_000.0), src_rate, dst_rate);
        let stop_rms = rms(&stop);
        assert!(
            stop_rms < 100.0,
            "15 kHz alias RMS should be < 100, got {stop_rms:.1}"
        );
    }

    // -----------------------------------------------------------------------
    // Fake Muse session & runtime for state-machine tests
    // -----------------------------------------------------------------------

    fn tone(val: i16, samples: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(samples * 2);
        for _ in 0..samples {
            b.extend_from_slice(&val.to_le_bytes());
        }
        b
    }

    fn side_ev(name: &str, id: Option<&str>, parent: Option<&str>, extra: Value) -> Value {
        let mut payload = json!({"session_id": "dot-chat-1"});
        if let Some(id) = id {
            payload["message_id"] = json!(id);
        }
        if let Some(p) = parent {
            payload["reply_to_message_id"] = json!(p);
        }
        for (k, v) in extra.as_object().unwrap() {
            payload[k] = v.clone();
        }
        json!({"type": "event", "event": name, "payload": payload})
    }

    fn user_note(id: &str) -> Value {
        json!({
            "type": "event",
            "event": "message.user",
            "payload": {
                "session_id": "dot-chat-1",
                "message_id": id,
                "role": "user",
                "text": "question"
            }
        })
    }

    fn side_ack(user_id: &str) -> LinkReply {
        LinkReply {
            ok: true,
            status: 200,
            response: json!({
                "result": {
                    "message_id": user_id,
                    "session_id": "dot-chat-1",
                    "is_thread": true
                }
            }),
        }
    }

    type EventTx = mpsc::UnboundedSender<Result<Value, LinkError>>;

    struct FakePort {
        subscribes: StdMutex<VecDeque<Result<Vec<Value>, LinkError>>>,
        live_stream_tx: StdMutex<Option<EventTx>>,
        sends: StdMutex<VecDeque<Result<LinkReply, LinkError>>>,
        sent_outgoings: StdMutex<Vec<(Outgoing, Option<String>)>>,
        tts_responses: StdMutex<VecDeque<(String, Result<TtsPayload, LinkError>)>>,
        tts_requested: StdMutex<Vec<String>>,
        tts_started: Arc<Notify>,
        tts_gate: StdMutex<Option<Arc<Notify>>>,
        keep_open: bool,
        held_tx: StdMutex<Vec<EventTx>>,
    }

    impl FakePort {
        fn new() -> Self {
            Self {
                subscribes: StdMutex::new(VecDeque::new()),
                live_stream_tx: StdMutex::new(None),
                sends: StdMutex::new(VecDeque::new()),
                sent_outgoings: StdMutex::new(Vec::new()),
                tts_responses: StdMutex::new(VecDeque::new()),
                tts_requested: StdMutex::new(Vec::new()),
                tts_started: Arc::new(Notify::new()),
                tts_gate: StdMutex::new(None),
                keep_open: true,
                held_tx: StdMutex::new(Vec::new()),
            }
        }

        fn push_subscribe(&self, events: Result<Vec<Value>, LinkError>) {
            self.subscribes.lock().unwrap().push_back(events);
        }

        fn push_send(&self, reply: Result<LinkReply, LinkError>) {
            self.sends.lock().unwrap().push_back(reply);
        }

        fn push_tts_pcm(&self, id: &str, samples: Vec<i16>, sample_rate: u32) {
            self.tts_responses.lock().unwrap().push_back((
                id.to_string(),
                Ok(TtsPayload::Pcm {
                    samples,
                    sample_rate,
                }),
            ));
        }

        fn push_tts_err(&self, id: &str, err: LinkError) {
            self.tts_responses
                .lock()
                .unwrap()
                .push_back((id.to_string(), Err(err)));
        }

        fn emit_live(&self, ev: Value) {
            if let Some(tx) = self.live_stream_tx.lock().unwrap().as_ref() {
                let _ = tx.send(Ok(ev));
            }
        }
    }

    impl MuseSessionPort for FakePort {
        fn subscribe<'a>(
            &'a self,
            _session_id: Option<&'a str>,
        ) -> BoxedFuture<'a, Result<EventStream, LinkError>> {
            Box::pin(async move {
                let next = self
                    .subscribes
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(Vec::new()))?;
                let (tx, rx) = mpsc::unbounded_channel();
                for ev in next {
                    let _ = tx.send(Ok(ev));
                }
                *self.live_stream_tx.lock().unwrap() = Some(tx.clone());
                if self.keep_open {
                    self.held_tx.lock().unwrap().push(tx);
                }
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    let item = rx.recv().await?;
                    Some((item, rx))
                });
                Ok(Box::pin(stream) as EventStream)
            })
        }

        fn send<'a>(
            &'a self,
            outgoing: &'a Outgoing,
            session_id: Option<&'a str>,
        ) -> BoxedFuture<'a, Result<LinkReply, LinkError>> {
            Box::pin(async move {
                self.sent_outgoings
                    .lock()
                    .unwrap()
                    .push((outgoing.clone(), session_id.map(str::to_string)));
                self.sends
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(side_ack("u1")))
            })
        }

        fn fetch_tts_audio<'a>(
            &'a self,
            message_id: &'a str,
            _timeout: Duration,
        ) -> BoxedFuture<'a, Result<TtsPayload, LinkError>> {
            Box::pin(async move {
                self.tts_requested
                    .lock()
                    .unwrap()
                    .push(message_id.to_string());
                self.tts_started.notify_waiters();
                let gate = self.tts_gate.lock().unwrap().clone();
                if let Some(notify) = gate {
                    notify.notified().await;
                }
                let mut q = self.tts_responses.lock().unwrap();
                if let Some(pos) = q.iter().position(|(id, _)| id == message_id) {
                    q.remove(pos).unwrap().1
                } else {
                    Ok(TtsPayload::Pcm {
                        samples: vec![1000i16; 320],
                        sample_rate: 16_000,
                    })
                }
            })
        }
    }

    struct FakeRuntime {
        port: StdMutex<Option<Arc<FakePort>>>,
        chat_id: Option<String>,
        ringing: AtomicBool,
        stopper: StdMutex<Option<Arc<dyn SpeechStopper>>>,
    }

    impl FakeRuntime {
        fn connected(port: Arc<FakePort>) -> Self {
            Self {
                port: StdMutex::new(Some(port)),
                chat_id: Some("dot-chat-1".to_string()),
                ringing: AtomicBool::new(false),
                stopper: StdMutex::new(None),
            }
        }

        fn disconnected() -> Self {
            Self {
                port: StdMutex::new(None),
                chat_id: Some("dot-chat-1".to_string()),
                ringing: AtomicBool::new(false),
                stopper: StdMutex::new(None),
            }
        }
    }

    impl SessionRuntime for FakeRuntime {
        fn start(
            &self,
            _events: mpsc::Sender<BackendEvent>,
            speech_stopper: Arc<dyn SpeechStopper>,
        ) -> BoxedFuture<'_, Result<(), BackendError>> {
            *self.stopper.lock().unwrap() = Some(speech_stopper);
            Box::pin(async { Ok(()) })
        }

        fn current_session(&self) -> Option<Arc<dyn MuseSessionPort>> {
            self.port
                .lock()
                .unwrap()
                .as_ref()
                .map(|p| Arc::clone(p) as Arc<dyn MuseSessionPort>)
        }

        fn current_voice_port(&self) -> Option<Arc<dyn VoiceCallPort>> {
            None
        }

        fn resolve_chat_id(&self) -> BoxedFuture<'_, Result<Option<String>, String>> {
            let id = self.chat_id.clone();
            Box::pin(async move { Ok(id) })
        }

        fn silence_alert(&self) -> BoxedFuture<'_, bool> {
            let was = self.ringing.swap(false, Ordering::SeqCst);
            Box::pin(async move { was })
        }

        fn shutdown(&self) -> BoxedFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    fn test_config() -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.bridge.backend = crate::config::BackendKind::Muse;
        cfg.backends.muse.vad_rms_threshold = 400.0;
        cfg.backends.muse.vad_silence_ms = 60;
        cfg.backends.muse.max_utterance_sec = 5.0;
        cfg.backends.muse.no_speech_timeout_sec = 6.0;
        cfg.backends.muse.follow_up_sec = 5.0;
        cfg.backends.muse.still_working_after_sec = 20.0;
        cfg.backends.muse.max_turn_sec = 90.0;
        cfg
    }

    async fn feed_utterance(backend: &MuseBackend) {
        for f in [
            tone(1200, 320),
            tone(1200, 320),
            tone(0, 320),
            tone(0, 320),
            tone(0, 320),
        ] {
            backend.send_uplink_pcm(f).await.unwrap();
        }
    }

    async fn next_ev(rx: &mut mpsc::Receiver<BackendEvent>) -> BackendEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for backend event")
            .expect("events channel closed")
    }

    #[tokio::test(start_paused = true)]
    async fn false_wake_ends_session_after_no_speech_timeout() {
        let port = Arc::new(FakePort::new());
        let backend =
            MuseBackend::with_runtime(test_config(), Arc::new(FakeRuntime::connected(port)));
        let (tx, mut rx) = mpsc::channel(64);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();

        assert!(matches!(next_ev(&mut rx).await, BackendEvent::Earcon(n) if n == EARCON_WAKE));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Listening,
                ..
            }
        ));

        // 5 s of silence -> still listening.
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());

        // Past 6 s -> Idle with no_speech_timeout.
        tokio::time::advance(Duration::from_secs(2)).await;
        match next_ev(&mut rx).await {
            BackendEvent::State { state, reason } => {
                assert_eq!(state, SessionState::Idle);
                assert_eq!(reason.as_deref(), Some("no_speech_timeout"));
            }
            other => panic!("expected Idle after false wake, got {other:?}"),
        }
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn qa_turn_streams_per_message_tts_and_opens_follow_up_window() {
        let port = Arc::new(FakePort::new());
        // First message finishes immediately, while the turn is still running;
        // second message arrives later, and then task completes.
        port.push_subscribe(Ok(vec![
            user_note("u1"),
            side_ev("delta.message_start", Some("r1"), Some("u1"), json!({})),
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "First sentence."}),
            ),
        ]));
        port.push_send(Ok(side_ack("u1")));
        port.push_tts_pcm("r1", vec![1500i16; 320], 16_000);
        port.push_tts_pcm("r2", vec![2500i16; 320], 16_000);

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(256);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake earcon
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;

        // Enters Thinking, then Speaking as soon as r1 finishes (before r2 or task completion!).
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Speaking,
                ..
            }
        ));
        let frame1 = match next_ev(&mut rx).await {
            BackendEvent::DownlinkPcm(pcm) => pcm,
            other => panic!("expected first downlink frame from r1, got {other:?}"),
        };
        assert_eq!(frame1.len(), 640);
        assert_eq!(port.tts_requested.lock().unwrap().as_slice(), ["r1"]);

        // Now Muse sends r2 and finishes the turn.
        port.emit_live(side_ev(
            "delta.message_done",
            Some("r2"),
            Some("u1"),
            json!({"content": "Second sentence."}),
        ));
        port.emit_live(side_ev(
            "task.status",
            None,
            Some("u1"),
            json!({"status": "completed"}),
        ));
        port.emit_live(side_ev(
            "agent.status",
            None,
            Some("u1"),
            json!({"activity_code": "idle"}),
        ));

        let frame2 = match next_ev(&mut rx).await {
            BackendEvent::DownlinkPcm(pcm) => pcm,
            other => panic!("expected second downlink frame from r2, got {other:?}"),
        };
        assert_eq!(frame2.len(), 640);
        assert_eq!(port.tts_requested.lock().unwrap().as_slice(), ["r1", "r2"]);

        // After answer finishes -> Listening for the 5 s follow-up window.
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Listening,
                ..
            }
        ));

        // Verify the sent voice note carried output_modality=voice, spoken_hint,
        // and the dedicated chat id.
        {
            let sent = port.sent_outgoings.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].1.as_deref(), Some("dot-chat-1"));
            match &sent[0].0 {
                Outgoing::Voice {
                    wav,
                    modality,
                    device,
                    ..
                } => {
                    assert_eq!(&wav[..4], b"RIFF");
                    assert_eq!(modality.as_deref(), Some("voice"));
                    assert_eq!(device.as_deref(), Some("mcu-wearable"));
                }
                other => panic!("expected Voice outgoing, got {other:?}"),
            }
        }

        // Stay quiet for 5 s -> follow_up_timeout -> Idle.
        tokio::time::advance(Duration::from_secs(6)).await;
        match next_ev(&mut rx).await {
            BackendEvent::State { state, reason } => {
                assert_eq!(state, SessionState::Idle);
                assert_eq!(reason.as_deref(), Some("follow_up_timeout"));
            }
            other => panic!("expected follow_up_timeout Idle, got {other:?}"),
        }
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn follow_up_utterance_continues_in_same_chat() {
        let port = Arc::new(FakePort::new());
        // Turn 1
        port.push_subscribe(Ok(vec![
            user_note("u1"),
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer one."}),
            ),
            side_ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            side_ev(
                "agent.status",
                None,
                Some("u1"),
                json!({"activity_code": "idle"}),
            ),
        ]));
        port.push_send(Ok(side_ack("u1")));
        port.push_tts_pcm("r1", vec![1000i16; 320], 16_000);

        // Turn 2 (includes a replay of r1 which ReplayScope must filter out!)
        port.push_subscribe(Ok(vec![
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Answer one."}),
            ),
            user_note("u2"),
            side_ev(
                "delta.message_done",
                Some("r2"),
                Some("u2"),
                json!({"content": "Answer two."}),
            ),
            side_ev(
                "task.status",
                None,
                Some("u2"),
                json!({"status": "completed"}),
            ),
            side_ev(
                "agent.status",
                None,
                Some("u2"),
                json!({"activity_code": "idle"}),
            ),
        ]));
        port.push_send(Ok(side_ack("u2")));
        port.push_tts_pcm("r2", vec![2000i16; 320], 16_000);

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(256);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;
        // Drain until follow-up Listening.
        loop {
            if matches!(
                next_ev(&mut rx).await,
                BackendEvent::State {
                    state: SessionState::Listening,
                    ..
                }
            ) {
                break;
            }
        }

        // Talk within the 5 s follow-up window (2 s later).
        tokio::time::advance(Duration::from_secs(2)).await;
        feed_utterance(&backend).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));
        loop {
            if matches!(
                next_ev(&mut rx).await,
                BackendEvent::State {
                    state: SessionState::Listening,
                    ..
                }
            ) {
                break;
            }
        }

        // r1 was NOT re-fetched on turn 2; only r2 was spoken.
        assert_eq!(port.tts_requested.lock().unwrap().as_slice(), ["r1", "r2"]);
        assert_eq!(port.sent_outgoings.lock().unwrap().len(), 2);
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn still_working_earcon_and_max_turn_timeout() {
        let port = Arc::new(FakePort::new());
        // Muse acknowledges but never finishes answering.
        port.push_subscribe(Ok(vec![user_note("u1")]));
        port.push_send(Ok(side_ack("u1")));

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(64);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));

        // At 20 s -> "still working" earcon.
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::Earcon(n) if n == EARCON_STILL_WORKING
        ));

        // At 90 s total -> timeout earcon + Idle.
        tokio::time::advance(Duration::from_secs(71)).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::Earcon(n) if n == EARCON_TIMEOUT
        ));
        match next_ev(&mut rx).await {
            BackendEvent::State { state, reason } => {
                assert_eq!(state, SessionState::Idle);
                assert_eq!(reason.as_deref(), Some("turn_timeout"));
            }
            other => panic!("expected turn_timeout Idle, got {other:?}"),
        }
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_during_thinking_and_speaking_stops_cleanly_and_retires_ids() {
        let port = Arc::new(FakePort::new());
        let tts_gate = Arc::new(Notify::new());
        *port.tts_gate.lock().unwrap() = Some(Arc::clone(&tts_gate));
        port.push_subscribe(Ok(vec![
            user_note("u1"),
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Slow audio."}),
            ),
        ]));
        port.push_send(Ok(side_ack("u1")));

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(64);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));

        // Deterministically wait until the TTS worker enters `fetch_tts_audio`,
        // then cancel via stop_call.
        if port.tts_requested.lock().unwrap().is_empty() {
            port.tts_started.notified().await;
        }
        backend
            .stop_call("trigger_toggle:button".to_string())
            .await
            .unwrap();

        match next_ev(&mut rx).await {
            BackendEvent::State { state, reason } => {
                assert_eq!(state, SessionState::Idle);
                assert_eq!(reason.as_deref(), Some("trigger_toggle:button"));
            }
            other => panic!("expected Idle on cancel, got {other:?}"),
        }

        // Retired IDs include r1/u1 so a replay on the next turn is dropped.
        let retired = backend.state.lock().await.replay_scope.ids();
        assert!(
            retired.iter().any(|(_, id)| id == "r1" || id == "u1"),
            "cancelled turn must retire observed IDs, got {retired:?}"
        );

        // Next call starts cleanly.
        *port.tts_gate.lock().unwrap() = None;
        backend.start_call().await.unwrap();
        assert!(matches!(next_ev(&mut rx).await, BackendEvent::Earcon(n) if n == EARCON_WAKE));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Listening,
                ..
            }
        ));
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn unreachable_muse_and_tts_errors_fail_visibly() {
        // 1. Disconnected at start_call -> error earcon + Unavailable error.
        let offline =
            MuseBackend::with_runtime(test_config(), Arc::new(FakeRuntime::disconnected()));
        let (tx, mut rx) = mpsc::channel(32);
        offline.start(tx).await.unwrap();
        let err = offline.start_call().await.unwrap_err();
        assert!(matches!(err, BackendError::Unavailable(_)));
        assert!(matches!(next_ev(&mut rx).await, BackendEvent::Earcon(n) if n == EARCON_ERROR));
        offline.shutdown().await;

        // 2. TTS failure mid-turn -> Error event, error earcon, Error state.
        let port = Arc::new(FakePort::new());
        port.push_subscribe(Ok(vec![
            user_note("u1"),
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Hello."}),
            ),
            side_ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            side_ev(
                "agent.status",
                None,
                Some("u1"),
                json!({"activity_code": "idle"}),
            ),
        ]));
        port.push_send(Ok(side_ack("u1")));
        port.push_tts_err(
            "r1",
            LinkError::Http {
                status: 403,
                path: "/api/voice/tts-stream".into(),
            },
        );

        let backend =
            MuseBackend::with_runtime(test_config(), Arc::new(FakeRuntime::connected(port)));
        let (tx, mut rx) = mpsc::channel(64);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::Error { code, .. } if code == "muse_tts_failed"
        ));
        assert!(matches!(next_ev(&mut rx).await, BackendEvent::Earcon(n) if n == EARCON_ERROR));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Error,
                ..
            }
        ));
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_dedicated_chat_recovers_from_initial_404_and_speaks() {
        let port = Arc::new(FakePort::new());
        port.push_subscribe(Err(LinkError::Http {
            status: 404,
            path: "/chat/subscribe".into(),
        }));
        port.push_subscribe(Ok(vec![
            side_ev(
                "delta.message_done",
                Some("r1"),
                Some("u1"),
                json!({"content": "Fresh chat hello."}),
            ),
            side_ev(
                "task.status",
                None,
                Some("u1"),
                json!({"status": "completed"}),
            ),
            side_ev(
                "agent.status",
                None,
                Some("u1"),
                json!({"activity_code": "idle"}),
            ),
        ]));
        port.push_send(Ok(side_ack("u1")));
        port.push_tts_pcm("r1", vec![1200i16; 320], 16_000);

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(64);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        feed_utterance(&backend).await;
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Thinking,
                ..
            }
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Speaking,
                ..
            }
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::DownlinkPcm(_)
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::State {
                state: SessionState::Listening,
                ..
            }
        ));
        assert_eq!(port.tts_requested.lock().unwrap().as_slice(), ["r1"]);
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn mute_drops_uplink_and_offline_realtime_start_fails_visibly() {
        let mut rt_cfg = test_config();
        rt_cfg.backends.muse.mode = MuseMode::Realtime;
        let rt_backend = MuseBackend::with_runtime(rt_cfg, Arc::new(FakeRuntime::disconnected()));
        let (tx, mut rx) = mpsc::channel(16);
        rt_backend.start(tx).await.unwrap();
        assert!(matches!(
            rt_backend.start_call().await,
            Err(BackendError::Unavailable(_))
        ));
        assert!(matches!(
            next_ev(&mut rx).await,
            BackendEvent::Earcon(n) if n == EARCON_ERROR
        ));
        rt_backend.shutdown().await;

        let port = Arc::new(FakePort::new());
        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::new(FakeRuntime::connected(Arc::clone(&port))),
        );
        let (tx, mut rx) = mpsc::channel(32);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        backend.set_muted(true).await.unwrap();
        feed_utterance(&backend).await;
        tokio::task::yield_now().await;
        assert!(port.sent_outgoings.lock().unwrap().is_empty());
        assert!(rx.try_recv().is_err());
        backend.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn dot_stop_cancels_active_turn_and_silence_alert_forwards() {
        let port = Arc::new(FakePort::new());
        let runtime = Arc::new(FakeRuntime::connected(Arc::clone(&port)));
        runtime.ringing.store(true, Ordering::SeqCst);

        let backend = MuseBackend::with_runtime(
            test_config(),
            Arc::clone(&runtime) as Arc<dyn SessionRuntime>,
        );
        let (tx, mut rx) = mpsc::channel(32);
        backend.start(tx).await.unwrap();

        assert!(backend.silence_alert().await);
        assert!(!backend.silence_alert().await);

        backend.start_call().await.unwrap();
        let _ = next_ev(&mut rx).await; // wake
        let _ = next_ev(&mut rx).await; // Listening

        let stopper = runtime.stopper.lock().unwrap().clone().unwrap();
        assert!(stopper.stop_speech().await);
        match next_ev(&mut rx).await {
            BackendEvent::State { state, reason } => {
                assert_eq!(state, SessionState::Idle);
                assert_eq!(reason.as_deref(), Some("dot.stop"));
            }
            other => panic!("expected Idle(dot.stop), got {other:?}"),
        }
        assert!(!stopper.stop_speech().await);
        backend.shutdown().await;
    }
}
