use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tracing::{debug, info, warn};

use crate::config::AppConfig;
use crate::protocol::{
    AudioFormat, AudioFrame, AudioFrameKind, ControlMessage, DEFAULT_FRAME_BYTES, PROTOCOL_VERSION,
    SessionState, TriggerAction, TriggerSource,
};
use crate::satellite::hardware::{
    ActionButtonWatcher, EarconPlayer, MuteWatcher, RingController, SpeakerPlayback,
};
use crate::satellite::jitter::{AudioJitterBuffer, DEFAULT_MAX_FRAMES, DEFAULT_PREFILL_FRAMES};
use crate::satellite::wakeword::{WakeDetection, split_preroll_frames, start_wake_word_worker};

const BACKOFF_INITIAL_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 30_000;
const HEALTHY_SESSION_RESET: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(20);
const READ_LIVENESS_TIMEOUT: Duration = Duration::from_secs(55);
/// Window after a local button/wake-word trigger during which the satellite permits opening `call.sock`.
const LOCAL_TRIGGER_ARM_WINDOW: Duration = Duration::from_secs(30);
/// Local safety cap on continuous uplink capture independent of bridge watchdogs.
const LOCAL_MAX_CALL_DURATION: Duration = Duration::from_secs(1800);

enum PlaybackCommand {
    Pcm(Vec<u8>),
    Stop,
}

pub struct SatelliteDaemon {
    config: AppConfig,
    token: String,
}

impl SatelliteDaemon {
    pub fn new(config: AppConfig, token: String) -> Self {
        Self { config, token }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        let sat = &self.config.satellite;
        let ring = RingController::new(&sat.ring_control_fifo);
        let earcon = EarconPlayer::new(&sat.pipewire_runtime_dir, sat.play_earcons);
        let mute_watcher = MuteWatcher::new(&sat.mute_state_file);

        let initial_muted = mute_watcher.read_muted();
        let is_muted = Arc::new(AtomicBool::new(initial_muted));
        let is_call_active = Arc::new(AtomicBool::new(false));

        let (mute_tx, mut mute_rx) = watch::channel(initial_muted);
        let mute_task = mute_watcher.spawn(is_muted.clone(), mute_tx, shutdown.clone());

        let (button_tx, mut button_rx) = mpsc::channel::<()>(16);
        let button_task = if sat.enable_action_button {
            Some(
                ActionButtonWatcher::new(&sat.action_button_device_name, sat.action_button_keycode)
                    .spawn(button_tx, shutdown.clone()),
            )
        } else {
            None
        };

        let (wake_tx, mut wake_rx) = mpsc::channel::<WakeDetection>(16);
        let wake_handle = if sat.enable_wake_word {
            start_wake_word_worker(sat, is_muted.clone(), is_call_active.clone(), wake_tx)
        } else {
            None
        };

        // Dedicated non-blocking speaker playback task with real 20 ms jitter-buffer pacing.
        let (playback_tx, playback_rx) = mpsc::channel::<PlaybackCommand>(256);
        let playback_frame_bytes = self.config.pipewire.frame_bytes().max(DEFAULT_FRAME_BYTES);
        let playback_task = spawn_playback_task(
            sat.pipewire_runtime_dir.clone(),
            self.config.pipewire.sample_rate,
            self.config.pipewire.channels,
            playback_frame_bytes,
            Duration::from_millis(self.config.pipewire.frame_ms as u64),
            playback_rx,
            shutdown.clone(),
        );

        let mut backoff_ms = BACKOFF_INITIAL_MS;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let session_started = Instant::now();
            let connect_res = self
                .run_connection(
                    &ring,
                    &earcon,
                    &playback_tx,
                    &is_muted,
                    &is_call_active,
                    &mut mute_rx,
                    &mut button_rx,
                    &mut wake_rx,
                    &mut shutdown,
                )
                .await;

            // Always drop active-call state, stop playback, and clear ring on disconnect.
            is_call_active.store(false, Ordering::Release);
            let _ = playback_tx.try_send(PlaybackCommand::Stop);
            if !is_muted.load(Ordering::Acquire) {
                let _ = ring.clear();
            }

            if *shutdown.borrow() {
                break;
            }

            if session_started.elapsed() >= HEALTHY_SESSION_RESET {
                backoff_ms = BACKOFF_INITIAL_MS;
            }

            match connect_res {
                Ok(()) => {
                    backoff_ms = BACKOFF_INITIAL_MS;
                }
                Err(err) => {
                    warn!(%err, "Bridge connection lost");
                }
            }

            let jitter: u64 = rand::rng().random_range(0..=500);
            let sleep_for = Duration::from_millis(backoff_ms + jitter);
            info!(
                delay_ms = sleep_for.as_millis() as u64,
                "Reconnecting to bridge"
            );
            tokio::select! {
                _ = tokio::time::sleep(sleep_for) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
            backoff_ms = (backoff_ms * 2).min(BACKOFF_MAX_MS);
        }

        if let Some(handle) = wake_handle {
            handle.stop();
        }
        mute_task.abort();
        if let Some(t) = button_task {
            t.abort();
        }
        let _ = playback_tx.try_send(PlaybackCommand::Stop);
        playback_task.abort();
        if !is_muted.load(Ordering::Acquire) {
            let _ = ring.clear();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_connection(
        &self,
        ring: &RingController,
        earcon: &EarconPlayer,
        playback_tx: &mpsc::Sender<PlaybackCommand>,
        is_muted: &Arc<AtomicBool>,
        is_call_active: &Arc<AtomicBool>,
        mute_rx: &mut watch::Receiver<bool>,
        button_rx: &mut mpsc::Receiver<()>,
        wake_rx: &mut mpsc::Receiver<WakeDetection>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let sat = &self.config.satellite;
        let mut request = sat.bridge_url.as_str().into_client_request()?;
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", self.token).parse()?,
        );

        let (ws_stream, _) = tokio::time::timeout(CONNECT_TIMEOUT, connect_async(request))
            .await
            .map_err(|_| anyhow::anyhow!("timed out connecting to {}", sat.bridge_url))??;

        // Discard any wake-word or button presses queued while disconnected so stale triggers
        // can never silently open the microphone upon reconnect.
        while button_rx.try_recv().is_ok() {}
        while wake_rx.try_recv().is_ok() {}
        // Sync mute watch receiver to current value before entering select loop.
        let _ = mute_rx.borrow_and_update();

        let (mut ws_sink, mut ws_source) = ws_stream.split();

        let hello = ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            device_id: sat.device_id.clone(),
            muted: is_muted.load(Ordering::Acquire),
            audio_format: AudioFormat {
                encoding: "pcm_s16le".to_string(),
                sample_rate: self.config.pipewire.sample_rate,
                channels: self.config.pipewire.channels,
                frame_ms: self.config.pipewire.frame_ms,
            },
        };
        ws_sink.send(Message::Text(hello.to_json()?.into())).await?;

        let mut session_state = SessionState::Idle;
        let mut local_trigger_armed_until: Option<Instant> = None;
        let mut local_call_started_at: Option<Instant> = None;
        let mut pending_preroll: Option<Vec<u8>> = None;
        let mut uplink_task: Option<JoinHandle<()>> = None;
        let (uplink_tx, mut uplink_rx) = mpsc::channel::<Vec<u8>>(256);
        let mut uplink_seq: u32 = 0;
        let mut last_rx_at = Instant::now();
        let mut ping_ticker = tokio::time::interval(PING_INTERVAL);
        ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ping_ticker.tick().await;

        let frame_bytes = self.config.pipewire.frame_bytes().max(DEFAULT_FRAME_BYTES);
        let call_sock_path = sat.call_mic_sock.clone();

        let result: Result<()> = loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break Ok(());
                    }
                }
                _ = ping_ticker.tick() => {
                    if last_rx_at.elapsed() >= READ_LIVENESS_TIMEOUT {
                        bail!("bridge connection timed out (no frames received for {}s)", READ_LIVENESS_TIMEOUT.as_secs());
                    }
                    if let Some(started) = local_call_started_at
                        && started.elapsed() >= LOCAL_MAX_CALL_DURATION
                    {
                        warn!("Local maximum call duration reached; stopping uplink and sending stop trigger");
                        local_call_started_at = None;
                        local_trigger_armed_until = None;
                        stop_uplink_capture(&mut uplink_task);
                        let stop = ControlMessage::Trigger {
                            action: TriggerAction::Stop,
                            source: TriggerSource::Button,
                        };
                        let _ = ws_sink.send(Message::Text(stop.to_json()?.into())).await;
                    }
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    let ping = ControlMessage::Ping { ts };
                    if let Err(err) = ws_sink.send(Message::Text(ping.to_json()?.into())).await {
                        break Err(err.into());
                    }
                }
                Ok(()) = mute_rx.changed() => {
                    let muted = *mute_rx.borrow_and_update();
                    info!(muted, "Hardware mute changed");
                    if muted {
                        pending_preroll = None;
                        stop_uplink_capture(&mut uplink_task);
                    } else if session_state.is_active()
                        && local_call_started_at.is_some()
                        && uplink_task.is_none()
                    {
                        uplink_task = Some(spawn_uplink_capture(
                            call_sock_path.clone(),
                            frame_bytes,
                            is_muted.clone(),
                            uplink_tx.clone(),
                        ));
                    }
                    let msg = ControlMessage::Mute { muted };
                    if let Err(err) = ws_sink.send(Message::Text(msg.to_json()?.into())).await {
                        break Err(err.into());
                    }
                }
                Some(()) = button_rx.recv() => {
                    info!("Action button pressed; sending toggle trigger");
                    pending_preroll = None;
                    if !session_state.is_active() {
                        local_trigger_armed_until = Some(Instant::now() + LOCAL_TRIGGER_ARM_WINDOW);
                    }
                    let msg = ControlMessage::Trigger {
                        action: TriggerAction::Toggle,
                        source: TriggerSource::Button,
                    };
                    if let Err(err) = ws_sink.send(Message::Text(msg.to_json()?.into())).await {
                        break Err(err.into());
                    }
                }
                Some(detection) = wake_rx.recv() => {
                    if is_muted.load(Ordering::Acquire) {
                        debug!(keyword = %detection.keyword, "Ignoring wake word while hardware muted");
                        continue;
                    }
                    if session_state.is_active() {
                        debug!(keyword = %detection.keyword, "Ignoring wake word during active call");
                        continue;
                    }
                    info!(
                        keyword = %detection.keyword,
                        preroll_bytes = detection.preroll_pcm.len(),
                        "Wake word detected; sending start trigger"
                    );
                    local_trigger_armed_until = Some(Instant::now() + LOCAL_TRIGGER_ARM_WINDOW);
                    if !detection.preroll_pcm.is_empty() {
                        pending_preroll = Some(detection.preroll_pcm);
                    }
                    let msg = ControlMessage::Trigger {
                        action: TriggerAction::Start,
                        source: TriggerSource::WakeWord,
                    };
                    if let Err(err) = ws_sink.send(Message::Text(msg.to_json()?.into())).await {
                        break Err(err.into());
                    }
                }
                Some(pcm) = uplink_rx.recv() => {
                    if !session_state.is_active()
                        || local_call_started_at.is_none()
                        || is_muted.load(Ordering::Acquire)
                    {
                        continue;
                    }
                    uplink_seq = uplink_seq.wrapping_add(1);
                    let frame = AudioFrame {
                        kind: AudioFrameKind::Uplink,
                        seq: uplink_seq,
                        pcm,
                    };
                    if let Err(err) = ws_sink.send(Message::Binary(frame.encode().into())).await {
                        break Err(err.into());
                    }
                }
                maybe_msg = ws_source.next() => {
                    let Some(msg_res) = maybe_msg else {
                        break Ok(());
                    };
                    let msg = match msg_res {
                        Ok(m) => m,
                        Err(err) => break Err(err.into()),
                    };
                    last_rx_at = Instant::now();
                    match msg {
                        Message::Text(text) => {
                            match ControlMessage::from_json(&text) {
                                Ok(ControlMessage::Welcome { backend, session_state: st, .. }) => {
                                    info!(
                                        url = %sat.bridge_url,
                                        %backend,
                                        state = st.as_str(),
                                        muted = is_muted.load(Ordering::Acquire),
                                        "Connected to bridge"
                                    );
                                    update_session_state(
                                        &mut session_state,
                                        st,
                                        None,
                                        &mut local_trigger_armed_until,
                                        &mut local_call_started_at,
                                        &mut pending_preroll,
                                        is_muted,
                                        is_call_active,
                                        ring,
                                        playback_tx,
                                        &mut uplink_task,
                                        &call_sock_path,
                                        frame_bytes,
                                        &uplink_tx,
                                    );
                                }
                                Ok(ControlMessage::State { state, reason }) => {
                                    update_session_state(
                                        &mut session_state,
                                        state,
                                        reason.as_deref(),
                                        &mut local_trigger_armed_until,
                                        &mut local_call_started_at,
                                        &mut pending_preroll,
                                        is_muted,
                                        is_call_active,
                                        ring,
                                        playback_tx,
                                        &mut uplink_task,
                                        &call_sock_path,
                                        frame_bytes,
                                        &uplink_tx,
                                    );
                                }
                                Ok(ControlMessage::Earcon { name }) => {
                                    earcon.play(&name);
                                }
                                Ok(ControlMessage::Ping { ts }) => {
                                    let pong = ControlMessage::Pong { ts };
                                    if let Err(err) = ws_sink.send(Message::Text(pong.to_json()?.into())).await {
                                        break Err(err.into());
                                    }
                                }
                                Ok(ControlMessage::Pong { .. }) => {}
                                Ok(ControlMessage::Error { code, message }) => {
                                    warn!(%code, %message, "Bridge reported error");
                                    if !is_muted.load(Ordering::Acquire) {
                                        let _ = ring.set_state(SessionState::Error);
                                    }
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(%err, "Malformed JSON control message from bridge");
                                }
                            }
                        }
                        Message::Binary(bytes) => {
                            if !session_state.is_active() {
                                continue;
                            }
                            match AudioFrame::decode(&bytes) {
                                Ok(frame) if frame.kind == AudioFrameKind::Downlink => {
                                    let _ = playback_tx.try_send(PlaybackCommand::Pcm(frame.pcm));
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    debug!(%err, "Ignoring invalid binary frame");
                                }
                            }
                        }
                        Message::Close(_) => break Ok(()),
                        _ => {}
                    }
                }
            }
        };

        stop_uplink_capture(&mut uplink_task);
        let _ = playback_tx.try_send(PlaybackCommand::Stop);
        result
    }
}

#[allow(clippy::too_many_arguments)]
fn update_session_state(
    current: &mut SessionState,
    next: SessionState,
    reason: Option<&str>,
    local_trigger_armed_until: &mut Option<Instant>,
    local_call_started_at: &mut Option<Instant>,
    pending_preroll: &mut Option<Vec<u8>>,
    is_muted: &Arc<AtomicBool>,
    is_call_active: &Arc<AtomicBool>,
    ring: &RingController,
    playback_tx: &mpsc::Sender<PlaybackCommand>,
    uplink_task: &mut Option<JoinHandle<()>>,
    call_sock_path: &str,
    frame_bytes: usize,
    uplink_tx: &mpsc::Sender<Vec<u8>>,
) {
    let prev_state = *current;
    if prev_state != next {
        info!(
            from = prev_state.as_str(),
            to = next.as_str(),
            reason = reason.unwrap_or(""),
            "Session state transition"
        );
    }
    *current = next;
    let active = next.is_active();
    is_call_active.store(active, Ordering::Release);

    // Do not overwrite Nura's hardware red mute LED while muted.
    if !is_muted.load(Ordering::Acquire) {
        let _ = ring.set_state(next);
    }

    if active {
        if prev_state == SessionState::Speaking
            && next == SessionState::Listening
            && reason == Some("barge_in")
        {
            // Immediately flush queued audio and stop pw-cat on mid-speech
            // barge-in without truncating sentences that already finished.
            let _ = playback_tx.try_send(PlaybackCommand::Stop);
        }
        // Privacy invariant: only permit opening `call.sock` if a local Action button or
        // on-device wake word armed this call (or the call is already locally authorized).
        let locally_authorized = local_call_started_at.is_some()
            || local_trigger_armed_until.is_some_and(|until| Instant::now() <= until);
        if locally_authorized {
            if local_call_started_at.is_none() {
                *local_call_started_at = Some(Instant::now());
            }
            if next == SessionState::Listening
                && !is_muted.load(Ordering::Acquire)
                && let Some(preroll) = pending_preroll.take()
            {
                let frames = split_preroll_frames(&preroll, frame_bytes);
                debug!(
                    frames = frames.len(),
                    "Flushing local wake-word pre-roll to uplink"
                );
                for frame in frames {
                    if uplink_tx.try_send(frame).is_err() {
                        break;
                    }
                }
            }
            if !is_muted.load(Ordering::Acquire) && uplink_task.is_none() {
                *uplink_task = Some(spawn_uplink_capture(
                    call_sock_path.to_string(),
                    frame_bytes,
                    is_muted.clone(),
                    uplink_tx.clone(),
                ));
            }
        } else {
            *pending_preroll = None;
            warn!(
                state = next.as_str(),
                "Ignoring unsolicited active bridge state without local trigger; keeping mic closed"
            );
        }
    } else {
        *local_call_started_at = None;
        *local_trigger_armed_until = None;
        *pending_preroll = None;
        stop_uplink_capture(uplink_task);
        let _ = playback_tx.try_send(PlaybackCommand::Stop);
    }
}

fn spawn_playback_task(
    pipewire_runtime_dir: String,
    sample_rate: u32,
    channels: u16,
    frame_bytes: usize,
    frame_interval: Duration,
    mut rx: mpsc::Receiver<PlaybackCommand>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut speaker = SpeakerPlayback::new(pipewire_runtime_dir, sample_rate, channels);
        let mut jitter = AudioJitterBuffer::new(DEFAULT_PREFILL_FRAMES, DEFAULT_MAX_FRAMES);
        let mut pacer = tokio::time::interval(frame_interval);
        pacer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let silence_frame = vec![0u8; frame_bytes.max(DEFAULT_FRAME_BYTES)];
        let max_silent_ticks: u32 = 75; // 1.5 s of silence before releasing pw-cat
        let mut silent_ticks: u32 = 0;
        let mut last_sample: i16 = 0;
        let mut in_silence = true;

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    match cmd {
                        PlaybackCommand::Pcm(pcm) => {
                            jitter.push(pcm);
                        }
                        PlaybackCommand::Stop => {
                            let stats = jitter.stats();
                            if stats.pushed > 0 {
                                info!(
                                    pushed = stats.pushed,
                                    popped = stats.popped,
                                    underruns = stats.underruns,
                                    overflows = stats.overflows,
                                    "Playback stopped"
                                );
                            }
                            jitter.clear();
                            jitter.reset_stats();
                            silent_ticks = 0;
                            last_sample = 0;
                            in_silence = true;
                            speaker.stop().await;
                        }
                    }
                }
                _ = pacer.tick() => {
                    if let Some(mut pcm) = jitter.pop() {
                        silent_ticks = 0;
                        if in_silence {
                            fade_in_pcm16(&mut pcm, 80); // 5 ms ramp-in prevents resume clicks
                            in_silence = false;
                        }
                        if pcm.len() >= 2 {
                            let n = pcm.len();
                            last_sample = i16::from_le_bytes([pcm[n - 2], pcm[n - 1]]);
                        }
                        if !speaker.is_running()
                            && let Err(err) = speaker.start().await
                        {
                            warn!(%err, "Failed to start speaker playback");
                            jitter.clear();
                            last_sample = 0;
                            in_silence = true;
                            continue;
                        }
                        if let Err(err) = speaker.write_pcm(&pcm).await {
                            warn!(%err, "Speaker write failed; restarting playback");
                            last_sample = 0;
                            in_silence = true;
                            speaker.stop().await;
                        }
                    } else if speaker.is_running() {
                        // Feed clean silence (ramping down on the first frame) instead
                        // of starving pw-cat so brief gaps never pop or buzz PipeWire.
                        silent_ticks += 1;
                        if silent_ticks >= max_silent_ticks {
                            silent_ticks = 0;
                            last_sample = 0;
                            in_silence = true;
                            speaker.stop().await;
                        } else {
                            let res = if !in_silence && last_sample != 0 {
                                in_silence = true;
                                let mut ramp = silence_frame.clone();
                                fade_out_from_sample(&mut ramp, last_sample, 80);
                                last_sample = 0;
                                speaker.write_pcm(&ramp).await
                            } else {
                                in_silence = true;
                                speaker.write_pcm(&silence_frame).await
                            };
                            if let Err(err) = res {
                                warn!(%err, "Speaker silence write failed; stopping playback");
                                silent_ticks = 0;
                                last_sample = 0;
                                in_silence = true;
                                speaker.stop().await;
                            }
                        }
                    }
                }
            }
        }
        speaker.stop().await;
    })
}

fn fade_in_pcm16(pcm: &mut [u8], ramp_samples: usize) {
    let total = (pcm.len() / 2).min(ramp_samples);
    if total == 0 {
        return;
    }
    for i in 0..total {
        let s = i16::from_le_bytes([pcm[i * 2], pcm[i * 2 + 1]]);
        let gain = (i as f32) / (total as f32);
        let scaled = (f32::from(s) * gain).round() as i16;
        let bytes = scaled.to_le_bytes();
        pcm[i * 2] = bytes[0];
        pcm[i * 2 + 1] = bytes[1];
    }
}

fn fade_out_from_sample(pcm: &mut [u8], start_sample: i16, ramp_samples: usize) {
    let total = (pcm.len() / 2).min(ramp_samples);
    if total == 0 {
        return;
    }
    for i in 0..total {
        let gain = 1.0 - ((i + 1) as f32) / (total as f32);
        let scaled = (f32::from(start_sample) * gain).round() as i16;
        let bytes = scaled.to_le_bytes();
        pcm[i * 2] = bytes[0];
        pcm[i * 2 + 1] = bytes[1];
    }
}

fn stop_uplink_capture(task: &mut Option<JoinHandle<()>>) {
    if let Some(handle) = task.take() {
        handle.abort();
    }
}

fn spawn_uplink_capture(
    sock_path: String,
    frame_bytes: usize,
    is_muted: Arc<AtomicBool>,
    tx: mpsc::Sender<Vec<u8>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if is_muted.load(Ordering::Acquire) {
                break;
            }
            match UnixStream::connect(&sock_path).await {
                Ok(mut stream) => {
                    debug!(path = %sock_path, "Opened call.sock uplink capture");
                    let mut buf = vec![0u8; frame_bytes];
                    loop {
                        if is_muted.load(Ordering::Acquire) {
                            return;
                        }
                        match stream.read_exact(&mut buf).await {
                            Ok(_) => {
                                if is_muted.load(Ordering::Acquire) {
                                    return;
                                }
                                if tx.send(buf.clone()).await.is_err() {
                                    return;
                                }
                            }
                            Err(err) => {
                                warn!(%err, path = %sock_path, "call.sock read ended");
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    warn!(%err, path = %sock_path, "Failed to connect to call.sock; retrying");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    })
}
