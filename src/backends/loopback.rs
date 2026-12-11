//! Debug backend: every captured utterance is played straight back to the speaker.
//!
//! Needs no network and no credentials, so it proves the Dot's whole audio path
//! (mic hub, VAD, bridge link, speaker, ring, button, mute) in isolation.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::backends::modular::{PacedDownlink, UtteranceVad};
use crate::backends::{BackendError, BackendEvent, BoxFuture, VoiceBackend};
use crate::config::AppConfig;
use crate::protocol::SessionState;

struct LoopbackState {
    events: Option<mpsc::Sender<BackendEvent>>,
    call_active: bool,
    muted: bool,
    busy: bool,
    vad: UtteranceVad,
    task: Option<JoinHandle<()>>,
}

pub struct LoopbackBackend {
    frame_bytes: usize,
    frame_interval: Duration,
    state: Arc<Mutex<LoopbackState>>,
}

impl LoopbackBackend {
    pub fn new(config: AppConfig) -> Self {
        let lb = &config.backends.loopback;
        let vad = UtteranceVad::new(
            lb.vad_rms_threshold,
            lb.vad_silence_ms,
            lb.max_utterance_sec,
            config.pipewire.sample_rate,
            config.pipewire.channels,
        );
        Self {
            frame_bytes: config.pipewire.frame_bytes(),
            frame_interval: Duration::from_millis(u64::from(config.pipewire.frame_ms)),
            state: Arc::new(Mutex::new(LoopbackState {
                events: None,
                call_active: false,
                muted: false,
                busy: false,
                vad,
                task: None,
            })),
        }
    }

    async fn echo_utterance(
        state: Arc<Mutex<LoopbackState>>,
        events: Option<mpsc::Sender<BackendEvent>>,
        utterance: Vec<u8>,
        frame_bytes: usize,
        frame_interval: Duration,
    ) {
        info!(bytes = utterance.len(), "Loopback echoing utterance");
        if let Some(tx) = &events {
            let _ = tx
                .send(BackendEvent::State {
                    state: SessionState::Speaking,
                    reason: None,
                })
                .await;
        }

        let mut paced = PacedDownlink::new(frame_bytes, frame_interval);
        if paced.push(events.as_ref(), &utterance).await {
            paced.flush(events.as_ref()).await;
        }

        let mut guard = state.lock().await;
        guard.busy = false;
        guard.vad.reset();
        let still_active = guard.call_active;
        drop(guard);

        if still_active && let Some(tx) = &events {
            let _ = tx
                .send(BackendEvent::State {
                    state: SessionState::Listening,
                    reason: None,
                })
                .await;
        }
    }
}

impl VoiceBackend for LoopbackBackend {
    fn name(&self) -> &'static str {
        "loopback"
    }

    fn start(&self, events: mpsc::Sender<BackendEvent>) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            self.state.lock().await.events = Some(events);
            Ok(())
        })
    }

    fn start_call(&self) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            if guard.call_active {
                return Ok(());
            }
            if let Some(prev) = guard.task.take() {
                prev.abort();
            }
            guard.call_active = true;
            guard.busy = false;
            guard.vad.reset();
            let events = guard.events.clone();
            drop(guard);

            if let Some(tx) = events {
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
            let mut guard = self.state.lock().await;
            if let Some(task) = guard.task.take() {
                task.abort();
            }
            guard.call_active = false;
            guard.busy = false;
            guard.vad.reset();
            let events = guard.events.clone();
            drop(guard);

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
            let mut guard = self.state.lock().await;
            if !guard.call_active || guard.muted || guard.busy {
                return Ok(());
            }
            if let Some(utterance) = guard.vad.push_frame(&pcm) {
                guard.busy = true;
                let events = guard.events.clone();
                let state = Arc::clone(&self.state);
                let (fb, fi) = (self.frame_bytes, self.frame_interval);
                guard.task = Some(tokio::spawn(async move {
                    Self::echo_utterance(state, events, utterance, fb, fi).await;
                }));
            } else {
                debug!("Loopback VAD: no complete utterance yet");
            }
            Ok(())
        })
    }

    fn set_muted(&self, muted: bool) -> BoxFuture<'_, Result<(), BackendError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            guard.muted = muted;
            if muted {
                guard.vad.reset();
            }
            Ok(())
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            if let Some(task) = guard.task.take() {
                task.abort();
            }
            guard.call_active = false;
            guard.busy = false;
            guard.vad.reset();
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(val: i16, samples: usize) -> Vec<u8> {
        let mut b = Vec::with_capacity(samples * 2);
        for _ in 0..samples {
            b.extend_from_slice(&val.to_le_bytes());
        }
        b
    }

    fn test_backend() -> LoopbackBackend {
        let mut cfg = AppConfig::default();
        cfg.backends.loopback.vad_rms_threshold = 400.0;
        cfg.backends.loopback.vad_silence_ms = 60;
        cfg.backends.loopback.max_utterance_sec = 5.0;
        LoopbackBackend::new(cfg)
    }

    async fn next_event(rx: &mut mpsc::Receiver<BackendEvent>) -> BackendEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for backend event")
            .expect("events channel closed")
    }

    fn expect_state(ev: BackendEvent, want: SessionState) {
        match ev {
            BackendEvent::State { state, .. } => assert_eq!(state, want),
            other => panic!("expected state {want:?}, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn echoes_utterance_with_speaking_then_listening() {
        let backend = test_backend();
        let (tx, mut rx) = mpsc::channel(256);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        expect_state(next_event(&mut rx).await, SessionState::Listening);

        // 2 loud frames then 3 quiet (60 ms) frames: 5 frames, no pre-roll.
        let loud = tone(1000, 320);
        let quiet = tone(0, 320);
        let mut expected = Vec::new();
        for f in [&loud, &loud, &quiet, &quiet, &quiet] {
            expected.extend_from_slice(f);
            backend.send_uplink_pcm(f.clone()).await.unwrap();
        }

        expect_state(next_event(&mut rx).await, SessionState::Speaking);
        let mut echoed = Vec::new();
        loop {
            match next_event(&mut rx).await {
                BackendEvent::DownlinkPcm(f) => {
                    assert_eq!(f.len(), 640);
                    echoed.extend_from_slice(&f);
                }
                BackendEvent::State { state, .. } => {
                    assert_eq!(state, SessionState::Listening);
                    break;
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
        assert_eq!(echoed, expected);
        backend.shutdown().await;
    }

    #[tokio::test]
    async fn ignores_speech_while_busy_and_when_muted() {
        let backend = test_backend();
        let (tx, mut rx) = mpsc::channel(256);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        expect_state(next_event(&mut rx).await, SessionState::Listening);

        backend.set_muted(true).await.unwrap();
        for _ in 0..10 {
            backend.send_uplink_pcm(tone(1000, 320)).await.unwrap();
        }
        assert!(rx.try_recv().is_err(), "muted backend must not react");
        backend.set_muted(false).await.unwrap();

        // First utterance starts the echo; overlapping speech while busy is ignored.
        for f in [tone(1000, 320), tone(0, 320), tone(0, 320), tone(0, 320)] {
            backend.send_uplink_pcm(f).await.unwrap();
        }
        expect_state(next_event(&mut rx).await, SessionState::Speaking);
        for _ in 0..10 {
            backend.send_uplink_pcm(tone(1000, 320)).await.unwrap();
        }
        let mut frames = 0;
        loop {
            match next_event(&mut rx).await {
                BackendEvent::DownlinkPcm(_) => frames += 1,
                BackendEvent::State { state, .. } => {
                    assert_eq!(state, SessionState::Listening);
                    break;
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
        assert_eq!(frames, 4, "only the first utterance is echoed");
        backend.shutdown().await;
    }

    #[tokio::test]
    async fn stop_call_aborts_echo_and_reports_idle() {
        let backend = test_backend();
        let (tx, mut rx) = mpsc::channel(4096);
        backend.start(tx).await.unwrap();
        backend.start_call().await.unwrap();
        expect_state(next_event(&mut rx).await, SessionState::Listening);

        // Long utterance (~1.5 s of echo) so the task is still pacing when we stop.
        for _ in 0..75 {
            backend.send_uplink_pcm(tone(1000, 320)).await.unwrap();
        }
        for _ in 0..3 {
            backend.send_uplink_pcm(tone(0, 320)).await.unwrap();
        }
        expect_state(next_event(&mut rx).await, SessionState::Speaking);
        backend.stop_call("test".into()).await.unwrap();

        loop {
            match next_event(&mut rx).await {
                BackendEvent::DownlinkPcm(_) => {}
                BackendEvent::State { state, reason } => {
                    assert_eq!(state, SessionState::Idle);
                    assert_eq!(reason.as_deref(), Some("test"));
                    break;
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, BackendEvent::State { .. }),
                "aborted task must not emit further states: {ev:?}"
            );
        }
        backend.shutdown().await;
    }
}
