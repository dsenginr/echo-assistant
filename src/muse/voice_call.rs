// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6):
// linux/src/musegadget/voice_gate.py and linux/src/musegadget/voice_call.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Realtime voice calls over Noise (`POST /voice/realtime` and `POST /voice/end-call`, M8).
//!
//! Ports the SDK's [`ReplyGate`] (provider-audio fencing on interruption/barge-in)
//! and [`RealtimeVoiceCall`] (half-duplex by default, optional full-duplex barge-in,
//! 24 kHz mono PCM16LE in 960-sample / 40 ms frames, 45 s idle and 300 s overall
//! limits, `end_call_stop` capability offer, and explicit `POST /voice/end-call`
//! teardown).

use std::collections::{HashMap, HashSet, VecDeque};
use std::f64::consts::PI;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::backends::muse::resample_sinc_i16;
use crate::protocol::compute_pcm16_rms;

use super::connection::StreamingRequest;
use super::link::{LinkError, LinkSession, Reply as LinkReply};

/// Wire sample rate of Muse realtime voice calls (24 kHz mono PCM16LE).
pub const VOICE_SAMPLE_RATE: u32 = 24_000;
/// Maximum input frame length (40 ms at 24 kHz).
pub const VOICE_FRAME_SAMPLES: usize = 960;
/// Maximum input frame byte length (`960 * 2`).
pub const VOICE_FRAME_BYTES: usize = VOICE_FRAME_SAMPLES * 2;
/// Duration of one 960-sample frame (40 ms).
pub const VOICE_FRAME_DURATION: Duration = Duration::from_millis(40);
/// Largest decoded audio delta accepted from Muse (4 s at 24 kHz mono PCM16).
pub const MAX_AUDIO_BYTES: usize = (VOICE_SAMPLE_RATE as usize) * 2 * 4;
/// Largest buffered playback backlog (5 s at 24 kHz mono PCM16).
pub const MAX_PLAYBACK_BYTES: usize = (VOICE_SAMPLE_RATE as usize) * 2 * 5;
/// Maximum NDJSON event line length (covers 4 s base64 audio + JSON envelope).
pub const MAX_VOICE_LINE_BYTES: usize = 512 * 1024;
/// Maximum distinct provider / caller IDs tracked per call (`MAX_IDS`).
pub const MAX_IDS: usize = 128;
/// Maximum concurrent active turns (`MAX_TRACKED_TURNS`).
pub const MAX_TRACKED_TURNS: usize = 64;
/// Maximum settled turns retained (`MAX_SETTLED_TURNS`).
pub const MAX_SETTLED_TURNS: usize = 1024;
/// Default call readiness deadline (`READY_TIMEOUT_S`).
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(35);
/// Default idle timeout when no turn is active (`idle_timeout`).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Default overall call cap (`overall_timeout`).
pub const DEFAULT_OVERALL_TIMEOUT: Duration = Duration::from_secs(300);
/// Default teardown deadline (`cleanup_timeout`).
pub const DEFAULT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Half-duplex settle guard after Muse finishes speaking (`SETTLE_SECONDS`).
pub const SETTLE_DURATION: Duration = Duration::from_millis(200);
/// Audible RMS threshold used by the SDK (`pcm_rms >= 300`).
pub const AUDIBLE_RMS_THRESHOLD: f64 = 300.0;

/// Capability offer advertising `session_control` `stop` handling (`END_CALL_STOP_OFFER`).
pub fn end_call_stop_offer() -> Value {
    json!({
        "type": "hatch.voice.capability.offer",
        "end_call_stop": 1,
    })
}

/// Errors produced by realtime voice call protocol validation or transport.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VoiceCallError {
    #[error("Muse link error: {0}")]
    Link(#[from] LinkError),
    #[error("voice stream HTTP {0}")]
    HttpStatus(u16),
    #[error("invalid voice protocol event: {0}")]
    Protocol(String),
    #[error("voice call failed: {0}")]
    SessionFailed(String),
    #[error("voice readiness timed out")]
    ReadyTimeout,
    #[error("voice end-call was not acknowledged")]
    EndCallNotAcknowledged,
}

// ---------------------------------------------------------------------------
// ReplyGate (exact port of linux/src/musegadget/voice_gate.py)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderState {
    Stale,
    Waiting,
    Playing,
    Continuing,
}

/// Gate decision for inbound audio or transcript events (`DROP`, `HOLD`, `PLAY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    Drop,
    Hold,
    Play,
}

/// Validate a protocol identifier: non-empty string without NUL, `<= 128` UTF-8 bytes.
pub fn identifier(value: Option<&Value>) -> Option<String> {
    let s = value?.as_str()?;
    if s.is_empty() || s.contains('\0') || s.len() > 128 {
        return None;
    }
    Some(s.to_string())
}

/// Extract the CAVD provider response ID (`continuous_audio_video.delta` only).
pub fn provider_id(event: &Value) -> Option<String> {
    if event.get("type").and_then(Value::as_str) != Some("continuous_audio_video.delta") {
        return None;
    }
    identifier(event.get("response_id"))
}

/// Provider-audio fencing after local or server-side interruption (SDK `ReplyGate`).
#[derive(Debug, Default)]
pub struct ReplyGate {
    ids: HashMap<String, ProviderState>,
    items: HashSet<String>,
    fenced: bool,
    item: Option<String>,
    confirmed: bool,
    blocked: bool,
    turn_fresh: bool,
    flush_playing: bool,
    flush_waiting: bool,
    open_response: Option<String>,
    words_fenced: bool,
    words_ids: Vec<String>,
}

impl ReplyGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn interrupt(&mut self, item: Option<String>) {
        self.fenced = true;
        self.words_fenced = true;
        for state in self.ids.values_mut() {
            *state = ProviderState::Stale;
        }
        self.item = item;
        self.confirmed = false;
        self.blocked = false;
        self.turn_fresh = false;
        self.open_response = None;
        self.flush_playing = true;
        self.flush_waiting = true;
    }

    fn replace(&mut self, from: &[ProviderState], target: ProviderState) {
        for state in self.ids.values_mut() {
            if from.contains(state) {
                *state = target;
            }
        }
    }

    fn has(&self, states: &[ProviderState]) -> bool {
        self.ids.values().any(|s| states.contains(s))
    }

    pub fn waiting(&self) -> bool {
        self.has(&[ProviderState::Waiting])
    }

    pub fn playing(&self) -> bool {
        self.has(&[ProviderState::Playing, ProviderState::Continuing])
    }

    pub fn holding(&self) -> bool {
        self.fenced && self.item.is_some() && !self.blocked && !self.confirmed
    }

    pub fn confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn open_response(&self) -> Option<&str> {
        self.open_response.as_deref()
    }

    pub fn take_flush(&mut self) -> (bool, bool) {
        let flags = (self.flush_playing, self.flush_waiting);
        self.flush_playing = false;
        self.flush_waiting = false;
        flags
    }

    pub fn event(&mut self, event: &Value) -> Result<(), VoiceCallError> {
        let Some(kind) = event.get("type").and_then(Value::as_str) else {
            return Ok(());
        };
        match kind {
            "input_audio_buffer.speech_started" => {
                let item = identifier(event.get("item_id"));
                if let Some(ref id) = item {
                    if self.items.contains(id) {
                        return Ok(());
                    }
                    if self.items.len() == MAX_IDS {
                        return Err(VoiceCallError::Protocol(
                            "too many caller input identities".into(),
                        ));
                    }
                    self.items.insert(id.clone());
                }
                self.interrupt(item);
            }
            "hatch.voice.turn_started" => {
                let item = identifier(event.get("item_id"));
                let sub = identifier(event.get("submission_message_id"));
                let (Some(cur_item), Some(item), Some(_)) = (self.item.as_deref(), item, sub)
                else {
                    return Ok(());
                };
                if item != cur_item {
                    self.flush_waiting |= self.waiting();
                    self.flush_playing |= self.has(&[ProviderState::Continuing]);
                    self.replace(
                        &[ProviderState::Waiting, ProviderState::Continuing],
                        ProviderState::Stale,
                    );
                    self.blocked = true;
                    self.turn_fresh = false;
                    return Ok(());
                }
                let had_reply = self.waiting() || self.playing();
                self.replace(
                    &[ProviderState::Waiting, ProviderState::Continuing],
                    ProviderState::Playing,
                );
                self.confirmed = true;
                self.blocked = false;
                self.turn_fresh = !had_reply;
            }
            "hatch.voice.input_suppressed" => {
                if let Some(cur) = self.item.as_deref()
                    && identifier(event.get("item_id")).as_deref() == Some(cur)
                {
                    self.interrupt(None);
                }
            }
            "response.created" | "response.done" | "response.completed" => {
                if kind == "response.created" {
                    self.words_fenced = false;
                    self.words_ids.clear();
                }
                let response_id = event
                    .get("response")
                    .and_then(Value::as_object)
                    .and_then(|r| identifier(r.get("id")));
                if let Some(rid) = response_id {
                    if kind == "response.created" {
                        self.open_response = Some(rid);
                    } else if self.open_response.as_deref() == Some(rid.as_str()) {
                        self.open_response = None;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn words(&self) -> GateVerdict {
        if self.words_fenced {
            return GateVerdict::Drop;
        }
        if !self.words_ids.is_empty() {
            let mut any_playing = false;
            let mut any_waiting = false;
            for rid in &self.words_ids {
                match self.ids.get(rid).copied() {
                    Some(ProviderState::Playing | ProviderState::Continuing) => any_playing = true,
                    Some(ProviderState::Waiting) => any_waiting = true,
                    _ => {}
                }
            }
            if any_playing {
                return GateVerdict::Play;
            }
            return if any_waiting {
                GateVerdict::Hold
            } else {
                GateVerdict::Drop
            };
        }
        if self.fenced && (self.item.is_none() || self.blocked) {
            return GateVerdict::Drop;
        }
        if self.holding() {
            GateVerdict::Hold
        } else {
            GateVerdict::Play
        }
    }

    pub fn audio(&mut self, event: &Value) -> Result<GateVerdict, VoiceCallError> {
        let Some(rid) = provider_id(event) else {
            return Ok(if self.fenced {
                GateVerdict::Drop
            } else {
                GateVerdict::Play
            });
        };
        if let Some(state) = self.ids.get(&rid).copied() {
            return Ok(match state {
                ProviderState::Waiting => GateVerdict::Hold,
                ProviderState::Stale => GateVerdict::Drop,
                ProviderState::Playing | ProviderState::Continuing => GateVerdict::Play,
            });
        }
        if self.ids.len() == MAX_IDS {
            return Err(VoiceCallError::Protocol(
                "too many provider response identities".into(),
            ));
        }
        let state = if !self.fenced {
            ProviderState::Playing
        } else if self.item.is_none() || self.blocked {
            ProviderState::Stale
        } else if self.confirmed {
            self.flush_playing |= self.playing();
            self.replace(
                &[ProviderState::Playing, ProviderState::Continuing],
                ProviderState::Stale,
            );
            let next = if self.turn_fresh {
                ProviderState::Playing
            } else {
                ProviderState::Continuing
            };
            self.turn_fresh = false;
            next
        } else {
            self.flush_waiting |= self.waiting();
            self.replace(&[ProviderState::Waiting], ProviderState::Stale);
            ProviderState::Waiting
        };
        self.ids.insert(rid.clone(), state);
        self.words_ids.push(rid);
        Ok(match state {
            ProviderState::Waiting => GateVerdict::Hold,
            ProviderState::Stale => GateVerdict::Drop,
            ProviderState::Playing | ProviderState::Continuing => GateVerdict::Play,
        })
    }
}

// ---------------------------------------------------------------------------
// Audio event decoding & 16 kHz <-> 24 kHz resampling helpers
// ---------------------------------------------------------------------------

/// Decode PCM16LE mono 24 kHz audio from a realtime voice event (`audio_from_event`).
pub fn audio_from_event(event: &Value) -> Result<Option<Vec<u8>>, VoiceCallError> {
    let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
    let encoded = match kind {
        "continuous_audio_video.delta" => {
            let Some(audio) = event.get("audio_delta") else {
                return Ok(None);
            };
            if audio.is_null() {
                return Ok(None);
            }
            let Some(audio_obj) = audio.as_object() else {
                return Err(VoiceCallError::Protocol("invalid audio delta".into()));
            };
            if let Some(fmt) = audio_obj.get("format")
                && !fmt.is_null()
            {
                let Some(fmt_obj) = fmt.as_object() else {
                    return Err(VoiceCallError::Protocol(
                        "unsupported audio format; expected PCM16LE mono 24 kHz".into(),
                    ));
                };
                let fmt_type = match fmt_obj.get("type") {
                    None | Some(Value::Null) => "",
                    Some(Value::String(s)) => s.as_str(),
                    Some(_) => {
                        return Err(VoiceCallError::Protocol(
                            "unsupported audio format; expected PCM16LE mono 24 kHz".into(),
                        ));
                    }
                };
                let rate_ok = fmt_obj.get("rate").and_then(Value::as_u64)
                    == Some(u64::from(VOICE_SAMPLE_RATE));
                if !matches!(fmt_type, "" | "audio/pcm") || !rate_ok {
                    return Err(VoiceCallError::Protocol(
                        "unsupported audio format; expected PCM16LE mono 24 kHz".into(),
                    ));
                }
            }
            if let Some(ch) = audio_obj.get("num_channels")
                && !ch.is_null()
                && ch.as_u64() != Some(1)
            {
                return Err(VoiceCallError::Protocol("voice audio must be mono".into()));
            }
            audio_obj.get("audio_frames")
        }
        "response.output_audio.delta" | "response.audio.delta" => event.get("delta"),
        _ => return Ok(None),
    };

    let Some(b64) = encoded.and_then(Value::as_str) else {
        return Err(VoiceCallError::Protocol(
            "invalid or oversized audio delta".into(),
        ));
    };
    let max_b64 = MAX_AUDIO_BYTES.div_ceil(3) * 4;
    if b64.len() > max_b64 {
        return Err(VoiceCallError::Protocol(
            "invalid or oversized audio delta".into(),
        ));
    }
    let pcm = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| VoiceCallError::Protocol("invalid audio base64".into()))?;
    if !pcm.len().is_multiple_of(2) || pcm.len() > MAX_AUDIO_BYTES {
        return Err(VoiceCallError::Protocol(
            "invalid PCM16 audio length".into(),
        ));
    }
    Ok(Some(pcm))
}

/// Resample mono PCM16LE bytes from `src_rate` to `dst_rate` using the windowed-sinc filter.
pub fn resample_pcm16_bytes(pcm: &[u8], src_rate: u32, dst_rate: u32) -> Vec<u8> {
    if pcm.is_empty() || src_rate == dst_rate {
        return pcm.to_vec();
    }
    let samples: Vec<i16> = pcm
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| i16::from_le_bytes(*c))
        .collect();
    resample_sinc_i16(&samples, src_rate, dst_rate)
}

/// Upsample satellite 16 kHz mono PCM16LE to Muse realtime 24 kHz mono PCM16LE.
pub fn resample_16k_to_24k(pcm_16k: &[u8]) -> Vec<u8> {
    resample_pcm16_bytes(pcm_16k, 16_000, VOICE_SAMPLE_RATE)
}

/// Downsample Muse realtime 24 kHz mono PCM16LE to satellite 16 kHz mono PCM16LE.
pub fn resample_24k_to_16k(pcm_24k: &[u8]) -> Vec<u8> {
    resample_pcm16_bytes(pcm_24k, VOICE_SAMPLE_RATE, 16_000)
}

const STREAM_SINC_HALF_TAPS: usize = 12;
const STREAM_SINC_TAPS: usize = STREAM_SINC_HALF_TAPS * 2;
const STREAM_SINC_CUTOFF_GUARD: f64 = 0.95;

#[inline]
fn stream_sinc(x: f64) -> f64 {
    if x.abs() < 1e-12 {
        1.0
    } else {
        let px = PI * x;
        px.sin() / px
    }
}

#[inline]
fn stream_blackman(u: f64) -> f64 {
    0.42 + 0.5 * (PI * u).cos() + 0.08 * (2.0 * PI * u).cos()
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

/// Stateful Blackman-windowed sinc resampler for continuous mono PCM16LE
/// streams (preserves overlap history and continuous sample phase across chunk
/// boundaries so realtime audio has no clicks or dropped samples).
///
/// Uses a precomputed polyphase FIR table for small rational ratios (such as
/// 24 kHz <-> 16 kHz: 2 or 3 phases) so the hot loop performs zero trig calls.
#[derive(Debug, Clone)]
pub struct StreamingSincResampler {
    src_rate: u32,
    dst_rate: u32,
    step: f64,
    cutoff: f64,
    buf: Vec<i16>,
    pos: f64,
    polyphase: Option<Vec<[f32; STREAM_SINC_TAPS]>>,
    step_num: usize,
    num_phases: usize,
    in_idx: usize,
    phase_rem: usize,
    carry_byte: Option<u8>,
}

impl StreamingSincResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Self {
        let step = if dst_rate == 0 {
            1.0
        } else {
            f64::from(src_rate) / f64::from(dst_rate)
        };
        let cutoff = if src_rate == 0 {
            STREAM_SINC_CUTOFF_GUARD
        } else {
            (f64::from(dst_rate) / f64::from(src_rate)).min(1.0) * STREAM_SINC_CUTOFF_GUARD
        };

        let (polyphase, step_num, num_phases) =
            if src_rate > 0 && dst_rate > 0 && src_rate != dst_rate {
                let g = gcd_u32(src_rate, dst_rate);
                let num = (src_rate / g) as usize;
                let den = (dst_rate / g) as usize;
                if den <= 16 {
                    let half_f = STREAM_SINC_HALF_TAPS as f64;
                    let half_i = STREAM_SINC_HALF_TAPS as isize;
                    let mut phases = Vec::with_capacity(den);
                    for p in 0..den {
                        let frac = (p as f64) / (den as f64);
                        let mut raw = [0.0_f64; STREAM_SINC_TAPS];
                        let mut sum = 0.0_f64;
                        for (k, slot) in raw.iter_mut().enumerate() {
                            let offset = (k as isize) - (half_i - 1);
                            let delta = frac - (offset as f64);
                            let u = delta / half_f;
                            if u.abs() < 1.0 {
                                let w = stream_sinc(delta * cutoff) * stream_blackman(u);
                                *slot = w;
                                sum += w;
                            }
                        }
                        let mut norm = [0.0_f32; STREAM_SINC_TAPS];
                        if sum.abs() > 1e-12 {
                            for (dst, &w) in norm.iter_mut().zip(&raw) {
                                *dst = (w / sum) as f32;
                            }
                        }
                        phases.push(norm);
                    }
                    (Some(phases), num, den)
                } else {
                    (None, 1, 1)
                }
            } else {
                (None, 1, 1)
            };

        Self {
            src_rate,
            dst_rate,
            step,
            cutoff,
            buf: vec![0; STREAM_SINC_HALF_TAPS],
            pos: STREAM_SINC_HALF_TAPS as f64,
            polyphase,
            step_num,
            num_phases,
            in_idx: STREAM_SINC_HALF_TAPS,
            phase_rem: 0,
            carry_byte: None,
        }
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.buf.resize(STREAM_SINC_HALF_TAPS, 0);
        self.pos = STREAM_SINC_HALF_TAPS as f64;
        self.in_idx = STREAM_SINC_HALF_TAPS;
        self.phase_rem = 0;
        self.carry_byte = None;
    }

    pub fn push(&mut self, pcm_le: &[u8]) -> Vec<u8> {
        if self.src_rate == self.dst_rate || self.src_rate == 0 || self.dst_rate == 0 {
            return pcm_le.to_vec();
        }
        let mut iter = pcm_le.iter().copied();
        if let Some(prev) = self.carry_byte.take() {
            if let Some(next) = iter.next() {
                self.buf.push(i16::from_le_bytes([prev, next]));
            } else {
                self.carry_byte = Some(prev);
                return Vec::new();
            }
        }
        while let Some(lo) = iter.next() {
            if let Some(hi) = iter.next() {
                self.buf.push(i16::from_le_bytes([lo, hi]));
            } else {
                self.carry_byte = Some(lo);
            }
        }
        self.drain_ready()
    }

    pub fn flush(&mut self) -> Vec<u8> {
        if self.src_rate == self.dst_rate || self.src_rate == 0 || self.dst_rate == 0 {
            self.reset();
            return Vec::new();
        }
        self.buf.resize(self.buf.len() + STREAM_SINC_HALF_TAPS, 0);
        let out = self.drain_ready();
        self.reset();
        out
    }

    fn drain_ready(&mut self) -> Vec<u8> {
        if let Some(phases) = &self.polyphase {
            let mut out = Vec::new();
            while self.in_idx + STREAM_SINC_HALF_TAPS < self.buf.len() {
                let start = self.in_idx - (STREAM_SINC_HALF_TAPS - 1);
                let weights = &phases[self.phase_rem];
                let window = &self.buf[start..start + STREAM_SINC_TAPS];
                let mut acc = 0.0_f32;
                for (&s, &w) in window.iter().zip(weights.iter()) {
                    acc += f32::from(s) * w;
                }
                let sample = acc.round().clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
                out.extend_from_slice(&sample.to_le_bytes());

                let next_phase = self.phase_rem + self.step_num;
                self.in_idx += next_phase / self.num_phases;
                self.phase_rem = next_phase % self.num_phases;
            }
            let drop_n = self.in_idx.saturating_sub(STREAM_SINC_HALF_TAPS);
            if drop_n > 0 {
                self.buf.drain(..drop_n);
                self.in_idx -= drop_n;
            }
            return out;
        }

        let half_i = STREAM_SINC_HALF_TAPS as isize;
        let half_f = STREAM_SINC_HALF_TAPS as f64;
        let mut out = Vec::new();
        while self.pos + half_f < (self.buf.len() as f64) {
            let center = self.pos.floor() as isize;
            let start = (center - half_i + 1).max(0);
            let end = (center + half_i).min((self.buf.len() - 1) as isize);

            let mut acc = 0.0_f64;
            let mut weight_sum = 0.0_f64;
            for j in start..=end {
                let delta = self.pos - (j as f64);
                let u = delta / half_f;
                if u.abs() >= 1.0 {
                    continue;
                }
                let w = stream_sinc(delta * self.cutoff) * stream_blackman(u);
                acc += f64::from(self.buf[j as usize]) * w;
                weight_sum += w;
            }
            let val = if weight_sum.abs() > 1e-12 {
                acc / weight_sum
            } else {
                0.0
            };
            let sample = val.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
            out.extend_from_slice(&sample.to_le_bytes());
            self.pos += self.step;
        }
        let drop_n = ((self.pos.floor() as isize) - half_i).max(0) as usize;
        if drop_n > 0 {
            self.buf.drain(..drop_n);
            self.pos -= drop_n as f64;
        }
        out
    }
}

/// Shared synchronization between [`run_realtime_call`] and the downlink audio
/// pacer: anchors half-duplex mic gating at actual paced playback time (rather
/// than network receive time) and propagates barge-in flushes out-of-band.
#[derive(Debug)]
pub struct PlaybackSync {
    epoch: Instant,
    playing_until_ms: AtomicU64,
    flush_gen: AtomicU64,
}

impl Default for PlaybackSync {
    fn default() -> Self {
        Self::new()
    }
}

impl PlaybackSync {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            playing_until_ms: AtomicU64::new(0),
            flush_gen: AtomicU64::new(0),
        }
    }

    /// Record that an audible frame was just handed to the speaker and will
    /// remain audible (including downstream jitter/PipeWire latency and settle)
    /// for `hold`.
    pub fn note_paced_audible(&self, hold: Duration) {
        let elapsed = Instant::now()
            .saturating_duration_since(self.epoch)
            .as_millis() as u64;
        let target = elapsed.saturating_add(hold.as_millis() as u64);
        self.playing_until_ms.fetch_max(target, Ordering::Release);
    }

    pub fn clear_playback(&self) {
        self.playing_until_ms.store(0, Ordering::Release);
    }

    pub fn is_playing(&self, now: Instant) -> bool {
        let until = self.playing_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return false;
        }
        let elapsed = now.saturating_duration_since(self.epoch).as_millis() as u64;
        elapsed < until
    }

    pub fn bump_flush(&self) -> u64 {
        self.clear_playback();
        self.flush_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn flush_gen(&self) -> u64 {
        self.flush_gen.load(Ordering::Acquire)
    }
}

/// Format a `SystemTime` as ISO-8601 UTC with millisecond precision (`+00:00`),
/// matching Python's `datetime.now(timezone.utc).isoformat(timespec="milliseconds")`.
pub fn format_utc_millis(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = dur.as_secs() as libc::time_t;
    let millis = dur.subsec_millis();
    // SAFETY: `libc::tm` is POD and populated by `gmtime_r`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::gmtime_r(&secs, &mut tm) };
    if ptr.is_null() {
        return format!("1970-01-01T00:00:00.{millis:03}+00:00");
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{millis:03}+00:00",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

// ---------------------------------------------------------------------------
// NDJSON line decoder for `/voice/realtime`
// ---------------------------------------------------------------------------

struct VoiceNdjsonDecoder {
    buf: Vec<u8>,
}

impl VoiceNdjsonDecoder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Value>, VoiceCallError> {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_VOICE_LINE_BYTES && !self.buf.contains(&b'\n') {
            return Err(VoiceCallError::Protocol(
                "voice NDJSON event exceeds size limit".into(),
            ));
        }
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            if line.len() > MAX_VOICE_LINE_BYTES {
                return Err(VoiceCallError::Protocol(
                    "voice NDJSON event exceeds size limit".into(),
                ));
            }
            if line.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_slice(&line)
                .map_err(|_| VoiceCallError::Protocol("malformed JSON on voice stream".into()))?;
            if !val.is_object() {
                return Err(VoiceCallError::Protocol(
                    "voice event must be a JSON object".into(),
                ));
            }
            out.push(val);
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Option<Value>, VoiceCallError> {
        while matches!(self.buf.last(), Some(b'\n' | b'\r')) {
            self.buf.pop();
        }
        if self.buf.is_empty() {
            return Ok(None);
        }
        if self.buf.len() > MAX_VOICE_LINE_BYTES {
            return Err(VoiceCallError::Protocol(
                "voice NDJSON event exceeds size limit".into(),
            ));
        }
        let val: Value = serde_json::from_slice(&self.buf)
            .map_err(|_| VoiceCallError::Protocol("malformed trailing voice JSON".into()))?;
        self.buf.clear();
        if !val.is_object() {
            return Err(VoiceCallError::Protocol(
                "voice event must be a JSON object".into(),
            ));
        }
        Ok(Some(val))
    }
}

// ---------------------------------------------------------------------------
// Transport traits (LinkSession in production, scripted fake in tests)
// ---------------------------------------------------------------------------

type BoxedFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Bidirectional NDJSON stream backing `POST /voice/realtime`.
pub trait VoiceStream: Send + Sync {
    fn send_body<'a>(&'a self, data: &'a [u8]) -> BoxedFuture<'a, Result<(), LinkError>>;
    fn wait_response(&self) -> BoxedFuture<'_, Result<u16, LinkError>>;
    fn read_chunk(&self) -> BoxedFuture<'_, Result<Option<Vec<u8>>, LinkError>>;
    fn half_close(&self) -> BoxedFuture<'_, Result<(), LinkError>>;
    fn close(&self) -> BoxedFuture<'_, ()>;
}

impl VoiceStream for StreamingRequest {
    fn send_body<'a>(&'a self, data: &'a [u8]) -> BoxedFuture<'a, Result<(), LinkError>> {
        Box::pin(async move { Ok(StreamingRequest::send_body(self, data, false).await?) })
    }

    fn wait_response(&self) -> BoxedFuture<'_, Result<u16, LinkError>> {
        Box::pin(async move { Ok(StreamingRequest::wait_response(self).await?) })
    }

    fn read_chunk(&self) -> BoxedFuture<'_, Result<Option<Vec<u8>>, LinkError>> {
        Box::pin(async move { Ok(StreamingRequest::read(self).await?) })
    }

    fn half_close(&self) -> BoxedFuture<'_, Result<(), LinkError>> {
        Box::pin(async move { Ok(StreamingRequest::half_close(self).await?) })
    }

    fn close(&self) -> BoxedFuture<'_, ()> {
        Box::pin(async move { StreamingRequest::close(self).await })
    }
}

/// Session operations required by [`RealtimeVoiceCall`].
pub trait VoiceCallPort: Send + Sync {
    fn device_id(&self) -> String;
    fn open_voice_stream<'a>(
        &'a self,
        call_id: &'a str,
    ) -> BoxedFuture<'a, Result<Arc<dyn VoiceStream>, LinkError>>;
    fn end_voice_call<'a>(
        &'a self,
        body: &'a Value,
        timeout: Duration,
    ) -> BoxedFuture<'a, Result<LinkReply, LinkError>>;
}

impl VoiceCallPort for LinkSession {
    fn device_id(&self) -> String {
        self.node_id().to_string()
    }

    fn open_voice_stream<'a>(
        &'a self,
        call_id: &'a str,
    ) -> BoxedFuture<'a, Result<Arc<dyn VoiceStream>, LinkError>> {
        Box::pin(async move {
            let stream = self.open_voice_realtime(call_id).await?;
            Ok(Arc::new(stream) as Arc<dyn VoiceStream>)
        })
    }

    fn end_voice_call<'a>(
        &'a self,
        body: &'a Value,
        timeout: Duration,
    ) -> BoxedFuture<'a, Result<LinkReply, LinkError>> {
        Box::pin(async move { LinkSession::end_voice_call(self, body, timeout).await })
    }
}

// ---------------------------------------------------------------------------
// Call options & lifecycle events
// ---------------------------------------------------------------------------

/// Configuration for one [`RealtimeVoiceCall`].
#[derive(Debug, Clone)]
pub struct VoiceCallConfig {
    /// Optional thread/chat ID (e.g. dedicated Dot chat; server may reject or confirm).
    pub thread_id: Option<String>,
    /// Gate uplink while Muse is speaking (`true` by default; `false` for full-duplex barge-in).
    pub half_duplex: bool,
    pub idle_timeout: Duration,
    pub overall_timeout: Duration,
    pub ready_timeout: Duration,
    pub cleanup_timeout: Duration,
    /// Optional playback-anchored half-duplex & out-of-band flush coordinator.
    pub playback_sync: Option<Arc<PlaybackSync>>,
}

impl Default for VoiceCallConfig {
    fn default() -> Self {
        Self {
            thread_id: None,
            half_duplex: true,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            overall_timeout: DEFAULT_OVERALL_TIMEOUT,
            ready_timeout: DEFAULT_READY_TIMEOUT,
            cleanup_timeout: DEFAULT_CLEANUP_TIMEOUT,
            playback_sync: None,
        }
    }
}

/// High-level events emitted by [`RealtimeVoiceCall`] to the backend/caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealtimeEvent {
    /// `hatch.voice.session` confirmed the call is ready.
    Ready {
        session_id: String,
        thread_id: Option<String>,
    },
    /// Accepted 24 kHz mono PCM16LE audio from Muse ready for playback.
    Audio24k(Vec<u8>),
    /// Muse interrupted/flushed queued playback (barge-in).
    PlaybackFlushed,
    /// Muse started/finished working on a caller turn.
    Working(bool),
}

/// How a [`RealtimeVoiceCall`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceCallSummary {
    pub call_id: String,
    pub session_id: Option<String>,
    pub thread_id: Option<String>,
    pub reason: String,
    pub end_call_acknowledged: bool,
}

// ---------------------------------------------------------------------------
// RealtimeVoiceCall
// ---------------------------------------------------------------------------

struct CallState {
    call_id: String,
    started_at: SystemTime,
    started_mono: Instant,
    ready: bool,
    session_id: Option<String>,
    thread_id: Option<String>,
    held: bool,
    remote_ended: bool,
    admission_sent: bool,
    end_call_acknowledged: bool,
    advisory_errors: usize,
    active_turns: Vec<(String, String)>, // (submission_id, item_id) in insertion order
    settled_turns: HashMap<String, String>,
    gate: ReplyGate,
    held_pcm: Vec<Vec<u8>>,
    held_bytes: usize,
    received_audio: bool,
    playing_until: Option<Instant>,
    last_activity: Instant,
    working: bool,
    reason: Option<String>,
}

impl CallState {
    fn new(thread_id: Option<String>, now_sys: SystemTime, now_mono: Instant) -> Self {
        Self {
            call_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            started_at: now_sys,
            started_mono: now_mono,
            ready: false,
            session_id: None,
            thread_id,
            held: false,
            remote_ended: false,
            admission_sent: false,
            end_call_acknowledged: false,
            advisory_errors: 0,
            active_turns: Vec::new(),
            settled_turns: HashMap::new(),
            gate: ReplyGate::new(),
            held_pcm: Vec::new(),
            held_bytes: 0,
            received_audio: false,
            playing_until: None,
            last_activity: now_mono,
            working: false,
            reason: None,
        }
    }

    fn is_gated(&self, half_duplex: bool, now: Instant, sync: Option<&PlaybackSync>) -> bool {
        self.remote_ended
            || self.held
            || (half_duplex
                && (self
                    .playing_until
                    .is_some_and(|until| now < until + SETTLE_DURATION)
                    || sync.is_some_and(|s| s.is_playing(now))))
    }

    fn confirm_session(&mut self, event: &Value, now: Instant) -> Result<(), VoiceCallError> {
        let cid = event.get("call_id").and_then(Value::as_str);
        if self.ready || cid != Some(self.call_id.as_str()) {
            return Err(VoiceCallError::Protocol(
                "duplicate or mismatched voice call identity".into(),
            ));
        }
        let session_id = event
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                VoiceCallError::Protocol("voice readiness is missing session identity".into())
            })?
            .to_string();

        let thread_id = match event.get("thread_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
            Some(_) => {
                return Err(VoiceCallError::Protocol(
                    "invalid voice thread identity".into(),
                ));
            }
        };
        if let Some(expected) = &self.thread_id
            && thread_id.as_deref() != Some(expected.as_str())
        {
            return Err(VoiceCallError::Protocol(
                "voice thread identity mismatch".into(),
            ));
        }

        self.session_id = Some(session_id);
        self.thread_id = thread_id;
        self.last_activity = now;
        self.ready = true;
        Ok(())
    }

    fn track_turn(&mut self, event: &Value, now: Instant) -> Result<bool, VoiceCallError> {
        let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "hatch.voice.turn_started" {
            let message_id = identifier(event.get("submission_message_id"))
                .ok_or_else(|| VoiceCallError::Protocol("invalid voice turn identity".into()))?;
            let item_id = identifier(event.get("item_id"))
                .ok_or_else(|| VoiceCallError::Protocol("invalid voice turn identity".into()))?;
            let prev = self
                .active_turns
                .iter()
                .find(|(k, _)| k == &message_id)
                .map(|(_, v)| v.as_str())
                .or_else(|| self.settled_turns.get(&message_id).map(String::as_str));
            if let Some(prev) = prev {
                if prev != item_id {
                    return Err(VoiceCallError::Protocol(
                        "conflicting voice turn identity".into(),
                    ));
                }
                return Ok(true);
            }
            if self.active_turns.len() >= MAX_TRACKED_TURNS {
                return Err(VoiceCallError::Protocol(
                    "too many active voice turns".into(),
                ));
            }
            self.active_turns.push((message_id, item_id));
            self.last_activity = now;
            return Ok(true);
        }

        let Some(message_id) = identifier(event.get("response_message_id")) else {
            return Ok(false);
        };
        let Some(item_id) = self
            .active_turns
            .iter()
            .find(|(k, _)| k == &message_id)
            .map(|(_, v)| v.clone())
        else {
            return Ok(false);
        };

        let mut completed = Vec::new();
        for (key, item) in &self.active_turns {
            if item == &item_id {
                completed.push(key.clone());
            }
            if key == &message_id {
                break;
            }
        }
        if self.settled_turns.len() + completed.len() > MAX_SETTLED_TURNS {
            return Err(VoiceCallError::Protocol(
                "too many settled voice turns".into(),
            ));
        }
        for key in completed {
            if let Some(pos) = self.active_turns.iter().position(|(k, _)| k == &key) {
                let (k, v) = self.active_turns.remove(pos);
                self.settled_turns.insert(k, v);
            }
        }
        self.last_activity = now;
        Ok(true)
    }

    fn apply_event(
        &mut self,
        event: &Value,
        now: Instant,
        out_events: &mut Vec<RealtimeEvent>,
    ) -> Result<bool, VoiceCallError> {
        let Some(kind) = event.get("type").and_then(Value::as_str) else {
            return Err(VoiceCallError::Protocol("voice event has no type".into()));
        };

        match kind {
            "error" => {
                let Some(err_obj) = event.get("error").and_then(Value::as_object) else {
                    return Err(VoiceCallError::Protocol("invalid voice error event".into()));
                };
                if !self.ready
                    || err_obj.get("code").and_then(Value::as_str) == Some("session_dead")
                {
                    return Err(VoiceCallError::SessionFailed("voice session failed".into()));
                }
                self.advisory_errors += 1;
                if self.advisory_errors == 1 {
                    warn!("voice operation reported an error; session remains open");
                }
                return Ok(false);
            }
            "hatch.voice.session" => {
                self.confirm_session(event, now)?;
                out_events.push(RealtimeEvent::Ready {
                    session_id: self.session_id.clone().unwrap_or_default(),
                    thread_id: self.thread_id.clone(),
                });
            }
            "hatch.voice.switch_input_hold" => {
                let Some(held) = event.get("held").and_then(Value::as_bool) else {
                    return Err(VoiceCallError::Protocol("invalid input hold event".into()));
                };
                self.held = held;
            }
            "input_audio_buffer.speech_started" => {
                self.last_activity = now;
            }
            "conversation.item.added" => {
                if let Some(item) = event.get("item").and_then(Value::as_object) {
                    let is_stop = item.get("type").and_then(Value::as_str)
                        == Some("session_control")
                        && item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .is_some_and(|c| !c.is_empty() && c.len() <= 128)
                        && item
                            .get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.trim().eq_ignore_ascii_case("stop"));
                    if is_stop {
                        if !self.ready {
                            return Err(VoiceCallError::Protocol(
                                "stop received before voice readiness".into(),
                            ));
                        }
                        self.remote_ended = true;
                        self.reason = Some("remote_stop".to_string());
                        return Ok(true);
                    }
                }
            }
            "hatch.voice.turn_started" | "hatch.voice.turn_settled" => {
                let tracked = self.track_turn(event, now)?;
                let now_working = !self.active_turns.is_empty();
                if now_working != self.working {
                    self.working = now_working;
                    out_events.push(RealtimeEvent::Working(now_working));
                }
                if !tracked {
                    return Ok(false);
                }
            }
            "response.created" | "response.done" | "response.completed" => {
                self.last_activity = now;
            }
            _ => {}
        }

        let was_holding = self.gate.holding();
        self.gate.event(event)?;
        self.apply_gate_flush(out_events);

        if was_holding && !self.gate.holding() {
            if self.gate.confirmed() && !self.held_pcm.is_empty() {
                for pcm in std::mem::take(&mut self.held_pcm) {
                    self.accept_audio(pcm, now, out_events);
                }
            } else {
                self.held_pcm.clear();
            }
            self.held_bytes = 0;
        }

        if let Some(pcm) = audio_from_event(event)?
            && !pcm.is_empty()
        {
            let all_zero = pcm.iter().all(|&b| b == 0);
            if all_zero && !self.received_audio && self.held_pcm.is_empty() {
                if self.ready {
                    let _ = self.gate.audio(event)?;
                    self.apply_gate_flush(out_events);
                }
                return Ok(false);
            }
            if !self.ready {
                return Err(VoiceCallError::Protocol(
                    "audio received before voice readiness".into(),
                ));
            }
            let verdict = self.gate.audio(event)?;
            self.apply_gate_flush(out_events);
            match verdict {
                GateVerdict::Drop => {}
                GateVerdict::Hold => {
                    if self.held_bytes + pcm.len() > MAX_PLAYBACK_BYTES {
                        return Err(VoiceCallError::Protocol(
                            "unconfirmed voice reply buffer full".into(),
                        ));
                    }
                    self.held_bytes += pcm.len();
                    self.held_pcm.push(pcm);
                }
                GateVerdict::Play => {
                    self.accept_audio(pcm, now, out_events);
                }
            }
        }

        Ok(false)
    }

    fn apply_gate_flush(&mut self, out_events: &mut Vec<RealtimeEvent>) {
        let (playing, waiting) = self.gate.take_flush();
        if playing {
            self.held_pcm.clear();
            self.held_bytes = 0;
            self.playing_until = None;
            self.received_audio = false;
            out_events.push(RealtimeEvent::PlaybackFlushed);
        } else if waiting {
            self.held_pcm.clear();
            self.held_bytes = 0;
        }
    }

    fn accept_audio(&mut self, pcm: Vec<u8>, now: Instant, out_events: &mut Vec<RealtimeEvent>) {
        self.received_audio = true;
        let duration_ms = ((pcm.len() as u64) * 1000) / (u64::from(VOICE_SAMPLE_RATE) * 2);
        let audible = compute_pcm16_rms(&pcm) >= AUDIBLE_RMS_THRESHOLD;
        if audible {
            self.last_activity = now;
            let base = self.playing_until.map_or(now, |u| u.max(now));
            self.playing_until = Some(base + Duration::from_millis(duration_ms));
        }
        out_events.push(RealtimeEvent::Audio24k(pcm));
    }
}

/// Runs one realtime Muse voice call end to end (open stream, admit, send 24 kHz
/// audio frames, receive NDJSON events & 24 kHz reply audio, enforce deadlines,
/// and cleanly invoke `POST /voice/end-call`).
pub async fn run_realtime_call(
    port: Arc<dyn VoiceCallPort>,
    config: VoiceCallConfig,
    mut uplink_24k: mpsc::Receiver<Vec<u8>>,
    events_tx: mpsc::Sender<RealtimeEvent>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<VoiceCallSummary, VoiceCallError> {
    let mut state = CallState::new(config.thread_id.clone(), SystemTime::now(), Instant::now());
    let ready_deadline = state.started_mono + config.ready_timeout.min(config.overall_timeout);
    let overall_deadline = state.started_mono + config.overall_timeout;

    let stream = port.open_voice_stream(&state.call_id).await?;

    // 1. Send `hatch.voice.call.start` + `end_call_stop` offer, then wait for HTTP headers.
    let mut start_msg = json!({
        "type": "hatch.voice.call.start",
        "call_id": state.call_id,
        "device_id": port.device_id(),
        "call_media_type": "audio",
        "proactive_greeting_enabled": false,
        "screen": false,
    });
    if let Some(tid) = &config.thread_id {
        start_msg["thread_id"] = json!(tid);
    }
    state.admission_sent = true;

    let setup_res: Result<(), VoiceCallError> = async {
        send_json_line(stream.as_ref(), &start_msg).await?;
        send_json_line(stream.as_ref(), &end_call_stop_offer()).await?;
        let status = tokio::time::timeout_at(ready_deadline, stream.wait_response())
            .await
            .map_err(|_| VoiceCallError::ReadyTimeout)??;
        if !(200..300).contains(&status) {
            return Err(VoiceCallError::HttpStatus(status));
        }
        Ok(())
    }
    .await;

    if let Err(err) = setup_res {
        let _ = finish_call(&port, stream.as_ref(), &mut state, config.cleanup_timeout).await;
        return Err(err);
    }

    // 2. Main duplex loop: read NDJSON events, send 24 kHz uplink frames, and enforce watchdogs.
    let mut decoder = VoiceNdjsonDecoder::new();
    let mut uplink_buf: VecDeque<u8> = VecDeque::new();
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let run_res: Result<(), VoiceCallError> = loop {
        if *stop_rx.borrow() {
            state.reason = Some("local_stop".to_string());
            break Ok(());
        }

        let now = Instant::now();
        if now >= overall_deadline {
            state.reason = Some("overall_timeout".to_string());
            break Ok(());
        }
        if !state.ready && now >= ready_deadline {
            break Err(VoiceCallError::ReadyTimeout);
        }
        if state.ready
            && state.active_turns.is_empty()
            && now.saturating_duration_since(state.last_activity) >= config.idle_timeout
        {
            state.reason = Some("idle_timeout".to_string());
            break Ok(());
        }

        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    state.reason = Some("local_stop".to_string());
                    break Ok(());
                }
            }
            maybe_pcm = uplink_24k.recv(), if state.ready => {
                if let Some(pcm) = maybe_pcm {
                    let now = Instant::now();
                    if state.is_gated(config.half_duplex, now, config.playback_sync.as_deref()) {
                        uplink_buf.clear();
                        continue;
                    }
                    uplink_buf.extend(pcm);
                    let mut send_err = None;
                    while uplink_buf.len() >= VOICE_FRAME_BYTES {
                        let frame: Vec<u8> = uplink_buf.drain(..VOICE_FRAME_BYTES).collect();
                        if compute_pcm16_rms(&frame) >= AUDIBLE_RMS_THRESHOLD {
                            state.last_activity = Instant::now();
                        }
                        let ts_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis() as u64);
                        let msg = json!({
                            "type": "input_audio_buffer.append",
                            "audio": base64::engine::general_purpose::STANDARD.encode(&frame),
                            "send_timestamp_ms": ts_ms,
                        });
                        if let Err(err) = send_json_line(stream.as_ref(), &msg).await {
                            send_err = Some(err);
                            break;
                        }
                    }
                    if let Some(err) = send_err {
                        break Err(VoiceCallError::Link(err));
                    }
                }
            }
            chunk_res = stream.read_chunk() => {
                match chunk_res {
                    Ok(Some(chunk)) => {
                        let events = match decoder.feed(&chunk) {
                            Ok(ev) => ev,
                            Err(err) => break Err(err),
                        };
                        let now = Instant::now();
                        let mut emitted = Vec::new();
                        let mut stop_now = false;
                        let mut proto_err = None;
                        for ev in &events {
                            match state.apply_event(ev, now, &mut emitted) {
                                Ok(should_stop) => {
                                    if should_stop {
                                        stop_now = true;
                                        break;
                                    }
                                }
                                Err(err) => {
                                    proto_err = Some(err);
                                    break;
                                }
                            }
                        }
                        if let Some(err) = proto_err {
                            break Err(err);
                        }
                        for out in emitted {
                            if matches!(out, RealtimeEvent::PlaybackFlushed)
                                && let Some(sync) = &config.playback_sync
                            {
                                sync.bump_flush();
                            }
                            if events_tx.send(out).await.is_err() {
                                state.reason = Some("consumer_closed".to_string());
                                stop_now = true;
                                break;
                            }
                        }
                        if stop_now {
                            break Ok(());
                        }
                    }
                    Ok(None) => {
                        if let Ok(Some(trailing)) = decoder.finish() {
                            let mut emitted = Vec::new();
                            let _ = state.apply_event(&trailing, Instant::now(), &mut emitted);
                            for out in emitted {
                                let _ = events_tx.send(out).await;
                            }
                        }
                        if !state.ready {
                            break Err(VoiceCallError::SessionFailed(
                                "voice response ended before readiness".into(),
                            ));
                        }
                        state.reason.get_or_insert_with(|| "remote_end".to_string());
                        break Ok(());
                    }
                    Err(err) => break Err(VoiceCallError::Link(err)),
                }
            }
            _ = poll.tick() => {}
        }
    };

    // 3. Explicit `/voice/end-call` + stream teardown (never skipped on cancel/error).
    let cleanup_res = finish_call(&port, stream.as_ref(), &mut state, config.cleanup_timeout).await;
    run_res?;
    if let Err(err) = cleanup_res {
        debug!(error = %err, "Realtime voice call cleanup reported error");
    }

    info!(
        reason = state.reason.as_deref().unwrap_or("remote_end"),
        end_call_ack = state.end_call_acknowledged,
        "Muse realtime voice call ended"
    );

    Ok(VoiceCallSummary {
        call_id: state.call_id,
        session_id: state.session_id,
        thread_id: state.thread_id,
        reason: state.reason.unwrap_or_else(|| "remote_end".to_string()),
        end_call_acknowledged: state.end_call_acknowledged,
    })
}

async fn send_json_line(stream: &dyn VoiceStream, value: &Value) -> Result<(), LinkError> {
    let mut line = serde_json::to_vec(value).expect("JSON value serializes");
    line.push(b'\n');
    stream.send_body(&line).await
}

async fn finish_call(
    port: &Arc<dyn VoiceCallPort>,
    stream: &dyn VoiceStream,
    state: &mut CallState,
    timeout: Duration,
) -> Result<(), VoiceCallError> {
    state.remote_ended = true;
    let end_fut = async {
        if state.admission_sent {
            let ended_at = SystemTime::now().max(state.started_at + Duration::from_millis(1));
            let mut body = json!({
                "call_id": state.call_id,
                "call_started_at": format_utc_millis(state.started_at),
                "call_ended_at": format_utc_millis(ended_at),
            });
            if let Some(tid) = &state.thread_id {
                body["thread_id"] = json!(tid);
            }
            let reply = port.end_voice_call(&body, timeout).await?;
            let ack_ok = reply.ok
                && reply.response.get("ok") == Some(&Value::Bool(true))
                && reply.response.get("result").and_then(|r| r.get("ok"))
                    == Some(&Value::Bool(true));
            if !ack_ok {
                return Err(VoiceCallError::EndCallNotAcknowledged);
            }
            state.end_call_acknowledged = true;
        }
        let _ = stream.half_close().await;
        Ok(())
    };
    let res = tokio::time::timeout(timeout, end_fut)
        .await
        .map_err(|_| VoiceCallError::Link(LinkError::Timeout))?;
    stream.close().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn realtime_fixture() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/muse/realtime_voice.json")).unwrap()
    }

    #[test]
    fn realtime_voice_fixture_events_and_audio_format_validate() {
        let fixture = realtime_fixture();
        let now = Instant::now();
        let mut state = CallState::new(
            fixture["thread_id"].as_str().map(str::to_string),
            SystemTime::now(),
            now,
        );
        let mut out = Vec::new();
        let ready_ev = json!({
            "type": "hatch.voice.session",
            "call_id": state.call_id,
            "session_id": fixture["session_id"],
            "thread_id": fixture["thread_id"],
        });
        assert!(!state.apply_event(&ready_ev, now, &mut out).unwrap());
        assert!(state.ready);

        for ev in fixture["events"].as_array().unwrap() {
            assert!(!state.apply_event(ev, now, &mut out).unwrap());
        }

        // Audio delta using the fixture's `audio_format` (`{"type": "", "rate": 24000}`).
        let sample_pcm = vec![0x01u8, 0x02, 0x03, 0x04];
        let delta = json!({
            "type": "continuous_audio_video.delta",
            "response_id": "prov-1",
            "audio_delta": {
                "format": fixture["audio_format"],
                "num_channels": 1,
                "audio_frames": base64::engine::general_purpose::STANDARD.encode(&sample_pcm),
            }
        });
        assert_eq!(audio_from_event(&delta).unwrap(), Some(sample_pcm));
    }

    #[test]
    #[ignore = "needs MUSE_SDK_PATH checkout"]
    fn realtime_voice_vector_matches_sdk_verbatim() {
        let sdk = std::env::var("MUSE_SDK_PATH").expect("MUSE_SDK_PATH must be set");
        let sdk_bytes = std::fs::read(
            std::path::Path::new(&sdk).join("linux/tests/vectors/realtime_voice.json"),
        )
        .unwrap();
        let ours = include_bytes!("../../tests/vectors/muse/realtime_voice.json");
        assert_eq!(ours.as_slice(), sdk_bytes.as_slice());
    }

    #[test]
    fn audio_from_event_rejects_bad_formats_and_accepts_valid_deltas() {
        let pcm = vec![0x10u8, 0x20, 0x30, 0x40];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&pcm);

        let cavd = json!({
            "type": "continuous_audio_video.delta",
            "audio_delta": {
                "format": {"type": "audio/pcm", "rate": 24000},
                "num_channels": 1,
                "audio_frames": b64,
            }
        });
        assert_eq!(audio_from_event(&cavd).unwrap(), Some(pcm.clone()));

        let resp_delta = json!({
            "type": "response.output_audio.delta",
            "delta": b64,
        });
        assert_eq!(audio_from_event(&resp_delta).unwrap(), Some(pcm));

        // Wrong rate -> error.
        let bad_rate = json!({
            "type": "continuous_audio_video.delta",
            "audio_delta": {"format": {"type": "audio/pcm", "rate": 16000}, "audio_frames": b64}
        });
        assert!(audio_from_event(&bad_rate).is_err());

        // Stereo -> error.
        let stereo = json!({
            "type": "continuous_audio_video.delta",
            "audio_delta": {"num_channels": 2, "audio_frames": b64}
        });
        assert!(audio_from_event(&stereo).is_err());

        // Odd byte length -> error.
        let odd_b64 = base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]);
        let odd = json!({"type": "response.output_audio.delta", "delta": odd_b64});
        assert!(audio_from_event(&odd).is_err());
    }

    #[test]
    fn reply_gate_fences_stale_audio_holds_and_releases_on_confirm() {
        let mut gate = ReplyGate::new();
        let cavd = |rid: &str| json!({"type": "continuous_audio_video.delta", "response_id": rid});

        // Before interruption -> plays immediately.
        assert_eq!(gate.audio(&cavd("p1")).unwrap(), GateVerdict::Play);
        assert_eq!(gate.words(), GateVerdict::Play);

        // User barge-in (`speech_started` with item "i1") fences p1 and flushes.
        gate.event(&json!({"type": "input_audio_buffer.speech_started", "item_id": "i1"}))
            .unwrap();
        assert_eq!(gate.take_flush(), (true, true));
        assert_eq!(gate.audio(&cavd("p1")).unwrap(), GateVerdict::Drop);
        assert!(gate.holding());

        // New provider p2 arriving before turn confirmation is HELD.
        assert_eq!(gate.audio(&cavd("p2")).unwrap(), GateVerdict::Hold);

        // Foreign turn confirmation marks p2 STALE and blocks.
        gate.event(&json!({
            "type": "hatch.voice.turn_started",
            "item_id": "other",
            "submission_message_id": "s-other"
        }))
        .unwrap();
        assert_eq!(gate.audio(&cavd("p2")).unwrap(), GateVerdict::Drop);

        // Fresh barge-in "i2", new provider p3 held, then matching turn confirms -> PLAY!
        gate.event(&json!({"type": "input_audio_buffer.speech_started", "item_id": "i2"}))
            .unwrap();
        let _ = gate.take_flush();
        assert_eq!(gate.audio(&cavd("p3")).unwrap(), GateVerdict::Hold);
        gate.event(&json!({
            "type": "hatch.voice.turn_started",
            "item_id": "i2",
            "submission_message_id": "s2"
        }))
        .unwrap();
        assert!(gate.confirmed());
        assert_eq!(gate.audio(&cavd("p3")).unwrap(), GateVerdict::Play);
    }

    #[test]
    fn resamplers_convert_between_16k_and_24k_cleanly() {
        let mut pcm_16k = Vec::with_capacity(1600 * 2);
        for _ in 0..1600 {
            pcm_16k.extend_from_slice(&8_000i16.to_le_bytes());
        }
        let up_24k = resample_16k_to_24k(&pcm_16k);
        assert_eq!(up_24k.len(), 2400 * 2);
        let back_16k = resample_24k_to_16k(&up_24k);
        assert_eq!(back_16k.len(), 1600 * 2);
        let samples: Vec<i16> = back_16k
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect();
        for &s in &samples[32..samples.len() - 32] {
            assert!((s - 8_000).abs() <= 5, "roundtrip DC drift: {s}");
        }
    }

    struct FakeVoiceStream {
        sent: StdMutex<Vec<Value>>,
        inbound: tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<Option<Vec<u8>>, LinkError>>>,
        inbound_tx: mpsc::UnboundedSender<Result<Option<Vec<u8>>, LinkError>>,
        status: u16,
        closed: AtomicBool,
    }

    impl FakeVoiceStream {
        fn new(status: u16) -> Arc<Self> {
            let (tx, rx) = mpsc::unbounded_channel();
            Arc::new(Self {
                sent: StdMutex::new(Vec::new()),
                inbound: tokio::sync::Mutex::new(rx),
                inbound_tx: tx,
                status,
                closed: AtomicBool::new(false),
            })
        }

        fn push_event(&self, ev: &Value) {
            let mut raw = serde_json::to_vec(ev).unwrap();
            raw.push(b'\n');
            let _ = self.inbound_tx.send(Ok(Some(raw)));
        }

        fn push_eof(&self) {
            let _ = self.inbound_tx.send(Ok(None));
        }
    }

    impl VoiceStream for FakeVoiceStream {
        fn send_body<'a>(&'a self, data: &'a [u8]) -> BoxedFuture<'a, Result<(), LinkError>> {
            let val: Value = serde_json::from_slice(data).unwrap();
            self.sent.lock().unwrap().push(val);
            Box::pin(async { Ok(()) })
        }

        fn wait_response(&self) -> BoxedFuture<'_, Result<u16, LinkError>> {
            let s = self.status;
            Box::pin(async move { Ok(s) })
        }

        fn read_chunk(&self) -> BoxedFuture<'_, Result<Option<Vec<u8>>, LinkError>> {
            Box::pin(async move {
                let mut rx = self.inbound.lock().await;
                match rx.recv().await {
                    Some(res) => res,
                    None => Ok(None),
                }
            })
        }

        fn half_close(&self) -> BoxedFuture<'_, Result<(), LinkError>> {
            Box::pin(async { Ok(()) })
        }

        fn close(&self) -> BoxedFuture<'_, ()> {
            self.closed.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    struct FakeVoicePort {
        stream: Arc<FakeVoiceStream>,
        end_calls: StdMutex<Vec<Value>>,
    }

    impl VoiceCallPort for FakeVoicePort {
        fn device_id(&self) -> String {
            "gadget-abcdef".to_string()
        }

        fn open_voice_stream<'a>(
            &'a self,
            _call_id: &'a str,
        ) -> BoxedFuture<'a, Result<Arc<dyn VoiceStream>, LinkError>> {
            let s = Arc::clone(&self.stream);
            Box::pin(async move { Ok(s as Arc<dyn VoiceStream>) })
        }

        fn end_voice_call<'a>(
            &'a self,
            body: &'a Value,
            _timeout: Duration,
        ) -> BoxedFuture<'a, Result<LinkReply, LinkError>> {
            self.end_calls.lock().unwrap().push(body.clone());
            Box::pin(async {
                Ok(LinkReply {
                    ok: true,
                    status: 200,
                    response: json!({"ok": true, "result": {"ok": true}}),
                })
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn realtime_call_lifecycle_sends_audio_plays_reply_and_ends_cleanly() {
        let stream = FakeVoiceStream::new(200);
        let port = Arc::new(FakeVoicePort {
            stream: Arc::clone(&stream),
            end_calls: StdMutex::new(Vec::new()),
        });
        let (uplink_tx, uplink_rx) = mpsc::channel(16);
        let (ev_tx, mut ev_rx) = mpsc::channel(32);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let port_ref = Arc::clone(&port);
        let call_task = tokio::spawn(async move {
            run_realtime_call(
                port_ref,
                VoiceCallConfig::default(),
                uplink_rx,
                ev_tx,
                stop_rx,
            )
            .await
        });

        // Wait until call.start + capability.offer are sent, then send readiness.
        tokio::task::yield_now().await;
        let call_id = {
            let sent = stream.sent.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[0]["type"], json!("hatch.voice.call.start"));
            assert_eq!(sent[0]["screen"], json!(false));
            assert_eq!(sent[1], end_call_stop_offer());
            sent[0]["call_id"].as_str().unwrap().to_string()
        };

        stream.push_event(&json!({
            "type": "hatch.voice.session",
            "call_id": call_id,
            "session_id": "sess-1",
            "thread_id": "thread-1",
        }));

        assert_eq!(
            ev_rx.recv().await,
            Some(RealtimeEvent::Ready {
                session_id: "sess-1".into(),
                thread_id: Some("thread-1".into()),
            })
        );

        // Send one 960-sample 24 kHz uplink frame -> forwarded as input_audio_buffer.append.
        uplink_tx
            .send(vec![0x55u8; VOICE_FRAME_BYTES])
            .await
            .unwrap();
        tokio::task::yield_now().await;
        assert!(
            stream
                .sent
                .lock()
                .unwrap()
                .iter()
                .any(|m| m["type"] == json!("input_audio_buffer.append"))
        );

        // Muse sends audible 24 kHz PCM delta, then session_control stop.
        let mut reply_pcm = Vec::with_capacity(VOICE_FRAME_BYTES);
        for _ in 0..VOICE_FRAME_SAMPLES {
            reply_pcm.extend_from_slice(&1200i16.to_le_bytes());
        }
        stream.push_event(&json!({
            "type": "continuous_audio_video.delta",
            "response_id": "prov-1",
            "audio_delta": {
                "format": {"type": "audio/pcm", "rate": 24000},
                "num_channels": 1,
                "audio_frames": base64::engine::general_purpose::STANDARD.encode(&reply_pcm),
            }
        }));
        assert_eq!(ev_rx.recv().await, Some(RealtimeEvent::Audio24k(reply_pcm)));

        stream.push_event(&json!({
            "type": "conversation.item.added",
            "item": {"type": "session_control", "call_id": "ctrl-1", "name": "stop"}
        }));
        stream.push_eof();

        let summary = call_task.await.unwrap().unwrap();
        assert_eq!(summary.reason, "remote_stop");
        assert!(summary.end_call_acknowledged);
        assert_eq!(port.end_calls.lock().unwrap().len(), 1);
        assert!(stream.closed.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn realtime_call_idle_timeout_ends_call_and_sends_end_call() {
        let stream = FakeVoiceStream::new(200);
        let port = Arc::new(FakeVoicePort {
            stream: Arc::clone(&stream),
            end_calls: StdMutex::new(Vec::new()),
        });
        let (_uplink_tx, uplink_rx) = mpsc::channel(4);
        let (ev_tx, mut ev_rx) = mpsc::channel(16);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let cfg = VoiceCallConfig {
            idle_timeout: Duration::from_secs(45),
            overall_timeout: Duration::from_secs(300),
            ..VoiceCallConfig::default()
        };
        let port_ref = Arc::clone(&port);
        let call_task = tokio::spawn(async move {
            run_realtime_call(port_ref, cfg, uplink_rx, ev_tx, stop_rx).await
        });

        tokio::task::yield_now().await;
        let call_id = stream.sent.lock().unwrap()[0]["call_id"]
            .as_str()
            .unwrap()
            .to_string();
        stream.push_event(&json!({
            "type": "hatch.voice.session",
            "call_id": call_id,
            "session_id": "sess-idle",
        }));
        let _ = ev_rx.recv().await;

        tokio::time::advance(Duration::from_secs(46)).await;
        let summary = call_task.await.unwrap().unwrap();
        assert_eq!(summary.reason, "idle_timeout");
        assert!(summary.end_call_acknowledged);
    }

    #[test]
    fn half_duplex_playing_until_adds_settle_once() {
        let now = Instant::now();
        let mut state = CallState::new(None, SystemTime::now(), now);
        let loud = [0x00, 0x10].repeat(VOICE_FRAME_SAMPLES); // 40 ms @ 24 kHz
        let mut out = Vec::new();
        for _ in 0..250 {
            state.accept_audio(loud.clone(), now, &mut out);
        }
        // 250 * 40 ms = 10.0 s of speech + 200 ms settle once = 10.2 s (NOT 60 s!).
        assert!(state.is_gated(true, now + Duration::from_millis(10_150), None));
        assert!(!state.is_gated(true, now + Duration::from_millis(10_250), None));

        // Playback-anchored PlaybackSync holds the gate even after receive-time window passes.
        let sync = PlaybackSync::new();
        sync.note_paced_audible(Duration::from_secs(12));
        assert!(state.is_gated(true, now + Duration::from_millis(10_250), Some(&sync)));
        assert_eq!(sync.bump_flush(), 1);
        assert!(!state.is_gated(true, now + Duration::from_millis(10_250), Some(&sync)));
    }

    #[test]
    fn streaming_resampler_is_continuous_across_chunks() {
        for (src_rate, dst_rate, chunk_samples) in [(24_000, 16_000, 960), (16_000, 24_000, 320)] {
            let mut pcm = Vec::with_capacity((src_rate as usize) * 2);
            for i in 0..src_rate {
                let s = (12_000.0
                    * (2.0 * PI * 440.0 * f64::from(i) / f64::from(src_rate)).sin())
                    as i16;
                pcm.extend_from_slice(&s.to_le_bytes());
            }
            let mut whole = StreamingSincResampler::new(src_rate, dst_rate);
            let mut ref_out = whole.push(&pcm);
            ref_out.extend_from_slice(&whole.flush());

            let mut chunked = StreamingSincResampler::new(src_rate, dst_rate);
            let mut chunk_out = Vec::new();
            for chunk in pcm.chunks(chunk_samples * 2) {
                chunk_out.extend_from_slice(&chunked.push(chunk));
            }
            chunk_out.extend_from_slice(&chunked.flush());

            assert_eq!(ref_out, chunk_out, "mismatch for {src_rate}->{dst_rate}");
            assert!(
                (chunk_out.len() as isize - ((dst_rate as usize) * 2) as isize).abs() <= 4,
                "unexpected length for {src_rate}->{dst_rate}"
            );
        }
    }
}
