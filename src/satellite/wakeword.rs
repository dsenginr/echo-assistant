use std::collections::{HashSet, VecDeque};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use libloading::Library;
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::config::{MuseWakeWordSensitivity, SatelliteConfig, WakeWordEngine};
use crate::protocol::DEFAULT_SAMPLE_RATE;

/// 100 ms at 16 kHz mono PCM16.
pub const KWS_CHUNK_SAMPLES: usize = 1600;
pub const KWS_CHUNK_BYTES: usize = KWS_CHUNK_SAMPLES * 2;
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(2);
pub const SENTENCEPIECE_UNDERLINE: char = '\u{2581}'; // '▁'
/// Maximum external `.pte` wake-word model size (`_MAX_MODEL_BYTES` in SDK `wakeword.py`).
pub const MAX_MUSE_MODEL_BYTES: usize = 4 * 1024 * 1024;
/// Return code of `ww_runner_feed` on detection (`WW_EVENT_WAKE`).
const WW_EVENT_WAKE: c_int = 1;
/// Max frames passed per native `ww_runner_feed` call (1 second at 16 kHz).
const MUSE_WW_MAX_FRAMES: usize = 16_000;

const DEFAULT_LIB_PATHS: &[&str] = &[
    "/var/lib/dotdot/lib/libsherpa-onnx-c-api.so",
    "/usr/local/lib/libsherpa-onnx-c-api.so",
    "/usr/lib/libsherpa-onnx-c-api.so",
];

const DEFAULT_MUSE_WW_LIB_PATHS: &[&str] = &[
    "/var/lib/dotdot/lib/libmuse_wakeword.so",
    "/usr/local/lib/libmuse_wakeword.so",
    "/usr/lib/libmuse_wakeword.so",
];

#[derive(Debug, Error)]
pub enum WakeWordError {
    #[error("sherpa-onnx library not found (searched: {searched})")]
    LibraryNotFound { searched: String },
    #[error("failed to load sherpa-onnx library {path}: {detail}")]
    LibraryLoad { path: PathBuf, detail: String },
    #[error("missing required sherpa-onnx symbol `{symbol}` in {path}: {detail}")]
    MissingSymbol {
        path: PathBuf,
        symbol: String,
        detail: String,
    },
    #[error("invalid sherpa-onnx version string `{raw}`")]
    InvalidVersion { raw: String },
    #[error("unsupported sherpa-onnx version {version} (verified ABI range is 1.12.12..=2.0.4)")]
    UnsupportedVersion { version: SemVer },
    #[error("model directory does not exist: {0}")]
    ModelDirMissing(PathBuf),
    #[error("missing required KWS model file `{kind}` in {dir}")]
    ModelFileMissing { kind: &'static str, dir: PathBuf },
    #[error("failed to read tokens file {path}: {source}")]
    TokensIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("wake word phrase is empty")]
    EmptyPhrase,
    #[error("failed to tokenize wake word `{word}` using tokens.txt vocabulary")]
    TokenizationFailed { word: String },
    #[error("pre-tokenized keyword contains unknown token `{token}` not in tokens.txt")]
    UnknownToken { token: String },
    #[error("SherpaOnnxCreateKeywordSpotter returned NULL")]
    SpotterCreateFailed,
    #[error("SherpaOnnxCreateKeywordStream returned NULL")]
    StreamCreateFailed,
    #[error("libmuse_wakeword.so not found (searched: {searched})")]
    MuseLibraryNotFound { searched: String },
    #[error("invalid Muse wake-word model {path}: {detail}")]
    MuseModelInvalid { path: PathBuf, detail: String },
    #[error("ww_runner_create returned NULL (model or runner unavailable)")]
    MuseRunnerCreateFailed,
    #[error("string contains interior NUL byte: {0}")]
    InteriorNul(#[from] std::ffi::NulError),
}

// ---------------------------------------------------------------------------
// Local Pre-Roll Ring Buffer (never leaves RAM unless wake word fires)
// ---------------------------------------------------------------------------

/// Event emitted when the on-device wake-word detector fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeDetection {
    pub keyword: String,
    /// Recent 16 kHz mono s16le PCM captured from `assistant.sock` immediately
    /// before/around detection, handed to the uplink only after local detection.
    pub preroll_pcm: Vec<u8>,
}

/// Bounded ring buffer keeping the last `max_bytes` of 16 kHz mono PCM16.
///
/// Privacy invariant: cleared immediately on mute, active call, or disconnect;
/// snapshotted only after a verified local wake-word detection.
#[derive(Debug, Clone)]
pub struct PreRollRing {
    max_bytes: usize,
    buf: VecDeque<u8>,
}

impl PreRollRing {
    pub fn from_ms(preroll_ms: u32, sample_rate: u32) -> Self {
        let bytes_per_sec = (sample_rate as usize) * 2;
        let max_bytes = ((bytes_per_sec * (preroll_ms as usize)) / 1000) & !1;
        Self {
            max_bytes,
            buf: VecDeque::with_capacity(max_bytes),
        }
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub fn push(&mut self, pcm: &[u8]) {
        if self.max_bytes == 0 || pcm.is_empty() {
            return;
        }
        if pcm.len() >= self.max_bytes {
            self.buf.clear();
            let start = pcm.len() - self.max_bytes;
            self.buf.extend(&pcm[start..]);
            return;
        }
        let overflow = (self.buf.len() + pcm.len()).saturating_sub(self.max_bytes);
        if overflow > 0 {
            self.buf.drain(..overflow);
        }
        self.buf.extend(pcm);
    }

    /// Take all buffered bytes (clearing the ring so audio is never replayed).
    pub fn take_all(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buf.len());
        let (a, b) = self.buf.as_slices();
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        self.buf.clear();
        out
    }
}

/// Split raw pre-roll PCM bytes into fixed `frame_bytes` uplink frames
/// (zero-padding a trailing partial frame, if any).
pub fn split_preroll_frames(pcm: &[u8], frame_bytes: usize) -> Vec<Vec<u8>> {
    if pcm.is_empty() || frame_bytes == 0 {
        return Vec::new();
    }
    let mut frames = Vec::with_capacity(pcm.len().div_ceil(frame_bytes));
    for chunk in pcm.chunks(frame_bytes) {
        let mut frame = Vec::with_capacity(frame_bytes);
        frame.extend_from_slice(chunk);
        if frame.len() < frame_bytes {
            frame.resize(frame_bytes, 0);
        }
        frames.push(frame);
    }
    frames
}

// ---------------------------------------------------------------------------
// SemVer & C-API ABI layout selection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemVer {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Exact `SherpaOnnxOnlineModelConfig` struct layout selected from `SherpaOnnxGetVersionStr()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SherpaAbiLayout {
    /// `1.12.12..=2.0.3`: `SherpaOnnxOnlineModelConfig` ends with `t_one_ctc` (no `kaldi` field).
    V1_12To2_0_3,
    /// `2.0.4`: `SherpaOnnxOnlineModelConfig` has trailing `kaldi: SherpaOnnxKaldiModelConfig`.
    V2_0_4Plus,
}

impl fmt::Display for SherpaAbiLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1_12To2_0_3 => write!(f, "1.12.12..=2.0.3 (no kaldi field)"),
            Self::V2_0_4Plus => write!(f, "2.0.4 (with kaldi field)"),
        }
    }
}

pub fn parse_semver(raw: &str) -> Result<SemVer, WakeWordError> {
    let trimmed = raw.trim().trim_start_matches('v');
    let core = trimmed.split(['-', '+']).next().unwrap_or("").trim();
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| WakeWordError::InvalidVersion {
            raw: raw.to_string(),
        })?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| WakeWordError::InvalidVersion {
            raw: raw.to_string(),
        })?;
    let patch = match parts.next() {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| WakeWordError::InvalidVersion {
                raw: raw.to_string(),
            })?,
        None => 0,
    };
    if parts.next().is_some() {
        return Err(WakeWordError::InvalidVersion {
            raw: raw.to_string(),
        });
    }
    Ok(SemVer::new(major, minor, patch))
}

pub fn select_abi_layout(version: SemVer) -> Result<SherpaAbiLayout, WakeWordError> {
    if version < SemVer::new(1, 12, 12) || version > SemVer::new(2, 0, 4) {
        return Err(WakeWordError::UnsupportedVersion { version });
    }
    if version <= SemVer::new(2, 0, 3) {
        Ok(SherpaAbiLayout::V1_12To2_0_3)
    } else {
        Ok(SherpaAbiLayout::V2_0_4Plus)
    }
}

// ---------------------------------------------------------------------------
// Exact `#[repr(C)]` FFI structs matching `sherpa-onnx/c-api/c-api.h`
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineTransducerModelConfig {
    encoder: *const c_char,
    decoder: *const c_char,
    joiner: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineParaformerModelConfig {
    encoder: *const c_char,
    decoder: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineZipformer2CtcModelConfig {
    model: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineNemoCtcModelConfig {
    model: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineToneCtcModelConfig {
    model: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxKaldiModelConfig {
    model_dir: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxFeatureConfig {
    sample_rate: i32,
    feature_dim: i32,
}

/// `SherpaOnnxOnlineModelConfig` for sherpa-onnx `1.12.0..=2.0.3` (without trailing `kaldi`).
#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineModelConfigV1 {
    transducer: SherpaOnnxOnlineTransducerModelConfig,
    paraformer: SherpaOnnxOnlineParaformerModelConfig,
    zipformer2_ctc: SherpaOnnxOnlineZipformer2CtcModelConfig,
    tokens: *const c_char,
    num_threads: i32,
    provider: *const c_char,
    debug: i32,
    model_type: *const c_char,
    modeling_unit: *const c_char,
    bpe_vocab: *const c_char,
    tokens_buf: *const c_char,
    tokens_buf_size: i32,
    nemo_ctc: SherpaOnnxOnlineNemoCtcModelConfig,
    t_one_ctc: SherpaOnnxOnlineToneCtcModelConfig,
}

/// `SherpaOnnxOnlineModelConfig` for sherpa-onnx `>= 2.0.4` (with trailing `kaldi`).
#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxOnlineModelConfigV2 {
    transducer: SherpaOnnxOnlineTransducerModelConfig,
    paraformer: SherpaOnnxOnlineParaformerModelConfig,
    zipformer2_ctc: SherpaOnnxOnlineZipformer2CtcModelConfig,
    tokens: *const c_char,
    num_threads: i32,
    provider: *const c_char,
    debug: i32,
    model_type: *const c_char,
    modeling_unit: *const c_char,
    bpe_vocab: *const c_char,
    tokens_buf: *const c_char,
    tokens_buf_size: i32,
    nemo_ctc: SherpaOnnxOnlineNemoCtcModelConfig,
    t_one_ctc: SherpaOnnxOnlineToneCtcModelConfig,
    kaldi: SherpaOnnxKaldiModelConfig,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxKeywordSpotterConfigV1 {
    feat_config: SherpaOnnxFeatureConfig,
    model_config: SherpaOnnxOnlineModelConfigV1,
    max_active_paths: i32,
    num_trailing_blanks: i32,
    keywords_score: f32,
    keywords_threshold: f32,
    keywords_file: *const c_char,
    keywords_buf: *const c_char,
    keywords_buf_size: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SherpaOnnxKeywordSpotterConfigV2 {
    feat_config: SherpaOnnxFeatureConfig,
    model_config: SherpaOnnxOnlineModelConfigV2,
    max_active_paths: i32,
    num_trailing_blanks: i32,
    keywords_score: f32,
    keywords_threshold: f32,
    keywords_file: *const c_char,
    keywords_buf: *const c_char,
    keywords_buf_size: i32,
}

#[repr(C)]
struct SherpaOnnxKeywordResult {
    keyword: *const c_char,
    tokens: *const c_char,
    tokens_arr: *const *const c_char,
    count: i32,
    timestamps: *mut f32,
    start_time: f32,
    json: *const c_char,
}

type FnGetVersionStr = unsafe extern "C" fn() -> *const c_char;
type FnCreateKeywordSpotter = unsafe extern "C" fn(*const c_void) -> *const c_void;
type FnDestroyKeywordSpotter = unsafe extern "C" fn(*const c_void);
type FnCreateKeywordStream = unsafe extern "C" fn(*const c_void) -> *const c_void;
type FnDestroyOnlineStream = unsafe extern "C" fn(*const c_void);
type FnAcceptWaveform = unsafe extern "C" fn(*const c_void, i32, *const f32, i32);
type FnIsKeywordStreamReady = unsafe extern "C" fn(*const c_void, *const c_void) -> i32;
type FnDecodeKeywordStream = unsafe extern "C" fn(*const c_void, *const c_void);
type FnResetKeywordStream = unsafe extern "C" fn(*const c_void, *const c_void);
type FnGetKeywordResult =
    unsafe extern "C" fn(*const c_void, *const c_void) -> *const SherpaOnnxKeywordResult;
type FnDestroyKeywordResult = unsafe extern "C" fn(*const SherpaOnnxKeywordResult);

// ---------------------------------------------------------------------------
// Model File Discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KwsModelFiles {
    pub encoder: PathBuf,
    pub decoder: PathBuf,
    pub joiner: PathBuf,
    pub tokens: PathBuf,
}

/// Discover `encoder*.onnx` (prefer `.int8.onnx`), `decoder*.onnx` (prefer fp32),
/// `joiner*.onnx` (prefer `.int8.onnx`), and `tokens.txt` inside `model_dir`.
pub fn discover_model_files(model_dir: &Path) -> Result<KwsModelFiles, WakeWordError> {
    if !model_dir.is_dir() {
        return Err(WakeWordError::ModelDirMissing(model_dir.to_path_buf()));
    }

    let mut files: Vec<String> = std::fs::read_dir(model_dir)
        .map_err(|_| WakeWordError::ModelDirMissing(model_dir.to_path_buf()))?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();

    let pick_onnx = |prefix: &str, prefer_int8: bool| -> Option<PathBuf> {
        let mut candidates: Vec<&String> = files
            .iter()
            .filter(|name| name.starts_with(prefix) && name.ends_with(".onnx"))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        candidates.sort_by_key(|name| {
            let is_int8 = name.ends_with(".int8.onnx");
            let priority = if prefer_int8 {
                if is_int8 { 0 } else { 1 }
            } else if !is_int8 {
                0
            } else {
                1
            };
            (priority, name.as_str())
        });
        Some(model_dir.join(candidates[0]))
    };

    let encoder = pick_onnx("encoder", true).ok_or_else(|| WakeWordError::ModelFileMissing {
        kind: "encoder*.onnx",
        dir: model_dir.to_path_buf(),
    })?;
    let decoder = pick_onnx("decoder", false).ok_or_else(|| WakeWordError::ModelFileMissing {
        kind: "decoder*.onnx",
        dir: model_dir.to_path_buf(),
    })?;
    let joiner = pick_onnx("joiner", true).ok_or_else(|| WakeWordError::ModelFileMissing {
        kind: "joiner*.onnx",
        dir: model_dir.to_path_buf(),
    })?;
    let tokens = model_dir.join("tokens.txt");
    if !tokens.is_file() {
        return Err(WakeWordError::ModelFileMissing {
            kind: "tokens.txt",
            dir: model_dir.to_path_buf(),
        });
    }

    Ok(KwsModelFiles {
        encoder,
        decoder,
        joiner,
        tokens,
    })
}

// ---------------------------------------------------------------------------
// Pure-Rust BPE `tokens.txt` Tokenizer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BpeVocab {
    tokens: HashSet<String>,
    prefer_upper: bool,
    prefer_lower: bool,
}

impl BpeVocab {
    pub fn from_file(path: &Path) -> Result<Self, WakeWordError> {
        let raw = std::fs::read_to_string(path).map_err(|source| WakeWordError::TokensIo {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self::from_str_contents(&raw))
    }

    pub fn from_str_contents(raw: &str) -> Self {
        let mut tokens = HashSet::new();
        let mut has_upper = false;
        let mut has_lower = false;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(tok) = trimmed.split_whitespace().next() else {
                continue;
            };
            if tok.starts_with('<') && tok.ends_with('>') {
                continue;
            }
            for ch in tok.chars() {
                if ch.is_ascii_uppercase() {
                    has_upper = true;
                } else if ch.is_ascii_lowercase() {
                    has_lower = true;
                }
            }
            tokens.insert(tok.to_string());
        }

        Self {
            tokens,
            prefer_upper: has_upper && !has_lower,
            prefer_lower: has_lower && !has_upper,
        }
    }

    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    /// Segment a single word into SentencePiece/BPE tokens from `tokens.txt`.
    ///
    /// Uses dynamic programming to guarantee a valid segmentation whenever one
    /// exists, minimizing total token count and breaking ties by longest
    /// leftmost token (matching SentencePiece/greedy longest-prefix order).
    pub fn tokenize_word(&self, word: &str) -> Result<Vec<String>, WakeWordError> {
        let cleaned: String = word
            .trim()
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '\'')
            .to_string();
        if cleaned.is_empty() {
            return Err(WakeWordError::TokenizationFailed {
                word: word.to_string(),
            });
        }

        let candidates: Vec<String> = if self.prefer_upper {
            vec![cleaned.to_uppercase(), cleaned.clone()]
        } else if self.prefer_lower {
            vec![cleaned.to_lowercase(), cleaned.clone()]
        } else {
            vec![
                cleaned.to_uppercase(),
                cleaned.clone(),
                cleaned.to_lowercase(),
            ]
        };

        for candidate in candidates {
            let prefixed = format!("{SENTENCEPIECE_UNDERLINE}{candidate}");
            if let Some(pieces) = self.segment(&prefixed) {
                return Ok(pieces);
            }
            if let Some(pieces) = self.segment(&candidate) {
                return Ok(pieces);
            }
        }

        Err(WakeWordError::TokenizationFailed {
            word: word.to_string(),
        })
    }

    fn segment(&self, text: &str) -> Option<Vec<String>> {
        let mut boundaries: Vec<usize> = text.char_indices().map(|(idx, _)| idx).collect();
        boundaries.push(text.len());
        let n = boundaries.len() - 1;
        if n == 0 {
            return None;
        }

        // dp[i] = Some((min_token_count, next_char_index))
        let mut dp: Vec<Option<(usize, usize)>> = vec![None; n + 1];
        dp[n] = Some((0, n));

        for i in (0..n).rev() {
            let mut best: Option<(usize, usize)> = None;
            // Iterate longest prefix first so strict `<` keeps the longest leftmost token on ties.
            for j in ((i + 1)..=n).rev() {
                let slice = &text[boundaries[i]..boundaries[j]];
                if !self.tokens.contains(slice) {
                    continue;
                }
                if let Some((rest_count, _)) = dp[j] {
                    let candidate_count = rest_count + 1;
                    if best.is_none_or(|(best_count, _)| candidate_count < best_count) {
                        best = Some((candidate_count, j));
                    }
                }
            }
            dp[i] = best;
        }

        dp[0]?;
        let mut out = Vec::new();
        let mut i = 0;
        while i < n {
            let (_, next) = dp[i]?;
            out.push(text[boundaries[i]..boundaries[next]].to_string());
            i = next;
        }
        Some(out)
    }
}

/// Convert either natural English phrases (`"hey dot, okay dot"`) or verbatim
/// pre-tokenized lines containing `'▁'` into sherpa-onnx `keywords_buf` format.
///
/// Example:
/// `"hey dot, okay dot"` -> `"▁HE Y ▁DO T @hey_dot\n▁OK AY ▁DO T @okay_dot\n"`
pub fn tokenize_keywords_phrase(phrase: &str, vocab: &BpeVocab) -> Result<String, WakeWordError> {
    let trimmed = phrase.trim();
    if trimmed.is_empty() {
        return Err(WakeWordError::EmptyPhrase);
    }

    if trimmed.contains(SENTENCEPIECE_UNDERLINE) {
        let mut lines = Vec::new();
        for raw_line in trimmed.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let mut token_count = 0usize;
            for part in line.split_whitespace() {
                // Skip sherpa-onnx per-keyword metadata modifiers (`@label`, `:score`, `#threshold`).
                if part.starts_with('@') || part.starts_with(':') || part.starts_with('#') {
                    continue;
                }
                if !vocab.contains(part) {
                    return Err(WakeWordError::UnknownToken {
                        token: part.to_string(),
                    });
                }
                token_count += 1;
            }
            if token_count == 0 {
                return Err(WakeWordError::EmptyPhrase);
            }
            lines.push(line.to_string());
        }
        if lines.is_empty() {
            return Err(WakeWordError::EmptyPhrase);
        }
        let mut out = lines.join("\n");
        out.push('\n');
        return Ok(out);
    }

    let mut formatted_lines = Vec::new();
    for raw_entry in trimmed.split([',', '\n']) {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }

        let mut words = Vec::new();
        let mut modifiers = Vec::new();
        let mut has_label = false;

        for part in entry.split_whitespace() {
            if part.starts_with('@') {
                has_label = true;
                modifiers.push(part.to_string());
            } else if part.starts_with(':') || part.starts_with('#') {
                modifiers.push(part.to_string());
            } else {
                let clean: String = part
                    .trim_matches(|c: char| !c.is_alphanumeric() && c != '\'')
                    .to_string();
                if !clean.is_empty() {
                    words.push(clean);
                }
            }
        }

        if words.is_empty() {
            continue;
        }

        let mut pieces = Vec::new();
        for word in &words {
            let word_tokens = vocab.tokenize_word(word)?;
            pieces.extend(word_tokens);
        }

        let mut line = pieces.join(" ");
        for m in modifiers {
            line.push(' ');
            line.push_str(&m);
        }
        if !has_label {
            let label = words
                .iter()
                .map(|w| w.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join("_");
            line.push_str(&format!(" @{label}"));
        }
        formatted_lines.push(line);
    }

    if formatted_lines.is_empty() {
        return Err(WakeWordError::EmptyPhrase);
    }

    let mut out = formatted_lines.join("\n");
    out.push('\n');
    Ok(out)
}

// ---------------------------------------------------------------------------
// Dynamic Library Discovery & Runtime Validation
// ---------------------------------------------------------------------------

pub fn sherpa_lib_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(env_path) = std::env::var("SHERPA_ONNX_LIB") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }
    for default_path in DEFAULT_LIB_PATHS {
        let p = PathBuf::from(default_path);
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    paths
}

pub fn find_sherpa_library() -> Result<PathBuf, WakeWordError> {
    let candidates = sherpa_lib_search_paths();
    for path in &candidates {
        if path.is_file() {
            return Ok(path.clone());
        }
    }
    let searched = candidates
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(WakeWordError::LibraryNotFound { searched })
}

struct SherpaApi {
    lib_path: PathBuf,
    version: SemVer,
    abi_layout: SherpaAbiLayout,
    create_spotter: FnCreateKeywordSpotter,
    destroy_spotter: FnDestroyKeywordSpotter,
    create_stream: FnCreateKeywordStream,
    destroy_stream: FnDestroyOnlineStream,
    accept_waveform: FnAcceptWaveform,
    is_ready: FnIsKeywordStreamReady,
    decode: FnDecodeKeywordStream,
    reset: FnResetKeywordStream,
    get_result: FnGetKeywordResult,
    destroy_result: FnDestroyKeywordResult,
    // Keep the loaded shared library alive for as long as function pointers exist.
    _lib: Library,
}

impl SherpaApi {
    fn load() -> Result<Self, WakeWordError> {
        let lib_path = find_sherpa_library()?;
        Self::load_from(&lib_path)
    }

    fn load_from(lib_path: &Path) -> Result<Self, WakeWordError> {
        // SAFETY: Loading the verified sherpa-onnx C API shared library at runtime.
        let lib = unsafe { Library::new(lib_path) }.map_err(|e| WakeWordError::LibraryLoad {
            path: lib_path.to_path_buf(),
            detail: e.to_string(),
        })?;

        // Call SherpaOnnxGetVersionStr() FIRST before constructing any config struct.
        let get_version: FnGetVersionStr =
            load_symbol(&lib, lib_path, b"SherpaOnnxGetVersionStr\0")?;
        let version_ptr = unsafe { get_version() };
        if version_ptr.is_null() {
            return Err(WakeWordError::InvalidVersion {
                raw: "<null>".to_string(),
            });
        }
        let version_str = unsafe { CStr::from_ptr(version_ptr) }
            .to_string_lossy()
            .into_owned();
        let version = parse_semver(&version_str)?;
        let abi_layout = select_abi_layout(version)?;

        let create_spotter = load_symbol(&lib, lib_path, b"SherpaOnnxCreateKeywordSpotter\0")?;
        let destroy_spotter = load_symbol(&lib, lib_path, b"SherpaOnnxDestroyKeywordSpotter\0")?;
        let create_stream = load_symbol(&lib, lib_path, b"SherpaOnnxCreateKeywordStream\0")?;
        let destroy_stream = load_symbol(&lib, lib_path, b"SherpaOnnxDestroyOnlineStream\0")?;
        let accept_waveform =
            load_symbol(&lib, lib_path, b"SherpaOnnxOnlineStreamAcceptWaveform\0")?;
        let is_ready = load_symbol(&lib, lib_path, b"SherpaOnnxIsKeywordStreamReady\0")?;
        let decode = load_symbol(&lib, lib_path, b"SherpaOnnxDecodeKeywordStream\0")?;
        let reset = load_symbol(&lib, lib_path, b"SherpaOnnxResetKeywordStream\0")?;
        let get_result = load_symbol(&lib, lib_path, b"SherpaOnnxGetKeywordResult\0")?;
        let destroy_result = load_symbol(&lib, lib_path, b"SherpaOnnxDestroyKeywordResult\0")?;

        Ok(Self {
            lib_path: lib_path.to_path_buf(),
            version,
            abi_layout,
            create_spotter,
            destroy_spotter,
            create_stream,
            destroy_stream,
            accept_waveform,
            is_ready,
            decode,
            reset,
            get_result,
            destroy_result,
            _lib: lib,
        })
    }
}

fn load_symbol<T: Copy>(
    lib: &Library,
    lib_path: &Path,
    name_nul: &[u8],
) -> Result<T, WakeWordError> {
    let sym = unsafe { lib.get::<T>(name_nul) }.map_err(|e| WakeWordError::MissingSymbol {
        path: lib_path.to_path_buf(),
        symbol: String::from_utf8_lossy(&name_nul[..name_nul.len().saturating_sub(1)]).into_owned(),
        detail: e.to_string(),
    })?;
    Ok(*sym)
}

#[derive(Debug, Clone)]
pub struct SherpaRuntimeInfo {
    pub lib_path: PathBuf,
    pub version: SemVer,
    pub abi_layout: SherpaAbiLayout,
    pub model_files: KwsModelFiles,
    pub tokenized_keywords: String,
}

/// Validate that sherpa-onnx KWS can run: model files exist, phrase tokenizes
/// cleanly against `tokens.txt`, `libsherpa-onnx-c-api.so` loads, and its
/// `SherpaOnnxGetVersionStr()` reports a supported ABI (`>= 1.12.0`).
pub fn validate_sherpa_runtime(
    model_dir: &Path,
    phrase: &str,
) -> Result<SherpaRuntimeInfo, WakeWordError> {
    let model_files = discover_model_files(model_dir)?;
    let vocab = BpeVocab::from_file(&model_files.tokens)?;
    let tokenized_keywords = tokenize_keywords_phrase(phrase, &vocab)?;
    let api = SherpaApi::load()?;
    Ok(SherpaRuntimeInfo {
        lib_path: api.lib_path.clone(),
        version: api.version,
        abi_layout: api.abi_layout,
        model_files,
        tokenized_keywords,
    })
}

// ---------------------------------------------------------------------------
// Live Keyword Spotter Wrapper (destroyed safely in drop order)
// ---------------------------------------------------------------------------

struct SherpaKwsEngine {
    // Field declaration order matters: stream and spotter are destroyed inside
    // Drop BEFORE `api` (which owns `Library`) is dropped.
    stream: *const c_void,
    spotter: *const c_void,
    api: SherpaApi,
}

// SAFETY: `SherpaKwsEngine` is created and moved into a single dedicated OS
// worker thread and never shared concurrently across threads.
unsafe impl Send for SherpaKwsEngine {}

impl SherpaKwsEngine {
    fn new(cfg: &SatelliteConfig) -> Result<(Self, SherpaRuntimeInfo), WakeWordError> {
        let model_dir = Path::new(&cfg.wake_word_model);
        let model_files = discover_model_files(model_dir)?;
        let vocab = BpeVocab::from_file(&model_files.tokens)?;
        let tokenized_keywords = tokenize_keywords_phrase(&cfg.wake_word_phrase, &vocab)?;
        let api = SherpaApi::load()?;

        let encoder_c = CString::new(model_files.encoder.to_string_lossy().as_bytes())?;
        let decoder_c = CString::new(model_files.decoder.to_string_lossy().as_bytes())?;
        let joiner_c = CString::new(model_files.joiner.to_string_lossy().as_bytes())?;
        let tokens_c = CString::new(model_files.tokens.to_string_lossy().as_bytes())?;
        let provider_c = CString::new("cpu")?;
        let keywords_c = CString::new(tokenized_keywords.as_bytes())?;
        let keywords_len = keywords_c.as_bytes().len() as i32;

        let feat_config = SherpaOnnxFeatureConfig {
            sample_rate: DEFAULT_SAMPLE_RATE as i32,
            feature_dim: 80,
        };
        let transducer = SherpaOnnxOnlineTransducerModelConfig {
            encoder: encoder_c.as_ptr(),
            decoder: decoder_c.as_ptr(),
            joiner: joiner_c.as_ptr(),
        };
        let paraformer = SherpaOnnxOnlineParaformerModelConfig {
            encoder: std::ptr::null(),
            decoder: std::ptr::null(),
        };
        let zipformer2_ctc = SherpaOnnxOnlineZipformer2CtcModelConfig {
            model: std::ptr::null(),
        };
        let nemo_ctc = SherpaOnnxOnlineNemoCtcModelConfig {
            model: std::ptr::null(),
        };
        let t_one_ctc = SherpaOnnxOnlineToneCtcModelConfig {
            model: std::ptr::null(),
        };

        let spotter = match api.abi_layout {
            SherpaAbiLayout::V1_12To2_0_3 => {
                let kws_cfg = SherpaOnnxKeywordSpotterConfigV1 {
                    feat_config,
                    model_config: SherpaOnnxOnlineModelConfigV1 {
                        transducer,
                        paraformer,
                        zipformer2_ctc,
                        tokens: tokens_c.as_ptr(),
                        num_threads: cfg.wake_word_threads,
                        provider: provider_c.as_ptr(),
                        debug: 0,
                        model_type: std::ptr::null(),
                        modeling_unit: std::ptr::null(),
                        bpe_vocab: std::ptr::null(),
                        tokens_buf: std::ptr::null(),
                        tokens_buf_size: 0,
                        nemo_ctc,
                        t_one_ctc,
                    },
                    max_active_paths: 4,
                    num_trailing_blanks: 1,
                    keywords_score: cfg.wake_word_score,
                    keywords_threshold: cfg.wake_word_threshold,
                    keywords_file: std::ptr::null(),
                    keywords_buf: keywords_c.as_ptr(),
                    keywords_buf_size: keywords_len,
                };
                unsafe {
                    (api.create_spotter)(
                        (&kws_cfg as *const SherpaOnnxKeywordSpotterConfigV1).cast::<c_void>(),
                    )
                }
            }
            SherpaAbiLayout::V2_0_4Plus => {
                let kws_cfg = SherpaOnnxKeywordSpotterConfigV2 {
                    feat_config,
                    model_config: SherpaOnnxOnlineModelConfigV2 {
                        transducer,
                        paraformer,
                        zipformer2_ctc,
                        tokens: tokens_c.as_ptr(),
                        num_threads: cfg.wake_word_threads,
                        provider: provider_c.as_ptr(),
                        debug: 0,
                        model_type: std::ptr::null(),
                        modeling_unit: std::ptr::null(),
                        bpe_vocab: std::ptr::null(),
                        tokens_buf: std::ptr::null(),
                        tokens_buf_size: 0,
                        nemo_ctc,
                        t_one_ctc,
                        kaldi: SherpaOnnxKaldiModelConfig {
                            model_dir: std::ptr::null(),
                        },
                    },
                    max_active_paths: 4,
                    num_trailing_blanks: 1,
                    keywords_score: cfg.wake_word_score,
                    keywords_threshold: cfg.wake_word_threshold,
                    keywords_file: std::ptr::null(),
                    keywords_buf: keywords_c.as_ptr(),
                    keywords_buf_size: keywords_len,
                };
                unsafe {
                    (api.create_spotter)(
                        (&kws_cfg as *const SherpaOnnxKeywordSpotterConfigV2).cast::<c_void>(),
                    )
                }
            }
        };

        if spotter.is_null() {
            return Err(WakeWordError::SpotterCreateFailed);
        }

        let stream = unsafe { (api.create_stream)(spotter) };
        if stream.is_null() {
            unsafe { (api.destroy_spotter)(spotter) };
            return Err(WakeWordError::StreamCreateFailed);
        }

        let info = SherpaRuntimeInfo {
            lib_path: api.lib_path.clone(),
            version: api.version,
            abi_layout: api.abi_layout,
            model_files,
            tokenized_keywords,
        };

        Ok((
            Self {
                stream,
                spotter,
                api,
            },
            info,
        ))
    }

    fn reset(&mut self) {
        unsafe { (self.api.reset)(self.spotter, self.stream) };
    }

    fn process_chunk(&mut self, samples: &[f32]) -> Option<String> {
        unsafe {
            (self.api.accept_waveform)(
                self.stream,
                DEFAULT_SAMPLE_RATE as i32,
                samples.as_ptr(),
                samples.len() as i32,
            );
            while (self.api.is_ready)(self.spotter, self.stream) != 0 {
                (self.api.decode)(self.spotter, self.stream);
            }
            let res_ptr = (self.api.get_result)(self.spotter, self.stream);
            if res_ptr.is_null() {
                return None;
            }
            let detected = if !(*res_ptr).keyword.is_null() {
                let s = CStr::from_ptr((*res_ptr).keyword)
                    .to_string_lossy()
                    .trim()
                    .to_string();
                if s.is_empty() { None } else { Some(s) }
            } else {
                None
            };
            (self.api.destroy_result)(res_ptr);
            if detected.is_some() {
                (self.api.reset)(self.spotter, self.stream);
            }
            detected
        }
    }
}

impl Drop for SherpaKwsEngine {
    fn drop(&mut self) {
        if !self.stream.is_null() {
            unsafe { (self.api.destroy_stream)(self.stream) };
            self.stream = std::ptr::null();
        }
        if !self.spotter.is_null() {
            unsafe { (self.api.destroy_spotter)(self.spotter) };
            self.spotter = std::ptr::null();
        }
    }
}

// ---------------------------------------------------------------------------
// Meta "Hey Muse" Native Wake Word (`libmuse_wakeword.so`)
//
// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/wakeword.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.
// ---------------------------------------------------------------------------

/// `ww_config_t` in `esp32/components/muse_wakeword/include/ww_runner.h`.
#[repr(C)]
#[derive(Clone, Copy)]
struct MuseWwConfig {
    model: *const c_void,
    model_len: usize,
    sample_rate_hz: u32,
    sensitivity: c_int,
    vad: c_int,
}

type FnWwRunnerCreate = unsafe extern "C" fn(*const MuseWwConfig) -> *mut c_void;
type FnWwRunnerDestroy = unsafe extern "C" fn(*mut c_void);
type FnWwRunnerReset = unsafe extern "C" fn(*mut c_void);
type FnWwRunnerFeed = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> c_int;
type FnWwRunnerOk = unsafe extern "C" fn(*mut c_void) -> bool;

struct MuseWakeWordApi {
    lib_path: PathBuf,
    _lib: Library,
    create: FnWwRunnerCreate,
    destroy: FnWwRunnerDestroy,
    reset: FnWwRunnerReset,
    feed: FnWwRunnerFeed,
    ok: FnWwRunnerOk,
}

fn muse_wakeword_lib_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(raw) = std::env::var("MUSE_WAKEWORD_LIBRARY") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            out.push(if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map_or(p.clone(), |cwd| cwd.join(p))
            });
            return out;
        }
    }
    for path in DEFAULT_MUSE_WW_LIB_PATHS {
        out.push(PathBuf::from(path));
    }
    out
}

/// Read an optional external `.pte` model file safely through one non-blocking
/// open (rejecting FIFOs/devices, empty files, and files over 4 MiB).
pub fn read_muse_model(path: &Path) -> Result<Vec<u8>, WakeWordError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    if !meta.is_file() {
        return Err(WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: "not a regular file".to_string(),
        });
    }
    let mut data = Vec::new();
    file.by_ref()
        .take((MAX_MUSE_MODEL_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|e| WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    if data.is_empty() {
        return Err(WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: "empty model file".to_string(),
        });
    }
    if data.len() > MAX_MUSE_MODEL_BYTES {
        return Err(WakeWordError::MuseModelInvalid {
            path: path.to_path_buf(),
            detail: format!(
                "larger than the {} MiB limit",
                MAX_MUSE_MODEL_BYTES / (1024 * 1024)
            ),
        });
    }
    Ok(data)
}

impl MuseWakeWordApi {
    fn load() -> Result<Self, WakeWordError> {
        let candidates = muse_wakeword_lib_candidates();
        let mut searched = Vec::new();
        for path in candidates {
            searched.push(path.display().to_string());
            if !path.is_file() {
                continue;
            }
            let lib = unsafe { Library::new(&path) }.map_err(|e| WakeWordError::LibraryLoad {
                path: path.clone(),
                detail: e.to_string(),
            })?;
            let create: FnWwRunnerCreate = load_symbol(&lib, &path, b"ww_runner_create\0")?;
            let destroy: FnWwRunnerDestroy = load_symbol(&lib, &path, b"ww_runner_destroy\0")?;
            let reset: FnWwRunnerReset = load_symbol(&lib, &path, b"ww_runner_reset\0")?;
            let feed: FnWwRunnerFeed = load_symbol(&lib, &path, b"ww_runner_feed\0")?;
            let ok: FnWwRunnerOk = load_symbol(&lib, &path, b"ww_runner_ok\0")?;
            return Ok(Self {
                lib_path: path,
                _lib: lib,
                create,
                destroy,
                reset,
                feed,
                ok,
            });
        }
        Err(WakeWordError::MuseLibraryNotFound {
            searched: searched.join(", "),
        })
    }
}

#[derive(Debug, Clone)]
pub struct MuseWakeWordInfo {
    pub lib_path: PathBuf,
    pub sensitivity: MuseWakeWordSensitivity,
    pub external_model: Option<PathBuf>,
}

/// Validate that Meta's `libmuse_wakeword.so` loads cleanly (and any configured
/// external `.pte` model file is readable and within the 4 MiB limit).
pub fn validate_muse_wakeword_runtime(
    model_path: Option<&Path>,
    sensitivity: MuseWakeWordSensitivity,
) -> Result<MuseWakeWordInfo, WakeWordError> {
    if let Some(path) = model_path {
        let _ = read_muse_model(path)?;
    }
    let api = MuseWakeWordApi::load()?;
    Ok(MuseWakeWordInfo {
        lib_path: api.lib_path,
        sensitivity,
        external_model: model_path.map(Path::to_path_buf),
    })
}

struct MuseWakeWordEngine {
    // Field order guarantees `runner` is destroyed in Drop BEFORE `_model` and `api`.
    runner: *mut c_void,
    _model: Option<Vec<u8>>,
    api: MuseWakeWordApi,
}

// SAFETY: `MuseWakeWordEngine` is moved into a single dedicated OS worker thread
// and never accessed concurrently across threads.
unsafe impl Send for MuseWakeWordEngine {}

impl MuseWakeWordEngine {
    fn new(cfg: &SatelliteConfig) -> Result<(Self, MuseWakeWordInfo), WakeWordError> {
        let external_path = (!cfg.wake_word_muse_model.trim().is_empty())
            .then(|| PathBuf::from(cfg.wake_word_muse_model.trim()));
        let model = match &external_path {
            Some(path) => Some(read_muse_model(path)?),
            None => None,
        };
        let api = MuseWakeWordApi::load()?;
        let ww_cfg = MuseWwConfig {
            model: model
                .as_ref()
                .map_or(std::ptr::null(), |b| b.as_ptr().cast::<c_void>()),
            model_len: model.as_ref().map_or(0, Vec::len),
            sample_rate_hz: DEFAULT_SAMPLE_RATE,
            sensitivity: cfg.wake_word_sensitivity.as_c_int(),
            vad: 0,
        };
        let runner = unsafe { (api.create)(&ww_cfg) };
        if runner.is_null() {
            return Err(WakeWordError::MuseRunnerCreateFailed);
        }
        let info = MuseWakeWordInfo {
            lib_path: api.lib_path.clone(),
            sensitivity: cfg.wake_word_sensitivity,
            external_model: external_path,
        };
        Ok((
            Self {
                runner,
                _model: model,
                api,
            },
            info,
        ))
    }

    fn reset(&mut self) {
        unsafe { (self.api.reset)(self.runner) };
    }

    fn process_pcm_s16le(&mut self, pcm_s16le: &[u8]) -> Option<String> {
        let usable = pcm_s16le.len() & !1;
        if usable == 0 {
            return None;
        }
        let mut fired = false;
        let max_bytes = MUSE_WW_MAX_FRAMES * 2;
        for chunk in pcm_s16le[..usable].chunks(max_bytes) {
            let frames = chunk.len() / 2;
            let event = unsafe { (self.api.feed)(self.runner, chunk.as_ptr().cast(), frames) };
            if event == WW_EVENT_WAKE {
                fired = true;
            }
            if !unsafe { (self.api.ok)(self.runner) } {
                warn!("libmuse_wakeword inference error; resetting runner");
                self.reset();
                return None;
            }
        }
        if fired {
            self.reset();
            Some("hey muse".to_string())
        } else {
            None
        }
    }
}

impl Drop for MuseWakeWordEngine {
    fn drop(&mut self) {
        if !self.runner.is_null() {
            unsafe { (self.api.destroy)(self.runner) };
            self.runner = std::ptr::null_mut();
        }
    }
}

enum WakeDetector {
    Sherpa {
        engine: SherpaKwsEngine,
        f32_buf: Vec<f32>,
    },
    Muse(MuseWakeWordEngine),
}

impl WakeDetector {
    fn reset(&mut self) {
        match self {
            Self::Sherpa { engine, .. } => engine.reset(),
            Self::Muse(engine) => engine.reset(),
        }
    }

    fn process_pcm(&mut self, pcm_s16le: &[u8]) -> Option<String> {
        match self {
            Self::Sherpa { engine, f32_buf } => {
                let sample_count = pcm_s16le.len() / 2;
                if f32_buf.len() != sample_count {
                    f32_buf.resize(sample_count, 0.0);
                }
                for (dst, chunk) in f32_buf.iter_mut().zip(pcm_s16le.as_chunks::<2>().0) {
                    let sample = i16::from_le_bytes(*chunk);
                    *dst = sample as f32 / 32768.0;
                }
                engine.process_chunk(f32_buf)
            }
            Self::Muse(engine) => engine.process_pcm_s16le(pcm_s16le),
        }
    }
}

// ---------------------------------------------------------------------------
// Dedicated OS Worker Thread
// ---------------------------------------------------------------------------

pub struct WakeWordHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WakeWordHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WakeWordHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Start the configured on-device wake-word worker thread (`sherpa` or `muse`).
///
/// Gracefully logs a warning and returns `None` if the native library or model
/// files are missing or fail to initialize, allowing the satellite to keep
/// running with action-button triggers.
pub fn start_wake_word_worker(
    cfg: &SatelliteConfig,
    is_muted: Arc<AtomicBool>,
    is_call_active: Arc<AtomicBool>,
    trigger_tx: mpsc::Sender<WakeDetection>,
) -> Option<WakeWordHandle> {
    start_wake_word_worker_with_cooldown(
        cfg,
        is_muted,
        is_call_active,
        trigger_tx,
        DEFAULT_COOLDOWN,
    )
}

pub fn start_wake_word_worker_with_cooldown(
    cfg: &SatelliteConfig,
    is_muted: Arc<AtomicBool>,
    is_call_active: Arc<AtomicBool>,
    trigger_tx: mpsc::Sender<WakeDetection>,
    cooldown: Duration,
) -> Option<WakeWordHandle> {
    let mut detector = match cfg.wake_word_engine {
        WakeWordEngine::Sherpa => match SherpaKwsEngine::new(cfg) {
            Ok((engine, runtime_info)) => {
                info!(
                    lib = %runtime_info.lib_path.display(),
                    version = %runtime_info.version,
                    abi = %runtime_info.abi_layout,
                    phrase = %cfg.wake_word_phrase,
                    preroll_ms = cfg.wake_word_preroll_ms,
                    assistant_mic_sock = %cfg.assistant_mic_sock,
                    "On-device sherpa-onnx wake-word detector ready"
                );
                WakeDetector::Sherpa {
                    engine,
                    f32_buf: vec![0.0_f32; KWS_CHUNK_SAMPLES],
                }
            }
            Err(err) => {
                warn!(
                    error = %err,
                    model_dir = %cfg.wake_word_model,
                    "Wake-word engine unavailable; continuing without on-device wake word"
                );
                return None;
            }
        },
        WakeWordEngine::Muse => match MuseWakeWordEngine::new(cfg) {
            Ok((engine, info_ww)) => {
                info!(
                    lib = %info_ww.lib_path.display(),
                    sensitivity = info_ww.sensitivity.as_str(),
                    preroll_ms = cfg.wake_word_preroll_ms,
                    assistant_mic_sock = %cfg.assistant_mic_sock,
                    "On-device Hey Muse wake-word detector ready"
                );
                WakeDetector::Muse(engine)
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "Muse wake-word engine unavailable; continuing without on-device wake word"
                );
                return None;
            }
        },
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let sock_path = PathBuf::from(&cfg.assistant_mic_sock);
    let preroll_ms = cfg.wake_word_preroll_ms;

    let thread = std::thread::Builder::new()
        .name("dotdot-kws".to_string())
        .spawn(move || {
            let mut stream: Option<UnixStream> = None;
            let mut pcm_buf = Vec::with_capacity(KWS_CHUNK_BYTES);
            let mut read_buf = [0u8; KWS_CHUNK_BYTES];
            let mut preroll = PreRollRing::from_ms(preroll_ms, DEFAULT_SAMPLE_RATE);
            let mut paused = false;
            let mut warned_sock = false;
            let mut last_trigger: Option<Instant> = None;

            while !stop_flag.load(Ordering::Acquire) {
                let should_pause =
                    is_muted.load(Ordering::Acquire) || is_call_active.load(Ordering::Acquire);
                if should_pause {
                    if !paused {
                        debug!("Wake-word worker paused (muted or call active); resetting KWS stream");
                        paused = true;
                    }
                    stream = None;
                    pcm_buf.clear();
                    preroll.clear();
                    detector.reset();
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                if paused {
                    debug!("Wake-word worker resumed");
                    paused = false;
                }

                if stream.is_none() {
                    match UnixStream::connect(&sock_path) {
                        Ok(s) => {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                            debug!(path = %sock_path.display(), "Connected to assistant mic socket");
                            warned_sock = false;
                            stream = Some(s);
                        }
                        Err(err) => {
                            if !warned_sock {
                                warn!(
                                    path = %sock_path.display(),
                                    error = %err,
                                    "Cannot connect to assistant mic socket; will retry"
                                );
                                warned_sock = true;
                            }
                            std::thread::sleep(Duration::from_millis(500));
                            continue;
                        }
                    }
                }

                let needed = KWS_CHUNK_BYTES - pcm_buf.len();
                let read_res = stream
                    .as_mut()
                    .expect("stream initialized above")
                    .read(&mut read_buf[..needed]);

                match read_res {
                    Ok(0) => {
                        debug!(path = %sock_path.display(), "Assistant mic socket EOF; reconnecting");
                        stream = None;
                        pcm_buf.clear();
                        preroll.clear();
                        detector.reset();
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    Ok(n) => {
                        pcm_buf.extend_from_slice(&read_buf[..n]);
                    }
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                    {
                        continue;
                    }
                    Err(err) => {
                        debug!(
                            path = %sock_path.display(),
                            error = %err,
                            "Assistant mic read error; reconnecting"
                        );
                        stream = None;
                        pcm_buf.clear();
                        preroll.clear();
                        detector.reset();
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                }

                if pcm_buf.len() < KWS_CHUNK_BYTES {
                    continue;
                }

                // Check privacy flags immediately BEFORE running KWS inference.
                if is_muted.load(Ordering::Acquire) || is_call_active.load(Ordering::Acquire) {
                    stream = None;
                    pcm_buf.clear();
                    preroll.clear();
                    detector.reset();
                    continue;
                }

                preroll.push(&pcm_buf);
                let detected = detector.process_pcm(&pcm_buf);
                pcm_buf.clear();

                if let Some(keyword) = detected {
                    // Privacy invariant: recheck muted / call_active immediately AFTER inference.
                    if is_muted.load(Ordering::Acquire) || is_call_active.load(Ordering::Acquire) {
                        debug!(
                            keyword = %keyword,
                            "Suppressing wake-word trigger: muted or call became active during inference"
                        );
                        stream = None;
                        preroll.clear();
                        detector.reset();
                        continue;
                    }

                    let in_cooldown = last_trigger
                        .map(|t| t.elapsed() < cooldown)
                        .unwrap_or(false);
                    if in_cooldown {
                        debug!(keyword = %keyword, "Suppressing wake-word trigger during cooldown");
                        continue;
                    }

                    last_trigger = Some(Instant::now());
                    let preroll_pcm = preroll.take_all();
                    info!(
                        keyword = %keyword,
                        preroll_bytes = preroll_pcm.len(),
                        "Wake word triggered"
                    );
                    if trigger_tx
                        .try_send(WakeDetection {
                            keyword,
                            preroll_pcm,
                        })
                        .is_err()
                    {
                        debug!("Wake-word trigger channel full or closed");
                    }
                }
            }
            debug!("Wake-word OS worker thread exiting");
        })
        .ok()?;

    Some(WakeWordHandle {
        stop,
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_semver_and_selects_abi_layout() {
        assert_eq!(parse_semver("1.12.0").unwrap(), SemVer::new(1, 12, 0));
        assert_eq!(parse_semver("v2.0.3").unwrap(), SemVer::new(2, 0, 3));
        assert_eq!(parse_semver("2.0.4-rc1+git").unwrap(), SemVer::new(2, 0, 4));
        assert_eq!(parse_semver("2.1").unwrap(), SemVer::new(2, 1, 0));
        assert!(parse_semver("not-a-version").is_err());
        assert!(parse_semver("1.2.3.4").is_err());

        assert!(select_abi_layout(SemVer::new(1, 12, 11)).is_err());
        assert_eq!(
            select_abi_layout(SemVer::new(1, 12, 12)).unwrap(),
            SherpaAbiLayout::V1_12To2_0_3
        );
        assert_eq!(
            select_abi_layout(SemVer::new(2, 0, 3)).unwrap(),
            SherpaAbiLayout::V1_12To2_0_3
        );
        assert_eq!(
            select_abi_layout(SemVer::new(2, 0, 4)).unwrap(),
            SherpaAbiLayout::V2_0_4Plus
        );
        assert!(select_abi_layout(SemVer::new(2, 0, 5)).is_err());
        assert!(select_abi_layout(SemVer::new(2, 5, 0)).is_err());

        // Verify the exact ABI struct delta: V2 adds a single trailing pointer (`kaldi.model_dir`).
        assert_eq!(
            std::mem::size_of::<SherpaOnnxOnlineModelConfigV2>(),
            std::mem::size_of::<SherpaOnnxOnlineModelConfigV1>()
                + std::mem::size_of::<*const c_char>()
        );
    }

    #[test]
    fn discovers_model_files_with_int8_and_fp32_preferences() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("encoder-epoch-12.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("encoder-epoch-12.int8.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("decoder-epoch-12.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("decoder-epoch-12.int8.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("joiner-epoch-12.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("joiner-epoch-12.int8.onnx"), b"").unwrap();
        std::fs::write(dir.path().join("tokens.txt"), b"<blk> 0\n").unwrap();

        let files = discover_model_files(dir.path()).unwrap();
        assert_eq!(
            files.encoder.file_name().unwrap(),
            "encoder-epoch-12.int8.onnx"
        );
        assert_eq!(files.decoder.file_name().unwrap(), "decoder-epoch-12.onnx");
        assert_eq!(
            files.joiner.file_name().unwrap(),
            "joiner-epoch-12.int8.onnx"
        );
        assert_eq!(files.tokens.file_name().unwrap(), "tokens.txt");

        // Missing tokens.txt produces an error.
        std::fs::remove_file(dir.path().join("tokens.txt")).unwrap();
        assert!(discover_model_files(dir.path()).is_err());
    }

    #[test]
    fn tokenizes_english_phrases_and_verbatim_bpe_lines() {
        let tokens_txt = "\
<blk> 0
<sos/eos> 1
<unk> 2
▁ 3
▁HE 10
▁H 11
EY 12
Y 13
▁DO 14
T 15
▁OK 16
AY 17
▁A 18
▁AB 19
BC 20
";
        let vocab = BpeVocab::from_str_contents(tokens_txt);

        // Natural English phrases -> exact BPE tokenization with @label suffixes.
        let out = tokenize_keywords_phrase("hey dot, okay dot", &vocab).unwrap();
        assert_eq!(out, "▁HE Y ▁DO T @hey_dot\n▁OK AY ▁DO T @okay_dot\n");

        // Verbatim pre-tokenized input containing '▁' is preserved and validated.
        let verbatim = "▁HE Y ▁DO T :2.0 #0.25 @hey_dot\n▁OK AY ▁DO T @okay_dot";
        let out_verbatim = tokenize_keywords_phrase(verbatim, &vocab).unwrap();
        assert_eq!(
            out_verbatim,
            "▁HE Y ▁DO T :2.0 #0.25 @hey_dot\n▁OK AY ▁DO T @okay_dot\n"
        );

        // DP backtracks gracefully when greedy longest-prefix ("▁AB") has no remainder ("C").
        let backtrack = tokenize_keywords_phrase("abc", &vocab).unwrap();
        assert_eq!(backtrack, "▁A BC @abc\n");

        // Unknown tokens in verbatim mode fail cleanly.
        assert!(tokenize_keywords_phrase("▁NOPE T @nope", &vocab).is_err());

        // Untokenizable characters fail cleanly.
        assert!(tokenize_keywords_phrase("xyz", &vocab).is_err());

        // Empty phrase fails cleanly.
        assert!(tokenize_keywords_phrase("   ", &vocab).is_err());
    }

    #[test]
    fn preroll_ring_wraps_chunks_and_clears_cleanly() {
        let mut ring = PreRollRing::from_ms(100, DEFAULT_SAMPLE_RATE);
        assert_eq!(ring.max_bytes(), 3200); // 100 ms * 16 kHz * 2 B
        assert!(ring.is_empty());

        ring.push(&[1u8; 2000]);
        ring.push(&[2u8; 2000]);
        assert_eq!(ring.len(), 3200);
        let taken = ring.take_all();
        assert!(ring.is_empty());
        assert_eq!(taken.len(), 3200);
        assert!(taken[..1200].iter().all(|&b| b == 1));
        assert!(taken[1200..].iter().all(|&b| b == 2));

        // Frame chunking zero-pads partial trailing frames.
        let frames = split_preroll_frames(&[7u8; 700], 640);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].len(), 640);
        assert_eq!(frames[1].len(), 640);
        assert!(frames[1][..60].iter().all(|&b| b == 7));
        assert!(frames[1][60..].iter().all(|&b| b == 0));

        // Zero-duration pre-roll keeps no audio.
        let mut disabled = PreRollRing::from_ms(0, DEFAULT_SAMPLE_RATE);
        disabled.push(&[9u8; 640]);
        assert!(disabled.is_empty());
    }

    #[test]
    fn muse_model_reader_enforces_regular_file_and_size_bounds() {
        let dir = tempdir().unwrap();

        // Missing file -> error.
        assert!(read_muse_model(&dir.path().join("nope.pte")).is_err());
        // Directory -> error.
        assert!(read_muse_model(dir.path()).is_err());
        // Empty file -> error.
        let empty = dir.path().join("empty.pte");
        std::fs::write(&empty, b"").unwrap();
        assert!(read_muse_model(&empty).is_err());
        // Oversized file (> 4 MiB) -> error.
        let big = dir.path().join("big.pte");
        std::fs::write(&big, vec![0u8; MAX_MUSE_MODEL_BYTES + 1]).unwrap();
        assert!(read_muse_model(&big).is_err());
        // FIFO -> rejected without blocking.
        let fifo = dir.path().join("pipe.pte");
        let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(read_muse_model(&fifo).is_err());

        // Valid regular file -> succeeds.
        let good = dir.path().join("hey_muse.pte");
        std::fs::write(&good, b"pte-payload").unwrap();
        assert_eq!(read_muse_model(&good).unwrap(), b"pte-payload");
    }

    #[test]
    fn muse_sensitivity_matches_sdk_c_enum() {
        assert_eq!(MuseWakeWordSensitivity::Low.as_c_int(), 0);
        assert_eq!(MuseWakeWordSensitivity::Default.as_c_int(), 1);
        assert_eq!(MuseWakeWordSensitivity::High.as_c_int(), 2);
    }
}
