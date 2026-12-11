use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub const DEFAULT_SAMPLE_RATE: u32 = 16_000;
pub const DEFAULT_CHANNELS: u16 = 1;
pub const DEFAULT_FRAME_MS: u32 = 20;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
    #[error("missing required secret environment variable `{env_var}`{hint}")]
    SecretMissing { env_var: String, hint: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    #[default]
    ChatgptDotCall,
    ModularPipeline,
    Loopback,
    Muse,
}

impl BackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ChatgptDotCall => "chatgpt-dot-call",
            Self::ModularPipeline => "modular-pipeline",
            Self::Loopback => "loopback",
            Self::Muse => "muse",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BridgeConfig {
    pub host: String,
    pub port: u16,
    pub auth_token_env: String,
    pub backend: BackendKind,
    pub idle_timeout_sec: u64,
    pub max_call_duration_sec: u64,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8765,
            auth_token_env: "DOTDOT_TOKEN".to_string(),
            backend: BackendKind::ChatgptDotCall,
            idle_timeout_sec: 90,
            max_call_duration_sec: 1800,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipeWireConfig {
    pub mic_sink: String,
    pub mic_source: String,
    pub spk_sink: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub frame_ms: u32,
}

impl Default for PipeWireConfig {
    fn default() -> Self {
        Self {
            mic_sink: "dotdot_mic_sink".to_string(),
            mic_source: "dotdot_mic".to_string(),
            spk_sink: "dotdot_spk_sink".to_string(),
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frame_ms: DEFAULT_FRAME_MS,
        }
    }
}

impl PipeWireConfig {
    pub fn frame_bytes(&self) -> usize {
        let samples = (self.sample_rate as usize * self.frame_ms as usize) / 1000;
        samples * self.channels as usize * 2
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChatGptDotSelectors {
    pub call_button: Vec<String>,
    pub hangup_button: Vec<String>,
    pub mute_button: Vec<String>,
    pub unmute_button: Vec<String>,
    pub active_call: Vec<String>,
}

impl Default for ChatGptDotSelectors {
    fn default() -> Self {
        Self {
            call_button: vec![
                r#"button[aria-label="Start call"]"#.to_string(),
                r#"button[aria-label*="call" i]"#.to_string(),
                r#"button[aria-label*="voice" i]"#.to_string(),
                r#"[data-testid*="voice" i]"#.to_string(),
            ],
            hangup_button: vec![
                r#"button[aria-label="Hang up"]"#.to_string(),
                r#"button[aria-label*="End call" i]"#.to_string(),
                r#"button[aria-label*="Hang up" i]"#.to_string(),
            ],
            mute_button: vec![
                r#"button[aria-label="Mute"]"#.to_string(),
                r#"button[aria-label^="Mute" i]"#.to_string(),
            ],
            unmute_button: vec![
                r#"button[aria-label="Unmute"]"#.to_string(),
                r#"button[aria-label^="Unmute" i]"#.to_string(),
            ],
            active_call: vec![
                r#"button[aria-label="Hang up"]"#.to_string(),
                r#"button[aria-label*="End call" i]"#.to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChatGptDotCallConfig {
    pub url: String,
    pub profile_dir: String,
    pub headless: bool,
    pub executable_path: String,
    pub speaking_rms_threshold: f64,
    pub speaking_hold_ms: u64,
    pub selectors: ChatGptDotSelectors,
}

impl Default for ChatGptDotCallConfig {
    fn default() -> Self {
        Self {
            url: "https://chatgpt.com/dots/home".to_string(),
            profile_dir: ".chromium-profile".to_string(),
            headless: true,
            executable_path: String::new(),
            speaking_rms_threshold: 300.0,
            speaking_hold_ms: 350,
            selectors: ChatGptDotSelectors::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModularPipelineConfig {
    pub vad_rms_threshold: f64,
    pub vad_silence_ms: u64,
    pub max_utterance_sec: f64,
    pub stt_base_url: String,
    pub stt_model: String,
    pub stt_api_key_env: String,
    pub llm_base_url: String,
    pub llm_model: String,
    pub llm_api_key_env: String,
    pub system_prompt: String,
    pub tts_base_url: String,
    pub tts_model: String,
    pub tts_voice: String,
    pub tts_api_key_env: String,
}

impl Default for ModularPipelineConfig {
    fn default() -> Self {
        Self {
            vad_rms_threshold: 450.0,
            vad_silence_ms: 900,
            max_utterance_sec: 20.0,
            stt_base_url: "http://127.0.0.1:8000/v1".to_string(),
            stt_model: "whisper-1".to_string(),
            stt_api_key_env: "STT_API_KEY".to_string(),
            llm_base_url: "http://127.0.0.1:8080/v1".to_string(),
            llm_model: "dot".to_string(),
            llm_api_key_env: "LLM_API_KEY".to_string(),
            system_prompt: "You are a concise, helpful voice assistant speaking through a smart speaker. Reply in natural spoken sentences without markdown.".to_string(),
            tts_base_url: "http://127.0.0.1:8880/v1".to_string(),
            tts_model: "tts-1".to_string(),
            tts_voice: "alloy".to_string(),
            tts_api_key_env: "TTS_API_KEY".to_string(),
        }
    }
}

/// Debug backend: plays each captured utterance back to the speaker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoopbackConfig {
    pub vad_rms_threshold: f64,
    pub vad_silence_ms: u64,
    pub max_utterance_sec: f64,
}

impl Default for LoopbackConfig {
    fn default() -> Self {
        let mp = ModularPipelineConfig::default();
        Self {
            vad_rms_threshold: mp.vad_rms_threshold,
            vad_silence_ms: mp.vad_silence_ms,
            max_utterance_sec: mp.max_utterance_sec,
        }
    }
}

/// Which Muse chat the Dot talks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MuseChat {
    /// A chat of its own (the id lives in `dot.json`), so the Dot's traffic
    /// stays out of the main chat.
    #[default]
    Dedicated,
    /// The account's main chat.
    Main,
}

impl MuseChat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dedicated => "dedicated",
            Self::Main => "main",
        }
    }
}

/// How the Muse voice backend conducts a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MuseMode {
    /// Spoken Q&A turns: WAV voice note -> Muse reply -> MP3 TTS.
    #[default]
    Turns,
    /// Realtime full-duplex voice call (M8).
    Realtime,
}

impl MuseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Turns => "turns",
            Self::Realtime => "realtime",
        }
    }
}

/// Muse voice backend and link settings (`backend = "muse"` and `dotdot muse ...`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MuseConfig {
    /// Voice session mode (`"turns"` or `"realtime"`).
    pub mode: MuseMode,
    /// Directory of `identity.json`, `pairing.json` and `dot.json`.
    pub state_dir: String,
    /// Environment variable (or `.env` entry) holding the SDK token.
    pub sdk_token_env: String,
    pub display_name: String,
    pub model_id: String,
    pub model_name: String,
    pub chat: MuseChat,
    /// Optional `device` hint sent with voice turns (`"mcu-wearable"` asks Muse
    /// for short plain spoken sentences; empty string turns the hint off).
    pub spoken_hint: String,
    /// Optional path to a custom Markdown `device.guide` (<= 4096 bytes); built-in when empty.
    pub guide_path: String,
    pub vad_rms_threshold: f64,
    pub vad_silence_ms: u64,
    pub max_utterance_sec: f64,
    pub no_speech_timeout_sec: f64,
    pub follow_up_sec: f64,
    pub still_working_after_sec: f64,
    pub max_turn_sec: f64,
    /// Half-duplex mic gating during realtime voice calls (`true` by default;
    /// set `false` for full-duplex barge-in if echo cancellation is good enough).
    pub realtime_half_duplex: bool,
    /// Idle timeout (seconds) during realtime voice calls when no turn is active.
    pub realtime_idle_timeout_sec: f64,
    /// Maximum overall duration (seconds) of one realtime voice call.
    pub realtime_overall_timeout_sec: f64,
    /// Allowlisted `link.invoke` commands (M6).
    pub commands: Vec<String>,
}

impl Default for MuseConfig {
    fn default() -> Self {
        Self {
            mode: MuseMode::Turns,
            state_dir: crate::muse::state::DEFAULT_STATE_DIR.to_string(),
            sdk_token_env: "MUSE_SDK_TOKEN".to_string(),
            display_name: crate::muse::service::DEFAULT_DISPLAY_NAME.to_string(),
            model_id: crate::muse::service::DEFAULT_MODEL_ID.to_string(),
            model_name: crate::muse::service::DEFAULT_MODEL_NAME.to_string(),
            chat: MuseChat::Dedicated,
            spoken_hint: "mcu-wearable".to_string(),
            guide_path: String::new(),
            vad_rms_threshold: 450.0,
            vad_silence_ms: 900,
            max_utterance_sec: 30.0,
            no_speech_timeout_sec: 6.0,
            follow_up_sec: 5.0,
            still_working_after_sec: 20.0,
            max_turn_sec: 90.0,
            realtime_half_duplex: true,
            realtime_idle_timeout_sec: 45.0,
            realtime_overall_timeout_sec: 300.0,
            commands: crate::muse::commands::default_allowlist(),
        }
    }
}

impl MuseConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |what: &str| ConfigError::Validation(format!("backends.muse.{what}"));
        if self.state_dir.trim().is_empty() {
            return Err(bad("state_dir must not be empty"));
        }
        if self.sdk_token_env.trim().is_empty() {
            return Err(bad("sdk_token_env must not be empty"));
        }
        if self.display_name.trim().is_empty() {
            return Err(bad("display_name must not be empty"));
        }
        if !self.vad_rms_threshold.is_finite() || self.vad_rms_threshold <= 0.0 {
            return Err(bad("vad_rms_threshold must be > 0"));
        }
        if self.vad_silence_ms == 0 {
            return Err(bad("vad_silence_ms must be > 0"));
        }
        if !self.max_utterance_sec.is_finite()
            || self.max_utterance_sec <= 0.0
            || self.max_utterance_sec > 60.0
        {
            return Err(bad("max_utterance_sec must be in (0, 60]"));
        }
        if !self.no_speech_timeout_sec.is_finite() || self.no_speech_timeout_sec <= 0.0 {
            return Err(bad("no_speech_timeout_sec must be > 0"));
        }
        if !self.follow_up_sec.is_finite() || self.follow_up_sec < 0.0 {
            return Err(bad("follow_up_sec must be >= 0"));
        }
        if !self.still_working_after_sec.is_finite() || self.still_working_after_sec < 0.0 {
            return Err(bad("still_working_after_sec must be >= 0"));
        }
        if !self.max_turn_sec.is_finite() || self.max_turn_sec <= 0.0 {
            return Err(bad("max_turn_sec must be > 0"));
        }
        if !self.realtime_idle_timeout_sec.is_finite() || self.realtime_idle_timeout_sec <= 0.0 {
            return Err(bad("realtime_idle_timeout_sec must be > 0"));
        }
        if !self.realtime_overall_timeout_sec.is_finite()
            || self.realtime_overall_timeout_sec <= 0.0
        {
            return Err(bad("realtime_overall_timeout_sec must be > 0"));
        }
        for cmd in &self.commands {
            if !crate::muse::commands::is_known_command(cmd) {
                return Err(ConfigError::Validation(format!(
                    "backends.muse.commands contains unknown command `{cmd}`"
                )));
            }
        }
        crate::muse::link::check_model(&self.model_id, &self.model_name, None)
            .map_err(|e| ConfigError::Validation(format!("backends.muse: {e}")))?;
        Ok(())
    }

    /// `state_dir` with `~/` expanded.
    pub fn state_path(&self) -> PathBuf {
        expand_tilde(&self.state_dir)
    }

    /// Optional `device` hint for spoken replies (`None` when disabled).
    pub fn spoken_hint(&self) -> Option<&str> {
        let trimmed = self.spoken_hint.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    /// Load the custom `device.guide` if `guide_path` is configured, or build
    /// the default guide reflecting the enabled command allowlist.
    pub fn resolve_guide(&self) -> Result<String, String> {
        let trimmed = self.guide_path.trim();
        if trimmed.is_empty() {
            return Ok(crate::muse::commands::build_device_guide(&self.commands));
        }
        let path = expand_tilde(trimmed);
        let text = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "failed to read backends.muse.guide_path {}: {e}",
                path.display()
            )
        })?;
        crate::muse::link::check_model(&self.model_id, &self.model_name, Some(&text))
            .map_err(|e| format!("invalid backends.muse.guide_path {}: {e}", path.display()))?;
        Ok(text)
    }

    /// The SDK token, if one is configured (`None` when it is not set).
    pub fn resolve_sdk_token(&self, dotenv_path: Option<&Path>) -> Option<String> {
        resolve_optional_secret(&self.sdk_token_env, dotenv_path)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackendsConfig {
    pub chatgpt_dot_call: ChatGptDotCallConfig,
    pub modular_pipeline: ModularPipelineConfig,
    pub loopback: LoopbackConfig,
    pub muse: MuseConfig,
}

/// Which on-device wake-word detector engine the satellite runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WakeWordEngine {
    /// Open-vocabulary sherpa-onnx KWS (`libsherpa-onnx-c-api.so`).
    #[default]
    Sherpa,
    /// Meta's trained "Hey Muse" detector (`libmuse_wakeword.so`).
    Muse,
}

impl WakeWordEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sherpa => "sherpa",
            Self::Muse => "muse",
        }
    }
}

/// Sensitivity setting for Meta's `libmuse_wakeword.so` (`ww_config_t.sensitivity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MuseWakeWordSensitivity {
    Low,
    #[default]
    Default,
    High,
}

impl MuseWakeWordSensitivity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Default => "default",
            Self::High => "high",
        }
    }

    pub fn as_c_int(self) -> i32 {
        match self {
            Self::Low => 0,
            Self::Default => 1,
            Self::High => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SatelliteConfig {
    pub device_id: String,
    pub bridge_url: String,
    pub auth_token_env: String,
    pub assistant_mic_sock: String,
    pub call_mic_sock: String,
    pub ring_control_fifo: String,
    pub mute_state_file: String,
    pub pipewire_runtime_dir: String,
    pub action_button_device_name: String,
    pub action_button_keycode: u16,
    pub enable_action_button: bool,
    pub enable_wake_word: bool,
    pub wake_word_engine: WakeWordEngine,
    pub wake_word_model: String,
    pub wake_word_phrase: String,
    pub wake_word_threshold: f32,
    pub wake_word_score: f32,
    pub wake_word_threads: i32,
    pub wake_word_sensitivity: MuseWakeWordSensitivity,
    /// Optional external `.pte` model file for `wake_word_engine = "muse"`
    /// (empty uses the model embedded in `libmuse_wakeword.so`).
    pub wake_word_muse_model: String,
    /// Milliseconds of recent `assistant.sock` audio kept locally in RAM and
    /// handed to the uplink only after a local wake-word detection (`0` disables).
    pub wake_word_preroll_ms: u32,
    pub play_earcons: bool,
}

impl Default for SatelliteConfig {
    fn default() -> Self {
        Self {
            device_id: "echo-dot-1".to_string(),
            bridge_url: "ws://127.0.0.1:8765/ws".to_string(),
            auth_token_env: "DOTDOT_TOKEN".to_string(),
            assistant_mic_sock: "/run/biscuit-mic/assistant.sock".to_string(),
            call_mic_sock: "/run/biscuit-mic/call.sock".to_string(),
            ring_control_fifo: "/run/biscuit-ring/control".to_string(),
            mute_state_file: "/run/biscuit-audio/muted".to_string(),
            pipewire_runtime_dir: "/run/pipewire".to_string(),
            action_button_device_name: "mt6779-keypad".to_string(),
            action_button_keycode: 583,
            enable_action_button: true,
            enable_wake_word: false,
            wake_word_engine: WakeWordEngine::Sherpa,
            wake_word_model:
                "/var/lib/dotdot/models/sherpa-onnx-kws-zipformer-gigaspeech-3.3M-2024-01-01"
                    .to_string(),
            wake_word_phrase: "hey dot".to_string(),
            wake_word_threshold: 0.25,
            wake_word_score: 1.5,
            wake_word_threads: 2,
            wake_word_sensitivity: MuseWakeWordSensitivity::Default,
            wake_word_muse_model: String::new(),
            wake_word_preroll_ms: 1000,
            play_earcons: true,
        }
    }
}

/// How `dotdot deploy` provisions the Dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DeployMode {
    /// Satellite only; the bridge runs on another host (`dotdot-satellite` service).
    #[default]
    Satellite,
    /// Everything on the Dot via `dotdot run` (`dotdot` service).
    Standalone,
}

impl DeployMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Satellite => "satellite",
            Self::Standalone => "standalone",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeployConfig {
    pub mode: DeployMode,
    pub ssh_host: String,
    pub remote_dir: String,
    pub satellite_binary_path: String,
    pub sherpa_lib_path: String,
    /// Optional local Muse state directory (`identity.json` and `pairing.json`)
    /// to copy to `[backends.muse] state_dir` on the Dot (fallback when pairing
    /// on another Linux host).
    pub muse_state_dir: String,
}

impl Default for DeployConfig {
    fn default() -> Self {
        Self {
            mode: DeployMode::Satellite,
            ssh_host: "biscuit".to_string(),
            remote_dir: "/var/lib/dotdot".to_string(),
            satellite_binary_path: String::new(),
            sherpa_lib_path: String::new(),
            muse_state_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub bridge: BridgeConfig,
    pub pipewire: PipeWireConfig,
    pub backends: BackendsConfig,
    pub satellite: SatelliteConfig,
    pub deploy: DeployConfig,
    #[serde(skip)]
    pub config_path: Option<PathBuf>,
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: AppConfig = toml::from_str(&raw)?;
        cfg.config_path = Some(path.to_path_buf());
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bridge.port == 0 {
            return Err(ConfigError::Validation("bridge.port must be > 0".into()));
        }
        if self.bridge.idle_timeout_sec == 0 {
            return Err(ConfigError::Validation(
                "bridge.idle_timeout_sec must be > 0".into(),
            ));
        }
        if self.bridge.max_call_duration_sec < self.bridge.idle_timeout_sec {
            return Err(ConfigError::Validation(
                "bridge.max_call_duration_sec must be >= bridge.idle_timeout_sec".into(),
            ));
        }
        if self.pipewire.sample_rate != DEFAULT_SAMPLE_RATE {
            return Err(ConfigError::Validation(format!(
                "pipewire.sample_rate must be {DEFAULT_SAMPLE_RATE} Hz"
            )));
        }
        if self.pipewire.channels != DEFAULT_CHANNELS {
            return Err(ConfigError::Validation(
                "pipewire.channels must be 1 (mono)".into(),
            ));
        }
        #[allow(clippy::manual_is_multiple_of)]
        if self.pipewire.frame_ms == 0 || 1000 % self.pipewire.frame_ms != 0 {
            return Err(ConfigError::Validation(
                "pipewire.frame_ms must evenly divide 1000 (e.g. 20)".into(),
            ));
        }
        self.backends.muse.validate()?;
        validate_url(
            &self.backends.chatgpt_dot_call.url,
            &["http", "https"],
            "backends.chatgpt_dot_call.url",
        )?;
        validate_url(
            &self.satellite.bridge_url,
            &["ws", "wss"],
            "satellite.bridge_url",
        )?;
        if !(0.0..=1.0).contains(&self.satellite.wake_word_threshold)
            || self.satellite.wake_word_threshold <= 0.0
        {
            return Err(ConfigError::Validation(
                "satellite.wake_word_threshold must be in (0.0, 1.0]".into(),
            ));
        }
        if !(0.0..=20.0).contains(&self.satellite.wake_word_score)
            || self.satellite.wake_word_score <= 0.0
        {
            return Err(ConfigError::Validation(
                "satellite.wake_word_score must be in (0.0, 20.0]".into(),
            ));
        }
        if !(1..=8).contains(&self.satellite.wake_word_threads) {
            return Err(ConfigError::Validation(
                "satellite.wake_word_threads must be in 1..=8".into(),
            ));
        }
        if self.satellite.wake_word_preroll_ms > 3000 {
            return Err(ConfigError::Validation(
                "satellite.wake_word_preroll_ms must be in 0..=3000".into(),
            ));
        }
        Ok(())
    }

    pub fn resolve_profile_dir(&self) -> PathBuf {
        let raw = expand_tilde(&self.backends.chatgpt_dot_call.profile_dir);
        if raw.is_absolute() {
            return raw;
        }
        if let Some(cfg_path) = &self.config_path
            && let Some(parent) = cfg_path.parent()
        {
            return parent.join(raw);
        }
        raw
    }

    pub fn resolve_bridge_token(&self, dotenv_path: Option<&Path>) -> Result<String, ConfigError> {
        resolve_secret(&self.bridge.auth_token_env, dotenv_path)
    }

    pub fn resolve_satellite_token(
        &self,
        dotenv_path: Option<&Path>,
    ) -> Result<String, ConfigError> {
        resolve_secret(&self.satellite.auth_token_env, dotenv_path)
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(path)
}

fn validate_url(raw: &str, schemes: &[&str], field: &str) -> Result<(), ConfigError> {
    let parsed = Url::parse(raw)
        .map_err(|e| ConfigError::Validation(format!("{field} is not a valid URL: {e}")))?;
    if !schemes.contains(&parsed.scheme()) {
        return Err(ConfigError::Validation(format!(
            "{field} scheme must be one of {schemes:?}, got {:?}",
            parsed.scheme()
        )));
    }
    Ok(())
}

pub fn parse_dotenv_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim().to_string();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = val[1..val.len() - 1].to_string();
        }
        map.insert(key.to_string(), val);
    }
    map
}

pub fn resolve_dotenv_path(config_path: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let sibling = config_path.parent()?.join(".env");
    if sibling.is_file() {
        return Some(sibling);
    }
    let cwd = PathBuf::from(".env");
    if cwd.is_file() {
        return Some(cwd);
    }
    None
}

pub fn resolve_secret(env_var: &str, dotenv_path: Option<&Path>) -> Result<String, ConfigError> {
    if let Ok(val) = std::env::var(env_var) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(path) = dotenv_path {
        let map = parse_dotenv_file(path);
        if let Some(val) = map.get(env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    let hint = match dotenv_path {
        Some(p) => format!(" (checked process env and {})", p.display()),
        None => " (checked process env; pass --dotenv or export it)".to_string(),
    };
    Err(ConfigError::SecretMissing {
        env_var: env_var.to_string(),
        hint,
    })
}

pub fn resolve_optional_secret(env_var: &str, dotenv_path: Option<&Path>) -> Option<String> {
    if env_var.trim().is_empty() {
        return None;
    }
    resolve_secret(env_var, dotenv_path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_example_config_cleanly() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let cfg = AppConfig::load(&example).expect("config.example.toml must parse cleanly");
        assert_eq!(cfg.bridge.port, 8765);
        assert_eq!(cfg.pipewire.frame_bytes(), 640);
        assert_eq!(cfg.satellite.wake_word_phrase, "hey dot");
    }

    #[test]
    fn parses_loopback_backend_and_deploy_mode() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            "[bridge]\nbackend = \"loopback\"\n[backends.loopback]\nvad_silence_ms = 500\n[deploy]\nmode = \"standalone\"\n",
        )
        .unwrap();
        let cfg = AppConfig::load(&p).unwrap();
        assert_eq!(cfg.bridge.backend, BackendKind::Loopback);
        assert_eq!(cfg.bridge.backend.as_str(), "loopback");
        assert_eq!(cfg.backends.loopback.vad_silence_ms, 500);
        assert_eq!(cfg.backends.loopback.vad_rms_threshold, 450.0);
        assert_eq!(cfg.deploy.mode, DeployMode::Standalone);
        assert_eq!(AppConfig::default().deploy.mode, DeployMode::Satellite);
    }

    #[test]
    fn rejects_unknown_keys_and_invalid_threshold() {
        let dir = tempdir().unwrap();
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "[bridge]\nunknown_key = 1\n").unwrap();
        assert!(AppConfig::load(&bad).is_err());

        let bad_thresh = dir.path().join("bad_thresh.toml");
        std::fs::write(&bad_thresh, "[satellite]\nwake_word_threshold = 1.5\n").unwrap();
        assert!(AppConfig::load(&bad_thresh).is_err());
    }

    #[test]
    fn muse_config_defaults_and_overrides() {
        let cfg = AppConfig::default();
        let m = &cfg.backends.muse;
        assert_eq!(m.mode, MuseMode::Turns);
        assert_eq!(m.state_dir, "/var/lib/dotdot/muse");
        assert_eq!(m.sdk_token_env, "MUSE_SDK_TOKEN");
        assert_eq!(m.model_id, "dotdot-echo-dot-2");
        assert_eq!(m.model_name, "Echo Dot (2nd gen) running dotdot");
        assert_eq!(m.chat, MuseChat::Dedicated);
        assert_eq!(m.spoken_hint(), Some("mcu-wearable"));
        assert_eq!(m.vad_rms_threshold, 450.0);
        assert_eq!(m.vad_silence_ms, 900);
        assert_eq!(m.max_utterance_sec, 30.0);
        assert_eq!(m.no_speech_timeout_sec, 6.0);
        assert_eq!(m.follow_up_sec, 5.0);
        assert_eq!(m.still_working_after_sec, 20.0);
        assert_eq!(m.max_turn_sec, 90.0);
        assert_eq!(m.commands, crate::muse::commands::default_allowlist());
        assert!(cfg.validate().is_ok());

        let dir = tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            r#"
[bridge]
backend = "muse"

[backends.muse]
mode = "turns"
state_dir = "/tmp/muse"
chat = "main"
display_name = "Kitchen"
spoken_hint = ""
vad_rms_threshold = 500.0
vad_silence_ms = 750
max_utterance_sec = 25.0
no_speech_timeout_sec = 4.5
follow_up_sec = 3.0
still_working_after_sec = 15.0
max_turn_sec = 60.0
commands = ["dot.stop", "dot.get_volume"]
"#,
        )
        .unwrap();
        let cfg = AppConfig::load(&p).unwrap();
        assert_eq!(cfg.bridge.backend, BackendKind::Muse);
        assert_eq!(cfg.bridge.backend.as_str(), "muse");
        assert_eq!(cfg.backends.muse.mode, MuseMode::Turns);
        assert_eq!(cfg.backends.muse.chat, MuseChat::Main);
        assert_eq!(cfg.backends.muse.state_path(), PathBuf::from("/tmp/muse"));
        assert_eq!(cfg.backends.muse.display_name, "Kitchen");
        assert_eq!(cfg.backends.muse.spoken_hint(), None);
        assert_eq!(cfg.backends.muse.vad_rms_threshold, 500.0);
        assert_eq!(cfg.backends.muse.vad_silence_ms, 750);
        assert_eq!(cfg.backends.muse.max_utterance_sec, 25.0);
        assert_eq!(cfg.backends.muse.no_speech_timeout_sec, 4.5);
        assert_eq!(cfg.backends.muse.follow_up_sec, 3.0);
        assert_eq!(cfg.backends.muse.still_working_after_sec, 15.0);
        assert_eq!(cfg.backends.muse.max_turn_sec, 60.0);
        assert_eq!(
            cfg.backends.muse.commands,
            vec!["dot.stop", "dot.get_volume"]
        );
    }

    #[test]
    fn muse_config_rejects_unknown_keys_and_models_muse_would_refuse() {
        let dir = tempdir().unwrap();
        for (i, body) in [
            "[backends.muse]\nnope = 1\n",
            "[backends.muse]\nchat = \"elsewhere\"\n",
            "[backends.muse]\nmode = \"bogus\"\n",
            "[backends.muse]\nmodel_id = \"has space\"\n",
            "[backends.muse]\nmodel_id = \"muse-thing\"\n",
            "[backends.muse]\nmodel_name = \"say \\\"hi\\\"\"\n",
            "[backends.muse]\nstate_dir = \"\"\n",
            "[backends.muse]\ndisplay_name = \" \"\n",
            "[backends.muse]\nvad_rms_threshold = 0.0\n",
            "[backends.muse]\nvad_silence_ms = 0\n",
            "[backends.muse]\nmax_utterance_sec = 65.0\n",
            "[backends.muse]\nno_speech_timeout_sec = 0.0\n",
            "[backends.muse]\nfollow_up_sec = -1.0\n",
            "[backends.muse]\nstill_working_after_sec = -1.0\n",
            "[backends.muse]\nmax_turn_sec = 0.0\n",
            "[backends.muse]\ncommands = [\"\"]\n",
            "[backends.muse]\ncommands = [\"shell.exec\"]\n",
        ]
        .iter()
        .enumerate()
        {
            let p = dir.path().join(format!("bad{i}.toml"));
            std::fs::write(&p, body).unwrap();
            assert!(AppConfig::load(&p).is_err(), "{body}");
        }
    }

    #[test]
    fn muse_sdk_token_comes_from_the_dotenv_and_stays_optional() {
        let dir = tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(&env_path, "MUSE_SDK_TOKEN=\"mgst_abc\"\n").unwrap();
        let m = MuseConfig {
            sdk_token_env: "DOTDOT_TEST_MUSE_TOKEN_UNSET".into(),
            ..MuseConfig::default()
        };
        assert_eq!(m.resolve_sdk_token(Some(&env_path)), None);
        let m = MuseConfig::default();
        assert_eq!(
            m.resolve_sdk_token(Some(&env_path)).as_deref(),
            Some("mgst_abc")
        );
    }

    #[test]
    fn parses_wake_word_engine_and_preroll() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("ww.toml");
        std::fs::write(
            &p,
            "[satellite]\nwake_word_engine = \"muse\"\nwake_word_sensitivity = \"high\"\nwake_word_preroll_ms = 1200\n",
        )
        .unwrap();
        let cfg = AppConfig::load(&p).unwrap();
        assert_eq!(cfg.satellite.wake_word_engine, WakeWordEngine::Muse);
        assert_eq!(
            cfg.satellite.wake_word_sensitivity,
            MuseWakeWordSensitivity::High
        );
        assert_eq!(cfg.satellite.wake_word_preroll_ms, 1200);

        let bad = dir.path().join("ww_bad.toml");
        std::fs::write(&bad, "[satellite]\nwake_word_preroll_ms = 5000\n").unwrap();
        assert!(AppConfig::load(&bad).is_err());
    }

    #[test]
    fn resolves_secret_from_dotenv() {
        let dir = tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(&env_path, "# comment\nexport DOTDOT_TEST_TOK=\"abc-123\"\n").unwrap();
        let val = resolve_secret("DOTDOT_TEST_TOK", Some(&env_path)).unwrap();
        assert_eq!(val, "abc-123");
    }
}
