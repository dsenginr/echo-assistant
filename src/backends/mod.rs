pub mod chatgpt_dot;
pub mod loopback;
pub mod modular;
pub mod muse;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::mpsc;

use crate::config::{AppConfig, BackendKind};
use crate::protocol::SessionState;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("authentication required: {0}")]
    Auth(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("backend error: {0}")]
    Runtime(String),
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    DownlinkPcm(Vec<u8>),
    State {
        state: SessionState,
        reason: Option<String>,
    },
    Earcon(String),
    Error {
        code: String,
        message: String,
    },
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait VoiceBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn start(&self, events: mpsc::Sender<BackendEvent>) -> BoxFuture<'_, Result<(), BackendError>>;
    fn start_call(&self) -> BoxFuture<'_, Result<(), BackendError>>;
    fn stop_call(&self, reason: String) -> BoxFuture<'_, Result<(), BackendError>>;
    fn send_uplink_pcm(&self, pcm: Vec<u8>) -> BoxFuture<'_, Result<(), BackendError>>;
    fn set_muted(&self, muted: bool) -> BoxFuture<'_, Result<(), BackendError>>;
    /// Silence any currently ringing local alert (e.g. a Muse timer or alarm).
    /// Returns `true` if an alert was ringing and was silenced.
    fn silence_alert(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
    fn shutdown(&self) -> BoxFuture<'_, ()>;
}

pub fn create_backend(config: AppConfig, dotenv_path: Option<PathBuf>) -> Arc<dyn VoiceBackend> {
    match config.bridge.backend {
        BackendKind::ChatgptDotCall => Arc::new(chatgpt_dot::ChatGptDotBackend::new(config)),
        BackendKind::Loopback => Arc::new(loopback::LoopbackBackend::new(config)),
        BackendKind::ModularPipeline => {
            Arc::new(modular::ModularPipelineBackend::new(config, dotenv_path))
        }
        BackendKind::Muse => Arc::new(muse::MuseBackend::new(config, dotenv_path)),
    }
}
