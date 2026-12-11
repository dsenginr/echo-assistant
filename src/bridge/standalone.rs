//! `dotdot run`: bridge core and satellite in one process.
//!
//! The bridge listens only on an ephemeral 127.0.0.1 port and is protected by a random
//! per-process bearer token that never leaves this process (it is not logged or written).

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use rand::Rng;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::backends::create_backend;
use crate::bridge::server::BridgeServer;
use crate::config::AppConfig;
use crate::satellite::daemon::SatelliteDaemon;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Everything needed to wire a satellite to an in-process bridge.
pub struct StandaloneWiring {
    pub token: String,
    pub listener: TcpListener,
    /// `ws://127.0.0.1:<port>/ws`
    pub ws_url: String,
}

/// 32 random bytes, hex encoded (64 chars).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Bind an ephemeral loopback listener and generate a token.
pub async fn prepare_wiring() -> Result<StandaloneWiring> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed to bind ephemeral 127.0.0.1 listener")?;
    let port = listener.local_addr()?.port();
    Ok(StandaloneWiring {
        token: generate_token(),
        listener,
        ws_url: format!("ws://127.0.0.1:{port}/ws"),
    })
}

async fn wait_for_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => info!("Received SIGINT; shutting down"),
            _ = sigterm.recv() => info!("Received SIGTERM; shutting down"),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
        info!("Received shutdown signal; shutting down");
    }
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

pub async fn run_standalone(config: AppConfig, dotenv_path: Option<&Path>) -> Result<()> {
    let wiring = prepare_wiring().await?;
    info!(url = %wiring.ws_url, "Standalone bridge bound to loopback");

    let backend = create_backend(config.clone(), dotenv_path.map(Path::to_path_buf));
    let server = BridgeServer::new(config.clone(), wiring.token.clone(), backend);

    let mut sat_config = config;
    sat_config.satellite.bridge_url = wiring.ws_url.clone();
    let daemon = SatelliteDaemon::new(sat_config, wiring.token.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge_fut = server.run_with_listener(wiring.listener, wait_shutdown(shutdown_rx.clone()));
    let sat_fut = daemon.run(shutdown_rx);
    tokio::pin!(bridge_fut, sat_fut);

    let (first, second_is_sat) = tokio::select! {
        _ = wait_for_signal() => {
            let _ = shutdown_tx.send(true);
            let (b, s) = tokio::join!(
                tokio::time::timeout(SHUTDOWN_GRACE, &mut bridge_fut),
                tokio::time::timeout(SHUTDOWN_GRACE, &mut sat_fut),
            );
            if b.is_err() || s.is_err() {
                warn!("Timed out waiting for graceful shutdown");
            }
            return b.unwrap_or(Ok(())).and(s.unwrap_or(Ok(())));
        }
        r = &mut bridge_fut => (r, true),
        r = &mut sat_fut => (r, false),
    };

    // One side exited on its own: stop the other and report the first result.
    warn!("Standalone component exited early; shutting down the other");
    let _ = shutdown_tx.send(true);
    let other = if second_is_sat {
        tokio::time::timeout(SHUTDOWN_GRACE, &mut sat_fut).await
    } else {
        tokio::time::timeout(SHUTDOWN_GRACE, &mut bridge_fut).await
    };
    first.and(other.unwrap_or(Ok(())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::loopback::LoopbackBackend;
    use crate::protocol::{AudioFormat, ControlMessage, PROTOCOL_VERSION};
    use futures_util::{SinkExt, StreamExt};
    use std::sync::Arc;
    use tokio::sync::oneshot;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    #[test]
    fn tokens_are_64_hex_chars_and_unique() {
        let a = generate_token();
        let b = generate_token();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn wiring_url_and_token_authenticate_a_satellite_client() {
        let wiring = prepare_wiring().await.unwrap();
        let addr = wiring.listener.local_addr().unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(wiring.ws_url, format!("ws://127.0.0.1:{}/ws", addr.port()));

        let cfg = AppConfig::default();
        let backend = Arc::new(LoopbackBackend::new(cfg.clone()));
        let server = BridgeServer::new(cfg, wiring.token.clone(), backend);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .run_with_listener(wiring.listener, async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });

        // No token -> rejected.
        assert!(connect_async(&wiring.ws_url).await.is_err());

        // Generated token -> accepted, and the handshake completes.
        let mut req = wiring.ws_url.as_str().into_client_request().unwrap();
        req.headers_mut().insert(
            http::header::AUTHORIZATION,
            format!("Bearer {}", wiring.token).parse().unwrap(),
        );
        let (mut ws, _) = connect_async(req).await.expect("token must authenticate");
        let hello = ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
            device_id: "standalone-test".into(),
            muted: false,
            audio_format: AudioFormat::default(),
        };
        ws.send(Message::Text(hello.to_json().unwrap().into()))
            .await
            .unwrap();
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => match ControlMessage::from_json(&t).unwrap() {
                ControlMessage::Welcome { backend, .. } => assert_eq!(backend, "loopback"),
                other => panic!("expected Welcome, got {other:?}"),
            },
            other => panic!("expected text frame, got {other:?}"),
        }

        let _ = stop_tx.send(());
        let _ = ws.close(None).await;
        task.await.unwrap();
    }
}
