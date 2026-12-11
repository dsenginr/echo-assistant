pub mod daemon;
pub mod hardware;
pub mod jitter;
pub mod wakeword;

use std::path::Path;

use anyhow::Result;
use tokio::sync::watch;
use tracing::info;

use crate::config::{AppConfig, WakeWordEngine};
use crate::satellite::daemon::SatelliteDaemon;
use crate::satellite::hardware::{
    DEFAULT_EARCON_BINARY, MuteWatcher, find_input_device, find_playback_binary,
};
use crate::satellite::wakeword::{validate_muse_wakeword_runtime, validate_sherpa_runtime};

/// BlueZ's main configuration, where `[GATT] ExchangeMTU` is read.
pub const BLUEZ_MAIN_CONF: &str = "/etc/bluetooth/main.conf";
/// The smallest `ExchangeMTU` that lets the Muse app pair (it needs 160 byte
/// packets plus the 3 byte ATT header; the SDK sets 256).
const MIN_EXCHANGE_MTU: u32 = 256;

const REQUIRED_CHECKS: &[&str] = &[
    "auth_token",
    "call_mic_sock",
    "ring_control_fifo",
    "mute_state_file",
    "pipewire_runtime_dir",
    "playback_binary",
];

/// Report whether BlueZ's `[GATT] ExchangeMTU` is at least 256, which native
/// Muse pairing needs. A warning, never a failure, and the file is only read.
pub fn check_exchange_mtu(path: &Path) -> (&'static str, String) {
    const FIX: &str = "set `ExchangeMTU = 256` under [GATT] in /etc/bluetooth/main.conf and restart bluetoothd (only needed for `dotdot muse pair`)";
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            return (
                "WARN",
                format!("cannot read {}: {err}; {FIX}", path.display()),
            );
        }
    };
    let mut in_gatt = false;
    let mut value = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_gatt = section.trim() == "GATT";
        } else if in_gatt
            && let Some((key, val)) = line.split_once('=')
            && key.trim() == "ExchangeMTU"
        {
            value = val.trim().parse::<u32>().ok();
        }
    }
    match value {
        Some(mtu) if mtu >= MIN_EXCHANGE_MTU => {
            ("OK", format!("ExchangeMTU = {mtu} ({})", path.display()))
        }
        Some(mtu) => (
            "WARN",
            format!("ExchangeMTU = {mtu} is below {MIN_EXCHANGE_MTU}; {FIX}"),
        ),
        None => (
            "WARN",
            format!("ExchangeMTU not set in {}; {FIX}", path.display()),
        ),
    }
}

pub fn run_satellite_check(
    config: &AppConfig,
    dotenv_path: Option<&Path>,
    strict: bool,
    standalone: bool,
) -> Result<i32> {
    let sat = &config.satellite;
    let mut rows: Vec<(&str, &str, String)> = Vec::new();

    rows.push((
        "config",
        "OK",
        config
            .config_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<in-memory>".to_string()),
    ));
    rows.push(("device_id", "OK", sat.device_id.clone()));
    rows.push(("bridge_url", "OK", sat.bridge_url.clone()));

    if standalone {
        rows.push((
            "auth_token",
            "OK",
            "ephemeral per-process token (dotdot run)".to_string(),
        ));
    } else {
        match config.resolve_satellite_token(dotenv_path) {
            Ok(_) => rows.push(("auth_token", "OK", format!("env:{}", sat.auth_token_env))),
            Err(_) => rows.push((
                "auth_token",
                "MISSING",
                format!("env:{} not set", sat.auth_token_env),
            )),
        }
    }

    for (name, path) in [
        ("assistant_mic_sock", &sat.assistant_mic_sock),
        ("call_mic_sock", &sat.call_mic_sock),
        ("ring_control_fifo", &sat.ring_control_fifo),
        ("mute_state_file", &sat.mute_state_file),
        ("pipewire_runtime_dir", &sat.pipewire_runtime_dir),
    ] {
        if Path::new(path).exists() {
            if name == "mute_state_file" {
                let muted = MuteWatcher::new(path).read_muted();
                rows.push((name, "OK", format!("{path} (muted={muted})")));
            } else {
                rows.push((name, "OK", path.clone()));
            }
        } else {
            rows.push((name, "MISSING", path.clone()));
        }
    }

    if !sat.enable_action_button {
        rows.push((
            "action_button",
            "DISABLED",
            "enable_action_button=false".into(),
        ));
    } else if let Some(dev) = find_input_device(&sat.action_button_device_name) {
        rows.push((
            "action_button",
            "OK",
            format!("{} -> {}", sat.action_button_device_name, dev.display()),
        ));
    } else {
        rows.push((
            "action_button",
            "MISSING",
            format!(
                "no evdev device matching {:?}",
                sat.action_button_device_name
            ),
        ));
    }

    if let Some(bin) = find_playback_binary() {
        rows.push(("playback_binary", "OK", bin.path().display().to_string()));
    } else {
        rows.push((
            "playback_binary",
            "MISSING",
            "neither pw-cat nor pacat found".into(),
        ));
    }

    if !sat.play_earcons {
        rows.push(("earcon_binary", "DISABLED", "play_earcons=false".into()));
    } else if Path::new(DEFAULT_EARCON_BINARY).is_file() {
        rows.push(("earcon_binary", "OK", DEFAULT_EARCON_BINARY.to_string()));
    } else {
        rows.push((
            "earcon_binary",
            "MISSING",
            DEFAULT_EARCON_BINARY.to_string(),
        ));
    }

    if !sat.enable_wake_word {
        rows.push(("wake_word", "DISABLED", "enable_wake_word=false".into()));
    } else {
        match sat.wake_word_engine {
            WakeWordEngine::Sherpa => {
                match validate_sherpa_runtime(
                    Path::new(&sat.wake_word_model),
                    &sat.wake_word_phrase,
                ) {
                    Ok(info) => rows.push((
                        "wake_word",
                        "OK",
                        format!(
                            "sherpa-onnx ready (c-api v{}, phrase={:?}, model={}, threshold={}, preroll={}ms)",
                            info.version,
                            sat.wake_word_phrase,
                            sat.wake_word_model,
                            sat.wake_word_threshold,
                            sat.wake_word_preroll_ms
                        ),
                    )),
                    Err(err) => rows.push(("wake_word", "MISSING", err.to_string())),
                }
            }
            WakeWordEngine::Muse => {
                let model = (!sat.wake_word_muse_model.trim().is_empty())
                    .then(|| Path::new(sat.wake_word_muse_model.trim()));
                match validate_muse_wakeword_runtime(model, sat.wake_word_sensitivity) {
                    Ok(info) => rows.push((
                        "wake_word",
                        "OK",
                        format!(
                            "muse wakeword ready (lib={}, sensitivity={}, preroll={}ms)",
                            info.lib_path.display(),
                            info.sensitivity.as_str(),
                            sat.wake_word_preroll_ms
                        ),
                    )),
                    Err(err) => rows.push(("wake_word", "MISSING", err.to_string())),
                }
            }
        }
    }

    let (status, detail) = check_exchange_mtu(Path::new(BLUEZ_MAIN_CONF));
    rows.push(("bluez_exchange_mtu", status, detail));

    println!("{:<22} {:<10} DETAIL", "CHECK", "STATUS");
    println!(
        "{:<22} {:<10} {}",
        "-".repeat(22),
        "-".repeat(10),
        "-".repeat(40)
    );
    for (name, status, detail) in &rows {
        println!("{name:<22} {status:<10} {detail}");
    }

    if strict
        && rows
            .iter()
            .any(|(name, status, _)| REQUIRED_CHECKS.contains(name) && *status != "OK")
    {
        return Ok(1);
    }
    Ok(0)
}

pub async fn run_satellite_daemon(config: AppConfig, dotenv_path: Option<&Path>) -> Result<()> {
    let token = config.resolve_satellite_token(dotenv_path)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => info!("Received SIGINT; shutting down satellite"),
                _ = sigterm.recv() => info!("Received SIGTERM; shutting down satellite"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
        let _ = shutdown_tx.send(true);
    });

    SatelliteDaemon::new(config, token).run(shutdown_rx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: Option<&str>) -> (&'static str, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.conf");
        if let Some(text) = text {
            std::fs::write(&path, text).unwrap();
        }
        check_exchange_mtu(&path)
    }

    #[test]
    fn exchange_mtu_ok_when_256_or_more_in_gatt_section() {
        assert_eq!(check(Some("[GATT]\nExchangeMTU = 256\n")).0, "OK");
        assert_eq!(
            check(Some("[General]\nName=x\n[GATT]\n ExchangeMTU=517 \n")).0,
            "OK"
        );
    }

    #[test]
    fn exchange_mtu_warns_when_small_missing_commented_or_wrong_section() {
        assert_eq!(check(Some("[GATT]\nExchangeMTU = 185\n")).0, "WARN");
        assert_eq!(check(Some("[GATT]\n#ExchangeMTU = 256\n")).0, "WARN");
        assert_eq!(check(Some("[General]\nExchangeMTU = 256\n")).0, "WARN");
        assert_eq!(check(Some("")).0, "WARN");
        let (status, detail) = check(None);
        assert_eq!(status, "WARN");
        assert!(detail.contains("cannot read"), "{detail}");
    }
}
