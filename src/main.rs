use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use dotdot_bridge::backends::chatgpt_dot::{probe_selectors, run_interactive_login};
use dotdot_bridge::backends::create_backend;
use dotdot_bridge::bridge::deploy::run_deploy;
use dotdot_bridge::bridge::doctor::run_doctor;
use dotdot_bridge::bridge::init::run_init;
use dotdot_bridge::bridge::server::BridgeServer;
use dotdot_bridge::bridge::service::run_install_service;
use dotdot_bridge::bridge::standalone::run_standalone;
use dotdot_bridge::config::{AppConfig, MuseConfig, SatelliteConfig, resolve_dotenv_path};
use dotdot_bridge::muse::cli as muse_cli;
use dotdot_bridge::muse::pair as muse_cli_pair;
use dotdot_bridge::muse::state::StateStore;
use dotdot_bridge::satellite::{run_satellite_check, run_satellite_daemon};

#[derive(Parser, Debug)]
#[command(
    name = "dotdot",
    version,
    about = "Turn a 2nd-gen Amazon Echo Dot (postmarketOS/Nura) into a Wi-Fi voice satellite"
)]
struct Cli {
    /// Enable verbose debug logging.
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Guided setup: generates .env token and config.local.toml.
    Init {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
        #[arg(long, default_value = ".env")]
        dotenv: PathBuf,
        /// Accept detected defaults without prompting.
        #[arg(long)]
        non_interactive: bool,
    },
    /// Open visible Chrome for one-time ChatGPT Dot sign-in.
    Login {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
    },
    /// Check config, secrets, PipeWire, Chrome profile, selectors, and SSH reachability.
    Doctor {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        /// Launch headless Chrome against the persistent profile to verify live DOM selectors.
        #[arg(long)]
        check_selectors: bool,
        /// Test non-interactive SSH connectivity to the Echo Dot.
        #[arg(long)]
        check_ssh: bool,
        /// Override Chromium profile directory (e.g. a cloned profile for non-disruptive checks).
        #[arg(long)]
        profile_override: Option<PathBuf>,
    },
    /// Deploy the single-binary satellite (and optional sherpa-onnx wake word) to the Echo Dot.
    Deploy {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        /// Print the deployment plan without making SSH calls.
        #[arg(long)]
        dry_run: bool,
        /// Also install a Muse pairing made on another machine with
        /// `dotdot muse pair --state-dir DIR`: copies DIR/identity.json and
        /// DIR/pairing.json (never dot.json) to the Dot's Muse state dir.
        #[arg(long, value_name = "DIR")]
        muse_state: Option<PathBuf>,
    },
    /// Run the host Wi-Fi voice bridge server.
    Bridge {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
    },
    /// Run bridge and satellite together in one process (standalone Echo Dot).
    ///
    /// The bridge binds an ephemeral 127.0.0.1 port with a random per-process token;
    /// `bridge.host`, `bridge.port` and `DOTDOT_TOKEN` are not used.
    Run {
        #[arg(long, default_value = "/var/lib/dotdot/config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        /// Optional log file path (recommend /tmp/dotdot.log on Echo Dot).
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Install and enable the host systemd --user bridge service.
    InstallService {
        #[arg(long, default_value = "config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Echo Dot (Nura / postmarketOS) satellite commands.
    Satellite {
        #[command(subcommand)]
        command: SatelliteCommands,
    },
    /// Muse link commands: pair, status, unpair, one-shot questions.
    Muse {
        /// Directory of the Muse state (default: `[backends.muse] state_dir`).
        #[arg(long, global = true)]
        state_dir: Option<PathBuf>,
        /// Config file (default: ./config.local.toml when it exists).
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, global = true)]
        dotenv: Option<PathBuf>,
        #[command(subcommand)]
        command: MuseCommands,
    },
}

#[derive(Subcommand, Debug)]
enum MuseCommands {
    /// Open Bluetooth setup so the Muse app can pair this device.
    ///
    /// Exit codes: 0 paired, 1 not paired (already paired, bad SDK token, no
    /// Bluetooth, window closed or interrupted), 2 usage error. A running
    /// `dotdot run` picks the new pairing up within 30 seconds.
    Pair {
        /// Pair even if already paired.
        #[arg(long)]
        force: bool,
        /// Seconds to keep setup open, 30 to 3600.
        #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(30..=3600))]
        window: u64,
    },
    /// Show the pairing, token age, clock and device identity (never a token).
    Status {
        /// Also connect once and check that Muse accepts the registration.
        /// Do not use while `dotdot run` is linked: Muse knows one connection
        /// per device.
        #[arg(long)]
        live: bool,
    },
    /// Remove the pairing and the owner's data; the device identity stays.
    Unpair,
    /// Send one message (or a WAV voice note) to Muse and print the answer.
    ///
    /// Exit codes: 0 answered, 1 not (surely) delivered, 2 usage error,
    /// 3 sent but no complete answer. Do not use while `dotdot run` is linked.
    Ask {
        /// The question (with --wav: a caption sent before the audio).
        #[arg(required_unless_present = "wav")]
        text: Option<String>,
        /// A WAV voice note (at most 2 MiB) to send.
        #[arg(long)]
        wav: Option<PathBuf>,
        /// Ask for a spoken reply and write its MP3 here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Seconds to wait for the answer, 1 to 600.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=600))]
        wait: u64,
    },
}

#[derive(Subcommand, Debug)]
enum SatelliteCommands {
    /// Verify Echo Dot Nura hardware paths, auth token, and optional wake-word runtime.
    Check {
        #[arg(long, default_value = "/var/lib/dotdot/config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        /// Exit non-zero if any required hardware or auth check is MISSING.
        #[arg(long)]
        strict: bool,
        /// Standalone (`dotdot run`) mode: no DOTDOT_TOKEN is required.
        #[arg(long)]
        standalone: bool,
    },
    /// Run the Echo Dot satellite daemon.
    Run {
        #[arg(long, default_value = "/var/lib/dotdot/config.local.toml")]
        config: PathBuf,
        #[arg(long)]
        dotenv: Option<PathBuf>,
        /// Optional log file path (recommend /tmp/dotdot-satellite.log on Echo Dot).
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
}

fn init_logging(verbose: bool, log_file: Option<&Path>) -> Result<()> {
    let filter = if verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
    };

    if let Some(path) = log_file {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open log file {}", path.display()))?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let log_file = match &cli.command {
        Commands::Satellite {
            command: SatelliteCommands::Run { log_file, .. },
        }
        | Commands::Run { log_file, .. } => log_file.as_deref(),
        _ => None,
    };

    if let Err(err) = init_logging(cli.verbose, log_file) {
        eprintln!("Failed to initialize logging: {err:#}");
        return ExitCode::FAILURE;
    }

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Init {
            config,
            dotenv,
            non_interactive,
        } => {
            run_init(&config, &dotenv, non_interactive)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Login { config } => {
            let cfg = AppConfig::load(&config)?;
            run_interactive_login(&cfg).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Doctor {
            config,
            dotenv,
            check_selectors,
            check_ssh,
            profile_override,
        } => {
            let cfg = AppConfig::load(&config)?;
            let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
            if let Some(override_dir) = profile_override
                && check_selectors
            {
                let report = probe_selectors(&cfg, Some(override_dir)).await?;
                println!(
                    "Selector probe: url={} authenticated={} call_button={:?} active_call={:?}",
                    report.url,
                    report.authenticated,
                    report.matched_call_button,
                    report.matched_active_call
                );
                let ok = report.authenticated
                    && (report.matched_call_button.is_some()
                        || report.matched_active_call.is_some());
                return Ok(if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            let report =
                run_doctor(&cfg, dotenv_path.as_deref(), check_selectors, check_ssh).await?;
            report.print_table();
            Ok(if report.has_failures() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        Commands::Deploy {
            config,
            dotenv,
            dry_run,
            muse_state,
        } => {
            let cfg = AppConfig::load(&config)?;
            let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
            run_deploy(&cfg, dotenv_path.as_deref(), dry_run, muse_state.as_deref()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bridge { config, dotenv } => {
            let cfg = AppConfig::load(&config)?;
            let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
            let token = cfg.resolve_bridge_token(dotenv_path.as_deref())?;
            let backend = create_backend(cfg.clone(), dotenv_path);
            let server = BridgeServer::new(cfg, token, backend);
            server.run().await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            config,
            dotenv,
            log_file: _,
        } => {
            let cfg = AppConfig::load(&config)?;
            let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
            run_standalone(cfg, dotenv_path.as_deref()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::InstallService {
            config,
            dotenv,
            dry_run,
        } => {
            let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
            let unit_path = run_install_service(&config, dotenv_path.as_deref(), dry_run)?;
            if !dry_run {
                println!("Installed and enabled {}", unit_path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Satellite { command } => match command {
            SatelliteCommands::Check {
                config,
                dotenv,
                strict,
                standalone,
            } => {
                let cfg = AppConfig::load(&config)?;
                let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
                let code = run_satellite_check(&cfg, dotenv_path.as_deref(), strict, standalone)?;
                Ok(if code == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                })
            }
            SatelliteCommands::Run {
                config,
                dotenv,
                log_file: _,
            } => {
                let cfg = AppConfig::load(&config)?;
                let dotenv_path = resolve_dotenv_path(&config, dotenv.as_deref());
                run_satellite_daemon(cfg, dotenv_path.as_deref()).await?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Muse {
            state_dir,
            config,
            dotenv,
            command,
        } => run_muse(state_dir, config, dotenv, command).await,
    }
}

/// `dotdot muse ...`: the config is optional (defaults work on the Dot).
async fn run_muse(
    state_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    dotenv: Option<PathBuf>,
    command: MuseCommands,
) -> Result<ExitCode> {
    let default_config = PathBuf::from("config.local.toml");
    let config_path = match config {
        Some(path) => Some(path),
        None => default_config.is_file().then_some(default_config.clone()),
    };
    let (muse_cfg, satellite_cfg) = match &config_path {
        Some(path) => {
            let app = AppConfig::load(path)?;
            (app.backends.muse, app.satellite)
        }
        None => (MuseConfig::default(), SatelliteConfig::default()),
    };
    let dotenv_path = resolve_dotenv_path(
        config_path.as_deref().unwrap_or(&default_config),
        dotenv.as_deref(),
    );
    let store = StateStore::new(state_dir.unwrap_or_else(|| muse_cfg.state_path()));
    let sdk_token = muse_cfg.resolve_sdk_token(dotenv_path.as_deref());

    let report = match command {
        MuseCommands::Pair { force, window } => {
            muse_cli_pair::run(
                muse_cli_pair::PairArgs::new(force, window),
                store,
                sdk_token,
                &satellite_cfg,
            )
            .await
        }
        MuseCommands::Status { live } => muse_cli::status(store, &muse_cfg, sdk_token, live).await,
        MuseCommands::Unpair => {
            tokio::task::spawn_blocking(move || muse_cli::unpair(&store)).await?
        }
        MuseCommands::Ask {
            text,
            wav,
            out,
            wait,
        } => {
            let args = muse_cli::AskArgs {
                text,
                wav,
                out,
                wait: Duration::from_secs(wait),
            };
            match muse_cli::build_service(store, &muse_cfg, sdk_token) {
                Ok(service) => muse_cli::ask(&service, muse_cfg.chat, &args).await,
                Err(e) => muse_cli::Report {
                    stderr: format!("{e}\n"),
                    code: muse_cli::EXIT_FAILURE,
                    ..Default::default()
                },
            }
        }
    };
    report.print();
    Ok(ExitCode::from(report.code))
}
