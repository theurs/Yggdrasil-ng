use std::fs::{File, OpenOptions};
use ed25519_dalek::SigningKey;
use getopts::Options;
use time::macros::format_description;
use tracing_subscriber::{fmt, EnvFilter};

use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use yggdrasil::address::{addr_for_key, subnet_for_key};
use yggdrasil::admin::AdminSocket;
use yggdrasil::config::Config;
use yggdrasil::core::Core;
use yggdrasil::ipv6rwc::ReadWriteCloser;

#[cfg(feature = "tun")]
use yggdrasil::tun::TunAdapter;

#[cfg(windows)]
mod service;

const DEFAULT_LOG_MAX_BYTES: u64 = 1024 * 1024;
const DEDUP_WINDOW: usize = 16;
const DEDUP_FLUSH_COUNT: u64 = 1000;
const DEDUP_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_DEDUP_KEY_LEN: usize = 512;
const TRIM_NEWLINE_SCAN: usize = 4096;

static LOG_MAX_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_LOG_MAX_BYTES as usize);
static LOG_STATE: OnceLock<Arc<Mutex<DedupState>>> = OnceLock::new();

/// Tokio worker threads for the daemon.
///
/// tokio defaults to one worker per core, which is counter-productive here: the
/// data path is a chain of small per-packet tasks, so spreading it over every
/// core buys nothing but a cross-thread wakeup per hop. Measured with two peered
/// daemons at MTU 1400 on a 32-core box (see `benchmarks/datapath-throughput`):
/// 32 workers cost 23.7 us of CPU per packet for 1218 Mbit/s, while 3 workers
/// cost 18.9 us for 1300 Mbit/s -- more throughput for less CPU. Dropping to 1
/// worker is cheaper still (10.4 us/pkt) but caps throughput at ~910 Mbit/s.
const WORKER_THREADS: usize = 3;

/// Build the daemon's tokio runtime. Used by both console and service mode.
fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().min(WORKER_THREADS))
        .unwrap_or(1);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    build_runtime()?.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut opts = Options::new();
    opts.optflagopt("g", "genconf", "Generate a new configuration (optionally save to FILE)", "FILE");
    opts.optflagopt("", "normalize", "Normalize a config: read from FILE (or stdin if absent), add any missing fields with defaults while preserving user values and comments, and print to stdout", "FILE");
    opts.optopt("", "normalize-inplace", "Normalize a config file in place (creates a single .bak backup if modified)", "FILE");
    opts.optflag("", "config-to-json", "Parse config file (-c) and print as JSON to stdout");
    opts.optopt("", "validate-config", "Validate a TOML config file and print JSON result", "FILE");
    opts.optopt("", "apply-config-json", "Overlay JSON config from FILE onto config (-c) and validate", "FILE");
    opts.optopt("c", "config", "Config file path (default: yggdrasil.toml)", "FILE");
    opts.optflag("", "autoconf", "Run without a configuration file (use ephemeral keys)");
    opts.optflag("a", "address", "Print the IPv6 address for the given config and exit");
    opts.optflag("s", "subnet", "Print the IPv6 subnet for the given config and exit");
    opts.optopt("l", "loglevel", "Log level: error, warn, info, debug, trace (default: info)", "LEVEL");
    opts.optflag("n", "no-replace", "With --genconf FILE, skip if the file already exists");
    opts.optopt("", "logto", "Log to a file instead of stderr", "FILE");
    opts.optmulti("p", "peer", "Peer URI to connect to on startup (repeatable)", "URI");
    #[cfg(feature = "ctl")]
    opts.optopt("e", "endpoint", "Admin socket address (default: tcp://localhost:9001)", "URI");
    #[cfg(feature = "ctl")]
    opts.optflag("j", "json", "Output control command results as raw JSON");
    #[cfg(feature = "ctl")]
    opts.optflag("f", "follow", "Follow log output (with log/logs command)");
    #[cfg(feature = "ctl")]
    opts.optflag("y", "yes", "Auto-accept incoming file transfer (with receive command)");
    #[cfg(windows)]
    opts.optflag("", "service", "Run as a Windows service (launched by the Service Control Manager)");
    opts.optflag("h", "help", "Print this help");
    opts.optflag("v", "version", "Print version");

    let matches = match opts.parse(&args[1..]) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Error: {}", e);
            eprintln!("{}", opts.usage(&usage_string()));
            std::process::exit(1);
        }
    };

    if matches.opt_present("help") {
        println!("{}", opts.usage(&usage_string()));
        #[cfg(feature = "ctl")]
        print_ctl_commands();
        return Ok(());
    }

    if matches.opt_present("version") {
        println!("yggdrasil {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // If there are free (positional) arguments, treat as a control command
    #[cfg(feature = "ctl")]
    if !matches.free.is_empty() {
        let endpoint = matches.opt_str("endpoint")
            .unwrap_or_else(|| "tcp://localhost:9001".to_string());
        let json_output = matches.opt_present("json");
        let command = matches.free[0].clone();

        if command.eq_ignore_ascii_case("send") {
            if matches.free.len() != 3 {
                eprintln!("Usage: yggdrasil send <target> <path>  (or <path> <target>)");
                std::process::exit(1);
            }
            let (path, target) =
                yggdrasil::transfer::order_send_args(&matches.free[1], &matches.free[2]);
            return yggdrasil::transfer::run_send(&endpoint, path, target)
                .await
                .map_err(|e| e.into());
        }

        if command.eq_ignore_ascii_case("receive") || command.eq_ignore_ascii_case("recv") {
            if matches.free.len() > 2 {
                eprintln!("Usage: yggdrasil receive [dir] [-y]");
                std::process::exit(1);
            }
            let out_dir = matches.free.get(1).map(|s| s.as_str()).unwrap_or(".");
            let auto_yes = matches.opt_present("yes");
            return yggdrasil::transfer::run_receive(&endpoint, out_dir, auto_yes)
                .await
                .map_err(|e| e.into());
        }

        if command.eq_ignore_ascii_case("sendbench") {
            if !(2..=3).contains(&matches.free.len()) {
                eprintln!("Usage: yggdrasil sendbench <target> [mb]");
                std::process::exit(1);
            }
            let mb: u64 = match matches.free.get(2) {
                Some(s) => s.strip_prefix("mb=").unwrap_or(s).parse().unwrap_or_else(|_| {
                    eprintln!("Invalid size '{}' (expected integer MiB)", s);
                    std::process::exit(1);
                }),
                None => 2048,
            };
            return yggdrasil::transfer::run_send_bench(&endpoint, &matches.free[1], mb)
                .await
                .map_err(|e| e.into());
        }

        if command.eq_ignore_ascii_case("recvbench") {
            return yggdrasil::transfer::run_receive_bench(&endpoint)
                .await
                .map_err(|e| e.into());
        }

        // Parse key=value arguments
        let mut arguments = serde_json::Map::new();
        let is_logs_cmd = command.eq_ignore_ascii_case("log") || command.eq_ignore_ascii_case("logs");
        for arg in &matches.free[1..] {
            if let Some((k, v)) = arg.split_once('=') {
                arguments.insert(k.to_string(), serde_json::Value::String(v.to_string()));
            } else if is_logs_cmd && arg.parse::<usize>().is_ok() {
                arguments.insert("lines".to_string(), serde_json::Value::String(arg.clone()));
            }
        }
        if is_logs_cmd && matches.opt_present("follow") {
            arguments.insert("follow".to_string(), serde_json::Value::Bool(true));
        }

        return yggdrasil::ctl::run_ctl(&endpoint, json_output, &command, arguments).await;
    }

    // --service: run as Windows service
    #[cfg(windows)]
    if matches.opt_present("service") {
        return service::run_as_service();
    }

    let config_path = matches.opt_str("config").unwrap_or_else(|| "yggdrasil.toml".to_string());
    let autoconf = matches.opt_present("autoconf");
    let address = matches.opt_present("address");
    let subnet = matches.opt_present("subnet");
    let loglevel = matches.opt_str("loglevel").unwrap_or_else(|| "info".to_string());
    let logto = matches.opt_str("logto");

    // --genconf [FILE]: generate config, save to file or print to stdout
    if matches.opt_present("genconf") {
        if let Some(path) = matches.opt_str("genconf") {
            if matches.opt_present("no-replace") && std::path::Path::new(&path).exists() {
                eprintln!("Configuration file {} already exists, skipping", path);
                return Ok(());
            }
            let text = Config::generate_config_text();
            std::fs::write(&path, &text)?;
            eprintln!("Configuration saved to {}", path);
        } else {
            print!("{}", Config::generate_config_text());
        }
        return Ok(());
    }

    // --config-to-json: parse config (-c) and print JSON for UIs (e.g. LuCI).
    if matches.opt_present("config-to-json") {
        let res = std::fs::read_to_string(&config_path)
            .map_err(|e| format!("failed to read {}: {}", config_path, e))
            .and_then(|raw| Config::from_toml_lenient(&raw).map(|(cfg, _)| cfg))
            .and_then(|cfg| serde_json::to_string(&cfg).map_err(|e| e.to_string()));
        match res {
            Ok(json) => {
                println!("{}", json);
                return Ok(());
            }
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    // --validate-config FILE: validate a TOML config file and print JSON result.
    if let Some(path) = matches.opt_str("validate-config") {
        match Config::validate_file(&path) {
            Ok(()) => {
                println!("{}", serde_json::json!({ "ok": true }));
                return Ok(());
            }
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    // --apply-config-json FILE: overlay JSON onto config (-c), validate, save atomically.
    if let Some(json_path) = matches.opt_str("apply-config-json") {
        match Config::apply_json_file_in_place(&config_path, &json_path) {
            Ok(()) => {
                println!("{}", serde_json::json!({ "ok": true }));
                return Ok(());
            }
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    // --normalize-inplace FILE: update config file in place with a single .bak backup.
    if let Some(path) = matches.opt_str("normalize-inplace") {
        if !std::path::Path::new(&path).exists() {
            return Ok(());
        }
        match Config::normalize_file_in_place(&path) {
            Ok(true) => eprintln!("Configuration updated (backup saved to {}.bak)", path),
            Ok(false) => {}
            Err(e) => {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // --normalize [FILE]: read existing config (file or stdin), splice in
    // any new fields with their template comments, print to stdout.
    if matches.opt_present("normalize") {
        use std::io::Read;
        let mut buf = String::new();
        match matches.opt_str("normalize") {
            Some(path) if path != "-" => {
                File::open(&path)?.read_to_string(&mut buf)?;
            }
            _ => {
                std::io::stdin().read_to_string(&mut buf)?;
            }
        }
        match Config::normalize_config_text(&buf) {
            Ok(out) => {
                print!("{}", out);
                if !out.ends_with('\n') {
                    println!();
                }
                return Ok(());
            }
            Err(e) => {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Initialize logging
    init_logging(&loglevel, logto.as_deref());

    // Load config
    let config = if autoconf {
        Config::default()
    } else if !config_path.is_empty() {
        let file = File::open(&config_path)?;
        let config = std::io::read_to_string(file)?;
        let (cfg, warnings) = Config::from_toml_lenient(&config)?;
        for w in warnings {
            tracing::warn!("Config: {}", w);
        }
        cfg
    } else {
        tracing::error!("Please specify --genconf, --config, or --autoconf");
        std::process::exit(1);
    };

    // Parse or generate signing key
    // Priority: config file > YGGDRASIL_PRIVATE_KEY env var > ephemeral
    let signing_key = if !config.private_key.is_empty() {
        config
            .signing_key()
            .map_err(|e| format!("invalid private key: {}", e))?
    } else if let Ok(env_key) = std::env::var("YGGDRASIL_PRIVATE_KEY") {
        tracing::info!("Using private key from YGGDRASIL_PRIVATE_KEY environment variable");
        let bytes = hex::decode(&env_key)
            .map_err(|e| format!("invalid YGGDRASIL_PRIVATE_KEY hex: {}", e))?;
        let key_bytes: [u8; 64] = bytes.try_into()
            .map_err(|v: Vec<u8>| format!("YGGDRASIL_PRIVATE_KEY should be 64 bytes, got {}", v.len()))?;
        let key = SigningKey::from_keypair_bytes(&key_bytes)
            .map_err(|e| format!("invalid YGGDRASIL_PRIVATE_KEY: {}", e))?;
        if !ironwood::is_public_key_valid(&key.verifying_key().to_bytes()) {
            return Err("invalid YGGDRASIL_PRIVATE_KEY: public key is a low-order point".into());
        }
        key
    } else {
        tracing::warn!("No private key configured, generating ephemeral key");
        SigningKey::generate(&mut rand::rngs::OsRng)
    };

    let public_key = signing_key.verifying_key().to_bytes();

    // --address: print address and exit
    if address {
        let addr = addr_for_key(&public_key);
        println!("{}", addr);
        return Ok(());
    }

    // --subnet: print subnet and exit
    if subnet {
        let subnet = subnet_for_key(&public_key);
        println!("{}", subnet);
        return Ok(());
    }

    // Console mode: Ctrl+C triggers shutdown
    let (watch_tx, watch_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = watch_tx.send(true);
    });

    run_node(watch_rx).await
}

/// Run the Yggdrasil node, blocking until the shutdown signal fires.
/// Called from both console mode (Ctrl+C) and Windows service mode (SCM stop).
async fn run_node(
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    // When called from service mode, logging + config aren't set up yet.
    // Re-read CLI args to get config path / autoconf / loglevel.
    let args: Vec<String> = std::env::args().collect();
    let mut opts = Options::new();
    opts.optopt("c", "config", "", "FILE");
    opts.optflag("", "autoconf", "");
    opts.optopt("l", "loglevel", "", "LEVEL");
    opts.optopt("", "logto", "", "FILE");
    // Accept (and collect) -p/--peer so startup peers can be merged into config.peers.
    opts.optmulti("p", "peer", "", "URI");
    // Accept (and ignore) the rest so parsing doesn't fail
    opts.optflagopt("g", "genconf", "", "FILE");
    opts.optflag("a", "address", "");
    opts.optflag("s", "subnet", "");
    opts.optflag("n", "no-replace", "");
    opts.optflag("h", "help", "");
    opts.optflag("v", "version", "");
    #[cfg(feature = "ctl")]
    opts.optopt("e", "endpoint", "", "URI");
    #[cfg(feature = "ctl")]
    opts.optflag("j", "json", "");
    #[cfg(windows)]
    opts.optflag("", "service", "");

    let matches = opts.parse(&args[1..]).unwrap_or_else(|_| {
        // Fallback: empty matches
        opts.parse(Vec::<String>::new()).unwrap()
    });

    let config_path = matches.opt_str("config").unwrap_or_else(|| "yggdrasil.toml".to_string());
    let autoconf = matches.opt_present("autoconf");
    let loglevel = matches.opt_str("loglevel").unwrap_or_else(|| "info".to_string());
    let logto = matches.opt_str("logto");

    // Initialize logging (idempotent — if already initialized in console mode, this is a no-op)
    init_logging(&loglevel, logto.as_deref());

    // Load config
    let (config, initial_text, initial_stamp) = if autoconf {
        (Config::default(), String::new(), None)
    } else if !config_path.is_empty() {
        let text = std::fs::read_to_string(&config_path)?;
        let (cfg, warnings) = Config::from_toml_lenient(&text)?;
        for w in warnings {
            tracing::warn!("Config: {}", w);
        }
        let stamp = read_file_stamp(&config_path).await;
        (cfg, text, stamp)
    } else {
        return Err("No configuration: specify --config or --autoconf".into());
    };

    let signing_key = resolve_signing_key(&config)?;
    let cli_peers = matches.opt_strs("p");
    let cfg_path_opt = (!autoconf && !config_path.is_empty()).then_some(config_path.clone());

    let mut node = RunningNode::start(config, cli_peers, signing_key, cfg_path_opt.clone()).await?;
    // Wait for shutdown signal
    tracing::info!("Yggdrasil NG started");

    // Tell systemd we're ready (Type=notify). By this point the TUN interface
    // (if any) has been created and the admin socket/multicast started, so
    // ExecStartPost hooks that touch the interface can rely on it existing.
    // This is a no-op when not running under systemd (NOTIFY_SOCKET unset).
    #[cfg(all(feature = "systemd", target_os = "linux"))]
    {
        if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
            tracing::warn!("Failed to notify systemd of readiness: {}", e);
        }
    }

    // Watch config file for changes (unless --autoconf or auto_reload_interval == 0).
    if !autoconf && !config_path.is_empty() && node.config.auto_reload_interval > 0 {
        tracing::info!(
            "Config auto-reload enabled for '{}' (interval: {}s)",
            config_path,
            node.config.auto_reload_interval
        );
        let mut last_stamp = initial_stamp;
        let mut last_text = initial_text;

        loop {
            let interval = node.config.auto_reload_interval;
            if interval == 0 {
                tracing::info!("Config auto-reload disabled (auto_reload_interval = 0)");
                shutdown_rx.changed().await.ok();
                break;
            }

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(interval)) => {}
            }

            let Some(new_stamp) = read_file_stamp(&config_path).await else {
                tracing::debug!("Config auto-reload: unable to stat '{}', will retry", config_path);
                continue;
            };
            if last_stamp.as_ref() == Some(&new_stamp) {
                continue;
            }

            let new_text = match tokio::fs::read_to_string(&config_path).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("Config auto-reload: failed to read '{}': {}", config_path, e);
                    continue;
                }
            };
            if new_text == last_text {
                last_stamp = Some(new_stamp);
                continue;
            }

            let new_cfg = match Config::from_toml_lenient(&new_text) {
                Ok((c, warnings)) => {
                    for w in warnings {
                        tracing::warn!("Config auto-reload: {}", w);
                    }
                    c
                }
                Err(e) => {
                    tracing::error!(
                        "Config auto-reload: invalid TOML in '{}', keeping current config: {}",
                        config_path,
                        e
                    );
                    last_stamp = Some(new_stamp);
                    continue;
                }
            };

            let key_changed = new_cfg.private_key != node.config.private_key;
            let new_signing_key = if key_changed {
                match resolve_signing_key(&new_cfg) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        tracing::error!(
                            "Config auto-reload: invalid private_key, keeping current config: {}",
                            e
                        );
                        last_stamp = Some(new_stamp);
                        continue;
                    }
                }
            } else {
                None
            };

            let validation_key = new_signing_key
                .as_ref()
                .map(|k| k.verifying_key().to_bytes())
                .unwrap_or_else(|| *node.core.public_key());

            if let Err(e) = new_cfg.validate(&validation_key) {
                tracing::error!(
                    "Config auto-reload: validation failed, keeping current config: {}",
                    e
                );
                last_stamp = Some(new_stamp);
                continue;
            }

            if let Some(new_key) = new_signing_key {
                tracing::info!("Config auto-reload: private_key changed, performing in-process restart");
                let old_cfg = node.config.clone();
                let old_key = node.signing_key.clone();
                let cli_peers = node.cli_peers.clone();
                node.stop().await;

                match RunningNode::start(new_cfg, cli_peers.clone(), new_key, cfg_path_opt.clone()).await {
                    Ok(new_node) => {
                        node = new_node;
                        last_stamp = Some(new_stamp);
                        last_text = new_text;
                        tracing::info!("Config auto-reload: node restarted with new configuration");
                    }
                    Err(e) => {
                        tracing::error!(
                            "Config auto-reload: restart with new config failed ({}), restoring previous config",
                            e
                        );
                        node = RunningNode::start(old_cfg, cli_peers, old_key, cfg_path_opt.clone()).await?;
                        last_stamp = Some(new_stamp);
                    }
                }
            } else {
                node.apply_reload(new_cfg).await;
                last_stamp = Some(new_stamp);
                last_text = new_text;
                tracing::info!("Config auto-reload: configuration reloaded");
            }
        }
    } else {
        shutdown_rx.changed().await.ok();
    }

    tracing::info!("Shutting down...");
    node.stop().await;
    tracing::info!("Goodbye!");
    flush_logs();
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

async fn read_file_stamp(path: &str) -> Option<FileStamp> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    Some(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        dev,
        #[cfg(unix)]
        ino,
    })
}

fn resolve_signing_key(config: &Config) -> Result<SigningKey, Box<dyn std::error::Error>> {
    if !config.private_key.is_empty() {
        Ok(config
            .signing_key()
            .map_err(|e| format!("invalid private key: {}", e))?)
    } else if let Ok(env_key) = std::env::var("YGGDRASIL_PRIVATE_KEY") {
        tracing::info!("Using private key from YGGDRASIL_PRIVATE_KEY environment variable");
        let bytes = hex::decode(&env_key)
            .map_err(|e| format!("invalid YGGDRASIL_PRIVATE_KEY hex: {}", e))?;
        let key_bytes: [u8; 64] = bytes
            .try_into()
            .map_err(|v: Vec<u8>| format!("YGGDRASIL_PRIVATE_KEY should be 64 bytes, got {}", v.len()))?;
        let key = SigningKey::from_keypair_bytes(&key_bytes)
            .map_err(|e| format!("invalid YGGDRASIL_PRIVATE_KEY: {}", e))?;
        if !ironwood::is_public_key_valid(&key.verifying_key().to_bytes()) {
            return Err("invalid YGGDRASIL_PRIVATE_KEY: public key is a low-order point".into());
        }
        Ok(key)
    } else {
        tracing::warn!("No private key configured, generating ephemeral key");
        Ok(SigningKey::generate(&mut rand::rngs::OsRng))
    }
}

fn merge_peers(config_peers: &[String], cli_peers: &[String]) -> Vec<String> {
    let mut merged = config_peers.to_vec();
    for uri in cli_peers {
        if !merged.contains(uri) {
            merged.push(uri.clone());
        }
    }
    merged
}

/// Mask `password=...` query parameter values in CLI arguments before logging.
fn redact_arg_password(arg: &str) -> String {
    let mut out = arg.to_string();
    let mut start = 0;
    while let Some(pos) = out[start..].find("password=") {
        let abs = start + pos;
        let is_param = abs > 0 && matches!(out.as_bytes()[abs - 1], b'?' | b'&');
        if !is_param {
            start = abs + "password=".len();
            continue;
        }
        let val_start = abs + "password=".len();
        let val_end = out[val_start..]
            .find('&')
            .map(|i| val_start + i)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, "***");
        start = val_start + 3;
    }
    out
}

#[cfg(feature = "socks")]
fn collect_socks_extra_addrs(config: &Config) -> Vec<(std::net::IpAddr, u8)> {
    #[cfg(feature = "ckr")]
    {
        if !config.tunnel_routing.enable {
            return Vec::new();
        }
        let mut out = Vec::new();
        let has_ip_addrs = config
            .tunnel_routing
            .ip_addresses
            .iter()
            .any(|s| !s.is_empty());
        let sources: Vec<&str> = if has_ip_addrs {
            config
                .tunnel_routing
                .ip_addresses
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .collect()
        } else if !config.tunnel_routing.ipv4_address.is_empty() {
            vec![config.tunnel_routing.ipv4_address.as_str()]
        } else {
            Vec::new()
        };
        for raw in sources {
            let (ip_str, prefix_opt) = match raw.split_once('/') {
                Some((a, p)) => (a, p.parse::<u8>().ok()),
                None => (raw, None),
            };
            if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                let default_prefix = if ip.is_ipv6() { 128 } else { 32 };
                out.push((ip, prefix_opt.unwrap_or(default_prefix)));
            }
        }
        out
    }
    #[cfg(not(feature = "ckr"))]
    {
        let _ = config;
        Vec::new()
    }
}

struct RunningNode {
    core: std::sync::Arc<Core>,
    rwc: std::sync::Arc<ReadWriteCloser>,
    seed_task: tokio::task::JoinHandle<()>,
    auto_peers: yggdrasil::auto_peers::AutoPeers,
    auto_updater: yggdrasil::auto_update::AutoUpdater,
    jumper: yggdrasil::jumper::Jumper,
    #[cfg(feature = "tun")]
    tun: Option<TunAdapter>,
    #[cfg(feature = "socks")]
    socks: Option<yggdrasil::socks::SocksProxy>,
    admin: Option<AdminSocket>,
    config: Config,
    config_path: Option<String>,
    cli_peers: Vec<String>,
    signing_key: SigningKey,
}

impl RunningNode {
    async fn start(
        config: Config,
        cli_peers: Vec<String>,
        signing_key: SigningKey,
        config_path: Option<String>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Reject malformed allowed_public_keys at startup (otherwise Core::new
        // would silently skip them and potentially leave the node open).
        config.allowed_keys_strict()?;

        let mut cfg = config.clone();
        cfg.peers = merge_peers(&config.peers, &cli_peers);

        set_log_max_bytes(config.log_max_bytes);

    let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let args: Vec<String> = std::env::args()
            .skip(1)
            .map(|a| redact_arg_password(&a))
            .collect();
        tracing::info!(
            "Starting yggdrasil {} ({}/{}) exe=\"{}\" args=[{}] config={}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            exe,
            args.join(" "),
            config_path.as_deref().unwrap_or("<autoconf>"),
        );

        let core = Core::new(signing_key.clone(), cfg);
        core.set_config_path(config_path.clone());
        tracing::info!("Your IPv6 address is {}", core.address());
        tracing::info!("Your IPv6 subnet is {}", core.subnet());
        tracing::info!("Your public key is {}", hex::encode(core.public_key()));
        tracing::info!("Salsa20 backend: {}", salsa20::active_backend());

        core.init_links().await;
        core.start().await;

        // Construct firewall (enabled by default; allows only ICMPv6 echo inbound).
        let firewall = if config.firewall.enable {
            match yggdrasil::firewall::Firewall::new(&config.firewall) {
                Ok(fw) => {
                    let fw = std::sync::Arc::new(fw);
                    fw.spawn_gc();
                    tracing::info!(
                        "Firewall enabled: {} TCP open, {} UDP open, {} bypass subnets, icmp_echo={}",
                        config.firewall.open_tcp.len(),
                        config.firewall.open_udp.len(),
                        config.firewall.open_all_for.len(),
                        config.firewall.allow_icmp_echo
                    );
                    Some(fw)
                }
                Err(e) => {
                    tracing::error!("Firewall configuration error: {}", e);
                    core.close().await.ok();
                    return Err(e.into());
                }
            }
        } else {
            None
        };

        let mtu = core.mtu();
        let rwc = ReadWriteCloser::new(
            core.clone(),
            mtu,
            #[cfg(feature = "ckr")]
            Some(&config.tunnel_routing),
            firewall,
        );

        core.set_path_notify(rwc.clone());

        let seed_core = core.clone();
        let seed_rwc = rwc.clone();
        let seed_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                ticker.tick().await;
                for key in seed_core.get_peer_keys().await {
                    seed_rwc.update_key(key).await;
                }
            }
        });

        #[cfg(feature = "tun")]
        let tun = if config.if_name != "none" {
            let addr_str = core.address().to_string();
            let subnet_str = core.subnet().to_string();
            let tun_mtu = config.if_mtu.min(mtu).min(65535) as u16;

            match TunAdapter::new(
                &config.if_name,
                rwc.clone(),
                &addr_str,
                &subnet_str,
                tun_mtu,
                #[cfg(windows)]
                &config.if_dns_servers,
                #[cfg(feature = "ckr")]
                Some(&config.tunnel_routing),
                #[cfg(feature = "ckr")]
                core.public_key(),
            )
            .await
            {
                Ok(tun) => {
                    tracing::info!("TUN adapter started");
                    core.set_tun_info(tun.name(), tun.mtu() as u64);
                    Some(tun)
                }
                Err(e) => {
                    tracing::error!("Failed to create TUN adapter: {}", e);
                    seed_task.abort();
                    core.close().await.ok();
                    return Err(e.into());
                }
            }
        } else {
            tracing::info!("TUN adapter disabled");
            None
        };

        let tun_active = cfg!(feature = "tun") && config.if_name != "none";
        #[cfg(feature = "socks")]
        let socks = if config.socks.is_active() {
            if tun_active {
                tracing::warn!("[socks] is configured, but TUN is active (set if_name = \"none\" to use SOCKS mode); skipping");
                None
            } else {
                let ygg_addr = std::net::Ipv6Addr::from(core.address().0);
                let extra_addrs = collect_socks_extra_addrs(&config);
                match yggdrasil::socks::SocksProxy::start(
                    rwc.clone(),
                    &config.socks,
                    ygg_addr,
                    extra_addrs,
                )
                .await
                {
                    Ok(proxy) => Some(proxy),
                    Err(e) => {
                        tracing::error!("Failed to start SOCKS proxy: {}", e);
                        seed_task.abort();
                        #[cfg(feature = "tun")]
                        if let Some(t) = tun {
                            t.close().await;
                        }
                        core.close().await.ok();
                        return Err(e.into());
                    }
                }
            }
        } else {
            None
        };
        #[cfg(not(feature = "socks"))]
        if config.socks.is_active() && !tun_active {
            tracing::warn!("[socks] is configured, but this binary was built without the `socks` feature");
        }

        let admin = match AdminSocket::new(&config.admin_listen, core.clone()).await {
            Ok(admin) => Some(admin),
            Err(e) => {
                tracing::warn!("Failed to start admin socket: {}", e);
                None
            }
        };

        if let Err(e) = core.start_multicast().await {
            tracing::warn!("Multicast peer discovery disabled: {}", e);
        }

        let ap_settings = yggdrasil::auto_peers::AutoPeersSettings::from_config(
            &config,
            merge_peers(&config.peers, &cli_peers),
            config_path.as_deref(),
        );
        let auto_peers = yggdrasil::auto_peers::AutoPeers::start(core.clone(), ap_settings);

        let upd_settings = yggdrasil::auto_update::UpdateSettings::from_config(
            &config,
            config_path.as_deref(),
        );
        let auto_updater = yggdrasil::auto_update::AutoUpdater::start(upd_settings);

        let jumper_settings = yggdrasil::jumper::JumperSettings::from_config(&config);
        let jumper = yggdrasil::jumper::Jumper::start(core.clone(), jumper_settings);

        Ok(Self {
            core,
            rwc,
            seed_task,
            auto_peers,
            auto_updater,
            jumper,
            #[cfg(feature = "tun")]
            tun,
            #[cfg(feature = "socks")]
            socks,
            admin,
            config,
            config_path,
            cli_peers,
            signing_key,
        })
    }

    async fn apply_reload(&mut self, new_cfg: Config) {
        let old_cfg = &self.config;

        let old_peers = merge_peers(&old_cfg.peers, &self.cli_peers);
        let new_peers = merge_peers(&new_cfg.peers, &self.cli_peers);
        if old_peers != new_peers {
            for uri in &old_peers {
                if !new_peers.contains(uri) {
                    if let Err(e) = self.core.remove_peer(uri).await {
                        tracing::warn!("Config reload: failed to remove peer {}: {}", uri, e);
                    }
                }
            }
            for uri in &new_peers {
                if !old_peers.contains(uri) {
                    if let Err(e) = self.core.add_peer(uri).await {
                        tracing::warn!("Config reload: failed to add peer {}: {}", uri, e);
                    }
                }
            }
        }

        if old_cfg.listen != new_cfg.listen {
            for addr in &old_cfg.listen {
                if !new_cfg.listen.contains(addr) {
                    if let Err(e) = self.core.remove_listener(addr).await {
                        tracing::warn!("Config reload: failed to remove listener {}: {}", addr, e);
                    }
                }
            }
            for addr in &new_cfg.listen {
                if !old_cfg.listen.contains(addr) {
                    if let Err(e) = self.core.listen(addr).await {
                        tracing::warn!("Config reload: failed to add listener {}: {}", addr, e);
                    }
                }
            }
        }

        if old_cfg.allowed_public_keys != new_cfg.allowed_public_keys {
            if let Ok(keys) = new_cfg.allowed_keys_strict() {
                self.core.set_allowed_keys(keys).await;
                tracing::info!("Config reload: updated allowed_public_keys");
            }
        }

        if old_cfg.node_info != new_cfg.node_info
            || old_cfg.node_info_privacy != new_cfg.node_info_privacy
        {
            self.core
                .set_node_info(new_cfg.node_info.clone(), new_cfg.node_info_privacy);
            tracing::info!("Config reload: updated node_info");
        }

        if old_cfg.group_password != new_cfg.group_password {
            self.core.set_group_password(&new_cfg.group_password);
            tracing::info!("Config reload: updated group_password");
        }

        if old_cfg.firewall != new_cfg.firewall {
            match self.rwc.update_firewall(&new_cfg.firewall) {
                Ok(()) => tracing::info!(
                    "Config reload: updated firewall (enable={})",
                    new_cfg.firewall.enable
                ),
                Err(e) => tracing::error!("Config reload: failed to update firewall: {}", e),
            }
        }

        if old_cfg.multicast_interfaces != new_cfg.multicast_interfaces {
            if let Err(e) = self
                .core
                .restart_multicast(new_cfg.multicast_interfaces.clone())
                .await
            {
                tracing::warn!("Config reload: multicast restart: {}", e);
            }
        }

        if old_cfg.admin_listen != new_cfg.admin_listen {
            if let Some(old_admin) = self.admin.take() {
                old_admin.shutdown().await;
            }
            match AdminSocket::new(&new_cfg.admin_listen, self.core.clone()).await {
                Ok(admin) => {
                    self.admin = Some(admin);
                }
                Err(e) => {
                    tracing::error!(
                        "Config reload: failed to bind admin_listen '{}' ({}), restoring previous '{}'",
                        new_cfg.admin_listen,
                        e,
                        old_cfg.admin_listen
                    );
                    if let Ok(admin) = AdminSocket::new(&old_cfg.admin_listen, self.core.clone()).await {
                        self.admin = Some(admin);
                    }
                }
            }
        }

        let ap_settings = yggdrasil::auto_peers::AutoPeersSettings::from_config(
            &new_cfg,
            new_peers.clone(),
            self.config_path.as_deref(),
        );
        self.auto_peers.update(ap_settings);

        let upd_settings = yggdrasil::auto_update::UpdateSettings::from_config(
            &new_cfg,
            self.config_path.as_deref(),
        );
        self.auto_updater.update(upd_settings);

        let jumper_settings = yggdrasil::jumper::JumperSettings::from_config(&new_cfg);
        self.jumper.update(jumper_settings);

        #[cfg(feature = "ckr")]
        let (ckr_table_changed, ckr_routes_changed, ckr_tun_addrs_changed) = (
            old_cfg.tunnel_routing.enable != new_cfg.tunnel_routing.enable
                || old_cfg.tunnel_routing.yggdrasil_routing != new_cfg.tunnel_routing.yggdrasil_routing
                || old_cfg.tunnel_routing.remote_subnets != new_cfg.tunnel_routing.remote_subnets,
            old_cfg.tunnel_routing.enable != new_cfg.tunnel_routing.enable
                || old_cfg.tunnel_routing.install_system_routes != new_cfg.tunnel_routing.install_system_routes
                || old_cfg.tunnel_routing.remote_subnets != new_cfg.tunnel_routing.remote_subnets,
            old_cfg.tunnel_routing.ip_addresses != new_cfg.tunnel_routing.ip_addresses
                || old_cfg.tunnel_routing.ipv4_address != new_cfg.tunnel_routing.ipv4_address
                || (old_cfg.tunnel_routing.enable != new_cfg.tunnel_routing.enable
                    && (!old_cfg.tunnel_routing.ip_addresses.is_empty()
                        || !new_cfg.tunnel_routing.ip_addresses.is_empty()
                        || !old_cfg.tunnel_routing.ipv4_address.is_empty()
                        || !new_cfg.tunnel_routing.ipv4_address.is_empty())),
        );
        #[cfg(not(feature = "ckr"))]
        let ckr_tun_addrs_changed = false;

        let tun_needs_recreate = old_cfg.if_name != new_cfg.if_name
            || old_cfg.if_mtu != new_cfg.if_mtu
            || old_cfg.if_dns_servers != new_cfg.if_dns_servers
            || ckr_tun_addrs_changed;

        #[cfg(feature = "tun")]
        if tun_needs_recreate {
            #[cfg(feature = "ckr")]
            if old_cfg.tunnel_routing.enable {
                if let Some(adapter) = self.tun.as_ref() {
                    yggdrasil::ckr::remove_routes(
                        &old_cfg.tunnel_routing,
                        adapter.name(),
                        self.core.public_key(),
                    );
                }
            }

            if let Some(old_tun) = self.tun.take() {
                old_tun.close().await;
            }
            self.core.clear_tun_info();

            #[cfg(feature = "ckr")]
            {
                let new_ckr = if new_cfg.tunnel_routing.enable {
                    yggdrasil::ckr::CryptoKey::new(&new_cfg.tunnel_routing, self.core.public_key()).ok()
                } else {
                    None
                };
                self.rwc.set_ckr(new_ckr);
            }

            let core_mtu = self.core.mtu();
            self.rwc.reset_mtu(core_mtu);

            if new_cfg.if_name != "none" {
                let addr_str = self.core.address().to_string();
                let subnet_str = self.core.subnet().to_string();
                let tun_mtu = new_cfg.if_mtu.min(core_mtu).min(65535) as u16;
                match TunAdapter::new(
                    &new_cfg.if_name,
                    self.rwc.clone(),
                    &addr_str,
                    &subnet_str,
                    tun_mtu,
                    #[cfg(windows)]
                    &new_cfg.if_dns_servers,
                    #[cfg(feature = "ckr")]
                    Some(&new_cfg.tunnel_routing),
                    #[cfg(feature = "ckr")]
                    self.core.public_key(),
                )
                .await
                {
                    Ok(tun) => {
                        self.core.set_tun_info(tun.name(), tun.mtu() as u64);
                        self.tun = Some(tun);
                        tracing::info!("Config reload: TUN adapter recreated");
                    }
                    Err(e) => {
                        tracing::error!("Config reload: failed to recreate TUN adapter: {}", e);
                    }
                }
            } else {
                tracing::info!("Config reload: TUN adapter disabled");
            }
        } else {
            #[cfg(feature = "ckr")]
            {
                if ckr_routes_changed && old_cfg.tunnel_routing.enable {
                    if let Some(adapter) = self.tun.as_ref() {
                        yggdrasil::ckr::remove_routes(
                            &old_cfg.tunnel_routing,
                            adapter.name(),
                            self.core.public_key(),
                        );
                    }
                }
                if ckr_table_changed {
                    let new_ckr = if new_cfg.tunnel_routing.enable {
                        yggdrasil::ckr::CryptoKey::new(&new_cfg.tunnel_routing, self.core.public_key()).ok()
                    } else {
                        None
                    };
                    self.rwc.set_ckr(new_ckr);
                    tracing::info!("Config reload: updated CKR routing table");
                }
                if ckr_routes_changed && new_cfg.tunnel_routing.enable && new_cfg.tunnel_routing.install_system_routes {
                    if let Some(adapter) = self.tun.as_ref() {
                        if let Err(e) = yggdrasil::ckr::install_routes(
                            &new_cfg.tunnel_routing,
                            adapter.name(),
                            self.core.public_key(),
                        ) {
                            tracing::error!("Config reload: failed to install CKR routes: {}", e);
                        }
                    }
                }
            }
        }

        #[cfg(not(feature = "tun"))]
        {
            let _ = tun_needs_recreate;
            #[cfg(feature = "ckr")]
            if ckr_table_changed {
                let new_ckr = if new_cfg.tunnel_routing.enable {
                    yggdrasil::ckr::CryptoKey::new(&new_cfg.tunnel_routing, self.core.public_key()).ok()
                } else {
                    None
                };
                self.rwc.set_ckr(new_ckr);
                tracing::info!("Config reload: updated CKR routing table");
            }
        }

        #[cfg(feature = "socks")]
        {
            let socks_changed = old_cfg.socks != new_cfg.socks
                || old_cfg.if_name != new_cfg.if_name
                || ckr_tun_addrs_changed;
            if socks_changed {
                if let Some(old_socks) = self.socks.take() {
                    old_socks.shutdown().await;
                }
                let tun_active = cfg!(feature = "tun") && new_cfg.if_name != "none";
                if new_cfg.socks.is_active() {
                    if tun_active {
                        tracing::warn!("Config reload: [socks] ignored because TUN is active (if_name != \"none\")");
                    } else {
                        let ygg_addr = std::net::Ipv6Addr::from(self.core.address().0);
                        let extra_addrs = collect_socks_extra_addrs(&new_cfg);
                        match yggdrasil::socks::SocksProxy::start(
                            self.rwc.clone(),
                            &new_cfg.socks,
                            ygg_addr,
                            extra_addrs,
                        )
                        .await
                        {
                            Ok(proxy) => {
                                self.socks = Some(proxy);
                                tracing::info!("Config reload: SOCKS proxy started");
                            }
                            Err(e) => {
                                tracing::error!("Config reload: failed to start SOCKS proxy: {}", e);
                            }
                        }
                    }
                }
            }
        }

        if old_cfg.log_max_bytes != new_cfg.log_max_bytes {
            set_log_max_bytes(new_cfg.log_max_bytes);
            tracing::info!("Config reload: updated log_max_bytes to {}", new_cfg.log_max_bytes);
        }

        let mut core_cfg = new_cfg.clone();
        core_cfg.peers = new_peers;
        self.core.set_inner_config(core_cfg);

        self.config = new_cfg;
    }

    async fn stop(self) {
        self.jumper.shutdown().await;
        self.auto_updater.shutdown().await;
        self.auto_peers.shutdown().await;
        self.seed_task.abort();

        #[cfg(all(feature = "ckr", feature = "tun"))]
        if self.config.tunnel_routing.enable {
            if let Some(adapter) = self.tun.as_ref() {
                yggdrasil::ckr::remove_routes(
                    &self.config.tunnel_routing,
                    adapter.name(),
                    self.core.public_key(),
                );
            }
        }

        #[cfg(feature = "socks")]
        if let Some(s) = self.socks {
            s.shutdown().await;
        }

        #[cfg(feature = "tun")]
        if let Some(t) = self.tun {
            t.close().await;
        }

        self.core.close_multicast().await;
        if let Some(admin) = self.admin {
            admin.shutdown().await;
        }
        self.core.close().await.ok();
    }
}

fn set_log_max_bytes(max_bytes: u64) {
    LOG_MAX_BYTES.store(max_bytes.min(usize::MAX as u64) as usize, Ordering::Relaxed);
    if max_bytes > 0 {
        if let Some(state) = LOG_STATE.get() {
            if let Ok(mut guard) = state.lock() {
                if let LogSink::File(ref mut rf) = guard.sink {
                    if rf.len > max_bytes {
                        let _ = rf.trim_to_half(max_bytes);
                    }
                }
            }
        }
    }
}

fn flush_logs() {
    if let Some(state) = LOG_STATE.get() {
        if let Ok(mut guard) = state.lock() {
            guard.flush_all();
        }
    }
}

struct RotatingFile {
    file: File,
    len: u64,
}

impl RotatingFile {
    fn open(path: &str, max_bytes: u64) -> std::io::Result<Self> {
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::End(0))?;
        let mut rf = Self { file, len };
        if max_bytes > 0 && rf.len > max_bytes {
            rf.trim_to_half(max_bytes)?;
        }
        Ok(rf)
    }

    fn trim_to_target(&mut self, keep: u64) -> std::io::Result<()> {
        let start = self.len.saturating_sub(keep);
        self.file.seek(SeekFrom::Start(start))?;
        let mut tail = Vec::with_capacity((self.len - start) as usize);
        self.file.read_to_end(&mut tail)?;

        let slice = if start > 0 {
            let scan = tail.len().min(TRIM_NEWLINE_SCAN);
            if let Some(pos) = tail[..scan].iter().position(|&b| b == b'\n') {
                &tail[pos + 1..]
            } else {
                &tail[..]
            }
        } else {
            &tail[..]
        };

        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(slice)?;
        self.file.flush()?;
        self.len = slice.len() as u64;
        Ok(())
    }

    fn trim_to_half(&mut self, max_bytes: u64) -> std::io::Result<()> {
        self.trim_to_target((max_bytes / 2).max(1))
    }

    fn write_bytes(&mut self, data: &[u8], max_bytes: u64) -> std::io::Result<()> {
        if max_bytes > 0 {
            if data.len() as u64 >= max_bytes {
                let raw_tail = &data[data.len() - max_bytes as usize..];
                let scan = raw_tail.len().min(TRIM_NEWLINE_SCAN);
                let tail = if let Some(pos) = raw_tail[..scan].iter().position(|&b| b == b'\n') {
                    &raw_tail[pos + 1..]
                } else {
                    raw_tail
                };
                self.file.set_len(0)?;
                self.file.seek(SeekFrom::Start(0))?;
                self.file.write_all(tail)?;
                self.file.flush()?;
                self.len = tail.len() as u64;
                return Ok(());
            }

            if self.len.saturating_add(data.len() as u64) > max_bytes {
                let half = (max_bytes / 2).max(1);
                let keep = half.min(max_bytes - data.len() as u64);
                self.trim_to_target(keep)?;
            }
        }

        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(data)?;
        self.len = self.len.saturating_add(data.len() as u64);
        Ok(())
    }
}

enum LogSink {
    File(RotatingFile),
    Stderr,
}

impl LogSink {
    fn write_raw(&mut self, data: &[u8]) {
        match self {
            LogSink::File(rf) => {
                let max = LOG_MAX_BYTES.load(Ordering::Relaxed) as u64;
                let _ = rf.write_bytes(data, max);
            }
            LogSink::Stderr => {
                let _ = std::io::stderr().write_all(data);
            }
        }
    }
}

struct DedupEntry {
    key: String,
    count: u64,
    last_flush: Instant,
}

struct DedupState {
    sink: LogSink,
    has_time: bool,
    entries: VecDeque<DedupEntry>,
}

impl DedupState {
    fn new(sink: LogSink, has_time: bool) -> Self {
        Self {
            sink,
            has_time,
            entries: VecDeque::with_capacity(DEDUP_WINDOW),
        }
    }

    fn emit_summary(&mut self, key: &str, count: u64) {
        let msg = format!("... [repeated {}x] {}\n", count, key);
        self.sink.write_raw(msg.as_bytes());
        yggdrasil::admin::record_log_line(msg.trim_end());
    }

    fn flush_expired(&mut self) {
        let now = Instant::now();
        let mut to_emit = Vec::new();
        for entry in &mut self.entries {
            if entry.count > 0 && now.duration_since(entry.last_flush) >= DEDUP_FLUSH_INTERVAL {
                to_emit.push((entry.key.clone(), entry.count));
                entry.count = 0;
                entry.last_flush = now;
            }
        }
        for (key, count) in to_emit {
            self.emit_summary(&key, count);
        }
    }

    fn flush_all(&mut self) {
        let mut to_emit = Vec::new();
        for entry in &mut self.entries {
            if entry.count > 0 {
                to_emit.push((entry.key.clone(), entry.count));
                entry.count = 0;
                entry.last_flush = Instant::now();
            }
        }
        for (key, count) in to_emit {
            self.emit_summary(&key, count);
        }
    }

    fn emit_line(&mut self, raw_line: &[u8]) {
        self.flush_expired();

        let text = String::from_utf8_lossy(raw_line);
        let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
        let key = strip_log_timestamp(trimmed, self.has_time);

        if key.is_empty() || key.len() > MAX_DEDUP_KEY_LEN {
            self.sink.write_raw(raw_line);
            if !raw_line.ends_with(b"\n") {
                self.sink.write_raw(b"\n");
            }
            yggdrasil::admin::record_log_line(trimmed);
            return;
        }

        if let Some(idx) = self.entries.iter().position(|e| e.key == key) {
            let mut entry = self.entries.remove(idx).unwrap();
            entry.count += 1;
            let flush_now = entry.count >= DEDUP_FLUSH_COUNT
                || entry.last_flush.elapsed() >= DEDUP_FLUSH_INTERVAL;
            let emit = if flush_now {
                let c = entry.count;
                entry.count = 0;
                entry.last_flush = Instant::now();
                Some((entry.key.clone(), c))
            } else {
                None
            };
            self.entries.push_back(entry);
            if let Some((k, c)) = emit {
                self.emit_summary(&k, c);
            }
            return;
        }

        if self.entries.len() >= DEDUP_WINDOW {
            if let Some(evicted) = self.entries.pop_front() {
                if evicted.count > 0 {
                    self.emit_summary(&evicted.key, evicted.count);
                }
            }
        }

        self.entries.push_back(DedupEntry {
            key: key.to_string(),
            count: 0,
            last_flush: Instant::now(),
        });
        self.sink.write_raw(raw_line);
        if !raw_line.ends_with(b"\n") {
            self.sink.write_raw(b"\n");
        }
        yggdrasil::admin::record_log_line(trimmed);
    }
}

/// Strip leading `YYYY-MM-DD HH:MM:SS.mmm ` timestamp when timestamps are enabled.
fn strip_log_timestamp(line: &str, has_time: bool) -> &str {
    if !has_time || line.len() < 24 {
        return line;
    }
    let b = line.as_bytes();
    if b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':' && b[16] == b':' && b[19] == b'.' {
        line[23..].trim_start()
    } else {
        line
    }
}

#[derive(Clone)]
struct DedupMakeWriter {
    state: Arc<Mutex<DedupState>>,
}

struct DedupWriter {
    state: Arc<Mutex<DedupState>>,
    buf: Vec<u8>,
}

impl DedupWriter {
    fn drain_buf(&mut self, flush_partial: bool) {
        if let Ok(mut guard) = self.state.lock() {
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                guard.emit_line(&line);
            }
            if flush_partial && !self.buf.is_empty() {
                let rest = std::mem::take(&mut self.buf);
                guard.emit_line(&rest);
            }
        } else {
            self.buf.clear();
        }
    }
}

impl Write for DedupWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.drain_buf(true);
        Ok(())
    }
}

impl Drop for DedupWriter {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.drain_buf(true);
        }
    }
}

impl<'a> tracing_subscriber::fmt::writer::MakeWriter<'a> for DedupMakeWriter {
    type Writer = DedupWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DedupWriter {
            state: self.state.clone(),
            buf: Vec::new(),
        }
    }
}

fn init_logging(loglevel: &str, logto: Option<&str>) {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let filter = EnvFilter::try_new(loglevel)
            .unwrap_or_else(|_| EnvFilter::new("info"));
        let format = format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3]");
        let timer = fmt::time::LocalTime::new(format);

        // When running under systemd, the journal already provides timestamps.
        let under_systemd = std::env::var_os("JOURNAL_STREAM").is_some();

        if let Some(path) = logto {
            // Log files always get timestamps
            let max_bytes = LOG_MAX_BYTES.load(Ordering::Relaxed) as u64;
            let rf = RotatingFile::open(path, max_bytes).unwrap_or_else(|e| {
                eprintln!("Failed to open log file {}: {}", path, e);
                std::process::exit(1);
            });
            let state = Arc::new(Mutex::new(DedupState::new(LogSink::File(rf), true)));
            let _ = LOG_STATE.set(state.clone());
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .with_timer(timer)
                .with_writer(DedupMakeWriter { state })
                .init();
        } else if under_systemd {
            // Under systemd: skip timestamps, journal adds them
            let state = Arc::new(Mutex::new(DedupState::new(LogSink::Stderr, false)));
            let _ = LOG_STATE.set(state.clone());
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .without_time()
                .with_writer(DedupMakeWriter { state })
                .init();
        } else {
            let state = Arc::new(Mutex::new(DedupState::new(LogSink::Stderr, true)));
            let _ = LOG_STATE.set(state.clone());
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .with_timer(timer)
                .with_writer(DedupMakeWriter { state })
                .init();
        }
    });
}

fn usage_string() -> String {
    #[cfg(feature = "ctl")]
    return "Usage: yggdrasil [options] [command [key=value ...]]".to_string();
    #[cfg(not(feature = "ctl"))]
    return "Usage: yggdrasil [options]".to_string();
}

#[cfg(feature = "ctl")]
fn print_ctl_commands() {
    println!("Commands (control mode):");
    println!("  Local queries:");
    println!("    list, getSelf, getPeers, getTree, getPaths, getSessions, getTUN, getMulticastInterfaces");
    println!("    top [interval=<S>]  (live peer table, default 1s)");
    println!("  Logs & service:");
    println!("    log|logs [N|lines=N] [-f]  (show last N log lines, default 50, optionally follow)");
    println!("    start, stop, restart  (control the system service: systemd/init.d on Linux, launchd on macOS, SCM on Windows)");
    println!("    update   (check GitHub Releases for a newer signed version and install it)");
    println!("  Debug:");
    println!("    getDebug  (routing stats: tree size, broken paths, queue depth, etc.)");
    println!("    dump [file=<PATH>] [sample_ms=<MS>]  (write CPU/state diagnostic JSON dump)");
    println!("    dumplogs [file=<PATH>]  (print or save state snapshot + logs since last restart)");
    println!("  Peer management:");
    println!("    addPeer uri=<URI>, removePeer uri=<URI>");
    println!("  Remote queries:");
    println!("    getNodeInfo key=<hex>, debug_remoteGetSelf key=<hex>");
    println!("    debug_remoteGetPeers key=<hex>, debug_remoteGetTree key=<hex>");
    println!("  Path diagnostics:");
    println!("    getLookup key=<hex>, forceLookup key=<hex>");
    println!("  File transfer:");
    println!("    send <TARGET> <PATH>  (or <PATH> <TARGET>; IPv6, hostname, or key)");
    println!("    receive|recv [DIR] [-y]  (receive incoming file/folder into DIR or current dir)");
    println!("    sendbench <TARGET> [MB]  (in-memory transfer benchmark, default 2048 MiB)");
    println!("    recvbench                (discard sink for sendbench, no disk/SHA-256)");
}
