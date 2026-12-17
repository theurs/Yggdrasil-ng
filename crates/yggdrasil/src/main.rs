use std::fs::{File, OpenOptions};
use ed25519_dalek::SigningKey;
use getopts::Options;
use time::macros::format_description;
use tracing_subscriber::{fmt, EnvFilter};

use yggdrasil::address::{addr_for_key, subnet_for_key};
use yggdrasil::admin::AdminSocket;
use yggdrasil::config::Config;
use yggdrasil::core::Core;
use yggdrasil::ipv6rwc::ReadWriteCloser;

#[cfg(feature = "tun")]
use yggdrasil::tun::TunAdapter;

#[cfg(windows)]
mod service;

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
    yggdrasil::auto_update::cleanup_old_binary();
    let args: Vec<String> = std::env::args().collect();

    let mut opts = Options::new();
    opts.optflagopt("g", "genconf", "Generate a new configuration (optionally save to FILE)", "FILE");
    opts.optflagopt("", "normalize", "Normalize a config: read from FILE (or stdin if absent), add any missing fields with defaults while preserving user values and comments, and print to stdout", "FILE");
    opts.optflag("", "config-to-json", "Parse config file (-c) and print as JSON");
    opts.optopt("", "apply-config-json", "Validate JSON from FILE (or '-') and update config file (-c)", "FILE");
    opts.optflagopt("", "validate-config", "Validate TOML config from FILE (or -c if absent) and print JSON result", "FILE");
    opts.optopt("c", "config", "Config file path (default: yggdrasil.toml)", "FILE");
    opts.optflag("", "autoconf", "Run without a configuration file (use ephemeral keys)");
    opts.optflag("a", "address", "Print the IPv6 address for the given config and exit");
    opts.optflag("s", "subnet", "Print the IPv6 subnet for the given config and exit");
    opts.optopt("l", "loglevel", "Log level: error, warn, info, debug, trace (default: info)", "LEVEL");
    opts.optflag("n", "no-replace", "With --genconf FILE, skip if the file already exists");
    opts.optopt("", "logto", "Log to a file instead of stderr", "FILE");
    opts.optopt("", "peers-cache", "Path to auto-peers cache file (overrides config/default)", "FILE");
    opts.optmulti("p", "peer", "Peer URI to connect to on startup (repeatable)", "URI");
    opts.optflag("", "update", "Check for signed binary update and install if available");
    opts.optflag("", "gen-update-key", "Generate Ed25519 keypair for signed auto-updates");
    opts.optopt("", "sign-manifest", "Sign manifest JSON using UPDATE_SIGNING_KEY env var", "FILE");
    #[cfg(feature = "ctl")]
    opts.optopt("e", "endpoint", "Admin socket address (default: tcp://localhost:9001)", "URI");
    #[cfg(feature = "ctl")]
    opts.optflag("j", "json", "Output control command results as raw JSON");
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

    if matches.opt_present("gen-update-key") {
        yggdrasil::auto_update::print_generated_keypair();
        return Ok(());
    }

    if let Some(manifest_path) = matches.opt_str("sign-manifest") {
        if let Err(e) = yggdrasil::auto_update::sign_manifest_file(std::path::Path::new(&manifest_path)) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
        return Ok(());
    }

    // If there are free (positional) arguments, treat as a control command
    #[cfg(feature = "ctl")]
    if !matches.free.is_empty() {
        let endpoint = matches.opt_str("endpoint")
            .unwrap_or_else(|| "tcp://localhost:9001".to_string());
        let json_output = matches.opt_present("json");
        let command = matches.free[0].clone();

        // Parse key=value arguments
        let mut arguments = serde_json::Map::new();
        for arg in &matches.free[1..] {
            if let Some((k, v)) = arg.split_once('=') {
                arguments.insert(k.to_string(), serde_json::Value::String(v.to_string()));
            }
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

    if matches.opt_present("config-to-json") {
        let text = match std::fs::read_to_string(&config_path) {
            Ok(t) => t,
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": format!("read {}: {}", config_path, e) }));
                std::process::exit(1);
            }
        };
        match toml::from_str::<Config>(&text) {
            Ok(cfg) => {
                println!("{}", serde_json::to_string(&cfg)?);
                return Ok(());
            }
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": format!("parse TOML: {}", e) }));
                std::process::exit(1);
            }
        }
    }

    if let Some(json_src) = matches.opt_str("apply-config-json") {
        use std::io::Read;
        let mut json_buf = String::new();
        let read_res = if json_src == "-" {
            std::io::stdin().read_to_string(&mut json_buf)
        } else {
            File::open(&json_src).and_then(|mut f| f.read_to_string(&mut json_buf))
        };
        if let Err(e) = read_res {
            println!("{}", serde_json::json!({ "ok": false, "error": format!("read JSON: {}", e) }));
            std::process::exit(1);
        }
        let existing = std::fs::read_to_string(&config_path).unwrap_or_default();
        match Config::apply_json_to_toml(&existing, &json_buf) {
            Ok(updated) => {
                if let Err(e) = write_config_atomic(&config_path, &updated) {
                    println!("{}", serde_json::json!({ "ok": false, "error": format!("write {}: {}", config_path, e) }));
                    std::process::exit(1);
                }
                println!("{}", serde_json::json!({ "ok": true }));
                return Ok(());
            }
            Err(e) => {
                println!("{}", serde_json::json!({ "ok": false, "error": e }));
                std::process::exit(1);
            }
        }
    }

    if matches.opt_present("validate-config") {
        use std::io::Read;
        let mut buf = String::new();
        let res = match matches.opt_str("validate-config") {
            Some(path) if path == "-" => std::io::stdin().read_to_string(&mut buf),
            Some(path) => File::open(&path).and_then(|mut f| f.read_to_string(&mut buf)),
            None => File::open(&config_path).and_then(|mut f| f.read_to_string(&mut buf)),
        };
        if let Err(e) = res {
            println!("{}", serde_json::json!({ "ok": false, "error": format!("read config: {}", e) }));
            std::process::exit(1);
        }
        match toml::from_str::<Config>(&buf).map_err(|e| format!("TOML error: {}", e)).and_then(|cfg| {
            let key = if !cfg.private_key.is_empty() {
                let sk = cfg.signing_key().map_err(|e| format!("private_key: {}", e))?;
                sk.verifying_key().to_bytes()
            } else {
                [0u8; 32]
            };
            cfg.validate(&key)
        }) {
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

    // Initialize logging
    init_logging(&loglevel, logto.as_deref());

    if matches.opt_present("update") {
        let cfg = if !autoconf && !config_path.is_empty() && std::path::Path::new(&config_path).exists() {
            load_config(&config_path, false)?
        } else {
            Config::default()
        };
        match yggdrasil::auto_update::check_and_apply_once(&cfg.auto_update, true).await {
            Ok(rep) => {
                println!("{}", rep.message);
                return Ok(());
            }
            Err(e) => {
                eprintln!("Update failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Load config (auto-generate default yggdrasil.toml when -c was not passed,
    // except for read-only inspection flags like --address / --subnet).
    let explicit_config = matches.opt_present("config");
    let create_if_missing = !explicit_config && !address && !subnet;
    let config = if autoconf {
        Config::default()
    } else if !config_path.is_empty() {
        load_config(&config_path, create_if_missing)?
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

const CONFIG_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
const CONFIG_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(150);

fn resolve_signing_key(
    config: &Config,
    ephemeral_key: &mut Option<SigningKey>,
) -> Result<SigningKey, Box<dyn std::error::Error>> {
    if !config.private_key.is_empty() {
        Ok(config
            .signing_key()
            .map_err(|e| format!("invalid private key: {}", e))?)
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
        Ok(key)
    } else {
        if let Some(k) = ephemeral_key {
            return Ok(k.clone());
        }
        tracing::warn!("No private key configured, generating ephemeral key");
        let k = SigningKey::generate(&mut rand::rngs::OsRng);
        *ephemeral_key = Some(k.clone());
        Ok(k)
    }
}

fn effective_config(file_cfg: &Config, cli_peers: &[String]) -> Config {
    let mut cfg = file_cfg.clone();
    for uri in cli_peers {
        if !cfg.peers.contains(uri) {
            cfg.peers.push(uri.clone());
        }
    }
    cfg
}

fn build_firewall(
    cfg: &yggdrasil::config::FirewallConfig,
) -> Result<Option<std::sync::Arc<yggdrasil::firewall::Firewall>>, String> {
    if !cfg.enable {
        return Ok(None);
    }
    let fw = std::sync::Arc::new(yggdrasil::firewall::Firewall::new(cfg)?);
    fw.spawn_gc();
    tracing::info!(
        "Firewall enabled: {} TCP open, {} UDP open, {} bypass subnets, icmp_echo={}",
        cfg.open_tcp.len(),
        cfg.open_udp.len(),
        cfg.open_all_for.len(),
        cfg.allow_icmp_echo
    );
    Ok(Some(fw))
}

fn requires_restart(old: &Config, new: &Config) -> Option<&'static str> {
    if old.private_key != new.private_key {
        return Some("private_key changed");
    }
    if old.if_name != new.if_name {
        return Some("if_name changed");
    }
    if old.if_mtu != new.if_mtu {
        return Some("if_mtu changed");
    }
    if old.if_dns_servers != new.if_dns_servers {
        return Some("if_dns_servers changed");
    }
    if old.group_password != new.group_password {
        return Some("group_password changed");
    }
    #[cfg(feature = "ckr")]
    {
        if old.tunnel_routing.enable != new.tunnel_routing.enable {
            return Some("tunnel_routing.enable changed");
        }
        if old.tunnel_routing.install_system_routes != new.tunnel_routing.install_system_routes {
            return Some("tunnel_routing.install_system_routes changed");
        }
        if old.tunnel_routing.ipv4_address != new.tunnel_routing.ipv4_address
            || old.tunnel_routing.ip_addresses != new.tunnel_routing.ip_addresses
        {
            return Some("tunnel_routing IP addresses changed");
        }
    }
    None
}

async fn apply_hot_reload(
    core: &std::sync::Arc<Core>,
    rwc: &std::sync::Arc<ReadWriteCloser>,
    admin: &mut Option<AdminSocket>,
    #[cfg(all(feature = "ckr", feature = "tun"))] tun_name: Option<&str>,
    old_file_cfg: &Config,
    new_file_cfg: &Config,
    cli_peers: &[String],
) {
    if old_file_cfg.firewall != new_file_cfg.firewall {
        match build_firewall(&new_file_cfg.firewall) {
            Ok(fw) => {
                if fw.is_none() {
                    tracing::info!("Firewall disabled by config reload");
                }
                rwc.set_firewall(fw);
            }
            Err(e) => {
                tracing::error!("Failed to reload firewall: {}", e);
            }
        }
    }

    #[cfg(feature = "ckr")]
    if old_file_cfg.tunnel_routing != new_file_cfg.tunnel_routing {
        #[cfg(feature = "tun")]
        if let Some(name) = tun_name {
            if old_file_cfg.tunnel_routing.enable && old_file_cfg.tunnel_routing.install_system_routes {
                yggdrasil::ckr::remove_routes(&old_file_cfg.tunnel_routing, name, core.public_key());
            }
        }
        if let Err(e) = rwc.update_ckr(&new_file_cfg.tunnel_routing) {
            tracing::error!("Failed to reload CKR table: {}", e);
        } else {
            tracing::info!("Reloaded CKR tunnel_routing config");
        }
        #[cfg(feature = "tun")]
        if let Some(name) = tun_name {
            if new_file_cfg.tunnel_routing.enable && new_file_cfg.tunnel_routing.install_system_routes {
                if let Err(e) = yggdrasil::ckr::install_routes(
                    &new_file_cfg.tunnel_routing,
                    name,
                    core.public_key(),
                ) {
                    tracing::error!("Failed to install CKR routes on reload: {}", e);
                }
            }
        }
    }

    if old_file_cfg.admin_listen != new_file_cfg.admin_listen {
        if let Some(mut old_admin) = admin.take() {
            old_admin.close_wait().await;
        }
        match AdminSocket::new(&new_file_cfg.admin_listen, core.clone()).await {
            Ok(new_admin) => *admin = Some(new_admin),
            Err(e) => tracing::warn!("Failed to reload admin socket: {}", e),
        }
    }

    let old_eff = effective_config(old_file_cfg, cli_peers);
    let new_eff = effective_config(new_file_cfg, cli_peers);
    core.apply_config(&old_eff, new_eff).await;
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
    opts.optopt("", "peers-cache", "", "FILE");
    // Accept (and collect) -p/--peer so startup peers can be merged into config.peers.
    opts.optmulti("p", "peer", "", "URI");
    // Accept (and ignore) the rest so parsing doesn't fail
    opts.optflagopt("g", "genconf", "", "FILE");
    opts.optflagopt("", "normalize", "", "FILE");
    opts.optflag("", "config-to-json", "");
    opts.optopt("", "apply-config-json", "", "FILE");
    opts.optflagopt("", "validate-config", "", "FILE");
    opts.optflag("a", "address", "");
    opts.optflag("s", "subnet", "");
    opts.optflag("n", "no-replace", "");
    opts.optflag("", "update", "");
    opts.optflag("", "gen-update-key", "");
    opts.optopt("", "sign-manifest", "", "FILE");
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
    let explicit_config = matches.opt_present("config");
    #[cfg(windows)]
    let is_service = matches.opt_present("service");
    #[cfg(not(windows))]
    let is_service = false;
    let autoconf = matches.opt_present("autoconf");
    let loglevel = matches.opt_str("loglevel").unwrap_or_else(|| "info".to_string());
    let logto = matches.opt_str("logto");
    let peers_cache_cli = matches.opt_str("peers-cache");
    let cli_peers = matches.opt_strs("p");

    // Initialize logging (idempotent — if already initialized in console mode, this is a no-op)
    init_logging(&loglevel, logto.as_deref());

    // Load config (auto-generate when running as a Windows service or using default path)
    let mut current_config = if autoconf {
        Config::default()
    } else if !config_path.is_empty() {
        let cfg = load_config(&config_path, is_service || !explicit_config)?;
        match normalize_config_file_in_place(&config_path) {
            Ok(true) => {
                tracing::info!("Added new default fields to {}", config_path);
                load_config(&config_path, false).unwrap_or(cfg)
            }
            Ok(false) => cfg,
            Err(e) => {
                tracing::warn!("Could not normalize config {}: {}", config_path, e);
                cfg
            }
        }
    } else {
        return Err("No configuration: specify --config or --autoconf".into());
    };

    let mut last_raw_bytes: Option<Vec<u8>> = if !autoconf {
        std::fs::read(&config_path).ok()
    } else {
        None
    };
    let mut last_failed_bytes: Option<Vec<u8>> = None;
    let mut ephemeral_key: Option<SigningKey> = None;
    let mut notified_systemd = false;
    let mut restart_for_update = false;

    loop {
        let signing_key = resolve_signing_key(&current_config, &mut ephemeral_key)?;
        let cfg = effective_config(&current_config, &cli_peers);

        let core = Core::new(signing_key, cfg);
        tracing::info!("Your IPv6 address is {}", core.address());
        tracing::info!("Your IPv6 subnet is {}", core.subnet());
        tracing::info!("Your public key is {}", hex::encode(core.public_key()));
        tracing::info!("Salsa20 backend: {}", salsa20::active_backend());

        // Initialize links with core reference
        core.init_links().await;

        // Start listeners and connect to peers
        core.start().await;

        // Construct firewall (if enabled). Default-on with all ports closed.
        let firewall = match build_firewall(&current_config.firewall) {
            Ok(fw) => fw,
            Err(e) => {
                tracing::error!("Firewall configuration error: {}", e);
                core.close().await.ok();
                return Err(e.into());
            }
        };

        // Create IPv6 RWC bridge
        let mtu = core.mtu();
        let rwc = ReadWriteCloser::new(
            core.clone(),
            mtu,
            #[cfg(feature = "ckr")]
            Some(&current_config.tunnel_routing),
            firewall,
        );

    // Wire up path_notify: when ironwood discovers a new path, update the key store
    core.set_path_notify(rwc.clone());

    // Seed the key store with the keys of directly-connected peers. We authenticated
    // those keys during the link handshake, so their address/subnet mapping is already
    // derivable locally -- no reason to buffer the first packet and wait for a lookup
    // to tell us what we know. Combined with the router's direct-peer shortcut this
    // takes the first packet to a direct peer from three round trips down to two
    // (the remaining one being the session Init/Ack).
    //
    // Re-run on a timer rather than hooking link setup: it picks up peers that connect
    // later, survives reconnects, and refreshes `last_seen` so entries can't age out
    // while the peer is up. `update_key` returns early for entries that are still
    // fresh, so a tick over an unchanged peer set is a couple of hashmap lookups.
    let seed_core = core.clone();
    let seed_rwc = rwc.clone();
    let seed_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            ticker.tick().await;
            for key in seed_core.get_peer_keys().await {
                seed_rwc.update_key(key).await;
            }
        }
    });

    // Create TUN adapter
    #[cfg(feature = "tun")]
    let mut tun = if current_config.if_name != "none" {
        let addr_str = core.address().to_string();
        let subnet_str = core.subnet().to_string();
        let tun_mtu = current_config.if_mtu.min(mtu).min(65535) as u16;

        match TunAdapter::new(
            &current_config.if_name,
            rwc.clone(),
            &addr_str,
            &subnet_str,
            tun_mtu,
            #[cfg(windows)]
            &current_config.if_dns_servers,
            #[cfg(feature = "ckr")]
            Some(&current_config.tunnel_routing),
            #[cfg(feature = "ckr")]
            core.public_key(),
        ).await {
            Ok(tun) => {
                tracing::info!("TUN adapter started");
                core.set_tun_info(tun.name(), tun.mtu() as u64);
                Some(tun)
            }
            Err(e) => {
                // A TUN was requested (if_name != "none") but could not be
                // created. Fail loudly rather than continuing in a degraded,
                // TUN-less state: under systemd Type=notify this surfaces as a
                // failed start (then Restart=always retries) instead of a
                // silently broken node that still reports "ready".
                tracing::error!("Failed to create TUN adapter: {}", e);
                seed_handle.abort();
                core.close().await.ok();
                return Err(e.into());
            }
        }
    } else {
        tracing::info!("TUN adapter disabled");
        None
    };

    // Start admin socket
    let mut admin = match AdminSocket::new(&current_config.admin_listen, core.clone()).await {
        Ok(admin) => Some(admin),
        Err(e) => {
            tracing::warn!("Failed to start admin socket: {}", e);
            None
        }
    };

    // Start multicast peer discovery
    if let Err(e) = core.start_multicast().await {
        tracing::warn!("Multicast peer discovery disabled: {}", e);
    }

        // Start automatic public peer manager (if enabled)
        let mut auto_peers_mgr = if current_config.auto_peers.enable {
            let cache_path = yggdrasil::auto_peers::resolve_cache_path(
                peers_cache_cli.as_deref(),
                &current_config.auto_peers.cache_file,
                logto.as_deref(),
                if autoconf { None } else { Some(config_path.as_str()) },
            );
            Some(yggdrasil::auto_peers::AutoPeersManager::spawn(
                core.clone(),
                current_config.auto_peers.clone(),
                cache_path,
            ))
        } else {
            None
        };

        // Start decentralized PEX/Gossip and multi-hop relay shortcut manager
        let mut pex_mgr = if current_config.pex.enable {
            let pex_cache_path = yggdrasil::pex::resolve_cache_path(
                peers_cache_cli.as_deref(),
                &current_config.pex.cache_file,
                logto.as_deref(),
                if autoconf { None } else { Some(config_path.as_str()) },
            );
            Some(yggdrasil::pex::PexManager::spawn(
                core.clone(),
                current_config.pex.clone(),
                pex_cache_path,
            ))
        } else {
            None
        };

        // Start built-in NAT traversal (yggdrasil-jumper)
        #[cfg(feature = "jumper")]
        let mut jumper_mgr = if current_config.jumper.enable {
            #[cfg(feature = "tun")]
            let tun_enabled = tun.is_some();
            #[cfg(not(feature = "tun"))]
            let tun_enabled = false;
            Some(yggdrasil::jumper::JumperManager::spawn(
                core.clone(),
                current_config.jumper.clone(),
                tun_enabled,
            ))
        } else {
            None
        };

        let mut auto_update_mgr = if current_config.auto_update.enable {
            Some(yggdrasil::auto_update::AutoUpdateManager::spawn(
                core.clone(),
                current_config.auto_update.clone(),
                core.update_restart_sender(),
            ))
        } else {
            None
        };
        let mut update_restart_rx = core.subscribe_update_restart();

    tracing::info!("Yggdrasil NG started");

    // Tell systemd we're ready (Type=notify) once on initial startup.
    if !notified_systemd {
        notified_systemd = true;
        #[cfg(all(feature = "systemd", target_os = "linux"))]
        {
            if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
                tracing::warn!("Failed to notify systemd of readiness: {}", e);
            }
        }
    }

        let mut poll_interval = tokio::time::interval(CONFIG_POLL_INTERVAL);
        poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll_interval.tick().await; // skip immediate first tick

        let mut next_config_on_restart: Option<Config> = None;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    break;
                }
                _ = update_restart_rx.changed() => {
                    if *update_restart_rx.borrow() {
                        restart_for_update = true;
                        break;
                    }
                }
                _ = poll_interval.tick(), if !autoconf => {
                    let bytes = match tokio::fs::read(&config_path).await {
                        Ok(b) => b,
                        Err(_) => continue,
                    };

                    if last_raw_bytes.as_ref() == Some(&bytes) {
                        continue;
                    }
                    if last_failed_bytes.as_ref() == Some(&bytes) {
                        continue;
                    }

                    // Debounce briefly in case an editor writes the file in multiple steps.
                    tokio::time::sleep(CONFIG_DEBOUNCE).await;
                    let bytes = match tokio::fs::read(&config_path).await {
                        Ok(b) => b,
                        Err(_) => continue,
                    };

                    let text = match std::str::from_utf8(&bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::error!("Config reload ignored (invalid UTF-8): {}", e);
                            last_failed_bytes = Some(bytes);
                            continue;
                        }
                    };

                    let new_cfg = match toml::from_str::<Config>(text) {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::error!("Config reload ignored (TOML parse error): {}", e);
                            last_failed_bytes = Some(bytes);
                            continue;
                        }
                    };

                    if let Err(e) = new_cfg.validate(core.public_key()) {
                        tracing::error!("Config reload ignored (validation failed): {}", e);
                        last_failed_bytes = Some(bytes);
                        continue;
                    }

                    last_failed_bytes = None;
                    last_raw_bytes = Some(bytes);

                    if new_cfg == current_config {
                        tracing::debug!("Config file updated (formatting/comments only), nothing to apply");
                        continue;
                    }

                    if let Some(reason) = requires_restart(&current_config, &new_cfg) {
                        tracing::warn!(
                            "Configuration changed ({}), performing internal node restart...",
                            reason
                        );
                        next_config_on_restart = Some(new_cfg);
                        break;
                    }

                    tracing::info!("Applying configuration changes...");
                    #[cfg(all(feature = "ckr", feature = "tun"))]
                    let tun_name = tun.as_ref().map(|t| t.name());
                    apply_hot_reload(
                        &core,
                        &rwc,
                        &mut admin,
                        #[cfg(all(feature = "ckr", feature = "tun"))]
                        tun_name,
                        &current_config,
                        &new_cfg,
                        &cli_peers,
                    )
                    .await;

                    if current_config.auto_peers != new_cfg.auto_peers {
                        if let Some(mgr) = auto_peers_mgr.take() {
                            mgr.stop().await;
                        }
                        if new_cfg.auto_peers.enable {
                            let cache_path = yggdrasil::auto_peers::resolve_cache_path(
                                peers_cache_cli.as_deref(),
                                &new_cfg.auto_peers.cache_file,
                                logto.as_deref(),
                                if autoconf { None } else { Some(config_path.as_str()) },
                            );
                            auto_peers_mgr = Some(yggdrasil::auto_peers::AutoPeersManager::spawn(
                                core.clone(),
                                new_cfg.auto_peers.clone(),
                                cache_path,
                            ));
                        } else {
                            core.remove_auto_peers().await;
                            tracing::info!("AutoPeers disabled by config reload");
                        }
                    }

                    if current_config.pex != new_cfg.pex {
                        if let Some(mgr) = pex_mgr.take() {
                            mgr.stop().await;
                        }
                        if new_cfg.pex.enable {
                            let pex_cache_path = yggdrasil::pex::resolve_cache_path(
                                peers_cache_cli.as_deref(),
                                &new_cfg.pex.cache_file,
                                logto.as_deref(),
                                if autoconf { None } else { Some(config_path.as_str()) },
                            );
                            pex_mgr = Some(yggdrasil::pex::PexManager::spawn(
                                core.clone(),
                                new_cfg.pex.clone(),
                                pex_cache_path,
                            ));
                        } else {
                            tracing::info!("PEX disabled by config reload");
                        }
                    }

                    #[cfg(feature = "jumper")]
                    if current_config.jumper != new_cfg.jumper {
                        if let Some(mgr) = jumper_mgr.take() {
                            mgr.stop().await;
                        }
                        if new_cfg.jumper.enable {
                            #[cfg(feature = "tun")]
                            let tun_enabled = tun.is_some();
                            #[cfg(not(feature = "tun"))]
                            let tun_enabled = false;
                            jumper_mgr = Some(yggdrasil::jumper::JumperManager::spawn(
                                core.clone(),
                                new_cfg.jumper.clone(),
                                tun_enabled,
                            ));
                        } else {
                            tracing::info!("Jumper disabled by config reload");
                        }
                    }

                    if current_config.auto_update != new_cfg.auto_update {
                        if let Some(mgr) = auto_update_mgr.take() {
                            mgr.stop(&core).await;
                        }
                        if new_cfg.auto_update.enable {
                            auto_update_mgr = Some(yggdrasil::auto_update::AutoUpdateManager::spawn(
                                core.clone(),
                                new_cfg.auto_update.clone(),
                                core.update_restart_sender(),
                            ));
                        } else {
                            tracing::info!("AutoUpdate disabled by config reload");
                        }
                    }

                    current_config = new_cfg;
                    tracing::info!("Configuration reloaded");
                }
            }
        }

        if restart_for_update {
            tracing::info!("Restarting into updated binary...");
        } else if next_config_on_restart.is_some() {
            tracing::info!("Restarting node with updated configuration...");
        } else {
            tracing::info!("Shutting down...");
        }

        if let Some(mgr) = auto_update_mgr.take() {
            mgr.stop(&core).await;
        }

        #[cfg(feature = "jumper")]
        if let Some(mgr) = jumper_mgr.take() {
            mgr.stop().await;
        }

        if let Some(mgr) = pex_mgr.take() {
            mgr.stop().await;
        }

        if let Some(mgr) = auto_peers_mgr.take() {
            mgr.stop().await;
        }

        seed_handle.abort();
        let _ = seed_handle.await;

        // NOTE: current_config still holds the *old* config here when a restart
        // was requested — the next config is applied only after cleanup below,
        // so remove_routes() tears down routes of the old config, not the new one.
        #[cfg(all(feature = "ckr", feature = "tun"))]
        if current_config.tunnel_routing.enable {
            if let Some(adapter) = tun.as_ref() {
                yggdrasil::ckr::remove_routes(
                    &current_config.tunnel_routing,
                    adapter.name(),
                    core.public_key(),
                );
            }
        }

        #[cfg(feature = "tun")]
        if let Some(t) = tun.take() {
            t.close().await;
        }

        core.close_multicast().await;
        if let Some(mut a) = admin.take() {
            a.close_wait().await;
        }
        core.close().await.ok();

        if restart_for_update {
            break;
        } else if let Some(next) = next_config_on_restart {
            current_config = next;
        } else {
            break;
        }
    }

    if restart_for_update {
        yggdrasil::auto_update::restart_after_update(is_service);
    }

    tracing::info!("Goodbye!");
    Ok(())
}

const LOG_MAX_BYTES: u64 = 1024 * 1024;
const LOG_KEEP_BYTES: usize = 512 * 1024;

#[derive(Clone)]
struct RollingLogWriter {
    state: std::sync::Arc<RollingLogState>,
}

struct RollingLogState {
    path: std::path::PathBuf,
    max_bytes: u64,
    keep_bytes: usize,
    lock: std::sync::Mutex<()>,
}

struct RollingLogGuard {
    state: std::sync::Arc<RollingLogState>,
    buf: Vec<u8>,
}

impl RollingLogWriter {
    fn new(
        path: std::path::PathBuf,
        max_bytes: u64,
        keep_bytes: usize,
    ) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        // Verify writability at startup and close the handle immediately.
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let len = file.metadata()?.len();
        drop(file);
        if len > max_bytes {
            let _ = trim_log_file(&path, keep_bytes);
        }
        Ok(Self {
            state: std::sync::Arc::new(RollingLogState {
                path,
                max_bytes,
                keep_bytes,
                lock: std::sync::Mutex::new(()),
            }),
        })
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RollingLogWriter {
    type Writer = RollingLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RollingLogGuard {
            state: self.state.clone(),
            buf: Vec::with_capacity(256),
        }
    }
}

impl RollingLogGuard {
    fn flush_to_file(&mut self) -> std::io::Result<()> {
        use std::io::Write;

        if self.buf.is_empty() {
            return Ok(());
        }

        let _guard = self.state.lock.lock().unwrap_or_else(|e| e.into_inner());

        let mut file = match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.state.path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = self
                    .state
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    std::fs::create_dir_all(parent)?;
                }
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.state.path)?
            }
            Err(e) => return Err(e),
        };

        file.write_all(&self.buf)?;
        self.buf.clear();
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        drop(file);

        if len > self.state.max_bytes {
            let _ = trim_log_file(&self.state.path, self.state.keep_bytes);
        }

        Ok(())
    }
}

impl std::io::Write for RollingLogGuard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_to_file()
    }
}

impl Drop for RollingLogGuard {
    fn drop(&mut self) {
        let _ = self.flush_to_file();
    }
}

fn trim_log_file(path: &std::path::Path, keep_bytes: usize) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let len = file.metadata()?.len();
    if len <= keep_bytes as u64 {
        return Ok(());
    }

    let start_offset = len - keep_bytes as u64;
    file.seek(SeekFrom::Start(start_offset))?;
    let mut tail = Vec::with_capacity(keep_bytes);
    file.read_to_end(&mut tail)?;

    // Align to the next full line so we don't leave a half-truncated entry at the top.
    let slice = if let Some(pos) = tail.iter().position(|&b| b == b'\n') {
        &tail[pos + 1..]
    } else {
        &tail[..]
    };

    file.seek(SeekFrom::Start(0))?;
    file.write_all(slice)?;
    file.set_len(slice.len() as u64)?;
    file.flush()?;
    Ok(())
}

fn init_logging(loglevel: &str, logto: Option<&str>) {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let mut filter = EnvFilter::try_new(loglevel)
            .unwrap_or_else(|_| EnvFilter::new("info"));
        if !loglevel.contains("quinn_udp")
            && !matches!(loglevel.to_ascii_lowercase().as_str(), "debug" | "trace")
        {
            if let Ok(dir) = "quinn_udp=error".parse() {
                filter = filter.add_directive(dir);
            }
        }
        let format = format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3]");
        let timer = fmt::time::LocalTime::new(format);

        // When running under systemd, the journal already provides timestamps.
        let under_systemd = std::env::var_os("JOURNAL_STREAM").is_some();

        if let Some(path) = logto {
            // Log files always get timestamps
            let writer = RollingLogWriter::new(
                std::path::PathBuf::from(path),
                LOG_MAX_BYTES,
                LOG_KEEP_BYTES,
            )
            .unwrap_or_else(|e| {
                eprintln!("Failed to open log file {}: {}", path, e);
                std::process::exit(1);
            });
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .with_timer(timer)
                .with_writer(writer)
                .init();
        } else if under_systemd {
            // Under systemd: skip timestamps, journal adds them
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .without_time()
                .init();
        } else {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_target(true)
                .with_level(true)
                .with_timer(timer)
                .init();
        }
    });
}

fn write_config_atomic(path: &str, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let p = std::path::Path::new(path);
    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let orig_meta = std::fs::metadata(p).ok();

    let tmp = format!("{}.tmp.{}", path, std::process::id());
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = orig_meta
            .as_ref()
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        opts.mode(mode);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    if let Some(meta) = orig_meta {
        use libc;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _ = std::fs::set_permissions(
            &tmp,
            std::fs::Permissions::from_mode(meta.permissions().mode() & 0o777),
        );
        if let Ok(c_tmp) = std::ffi::CString::new(tmp.as_str()) {
            unsafe {
                let _ = libc::chown(c_tmp.as_ptr(), meta.uid(), meta.gid());
            }
        }
    }

    if let Err(e) = std::fs::rename(&tmp, p) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn normalize_config_file_in_place(path: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let normalized = Config::normalize_config_text(&raw)?;
    if normalized == raw {
        return Ok(false);
    }
    // Verify the normalized document still deserializes cleanly before writing.
    let _ = toml::from_str::<Config>(&normalized)?;
    write_config_atomic(path, &normalized)?;
    Ok(true)
}

fn usage_string() -> String {
    #[cfg(feature = "ctl")]
    return "Usage: yggdrasil [options] [command [key=value ...]]".to_string();
    #[cfg(not(feature = "ctl"))]
    return "Usage: yggdrasil [options]".to_string();
}

fn load_config(path: &str, create_if_missing: bool) -> Result<Config, Box<dyn std::error::Error>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(toml::from_str::<Config>(&text)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create_if_missing => {
            let p = std::path::Path::new(path);
            if let Some(parent) = p.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let text = Config::generate_config_text();
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            match opts.open(p) {
                Ok(mut file) => {
                    file.write_all(text.as_bytes())?;
                    tracing::info!("Configuration file {} not found, generated default config", path);
                    Ok(toml::from_str::<Config>(&text)?)
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    let text = std::fs::read_to_string(path)?;
                    Ok(toml::from_str::<Config>(&text)?)
                }
                Err(err) => Err(err.into()),
            }
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(feature = "ctl")]
fn print_ctl_commands() {
    println!("Commands (control mode):");
    println!("  Local queries:");
    println!("    list, getSelf, getPeers, getTree, getPaths, getSessions, getTUN, getMulticastInterfaces, getPex");
    println!("  Debug:");
    println!("    getDebug  (routing stats: tree size, broken paths, queue depth, etc.)");
    println!("    getDump [seconds=1]  (1s CPU, thread, frame/s & router activity dump)");
    println!("  Peer management & updates:");
    println!("    addPeer uri=<URI>, removePeer uri=<URI>, update");
    println!("  Remote queries:");
    println!("    getNodeInfo key=<hex>, debug_remoteGetSelf key=<hex>");
    println!("    debug_remoteGetPeers key=<hex>, debug_remoteGetTree key=<hex>");
    println!("  Path diagnostics:");
    println!("    getLookup key=<hex>, forceLookup key=<hex>");
}

#[cfg(test)]
mod tests {
    use super::{load_config, normalize_config_file_in_place, requires_restart, RollingLogWriter};
    use yggdrasil::config::Config;

    #[test]
    fn load_config_missing_errors_when_disabled() {
        let dir = std::env::temp_dir().join(format!("ygg_test_{}", rand::random::<u64>()));
        let path = dir.join("missing.toml");
        let err = load_config(path.to_str().unwrap(), false).unwrap_err();
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound);
        assert!(!path.exists());
    }

    #[test]
    fn load_config_generates_default_with_parent_dirs() {
        let dir = std::env::temp_dir().join(format!("ygg_test_{}", rand::random::<u64>()));
        let path = dir.join("nested").join("yggdrasil.toml");

        let cfg1 = load_config(path.to_str().unwrap(), true).unwrap();
        assert!(path.exists());
        assert!(!cfg1.private_key.is_empty());
        assert!(cfg1.firewall.enable);

        // Second call must read the existing file, not overwrite the key.
        let cfg2 = load_config(path.to_str().unwrap(), true).unwrap();
        assert_eq!(cfg1.private_key, cfg2.private_key);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requires_restart_distinguishes_hot_and_cold_changes() {
        let base = Config::generate();

        // Hot-reloadable fields must not trigger a restart.
        let mut hot = base.clone();
        hot.peers.push("tcp://127.0.0.1:1234".to_string());
        hot.listen.push("tcp://[::]:4321".to_string());
        hot.firewall.open_tcp.push(22);
        hot.node_info_privacy = true;
        hot.admin_listen = "tcp://127.0.0.1:9002".to_string();
        assert_eq!(requires_restart(&base, &hot), None);

        // Fundamental fields must trigger a restart.
        let mut key_changed = base.clone();
        key_changed.private_key = "00".repeat(64);
        assert!(requires_restart(&base, &key_changed).is_some());

        let mut mtu_changed = base.clone();
        mtu_changed.if_mtu = 1400;
        assert!(requires_restart(&base, &mtu_changed).is_some());

        let mut gp_changed = base.clone();
        gp_changed.group_password = "secret".to_string();
        assert!(requires_restart(&base, &gp_changed).is_some());
    }

    #[test]
    fn rolling_log_trims_and_recreates_deleted_file() {
        use std::io::Write;
        use tracing_subscriber::fmt::MakeWriter;

        let dir = std::env::temp_dir().join(format!("ygg_log_test_{}", rand::random::<u64>()));
        let path = dir.join("logs").join("yggdrasil.log");
        let writer = RollingLogWriter::new(path.clone(), 1024, 512).unwrap();

        // Exceed 1024 bytes -> trim to the last ~512 bytes aligned to a full line.
        // Between trims the file may grow back up towards the 1024-byte threshold,
        // so only the post-trim bound (512 + one line) plus line alignment holds.
        for i in 0..40 {
            let mut g = writer.make_writer();
            writeln!(g, "line {:02} payload padding 0123456789abcdef", i).unwrap();
        }

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.len() <= 1024,
            "expected log at/below the 1024-byte trim threshold, got {}",
            content.len()
        );
        let first_line = content.lines().next().unwrap();
        assert!(
            first_line.starts_with("line "),
            "first line was cut mid-line: {:?}",
            first_line
        );
        assert!(content.contains("line 39 "));

        // Deleting the file while the writer exists must succeed (not locked)
        // and the next log entry must recreate the file automatically.
        std::fs::remove_file(&path).unwrap();
        assert!(!path.exists());

        {
            let mut g = writer.make_writer();
            writeln!(g, "after delete").unwrap();
        }
        let recreated = std::fs::read_to_string(&path).unwrap();
        assert_eq!(recreated, "after delete\n");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_config_file_adds_missing_sections_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("ygg_norm_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("yggdrasil.toml");

        let initial = "# custom comment\npeers = [\"tcp://127.0.0.1:1234\"]\n";
        std::fs::write(&path, initial).unwrap();

        let p_str = path.to_str().unwrap();
        assert!(normalize_config_file_in_place(p_str).unwrap());
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# custom comment"));
        assert!(updated.contains("tcp://127.0.0.1:1234"));
        assert!(updated.contains("[auto_update]"));
        assert!(updated.contains("[firewall]"));

        // Second run must be a no-op.
        assert!(!normalize_config_file_in_place(p_str).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
