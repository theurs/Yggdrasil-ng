use std::io::Write;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Run a control command against the admin socket.
pub async fn run_ctl(
    endpoint: &str,
    json_output: bool,
    command: &str,
    arguments: serde_json::Map<String, serde_json::Value>,
) -> Result<(), Box<dyn std::error::Error>> {
    if command.eq_ignore_ascii_case("top") {
        let interval = arguments
            .get("interval")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1.0)
            .clamp(0.2, 9.0);
        return run_top(endpoint, Duration::from_secs_f64(interval)).await;
    }

    if command.eq_ignore_ascii_case("log") || command.eq_ignore_ascii_case("logs") {
        let lines = arguments
            .get("lines")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(50);
        let follow = arguments
            .get("follow")
            .and_then(|v| {
                v.as_bool()
                    .or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))
            })
            .unwrap_or(false);
        return run_logs(endpoint, lines, follow).await;
    }

    if command.eq_ignore_ascii_case("start") {
        return run_start();
    }

    if command.eq_ignore_ascii_case("stop") {
        return run_stop();
    }

    if command.eq_ignore_ascii_case("restart") {
        return run_restart();
    }

    if command.eq_ignore_ascii_case("update") && !json_output {
        println!("Checking for updates...");
    }

    let request = serde_json::json!({
        "request": command,
        "arguments": arguments,
        "keepalive": false,
    });

    let addr = endpoint.strip_prefix("tcp://").unwrap_or(endpoint);

    let stream = TcpStream::connect(addr).await.map_err(|e| {
        format!("Failed to connect to admin socket at {}: {}", endpoint, e)
    })?;

    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // Send request
    let req_json = serde_json::to_string(&request)?;
    writer.write_all(req_json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    // Read response
    let mut line = String::new();
    reader.read_line(&mut line).await?;

    if line.trim().is_empty() {
        eprintln!("Empty response from admin socket");
        std::process::exit(1);
    }

    let resp: serde_json::Value = serde_json::from_str(line.trim())?;

    let is_dumplogs = command.eq_ignore_ascii_case("dumplogs");
    let out_file = arguments
        .get("file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    if json_output {
        let text = serde_json::to_string_pretty(&resp)?;
        if is_dumplogs {
            if let Some(path) = out_file {
                write_text_file(path, &text)?;
                println!("Diagnostic dump saved to {} ({} bytes).", path, text.len());
                return Ok(());
            }
        }
        println!("{}", text);
        return Ok(());
    }

    // Check status
    let status = resp
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    if status != "success" {
        let error = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        eprintln!("Error: {}", error);
        std::process::exit(1);
    }

    let response = &resp["response"];

    // Pretty-print based on command
    match command.to_lowercase().as_str() {
        "list" => {
            if let Some(list) = response.get("list").and_then(|v| v.as_array()) {
                println!("Available commands:");
                for cmd in list {
                    if let Some(s) = cmd.as_str() {
                        println!("  {}", s);
                    }
                }
            }
        }

        "getself" => {
            print_kv(response, &[
                ("Build name", "build_name"),
                ("Build version", "build_version"),
                ("Public key", "key"),
                ("IPv6 address", "address"),
                ("IPv6 subnet", "subnet"),
                ("Coordinates", "coordinates"),
                ("Routing entries", "routing_entries"),
            ]);
        }

        "getpeers" => {
            if let Some(peers) = response.get("peers").and_then(|v| v.as_array()) {
                if peers.is_empty() {
                    println!("No peers connected.");
                } else {
                    let header = vec![
                        "URI", "State", "Dir", "IP Address", "Latency", "Cost",
                        "Uptime", "RX", "TX", "RX Rate", "TX Rate", "Pr", "Last Error",
                    ];
                    let rows: Vec<Vec<String>> = peers.iter().map(|peer| {
                        let uri = json_str(peer, "uri");
                        let up = peer.get("up").and_then(|v| v.as_bool()).unwrap_or(false);
                        let state = if up { "Up" } else { "Down" }.into();
                        let inbound = peer.get("inbound").and_then(|v| v.as_bool()).unwrap_or(false);
                        let dir: String = if inbound { "In" } else { "Out" }.into();
                        let address = json_str(peer, "address");
                        let latency = peer.get("latency")
                            .and_then(|v| v.as_f64())
                            .map(|ms| if ms > 0.0 { format!("{:.1}ms", ms) } else { "-".into() })
                            .unwrap_or_else(|| "-".into());
                        let cost = peer.get("cost")
                            .and_then(|v| v.as_u64())
                            .map(|c| if c > 0 { c.to_string() } else { "-".into() })
                            .unwrap_or_else(|| "-".into());
                        let uptime = peer.get("uptime")
                            .and_then(|v| v.as_f64())
                            .map(format_uptime)
                            .unwrap_or_else(|| "-".into());
                        let rx_bytes = peer.get("bytes_recvd")
                            .and_then(|v| v.as_u64())
                            .map(format_bytes)
                            .unwrap_or_else(|| "-".into());
                        let tx_bytes = peer.get("bytes_sent")
                            .and_then(|v| v.as_u64())
                            .map(format_bytes)
                            .unwrap_or_else(|| "-".into());
                        let rx_rate = peer.get("rx_rate")
                            .and_then(|v| v.as_u64())
                            .map(|r| if r > 0 { format!("{}/s", format_bytes(r)) } else { "-".into() })
                            .unwrap_or_else(|| "-".into());
                        let tx_rate = peer.get("tx_rate")
                            .and_then(|v| v.as_u64())
                            .map(|r| if r > 0 { format!("{}/s", format_bytes(r)) } else { "-".into() })
                            .unwrap_or_else(|| "-".into());
                        let priority = peer.get("priority")
                            .and_then(|v| v.as_u64())
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".into());
                        let last_error = json_str(peer, "last_error");
                        let last_error = if last_error.is_empty() { "-".into() } else { last_error };
                        vec![uri, state, dir, address, latency, cost, uptime,
                             rx_bytes, tx_bytes, rx_rate, tx_rate, priority, last_error]
                    }).collect();
                    // URI is the flexible column: it gets truncated to fit the terminal
                    print_table_flex(&header, &rows, 0);
                }
            }
        }

        "gettree" => {
            if let Some(tree) = response.get("tree").and_then(|v| v.as_array()) {
                if tree.is_empty() {
                    println!("No tree entries.");
                } else {
                    let header = vec!["Public Key", "IP Address", "Parent", "Sequence"];
                    let rows: Vec<Vec<String>> = tree.iter().map(|entry| {
                        vec![
                            json_str(entry, "key"),
                            json_str(entry, "address"),
                            json_str(entry, "parent"),
                            json_u64(entry, "sequence"),
                        ]
                    }).collect();
                    print_table(&header, &rows);
                }
            }
        }

        "getpaths" => {
            if let Some(paths) = response.get("paths").and_then(|v| v.as_array()) {
                if paths.is_empty() {
                    println!("No cached paths.");
                } else {
                    let header = vec!["Public Key", "IP Address", "Path", "Sequence"];
                    let rows: Vec<Vec<String>> = paths.iter().map(|entry| {
                        let path = entry.get("path")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_u64())
                                    .map(|n| n.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .unwrap_or_else(|| "-".into());
                        vec![
                            json_str(entry, "key"),
                            json_str(entry, "address"),
                            path,
                            json_u64(entry, "sequence"),
                        ]
                    }).collect();
                    print_table(&header, &rows);
                }
            }
        }

        "getsessions" => {
            if let Some(sessions) = response.get("sessions").and_then(|v| v.as_array()) {
                if sessions.is_empty() {
                    println!("No active sessions.");
                } else {
                    let header = vec!["Public Key", "IP Address", "Via", "Uptime", "RX", "TX"];
                    print_table(&header, &session_rows(sessions));
                }
            }
        }

        "gettun" => {
            print_kv(response, &[
                ("TUN enabled", "enabled"),
                ("Interface name", "name"),
                ("Interface MTU", "mtu"),
            ]);
        }

        "update" => {
            if let Some(msg) = response.get("message").and_then(|v| v.as_str()) {
                println!("{}", msg);
            } else {
                println!("{}", serde_json::to_string_pretty(response)?);
            }
        }

        "dumplogs" => {
            let report = format_dumplogs(response);
            if let Some(path) = out_file {
                write_text_file(path, &report)?;
                println!("Diagnostic dump saved to {} ({} bytes).", path, report.len());
            } else {
                print!("{}", report);
            }
        }

        "getdebug" => {
            print_kv(response, &[
                ("Tree nodes known",      "tree_node_count"),
                ("Routing peers",         "routing_peer_count"),
                ("Tree root key",         "tree_root"),
                ("Our coordinates",       "our_coords"),
                ("Path cache total",      "path_cache_count"),
                ("Broken paths",          "broken_path_count"),
                ("Pending lookups",       "pending_lookup_count"),
                ("Pending sig requests",  "pending_sig_requests"),
                ("RX queue bytes",        "delivery_queue_bytes"),
            ]);

            if let Some(down) = response.get("peers_down").and_then(|v| v.as_array()) {
                if !down.is_empty() {
                    println!("\n  Down peers:");
                    for p in down {
                        let uri = json_str(p, "uri");
                        let err = json_str(p, "last_error");
                        println!("    {} ({})", uri, err);
                    }
                }
            }

            if let Some(lats) = response.get("peer_latencies").and_then(|v| v.as_array()) {
                if !lats.is_empty() {
                    println!("\n  Peer latencies:");
                    let header = vec!["Key", "IP Address", "Latency"];
                    let rows: Vec<Vec<String>> = lats.iter().map(|p| {
                        let ms = p.get("latency_ms").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let lat = if ms > 0.0 { format!("{:.1} ms", ms) } else { "n/a".into() };
                        vec![json_str(p, "key"), json_str(p, "address"), lat]
                    }).collect();
                    print_table(&header, &rows);
                }
            }

            if let Some(sessions) = response.get("sessions").and_then(|v| v.as_array()) {
                if !sessions.is_empty() {
                    println!("\n  Active sessions:");
                    let header = vec!["Key", "IP Address", "Via", "Uptime", "RX", "TX"];
                    print_table(&header, &session_rows(sessions));
                } else {
                    println!("\n  No active sessions.");
                }
            }
        }

        _ => {
            println!("{}", serde_json::to_string_pretty(response)?);
        }
    }

    Ok(())
}

fn format_session_via(s: &serde_json::Value) -> String {
    let Some(relay) = s.get("relay").and_then(|v| v.as_str()).filter(|r| !r.is_empty()) else {
        return "-".to_string();
    };
    let short = if relay.len() > 8 { &relay[..8] } else { relay };
    let probes = s.get("relay_probes").and_then(|v| v.as_str());
    let rtt = s.get("relay_rtt_ms").and_then(|v| v.as_f64());
    match (probes, rtt) {
        (Some(p), Some(ms)) => format!("{} ({}, {:.0}ms)", short, p, ms),
        (None, Some(ms)) => format!("{} ({:.0}ms)", short, ms),
        (Some(p), None) => format!("{} ({})", short, p),
        (None, None) => short.to_string(),
    }
}

fn session_rows(sessions: &[serde_json::Value]) -> Vec<Vec<String>> {
    sessions.iter().map(|s| {
        let via = format_session_via(s);
        let uptime = s.get("uptime").and_then(|v| v.as_f64())
            .map(format_uptime).unwrap_or_else(|| "-".into());
        let rx = s.get("bytes_recvd").and_then(|v| v.as_u64())
            .map(format_bytes).unwrap_or_else(|| "-".into());
        let tx = s.get("bytes_sent").and_then(|v| v.as_u64())
            .map(format_bytes).unwrap_or_else(|| "-".into());
        vec![json_str(s, "key"), json_str(s, "address"), via, uptime, rx, tx]
    }).collect()
}

/// Smallest width the flexible column may be shrunk to.
const MIN_FLEX_WIDTH: usize = 20;

/// Print rows as space-aligned columns with no borders or padding.
fn print_table(header: &[&str], rows: &[Vec<String>]) {
    print_table_inner(header, rows, None);
}

/// Like [`print_table`], but if the table is wider than the terminal, column
/// `flex_col` is narrowed (its cells truncated with an ellipsis) until the
/// table fits, down to [`MIN_FLEX_WIDTH`].
fn print_table_flex(header: &[&str], rows: &[Vec<String>], flex_col: usize) {
    print_table_inner(header, rows, Some(flex_col));
}

fn print_table_inner(header: &[&str], rows: &[Vec<String>], flex_col: Option<usize>) {
    for line in format_table(header, rows, flex_col, terminal_width()) {
        println!("{}", line);
    }
}

fn format_table(
    header: &[&str],
    rows: &[Vec<String>],
    flex_col: Option<usize>,
    term_width: Option<usize>,
) -> Vec<String> {
    let cols = header.len();
    // Compute max width per column
    let mut widths = vec![0usize; cols];
    for (i, h) in header.iter().enumerate() {
        widths[i] = h.chars().count();
    }
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < cols {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    // Narrow the flexible column if the table overflows the terminal
    let flex_col = flex_col.filter(|&i| i < cols);
    if let (Some(flex), Some(term)) = (flex_col, term_width) {
        let total: usize = widths.iter().sum::<usize>() + 2 * cols.saturating_sub(1);
        if total > term {
            let shrunk = widths[flex].saturating_sub(total - term).max(MIN_FLEX_WIDTH);
            widths[flex] = shrunk.min(widths[flex]);
        }
    }

    let render = |cells: &mut dyn Iterator<Item = &str>| -> String {
        let mut line = String::new();
        for (i, cell) in cells.enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            let cell = fit_cell(cell, widths[i], flex_col == Some(i));
            if i < cols - 1 {
                line.push_str(&format!("{:<width$}", cell, width = widths[i]));
            } else {
                line.push_str(&cell); // last column: no trailing spaces
            }
        }
        line
    };

    let mut out = vec![render(&mut header.iter().copied())];
    for row in rows {
        out.push(render(&mut row.iter().map(|s| s.as_str())));
    }
    out
}

/// Cut `s` down to `width` characters, marking the cut with an ellipsis.
/// Returns it unchanged when `truncate` is false or it already fits.
fn fit_cell(s: &str, width: usize, truncate: bool) -> String {
    if !truncate || width == 0 || s.chars().count() <= width {
        return s.to_string();
    }
    let mut out: String = s.chars().take(width - 1).collect();
    out.push('…');
    out
}

/// Restores Windows console mode on exit after enabling VT escape processing.
#[cfg(windows)]
struct VtGuard {
    handle: windows::Win32::Foundation::HANDLE,
    orig_mode: windows::Win32::System::Console::CONSOLE_MODE,
}

#[cfg(windows)]
impl VtGuard {
    fn enable() -> Option<Self> {
        use windows::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let handle = GetStdHandle(STD_OUTPUT_HANDLE).ok()?;
            if handle.is_invalid() {
                return None;
            }
            let mut mode = CONSOLE_MODE(0);
            GetConsoleMode(handle, &mut mode).ok()?;
            if mode.0 & ENABLE_VIRTUAL_TERMINAL_PROCESSING.0 != 0 {
                return None;
            }
            SetConsoleMode(
                handle,
                CONSOLE_MODE(mode.0 | ENABLE_VIRTUAL_TERMINAL_PROCESSING.0),
            )
            .ok()?;
            Some(Self {
                handle,
                orig_mode: mode,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for VtGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Console::SetConsoleMode;
        unsafe {
            let _ = SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

/// Live-refreshing compact peer monitor (`yggdrasil top [interval=S]`).
async fn run_top(endpoint: &str, interval: Duration) -> Result<(), Box<dyn std::error::Error>> {
    let addr = endpoint.strip_prefix("tcp://").unwrap_or(endpoint);
    let stream = TcpStream::connect(addr).await.map_err(|e| {
        format!("Failed to connect to admin socket at {}: {}", endpoint, e)
    })?;

    #[cfg(windows)]
    let _vt_guard = VtGuard::enable();

    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let req_line = format!(
        "{}\n",
        serde_json::to_string(&serde_json::json!({
            "request": "getPeers",
            "arguments": {},
            "keepalive": true,
        }))?
    );

    let (_key_guard, mut exit_rx) = spawn_exit_key_watcher();

    let header = ["URI", "State", "Ping", "RX", "TX", "RX Rate", "TX Rate"];
    let mut line = String::new();
    let mut stdout = std::io::stdout().lock();
    write!(stdout, "\x1b[2J\x1b[H")?;
    stdout.flush()?;

    loop {
        writer.write_all(req_line.as_bytes()).await?;
        writer.flush().await?;

        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let resp: serde_json::Value = serde_json::from_str(line.trim())?;
        if resp.get("status").and_then(|v| v.as_str()) != Some("success") {
            let err = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(format!("admin error: {}", err).into());
        }

        let peers = resp["response"]
            .get("peers")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let rows: Vec<Vec<String>> = peers
            .iter()
            .map(|peer| {
                let uri = strip_key_param(&json_str(peer, "uri"));
                let up = peer.get("up").and_then(|v| v.as_bool()).unwrap_or(false);
                let state = if up { "Up" } else { "Down" }.into();
                let ping = peer
                    .get("latency")
                    .and_then(|v| v.as_f64())
                    .map(|ms| {
                        if ms > 0.0 {
                            format!("{:.1}ms", ms)
                        } else {
                            "-".into()
                        }
                    })
                    .unwrap_or_else(|| "-".into());
                let rx = peer
                    .get("bytes_recvd")
                    .and_then(|v| v.as_u64())
                    .map(format_bytes)
                    .unwrap_or_else(|| "-".into());
                let tx = peer
                    .get("bytes_sent")
                    .and_then(|v| v.as_u64())
                    .map(format_bytes)
                    .unwrap_or_else(|| "-".into());
                let rx_rate = peer
                    .get("rx_rate")
                    .and_then(|v| v.as_u64())
                    .map(|r| {
                        if r > 0 {
                            format!("{}/s", format_bytes(r))
                        } else {
                            "-".into()
                        }
                    })
                    .unwrap_or_else(|| "-".into());
                let tx_rate = peer
                    .get("tx_rate")
                    .and_then(|v| v.as_u64())
                    .map(|r| {
                        if r > 0 {
                            format!("{}/s", format_bytes(r))
                        } else {
                            "-".into()
                        }
                    })
                    .unwrap_or_else(|| "-".into());
                vec![uri, state, ping, rx, tx, rx_rate, tx_rate]
            })
            .collect();

        let (term_w, term_h) = terminal_dims();
        let mut lines = format_table(&header, &rows, Some(0), term_w);
        if let Some(h) = term_h {
            lines.truncate(h.saturating_sub(1).max(1));
        }

        // Home cursor, clear each line tail, then clear remaining screen to avoid flicker.
        write!(stdout, "\x1b[H")?;
        for l in &lines {
            let fitted = match term_w {
                Some(w) => fit_line(l, w),
                None => l.clone(),
            };
            writeln!(stdout, "{}\x1b[K", fitted)?;
        }
        write!(stdout, "\x1b[J")?;
        stdout.flush()?;

        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = wait_exit_key(&mut exit_rx) => break,
            _ = tokio::time::sleep(interval) => {}
        }
    }

    Ok(())
}

async fn wait_exit_key(rx: &mut Option<tokio::sync::oneshot::Receiver<()>>) {
    match rx.as_mut() {
        Some(r) => {
            if r.await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
struct KeyGuard {
    fd: libc::c_int,
    orig: libc::termios,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for KeyGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

#[cfg(unix)]
fn spawn_exit_key_watcher() -> (Option<KeyGuard>, Option<tokio::sync::oneshot::Receiver<()>>) {
    let fd = libc::STDIN_FILENO;
    if unsafe { libc::isatty(fd) } != 1 {
        return (None, None);
    }
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return (None, None);
    }
    let mut raw = orig;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO); // Keep ISIG so Ctrl+C works.
    raw.c_cc[libc::VMIN] = 0;
    raw.c_cc[libc::VTIME] = 1; // 100ms read timeout for clean stop on Drop.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
        return (None, None);
    }

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let mut buf = [0u8; 8];
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                let slice = &buf[..n as usize];
                if (slice.len() == 1 && slice[0] == 0x1b)
                    || slice.iter().any(|&b| b == b'q' || b == b'Q')
                {
                    let _ = tx.send(());
                    break;
                }
            } else if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
    });

    (
        Some(KeyGuard {
            fd,
            orig,
            stop,
            thread: Some(thread),
        }),
        Some(rx),
    )
}

#[cfg(windows)]
struct KeyGuard {
    handle: windows::Win32::Foundation::HANDLE,
    orig_mode: windows::Win32::System::Console::CONSOLE_MODE,
}

#[cfg(windows)]
impl Drop for KeyGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Console::SetConsoleMode;
        unsafe {
            let _ = SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

#[cfg(windows)]
fn spawn_exit_key_watcher() -> (Option<KeyGuard>, Option<tokio::sync::oneshot::Receiver<()>>) {
    use std::io::Read;
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
        ENABLE_LINE_INPUT, STD_INPUT_HANDLE,
    };

    let (handle, orig_mode) = unsafe {
        let Ok(handle) = GetStdHandle(STD_INPUT_HANDLE) else {
            return (None, None);
        };
        if handle.is_invalid() {
            return (None, None);
        }
        let mut mode = CONSOLE_MODE(0);
        if GetConsoleMode(handle, &mut mode).is_err() {
            return (None, None);
        }
        let new_mode = CONSOLE_MODE(mode.0 & !(ENABLE_LINE_INPUT.0 | ENABLE_ECHO_INPUT.0));
        if SetConsoleMode(handle, new_mode).is_err() {
            return (None, None);
        }
        (handle, mode)
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 8];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let slice = &buf[..n];
                    if (slice.len() == 1 && slice[0] == 0x1b)
                        || slice.iter().any(|&b| b == b'q' || b == b'Q')
                    {
                        let _ = tx.send(());
                        break;
                    }
                }
            }
        }
    });

    (Some(KeyGuard { handle, orig_mode }), Some(rx))
}

#[cfg(not(any(unix, windows)))]
struct KeyGuard;

#[cfg(not(any(unix, windows)))]
fn spawn_exit_key_watcher() -> (Option<KeyGuard>, Option<tokio::sync::oneshot::Receiver<()>>) {
    (None, None)
}

/// Remove the `key=...` query parameter from a peer URI, keeping any other params.
fn strip_key_param(uri: &str) -> String {
    let Some((base, query)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty() && !p.starts_with("key="))
        .collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{}?{}", base, kept.join("&"))
    }
}

/// Hard-cap a rendered line to `width` characters so narrow terminals never wrap.
fn fit_line(s: &str, width: usize) -> String {
    if width == 0 || s.chars().count() <= width {
        return s.to_string();
    }
    let mut out: String = s.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Terminal dimensions `(width, height)`, or `(None, None)` when not a TTY.
fn terminal_dims() -> (Option<usize>, Option<usize>) {
    match terminal_size::terminal_size() {
        Some((terminal_size::Width(w), terminal_size::Height(h))) => {
            (Some(w as usize), Some(h as usize))
        }
        None => (None, None),
    }
}

/// Terminal width in columns, or `None` when stdout isn't a terminal
/// (redirected to a file or a pipe — leave the output untruncated there).
fn terminal_width() -> Option<usize> {
    terminal_dims().0
}

async fn run_logs(
    endpoint: &str,
    lines: usize,
    follow: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = endpoint.strip_prefix("tcp://").unwrap_or(endpoint);
    let stream = TcpStream::connect(addr).await.map_err(|e| {
        format!("Failed to connect to admin socket at {}: {}", endpoint, e)
    })?;

    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let req_json = serde_json::to_string(&serde_json::json!({
        "request": "getLogs",
        "arguments": {
            "lines": lines,
            "follow": follow,
        },
        "keepalive": false,
    }))?;
    writer.write_all(req_json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    let mut buf = String::new();
    if reader.read_line(&mut buf).await? == 0 {
        eprintln!("Empty response from admin socket");
        std::process::exit(1);
    }

    let resp: serde_json::Value = serde_json::from_str(buf.trim())?;
    if resp.get("status").and_then(|v| v.as_str()) != Some("success") {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        eprintln!("Error: {}", err);
        std::process::exit(1);
    }

    if let Some(arr) = resp["response"].get("lines").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                println!("{}", s);
            }
        }
    }

    if !follow {
        return Ok(());
    }

    let (_key_guard, mut exit_rx) = spawn_exit_key_watcher();

    loop {
        buf.clear();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = wait_exit_key(&mut exit_rx) => break,
            res = reader.read_line(&mut buf) => {
                match res {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(buf.trim()) {
                            if let Some(s) = val.get("line").and_then(|v| v.as_str()) {
                                println!("{}", s);
                            }
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn run_linux_service_action(action: &str, past: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    if let Ok(status) = Command::new("systemctl")
        .args([action, "yggdrasil"])
        .status()
    {
        if status.success() {
            println!("Service yggdrasil {}.", past);
            return Ok(());
        }
        return Err(format!("systemctl {} yggdrasil failed ({})", action, status).into());
    }

    let init_script = std::path::Path::new("/etc/init.d/yggdrasil");
    if init_script.exists() {
        let status = Command::new(init_script).arg(action).status()?;
        if status.success() {
            println!("Service yggdrasil {}.", past);
            return Ok(());
        }
        return Err(format!("{} {} failed ({})", init_script.display(), action, status).into());
    }

    Err("No supported service manager found (tried systemctl and /etc/init.d/yggdrasil)".into())
}

#[cfg(target_os = "linux")]
fn run_start() -> Result<(), Box<dyn std::error::Error>> {
    run_linux_service_action("start", "started")
}

#[cfg(target_os = "linux")]
fn run_stop() -> Result<(), Box<dyn std::error::Error>> {
    run_linux_service_action("stop", "stopped")
}

#[cfg(target_os = "linux")]
fn run_restart() -> Result<(), Box<dyn std::error::Error>> {
    run_linux_service_action("restart", "restarted")
}

#[cfg(windows)]
fn stop_windows_service(service: &str) -> Result<bool, Box<dyn std::error::Error>> {
    use std::process::Command;

    let stop_out = Command::new("sc").args(["stop", service]).output()?;
    if !stop_out.status.success() {
        let stdout = String::from_utf8_lossy(&stop_out.stdout);
        let stderr = String::from_utf8_lossy(&stop_out.stderr);
        let combined = format!("{} {}", stdout, stderr);
        // Ignore "service has not been started" (1062) so stop/restart succeed cleanly.
        if combined.contains("1062") {
            return Ok(false);
        }
        return Err(format!("sc stop {} failed: {}", service, combined.trim()).into());
    }

    // `sc stop` is asynchronous: wait until STOPPED (up to ~10s).
    for _ in 0..40 {
        let query = Command::new("sc").args(["query", service]).output()?;
        let out = String::from_utf8_lossy(&query.stdout);
        if out.contains("STOPPED") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(true)
}

#[cfg(windows)]
fn run_start() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let service = "yggdrasil-ng";
    let start_out = Command::new("sc").args(["start", service]).output()?;
    if !start_out.status.success() {
        let stdout = String::from_utf8_lossy(&start_out.stdout);
        let stderr = String::from_utf8_lossy(&start_out.stderr);
        let combined = format!("{} {}", stdout, stderr);
        // Ignore "an instance of the service is already running" (1056).
        if combined.contains("1056") {
            println!("Service {} is already running.", service);
            return Ok(());
        }
        return Err(format!("sc start {} failed: {}", service, combined.trim()).into());
    }
    println!("Service {} started.", service);
    Ok(())
}

#[cfg(windows)]
fn run_stop() -> Result<(), Box<dyn std::error::Error>> {
    let service = "yggdrasil-ng";
    if stop_windows_service(service)? {
        println!("Service {} stopped.", service);
    } else {
        println!("Service {} is already stopped.", service);
    }
    Ok(())
}

#[cfg(windows)]
fn run_restart() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let service = "yggdrasil-ng";
    stop_windows_service(service)?;

    let start_out = Command::new("sc").args(["start", service]).output()?;
    if !start_out.status.success() {
        let stdout = String::from_utf8_lossy(&start_out.stdout);
        let stderr = String::from_utf8_lossy(&start_out.stderr);
        return Err(format!(
            "sc start {} failed: {} {}",
            service,
            stdout.trim(),
            stderr.trim()
        )
        .into());
    }
    println!("Service {} restarted.", service);
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_start() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let target = "system/io.github.yggdrasil-ng";
    let plist = "/Library/LaunchDaemons/io.github.yggdrasil-ng.plist";

    if let Ok(status) = Command::new("launchctl")
        .args(["kickstart", target])
        .status()
    {
        if status.success() {
            println!("Service io.github.yggdrasil-ng started.");
            return Ok(());
        }
    }

    let status = Command::new("launchctl")
        .args(["bootstrap", "system", plist])
        .status()?;
    if status.success() {
        println!("Service io.github.yggdrasil-ng started.");
        return Ok(());
    }
    Err(format!("launchctl failed to start {} ({})", target, status).into())
}

#[cfg(target_os = "macos")]
fn run_stop() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let target = "system/io.github.yggdrasil-ng";
    let plist = "/Library/LaunchDaemons/io.github.yggdrasil-ng.plist";

    if let Ok(status) = Command::new("launchctl")
        .args(["bootout", target])
        .status()
    {
        if status.success() {
            println!("Service io.github.yggdrasil-ng stopped.");
            return Ok(());
        }
    }

    let status = Command::new("launchctl")
        .args(["unload", plist])
        .status()?;
    if status.success() {
        println!("Service io.github.yggdrasil-ng stopped.");
        return Ok(());
    }
    Err(format!("launchctl failed to stop {} ({})", target, status).into())
}

#[cfg(target_os = "macos")]
fn run_restart() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let target = "system/io.github.yggdrasil-ng";
    let plist = "/Library/LaunchDaemons/io.github.yggdrasil-ng.plist";

    if let Ok(status) = Command::new("launchctl")
        .args(["kickstart", "-k", target])
        .status()
    {
        if status.success() {
            println!("Service io.github.yggdrasil-ng restarted.");
            return Ok(());
        }
    }

    let _ = Command::new("launchctl").args(["bootout", target]).status();
    let status = Command::new("launchctl")
        .args(["bootstrap", "system", plist])
        .status()?;
    if status.success() {
        println!("Service io.github.yggdrasil-ng restarted.");
        return Ok(());
    }
    Err(format!("launchctl failed to restart {} ({})", target, status).into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_start() -> Result<(), Box<dyn std::error::Error>> {
    Err(
        "`yggdrasil start` is supported on Linux (systemd/init.d), macOS (launchd), and Windows (SCM service)"
            .into(),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_stop() -> Result<(), Box<dyn std::error::Error>> {
    Err(
        "`yggdrasil stop` is supported on Linux (systemd/init.d), macOS (launchd), and Windows (SCM service)"
            .into(),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_restart() -> Result<(), Box<dyn std::error::Error>> {
    Err(
        "`yggdrasil restart` is supported on Linux (systemd/init.d), macOS (launchd), and Windows (SCM service)"
            .into(),
    )
}

fn json_str(obj: &serde_json::Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("-")
        .to_string()
}

fn json_u64(obj: &serde_json::Value, key: &str) -> String {
    obj.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".into())
}

fn write_text_file(path: &str, content: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, content.as_bytes())?;
    Ok(())
}

fn format_dumplogs(r: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let s = &r["self"];
    let t = &r["tun"];
    let c = &r["config"];
    let d = &r["debug"];

    let _ = writeln!(
        out,
        "=== Yggdrasil-ng Diagnostic Dump (v{}, {}/{}, ts={}) ===",
        json_str(r, "version"),
        json_str(r, "os"),
        json_str(r, "arch"),
        json_u64(r, "timestamp_unix"),
    );
    let _ = writeln!(out, "Address:   {}", json_str(s, "address"));
    let _ = writeln!(out, "Subnet:    {}", json_str(s, "subnet"));
    let _ = writeln!(out, "Key:       {}", json_str(s, "key"));
    let _ = writeln!(
        out,
        "Coords:    {}  (routing_entries={})",
        s.get("coordinates").map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        json_u64(s, "routing_entries"),
    );
    let tun_enabled = t.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let _ = writeln!(
        out,
        "TUN:       {}",
        if tun_enabled {
            format!("{} (MTU {})", json_str(t, "name"), json_u64(t, "mtu"))
        } else {
            "disabled".into()
        }
    );
    let _ = writeln!(
        out,
        "Config:    if_name={} if_mtu={} auto_peers={} (count={}) adv_pex={} jumper={} fw={} privacy={} auto_update={}",
        json_str(c, "if_name"),
        json_u64(c, "if_mtu"),
        c.get("auto_peers").and_then(|v| v.as_bool()).unwrap_or(false),
        json_u64(c, "auto_peers_count"),
        c.get("advertise_public_peer").and_then(|v| v.as_bool()).unwrap_or(false),
        c.get("jumper").and_then(|v| v.as_bool()).unwrap_or(false),
        c.get("firewall_enable").and_then(|v| v.as_bool()).unwrap_or(false),
        c.get("node_info_privacy").and_then(|v| v.as_bool()).unwrap_or(false),
        json_str(c, "auto_update"),
    );
    let _ = writeln!(
        out,
        "Debug:     tree_nodes={} routing_peers={} paths={} broken={} unresponded={} rx_q={}B root={}",
        json_u64(d, "tree_node_count"),
        json_u64(d, "routing_peer_count"),
        json_u64(d, "path_cache_count"),
        json_u64(d, "broken_path_count"),
        json_u64(d, "unresponded_peers"),
        json_u64(d, "delivery_queue_bytes"),
        json_str(d, "tree_root"),
    );

    if let Some(lookups) = d.get("pending_lookups").and_then(|v| v.as_array()) {
        if !lookups.is_empty() {
            let _ = writeln!(out, "Pending lookups ({}):", lookups.len());
            for lk in lookups {
                let _ = writeln!(
                    out,
                    "  dest={} age={:.1}s sent={} mcast={}",
                    json_str(lk, "dest"),
                    lk.get("age_secs").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    lk.get("sent").and_then(|v| v.as_bool()).unwrap_or(false),
                    json_u64(lk, "multicast_count"),
                );
            }
        }
    }

    let peers = r.get("peers").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or(&[]);
    let _ = writeln!(out, "\n=== Peers ({}) ===", peers.len());
    if peers.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        let header = ["URI", "State", "Dir", "IP", "Ping", "Cost", "Uptime", "RX", "TX", "Rate(R/T)", "Error"];
        let rows: Vec<Vec<String>> = peers
            .iter()
            .map(|p| {
                let up = p.get("up").and_then(|v| v.as_bool()).unwrap_or(false);
                let inbound = p.get("inbound").and_then(|v| v.as_bool()).unwrap_or(false);
                let lat = p
                    .get("latency")
                    .and_then(|v| v.as_f64())
                    .map(|ms| if ms > 0.0 { format!("{:.1}ms", ms) } else { "-".into() })
                    .unwrap_or_else(|| "-".into());
                let cost = p
                    .get("cost")
                    .and_then(|v| v.as_u64())
                    .map(|c| if c > 0 { c.to_string() } else { "-".into() })
                    .unwrap_or_else(|| "-".into());
                let rx_r = p.get("rx_rate").and_then(|v| v.as_u64()).unwrap_or(0);
                let tx_r = p.get("tx_rate").and_then(|v| v.as_u64()).unwrap_or(0);
                let rate = if rx_r > 0 || tx_r > 0 {
                    format!("{}/{}", format_bytes(rx_r), format_bytes(tx_r))
                } else {
                    "-".into()
                };
                let err = json_str(p, "last_error");
                vec![
                    json_str(p, "uri"),
                    if up { "Up" } else { "Down" }.into(),
                    if inbound { "In" } else { "Out" }.into(),
                    json_str(p, "address"),
                    lat,
                    cost,
                    if up {
                        p.get("uptime").and_then(|v| v.as_f64()).map(format_uptime).unwrap_or_else(|| "-".into())
                    } else {
                        "-".into()
                    },
                    format_bytes(p.get("bytes_recvd").and_then(|v| v.as_u64()).unwrap_or(0)),
                    format_bytes(p.get("bytes_sent").and_then(|v| v.as_u64()).unwrap_or(0)),
                    rate,
                    if err.is_empty() { "-".into() } else { err },
                ]
            })
            .collect();
        for line in format_table(&header, &rows, None, None) {
            let _ = writeln!(out, "{}", line);
        }
    }

    let sessions = r.get("sessions").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or(&[]);
    let _ = writeln!(out, "\n=== Sessions ({}) ===", sessions.len());
    if sessions.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        let header = ["Key", "IP Address", "Via", "Uptime", "RX", "TX"];
        for line in format_table(&header, &session_rows(sessions), None, None) {
            let _ = writeln!(out, "{}", line);
        }
    }

    let logs = r.get("logs").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or(&[]);
    let dropped = r.get("logs_dropped").and_then(|v| v.as_u64()).unwrap_or(0);
    if dropped > 0 {
        let _ = writeln!(
            out,
            "\n=== Logs since restart ({} lines, {} older dropped) ===",
            logs.len(),
            dropped
        );
    } else {
        let _ = writeln!(out, "\n=== Logs since restart ({} lines) ===", logs.len());
    }
    for line in logs {
        if let Some(s) = line.as_str() {
            let _ = writeln!(out, "{}", s);
        }
    }
    out
}

fn print_kv(obj: &serde_json::Value, fields: &[(&str, &str)]) {
    let max_label = fields.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    for (label, key) in fields {
        if let Some(val) = obj.get(key) {
            let val_str = match val {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => "n/a".to_string(),
                other => other.to_string(),
            };
            println!("  {:width$}  {}", format!("{}:", label), val_str, width = max_label + 1);
        }
    }
}

/// Format bytes as human-readable string (KB, MB, GB, etc.)
fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut size = bytes as f64;
    let mut unit_idx = 0;
    while size >= 1024.0 && unit_idx < UNITS.len() - 1 {
        size /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.2} {}", size, UNITS[unit_idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Vec<&'static str>, Vec<Vec<String>>) {
        let header = vec!["URI", "State", "Latency"];
        let rows = vec![
            vec!["tls://[201:23b0:9e11:2a7c:4d5f::1]:7743".into(), "Up".into(), "21.0ms".into()],
            vec!["tcp://192.168.44.125:7743".into(), "Up".into(), "1.1ms".into()],
        ];
        (header, rows)
    }

    /// Every line of a fitted table has the same width, and it's within the terminal.
    fn assert_fits(lines: &[String], term: usize) {
        for line in lines {
            assert!(line.chars().count() <= term, "line over {} cols: {:?}", term, line);
        }
    }

    #[test]
    fn table_untruncated_when_it_fits() {
        let (header, rows) = sample();
        let lines = format_table(&header, &rows, Some(0), Some(200));
        assert!(lines[1].starts_with("tls://[201:23b0:9e11:2a7c:4d5f::1]:7743"));
        assert!(!lines.iter().any(|l| l.contains('…')));
    }

    #[test]
    fn table_untruncated_when_not_a_terminal() {
        let (header, rows) = sample();
        let lines = format_table(&header, &rows, Some(0), None);
        assert!(lines[1].starts_with("tls://[201:23b0:9e11:2a7c:4d5f::1]:7743"));
    }

    #[test]
    fn flex_column_shrinks_to_terminal_width() {
        let (header, rows) = sample();
        let term = 45;
        let lines = format_table(&header, &rows, Some(0), Some(term));
        assert_fits(&lines, term);
        // Widest line uses the full terminal width, i.e. we shrank by exactly the overflow
        assert_eq!(lines.iter().map(|l| l.chars().count()).max().unwrap(), term);
        assert!(lines[1].starts_with("tls://[201:23b0"));
        assert!(lines[1].contains('…'));
        // The short URI still fits, so it keeps its tail
        assert!(lines[2].starts_with("tcp://192.168.44.125:7743"));
    }

    #[test]
    fn flex_column_never_shrinks_below_minimum() {
        let (header, rows) = sample();
        let lines = format_table(&header, &rows, Some(0), Some(10));
        let uri: String = lines[1].chars().take(MIN_FLEX_WIDTH).collect();
        assert_eq!(uri.chars().count(), MIN_FLEX_WIDTH);
        assert!(uri.ends_with('…'));
    }

    #[test]
    fn other_columns_are_never_truncated() {
        let (header, rows) = sample();
        let lines = format_table(&header, &rows, Some(0), Some(30));
        for line in &lines[1..] {
            assert!(line.ends_with("ms"), "latency column was cut: {:?}", line);
        }
    }

    #[test]
    fn plain_table_ignores_terminal_width() {
        let (header, rows) = sample();
        let lines = format_table(&header, &rows, None, Some(20));
        assert!(lines[1].starts_with("tls://[201:23b0:9e11:2a7c:4d5f::1]:7743"));
    }

    #[test]
    fn strip_key_param_removes_only_key() {
        assert_eq!(
            strip_key_param("tls://host:443?key=abcd"),
            "tls://host:443"
        );
        assert_eq!(
            strip_key_param("tls://host:443?key=abcd&sni=example.com"),
            "tls://host:443?sni=example.com"
        );
        assert_eq!(strip_key_param("tcp://host:1234"), "tcp://host:1234");
    }

    #[test]
    fn fit_line_clamps_narrow_terminal() {
        assert_eq!(fit_line("abcdef", 4), "abc…");
        assert_eq!(fit_line("abcd", 4), "abcd");
    }

    #[test]
    fn format_session_via_renders_relay_details() {
        assert_eq!(format_session_via(&serde_json::json!({})), "-");
        assert_eq!(
            format_session_via(&serde_json::json!({
                "relay": "5794dc7d48f9f3b7",
            })),
            "5794dc7d"
        );
        assert_eq!(
            format_session_via(&serde_json::json!({
                "relay": "5794dc7d48f9f3b7",
                "relay_probes": "3/3",
                "relay_rtt_ms": 134.4,
            })),
            "5794dc7d (3/3, 134ms)"
        );
    }

    #[test]
    fn format_dumplogs_includes_state_and_logs() {
        let sample = serde_json::json!({
            "timestamp_unix": 1700000000u64,
            "version": "0.4.23",
            "os": "linux",
            "arch": "x86_64",
            "self": {
                "key": "abcd",
                "address": "200::1",
                "subnet": "300::/64",
                "coordinates": [1, 2],
                "routing_entries": 10
            },
            "tun": { "enabled": true, "name": "ygg0", "mtu": 65535 },
            "config": {
                "if_name": "auto",
                "if_mtu": 65535,
                "auto_peers": true,
                "auto_peers_count": 3,
                "advertise_public_peer": false,
                "jumper": true,
                "firewall_enable": true,
                "node_info_privacy": false,
                "auto_update": "7d"
            },
            "debug": {
                "tree_node_count": 10,
                "routing_peer_count": 2,
                "tree_root": "0000",
                "path_cache_count": 1,
                "broken_path_count": 0,
                "unresponded_peers": 0,
                "delivery_queue_bytes": 0,
                "pending_lookups": []
            },
            "peers": [],
            "sessions": [],
            "logs_dropped": 5,
            "logs": ["INFO started", "INFO connected"]
        });
        let text = format_dumplogs(&sample);
        assert!(text.contains("v0.4.23"));
        assert!(text.contains("200::1"));
        assert!(text.contains("5 older dropped"));
        assert!(text.contains("INFO connected"));
    }
}

/// Format uptime in seconds as human-readable string (e.g., "1h23m45s")
fn format_uptime(seconds: f64) -> String {
    let total_secs = seconds as u64;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{}h{}m{}s", hours, minutes, secs)
    } else if minutes > 0 {
        format!("{}m{}s", minutes, secs)
    } else {
        format!("{}s", secs)
    }
}
