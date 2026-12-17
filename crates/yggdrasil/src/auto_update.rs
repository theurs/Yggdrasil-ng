use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::config::AutoUpdateConfig;
use crate::core::Core;

pub const DEFAULT_UPDATE_PUBKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(45);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub prerelease: bool,
    pub files: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateReport {
    pub updated: bool,
    pub restarting: bool,
    pub current_version: String,
    pub target_version: Option<String>,
    pub message: String,
}

pub struct AutoUpdateManager {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl AutoUpdateManager {
    pub fn spawn(
        core: Arc<Core>,
        config: AutoUpdateConfig,
        restart_tx: watch::Sender<bool>,
    ) -> Self {
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let (tx, rx) = mpsc::channel(4);
        core.set_update_tx(Some(tx));
        let core_clone = core.clone();
        let handle = tokio::spawn(async move {
            run_manager(core_clone, config, restart_tx, rx, cancel_clone).await;
        });
        Self {
            cancel,
            handle: Some(handle),
        }
    }

    pub async fn stop(mut self, core: &Core) {
        core.set_update_tx(None);
        self.cancel.cancel();
        if let Some(mut handle) = self.handle.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

async fn run_manager(
    _core: Arc<Core>,
    config: AutoUpdateConfig,
    restart_tx: watch::Sender<bool>,
    mut trigger_rx: mpsc::Receiver<oneshot::Sender<Result<UpdateReport, String>>>,
    cancel: CancellationToken,
) {
    if is_inside_container() {
        tracing::info!("AutoUpdate: running inside a container, automatic updates disabled");
        while let Some(reply) = trigger_rx.recv().await {
            let _ = reply.send(Err("auto-update disabled inside container".to_string()));
        }
        return;
    }

    let interval_dur = parse_update_interval(&config.check_interval)
        .unwrap_or(Duration::from_secs(7 * 24 * 60 * 60));

    if resolve_public_key(&config.public_key).is_err() {
        tracing::warn!(
            "AutoUpdate: update signing public key is not configured yet (DEFAULT_UPDATE_PUBKEY_HEX); waiting for valid key"
        );
    }

    let startup_delay = tokio::time::sleep(STARTUP_CHECK_DELAY.min(interval_dur));
    tokio::pin!(startup_delay);
    let mut initial_done = false;
    let mut periodic = tokio::time::interval(interval_dur);
    periodic.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = &mut startup_delay, if !initial_done => {
                initial_done = true;
                periodic.reset();
                match check_and_apply_once(&config, false).await {
                    Ok(rep) if rep.updated => {
                        tracing::info!("AutoUpdate: {} — restarting to apply update", rep.message);
                        let _ = restart_tx.send(true);
                        break;
                    }
                    Ok(rep) => {
                        tracing::debug!("AutoUpdate: {}", rep.message);
                    }
                    Err(e) => {
                        tracing::debug!("AutoUpdate check skipped/failed: {}", e);
                    }
                }
            }
            _ = periodic.tick(), if initial_done => {
                match check_and_apply_once(&config, false).await {
                    Ok(rep) if rep.updated => {
                        tracing::info!("AutoUpdate: {} — restarting to apply update", rep.message);
                        let _ = restart_tx.send(true);
                        break;
                    }
                    Ok(rep) => {
                        tracing::debug!("AutoUpdate: {}", rep.message);
                    }
                    Err(e) => {
                        tracing::debug!("AutoUpdate check skipped/failed: {}", e);
                    }
                }
            }
            Some(reply) = trigger_rx.recv() => {
                let res = check_and_apply_once(&config, true).await;
                let updated = res.as_ref().is_ok_and(|r| r.updated);
                let _ = reply.send(res);
                if updated {
                    let rt = restart_tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        let _ = rt.send(true);
                    });
                    break;
                }
            }
        }
    }
}

/// Generate a fresh Ed25519 keypair for release manifest signing.
pub fn print_generated_keypair() {
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_bytes();
    println!("UPDATE_SIGNING_KEY={}", hex::encode(sk.to_keypair_bytes()));
    println!("UPDATE_PUBLIC_KEY={}", hex::encode(pk));
}

/// Sign `manifest_path` using `UPDATE_SIGNING_KEY` env var and write `<manifest_path>.sig`.
pub fn sign_manifest_file(manifest_path: &Path) -> Result<(), String> {
    let key_hex = std::env::var("UPDATE_SIGNING_KEY")
        .map_err(|_| "UPDATE_SIGNING_KEY environment variable is not set".to_string())?;
    let key_hex = key_hex.trim();
    let bytes = hex::decode(key_hex).map_err(|e| format!("invalid UPDATE_SIGNING_KEY hex: {}", e))?;
    let signing_key = match bytes.len() {
        64 => {
            let arr: [u8; 64] = bytes.try_into().unwrap();
            SigningKey::from_keypair_bytes(&arr)
                .map_err(|e| format!("invalid Ed25519 keypair: {}", e))?
        }
        32 => {
            let arr: [u8; 32] = bytes.try_into().unwrap();
            SigningKey::from_bytes(&arr)
        }
        n => {
            return Err(format!(
                "UPDATE_SIGNING_KEY must be 64 or 32 bytes (128 or 64 hex chars), got {} bytes",
                n
            ));
        }
    };

    let data = std::fs::read(manifest_path)
        .map_err(|e| format!("read {}: {}", manifest_path.display(), e))?;
    let sig = signing_key.sign(&data);
    let sig_path = PathBuf::from(format!("{}.sig", manifest_path.display()));
    std::fs::write(&sig_path, format!("{}\n", hex::encode(sig.to_bytes())))
        .map_err(|e| format!("write {}: {}", sig_path.display(), e))?;
    println!("Signed {} -> {}", manifest_path.display(), sig_path.display());
    Ok(())
}

/// Clean up leftover `.old` executable from a previous Windows self-update.
pub fn cleanup_old_binary() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old = old_backup_path(&exe);
    if old.exists() {
        let _ = std::fs::remove_file(&old);
    }
}
/// Check mirrors, verify signature & SHA-256, smoke-test binary, and replace current_exe.
pub async fn check_and_apply_once(
    config: &AutoUpdateConfig,
    manual: bool,
) -> Result<UpdateReport, String> {
    if !manual && is_inside_container() {
        return Ok(UpdateReport {
            updated: false,
            restarting: false,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            target_version: None,
            message: "skipped inside container".to_string(),
        });
    }

    let pub_key = resolve_public_key(&config.public_key)?;
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("cannot locate current executable: {}", e))?;
    let exe_path = std::fs::canonicalize(&exe_path).unwrap_or(exe_path);
    ensure_writable_dir(&exe_path)?;

    let asset = current_asset_name()
        .ok_or_else(|| format!("unsupported platform {}/{}", std::env::consts::OS, std::env::consts::ARCH))?;

    let mut last_err = "no update sources configured".to_string();
    for source in &config.sources {
        let fetched = match fetch_signed_manifest(source, &config.channel, &pub_key).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("AutoUpdate source {} failed: {}", source, e);
                last_err = e;
                continue;
            }
        };

        let (manifest, bin_url) = fetched;
        let current_ver = env!("CARGO_PKG_VERSION");

        if config.channel == "stable" && manifest.prerelease {
            return Ok(UpdateReport {
                updated: false,
                restarting: false,
                current_version: current_ver.to_string(),
                target_version: Some(manifest.version),
                message: "latest manifest is prerelease; channel=stable".to_string(),
            });
        }

        if !is_newer_version(current_ver, &manifest.version) {
            return Ok(UpdateReport {
                updated: false,
                restarting: false,
                current_version: current_ver.to_string(),
                target_version: Some(manifest.version.clone()),
                message: format!("already up to date (v{})", current_ver),
            });
        }

        let Some(expected_sha256) = manifest.files.get(asset) else {
            return Ok(UpdateReport {
                updated: false,
                restarting: false,
                current_version: current_ver.to_string(),
                target_version: Some(manifest.version.clone()),
                message: format!(
                    "release {} does not yet include binary for {}",
                    manifest.tag, asset
                ),
            });
        };

        let download_url = format!("{}/{}", bin_url.trim_end_matches('/'), asset);
        tracing::info!(
            "AutoUpdate: downloading {} ({} -> {})",
            download_url,
            current_ver,
            manifest.version
        );
        let bin_bytes = match tokio::time::timeout(
            DOWNLOAD_TIMEOUT,
            http_get_bytes(&download_url, MAX_BINARY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                last_err = format!("download {}: {}", download_url, e);
                continue;
            }
            Err(_) => {
                last_err = format!("download {} timed out", download_url);
                continue;
            }
        };

        verify_sha256(&bin_bytes, expected_sha256)?;
        install_new_binary(&exe_path, &bin_bytes, &manifest.version)?;

        return Ok(UpdateReport {
            updated: true,
            restarting: true,
            current_version: current_ver.to_string(),
            target_version: Some(manifest.version.clone()),
            message: format!("updated from v{} to v{}", current_ver, manifest.version),
        });
    }

    Err(last_err)
}
/// Replace the running process after cleanup completes.
pub fn restart_after_update(is_service: bool) -> ! {
    let exe = std::env::current_exe().expect("current_exe");
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    #[cfg(windows)]
    {
        if is_service {
            let cmd_script = "for /L %i in (1,1,20) do @(sc query yggdrasil-ng | findstr STOPPED >nul && (sc start yggdrasil-ng >nul & exit /b 0) || ping -n 2 127.0.0.1 >nul)";
            let _ = std::process::Command::new("cmd.exe")
                .args(["/C", cmd_script])
                .spawn();
            std::process::exit(0);
        }
        let _ = std::process::Command::new(&exe).args(&args).spawn();
        std::process::exit(0);
    }

    #[cfg(unix)]
    {
        let _ = is_service;
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&exe).args(&args).exec();
        tracing::error!("AutoUpdate: exec failed ({}), exiting for supervisor restart", err);
        std::process::exit(1);
    }
}
pub fn parse_update_interval(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if let Ok(secs) = s.parse::<u64>() {
        if secs < 60 {
            return Err("check_interval must be at least 60s".to_string());
        }
        return Ok(Duration::from_secs(secs));
    }

    let mut total_secs: u64 = 0;
    let mut num = String::new();
    let mut has_unit = false;

    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
        } else {
            let n: u64 = num
                .parse()
                .map_err(|_| format!("invalid check_interval '{}'", s))?;
            num.clear();
            let mult = match ch {
                'w' => 7 * 24 * 3600,
                'd' => 24 * 3600,
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return Err(format!("invalid duration unit '{}' in '{}'", ch, s)),
            };
            total_secs = total_secs.saturating_add(n.saturating_mul(mult));
            has_unit = true;
        }
    }

    if !has_unit || !num.is_empty() {
        return Err(format!("invalid check_interval '{}'", s));
    }
    if total_secs < 60 {
        return Err("check_interval must be at least 60s".to_string());
    }
    Ok(Duration::from_secs(total_secs))
}

fn is_inside_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

fn resolve_public_key(override_hex: &str) -> Result<VerifyingKey, String> {
    let hex_str = if !override_hex.trim().is_empty() {
        override_hex.trim()
    } else {
        DEFAULT_UPDATE_PUBKEY_HEX
    };
    if hex_str.chars().all(|c| c == '0') {
        return Err("update signing public key is not configured".to_string());
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid public key hex: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "update public key must be 32 bytes".to_string())?;
    if !ironwood::is_public_key_valid(&arr) {
        return Err("update public key is not valid".to_string());
    }
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {}", e))
}

fn old_backup_path(exe: &Path) -> PathBuf {
    let mut os = exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

fn ensure_writable_dir(exe_path: &Path) -> Result<(), String> {
    let parent = exe_path
        .parent()
        .ok_or_else(|| "cannot determine executable directory".to_string())?;
    let probe = parent.join(format!(".yggdrasil-write-test.{}", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| format!("executable directory {} is not writable: {}", parent.display(), e))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}
fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<(), String> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let actual_hex = hex::encode(hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {}",
            expected_hex, actual_hex
        ));
    }
    Ok(())
}

fn verify_manifest_signature(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pub_key: &VerifyingKey,
) -> Result<ReleaseManifest, String> {
    let sig_arr: [u8; 64] = if sig_bytes.len() == 64 {
        sig_bytes.try_into().unwrap()
    } else {
        let text = std::str::from_utf8(sig_bytes)
            .map_err(|_| "invalid signature encoding".to_string())?
            .trim();
        let raw = hex::decode(text).map_err(|e| format!("invalid signature hex: {}", e))?;
        raw.try_into()
            .map_err(|_| "signature must be 64 bytes".to_string())?
    };

    let signature = Signature::from_bytes(&sig_arr);
    pub_key
        .verify(manifest_bytes, &signature)
        .map_err(|_| "manifest Ed25519 signature verification failed".to_string())?;

    serde_json::from_slice::<ReleaseManifest>(manifest_bytes)
        .map_err(|e| format!("invalid manifest JSON: {}", e))
}

fn install_new_binary(exe_path: &Path, bin_bytes: &[u8], expected_ver: &str) -> Result<(), String> {
    let temp_dir = std::env::temp_dir();
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let tmp_verify = temp_dir.join(format!("yggdrasil-update-{}{}", std::process::id(), suffix));

    std::fs::write(&tmp_verify, bin_bytes)
        .map_err(|e| format!("write temp binary {}: {}", tmp_verify.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_verify, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod temp binary: {}", e))?;
    }

    let out = std::process::Command::new(&tmp_verify)
        .arg("-v")
        .output()
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp_verify);
            format!("failed to run downloaded binary (-v): {}", e)
        })?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp_verify);
        return Err("downloaded binary failed -v smoke check".to_string());
    }
    let ver_str = String::from_utf8_lossy(&out.stdout);
    let clean_expected = expected_ver.trim_start_matches('v');
    if !ver_str.contains("yggdrasil") || !ver_str.contains(clean_expected) {
        let _ = std::fs::remove_file(&tmp_verify);
        return Err(format!(
            "downloaded binary -v output '{}' did not match expected version {}",
            ver_str.trim(),
            clean_expected
        ));
    }

    let parent = exe_path
        .parent()
        .ok_or_else(|| "executable has no parent dir".to_string())?;
    let staged = parent.join(format!(".yggdrasil.new.{}{}", std::process::id(), suffix));

    if let Err(e) = std::fs::copy(&tmp_verify, &staged) {
        let _ = std::fs::remove_file(&tmp_verify);
        return Err(format!("stage binary in {}: {}", parent.display(), e));
    }
    let _ = std::fs::remove_file(&tmp_verify);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
        if let Err(e) = std::fs::rename(&staged, exe_path) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("replace {}: {}", exe_path.display(), e));
        }
    }

    #[cfg(windows)]
    {
        let backup = old_backup_path(exe_path);
        let _ = std::fs::remove_file(&backup);
        if let Err(e) = std::fs::rename(exe_path, &backup) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("rename running binary to .old: {}", e));
        }
        if let Err(e) = std::fs::rename(&staged, exe_path) {
            let _ = std::fs::rename(&backup, exe_path);
            let _ = std::fs::remove_file(&staged);
            return Err(format!("install new binary: {}", e));
        }
    }

    Ok(())
}
async fn fetch_signed_manifest(
    source_base: &str,
    channel: &str,
    pub_key: &VerifyingKey,
) -> Result<(ReleaseManifest, String), String> {
    let base = source_base.trim_end_matches('/');
    let is_github_releases = base.contains("github.com/") && base.ends_with("/releases");

    let (manifest_url, sig_url, bin_dir_url) = if is_github_releases {
        if channel == "prerelease" {
            let tag = fetch_latest_github_tag(base).await?;
            (
                format!("{}/download/{}/manifest.json", base, tag),
                format!("{}/download/{}/manifest.json.sig", base, tag),
                format!("{}/download/{}", base, tag),
            )
        } else {
            (
                format!("{}/latest/download/manifest.json", base),
                format!("{}/latest/download/manifest.json.sig", base),
                String::new(),
            )
        }
    } else {
        let dir = if channel == "prerelease" {
            "prerelease"
        } else {
            "latest"
        };
        (
            format!("{}/{}/manifest.json", base, dir),
            format!("{}/{}/manifest.json.sig", base, dir),
            String::new(),
        )
    };

    let (manifest_res, sig_res) = tokio::join!(
        tokio::time::timeout(HTTP_TIMEOUT, http_get_bytes(&manifest_url, MAX_MANIFEST_BYTES)),
        tokio::time::timeout(HTTP_TIMEOUT, http_get_bytes(&sig_url, 1024)),
    );

    let manifest_bytes = manifest_res
        .map_err(|_| format!("manifest timeout: {}", manifest_url))??;
    let sig_bytes = sig_res
        .map_err(|_| format!("signature timeout: {}", sig_url))??;

    let manifest = verify_manifest_signature(&manifest_bytes, &sig_bytes, pub_key)?;

    let resolved_bin_dir = if !bin_dir_url.is_empty() {
        bin_dir_url
    } else if is_github_releases {
        format!("{}/download/{}", base, manifest.tag)
    } else {
        format!("{}/{}", base, manifest.tag)
    };

    Ok((manifest, resolved_bin_dir))
}

async fn fetch_latest_github_tag(releases_url: &str) -> Result<String, String> {
    let parsed = Url::parse(releases_url).map_err(|e| format!("bad URL: {}", e))?;
    let mut segs = parsed
        .path_segments()
        .ok_or_else(|| "missing repo path".to_string())?;
    let owner = segs.next().ok_or_else(|| "missing owner".to_string())?;
    let repo = segs.next().ok_or_else(|| "missing repo".to_string())?;
    let api_url = format!(
        "https://api.github.com/repos/{}/{}/releases?per_page=10",
        owner, repo
    );
    let body = tokio::time::timeout(HTTP_TIMEOUT, http_get_bytes(&api_url, MAX_MANIFEST_BYTES))
        .await
        .map_err(|_| "GitHub API timeout".to_string())??;
    let list: Vec<serde_json::Value> =
        serde_json::from_slice(&body).map_err(|e| format!("GitHub API JSON: {}", e))?;
    for item in list {
        if item.get("draft").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if let Some(tag) = item.get("tag_name").and_then(|v| v.as_str()) {
            return Ok(tag.to_string());
        }
    }
    Err("no non-draft releases found".to_string())
}
pub fn current_asset_name() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return Some("yggdrasil-amd64");
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    return Some("yggdrasil-arm64");
    #[cfg(all(target_os = "linux", target_arch = "x86"))]
    return Some("yggdrasil-i686");
    #[cfg(all(target_os = "linux", target_arch = "arm"))]
    {
        if is_linux_armv7() {
            return Some("yggdrasil-armhf");
        }
        return Some("yggdrasil-armv6");
    }
    #[cfg(all(target_os = "linux", target_arch = "mips", target_endian = "big"))]
    return Some("yggdrasil-mips");
    #[cfg(all(target_os = "linux", target_arch = "mips", target_endian = "little"))]
    return Some("yggdrasil-mipsel");
    #[cfg(all(target_os = "linux", target_arch = "mips64", target_endian = "big"))]
    return Some("yggdrasil-mips64");
    #[cfg(all(target_os = "linux", target_arch = "mips64", target_endian = "little"))]
    return Some("yggdrasil-mips64el");

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return Some("yggdrasil-windows-amd64.exe");
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    return Some("yggdrasil-windows-arm64.exe");

    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return Some("yggdrasil-darwin-amd64");
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return Some("yggdrasil-darwin-arm64");

    #[allow(unreachable_code)]
    None
}

#[cfg(all(target_os = "linux", target_arch = "arm"))]
fn is_linux_armv7() -> bool {
    if let Ok(info) = std::fs::read_to_string("/proc/cpuinfo") {
        let lower = info.to_ascii_lowercase();
        if lower.contains("armv7") || lower.contains("cpu architecture: 7") {
            return true;
        }
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parse_ver(s: &str) -> Option<ParsedVer> {
    let s = s.trim().trim_start_matches('v');
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some(ParsedVer {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    let (Some(cur), Some(cand)) = (parse_ver(current), parse_ver(candidate)) else {
        return false;
    };
    let cur_num = (cur.major, cur.minor, cur.patch);
    let cand_num = (cand.major, cand.minor, cand.patch);
    if cand_num != cur_num {
        return cand_num > cur_num;
    }
    match (&cur.pre, &cand.pre) {
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => false,
        (Some(a), Some(b)) => b > a,
    }
}

fn https_client_config() -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("valid TLS versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Arc::new(config)
}
async fn http_get_bytes(initial_url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut current = Url::parse(initial_url).map_err(|e| format!("invalid URL: {}", e))?;

    for _ in 0..MAX_REDIRECTS {
        let is_https = match current.scheme() {
            "https" => true,
            "http" => false,
            other => return Err(format!("unsupported URL scheme: {}", other)),
        };

        let raw_host = current.host_str().ok_or("missing host")?;
        let bare_host = raw_host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(raw_host);
        let port = current.port_or_known_default().ok_or("missing port")?;

        let host_header = if let Some(explicit_port) = current.port() {
            format!("{}:{}", raw_host, explicit_port)
        } else {
            raw_host.to_string()
        };

        let mut path_and_query = current.path().to_string();
        if path_and_query.is_empty() {
            path_and_query = "/".to_string();
        }
        if let Some(q) = current.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: yggdrasil-ng/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            path_and_query,
            host_header,
            env!("CARGO_PKG_VERSION"),
        );

        let tcp = TcpStream::connect((bare_host, port))
            .await
            .map_err(|e| format!("connect: {}", e))?;
        let _ = tcp.set_nodelay(true);

        let raw_resp = if is_https {
            let connector = TlsConnector::from(https_client_config());
            let server_name = ServerName::try_from(bare_host.to_string())
                .map_err(|_| format!("invalid TLS server name: {}", bare_host))?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS: {}", e))?;
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write: {}", e))?;
            tls.flush().await.map_err(|e| format!("flush: {}", e))?;
            read_http_response(&mut tls, max_bytes).await?
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write: {}", e))?;
            tcp.flush().await.map_err(|e| format!("flush: {}", e))?;
            read_http_response(&mut tcp, max_bytes).await?
        };

        let Some(header_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("malformed HTTP response".to_string());
        };
        let headers_str = String::from_utf8_lossy(&raw_resp[..header_end]);
        let body_bytes = &raw_resp[header_end + 4..];

        let mut lines = headers_str.lines();
        let status_line = lines.next().ok_or("empty HTTP response")?;
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or("invalid HTTP status line")?;

        let mut location: Option<String> = None;
        let mut is_chunked = false;
        let mut content_len: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if key.eq_ignore_ascii_case("content-length") {
                    content_len = val.parse().ok();
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                current = current
                    .join(&loc)
                    .map_err(|e| format!("bad redirect '{}': {}", loc, e))?;
                continue;
            }
        }

        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP status {}", status_code));
        }

        if is_chunked {
            return Ok(decode_chunked(body_bytes));
        }
        if let Some(expected) = content_len {
            if body_bytes.len() < expected {
                return Err(format!(
                    "truncated HTTP body: got {} of {} bytes",
                    body_bytes.len(),
                    expected
                ));
            }
            return Ok(body_bytes[..expected].to_vec());
        }
        return Ok(body_bytes.to_vec());
    }

    Err("too many HTTP redirects".to_string())
}
async fn read_http_response<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Vec<u8>, String> {
    let limit = max_body_bytes.saturating_add(16 * 1024);
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err("HTTP response exceeded maximum size".to_string());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                if out.is_empty() {
                    return Err(format!("read: {}", e));
                }
                break;
            }
        }
    }
    Ok(out)
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(rel_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_stable_and_prerelease() {
        assert!(is_newer_version("0.3.5", "0.3.6"));
        assert!(is_newer_version("0.3.5", "v0.3.6"));
        assert!(is_newer_version("0.3.5", "0.3.6-rc1"));
        assert!(is_newer_version("0.3.6-rc1", "0.3.6-rc2"));
        assert!(is_newer_version("0.3.6-rc1", "0.3.6"));
        assert!(!is_newer_version("0.3.6", "0.3.6"));
        assert!(!is_newer_version("0.3.6", "0.3.6-rc1"));
        assert!(!is_newer_version("0.3.6", "0.3.5"));
    }

    #[test]
    fn interval_parser_accepts_units_and_rejects_too_short() {
        assert_eq!(parse_update_interval("168h").unwrap(), Duration::from_secs(7 * 86400));
        assert_eq!(parse_update_interval("7d").unwrap(), Duration::from_secs(7 * 86400));
        assert_eq!(parse_update_interval("1w").unwrap(), Duration::from_secs(7 * 86400));
        assert_eq!(parse_update_interval("5m").unwrap(), Duration::from_secs(300));
        assert!(parse_update_interval("30s").is_err());
        assert!(parse_update_interval("abc").is_err());
    }

    #[test]
    fn manifest_signature_and_sha256_verification() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key();

        let payload = br#"{"version":"0.3.6","tag":"v0.3.6","prerelease":false,"files":{"yggdrasil-amd64":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}}"#;
        let sig = sk.sign(payload);
        let sig_hex = format!("{}\n", hex::encode(sig.to_bytes()));

        let parsed = verify_manifest_signature(payload, sig_hex.as_bytes(), &pk).unwrap();
        assert_eq!(parsed.version, "0.3.6");
        assert!(verify_sha256(b"hello", &parsed.files["yggdrasil-amd64"]).is_ok());
        assert!(verify_sha256(b"evil", &parsed.files["yggdrasil-amd64"]).is_err());

        let mut tampered = payload.to_vec();
        tampered[14] = b'9';
        assert!(verify_manifest_signature(&tampered, sig_hex.as_bytes(), &pk).is_err());
    }

    #[test]
    fn asset_name_is_resolved_for_host_platform() {
        assert!(current_asset_name().is_some());
    }
}