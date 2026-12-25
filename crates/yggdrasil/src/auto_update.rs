//! Automatic signed release checker and self-updater via GitHub Releases.

#[cfg(feature = "auto-peers")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(any(feature = "auto-peers", test))]
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::Config;

#[cfg(feature = "auto-peers")]
const REPO: &str = "theurs/Yggdrasil-ng";
#[cfg(feature = "auto-peers")]
const MANIFEST_URL: &str =
    "https://github.com/theurs/Yggdrasil-ng/releases/latest/download/latest.json";
#[cfg(feature = "auto-peers")]
const SIG_URL: &str =
    "https://github.com/theurs/Yggdrasil-ng/releases/latest/download/latest.json.sig";
#[cfg(feature = "auto-peers")]
const UPDATE_PUBLIC_KEY_HEX: &str =
    "860d8f060b446ceae5d381ca0fb55870adc6efe9ad8fbff38996cc9e73d49612";

const INITIAL_DELAY: Duration = Duration::from_secs(60);
const TICK_INTERVAL: Duration = Duration::from_secs(3600);
const MIN_INTERVAL_SECS: u64 = 60;
#[cfg(feature = "auto-peers")]
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
#[cfg(any(feature = "auto-peers", test))]
const SIGNATURE_LEN: usize = 64;

#[cfg(feature = "auto-peers")]
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(feature = "auto-peers")]
const MAX_REDIRECTS: usize = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSettings {
    pub interval: Option<Duration>,
    pub state_path: PathBuf,
    pub config_path: Option<String>,
}

impl UpdateSettings {
    pub fn from_config(cfg: &Config, config_path: Option<&str>) -> Self {
        let interval = parse_update_interval(&cfg.auto_update).unwrap_or(None);
        Self {
            interval,
            state_path: resolve_state_path(config_path),
            config_path: config_path.map(|s| s.to_string()),
        }
    }
}

/// Parse `auto_update` interval: `""` or `"0"` disables checks; accepts
/// plain seconds or suffixes `w`, `d`, `h`, `m`, `s` (e.g. `"7d"`, `"12h"`).
pub fn parse_update_interval(raw: &str) -> Result<Option<Duration>, String> {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return Ok(None);
    }
    let secs = if let Ok(v) = s.parse::<u64>() {
        v
    } else {
        let mut total: u64 = 0;
        let mut num = String::new();
        let mut seen_unit = false;
        for ch in s.chars() {
            if ch.is_ascii_digit() {
                num.push(ch);
            } else {
                let n: u64 = num
                    .parse()
                    .map_err(|_| format!("invalid auto_update interval: '{}'", s))?;
                num.clear();
                let mult = match ch {
                    'w' | 'W' => 7 * 86400,
                    'd' | 'D' => 86400,
                    'h' | 'H' => 3600,
                    'm' | 'M' => 60,
                    's' | 'S' => 1,
                    _ => return Err(format!("invalid auto_update unit '{}' in '{}'", ch, s)),
                };
                total = total
                    .checked_add(n.checked_mul(mult).ok_or("auto_update interval overflow")?)
                    .ok_or("auto_update interval overflow")?;
                seen_unit = true;
            }
        }
        if !num.is_empty() || !seen_unit {
            return Err(format!("invalid auto_update interval: '{}'", s));
        }
        total
    };

    if secs == 0 {
        return Ok(None);
    }
    if secs < MIN_INTERVAL_SECS {
        return Err(format!(
            "auto_update interval must be at least {}s (or empty/0 to disable)",
            MIN_INTERVAL_SECS
        ));
    }
    Ok(Some(Duration::from_secs(secs)))
}

fn resolve_state_path(config_path: Option<&str>) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = config_path {
            if let Some(parent) = Path::new(p).parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.join("update_state.json");
                }
            }
        }
        return std::env::temp_dir().join("yggdrasil-update-state.json");
    }
    #[cfg(not(windows))]
    {
        let _ = config_path;
        let state_dir = Path::new("/var/lib/yggdrasil");
        if state_dir.is_dir() {
            return state_dir.join("update_state.json");
        }
        PathBuf::from("/tmp/yggdrasil-update-state.json")
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn running_in_container() -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct UpdateState {
    #[serde(default)]
    last_check_unix: u64,
    #[serde(default)]
    last_attempted_version: String,
}

impl UpdateState {
    fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
        }
        let json = serde_json::to_vec(self).map_err(|e| format!("serialize state: {}", e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {}", path.display(), e))?;
        Ok(())
    }
}

#[cfg(feature = "auto-peers")]
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ReleaseManifest {
    pub version: String,
    pub assets: HashMap<String, AssetInfo>,
}

#[cfg(feature = "auto-peers")]
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct AssetInfo {
    pub sha256: String,
    pub size: u64,
}

/// Strictly parse `major.minor.patch` (optional leading `v`). Rejects pre-releases.
#[cfg(any(feature = "auto-peers", test))]
fn parse_semver(ver: &str) -> Option<(u64, u64, u64)> {
    let v = ver.trim().strip_prefix('v').unwrap_or(ver.trim());
    let mut parts = v.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(any(feature = "auto-peers", test))]
pub(crate) fn is_newer_version(remote: &str, current: &str) -> bool {
    match (parse_semver(remote), parse_semver(current)) {
        (Some(r), Some(c)) => r > c,
        _ => false,
    }
}

#[cfg(any(feature = "auto-peers", test))]
pub(crate) fn verify_signature_with_key(
    pubkey_hex: &str,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err(format!("invalid signature length: {}", sig_bytes.len()));
    }
    let pk_vec = hex::decode(pubkey_hex).map_err(|e| format!("bad pubkey hex: {}", e))?;
    let pk_arr: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| "update public key must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| format!("invalid pubkey: {}", e))?;
    let sig = Signature::from_slice(sig_bytes).map_err(|e| format!("invalid sig: {}", e))?;
    vk.verify(message, &sig)
        .map_err(|_| "manifest signature verification failed".to_string())
}

#[cfg(feature = "auto-peers")]
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstallKind {
    Msi,
    Deb,
    Bare,
}

#[cfg(all(feature = "auto-peers", target_os = "linux"))]
fn is_deb_installed() -> bool {
    let exe_ok = std::env::current_exe()
        .map(|p| p == Path::new("/usr/bin/yggdrasil"))
        .unwrap_or(false);
    if !exe_ok {
        return false;
    }
    std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Status}", "yggdrasil-ng"])
        .output()
        .ok()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("install ok installed")
        })
        .unwrap_or(false)
}

#[cfg(all(feature = "auto-peers", target_os = "linux"))]
fn is_armv7_host() -> bool {
    std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("armv7") || l.contains("v7l")
        })
        .unwrap_or(false)
}

#[cfg(feature = "auto-peers")]
fn select_asset(version: &str, assets: &HashMap<String, AssetInfo>) -> Option<(String, InstallKind)> {
    let candidates: Vec<(String, InstallKind)> = match (std::env::consts::OS, std::env::consts::ARCH)
    {
        ("windows", "x86_64") => vec![(format!("yggdrasil-ng-{}-x64.msi", version), InstallKind::Msi)],
        ("windows", "aarch64") => {
            vec![(format!("yggdrasil-ng-{}-arm64.msi", version), InstallKind::Msi)]
        }
        #[cfg(target_os = "linux")]
        ("linux", arch) => {
            let deb = is_deb_installed();
            let mut list = Vec::new();
            match arch {
                "x86_64" => {
                    if deb {
                        list.push((
                            format!("yggdrasil-ng_{}-1_amd64.deb", version),
                            InstallKind::Deb,
                        ));
                    }
                    list.push(("yggdrasil-amd64".to_string(), InstallKind::Bare));
                }
                "aarch64" => {
                    if deb {
                        list.push((
                            format!("yggdrasil-ng_{}-1_arm64.deb", version),
                            InstallKind::Deb,
                        ));
                    }
                    list.push(("yggdrasil-arm64".to_string(), InstallKind::Bare));
                }
                "arm" => {
                    if deb {
                        list.push((
                            format!("yggdrasil-ng_{}-1_armhf.deb", version),
                            InstallKind::Deb,
                        ));
                    }
                    if is_armv7_host() {
                        list.push(("yggdrasil-armhf".to_string(), InstallKind::Bare));
                    } else {
                        list.push(("yggdrasil-armv6".to_string(), InstallKind::Bare));
                    }
                }
                "x86" => list.push(("yggdrasil-i686".to_string(), InstallKind::Bare)),
                "mips" => {
                    let name = if cfg!(target_endian = "little") {
                        "yggdrasil-mipsel"
                    } else {
                        "yggdrasil-mips"
                    };
                    list.push((name.to_string(), InstallKind::Bare));
                }
                "mips64" => {
                    let name = if cfg!(target_endian = "little") {
                        "yggdrasil-mips64el"
                    } else {
                        "yggdrasil-mips64"
                    };
                    list.push((name.to_string(), InstallKind::Bare));
                }
                _ => {}
            }
            list
        }
        _ => Vec::new(),
    };

    candidates
        .into_iter()
        .find(|(name, _)| assets.contains_key(name))
}

pub struct AutoUpdater {
    settings_tx: watch::Sender<UpdateSettings>,
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl AutoUpdater {
    pub fn start(settings: UpdateSettings) -> Self {
        let (settings_tx, settings_rx) = watch::channel(settings);
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(updater_loop(settings_rx, cancel.clone()));
        Self {
            settings_tx,
            cancel,
            handle: Some(handle),
        }
    }

    pub fn update(&self, settings: UpdateSettings) {
        let _ = self.settings_tx.send(settings);
    }

    pub async fn shutdown(mut self) {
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

async fn updater_loop(mut settings_rx: watch::Receiver<UpdateSettings>, cancel: CancellationToken) {
    if running_in_container() {
        tracing::debug!("auto_update: running in container, disabled");
        cancel.cancelled().await;
        return;
    }

    // Wait briefly after startup so networking and peers settle first.
    tokio::select! {
        _ = cancel.cancelled() => return,
        _ = tokio::time::sleep(INITIAL_DELAY) => {}
    }

    loop {
        let settings = settings_rx.borrow().clone();
        if let Some(interval) = settings.interval {
            let mut state = UpdateState::load(&settings.state_path);
            let now = now_unix();
            let elapsed = now.saturating_sub(state.last_check_unix);
            if elapsed >= interval.as_secs() {
                state.last_check_unix = now;
                let _ = state.save_atomic(&settings.state_path);

                #[cfg(feature = "auto-peers")]
                match check_and_apply_update(
                    &mut state,
                    &settings.state_path,
                    settings.config_path.as_deref(),
                )
                .await
                {
                    Ok(true) => {
                        // Installer/restart spawned; wait for shutdown/stop.
                        cancel.cancelled().await;
                        return;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("auto_update: {}", e);
                    }
                }
                #[cfg(not(feature = "auto-peers"))]
                {
                    tracing::debug!("auto_update: built without HTTPS roots (feature `auto-peers`)");
                }
            }
        }

        let sleep_dur = settings
            .interval
            .map(|d| d.min(TICK_INTERVAL))
            .unwrap_or(TICK_INTERVAL);
        tokio::select! {
            _ = cancel.cancelled() => break,
            res = settings_rx.changed() => {
                if res.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

#[cfg(feature = "auto-peers")]
async fn check_and_apply_update(
    state: &mut UpdateState,
    state_path: &Path,
    config_path: Option<&str>,
) -> Result<bool, String> {
    let manifest_bytes = https_get_bytes(MANIFEST_URL, MAX_MANIFEST_BYTES).await?;
    let sig_bytes = https_get_bytes(SIG_URL, SIGNATURE_LEN).await?;

    verify_signature_with_key(UPDATE_PUBLIC_KEY_HEX, &manifest_bytes, &sig_bytes)?;

    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid latest.json: {}", e))?;

    if parse_semver(&manifest.version).is_none() {
        return Err(format!("invalid manifest version '{}'", manifest.version));
    }

    let current = env!("CARGO_PKG_VERSION");
    if !is_newer_version(&manifest.version, current) {
        tracing::debug!(
            "auto_update: up to date (current={}, latest={})",
            current,
            manifest.version
        );
        return Ok(false);
    }

    if state.last_attempted_version == manifest.version {
        tracing::debug!(
            "auto_update: version {} already attempted in this cycle",
            manifest.version
        );
        return Ok(false);
    }

    let Some((asset_name, kind)) = select_asset(&manifest.version, &manifest.assets) else {
        tracing::debug!(
            "auto_update: no matching asset for {}/{} in v{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            manifest.version
        );
        return Ok(false);
    };
    let info = &manifest.assets[&asset_name];
    let url = format!(
        "https://github.com/{}/releases/download/v{}/{}",
        REPO, manifest.version, asset_name
    );

    tracing::info!(
        "auto_update: new version {} available (current {}), downloading {}",
        manifest.version,
        current,
        asset_name
    );

    let dest_path = target_temp_path(&manifest.version, kind)?;
    let (size, sha256) = match https_download_to_file(&url, &dest_path, info.size).await {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&dest_path);
            return Err(e);
        }
    };

    if size != info.size || !sha256.eq_ignore_ascii_case(&info.sha256) {
        let _ = std::fs::remove_file(&dest_path);
        return Err(format!(
            "integrity check failed for {} (size {}/{}, sha256 {}/{})",
            asset_name, size, info.size, sha256, info.sha256
        ));
    }

    state.last_attempted_version = manifest.version.clone();
    let _ = state.save_atomic(state_path);

    if let Err(e) = apply_update(&dest_path, &manifest.version, kind, config_path, false) {
        let _ = std::fs::remove_file(&dest_path);
        return Err(e);
    }

    tracing::info!("auto_update: update to {} launched", manifest.version);
    Ok(true)
}

/// Force-check GitHub Releases now and install a newer signed version if available.
/// Bypasses `auto_update` config and cooldown state.
#[cfg(feature = "auto-peers")]
pub async fn run_manual_update(config_path: Option<&str>) -> Result<String, String> {
    if running_in_container() {
        return Ok("Running in a container, skipping update.".to_string());
    }

    let manifest_bytes = https_get_bytes(MANIFEST_URL, MAX_MANIFEST_BYTES).await?;
    let sig_bytes = https_get_bytes(SIG_URL, SIGNATURE_LEN).await?;
    verify_signature_with_key(UPDATE_PUBLIC_KEY_HEX, &manifest_bytes, &sig_bytes)?;

    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid latest.json: {}", e))?;
    if parse_semver(&manifest.version).is_none() {
        return Err(format!("invalid manifest version '{}'", manifest.version));
    }

    let current = env!("CARGO_PKG_VERSION");
    if !is_newer_version(&manifest.version, current) {
        return Ok(format!(
            "Already up to date (current: {}, latest: {}).",
            current, manifest.version
        ));
    }

    let Some((asset_name, kind)) = select_asset(&manifest.version, &manifest.assets) else {
        return Err(format!(
            "No matching asset for {}/{} in v{}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            manifest.version
        ));
    };
    let info = &manifest.assets[&asset_name];
    let url = format!(
        "https://github.com/{}/releases/download/v{}/{}",
        REPO, manifest.version, asset_name
    );

    println!(
        "Downloading {} ({} -> {})...",
        asset_name, current, manifest.version
    );
    let dest_path = target_temp_path(&manifest.version, kind)?;
    let (size, sha256) = match https_download_to_file(&url, &dest_path, info.size).await {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&dest_path);
            return Err(e);
        }
    };

    if size != info.size || !sha256.eq_ignore_ascii_case(&info.sha256) {
        let _ = std::fs::remove_file(&dest_path);
        return Err(format!(
            "integrity check failed for {} (size {}/{}, sha256 {}/{})",
            asset_name, size, info.size, sha256, info.sha256
        ));
    }

    if let Err(e) = apply_update(&dest_path, &manifest.version, kind, config_path, true) {
        let _ = std::fs::remove_file(&dest_path);
        return Err(e);
    }

    #[cfg(windows)]
    return Ok(format!(
        "Update to {} launched (log: {}). Wait for the installer window to finish.",
        manifest.version,
        msi_log_path().display()
    ));
    #[cfg(not(windows))]
    Ok(format!("Update to {} launched.", manifest.version))
}

#[cfg(not(feature = "auto-peers"))]
pub async fn run_manual_update(_config_path: Option<&str>) -> Result<String, String> {
    Err("Built without HTTPS roots (enable the `auto-peers` feature)".to_string())
}

#[cfg(feature = "auto-peers")]
fn target_temp_path(version: &str, kind: InstallKind) -> Result<PathBuf, String> {
    match kind {
        InstallKind::Msi => Ok(std::env::temp_dir().join(format!("yggdrasil-update-{}.msi", version))),
        InstallKind::Deb => Ok(PathBuf::from(format!("/tmp/yggdrasil-update-{}.deb", version))),
        InstallKind::Bare => {
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
            let dir = exe.parent().ok_or("current_exe has no parent dir")?;
            Ok(dir.join(".yggdrasil.update.tmp"))
        }
    }
}

#[cfg(all(feature = "auto-peers", windows))]
fn msi_log_path() -> PathBuf {
    std::env::temp_dir().join("yggdrasil-update.log")
}

#[cfg(all(feature = "auto-peers", windows))]
fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut core::ffi::c_void),
            size,
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(all(feature = "auto-peers", windows))]
fn launch_msi_elevated(path: &Path, log_path: &Path, ui_flag: &str) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };

    let verb = to_wide("runas");
    let file = to_wide("msiexec.exe");
    let params = format!(
        "/i \"{}\" {} /norestart /l*v \"{}\"",
        path.display(),
        ui_flag,
        log_path.display()
    );
    let params_w = to_wide(&params);

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = res.0 as isize;
    if code <= 32 {
        if code == 5 {
            return Err(
                "Elevation denied or cancelled (accept the UAC prompt or run as Administrator)."
                    .to_string(),
            );
        }
        return Err(format!("failed to launch elevated msiexec (ShellExecuteW code {})", code));
    }
    Ok(())
}

#[cfg(all(feature = "auto-peers", windows))]
fn apply_update(
    path: &Path,
    _version: &str,
    kind: InstallKind,
    _config_path: Option<&str>,
    interactive: bool,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    if kind != InstallKind::Msi {
        return Err("unsupported update package kind on Windows".to_string());
    }
    let log_path = msi_log_path();
    let ui_flag = if interactive { "/passive" } else { "/qn" };

    if interactive && !is_elevated() {
        println!("Requesting administrator privileges (UAC)...");
        return launch_msi_elevated(path, &log_path, ui_flag);
    }

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    std::process::Command::new("msiexec.exe")
        .args(["/i"])
        .arg(path)
        .args([ui_flag, "/norestart", "/l*v"])
        .arg(&log_path)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(|e| format!("failed to launch msiexec: {}", e))?;
    Ok(())
}

#[cfg(all(feature = "auto-peers", unix))]
fn apply_update(
    path: &Path,
    version: &str,
    kind: InstallKind,
    config_path: Option<&str>,
    _interactive: bool,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    match kind {
        InstallKind::Deb => {
            // Run via systemd-run so `systemctl try-restart yggdrasil` inside postinst
            // does not kill dpkg while it is running in our cgroup.
            let unit = format!("yggdrasil-update-{}", version.replace('.', "-"));
            let script = format!("dpkg -i '{}' && rm -f '{}'", path.display(), path.display());
            let sd_res = Command::new("systemd-run")
                .args(["--no-block", "--unit", &unit, "/bin/sh", "-c", &script])
                .status();
            if matches!(sd_res, Ok(s) if s.success()) {
                return Ok(());
            }
            Command::new("/bin/sh")
                .args(["-c", &format!("sleep 2; {}", script)])
                .spawn()
                .map_err(|e| format!("failed to launch deb installer: {}", e))?;
            Ok(())
        }
        InstallKind::Bare => {
            let mut perms = std::fs::metadata(path)
                .map_err(|e| format!("stat update: {}", e))?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(path, perms)
                .map_err(|e| format!("chmod update: {}", e))?;

            let check = Command::new(path)
                .arg("--version")
                .output()
                .map_err(|e| format!("failed to verify new binary: {}", e))?;
            if !check.status.success() {
                return Err(format!("new binary --version failed ({})", check.status));
            }
            let out = String::from_utf8_lossy(&check.stdout);
            if !out.contains(version) {
                return Err(format!(
                    "new binary version mismatch: expected {}, got '{}'",
                    version,
                    out.trim()
                ));
            }

            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {}", e))?;
            std::fs::rename(path, &exe)
                .map_err(|e| format!("rename {} -> {}: {}", path.display(), exe.display(), e))?;

            // Normalize config using the new binary (adds new template keys with a single .bak).
            let cfg_to_norm = config_path.or_else(|| {
                let p = "/etc/yggdrasil/yggdrasil.toml";
                Path::new(p).exists().then_some(p)
            });
            if let Some(cfg) = cfg_to_norm {
                if Path::new(cfg).exists() {
                    if let Err(e) = Command::new(&exe)
                        .arg(format!("--normalize-inplace={}", cfg))
                        .status()
                    {
                        tracing::warn!("auto_update: failed to normalize {}: {}", cfg, e);
                    }
                }
            }

            // Trigger service restart outside our cgroup where available.
            if Command::new("systemd-run")
                .args([
                    "--no-block",
                    "/bin/sh",
                    "-c",
                    "sleep 1; systemctl restart yggdrasil",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                return Ok(());
            }
            if Path::new("/etc/init.d/yggdrasil").exists() {
                let _ = Command::new("/bin/sh")
                    .args(["-c", "sleep 1; /etc/init.d/yggdrasil restart"])
                    .spawn();
            }
            Ok(())
        }
        InstallKind::Msi => Err("unsupported update package kind on Unix".to_string()),
    }
}

#[cfg(all(feature = "auto-peers", not(any(windows, unix))))]
fn apply_update(
    _path: &Path,
    _version: &str,
    _kind: InstallKind,
    _config_path: Option<&str>,
    _interactive: bool,
) -> Result<(), String> {
    Err("auto-update install not supported on this platform".to_string())
}

// ---------------------------------------------------------------------------
// Minimal HTTPS client with redirect following and streaming SHA-256
// ---------------------------------------------------------------------------

#[cfg(feature = "auto-peers")]
fn https_client_config() -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    use std::sync::Arc;
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|e| format!("rustls config: {}", e))?
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(feature = "auto-peers")]
async fn open_https_response(
    initial_url: &str,
) -> Result<
    (
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        Vec<u8>,
        bool,
        Option<u64>,
    ),
    String,
> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use url::Url;

    let mut current = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let url = Url::parse(&current).map_err(|e| format!("bad url: {}", e))?;
        if url.scheme() != "https" {
            return Err(format!("refusing non-HTTPS URL: {}", current));
        }
        let host = url.host_str().ok_or("missing host")?.to_string();
        let port = url.port_or_known_default().ok_or("missing port")?;
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        let path_and_query = if path_and_query.is_empty() {
            "/".to_string()
        } else {
            path_and_query
        };

        let target = format!("{}:{}", host, port);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: yggdrasil-ng/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path_and_query,
            host,
            env!("CARGO_PKG_VERSION")
        );

        let tcp = tokio::net::TcpStream::connect(&target)
            .await
            .map_err(|e| format!("connect {}: {}", target, e))?;
        let tls_cfg = https_client_config()?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let sni = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid server name: {}", host))?;
        let mut tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("tls {}: {}", host, e))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;

        // Read until end of HTTP headers (\r\n\r\n).
        let mut hdr_buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let n = tls.read(&mut tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("malformed HTTP response (EOF in headers)".to_string());
            }
            hdr_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if hdr_buf.len() > 64 * 1024 {
                return Err("HTTP headers too large".to_string());
            }
        };

        let header_str = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
        let body_prefix = hdr_buf[hdr_end + 4..].to_vec();

        let status = header_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("location").then(|| v.trim())
                })
                .ok_or("redirect without Location header")?;
            let next_url = url.join(loc).map_err(|e| format!("bad redirect: {}", e))?;
            current = next_url.to_string();
            continue;
        }

        if !(200..300).contains(&status) {
            return Err(format!("HTTP {} from {}", status, current));
        }

        let is_chunked = header_str.lines().any(|l| {
            let Some((k, v)) = l.split_once(':') else {
                return false;
            };
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        let content_len = header_str.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<u64>().ok())
                .flatten()
        });

        return Ok((tls, body_prefix, is_chunked, content_len));
    }

    Err(format!("too many redirects for {}", initial_url))
}

#[cfg(feature = "auto-peers")]
async fn stream_body<F>(
    tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    prefix: Vec<u8>,
    is_chunked: bool,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<u64, String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    use tokio::io::AsyncReadExt;

    let mut total: u64 = 0;
    let mut emit = |data: &[u8]| -> Result<(), String> {
        total = total.saturating_add(data.len() as u64);
        if total > max_bytes {
            return Err(format!("download exceeded max size ({} bytes)", max_bytes));
        }
        on_chunk(data)
    };

    if !is_chunked {
        if !prefix.is_empty() {
            emit(&prefix)?;
        }
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            emit(&buf[..n])?;
        }
        return Ok(total);
    }

    // Incremental chunked transfer decoding.
    let mut buf = prefix;
    let mut read_tmp = vec![0u8; 32 * 1024];
    loop {
        let size_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = tls.read(&mut read_tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF in chunk size".to_string());
            }
            buf.extend_from_slice(&read_tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..size_end])
            .map_err(|_| "invalid chunk size utf8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid chunk size '{}'", size_line))?;
        buf.drain(..size_end + 2);
        if chunk_len == 0 {
            break;
        }
        let mut rem = chunk_len;
        while rem > 0 {
            if buf.is_empty() {
                let n = tls.read(&mut read_tmp).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("unexpected EOF in chunk body".to_string());
                }
                buf.extend_from_slice(&read_tmp[..n]);
            }
            let take = rem.min(buf.len());
            emit(&buf[..take])?;
            buf.drain(..take);
            rem -= take;
        }
        while buf.len() < 2 {
            let n = tls.read(&mut read_tmp).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF after chunk body".to_string());
            }
            buf.extend_from_slice(&read_tmp[..n]);
        }
        buf.drain(..2);
    }
    Ok(total)
}

#[cfg(feature = "auto-peers")]
async fn https_get_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    tokio::time::timeout(HTTP_TIMEOUT, async {
        let (mut tls, prefix, is_chunked, _cl) = open_https_response(url).await?;
        let mut out = Vec::new();
        stream_body(&mut tls, prefix, is_chunked, max_bytes as u64, |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        Ok(out)
    })
    .await
    .map_err(|_| format!("timeout fetching {}", url))?
}

#[cfg(feature = "auto-peers")]
async fn https_download_to_file(
    url: &str,
    dest: &Path,
    max_bytes: u64,
) -> Result<(u64, String), String> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    tokio::time::timeout(HTTP_TIMEOUT, async {
        let (mut tls, prefix, is_chunked, _cl) = open_https_response(url).await?;
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
            }
        }
        let mut file = std::fs::File::create(dest)
            .map_err(|e| format!("create {}: {}", dest.display(), e))?;
        let mut hasher = Sha256::new();
        let written = stream_body(&mut tls, prefix, is_chunked, max_bytes, |chunk| {
            file.write_all(chunk)
                .map_err(|e| format!("write {}: {}", dest.display(), e))?;
            hasher.update(chunk);
            Ok(())
        })
        .await?;
        file.flush()
            .map_err(|e| format!("flush {}: {}", dest.display(), e))?;
        Ok((written, hex::encode(hasher.finalize())))
    })
    .await
    .map_err(|_| format!("timeout downloading {}", url))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn parse_interval_variants() {
        assert_eq!(parse_update_interval("").unwrap(), None);
        assert_eq!(parse_update_interval("0").unwrap(), None);
        assert_eq!(
            parse_update_interval("7d").unwrap(),
            Some(Duration::from_secs(7 * 86400))
        );
        assert_eq!(
            parse_update_interval("1w").unwrap(),
            Some(Duration::from_secs(7 * 86400))
        );
        assert_eq!(
            parse_update_interval("1d12h").unwrap(),
            Some(Duration::from_secs(36 * 3600))
        );
        assert_eq!(
            parse_update_interval("3600").unwrap(),
            Some(Duration::from_secs(3600))
        );
        assert!(parse_update_interval("10s").is_err());
        assert!(parse_update_interval("abc").is_err());
        assert!(parse_update_interval("7d12").is_err());
    }

    #[test]
    fn semver_comparison() {
        assert!(is_newer_version("0.4.6", "0.4.5"));
        assert!(is_newer_version("v0.5.0", "0.4.9"));
        assert!(is_newer_version("1.0.0", "0.99.99"));
        assert!(!is_newer_version("0.4.5", "0.4.5"));
        assert!(!is_newer_version("0.4.4", "0.4.5"));
        assert!(!is_newer_version("0.4.6-rc1", "0.4.5"));
    }

    #[test]
    fn signature_verification_roundtrip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let msg = br#"{"version":"0.4.6","assets":{}}"#;
        let sig = sk.sign(msg);
        assert!(verify_signature_with_key(&pk_hex, msg, &sig.to_bytes()).is_ok());
        assert!(verify_signature_with_key(&pk_hex, b"tampered", &sig.to_bytes()).is_err());
        assert!(verify_signature_with_key(&pk_hex, msg, &[0u8; 10]).is_err());
    }
}
