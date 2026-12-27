use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn atomic_write_public(path: &Path, bytes: &[u8], private_mode: bool) -> std::io::Result<()> {
    atomic_write(path, bytes, private_mode)
}

fn atomic_write(path: &Path, bytes: &[u8], private_mode: bool) -> std::io::Result<()> {
    atomic_write_with(path, private_mode, |f| f.write_all(bytes))
}

fn atomic_write_with<F>(path: &Path, private_mode: bool, writer: F) -> std::io::Result<()>
where
    F: FnOnce(&mut fs::File) -> std::io::Result<()>,
{
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_private_dir(parent)?;
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let mut created = None;
    for attempt in 0u32..8 {
        let tmp_name = format!(".{base}.tmp.{pid}.{nanos}.{attempt}");
        let tmp_path = parent.join(tmp_name);
        let open_res = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                if private_mode {
                    opts.mode(0o600);
                }
                opts.open(&tmp_path)
            }
            #[cfg(not(unix))]
            {
                let _ = private_mode;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
            }
        };
        match open_res {
            Ok(f) => {
                created = Some((tmp_path, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let Some((tmp_path, mut f)) = created else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to create unique temp file",
        ));
    };
    let res = (|| {
        writer(&mut f)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Ok(dir_f) = fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

use crate::model::{
    BgFitMode, DomainStrategy, Node, OrbShape, RouteRule, RuleAction,
    SubscriptionEntry, TunnelMode, UtlsFingerprint, XrayLogLevel,
};

#[derive(Clone, Debug)]
pub struct PersistedState {
    pub bg_name: Option<String>,
    pub xray_path: Option<String>,
    pub sub_url: Option<String>,
    pub sub_name: Option<String>,
    pub sub_used_gb: Option<f32>,
    pub sub_remaining_gb: Option<f32>,
    pub sub_total_gb: Option<f32>,
    pub panel_alpha_pct: f32,
    pub panel_blur_px: f32,
    pub bg_dim_pct: f32,
    pub fit_mode: BgFitMode,
    pub corner_radius: f32,
    pub orb_shape: OrbShape,
    pub orb_size: f32,
    pub orb_offset_x: f32,
    pub orb_offset_y: f32,
    pub orb_locked: bool,
    pub ui_scale_pct: f32,
    pub sidebar_collapsed: bool,
    pub node_card_hidden: bool,
    pub setting_autostart: bool,
    pub start_minimized: bool,
    pub minimize_to_tray_on_close: bool,
    pub remember_connection: bool,
    pub was_connected: bool,
    pub auto_reconnect: bool,
    pub auto_ping_on_start: bool,
    pub ping_yellow_ms: u32,
    pub ping_red_ms: u32,
    pub hidden_node_ids: Vec<String>,
    pub show_hidden_nodes: bool,
    pub show_emojis: bool,
    pub show_tooltips: bool,
    pub language: Option<String>,
    pub hide_ips: bool,
    pub setting_fakedns: bool,
    pub setting_ipv6: bool,
    pub send_hwid: bool,
    pub setting_kill_switch: bool,
    pub tun_authorized: bool,
    pub domain_strategy: DomainStrategy,
    pub default_outbound: RuleAction,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub xray_log_level: XrayLogLevel,
    pub default_fingerprint: UtlsFingerprint,
    pub dns_servers: String,
    pub tun_name: String,
    pub tun_mtu: u16,
    pub mux_concurrency: u16,
    pub sniffing_route_only: bool,
    pub selected_id: String,
    pub tunnel_mode: TunnelMode,
    pub opt_sniffing: bool,
    pub opt_adblock: bool,
    pub opt_mux: bool,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            bg_name: None,
            xray_path: None,
            sub_url: None,
            sub_name: None,
            sub_used_gb: None,
            sub_remaining_gb: None,
            sub_total_gb: None,
            panel_alpha_pct: 62.0,
            panel_blur_px: 18.0,
            bg_dim_pct: 15.0,
            fit_mode: BgFitMode::Cover,
            corner_radius: 12.0,
            orb_shape: OrbShape::Circle,
            orb_size: 100.0,
            orb_offset_x: 0.0,
            orb_offset_y: 0.0,
            orb_locked: false,
            ui_scale_pct: 100.0,
            sidebar_collapsed: false,
            node_card_hidden: false,
            setting_autostart: false,
            start_minimized: false,
            minimize_to_tray_on_close: true,
            remember_connection: true,
            was_connected: false,
            auto_reconnect: true,
            auto_ping_on_start: true,
            ping_yellow_ms: 40,
            ping_red_ms: 100,
            hidden_node_ids: Vec::new(),
            show_hidden_nodes: false,
            show_emojis: true,
            show_tooltips: true,
            language: None,
            hide_ips: false,
            setting_fakedns: true,
            setting_ipv6: true,
            send_hwid: false,
            setting_kill_switch: false,
            tun_authorized: false,
            domain_strategy: DomainStrategy::AsIs,
            default_outbound: RuleAction::Proxy,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            xray_log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1, 8.8.8.8".into(),
            tun_name: "animeshield0".into(),
            tun_mtu: 1500,
            mux_concurrency: 8,
            sniffing_route_only: true,
            selected_id: "jp".into(),
            tunnel_mode: TunnelMode::Tun,
            opt_sniffing: true,
            opt_adblock: true,
            opt_mux: false,
        }
    }
}

pub fn sync_autostart_desktop_entry(enabled: bool) {
    #[cfg(target_os = "linux")]
    {
        let autostart_dir = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            PathBuf::from(xdg).join("autostart")
        } else if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            PathBuf::from(home).join(".config").join("autostart")
        } else {
            return;
        };

        let desktop_file = autostart_dir.join("animeshield.desktop");
        if !enabled {
            let _ = fs::remove_file(desktop_file);
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        if fs::create_dir_all(&autostart_dir).is_err() {
            return;
        }
        let exe_str = exe.display().to_string();
        let exec_line = if exe_str.contains(' ') {
            format!("\"{}\"", exe_str.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            exe_str
        };
        let entry = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=AnimeShield\n\
             Comment=Tokyo Night Xray Client\n\
             Exec={exec_line}\n\
             Terminal=false\n\
             Categories=Network;\n"
        );
        if fs::read_to_string(&desktop_file).ok().as_deref() != Some(entry.as_str()) {
            let _ = atomic_write(&desktop_file, entry.as_bytes(), false);
        }
    }
    #[cfg(target_os = "windows")]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = r"Software\Microsoft\Windows\CurrentVersion\Run";
        if !enabled {
            if let Ok(key) = hkcu.open_subkey_with_flags(key_path, winreg::enums::KEY_SET_VALUE) {
                let _ = key.delete_value("AnimeShield");
            }
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        if let Ok((key, _)) = hkcu.create_subkey(key_path) {
            let value = format!("\"{}\"", exe.display());
            let _ = key.set_value("AnimeShield", &value);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let _ = enabled;
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("animeshield");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("animeshield");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".config").join("animeshield");
        }
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir().join(format!("animeshield-{uid}"))
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("animeshield")
    }
}

fn settings_path() -> PathBuf {
    app_data_dir().join("settings.cfg")
}

fn runtime_path() -> PathBuf {
    app_data_dir().join("runtime.cfg")
}

/// Persists daemon-owned runtime state separately from GUI settings to prevent lost updates.
pub fn save_runtime_state(state: &PersistedState) {
    let sub_used = state
        .sub_used_gb
        .map(|v| format!("{v:.3}"))
        .unwrap_or_default();
    let sub_rem = state
        .sub_remaining_gb
        .map(|v| format!("{v:.3}"))
        .unwrap_or_default();
    let sub_tot = state
        .sub_total_gb
        .map(|v| format!("{v:.3}"))
        .unwrap_or_default();
    let content = format!(
        "was_connected={}\n\
         tun_authorized={}\n\
         sub_used_gb={sub_used}\n\
         sub_remaining_gb={sub_rem}\n\
         sub_total_gb={sub_tot}\n",
        state.was_connected, state.tun_authorized
    );
    let _ = atomic_write(&runtime_path(), content.as_bytes(), true);
}

fn apply_runtime_state(state: &mut PersistedState) {
    let Ok(raw) = fs::read_to_string(runtime_path()) else {
        return;
    };
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "was_connected" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.was_connected = b;
                }
            }
            "tun_authorized" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.tun_authorized = b;
                }
            }
            "sub_used_gb" => {
                state.sub_used_gb = if v.is_empty() {
                    None
                } else {
                    v.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0)
                };
            }
            "sub_remaining_gb" => {
                state.sub_remaining_gb = if v.is_empty() {
                    None
                } else {
                    v.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0)
                };
            }
            "sub_total_gb" => {
                state.sub_total_gb = if v.is_empty() {
                    None
                } else {
                    v.parse::<f32>().ok().filter(|v| v.is_finite() && *v > 0.0)
                };
            }
            _ => {}
        }
    }
}

fn background_path() -> PathBuf {
    app_data_dir().join("background.img")
}

fn subscriptions_path() -> PathBuf {
    app_data_dir().join("subscriptions.json")
}

/// Saves subscriptions encrypted with AES-256-GCM (via OS keyring / local key).
pub fn save_subscriptions(subs: &[SubscriptionEntry]) {
    if let Ok(json) = serde_json::to_string(subs) {
        match crate::crypto::try_encrypt_string(&json) {
            Ok(encrypted) => {
                let _ = atomic_write(&subscriptions_path(), encrypted.as_bytes(), true);
            }
            Err(e) => {
                eprintln!("animeshield: refusing to save subscriptions in plaintext: {e}");
            }
        }
    }
}

/// Loads subscriptions (decrypting if encrypted, transparently supporting legacy plaintext).
pub fn load_subscriptions() -> Vec<SubscriptionEntry> {
    let Ok(raw) = fs::read_to_string(subscriptions_path()) else {
        return Vec::new();
    };
    let Some(plain) = crate::crypto::decrypt_string(raw.trim()) else {
        return Vec::new();
    };
    serde_json::from_str(&plain).unwrap_or_default()
}

fn bg_cache_path() -> PathBuf {
    app_data_dir().join("bg_cache.bin")
}

fn bg_blur_cache_path() -> PathBuf {
    app_data_dir().join("bg_blur.bin")
}

pub fn save_bg_blur_cache(thumb_w: u32, thumb_h: u32, blur_px: f32, blur_rgba: &[u8]) {
    let Some(expected) = (thumb_w as usize)
        .checked_mul(thumb_h as usize)
        .and_then(|v| v.checked_mul(4))
    else {
        return;
    };
    if blur_rgba.len() != expected || !blur_px.is_finite() || blur_px < 0.0 {
        return;
    }
    let _ = atomic_write_with(&bg_blur_cache_path(), false, |f| {
        f.write_all(b"ABB1")?;
        f.write_all(&thumb_w.to_le_bytes())?;
        f.write_all(&thumb_h.to_le_bytes())?;
        f.write_all(&blur_px.to_le_bytes())?;
        f.write_all(blur_rgba)
    });
}

pub fn load_bg_blur_cache() -> Option<(u32, u32, f32, Vec<u8>)> {
    const MAX_BLUR_BYTES: u64 = 16 * 1024 * 1024;
    let path = bg_blur_cache_path();
    let meta = fs::metadata(&path).ok()?;
    // Reject stale blur cache if bg_cache.bin is strictly newer (crash between the two writes).
    if let Ok(cache_meta) = fs::metadata(bg_cache_path())
        && let (Ok(blur_mtime), Ok(cache_mtime)) = (meta.modified(), cache_meta.modified())
        && blur_mtime < cache_mtime
    {
        return None;
    }
    if meta.len() < 16 || meta.len() > MAX_BLUR_BYTES {
        return None;
    }
    use std::io::Read as _;
    let mut f = fs::File::open(&path).ok()?;
    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"ABB1" {
        return None;
    }
    let w = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
    let h = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
    let blur_px = f32::from_le_bytes(hdr[12..16].try_into().ok()?);
    if w == 0 || h == 0 || !blur_px.is_finite() || blur_px < 0.0 {
        return None;
    }
    let expected = (w as usize).checked_mul(h as usize)?.checked_mul(4)?;
    if meta.len() != 16u64.checked_add(expected as u64)? {
        return None;
    }
    let mut rgba = vec![0u8; expected];
    f.read_exact(&mut rgba).ok()?;
    Some((w, h, blur_px, rgba))
}

fn custom_nodes_path() -> PathBuf {
    app_data_dir().join("nodes.json")
}

fn route_rules_path() -> PathBuf {
    app_data_dir().join("routing.json")
}

pub fn save_route_rules(rules: &[RouteRule]) {
    if let Ok(json) = serde_json::to_string_pretty(rules) {
        let _ = atomic_write(&route_rules_path(), json.as_bytes(), true);
    }
}

fn backup_corrupt_file(path: &Path) {
    let mut bak = path.with_extension("corrupt");
    if bak.exists() {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        bak = path.with_extension(format!("corrupt.{ts}"));
    }
    let _ = fs::copy(path, bak);
}

pub fn load_route_rules() -> Option<Vec<RouteRule>> {
    let path = route_rules_path();
    let raw = fs::read_to_string(&path).ok()?;
    match serde_json::from_str::<Vec<RouteRule>>(&raw) {
        Ok(mut rules) => {
            let mut migrated = false;
            for r in &mut rules {
                if r.normalize_ip_domain_fields() {
                    r.match_expr = r.display_summary();
                    migrated = true;
                }
            }
            if migrated {
                save_route_rules(&rules);
            }
            Some(rules)
        }
        Err(e) => {
            eprintln!("animeshield: failed to parse {}: {e}", path.display());
            backup_corrupt_file(&path);
            None
        }
    }
}

pub fn runtime_config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn write_runtime_config(cfg: &serde_json::Value) -> std::io::Result<PathBuf> {
    let path = runtime_config_path();
    let pretty = serde_json::to_string_pretty(cfg).map_err(std::io::Error::other)?;
    atomic_write(&path, pretty.as_bytes(), true)?;
    Ok(path)
}

pub fn save_custom_nodes(nodes: &[Node]) {
    if let Ok(json) = serde_json::to_string_pretty(nodes) {
        let _ = atomic_write(&custom_nodes_path(), json.as_bytes(), true);
    }
}

pub fn load_custom_nodes() -> Vec<Node> {
    let path = custom_nodes_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut nodes: Vec<Node> = match serde_json::from_str(&raw) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("animeshield: failed to parse {}: {e}", path.display());
            backup_corrupt_file(&path);
            return Vec::new();
        }
    };
    for n in &mut nodes {
        if n.ping == 999 {
            n.ping = crate::xray::PING_UNREACHABLE;
        }
    }
    nodes
}

#[derive(Clone, Debug)]
pub struct BgCache {
    pub sharp_w: u32,
    pub sharp_h: u32,
    pub sharp_rgba: Vec<u8>,
    pub thumb_w: u32,
    pub thumb_h: u32,
    pub thumb_rgba: Vec<u8>,
    pub blur_px: f32,
    pub blur_rgba: Vec<u8>,
}

pub fn save_bg_cache(cache: &BgCache) {
    let dir = app_data_dir();
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let Some(expected_sharp) = (cache.sharp_w as usize)
        .checked_mul(cache.sharp_h as usize)
        .and_then(|v| v.checked_mul(4))
    else {
        return;
    };
    let Some(expected_thumb) = (cache.thumb_w as usize)
        .checked_mul(cache.thumb_h as usize)
        .and_then(|v| v.checked_mul(4))
    else {
        return;
    };
    if cache.sharp_rgba.len() != expected_sharp
        || cache.thumb_rgba.len() != expected_thumb
        || cache.blur_rgba.len() != expected_thumb
    {
        return;
    }

    let _ = atomic_write_with(&bg_cache_path(), false, |f| {
        let mut bw = std::io::BufWriter::new(f);
        bw.write_all(b"ASB1")?;
        bw.write_all(&cache.sharp_w.to_le_bytes())?;
        bw.write_all(&cache.sharp_h.to_le_bytes())?;
        bw.write_all(&cache.thumb_w.to_le_bytes())?;
        bw.write_all(&cache.thumb_h.to_le_bytes())?;
        bw.write_all(&cache.blur_px.to_le_bytes())?;
        bw.write_all(&cache.sharp_rgba)?;
        bw.write_all(&cache.thumb_rgba)?;
        bw.write_all(&cache.blur_rgba)?;
        bw.flush()
    });
}

pub fn load_bg_cache() -> Option<BgCache> {
    use std::io::Read;

    const MAX_BG_CACHE_BYTES: u64 = 64 * 1024 * 1024;
    let path = bg_cache_path();
    let mut f = fs::File::open(&path).ok()?;
    let meta = f.metadata().ok()?;
    if meta.len() < 24 || meta.len() > MAX_BG_CACHE_BYTES {
        return None;
    }
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"ASB1" {
        return None;
    }
    let sharp_w = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
    let sharp_h = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
    let thumb_w = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
    let thumb_h = u32::from_le_bytes(hdr[16..20].try_into().ok()?);
    let blur_px = f32::from_le_bytes(hdr[20..24].try_into().ok()?);
    if sharp_w == 0 || sharp_h == 0 || thumb_w == 0 || thumb_h == 0 {
        return None;
    }
    if !blur_px.is_finite() || blur_px < 0.0 {
        return None;
    }

    let sharp_len = (sharp_w as usize).checked_mul(sharp_h as usize)?.checked_mul(4)?;
    let thumb_len = (thumb_w as usize).checked_mul(thumb_h as usize)?.checked_mul(4)?;
    let total = 24usize.checked_add(sharp_len)?.checked_add(thumb_len.checked_mul(2)?)?;
    if meta.len() != total as u64 {
        return None;
    }

    let mut sharp_rgba = vec![0u8; sharp_len];
    f.read_exact(&mut sharp_rgba).ok()?;
    let mut thumb_rgba = vec![0u8; thumb_len];
    f.read_exact(&mut thumb_rgba).ok()?;
    let mut blur_rgba = vec![0u8; thumb_len];
    f.read_exact(&mut blur_rgba).ok()?;

    Some(BgCache {
        sharp_w,
        sharp_h,
        sharp_rgba,
        thumb_w,
        thumb_h,
        thumb_rgba,
        blur_px,
        blur_rgba,
    })
}

pub fn load_bg_thumb_rgba() -> Option<(u32, u32, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};

    const MAX_BG_CACHE_BYTES: u64 = 64 * 1024 * 1024;
    let path = bg_cache_path();
    let mut f = fs::File::open(&path).ok()?;
    let meta = f.metadata().ok()?;
    if meta.len() < 24 || meta.len() > MAX_BG_CACHE_BYTES {
        return None;
    }
    let mut hdr = [0u8; 24];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"ASB1" {
        return None;
    }
    let sharp_w = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
    let sharp_h = u32::from_le_bytes(hdr[8..12].try_into().ok()?);
    let thumb_w = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
    let thumb_h = u32::from_le_bytes(hdr[16..20].try_into().ok()?);
    if sharp_w == 0 || sharp_h == 0 || thumb_w == 0 || thumb_h == 0 {
        return None;
    }
    let sharp_len = (sharp_w as usize).checked_mul(sharp_h as usize)?.checked_mul(4)?;
    let thumb_len = (thumb_w as usize).checked_mul(thumb_h as usize)?.checked_mul(4)?;
    let total = 24usize.checked_add(sharp_len)?.checked_add(thumb_len.checked_mul(2)?)?;
    if meta.len() != total as u64 {
        return None;
    }

    f.seek(SeekFrom::Start(24 + sharp_len as u64)).ok()?;
    let mut thumb_rgba = vec![0u8; thumb_len];
    f.read_exact(&mut thumb_rgba).ok()?;
    Some((thumb_w, thumb_h, thumb_rgba))
}

pub fn save_background_bytes(bytes: &[u8]) -> std::io::Result<()> {
    atomic_write(&background_path(), bytes, false)
}

#[allow(dead_code)]
pub fn load_background_bytes() -> Option<Vec<u8>> {
    fs::read(background_path()).ok()
}

pub fn clear_background_file() {
    let _ = fs::remove_file(background_path());
    let _ = fs::remove_file(bg_cache_path());
    let _ = fs::remove_file(bg_blur_cache_path());
}

pub fn save_state(state: &PersistedState) {
    let dir = app_data_dir();
    if fs::create_dir_all(&dir).is_err() {
        return;
    }

    let fit = match state.fit_mode {
        BgFitMode::Cover => "cover",
        BgFitMode::Contain => "contain",
    };
    let mode = match state.tunnel_mode {
        TunnelMode::Tun => "tun",
        TunnelMode::SystemProxy => "system_proxy",
        TunnelMode::Manual => "manual",
    };
    let strategy = match state.domain_strategy {
        DomainStrategy::AsIs => "asis",
        DomainStrategy::IPIfNonMatch => "ip_if_non_match",
        DomainStrategy::IPOnDemand => "ip_on_demand",
    };
    let def_out = match state.default_outbound {
        RuleAction::Direct => "direct",
        _ => "proxy",
    };
    let log_lvl = state.xray_log_level.as_xray_str();
    let fp = state.default_fingerprint.as_xray_str();
    let dns = state.dns_servers.replace(['\n', '\r'], " ");
    let tun_name = state.tun_name.replace(['\n', '\r'], "");
    let bg_name = state
        .bg_name
        .as_deref()
        .unwrap_or("")
        .replace(['\n', '\r'], " ");
    let xray_path = state
        .xray_path
        .as_deref()
        .unwrap_or("")
        .replace(['\n', '\r'], " ");
    let sub_url = state
        .sub_url
        .as_deref()
        .map(|s| s.replace(['\n', '\r'], ""))
        .filter(|s| !s.is_empty())
        .map(|s| crate::crypto::encrypt_string(&s))
        .unwrap_or_default();
    let sub_name = state
        .sub_name
        .as_deref()
        .unwrap_or("")
        .replace(['\n', '\r'], " ");
    let language = state
        .language
        .as_deref()
        .unwrap_or("auto")
        .replace(['\n', '\r'], "");
    let hidden_ids = state
        .hidden_node_ids
        .iter()
        .map(|s| s.replace([',', '\n', '\r'], ""))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");

    let content = format!(
        "bg_name={bg_name}\n\
         xray_path={xray_path}\n\
         sub_url={sub_url}\n\
         sub_name={sub_name}\n\
         panel_alpha_pct={:.2}\n\
         panel_blur_px={:.2}\n\
         bg_dim_pct={:.2}\n\
         fit_mode={fit}\n\
         corner_radius={:.2}\n\
         orb_shape={}\n\
         orb_size={:.1}\n\
         orb_offset_x={:.3}\n\
         orb_offset_y={:.3}\n\
         orb_locked={}\n\
         ui_scale_pct={:.2}\n\
         sidebar_collapsed={}\n\
         node_card_hidden={}\n\
         setting_autostart={}\n\
         start_minimized={}\n\
         minimize_to_tray_on_close={}\n\
         remember_connection={}\n\
         auto_reconnect={}\n\
         auto_ping_on_start={}\n\
         ping_yellow_ms={}\n\
         ping_red_ms={}\n\
         hidden_node_ids={hidden_ids}\n\
         show_hidden_nodes={}\n\
         show_emojis={}\n\
         show_tooltips={}\n\
         language={language}\n\
         hide_ips={}\n\
         setting_fakedns={}\n\
         setting_ipv6={}\n\
         send_hwid={}\n\
         setting_kill_switch={}\n\
         domain_strategy={strategy}\n\
         default_outbound={def_out}\n\
         socks_port={}\n\
         http_port={}\n\
         allow_lan={}\n\
         xray_log_level={log_lvl}\n\
         default_fingerprint={fp}\n\
         dns_servers={dns}\n\
         tun_name={tun_name}\n\
         tun_mtu={}\n\
         mux_concurrency={}\n\
         sniffing_route_only={}\n\
         selected_id={}\n\
         tunnel_mode={mode}\n\
         opt_sniffing={}\n\
         opt_adblock={}\n\
         opt_mux={}\n",
        state.panel_alpha_pct,
        state.panel_blur_px,
        state.bg_dim_pct,
        state.corner_radius,
        state.orb_shape.as_str(),
        state.orb_size,
        state.orb_offset_x,
        state.orb_offset_y,
        state.orb_locked,
        state.ui_scale_pct,
        state.sidebar_collapsed,
        state.node_card_hidden,
        state.setting_autostart,
        state.start_minimized,
        state.minimize_to_tray_on_close,
        state.remember_connection,
        state.auto_reconnect,
        state.auto_ping_on_start,
        state.ping_yellow_ms,
        state.ping_red_ms,
        state.show_hidden_nodes,
        state.show_emojis,
        state.show_tooltips,
        state.hide_ips,
        state.setting_fakedns,
        state.setting_ipv6,
        state.send_hwid,
        state.setting_kill_switch,
        state.socks_port,
        state.http_port,
        state.allow_lan,
        state.tun_mtu,
        state.mux_concurrency,
        state.sniffing_route_only,
        state.selected_id.replace(['\n', '\r'], ""),
        state.opt_sniffing,
        state.opt_adblock,
        state.opt_mux,
    );

    let _ = atomic_write(&settings_path(), content.as_bytes(), true);
}

pub fn load_state() -> PersistedState {
    let mut state = PersistedState::default();
    let Ok(raw) = fs::read_to_string(settings_path()) else {
        apply_runtime_state(&mut state);
        return state;
    };

    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "bg_name" => {
                state.bg_name = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
            "xray_path" => {
                state.xray_path = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
            "sub_url" => {
                state.sub_url = if v.is_empty() {
                    None
                } else {
                    crate::crypto::decrypt_string(v).filter(|s| !s.is_empty())
                };
            }
            "sub_name" => {
                state.sub_name = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
            "sub_used_gb" => {
                state.sub_used_gb = v.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0);
            }
            "sub_remaining_gb" => {
                state.sub_remaining_gb = v.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0);
            }
            "sub_total_gb" => {
                state.sub_total_gb = v.parse::<f32>().ok().filter(|v| v.is_finite() && *v > 0.0);
            }
            "panel_alpha_pct" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.panel_alpha_pct = n.clamp(15.0, 95.0);
                }
            }
            "panel_blur_px" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.panel_blur_px = n.clamp(0.0, 40.0);
                }
            }
            "bg_dim_pct" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.bg_dim_pct = n.clamp(0.0, 80.0);
                }
            }
            "fit_mode" => {
                state.fit_mode = match v {
                    "contain" => BgFitMode::Contain,
                    _ => BgFitMode::Cover,
                };
            }
            "corner_radius" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.corner_radius = n.clamp(0.0, 24.0);
                }
            }
            "orb_shape" => {
                state.orb_shape = OrbShape::from_str_lossy(v);
            }
            "orb_size" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.orb_size = n.clamp(72.0, 180.0);
                }
            }
            "orb_offset_x" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.orb_offset_x = n.clamp(-1.0, 1.0);
                }
            }
            "orb_offset_y" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.orb_offset_y = n.clamp(-1.0, 1.0);
                }
            }
            "orb_locked" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.orb_locked = b;
                }
            }
            "ui_scale_pct" => {
                if let Ok(n) = v.parse::<f32>()
                    && n.is_finite()
                {
                    state.ui_scale_pct = n.clamp(75.0, 150.0);
                }
            }
            "sidebar_collapsed" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.sidebar_collapsed = b;
                }
            }
            "node_card_hidden" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.node_card_hidden = b;
                }
            }
            "setting_autostart" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.setting_autostart = b;
                }
            }
            "start_minimized" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.start_minimized = b;
                }
            }
            "minimize_to_tray_on_close" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.minimize_to_tray_on_close = b;
                }
            }
            "remember_connection" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.remember_connection = b;
                }
            }
            "was_connected" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.was_connected = b;
                }
            }
            "auto_reconnect" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.auto_reconnect = b;
                }
            }
            "auto_ping_on_start" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.auto_ping_on_start = b;
                }
            }
            "ping_yellow_ms" => {
                if let Ok(ms) = v.parse::<u32>()
                    && ms > 0
                {
                    state.ping_yellow_ms = ms;
                }
            }
            "ping_red_ms" => {
                if let Ok(ms) = v.parse::<u32>()
                    && ms > 0
                {
                    state.ping_red_ms = ms;
                }
            }
            "hidden_node_ids" => {
                state.hidden_node_ids = v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            "show_hidden_nodes" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.show_hidden_nodes = b;
                }
            }
            "show_emojis" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.show_emojis = b;
                }
            }
            "show_tooltips" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.show_tooltips = b;
                }
            }
            "language" => {
                state.language = if v.is_empty() || v == "auto" {
                    None
                } else {
                    Some(v.to_ascii_lowercase())
                };
            }
            "hide_ips" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.hide_ips = b;
                }
            }
            "socks_port" => {
                if let Ok(p) = v.parse::<u16>()
                    && p >= 1024
                {
                    state.socks_port = p;
                }
            }
            "http_port" => {
                if let Ok(p) = v.parse::<u16>()
                    && p >= 1024
                {
                    state.http_port = p;
                }
            }
            "allow_lan" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.allow_lan = b;
                }
            }
            "xray_log_level" => {
                state.xray_log_level = match v {
                    "debug" => XrayLogLevel::Debug,
                    "info" => XrayLogLevel::Info,
                    "error" => XrayLogLevel::Error,
                    "none" => XrayLogLevel::None,
                    _ => XrayLogLevel::Warning,
                };
            }
            "default_fingerprint" => {
                state.default_fingerprint = match v {
                    "firefox" => UtlsFingerprint::Firefox,
                    "safari" => UtlsFingerprint::Safari,
                    "ios" => UtlsFingerprint::Ios,
                    "android" => UtlsFingerprint::Android,
                    "edge" => UtlsFingerprint::Edge,
                    "random" => UtlsFingerprint::Random,
                    "randomized" => UtlsFingerprint::Randomized,
                    _ => UtlsFingerprint::Chrome,
                };
            }
            "dns_servers" => {
                if !v.is_empty() {
                    state.dns_servers = v.to_string();
                }
            }
            "tun_name" => {
                if !v.is_empty() {
                    state.tun_name = v.to_string();
                }
            }
            "tun_mtu" => {
                if let Ok(m) = v.parse::<u16>() {
                    state.tun_mtu = m.clamp(1280, 9000);
                }
            }
            "mux_concurrency" => {
                if let Ok(c) = v.parse::<u16>() {
                    state.mux_concurrency = c.clamp(1, 128);
                }
            }
            "sniffing_route_only" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.sniffing_route_only = b;
                }
            }
            "setting_fakedns" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.setting_fakedns = b;
                }
            }
            "setting_ipv6" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.setting_ipv6 = b;
                }
            }
            "send_hwid" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.send_hwid = b;
                }
            }
            "setting_kill_switch" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.setting_kill_switch = b;
                }
            }
            "tun_authorized" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.tun_authorized = b;
                }
            }
            "domain_strategy" => {
                state.domain_strategy = match v {
                    "ip_if_non_match" => DomainStrategy::IPIfNonMatch,
                    "ip_on_demand" => DomainStrategy::IPOnDemand,
                    _ => DomainStrategy::AsIs,
                };
            }
            "default_outbound" => {
                state.default_outbound = match v {
                    "direct" => RuleAction::Direct,
                    _ => RuleAction::Proxy,
                };
            }
            "selected_id" => {
                if !v.is_empty() {
                    state.selected_id = v.to_string();
                }
            }
            "tunnel_mode" => {
                state.tunnel_mode = match v {
                    "system_proxy" => TunnelMode::SystemProxy,
                    "manual" => TunnelMode::Manual,
                    _ => TunnelMode::Tun,
                };
            }
            "opt_sniffing" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.opt_sniffing = b;
                }
            }
            "opt_adblock" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.opt_adblock = b;
                }
            }
            "opt_mux" => {
                if let Ok(b) = v.parse::<bool>() {
                    state.opt_mux = b;
                }
            }
            _ => {}
        }
    }

    apply_runtime_state(&mut state);

    if state.ping_red_ms < state.ping_yellow_ms {
        state.ping_red_ms = state.ping_yellow_ms;
    }

    if state.sub_url.is_none() {
        state.sub_used_gb = None;
        state.sub_remaining_gb = None;
        state.sub_total_gb = None;
    }

    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_persisted_state_in_temp_xdg() {
        let tmp = std::env::temp_dir().join(format!(
            "animeshield_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        // SAFETY: single-threaded test setting isolated temp XDG_CONFIG_HOME
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &tmp) };

        let state = PersistedState {
            bg_name: Some("wallpaper.webp".into()),
            xray_path: Some("/usr/local/bin/xray".into()),
            sub_url: Some("https://example.com/sub/abc".into()),
            sub_name: Some("MyVPN".into()),
            sub_used_gb: Some(129.5),
            sub_remaining_gb: Some(120.5),
            sub_total_gb: Some(250.0),
            panel_alpha_pct: 48.0,
            panel_blur_px: 24.0,
            bg_dim_pct: 30.0,
            fit_mode: BgFitMode::Contain,
            corner_radius: 16.0,
            orb_shape: OrbShape::Pill,
            orb_size: 132.0,
            orb_offset_x: -0.35,
            orb_offset_y: 0.25,
            orb_locked: true,
            ui_scale_pct: 115.0,
            sidebar_collapsed: true,
            node_card_hidden: true,
            setting_autostart: false,
            start_minimized: true,
            minimize_to_tray_on_close: false,
            remember_connection: false,
            was_connected: true,
            auto_reconnect: false,
            auto_ping_on_start: false,
            ping_yellow_ms: 65,
            ping_red_ms: 180,
            hidden_node_ids: vec!["sg".into(), "us".into()],
            show_hidden_nodes: true,
            show_emojis: false,
            show_tooltips: false,
            language: Some("en".into()),
            hide_ips: true,
            setting_fakedns: true,
            setting_ipv6: false,
            send_hwid: true,
            setting_kill_switch: true,
            tun_authorized: true,
            domain_strategy: DomainStrategy::IPOnDemand,
            default_outbound: RuleAction::Direct,
            socks_port: 10818,
            http_port: 10819,
            allow_lan: true,
            xray_log_level: XrayLogLevel::Info,
            default_fingerprint: UtlsFingerprint::Firefox,
            dns_servers: "9.9.9.9, 1.1.1.1".into(),
            tun_name: "shield0".into(),
            tun_mtu: 1420,
            mux_concurrency: 16,
            sniffing_route_only: false,
            selected_id: "fi".into(),
            tunnel_mode: TunnelMode::Manual,
            opt_sniffing: false,
            opt_adblock: true,
            opt_mux: true,
        };
        save_state(&state);
        save_runtime_state(&state);
        save_background_bytes(b"fake-image-bytes").unwrap();

        let loaded = load_state();
        assert_eq!(loaded.bg_name.as_deref(), Some("wallpaper.webp"));
        assert_eq!(loaded.xray_path.as_deref(), Some("/usr/local/bin/xray"));
        assert_eq!(loaded.sub_url.as_deref(), Some("https://example.com/sub/abc"));
        assert_eq!(loaded.sub_name.as_deref(), Some("MyVPN"));
        assert_eq!(loaded.sub_used_gb, Some(129.5));
        assert_eq!(loaded.sub_remaining_gb, Some(120.5));
        assert_eq!(loaded.sub_total_gb, Some(250.0));
        assert_eq!(loaded.panel_alpha_pct, 48.0);
        assert_eq!(loaded.panel_blur_px, 24.0);
        assert_eq!(loaded.bg_dim_pct, 30.0);
        assert_eq!(loaded.fit_mode, BgFitMode::Contain);
        assert_eq!(loaded.corner_radius, 16.0);
        assert_eq!(loaded.orb_shape, OrbShape::Pill);
        assert_eq!(loaded.orb_size, 132.0);
        assert!((loaded.orb_offset_x - (-0.35)).abs() < 0.002);
        assert!((loaded.orb_offset_y - 0.25).abs() < 0.002);
        assert!(loaded.orb_locked);
        assert_eq!(loaded.ui_scale_pct, 115.0);
        assert!(loaded.sidebar_collapsed);
        assert!(loaded.node_card_hidden);
        assert!(!loaded.setting_autostart);
        assert!(loaded.setting_kill_switch);
        assert!(loaded.tun_authorized);
        assert!(loaded.start_minimized);
        assert!(!loaded.minimize_to_tray_on_close);
        assert!(!loaded.remember_connection);
        assert!(loaded.was_connected);
        assert!(!loaded.auto_reconnect);
        assert!(!loaded.auto_ping_on_start);
        assert_eq!(loaded.ping_yellow_ms, 65);
        assert_eq!(loaded.ping_red_ms, 180);
        assert_eq!(loaded.hidden_node_ids, vec!["sg".to_string(), "us".to_string()]);
        assert!(loaded.show_hidden_nodes);
        assert!(!loaded.show_emojis);
        assert!(!loaded.show_tooltips);
        assert_eq!(loaded.language.as_deref(), Some("en"));
        assert!(loaded.hide_ips);
        assert!(!loaded.setting_ipv6);
        assert!(loaded.send_hwid);
        assert_eq!(loaded.socks_port, 10818);
        assert_eq!(loaded.http_port, 10819);
        assert!(loaded.allow_lan);
        assert_eq!(loaded.xray_log_level, XrayLogLevel::Info);
        assert_eq!(loaded.default_fingerprint, UtlsFingerprint::Firefox);
        assert_eq!(loaded.dns_servers, "9.9.9.9, 1.1.1.1");
        assert_eq!(loaded.tun_name, "shield0");
        assert_eq!(loaded.tun_mtu, 1420);
        assert_eq!(loaded.mux_concurrency, 16);
        assert!(!loaded.sniffing_route_only);
        assert_eq!(loaded.domain_strategy, DomainStrategy::IPOnDemand);
        assert_eq!(loaded.default_outbound, RuleAction::Direct);
        assert_eq!(loaded.selected_id, "fi");
        assert_eq!(loaded.tunnel_mode, TunnelMode::Manual);
        assert!(!loaded.opt_sniffing);
        assert!(loaded.opt_mux);
        assert_eq!(load_background_bytes().as_deref(), Some(b"fake-image-bytes".as_slice()));

        clear_background_file();
        assert!(load_background_bytes().is_none());

        let cache = BgCache {
            sharp_w: 2,
            sharp_h: 1,
            sharp_rgba: vec![255, 0, 0, 255, 0, 255, 0, 255],
            thumb_w: 1,
            thumb_h: 1,
            thumb_rgba: vec![128, 128, 0, 255],
            blur_px: 18.0,
            blur_rgba: vec![120, 120, 0, 255],
        };
        save_bg_cache(&cache);
        let loaded_cache = load_bg_cache().unwrap();
        assert_eq!(loaded_cache.sharp_w, 2);
        assert_eq!(loaded_cache.sharp_h, 1);
        assert_eq!(loaded_cache.sharp_rgba, cache.sharp_rgba);
        assert_eq!(loaded_cache.thumb_rgba, cache.thumb_rgba);
        assert_eq!(loaded_cache.blur_rgba, cache.blur_rgba);
        assert_eq!(loaded_cache.blur_px, 18.0);

        clear_background_file();
        assert!(load_bg_cache().is_none());

        #[cfg(target_os = "linux")]
        {
            let desktop = tmp.join("autostart").join("animeshield.desktop");
            assert!(!desktop.exists());
            sync_autostart_desktop_entry(true);
            assert!(desktop.exists());
            let content = fs::read_to_string(&desktop).unwrap();
            assert!(content.contains("Name=AnimeShield"));
            sync_autostart_desktop_entry(false);
            assert!(!desktop.exists());
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
