use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::Digest;

use crate::model::{
    DomainStrategy, FlagKind, LogLevel, Node, OutboundProtocol, RouteRule, RuleAction,
    TunnelMode, UtlsFingerprint, XrayLogLevel,
};
use crate::storage;

#[cfg(all(target_os = "windows", has_embedded_xray))]
const EMBEDDED_XRAY: &[u8] = include_bytes!("../assets/core/xray.exe");
#[cfg(all(not(target_os = "windows"), has_embedded_xray))]
const EMBEDDED_XRAY: &[u8] = include_bytes!("../assets/core/xray");
#[cfg(not(has_embedded_xray))]
const EMBEDDED_XRAY: &[u8] = &[];
#[cfg(all(target_os = "windows", has_embedded_wintun))]
const EMBEDDED_WINTUN: &[u8] = include_bytes!("../assets/core/wintun.dll");
#[cfg(not(all(target_os = "windows", has_embedded_wintun)))]
const EMBEDDED_WINTUN: &[u8] = &[];
const EMBEDDED_GEOIP: &[u8] = include_bytes!("../assets/core/geoip.dat");
const EMBEDDED_GEOSITE: &[u8] = include_bytes!("../assets/core/geosite.dat");

include!(concat!(env!("OUT_DIR"), "/embedded_hashes.rs"));

static ACTIVE_XRAY_PID: AtomicU32 = AtomicU32::new(0);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(sig: libc::c_int) {
    if !SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let pid = ACTIVE_XRAY_PID.swap(0, Ordering::SeqCst);
    if pid != 0 {
        unsafe {
            // Send SIGTERM first so Xray can clean up TUN interface and routes.
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

pub fn install_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_termination_signal as *const () as libc::sighandler_t,
        );
    }
}

pub struct CoreSyncReport {
    pub updated_files: Vec<String>,
    pub xray_sha256_short: String,
}

pub fn ensure_embedded_core() -> Result<CoreSyncReport, String> {
    let dir = storage::app_data_dir();
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Не удалось создать {}: {e}", dir.display()))?;

    let mut updated_files = Vec::new();
    let xray_path = dir.join(if cfg!(windows) { "xray.exe" } else { "xray" });
    let geoip_path = dir.join("geoip.dat");
    let geosite_path = dir.join("geosite.dat");

    if !EMBEDDED_XRAY.is_empty()
        && sync_embedded_file(
            &xray_path,
            EMBEDDED_XRAY,
            EMBEDDED_XRAY_LEN,
            &EMBEDDED_XRAY_SHA256,
            true,
        )?
    {
        updated_files.push(if cfg!(windows) {
            "xray.exe".into()
        } else {
            "xray".into()
        });
    }

    if !EMBEDDED_WINTUN.is_empty()
        && cfg!(target_os = "windows")
        && sync_embedded_file(
            &dir.join("wintun.dll"),
            EMBEDDED_WINTUN,
            EMBEDDED_WINTUN_LEN,
            &EMBEDDED_WINTUN_SHA256,
            false,
        )?
    {
        updated_files.push("wintun.dll".into());
    }

    if sync_embedded_file(
        &geoip_path,
        EMBEDDED_GEOIP,
        EMBEDDED_GEOIP_LEN,
        &EMBEDDED_GEOIP_SHA256,
        false,
    )? {
        updated_files.push("geoip.dat".into());
    }

    if sync_embedded_file(
        &geosite_path,
        EMBEDDED_GEOSITE,
        EMBEDDED_GEOSITE_LEN,
        &EMBEDDED_GEOSITE_SHA256,
        false,
    )? {
        updated_files.push("geosite.dat".into());
    }

    Ok(CoreSyncReport {
        updated_files,
        xray_sha256_short: hex_prefix(&EMBEDDED_XRAY_SHA256, 6),
    })
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

pub fn validate_tun_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 15 {
        return None;
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(name.to_string())
    } else {
        None
    }
}

pub(crate) fn release_rodata_pages(bytes: &[u8]) {
    #[cfg(target_os = "linux")]
    {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return;
        }
        let page = page as usize;
        let start = bytes.as_ptr() as usize;
        let end = start.saturating_add(bytes.len());
        // Round start UP and end DOWN so we only drop pages fully owned by this blob.
        let aligned_start = start.saturating_add(page - 1) & !(page - 1);
        let aligned_end = end & !(page - 1);
        if aligned_end > aligned_start {
            unsafe {
                libc::madvise(
                    aligned_start as *mut libc::c_void,
                    aligned_end - aligned_start,
                    libc::MADV_DONTNEED,
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bytes;
}

fn sync_embedded_file(
    target: &Path,
    embedded: &[u8],
    expected_len: u64,
    expected_hash: &[u8; 32],
    executable: bool,
) -> Result<bool, String> {
    if target.is_file()
        && fs::metadata(target).is_ok_and(|meta| meta.len() == expected_len)
        && let Ok(disk_hash) = sha256_file(target)
        && &disk_hash == expected_hash
    {
        if executable {
            ensure_executable(target);
        }
        return Ok(false);
    }

    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("core");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut created = None;
    for attempt in 0u32..8 {
        let tmp_name = format!(".{base}.tmp.{pid}.{nanos}.{attempt}");
        let tmp_path = target.with_file_name(tmp_name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(f) => {
                created = Some((tmp_path, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Ошибка создания {}: {e}", tmp_path.display()));
            }
        }
    }
    let Some((tmp_path, mut tmp_file)) = created else {
        return Err(format!("Не удалось создать временный файл для {}", target.display()));
    };
    let write_res = tmp_file.write_all(embedded).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    release_rodata_pages(embedded);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Ошибка записи {}: {e}", tmp_path.display()));
    }
    if executable {
        ensure_executable(&tmp_path);
    }
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Ошибка обновления {}: {e}", target.display()));
    }
    Ok(true)
}

fn ensure_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o111 == 0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub enum CoreEvent {
    Log(LogLevel, String),
}

pub const TUN_HELPER_PATH: &str = "/usr/local/bin/animeshield-xray-tun";
#[cfg_attr(not(unix), allow(dead_code))]
pub const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/49-animeshield-xray.rules";

pub struct CoreConfigParams<'a> {
    pub node: &'a Node,
    pub mode: TunnelMode,
    pub domain_strategy: DomainStrategy,
    pub default_outbound: RuleAction,
    pub rules: &'a [RouteRule],
    pub opt_sniffing: bool,
    pub sniffing_route_only: bool,
    pub opt_adblock: bool,
    pub opt_mux: bool,
    pub mux_concurrency: u16,
    pub fakedns: bool,
    pub ipv6: bool,
    pub kill_switch: bool,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub log_level: XrayLogLevel,
    pub default_fingerprint: UtlsFingerprint,
    pub dns_servers: &'a str,
    pub tun_name: &'a str,
    pub tun_mtu: u16,
    pub has_geoip: bool,
    pub has_geosite: bool,
}

pub struct XrayProcess {
    child: Child,
    stdin_pipe: Option<ChildStdin>,
    pub is_pkexec: bool,
    pub used_helper_install: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub const TUN_LIB_DIR: &str = "/usr/local/lib/animeshield";
#[cfg_attr(not(unix), allow(dead_code))]
pub const TUN_HELPER_MARKER: &str = "# animeshield-tun-helper-v9";

#[cfg(unix)]
fn current_username() -> String {
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_name.is_null() {
            let cstr = std::ffi::CStr::from_ptr((*pw).pw_name);
            if let Ok(s) = cstr.to_str()
                && !s.is_empty()
            {
                return s.to_string();
            }
        }
    }
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default()
}

#[cfg(unix)]
fn is_valid_username(user_name: &str) -> bool {
    !user_name.is_empty()
        && !user_name.starts_with('-')
        && user_name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '@'))
}

#[cfg(unix)]
fn is_root_owned_safe_file(path: &Path) -> Option<fs::Metadata> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return None;
    }
    Some(meta)
}

#[cfg(target_os = "windows")]
fn is_windows_admin() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new("net.exe")
        .arg("session")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

pub fn is_tun_helper_ready(bin_path: &Path, _tun_authorized: bool) -> bool {
    #[cfg(unix)]
    {
        let data_dir = storage::app_data_dir();
        let expected_bin = data_dir.join("xray");
        let root_xray = Path::new(TUN_LIB_DIR).join("xray");
        let helper_path = Path::new(TUN_HELPER_PATH);
        let rule_path = Path::new(POLKIT_RULE_PATH);
        if bin_path != expected_bin
            || !is_executable_file(helper_path)
            || !is_executable_file(&root_xray)
        {
            return false;
        }
        // Require root ownership and non-group/world-writable permissions on helper, xray, and polkit rule
        let Some(_helper_meta) = is_root_owned_safe_file(helper_path) else {
            return false;
        };
        let Some(meta) = is_root_owned_safe_file(&root_xray) else {
            return false;
        };
        let Some(_rule_meta) = is_root_owned_safe_file(rule_path) else {
            return false;
        };
        let data_dir_str = data_dir.to_string_lossy();
        let data_dir_sh = data_dir_str.replace('\'', "'\\''");
        let expected_data_dir_line = format!("DATA_DIR='{data_dir_sh}'");
        let helper_ok = fs::read_to_string(helper_path).is_ok_and(|content| {
            content.lines().any(|l| l == TUN_HELPER_MARKER)
                && content.lines().any(|l| l == expected_data_dir_line)
        });
        if !helper_ok {
            return false;
        }
        let user_name = current_username();
        if !is_valid_username(&user_name) {
            return false;
        }
        let expected_user_clause = format!("subject.user == \"{user_name}\"");
        let expected_prog_clause = format!("action.lookup(\"program\") == \"{TUN_HELPER_PATH}\"");
        let rule_ok = fs::read_to_string(rule_path).is_ok_and(|content| {
            content.contains(&expected_prog_clause) && content.contains(&expected_user_clause)
        });
        if !rule_ok {
            return false;
        }
        // Verify root-installed xray matches embedded SHA-256 (cached by len + mtime)
        if meta.len() != EMBEDDED_XRAY_LEN {
            return false;
        }
        let mtime = meta.modified().ok();
        static HELPER_HASH_CACHE: std::sync::Mutex<Option<(u64, Option<std::time::SystemTime>, bool)>> =
            std::sync::Mutex::new(None);
        if let Ok(guard) = HELPER_HASH_CACHE.lock()
            && let Some((c_len, c_mtime, c_ok)) = *guard
            && c_len == meta.len()
            && c_mtime == mtime
        {
            return c_ok;
        }
        let ok = sha256_file(&root_xray).is_ok_and(|h| h == EMBEDDED_XRAY_SHA256);
        if let Ok(mut guard) = HELPER_HASH_CACHE.lock() {
            *guard = Some((meta.len(), mtime, ok));
        }
        ok
    }
    #[cfg(not(unix))]
    {
        let _ = bin_path;
        false
    }
}

impl XrayProcess {
    pub fn spawn(
        bin_path: &Path,
        config_path: &Path,
        asset_dir: Option<&Path>,
        use_pkexec: bool,
        tun_authorized: bool,
        tx: mpsc::Sender<CoreEvent>,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        let need_pkexec = use_pkexec && unsafe { libc::geteuid() != 0 };
        #[cfg(not(unix))]
        let need_pkexec = false;
        #[cfg(not(unix))]
        let _ = (use_pkexec, tun_authorized);

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut used_helper_install = false;

        #[cfg(target_os = "windows")]
        if use_pkexec && !is_windows_admin() {
            return Err(
                "TUN-режим на Windows требует прав администратора (запустите AnimeShield от имени администратора)"
                    .into(),
            );
        }

        #[cfg(unix)]
        let mut cmd = if need_pkexec {
            let pkexec_bin = find_pkexec_binary()
                .ok_or_else(|| "Утилита pkexec не найдена для запуска TUN-режима".to_string())?;

            if is_tun_helper_ready(bin_path, tun_authorized) {
                let mut c = Command::new(pkexec_bin);
                c.arg(TUN_HELPER_PATH)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                c
            } else {
                let data_dir = storage::app_data_dir();
                let expected_bin = data_dir.join("xray");
                let user_name = current_username();
                let valid_user = is_valid_username(&user_name);

                if bin_path == expected_bin && valid_user {
                    let data_dir_str = data_dir.to_string_lossy().into_owned();
                    if data_dir_str.contains('\0') || data_dir_str.contains('\n') || data_dir_str.contains('\r') {
                        return Err("Некорректный путь директории данных".to_string());
                    }
                    let data_dir_sh = data_dir_str.replace('\'', "'\\''");
                    used_helper_install = true;
                    let fmt_hex = |h: &[u8; 32]| -> String {
                        h.iter().map(|b| format!("{b:02x}")).collect()
                    };
                    let expected_sha256 = fmt_hex(&EMBEDDED_XRAY_SHA256);
                    let expected_geoip_sha = fmt_hex(&EMBEDDED_GEOIP_SHA256);
                    let expected_geosite_sha = fmt_hex(&EMBEDDED_GEOSITE_SHA256);
                    let install_and_run = r#"
set -eu
DATA_DIR="$1"
DATA_DIR_SH="$2"
USERNAME="$3"
HELPER_PATH="$4"
RULE_PATH="$5"
LIB_DIR="$6"
EXPECTED_SHA="$7"
EXPECTED_GEOIP_SHA="$8"
EXPECTED_GEOSITE_SHA="$9"

# Derive invoking username from PKEXEC_UID when available to avoid env spoofing
if [ -n "${PKEXEC_UID:-}" ]; then
    REAL_USER=$(id -un "$PKEXEC_UID" 2>/dev/null || true)
    if [ -n "$REAL_USER" ]; then
        USERNAME="$REAL_USER"
    fi
fi

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "animeshield-tun: sha256sum is required for secure core verification" >&2
    exit 1
fi

if [ -L "$DATA_DIR/xray" ] || [ ! -f "$DATA_DIR/xray" ]; then
    echo "animeshield-tun: xray missing or is a symlink" >&2
    exit 1
fi

mkdir -p "$LIB_DIR" /usr/local/bin /etc/polkit-1/rules.d
chmod 0755 "$LIB_DIR"

cp -Pf -- "$DATA_DIR/xray" "$LIB_DIR/xray.tmp"
if [ -L "$LIB_DIR/xray.tmp" ] || [ ! -f "$LIB_DIR/xray.tmp" ]; then
    rm -f "$LIB_DIR/xray.tmp"
    echo "animeshield-tun: xray copy rejected (symlink or non-regular file)" >&2
    exit 1
fi
chown root:root "$LIB_DIR/xray.tmp"
chmod 0755 "$LIB_DIR/xray.tmp"
ACTUAL_SHA=$(sha256sum "$LIB_DIR/xray.tmp" | awk '{print $1}')
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    rm -f "$LIB_DIR/xray.tmp"
    echo "animeshield-tun: xray SHA-256 verification failed" >&2
    exit 1
fi
mv -f -- "$LIB_DIR/xray.tmp" "$LIB_DIR/xray"

install_geo() {
    SRC="$1"
    DST="$2"
    EXP="$3"
    if [ ! -L "$SRC" ] && [ -f "$SRC" ]; then
        cp -Pf -- "$SRC" "$DST.tmp"
        if [ -L "$DST.tmp" ] || [ ! -f "$DST.tmp" ]; then
            rm -f "$DST.tmp"
            echo "animeshield-tun: geo asset copy rejected" >&2
            exit 1
        fi
        chown root:root "$DST.tmp"
        chmod 0644 "$DST.tmp"
        GEO_SHA=$(sha256sum "$DST.tmp" | awk '{print $1}')
        if [ "$GEO_SHA" != "$EXP" ]; then
            rm -f "$DST.tmp"
            echo "animeshield-tun: geo asset SHA-256 verification failed" >&2
            exit 1
        fi
        mv -f -- "$DST.tmp" "$DST"
    fi
}
install_geo "$DATA_DIR/geoip.dat" "$LIB_DIR/geoip.dat" "$EXPECTED_GEOIP_SHA"
install_geo "$DATA_DIR/geosite.dat" "$LIB_DIR/geosite.dat" "$EXPECTED_GEOSITE_SHA"

HELPER_TMP=$(mktemp /usr/local/bin/.animeshield-tun.XXXXXX)
RULE_TMP=$(mktemp /etc/polkit-1/rules.d/.animeshield-rule.XXXXXX)
cleanup_install() {
    rm -f "$HELPER_TMP" "$RULE_TMP"
}
trap cleanup_install EXIT

cat > "$HELPER_TMP" <<'HDR'
#!/bin/sh
# animeshield-tun-helper-v9
set -eu
umask 077
HDR
printf "DATA_DIR='%s'\nLIB_DIR='%s'\n" "$DATA_DIR_SH" "$LIB_DIR" >> "$HELPER_TMP"
cat >> "$HELPER_TMP" <<'HELPEOF'
SRC_CFG="$DATA_DIR/config.json"

TMP_DIR=$(mktemp -d /run/animeshield-cfg.XXXXXX 2>/dev/null || mktemp -d /tmp/animeshield-cfg.XXXXXX)
TMP_CFG="$TMP_DIR/config.json"
TUN_FILE="$TMP_DIR/tun_name"
XPID=""
WPID=""

cleanup_tun_iface() {
    if [ -f "$TUN_FILE" ] && command -v ip >/dev/null 2>&1; then
        IFACE=$(cat "$TUN_FILE" 2>/dev/null || true)
        case "$IFACE" in
            ""|*[!A-Za-z0-9_.-]*) ;;
            *)
                if ip link show dev "$IFACE" >/dev/null 2>&1; then
                    ip route del 0.0.0.0/1 dev "$IFACE" 2>/dev/null || true
                    ip route del 128.0.0.0/1 dev "$IFACE" 2>/dev/null || true
                    ip -6 route del ::/1 dev "$IFACE" 2>/dev/null || true
                    ip -6 route del 8000::/1 dev "$IFACE" 2>/dev/null || true
                    ip link set dev "$IFACE" down 2>/dev/null || true
                    ip link del dev "$IFACE" 2>/dev/null || true
                fi
                ;;
        esac
    fi
}

cleanup() {
    if [ -n "$XPID" ] && kill -0 "$XPID" 2>/dev/null; then
        kill -TERM "$XPID" 2>/dev/null || true
        i=0
        while [ "$i" -lt 15 ]; do
            kill -0 "$XPID" 2>/dev/null || break
            sleep 0.1
            i=$((i + 1))
        done
        if kill -0 "$XPID" 2>/dev/null; then
            kill -KILL "$XPID" 2>/dev/null || true
        fi
    fi
    if [ -n "$WPID" ]; then
        kill "$WPID" 2>/dev/null || true
    fi
    cleanup_tun_iface
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM HUP

if command -v jq >/dev/null 2>&1; then
    if [ -L "$SRC_CFG" ] || [ ! -f "$SRC_CFG" ]; then
        echo "animeshield-tun: config.json missing or is a symlink" >&2
        exit 1
    fi
    head -c 2097153 < "$SRC_CFG" > "$TMP_CFG"
    chmod 0600 "$TMP_CFG"
    CFG_SIZE=$(wc -c < "$TMP_CFG" | tr -d ' ')
    if [ -z "$CFG_SIZE" ] || [ "$CFG_SIZE" -le 0 ] || [ "$CFG_SIZE" -gt 2097152 ]; then
        echo "animeshield-tun: config.json size out of allowed bounds" >&2
        exit 1
    fi
    SAN=$(jq -e '
        type == "object"
        and ((keys - ["log","inbounds","outbounds","routing","dns","fakedns"]) | length == 0)
        and ((.inbounds // []) | all(type == "object" and (.protocol == "tun" or .protocol == "socks" or .protocol == "http") and ((.port == null) or ((.port | type == "number") and (.port == (.port | floor)) and .port >= 1024 and .port <= 65535)) and ((.protocol != "tun") or ((.settings.name // null) == null) or ((.settings.name | type == "string") and (.settings.name | test("^[A-Za-z0-9_.-]{1,15}$"))))))
        and ((.outbounds // []) | all(type == "object" and (.protocol == "vless" or .protocol == "vmess" or .protocol == "trojan" or .protocol == "shadowsocks" or .protocol == "hysteria" or .protocol == "freedom" or .protocol == "blackhole" or .protocol == "dns") and ((.protocol != "freedom") or ((.settings.redirect // null) == null))))
        as $ok
        | if $ok then
            if (.log | type) == "object" then
                .log |= (del(.access, .error) | if (.loglevel // "warning") | IN("debug","info","warning","error","none") then . else .loglevel = "warning" end)
            else
                .
            end
          else
            error("config validation failed")
          end
    ' "$TMP_CFG") || { echo "animeshield-tun: config validation failed" >&2; exit 1; }
    printf '%s\n' "$SAN" > "$TMP_CFG"
    TUN_NAME=$(jq -r '[.inbounds[]? | select(.protocol == "tun") | .settings.name // empty][0] // empty' "$TMP_CFG" 2>/dev/null || true)
    if [ -n "$TUN_NAME" ]; then
        printf '%s' "$TUN_NAME" > "$TUN_FILE"
    fi
elif command -v python3 >/dev/null 2>&1; then
    python3 - "$SRC_CFG" "$TMP_CFG" "$TUN_FILE" <<'PYEOF'
import json, os, re, stat, sys
src, dst, tun_file = sys.argv[1], sys.argv[2], sys.argv[3]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(src, flags)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.exit("config.json must be a regular file")
    if st.st_size <= 0 or st.st_size > 2097152:
        sys.exit("config.json size out of allowed bounds")
    with os.fdopen(fd, "rb") as f:
        fd = -1
        raw = f.read(2097153)
finally:
    if fd >= 0:
        os.close(fd)
if len(raw) > 2097152:
    sys.exit("config.json size out of allowed bounds")
cfg = json.loads(raw.decode("utf-8"))
if not isinstance(cfg, dict):
    sys.exit("invalid root object")
allowed_top = {"log", "inbounds", "outbounds", "routing", "dns", "fakedns"}
extra = set(cfg.keys()) - allowed_top
if extra:
    sys.exit(f"disallowed top-level keys: {sorted(extra)}")
log = cfg.get("log")
if isinstance(log, dict):
    log.pop("access", None)
    log.pop("error", None)
    lvl = log.get("loglevel", "warning")
    if lvl not in ("debug", "info", "warning", "error", "none"):
        log["loglevel"] = "warning"
allowed_in = {"tun", "socks", "http"}
tun_name_re = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
tun_name = ""
for ib in cfg.get("inbounds", []):
    if not isinstance(ib, dict) or ib.get("protocol") not in allowed_in:
        sys.exit("disallowed inbound protocol")
    port = ib.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int) or port < 1024 or port > 65535):
        sys.exit("inbound port must be in 1024..=65535")
    if ib.get("protocol") == "tun":
        st_in = ib.get("settings")
        if isinstance(st_in, dict):
            tname = st_in.get("name")
            if tname is not None and (not isinstance(tname, str) or not tun_name_re.match(tname)):
                sys.exit("invalid TUN interface name")
            if isinstance(tname, str):
                tun_name = tname
allowed_out = {"vless", "vmess", "trojan", "shadowsocks", "hysteria", "freedom", "blackhole", "dns"}
for ob in cfg.get("outbounds", []):
    if not isinstance(ob, dict) or ob.get("protocol") not in allowed_out:
        sys.exit("disallowed outbound protocol")
    if ob.get("protocol") == "freedom":
        st_out = ob.get("settings")
        if isinstance(st_out, dict) and st_out.get("redirect"):
            sys.exit("freedom redirect is disallowed")
out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(out_fd, json.dumps(cfg).encode("utf-8"))
finally:
    os.close(out_fd)
if tun_name:
    tf_fd = os.open(tun_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(tf_fd, tun_name.encode("utf-8"))
    finally:
        os.close(tf_fd)
PYEOF
else
    echo "animeshield-tun: jq or python3 is required for secure config validation" >&2
    exit 1
fi

exec 3<&0
XRAY_LOCATION_ASSET="$LIB_DIR" GOMEMLIMIT=48MiB GOGC=50 "$LIB_DIR/xray" run -format json -c "$TMP_CFG" </dev/null 3<&- &
XPID=$!
(
    read _line <&3 >/dev/null 2>&1 || true
    kill -TERM "$XPID" 2>/dev/null || true
    i=0
    while [ "$i" -lt 15 ]; do
        kill -0 "$XPID" 2>/dev/null || exit 0
        sleep 0.1
        i=$((i + 1))
    done
    if kill -0 "$XPID" 2>/dev/null; then
        kill -KILL "$XPID" 2>/dev/null || true
    fi
) >/dev/null 2>&1 &
WPID=$!
wait "$XPID"
RC=$?
XPID=""
exit "$RC"
HELPEOF
chmod 0755 "$HELPER_TMP"
mv -f -- "$HELPER_TMP" "$HELPER_PATH"

cat > "$RULE_TMP" <<'RULEHDR'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
RULEHDR
printf '        action.lookup("program") == "%s" &&\n        subject.user == "%s") {\n' "$HELPER_PATH" "$USERNAME" >> "$RULE_TMP"
cat >> "$RULE_TMP" <<'RULEFTR'
        return polkit.Result.YES;
    }
});
RULEFTR
chmod 0644 "$RULE_TMP"
mv -f -- "$RULE_TMP" "$RULE_PATH"

trap - EXIT
if [ -x "$HELPER_PATH" ] && [ -x "$LIB_DIR/xray" ]; then
    exec "$HELPER_PATH"
fi

echo "animeshield-tun: failed to install hardened helper" >&2
exit 1
"#;
                    let mut c = Command::new(pkexec_bin);
                    c.arg("sh")
                        .arg("-c")
                        .arg(install_and_run)
                        .arg("_")
                        .arg(data_dir_str)
                        .arg(data_dir_sh)
                        .arg(user_name)
                        .arg(TUN_HELPER_PATH)
                        .arg(POLKIT_RULE_PATH)
                        .arg(TUN_LIB_DIR)
                        .arg(expected_sha256)
                        .arg(expected_geoip_sha)
                        .arg(expected_geosite_sha)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    c
                } else {
                    return Err(
                        "Привилегированный TUN-режим доступен только для встроенного ядра Xray"
                            .to_string(),
                    );
                }
            }
        } else {
            let mut c = Command::new(bin_path);
            c.arg("run")
                .arg("-c")
                .arg(config_path)
                .env("GOMEMLIMIT", "48MiB")
                .env("GOGC", "50")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Some(dir) = asset_dir {
                c.env("XRAY_LOCATION_ASSET", dir);
            }
            #[cfg(target_os = "windows")]
            if let Some(bin_dir) = bin_path.parent() {
                // Ensure Windows DLL loader finds wintun.dll next to xray.exe
                c.current_dir(bin_dir);
            }

            #[cfg(target_os = "linux")]
            {
                use std::os::unix::process::CommandExt;
                let parent_pid = unsafe { libc::getpid() };
                unsafe {
                    c.pre_exec(move || {
                        // Kernel guarantees SIGKILL to child if parent dies (even on SIGKILL / crash)
                        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::getppid() != parent_pid {
                            libc::_exit(1);
                        }
                        Ok(())
                    });
                }
            }
            c
        };
        #[cfg(not(unix))]
        let mut cmd = {
            let mut c = Command::new(bin_path);
            c.arg("run")
                .arg("-c")
                .arg(config_path)
                .env("GOMEMLIMIT", "48MiB")
                .env("GOGC", "50")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Some(dir) = asset_dir {
                c.env("XRAY_LOCATION_ASSET", dir);
            }
            #[cfg(target_os = "windows")]
            if let Some(bin_dir) = bin_path.parent() {
                // Ensure Windows DLL loader finds wintun.dll next to xray.exe
                c.current_dir(bin_dir);
            }
            c
        };

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить {}: {e}", bin_path.display()))?;

        let stdin_pipe = child.stdin.take();
        if need_pkexec {
            ACTIVE_XRAY_PID.store(0, Ordering::SeqCst);
        } else {
            ACTIVE_XRAY_PID.store(child.id(), Ordering::SeqCst);
        }

        if let Some(stdout) = child.stdout.take() {
            let tx_out = tx.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim().to_string();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lvl = classify_xray_line(&trimmed);
                    let _ = tx_out.send(CoreEvent::Log(lvl, trimmed));
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let tx_err = tx;
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim().to_string();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let _ = tx_err.send(CoreEvent::Log(LogLevel::Warn, trimmed));
                }
            });
        }

        Ok(Self {
            child,
            stdin_pipe,
            is_pkexec: need_pkexec,
            used_helper_install,
        })
    }

    pub fn try_wait(&mut self) -> Option<Option<i32>> {
        let my_pid = self.child.id();
        match self.child.try_wait() {
            Ok(Some(status)) => {
                let _ = ACTIVE_XRAY_PID.compare_exchange(
                    my_pid,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                let _ = self.stdin_pipe.take();
                Some(status.code())
            }
            Ok(None) => None,
            Err(_) => {
                let _ = ACTIVE_XRAY_PID.compare_exchange(
                    my_pid,
                    0,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                let _ = self.stdin_pipe.take();
                Some(None)
            }
        }
    }

    pub fn stop(&mut self) {
        let my_pid = self.child.id();
        let _ = ACTIVE_XRAY_PID.compare_exchange(my_pid, 0, Ordering::SeqCst, Ordering::SeqCst);
        // Dropping stdin_pipe signals EOF to the root wrapper so it kills xray cleanly
        drop(self.stdin_pipe.take());

        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }

        if self.is_pkexec {
            // pkexec is setuid-root, so unprivileged kill() fails with EPERM.
            // Rely on the dropped stdin_pipe (EOF) to let the root wrapper terminate xray cleanly.
            for _ in 0..100 {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            #[cfg(unix)]
            if unsafe { libc::geteuid() == 0 } {
                let _ = self.child.kill();
                let _ = self.child.try_wait();
            }
            return;
        }

        #[cfg(unix)]
        {
            let pid = self.child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            for _ in 0..8 {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(unix)]
fn find_pkexec_binary() -> Option<PathBuf> {
    let p = PathBuf::from("/usr/bin/pkexec");
    if is_executable_file(&p) {
        return Some(p);
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join("pkexec");
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

pub fn is_socks_port_ready(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(25)).is_ok()
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

fn contains_ascii_icase(haystack: &str, needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn classify_xray_line(line: &str) -> LogLevel {
    if contains_ascii_icase(line, b"[warning]")
        || contains_ascii_icase(line, b"[error]")
        || contains_ascii_icase(line, b"failed")
    {
        LogLevel::Warn
    } else if contains_ascii_icase(line, b"started")
        || contains_ascii_icase(line, b"listening")
    {
        LogLevel::Ok
    } else {
        LogLevel::Info
    }
}

pub fn find_xray_binary(custom_path: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        let pb = PathBuf::from(p);
        if is_executable_file(&pb) {
            return Some(pb);
        }
    }

    let bin_name = if cfg!(windows) { "xray.exe" } else { "xray" };
    let data_dir = storage::app_data_dir();
    let mut candidates = vec![
        data_dir.join(bin_name),
        data_dir.join("bin").join(bin_name),
    ];

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(bin_name));
        candidates.push(dir.join("bin").join(bin_name));
    }

    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/usr/local/bin/xray"));
        candidates.push(PathBuf::from("/usr/bin/xray"));
        candidates.push(PathBuf::from("/opt/xray/xray"));
    }

    for c in candidates {
        if is_executable_file(&c) {
            return Some(c);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(bin_name);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }

    None
}

pub fn find_asset_dir(bin_path: Option<&Path>) -> (Option<PathBuf>, bool, bool) {
    let mut dirs = Vec::new();
    if let Some(bin) = bin_path
        && let Some(parent) = bin.parent()
    {
        dirs.push(parent.to_path_buf());
    }
    dirs.push(storage::app_data_dir());
    dirs.push(PathBuf::from("/usr/share/xray"));
    dirs.push(PathBuf::from("/usr/local/share/xray"));
    dirs.push(PathBuf::from("/opt/xray"));

    for dir in dirs {
        let geoip = dir.join("geoip.dat").is_file();
        let geosite = dir.join("geosite.dat").is_file();
        if geoip || geosite {
            return (Some(dir), geoip, geosite);
        }
    }

    (None, false, false)
}

pub fn detect_xray_version(bin_path: &Path) -> Option<String> {
    let out = Command::new(bin_path)
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first_line = text.lines().next()?.trim();
    let mut parts = first_line.split_whitespace();
    let name = parts.next()?;
    let ver = parts.next()?;
    if name.eq_ignore_ascii_case("xray") {
        Some(format!("xray {ver}"))
    } else {
        Some(format!("{name} {ver}"))
    }
}

pub fn build_xray_config(params: &CoreConfigParams<'_>) -> Value {
    let n = params.node;
    let listen_addr = if params.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let tun_iface = if params.tun_name.trim().is_empty() {
        "animeshield0"
    } else {
        params.tun_name.trim()
    };
    let tun_mtu = params.tun_mtu.clamp(1280, 9000);

    let mut dns_list: Vec<String> = params
        .dns_servers
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if dns_list.is_empty() {
        dns_list.push("1.1.1.1".into());
        dns_list.push("8.8.8.8".into());
    }
    let tun_dns_ip = dns_list
        .iter()
        .find(|s| s.parse::<std::net::IpAddr>().is_ok())
        .cloned()
        .unwrap_or_else(|| "1.1.1.1".into());

    let tun_fakedns = params.mode == TunnelMode::Tun && params.fakedns;
    let mut socks_dest = if params.opt_sniffing {
        vec!["http", "tls", "quic"]
    } else {
        Vec::new()
    };
    let mut http_dest = if params.opt_sniffing {
        vec!["http", "tls"]
    } else {
        Vec::new()
    };
    if tun_fakedns {
        socks_dest.push("fakedns");
        http_dest.push("fakedns");
    }
    let local_sniffing_enabled = params.opt_sniffing || tun_fakedns;
    let local_route_only = !tun_fakedns && params.sniffing_route_only;

    let mut inbounds = vec![
        json!({
            "tag": "socks-in",
            "listen": listen_addr,
            "port": params.socks_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": {
                "enabled": local_sniffing_enabled,
                "destOverride": socks_dest,
                "routeOnly": local_route_only
            }
        }),
        json!({
            "tag": "http-in",
            "listen": listen_addr,
            "port": params.http_port,
            "protocol": "http",
            "sniffing": {
                "enabled": local_sniffing_enabled,
                "destOverride": http_dest,
                "routeOnly": local_route_only
            }
        }),
    ];

    if params.mode == TunnelMode::Tun {
        let mut dest_override = if params.opt_sniffing {
            vec!["http", "tls", "quic"]
        } else {
            Vec::new()
        };
        if params.fakedns {
            dest_override.push("fakedns");
        }
        let tun_sniffing_enabled = params.opt_sniffing || params.fakedns;
        let gateway = if params.ipv6 {
            json!(["172.19.0.1/30", "fd00:19::1/126"])
        } else {
            json!(["172.19.0.1/30"])
        };
        let auto_routes = if params.ipv6 {
            json!(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        } else {
            json!(["0.0.0.0/1", "128.0.0.0/1"])
        };
        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
        let mut tun_settings = json!({
            "name": tun_iface,
            "MTU": tun_mtu,
            "gateway": gateway,
            "dns": [tun_dns_ip],
            "autoSystemRoutingTable": auto_routes,
            "autoOutboundsInterface": "auto",
            "autoSystemDnsToGateway": true
        });
        #[cfg(target_os = "windows")]
        {
            tun_settings["autoSystemWfpBlockLeak"] =
                json!(["dns", "windnsclient", "misconfigtun"]);
        }
        inbounds.insert(
            0,
            json!({
                "tag": "tun-in",
                "protocol": "tun",
                "settings": tun_settings,
                "sniffing": {
                    "enabled": tun_sniffing_enabled,
                    "destOverride": dest_override,
                    "routeOnly": !params.fakedns && params.sniffing_route_only
                }
            }),
        );
    }

    let proxy_outbound = build_proxy_outbound(
        n,
        params.opt_mux,
        params.mux_concurrency,
        params.default_fingerprint.as_xray_str(),
    );

    let mut rules_json: Vec<Value> = Vec::new();
    let mut direct_domains: Vec<String> = Vec::new();
    if params.mode == TunnelMode::Tun {
        // 0. DNS queries for direct_domains bypass proxy so they keep working even if proxy is down.
        rules_json.push(json!({
            "type": "field",
            "inboundTag": ["dns-direct"],
            "outboundTag": "direct"
        }));
        // 1. Xray's own internal DNS queries always go through the encrypted proxy tunnel.
        rules_json.push(json!({
            "type": "field",
            "inboundTag": ["dns-internal"],
            "outboundTag": "proxy"
        }));
        // 2. Intercept DNS from TUN, SOCKS and HTTP before all LAN/direct/profile rules.
        rules_json.push(json!({
            "type": "field",
            "inboundTag": ["tun-in", "socks-in", "http-in"],
            "port": "53",
            "outboundTag": "dns-out"
        }));
        // 3. Route DNS-over-TLS (port 853) strictly through proxy.
        rules_json.push(json!({
            "type": "field",
            "port": "853",
            "outboundTag": "proxy"
        }));
    }

    for r in params.rules.iter().filter(|r| r.enabled) {
        let outbound_tag = match r.action {
            RuleAction::Proxy => "proxy",
            RuleAction::Direct => "direct",
            RuleAction::Block | RuleAction::Drop => "block",
        };

        let mut domains = Vec::new();
        let mut ips = Vec::new();
        let mut processes = Vec::new();
        let mut ports = Vec::new();
        let mut protocols = Vec::new();
        let mut inbound_tags = Vec::new();
        let mut network: Option<String> = None;

        if r.has_structured_fields() {
            for tok in split_rule_tokens(&r.domains) {
                if tok.contains("category-ads-all") && !params.opt_adblock {
                    continue;
                }
                if let Some(rest) = strip_prefix_icase(tok, "geosite:") {
                    if params.has_geosite {
                        domains.push(format!("geosite:{}", rest.trim()));
                    }
                } else {
                    domains.push(normalize_domain_token(tok));
                }
            }
            for tok in split_rule_tokens(&r.ips) {
                if tok.eq_ignore_ascii_case("geoip:private") && !params.has_geoip {
                    ips.extend([
                        "10.0.0.0/8".to_string(),
                        "172.16.0.0/12".to_string(),
                        "192.168.0.0/16".to_string(),
                        "127.0.0.0/8".to_string(),
                        "::1/128".to_string(),
                        "fc00::/7".to_string(),
                    ]);
                } else if let Some(rest) = strip_prefix_icase(tok, "geoip:") {
                    if params.has_geoip {
                        ips.push(format!("geoip:{}", rest.trim()));
                    }
                } else if tok.starts_with("ext:") || is_ip_or_cidr(tok) {
                    ips.push(tok.to_string());
                } else {
                    // Misplaced domain/hostname in IP field: route as domain instead of crashing Xray
                    domains.push(normalize_domain_token(tok));
                }
            }
            for tok in split_rule_tokens(&r.processes) {
                processes.push(tok.to_string());
            }
            for tok in split_rule_tokens(&r.ports) {
                ports.push(tok.to_string());
            }
            if !r.network.trim().is_empty() {
                network = Some(r.network.trim().to_string());
            }
            for tok in split_rule_tokens(&r.protocols) {
                protocols.push(tok.to_string());
            }
            for tok in split_rule_tokens(&r.inbound_tag) {
                inbound_tags.push(tok.to_string());
            }
        } else {
            let expr = r.match_expr.trim();
            for tok in split_rule_tokens(expr) {
                if tok.contains("category-ads-all") && !params.opt_adblock {
                    continue;
                }
                if let Some(net_val) = strip_prefix_icase(tok, "network:") {
                    let net_val = net_val.trim();
                    if !net_val.is_empty() {
                        match &mut network {
                            Some(existing) => {
                                if !existing.split(',').any(|p| p.trim().eq_ignore_ascii_case(net_val)) {
                                    existing.push(',');
                                    existing.push_str(net_val);
                                }
                            }
                            None => network = Some(net_val.to_string()),
                        }
                    }
                } else if let Some(port_val) = strip_prefix_icase(tok, "port:") {
                    ports.push(port_val.trim().to_string());
                } else if let Some(proc_val) = strip_prefix_icase(tok, "process:") {
                    processes.push(proc_val.trim().to_string());
                } else if let Some(proto_val) = strip_prefix_icase(tok, "protocol:") {
                    protocols.push(proto_val.trim().to_string());
                } else if let Some(in_val) = strip_prefix_icase(tok, "inbound:") {
                    inbound_tags.push(in_val.trim().to_string());
                } else if tok.eq_ignore_ascii_case("geoip:private") && !params.has_geoip {
                    ips.extend([
                        "10.0.0.0/8".to_string(),
                        "172.16.0.0/12".to_string(),
                        "192.168.0.0/16".to_string(),
                        "127.0.0.0/8".to_string(),
                        "::1/128".to_string(),
                        "fc00::/7".to_string(),
                    ]);
                } else if let Some(rest) = strip_prefix_icase(tok, "geoip:") {
                    if params.has_geoip {
                        ips.push(format!("geoip:{}", rest.trim()));
                    }
                } else if let Some(rest) = strip_prefix_icase(tok, "geosite:") {
                    if params.has_geosite {
                        domains.push(format!("geosite:{}", rest.trim()));
                    }
                } else if is_ip_or_cidr(tok) {
                    ips.push(tok.to_string());
                } else {
                    domains.push(normalize_domain_token(tok));
                }
            }
        }

        let attach_common = |rule: &mut Value| {
            if !processes.is_empty() {
                rule["process"] = json!(processes);
            }
            if !ports.is_empty() {
                rule["port"] = json!(ports.join(","));
            }
            if let Some(net) = &network {
                rule["network"] = json!(net);
            }
            if !protocols.is_empty() {
                rule["protocol"] = json!(protocols);
            }
            if !inbound_tags.is_empty() {
                rule["inboundTag"] = json!(inbound_tags);
            }
        };

        if !domains.is_empty() {
            if r.action == RuleAction::Direct
                && processes.is_empty()
                && ports.is_empty()
                && network.is_none()
                && protocols.is_empty()
                && inbound_tags.is_empty()
            {
                for d in &domains {
                    if !direct_domains.contains(d) {
                        direct_domains.push(d.clone());
                    }
                }
            }
            let mut rule = json!({
                "type": "field",
                "domain": domains,
                "outboundTag": outbound_tag
            });
            attach_common(&mut rule);
            rules_json.push(rule);
        }
        if !ips.is_empty() {
            // geoip:private in Xray's geoip.dat includes 198.18.0.0/15 (FakeDNS pool).
            // Route FakeDNS IPs to proxy before geoip:private -> direct so IPIfNonMatch/IPOnDemand
            // cannot accidentally send FakeDNS traffic to direct.
            if params.fakedns
                && params.mode == TunnelMode::Tun
                && params.default_outbound == RuleAction::Proxy
                && r.action == RuleAction::Direct
                && ips.iter().any(|ip| ip.eq_ignore_ascii_case("geoip:private"))
            {
                let fake_ips = if params.ipv6 {
                    json!(["198.18.0.0/15", "2001:2::/48"])
                } else {
                    json!(["198.18.0.0/15"])
                };
                rules_json.push(json!({
                    "type": "field",
                    "ip": fake_ips,
                    "outboundTag": "proxy"
                }));
            }
            let mut rule = json!({
                "type": "field",
                "ip": ips,
                "outboundTag": outbound_tag
            });
            attach_common(&mut rule);
            rules_json.push(rule);
        }
        if domains.is_empty()
            && ips.is_empty()
            && (!processes.is_empty()
                || !ports.is_empty()
                || network.is_some()
                || !protocols.is_empty()
                || !inbound_tags.is_empty())
        {
            let mut rule = json!({
                "type": "field",
                "outboundTag": outbound_tag
            });
            attach_common(&mut rule);
            rules_json.push(rule);
        }
    }

    match params.default_outbound {
        RuleAction::Direct if !params.kill_switch => {
            rules_json.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
        RuleAction::Block | RuleAction::Drop => {
            rules_json.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "block"
            }));
        }
        _ => {}
    }

    let mut outbounds = vec![
        proxy_outbound,
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": if params.ipv6 { "UseIP" } else { "UseIPv4" }
                }
            }
        }),
        json!({ "tag": "block", "protocol": "blackhole" }),
    ];
    if params.mode == TunnelMode::Tun {
        outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
    }

    let mut cfg = json!({
        "log": { "loglevel": params.log_level.as_xray_str() },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": params.domain_strategy.as_xray_str(),
            "rules": rules_json
        }
    });

    if params.mode == TunnelMode::Tun {
        if params.fakedns {
            let mut servers: Vec<Value> = Vec::new();
            if !direct_domains.is_empty()
                && let Some(primary_dns) = dns_list.first()
            {
                let tcp_dns = if primary_dns.contains("://") {
                    primary_dns.clone()
                } else {
                    format!("tcp://{primary_dns}")
                };
                servers.push(json!({
                    "address": tcp_dns,
                    "domains": direct_domains,
                    "tag": "dns-direct"
                }));
            }
            servers.push(json!("fakedns"));
            for s in &dns_list {
                servers.push(json!(s));
            }
            let q_strategy = if params.ipv6 { "UseIP" } else { "UseIPv4" };
            let mut fakedns_pools = vec![json!({ "ipPool": "198.18.0.0/15", "poolSize": 65535 })];
            if params.ipv6 {
                fakedns_pools.push(json!({ "ipPool": "2001:2::/48", "poolSize": 65535 }));
            }
            cfg["fakedns"] = json!(fakedns_pools);
            cfg["dns"] = json!({
                "tag": "dns-internal",
                "queryStrategy": q_strategy,
                "servers": servers
            });
        } else {
            let q_strategy = if params.ipv6 { "UseIP" } else { "UseIPv4" };
            cfg["dns"] = json!({
                "tag": "dns-internal",
                "queryStrategy": q_strategy,
                "servers": dns_list
            });
        }
    } else {
        cfg["dns"] = json!({ "servers": dns_list });
    }

    cfg
}

pub fn is_ip_or_cidr(tok: &str) -> bool {
    if tok.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = tok.split_once('/')
        && let Ok(ip) = ip_part.parse::<std::net::IpAddr>()
        && let Ok(prefix) = prefix_part.parse::<u8>()
    {
        return match ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        };
    }
    false
}

pub(crate) fn split_rule_tokens(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut brace_depth = 0usize;
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b',' | b'\n' | b';' if brace_depth == 0 => {
                let s = raw[start..i].trim();
                if !s.is_empty() {
                    out.push(s);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = raw[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn normalize_domain_token(tok: &str) -> String {
    if tok.starts_with("domain:")
        || tok.starts_with("full:")
        || tok.starts_with("regexp:")
        || tok.starts_with("keyword:")
        || tok.starts_with("geosite:")
        || tok.starts_with("ext:")
    {
        tok.to_string()
    } else if let Some(stripped) = tok.strip_prefix("*.") {
        format!("domain:{stripped}")
    } else {
        format!("domain:{tok}")
    }
}

pub fn list_running_process_names() -> Vec<String> {
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(unused_mut))]
    let mut set = std::collections::BTreeSet::new();
    #[cfg(target_os = "linux")]
    if let Ok(entries) = fs::read_dir("/proc") {
        let my_uid = unsafe { libc::getuid() };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let p_dir = entry.path();

            // Skip processes owned by other users / root / system accounts via a single stat() call
            use std::os::unix::fs::MetadataExt as _;
            let proc_uid = fs::metadata(&p_dir).ok().map(|m| m.uid());
            if proc_uid != Some(my_uid) {
                continue;
            }

            // Require readable exe symlink (automatically skips kernel threads & restricted system helpers)
            let Ok(exe) = fs::read_link(p_dir.join("exe")) else {
                continue;
            };
            let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let clean = name.trim_end_matches(" (deleted)").trim();
            if clean.is_empty() || is_system_process(clean, &exe) {
                continue;
            }
            set.insert(clean.to_string());
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(output) = Command::new("tasklist.exe")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && output.status.success()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                let Some(rest) = trimmed.strip_prefix('"') else {
                    continue;
                };
                let Some(end) = rest.find('"') else {
                    continue;
                };
                let name = rest[..end].trim();
                if name.is_empty() || is_windows_system_process(name) {
                    continue;
                }
                set.insert(name.to_string());
            }
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort_by_key(|a| a.to_ascii_lowercase());
    out
}

#[cfg(target_os = "windows")]
fn is_windows_system_process(name: &str) -> bool {
    const SKIP: &[&str] = &[
        "system idle process",
        "system",
        "secure system",
        "registry",
        "memory compression",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "winlogon.exe",
        "dwm.exe",
        "conhost.exe",
        "runtimebroker.exe",
        "sihost.exe",
        "taskhostw.exe",
        "ctfmon.exe",
        "dllhost.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "tasklist.exe",
        "wudfhost.exe",
        "dasHost.exe",
        "dashost.exe",
        "audiodg.exe",
        "ngciso.exe",
        "aggregatorhost.exe",
    ];
    let lower = name.to_ascii_lowercase();
    SKIP.iter().any(|s| s.eq_ignore_ascii_case(&lower))
}

#[cfg(target_os = "linux")]
fn is_system_process(name: &str, exe_path: &Path) -> bool {
    let lower = name.to_ascii_lowercase();
    let path_str = exe_path.to_string_lossy();

    // Skip binaries in system admin/daemon paths
    if path_str.starts_with("/sbin/")
        || path_str.starts_with("/usr/sbin/")
        || path_str.starts_with("/usr/lib/systemd/")
        || path_str.starts_with("/usr/lib/polkit")
        || path_str.starts_with("/usr/lib/dbus")
        || path_str.starts_with("/usr/lib/gvfs")
        || path_str.starts_with("/usr/lib/at-spi")
        || path_str.starts_with("/usr/lib/xdg-")
        || path_str.starts_with("/usr/libexec/")
    {
        return true;
    }

    const EXACT_SYSTEM: &[&str] = &[
        "animeshield",
        "xray",
        "systemd",
        "sd-pam",
        "init",
        "dbus-daemon",
        "dbus-broker",
        "dbus-broker-launch",
        "dbus-launch",
        "pipewire",
        "pipewire-pulse",
        "pipewire-media-session",
        "wireplumber",
        "pulseaudio",
        "dconf-service",
        "gnome-keyring-daemon",
        "gpg-agent",
        "ssh-agent",
        "polkitd",
        "udisksd",
        "upowerd",
        "rtkit-daemon",
        "accounts-daemon",
        "colord",
        "networkmanager",
        "wpa_supplicant",
        "bluetoothd",
        "obexd",
        "mpris-proxy",
        "xorg",
        "xwayland",
        "xinit",
        "xsettingsd",
        "kwin_wayland",
        "kwin_x11",
        "kwin_wayland_wrapper",
        "ksmserver",
        "kactivitymanagerd",
        "kglobalacceld",
        "kglobalaccel5",
        "ksecretd",
        "kwalletd5",
        "kwalletd6",
        "krunner",
        "startplasma-wayland",
        "startplasma-x11",
        "plasmashell",
        "gnome-shell",
        "gnome-session-binary",
        "gnome-session-ctl",
        "mutter",
        "sway",
        "hyprland",
        "waybar",
        "niri",
        "sddm",
        "sddm-helper",
        "gdm",
        "lightdm",
        "login",
        "agetty",
        "getty",
        "sudo",
        "su",
        "pkexec",
        "doas",
        "bwrap",
        "fusermount",
        "fusermount3",
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "ash",
        "cat",
        "sleep",
        "grep",
        "sed",
        "awk",
        "socat",
        "env",
    ];
    if EXACT_SYSTEM.contains(&lower.as_str()) {
        return true;
    }

    const PREFIX_SYSTEM: &[&str] = &[
        "systemd-",
        "dbus-",
        "xdg-",
        "gvfs",
        "at-spi",
        "polkit-",
        "gsd-",
        "gcr-",
        "evolution-",
        "tracker-",
        "localsearch",
        "goa-",
        "ibus-",
        "fcitx",
        "kded",
        "kscreen",
        "kio",
        "kioworker",
        "kworker",
        "ksoftirqd",
        "migration",
        "rcu_",
        "irq/",
        "kde-",
        "baloo",
        "drkonqi",
        "org_kde_",
        "gmenudbusmenuproxy",
        "xembedsniproxy",
        "kf5-",
        "kf6-",
        "qt-",
        "pipewire-",
    ];
    PREFIX_SYSTEM.iter().any(|p| lower.starts_with(p))
}

fn build_proxy_outbound(
    n: &Node,
    mux_enabled: bool,
    mux_concurrency: u16,
    default_fp: &str,
) -> Value {
    if n.protocol == OutboundProtocol::Hysteria {
        let mut tls = json!({
            "serverName": if n.sni.is_empty() { &n.host } else { &n.sni },
        });
        let alpns: Vec<&str> = if n.alpn.trim().is_empty() {
            vec!["h3"]
        } else {
            n.alpn
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        };
        if !alpns.is_empty() {
            tls["alpn"] = json!(alpns);
        }
        if !n.pin_sha256.trim().is_empty() {
            tls["pinnedPeerCertSha256"] = json!(n.pin_sha256.trim());
        }
        if n.allow_insecure {
            tls["allowInsecure"] = json!(true);
        }

        let mut hy = json!({
            "version": 2,
            "auth": n.credential,
        });
        if !n.hy_up.trim().is_empty() || !n.hy_down.trim().is_empty() {
            let mut cong = json!({ "type": "bbr" });
            if !n.hy_up.trim().is_empty() {
                cong["up"] = json!(format_hy_bandwidth(&n.hy_up));
            }
            if !n.hy_down.trim().is_empty() {
                cong["down"] = json!(format_hy_bandwidth(&n.hy_down));
            }
            hy["congestion"] = cong;
        }

        let mut stream = json!({
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": tls,
            "hysteriaSettings": hy,
        });
        if n.obfs.eq_ignore_ascii_case("salamander") && !n.obfs_password.is_empty() {
            stream["finalmask"] = json!({
                "udp": [{
                    "type": "salamander",
                    "settings": { "password": n.obfs_password }
                }]
            });
        }

        return json!({
            "tag": "proxy",
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "address": n.host,
                "port": n.port,
            },
            "streamSettings": stream,
        });
    }

    let mut settings = match n.protocol {
        OutboundProtocol::Vless => {
            let mut st = json!({
                "address": n.host,
                "port": n.port,
                "id": if n.credential.is_empty() { "00000000-0000-0000-0000-000000000000" } else { &n.credential },
                "encryption": "none"
            });
            if !n.flow.is_empty() {
                st["flow"] = json!(n.flow);
            }
            st
        }
        OutboundProtocol::Vmess => json!({
            "address": n.host,
            "port": n.port,
            "id": if n.credential.is_empty() { "00000000-0000-0000-0000-000000000000" } else { &n.credential },
            "security": "auto"
        }),
        OutboundProtocol::Trojan => json!({
            "address": n.host,
            "port": n.port,
            "password": n.credential
        }),
        OutboundProtocol::Shadowsocks => json!({
            "address": n.host,
            "port": n.port,
            "method": if n.ss_method.is_empty() { "aes-256-gcm" } else { &n.ss_method },
            "password": n.credential
        }),
        OutboundProtocol::Hysteria => unreachable!(),
    };

    if mux_enabled && n.supports_mux() {
        settings["multiplex"] = json!({
            "enabled": true,
            "concurrency": mux_concurrency.clamp(1, 128)
        });
    }

    let net = if n.network.trim().is_empty() {
        "tcp".to_string()
    } else {
        n.network.trim().to_ascii_lowercase()
    };
    let sec = if n.security.trim().is_empty() {
        "none".to_string()
    } else {
        n.security.trim().to_ascii_lowercase()
    };
    let fp = if n.fingerprint.trim().is_empty() {
        default_fp
    } else {
        n.fingerprint.trim()
    };

    let mut stream = json!({
        "network": net.as_str(),
        "security": sec.as_str(),
    });

    if sec == "reality" {
        let mut reality = json!({
            "serverName": if n.sni.is_empty() { &n.host } else { &n.sni },
            "fingerprint": fp,
        });
        if !n.public_key.is_empty() {
            reality["publicKey"] = json!(n.public_key);
        }
        if !n.short_id.is_empty() {
            reality["shortId"] = json!(n.short_id);
        }
        if !n.spider_x.is_empty() {
            reality["spiderX"] = json!(n.spider_x);
        }
        stream["realitySettings"] = reality;
    } else if sec == "tls" {
        let mut tls = json!({
            "serverName": if n.sni.is_empty() { &n.host } else { &n.sni },
            "fingerprint": fp,
        });
        if !n.alpn.is_empty() {
            let alpns: Vec<&str> = n.alpn.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            if !alpns.is_empty() {
                tls["alpn"] = json!(alpns);
            }
        }
        if !n.pin_sha256.trim().is_empty() {
            tls["pinnedPeerCertSha256"] = json!(n.pin_sha256.trim());
        }
        if n.allow_insecure {
            tls["allowInsecure"] = json!(true);
        }
        stream["tlsSettings"] = tls;
    }

    match net.as_str() {
        "ws" => {
            let mut ws = json!({
                "path": if n.path.is_empty() { "/" } else { &n.path },
            });
            if !n.host_header.is_empty() {
                ws["headers"] = json!({ "Host": n.host_header });
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({
                "serviceName": n.path,
            });
            if n.mode == "multi" {
                grpc["multiMode"] = json!(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "xhttp" | "splithttp" => {
            let mut xhttp = json!({
                "path": if n.path.is_empty() { "/" } else { &n.path },
            });
            if !n.host_header.is_empty() {
                xhttp["host"] = json!(n.host_header);
            }
            if !n.mode.is_empty() {
                xhttp["mode"] = json!(n.mode);
            }
            stream["xhttpSettings"] = xhttp;
        }
        _ => {}
    }

    stream["sockopt"] = json!({
        "tcpKeepAliveInterval": 15
    });

    json!({
        "tag": "proxy",
        "protocol": n.protocol.as_xray_name(),
        "settings": settings,
        "streamSettings": stream,
    })
}

pub const PING_UNREACHABLE: u32 = u32::MAX;

pub fn measure_nodes_latency(
    nodes: Vec<(String, String, u16)>,
    tun_name: String,
) -> mpsc::Receiver<(String, u32)> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        // When a TUN interface is active, bypass TUN & FakeDNS by binding directly to the physical NIC
        let bypass_iface = find_bypass_tun_iface(&tun_name);
        let worker_count = nodes.len().clamp(1, 24);
        let queue = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(nodes)));
        let dns_cache: std::sync::Arc<std::sync::Mutex<HashMap<String, Vec<IpAddr>>>> =
            std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let tx_n = tx.clone();
            let iface = bypass_iface.clone();
            let q = std::sync::Arc::clone(&queue);
            let cache = std::sync::Arc::clone(&dns_cache);
            handles.push(std::thread::spawn(move || {
                loop {
                    let next = q.lock().ok().and_then(|mut g| g.pop_front());
                    let Some((id, host, port)) = next else { break };
                    let ms = direct_tcp_ping(
                        &host,
                        port,
                        Duration::from_millis(1500),
                        iface.as_deref(),
                        Some(&cache),
                    )
                    .unwrap_or(PING_UNREACHABLE);
                    if tx_n.send((id, ms)).is_err() {
                        break;
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    rx
}

fn find_bypass_tun_iface(tun_name: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let tun_iface = if tun_name.trim().is_empty() {
            "animeshield0"
        } else {
            tun_name.trim()
        };
        let route_txt = fs::read_to_string("/proc/net/route").ok()?;
        let tun_active = Path::new(&format!("/sys/class/net/{tun_iface}")).exists()
            || has_tun_split_route(&route_txt);
        if !tun_active {
            return None;
        }
        parse_physical_default_iface(&route_txt, tun_iface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = tun_name;
        None
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn has_tun_split_route(route_txt: &str) -> bool {
    for line in route_txt.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(iface) = cols.next() else { continue };
        let Some(dest) = cols.next() else { continue };
        let Some(_gw) = cols.next() else { continue };
        let Some(flags_hex) = cols.next() else { continue };
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        if (flags & 0x1) != 0 && (dest == "00000000" || dest == "00000080") && is_tun_iface_name(iface) {
            return true;
        }
    }
    false
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_physical_default_iface(route_txt: &str, tun_iface: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in route_txt.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(iface) = cols.next() else { continue };
        let Some(dest) = cols.next() else { continue };
        let Some(_gw) = cols.next() else { continue };
        let Some(flags_hex) = cols.next() else { continue };
        let Some(_refcnt) = cols.next() else { continue };
        let Some(_use) = cols.next() else { continue };
        let Some(metric_str) = cols.next() else { continue };
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2), default route 0.0.0.0/0
        if dest == "00000000"
            && (flags & 0x3) == 0x3
            && iface != tun_iface
            && !is_tun_iface_name(iface)
            && best.as_ref().is_none_or(|(m, _)| metric < *m)
        {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, i)| i)
}

fn is_tun_iface_name(iface: &str) -> bool {
    iface == "lo"
        || iface.starts_with("tun")
        || iface.starts_with("tap")
        || iface.starts_with("animeshield")
        || iface.starts_with("wg")
        || iface.starts_with("utun")
}

fn direct_tcp_ping(
    host: &str,
    port: u16,
    timeout: Duration,
    bypass_iface: Option<&str>,
    dns_cache: Option<&std::sync::Mutex<HashMap<String, Vec<IpAddr>>>>,
) -> Option<u32> {
    let addrs = resolve_direct_addrs(host, port, bypass_iface, dns_cache);
    if addrs.is_empty() {
        return None;
    }
    for addr in addrs {
        if let Some(ms) = connect_direct_with_timeout(addr, timeout, bypass_iface) {
            return Some(ms);
        }
    }
    None
}

fn resolve_direct_addrs(
    host: &str,
    port: u16,
    bypass_iface: Option<&str>,
    dns_cache: Option<&std::sync::Mutex<HashMap<String, Vec<IpAddr>>>>,
) -> Vec<SocketAddr> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }

    if let Some(cache) = dns_cache
        && let Ok(g) = cache.lock()
        && let Some(cached_ips) = g.get(trimmed)
    {
        return cached_ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
    }

    if let Some(iface) = bypass_iface {
        let mut ips_out = Vec::new();
        for dns in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
        ] {
            if let Some(ips) = query_dns_direct(trimmed, dns, iface) {
                for ip in ips {
                    if !is_fakedns_ip(ip) {
                        ips_out.push(ip);
                    }
                }
                if !ips_out.is_empty() {
                    if let Some(cache) = dns_cache
                        && let Ok(mut g) = cache.lock()
                    {
                        g.insert(trimmed.to_string(), ips_out.clone());
                    }
                    return ips_out.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
                }
            }
        }
    }

    let resolved: Vec<IpAddr> = format!("{trimmed}:{port}")
        .to_socket_addrs()
        .ok()
        .map(|it| it.map(|a| a.ip()).filter(|ip| !is_fakedns_ip(*ip)).collect())
        .unwrap_or_default();
    if !resolved.is_empty()
        && let Some(cache) = dns_cache
        && let Ok(mut g) = cache.lock()
    {
        g.insert(trimmed.to_string(), resolved.clone());
    }
    resolved.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

fn is_fakedns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // 198.18.0.0/15 is Xray's IPv4 FakeDNS pool
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // 2001:2::/48 is Xray's IPv6 FakeDNS pool
            seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000
        }
    }
}

fn query_dns_direct(domain: &str, dns_server: SocketAddr, iface: &str) -> Option<Vec<IpAddr>> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if !bind_fd_to_device(sock.as_raw_fd(), iface) {
            return None;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = iface;

    static DNS_TX_COUNTER: AtomicU32 = AtomicU32::new(0xA51E);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let seq = DNS_TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tx_id: u16 = ((seq ^ (nanos >> 4)) & 0xFFFF) as u16;
    let pkt = build_dns_a_query(domain, tx_id)?;
    sock.connect(dns_server).ok()?;
    sock.send(&pkt).ok()?;

    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).ok()?;
    let ips = parse_dns_a_response(&buf[..n], tx_id);
    if ips.is_empty() { None } else { Some(ips) }
}

fn build_dns_a_query(domain: &str, tx_id: u16) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn parse_dns_a_response(pkt: &[u8], expected_tx_id: u16) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return out;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // Require QR=1 (response) and RCODE=0 (no error)
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return out;
        };
        pos = next + 4;
        if pos > pkt.len() {
            return out;
        }
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass != 1 {
            pos += rdlen;
            continue;
        }
        if rtype == 1 && rdlen == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let octets: [u8; 16] = pkt[pos..pos + 16].try_into().unwrap_or([0; 16]);
            out.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    out
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < pkt.len() {
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        let len = b as usize;
        pos += 1 + len;
        jumps += 1;
        if jumps > 64 || pos > pkt.len() {
            return None;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn bind_fd_to_device(fd: std::os::unix::io::RawFd, iface: &str) -> bool {
    let raw = iface.as_bytes();
    if raw.is_empty() || raw.len() >= libc::IFNAMSIZ {
        return false;
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    buf[..raw.len()].copy_from_slice(raw);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_ptr() as *const libc::c_void,
            (raw.len() + 1) as libc::socklen_t,
        )
    };
    rc == 0
}

fn connect_direct_with_timeout(
    addr: SocketAddr,
    timeout: Duration,
    bypass_iface: Option<&str>,
) -> Option<u32> {
    #[cfg(target_os = "linux")]
    if let Some(iface) = bypass_iface
        && !addr.ip().is_loopback()
    {
        return connect_bound_linux(addr, timeout, iface);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bypass_iface;

    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some((start.elapsed().as_millis() as u32).max(1))
}

#[cfg(target_os = "linux")]
fn connect_bound_linux(addr: SocketAddr, timeout: Duration, iface: &str) -> Option<u32> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }

    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);
    if !bind_fd_to_device(fd, iface) {
        return None;
    }

    let start = Instant::now();
    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in6) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if rc == 0 {
        return Some((start.elapsed().as_millis() as u32).max(1));
    }

    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if err != libc::EINPROGRESS {
        return None;
    }

    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let poll_rc = loop {
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return None;
        }
        let rem_ms = timeout
            .saturating_sub(elapsed)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if poll_rc <= 0 || (pfd.revents & libc::POLLOUT) == 0 {
        return None;
    }

    let mut so_err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let gs_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int) as *mut libc::c_void,
            &mut len,
        )
    };
    if gs_rc != 0 || so_err != 0 {
        return None;
    }

    Some((start.elapsed().as_millis() as u32).max(1))
}

#[cfg(target_os = "linux")]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(name);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn run_quiet(bin: &Path, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn apply_system_proxy(enable: bool, socks_port: u16, http_port: u16) {
    #[cfg(target_os = "linux")]
    {
        let http_str = http_port.to_string();
        let socks_str = socks_port.to_string();
        let http_url = format!("http://127.0.0.1:{http_port}");
        let socks_url = format!("socks5://127.0.0.1:{socks_port}");
        let kde_socks_url = format!("socks://127.0.0.1:{socks_port}");
        let no_proxy = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

        // 1. GNOME / Cinnamon / MATE / Pantheon (gsettings)
        if let Some(gsettings) = find_in_path("gsettings") {
            if enable {
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy", "mode", "manual"]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.http", "port", &http_str]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.https", "port", &http_str]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"]);
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy.socks", "port", &socks_str]);
            } else {
                let _ = run_quiet(&gsettings, &["set", "org.gnome.system.proxy", "mode", "none"]);
            }
        }

        // 2. KDE Plasma 5/6 (kwriteconfig6 / kwriteconfig5 + KIO reload signal)
        if let Some(kwrite) = find_in_path("kwriteconfig6").or_else(|| find_in_path("kwriteconfig5"))
        {
            if enable {
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"]);
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &http_url]);
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &http_url]);
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ftpProxy", &http_url]);
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &kde_socks_url]);
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "NoProxyFor", no_proxy]);
            } else {
                let _ = run_quiet(&kwrite, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"]);
            }
            if let Some(dbus_send) = find_in_path("dbus-send") {
                let _ = run_quiet(
                    &dbus_send,
                    &[
                        "--type=signal",
                        "/KIO/Scheduler",
                        "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                        "string:",
                    ],
                );
            }
        }

        // 3. Generic / Wayland WM (Hyprland, Sway, Niri, i3, etc.):
        //    update systemd user environment and maintain ~/.config/animeshield/proxy.env
        if let Some(systemctl) = find_in_path("systemctl") {
            if enable {
                let kv = [
                    format!("HTTP_PROXY={http_url}"),
                    format!("HTTPS_PROXY={http_url}"),
                    format!("ALL_PROXY={socks_url}"),
                    format!("NO_PROXY={no_proxy}"),
                    format!("http_proxy={http_url}"),
                    format!("https_proxy={http_url}"),
                    format!("all_proxy={socks_url}"),
                    format!("no_proxy={no_proxy}"),
                ];
                let mut args = vec!["--user", "set-environment"];
                args.extend(kv.iter().map(String::as_str));
                let _ = run_quiet(&systemctl, &args);
            } else {
                let _ = run_quiet(
                    &systemctl,
                    &[
                        "--user",
                        "unset-environment",
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "NO_PROXY",
                        "http_proxy",
                        "https_proxy",
                        "all_proxy",
                        "no_proxy",
                    ],
                );
            }
        }

        let env_file = storage::app_data_dir().join("proxy.env");
        if enable {
            let content = format!(
                "export HTTP_PROXY=\"{http_url}\"\n\
                 export HTTPS_PROXY=\"{http_url}\"\n\
                 export ALL_PROXY=\"{socks_url}\"\n\
                 export NO_PROXY=\"{no_proxy}\"\n\
                 export http_proxy=\"{http_url}\"\n\
                 export https_proxy=\"{http_url}\"\n\
                 export all_proxy=\"{socks_url}\"\n\
                 export no_proxy=\"{no_proxy}\"\n"
            );
            let _ = storage::atomic_write_public(&env_file, content.as_bytes(), true);
        } else {
            let _ = fs::remove_file(env_file);
        }
    }
    #[cfg(target_os = "windows")]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if let Ok((key, _)) = hkcu.create_subkey(key_path) {
            if enable {
                let proxy_server = format!("127.0.0.1:{http_port}");
                let override_list = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";
                let _ = key.set_value("ProxyEnable", &1u32);
                let _ = key.set_value("ProxyServer", &proxy_server);
                let _ = key.set_value("ProxyOverride", &override_list);
            } else {
                let _ = key.set_value("ProxyEnable", &0u32);
            }
        }
        let _ = socks_port;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let _ = (enable, socks_port, http_port);
}

/// Post-start Windows TUN tuning: prioritize the TUN interface metric (IPv4 + IPv6)
/// and flush the Windows DNS cache. Kernel-level DNS leak blocking itself is handled
/// dynamically by Xray's `autoSystemWfpBlockLeak` (removed automatically when xray exits).
pub fn apply_windows_dns_leak_protection(enable: bool, tun_name: &str) {
    #[cfg(target_os = "windows")]
    {
        if !is_windows_admin() {
            return;
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let iface = if tun_name.trim().is_empty() {
            "animeshield0"
        } else {
            tun_name.trim()
        };
        if enable {
            std::thread::sleep(Duration::from_millis(600));
            let _ = Command::new("netsh.exe")
                .args(["interface", "ipv4", "set", "interface", iface, "metric=1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("netsh.exe")
                .args(["interface", "ipv6", "set", "interface", iface, "metric=1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        let _ = Command::new("ipconfig.exe")
            .arg("/flushdns")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (enable, tun_name);
}

// =========================================================================
// SHA-256 (for embedded core & geoip/geosite verification via sha2)
// =========================================================================

#[cfg(test)]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn hex_prefix(bytes: &[u8; 32], count: usize) -> String {
    let mut s = String::with_capacity(count * 2);
    for b in bytes.iter().take(count) {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

// =========================================================================
// SUBSCRIPTION FETCHER & PAYLOAD PARSER
// =========================================================================

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubscriptionTraffic {
    pub used_gb: f32,
    pub remaining_gb: Option<f32>,
    pub total_gb: Option<f32>,
}

#[derive(Clone, Debug)]
pub struct SubscriptionResult {
    pub sub_url: String,
    pub sub_name: String,
    pub nodes: Vec<Node>,
    pub traffic: Option<SubscriptionTraffic>,
}

pub fn is_subscription_url(s: &str) -> bool {
    let t = s.trim();
    strip_prefix_icase(t, "https://").is_some()
        || strip_prefix_icase(t, "http://").is_some()
        || strip_prefix_icase(t, "sub://").is_some()
}

fn strip_prefix_icase<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn shared_http_agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .into()
    })
}

pub fn fetch_subscription_traffic(raw_url: &str, send_hwid: bool) -> Option<SubscriptionTraffic> {
    let trimmed = raw_url.trim();
    let url = if let Some(b64) = strip_prefix_icase(trimmed, "sub://") {
        let decoded = base64_decode(b64.split('#').next().unwrap_or(b64))
            .and_then(|v| String::from_utf8(v).ok())?;
        decoded.trim().to_string()
    } else {
        trimmed.to_string()
    };
    if strip_prefix_icase(&url, "https://").is_none() && strip_prefix_icase(&url, "http://").is_none() {
        return None;
    }
    let agent = shared_http_agent();
    let hwid = if send_hwid { Some(compute_hwid()) } else { None };
    let os_name = if cfg!(target_os = "windows") { "Windows" } else { "Linux" };
    // Fast path: try HEAD first to avoid downloading/parsing full node list
    let mut head_req = agent.head(&url).header("User-Agent", "v2rayN/6.45");
    if let Some(ref h) = hwid {
        head_req = head_req
            .header("x-hwid", h)
            .header("x-device-os", os_name)
            .header("x-ver-os", env!("CARGO_PKG_VERSION"))
            .header("x-device-model", "AnimeShield");
    }
    if let Ok(resp) = head_req.call()
        && let Some(traffic) = resp
            .headers()
            .get("subscription-userinfo")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_subscription_userinfo)
    {
        return Some(traffic);
    }
    // Fallback: GET headers first, read body only if header missing
    let mut get_req = agent
        .get(&url)
        .header("User-Agent", "v2rayN/6.45")
        .header("Accept", "*/*");
    if let Some(ref h) = hwid {
        get_req = get_req
            .header("x-hwid", h)
            .header("x-device-os", os_name)
            .header("x-ver-os", env!("CARGO_PKG_VERSION"))
            .header("x-device-model", "AnimeShield");
    }
    let mut response = get_req.call().ok()?;
    if let Some(traffic) = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_subscription_userinfo)
    {
        return Some(traffic);
    }
    const MAX_SUB_BYTES: u64 = 10 * 1024 * 1024;
    let mut body = String::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_SUB_BYTES + 1)
        .read_to_string(&mut body)
        .ok()?;
    if body.len() as u64 > MAX_SUB_BYTES {
        return None;
    }
    extract_userinfo_from_body(&body)
}

fn compute_hwid() -> String {
    let mut seed = String::new();
    #[cfg(target_os = "linux")]
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        seed.push_str(id.trim());
    }
    #[cfg(target_os = "windows")]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_LOCAL_MACHINE;
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Cryptography")
            && let Ok(guid) = key.get_value::<String, _>("MachineGuid")
        {
            seed.push_str(guid.trim());
        }
    }
    if seed.is_empty()
        && let Ok(host) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME"))
    {
        seed.push_str(host.trim());
    }
    let mut h = sha2::Sha256::new();
    h.update(b"animeshield-hwid:");
    h.update(seed.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

pub fn fetch_subscription(
    raw_url: &str,
    id_prefix: &str,
    send_hwid: bool,
) -> Result<SubscriptionResult, String> {
    let trimmed = raw_url.trim();
    let url = if let Some(b64) = strip_prefix_icase(trimmed, "sub://") {
        let decoded = base64_decode(b64.split('#').next().unwrap_or(b64))
            .and_then(|v| String::from_utf8(v).ok())
            .ok_or_else(|| "Некорректная sub:// ссылка".to_string())?;
        decoded.trim().to_string()
    } else {
        trimmed.to_string()
    };

    if strip_prefix_icase(&url, "https://").is_none() && strip_prefix_icase(&url, "http://").is_none() {
        return Err("Ожидается http:// или https:// URL подписки".into());
    }

    let agent = shared_http_agent();

    let mut req = agent
        .get(&url)
        .header("User-Agent", "v2rayN/6.45")
        .header("Accept", "*/*");
    if send_hwid {
        let hwid = compute_hwid();
        let os_name = if cfg!(target_os = "windows") {
            "Windows"
        } else {
            "Linux"
        };
        req = req
            .header("x-hwid", &hwid)
            .header("x-device-os", os_name)
            .header("x-ver-os", env!("CARGO_PKG_VERSION"))
            .header("x-device-model", "AnimeShield");
    }
    let mut response = req
        .call()
        .map_err(|e| format!("Ошибка загрузки подписки: {e}"))?;

    let mut sub_name = response
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_profile_title)
        .or_else(|| {
            response
                .headers()
                .get("content-disposition")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_filename_from_cd)
        })
        .or_else(|| {
            url.split_once('#')
                .map(|(_, frag)| percent_decode(frag.trim()))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| host_from_url(&url));

    if sub_name.trim().is_empty() {
        sub_name = "Subscription".into();
    }

    let header_traffic = response
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_subscription_userinfo);

    const MAX_SUB_BYTES: u64 = 10 * 1024 * 1024;
    let mut body = String::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_SUB_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|e| format!("Ошибка чтения ответа подписки: {e}"))?;
    if body.len() as u64 > MAX_SUB_BYTES {
        return Err("Ответ подписки превышает допустимый размер (10 МБ)".into());
    }

    let traffic = header_traffic.or_else(|| extract_userinfo_from_body(&body));
    let nodes = parse_subscription_payload(&body, &sub_name, id_prefix)?;

    Ok(SubscriptionResult {
        sub_url: url,
        sub_name,
        nodes,
        traffic,
    })
}

pub fn parse_subscription_payload(
    body: &str,
    group_name: &str,
    id_prefix: &str,
) -> Result<Vec<Node>, String> {
    let trimmed = body.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("Подписка вернула пустой ответ".into());
    }

    let mut nodes = extract_share_links(trimmed, group_name, id_prefix);

    if nodes.is_empty()
        && let Some(decoded_bytes) = base64_decode(trimmed)
        && let Ok(decoded_text) = String::from_utf8(decoded_bytes)
    {
        nodes = extract_share_links(&decoded_text, group_name, id_prefix);
    }

    if nodes.is_empty()
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        nodes = extract_nodes_from_json(&val, group_name, id_prefix);
    }

    if nodes.is_empty() {
        return Err(
            "В ответе подписки не найдено узлов (vless://, vmess://, trojan://, ss://, hy2://)".into(),
        );
    }

    Ok(nodes)
}

fn format_hy_bandwidth(raw: &str) -> String {
    let t = raw.trim();
    if t.chars().all(|c| c.is_ascii_digit()) {
        format!("{t} mbps")
    } else {
        t.to_string()
    }
}

fn extract_share_links(text: &str, group_name: &str, id_prefix: &str) -> Vec<Node> {
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if strip_prefix_icase(line, "vless://").is_some()
            || strip_prefix_icase(line, "vmess://").is_some()
            || strip_prefix_icase(line, "trojan://").is_some()
            || strip_prefix_icase(line, "ss://").is_some()
            || strip_prefix_icase(line, "hy2://").is_some()
            || strip_prefix_icase(line, "hysteria2://").is_some()
            || strip_prefix_icase(line, "hysteria://").is_some()
        {
            let id = format!("{id_prefix}-{idx}");
            if let Ok(mut node) = parse_share_link(line, id) {
                node.group = group_name.to_string();
                out.push(node);
            }
        }
    }
    out
}

fn extract_nodes_from_json(val: &Value, group_name: &str, id_prefix: &str) -> Vec<Node> {
    let mut out = Vec::new();
    if let Some(arr) = val.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            if let Some(s) = item.as_str()
                && let Ok(mut node) = parse_share_link(s, format!("{id_prefix}-j{idx}"))
            {
                node.group = group_name.to_string();
                out.push(node);
            } else if item.is_object() {
                out.extend(extract_nodes_from_json(
                    item,
                    group_name,
                    &format!("{id_prefix}-j{idx}"),
                ));
            }
        }
    } else if let Some(outbounds) = val.get("outbounds").and_then(Value::as_array) {
        for (idx, ob) in outbounds.iter().enumerate() {
            let proto = ob.get("protocol").and_then(Value::as_str).unwrap_or("");
            if !matches!(proto, "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria") {
                continue;
            }
            if let Some(node) = node_from_xray_outbound(ob, group_name, format!("{id_prefix}-ob{idx}")) {
                out.push(node);
            }
        }
    }
    out
}

fn node_from_xray_outbound(ob: &Value, group_name: &str, id: String) -> Option<Node> {
    let proto_str = ob.get("protocol").and_then(Value::as_str)?;
    let tag = ob
        .get("tag")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != "proxy")
        .unwrap_or("Xray Node")
        .to_string();
    let stream = ob.get("streamSettings").unwrap_or(&Value::Null);
    let network = stream
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_string();
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string();

    let (sni, fp, pbk, sid, spx, allow_insecure, pin_sha256, alpn) = if security == "reality" {
        let r = stream.get("realitySettings").unwrap_or(&Value::Null);
        (
            r.get("serverName").and_then(Value::as_str).unwrap_or("").to_string(),
            r.get("fingerprint").and_then(Value::as_str).unwrap_or("chrome").to_string(),
            r.get("publicKey").and_then(Value::as_str).unwrap_or("").to_string(),
            r.get("shortId").and_then(Value::as_str).unwrap_or("").to_string(),
            r.get("spiderX").and_then(Value::as_str).unwrap_or("").to_string(),
            false,
            String::new(),
            String::new(),
        )
    } else if security == "tls" {
        let t = stream.get("tlsSettings").unwrap_or(&Value::Null);
        let alpn = t
            .get("alpn")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        (
            t.get("serverName").and_then(Value::as_str).unwrap_or("").to_string(),
            t.get("fingerprint").and_then(Value::as_str).unwrap_or("chrome").to_string(),
            String::new(),
            String::new(),
            String::new(),
            t.get("allowInsecure").and_then(Value::as_bool).unwrap_or(false),
            t.get("pinnedPeerCertSha256").and_then(Value::as_str).unwrap_or("").to_string(),
            alpn,
        )
    } else {
        (String::new(), "chrome".into(), String::new(), String::new(), String::new(), false, String::new(), String::new())
    };

    let (path, host_header, mode) = match network.as_str() {
        "ws" => {
            let ws = stream.get("wsSettings").unwrap_or(&Value::Null);
            let p = ws.get("path").and_then(Value::as_str).unwrap_or("").to_string();
            let h = ws
                .get("headers")
                .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            (p, h, String::new())
        }
        "grpc" => {
            let grpc = stream.get("grpcSettings").unwrap_or(&Value::Null);
            let p = grpc
                .get("serviceName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let m = if grpc.get("multiMode").and_then(Value::as_bool).unwrap_or(false) {
                "multi".to_string()
            } else {
                String::new()
            };
            (p, String::new(), m)
        }
        "xhttp" | "splithttp" => {
            let xh = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .unwrap_or(&Value::Null);
            let p = xh.get("path").and_then(Value::as_str).unwrap_or("").to_string();
            let h = xh.get("host").and_then(Value::as_str).unwrap_or("").to_string();
            let m = xh.get("mode").and_then(Value::as_str).unwrap_or("").to_string();
            (p, h, m)
        }
        _ => (String::new(), String::new(), String::new()),
    };

    let mut obfs = String::new();
    let mut obfs_password = String::new();
    let mut hy_up = String::new();
    let mut hy_down = String::new();

    let (protocol, host, port, credential, flow, ss_method) = match proto_str {
        "vless" | "vmess" => {
            let st = ob.get("settings")?;
            let (host, port, cred, flow) = if let Some(vnext) = st.get("vnext").and_then(Value::as_array).and_then(|a| a.first()) {
                let host = vnext.get("address")?.as_str()?.to_string();
                let port = u16::try_from(vnext.get("port")?.as_u64()?).ok().filter(|&p| p > 0)?;
                let user = vnext.get("users")?.as_array()?.first()?;
                let cred = user.get("id")?.as_str()?.to_string();
                let flow = user.get("flow").and_then(Value::as_str).unwrap_or("").to_string();
                (host, port, cred, flow)
            } else {
                let host = st.get("address")?.as_str()?.to_string();
                let port = u16::try_from(st.get("port")?.as_u64()?).ok().filter(|&p| p > 0)?;
                let cred = st.get("id")?.as_str()?.to_string();
                let flow = st.get("flow").and_then(Value::as_str).unwrap_or("").to_string();
                (host, port, cred, flow)
            };
            let p = if proto_str == "vless" {
                OutboundProtocol::Vless
            } else {
                OutboundProtocol::Vmess
            };
            (p, host, port, cred, flow, String::new())
        }
        "trojan" => {
            let st = ob.get("settings")?;
            let srv = st.get("servers").and_then(Value::as_array).and_then(|a| a.first()).unwrap_or(st);
            let host = srv.get("address")?.as_str()?.to_string();
            let port = u16::try_from(srv.get("port")?.as_u64()?).ok().filter(|&p| p > 0)?;
            let cred = srv.get("password")?.as_str()?.to_string();
            (OutboundProtocol::Trojan, host, port, cred, String::new(), String::new())
        }
        "shadowsocks" => {
            let st = ob.get("settings")?;
            let srv = st.get("servers").and_then(Value::as_array).and_then(|a| a.first()).unwrap_or(st);
            let host = srv.get("address")?.as_str()?.to_string();
            let port = u16::try_from(srv.get("port")?.as_u64()?).ok().filter(|&p| p > 0)?;
            let cred = srv.get("password")?.as_str()?.to_string();
            let method = srv.get("method").and_then(Value::as_str).unwrap_or("aes-256-gcm").to_string();
            (OutboundProtocol::Shadowsocks, host, port, cred, String::new(), method)
        }
        "hysteria" => {
            let st = ob.get("settings")?;
            let host = st.get("address")?.as_str()?.to_string();
            let port = u16::try_from(st.get("port")?.as_u64()?).ok().filter(|&p| p > 0)?;
            let hs = stream.get("hysteriaSettings").unwrap_or(&Value::Null);
            let cred = hs.get("auth").and_then(Value::as_str).unwrap_or("").to_string();
            if let Some(cong) = hs.get("congestion") {
                hy_up = cong.get("up").and_then(Value::as_str).unwrap_or("").to_string();
                hy_down = cong.get("down").and_then(Value::as_str).unwrap_or("").to_string();
            }
            if let Some(udp_masks) = stream.get("finalmask").and_then(|f| f.get("udp")).and_then(Value::as_array) {
                for m in udp_masks {
                    if m.get("type").and_then(Value::as_str) == Some("salamander") {
                        obfs = "salamander".into();
                        obfs_password = m
                            .get("settings")
                            .and_then(|s| s.get("password"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
            (OutboundProtocol::Hysteria, host, port, cred, String::new(), String::new())
        }
        _ => return None,
    };

    let raw_name = if tag == "Xray Node" {
        format!("{host}:{port}")
    } else {
        tag
    };
    let flag = guess_flag(&raw_name);
    let display_name = normalize_display_name(&raw_name);
    let proto_label = format!(
        "{} · {}",
        proto_str.to_uppercase(),
        if security != "none" {
            security.to_uppercase()
        } else {
            network.to_uppercase()
        }
    );

    Some(Node {
        id,
        group: group_name.to_string(),
        flag,
        name: display_name,
        host: host.clone(),
        port,
        proto: proto_label,
        sni: if sni.is_empty() { host.clone() } else { sni },
        ping: 0,
        ip: host,
        protocol,
        credential,
        flow,
        network,
        security,
        fingerprint: fp,
        public_key: pbk,
        short_id: sid,
        path,
        host_header,
        ss_method,
        allow_insecure,
        alpn,
        mode,
        spider_x: spx,
        obfs,
        obfs_password,
        hy_up,
        hy_down,
        pin_sha256,
    })
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(b64) = strip_prefix_icase(t, "base64:") {
        let bytes = base64_decode(b64.trim())?;
        let s = String::from_utf8(bytes).ok()?;
        let s = s.trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        let decoded = percent_decode(t);
        let s = decoded.trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

fn parse_filename_from_cd(cd: &str) -> Option<String> {
    for part in cd.split(';').map(str::trim) {
        if let Some(rest) = strip_prefix_icase(part, "filename*=UTF-8''") {
            let decoded = percent_decode(rest.trim_matches('"'));
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
        if let Some(rest) = strip_prefix_icase(part, "filename=") {
            let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn host_from_url(url: &str) -> String {
    let without_scheme = strip_prefix_icase(url, "https://")
        .or_else(|| strip_prefix_icase(url, "http://"))
        .unwrap_or(url);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("Subscription");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map_or(host_port, |(h, _)| h)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if host.is_empty() {
        "Subscription".to_string()
    } else {
        host.to_string()
    }
}

fn extract_userinfo_from_body(body: &str) -> Option<SubscriptionTraffic> {
    if let Some(t) = find_userinfo_comment(body) {
        return Some(t);
    }
    let decoded = base64_decode(body.trim()).and_then(|b| String::from_utf8(b).ok())?;
    find_userinfo_comment(&decoded)
}

fn find_userinfo_comment(text: &str) -> Option<SubscriptionTraffic> {
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(idx) = lower.find("subscription-userinfo:") {
            let rest = &trimmed[idx + "subscription-userinfo:".len()..];
            if let Some(t) = parse_subscription_userinfo(rest) {
                return Some(t);
            }
        }
    }
    None
}

fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionTraffic> {
    let mut upload: u64 = 0;
    let mut download: u64 = 0;
    let mut total: Option<u64> = None;
    let mut saw_usage = false;

    for part in header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let num = v
                .trim()
                .parse::<u64>()
                .ok()
                .or_else(|| {
                    let f = v.trim().parse::<f64>().ok()?;
                    if f.is_finite() && f >= 0.0 {
                        Some(f as u64)
                    } else {
                        None
                    }
                });
            if let Some(val) = num {
                match k.trim().to_ascii_lowercase().as_str() {
                    "upload" => {
                        upload = val;
                        saw_usage = true;
                    }
                    "download" => {
                        download = val;
                        saw_usage = true;
                    }
                    "total" => {
                        total = Some(val);
                        saw_usage = true;
                    }
                    _ => {}
                }
            }
        }
    }

    if !saw_usage {
        return None;
    }

    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let used_bytes = upload.saturating_add(download);
    let used_gb = (used_bytes as f64 / GB) as f32;

    if let Some(tot) = total
        && tot > 0
    {
        let rem = tot.saturating_sub(used_bytes);
        Some(SubscriptionTraffic {
            used_gb,
            remaining_gb: Some((rem as f64 / GB) as f32),
            total_gb: Some((tot as f64 / GB) as f32),
        })
    } else {
        // total == 0 or omitted -> unlimited plan
        Some(SubscriptionTraffic {
            used_gb,
            remaining_gb: None,
            total_gb: None,
        })
    }
}

// =========================================================================
// SHARE LINK PARSER (vless://, vmess://, trojan://, ss://)
// =========================================================================

pub fn parse_share_link(raw: &str, id: String) -> Result<Node, String> {
    let line = raw.trim();
    if let Some(rest) = strip_prefix_icase(line, "vless://") {
        parse_vless_or_trojan(rest, id, OutboundProtocol::Vless)
    } else if let Some(rest) = strip_prefix_icase(line, "trojan://") {
        parse_vless_or_trojan(rest, id, OutboundProtocol::Trojan)
    } else if let Some(rest) = strip_prefix_icase(line, "vmess://") {
        parse_vmess(rest, id)
    } else if let Some(rest) = strip_prefix_icase(line, "ss://") {
        parse_ss(rest, id)
    } else if let Some(rest) = strip_prefix_icase(line, "hy2://").or_else(|| strip_prefix_icase(line, "hysteria2://")) {
        parse_hysteria(rest, id)
    } else if let Some(rest) = strip_prefix_icase(line, "hysteria://") {
        parse_hysteria(rest, id)
    } else {
        Err("Неподдерживаемый протокол (ожидается vless://, vmess://, trojan://, ss:// или hy2://)".into())
    }
}

fn parse_vless_or_trojan(
    rest: &str,
    id: String,
    protocol: OutboundProtocol,
) -> Result<Node, String> {
    let (main_part, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority, query_str) = match main_part.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main_part, ""),
    };

    let (cred, host_port) = authority
        .rsplit_once('@')
        .ok_or_else(|| "Отсутствует @ в ссылке".to_string())?;
    let (host, port) = split_host_port(host_port.trim_end_matches('/'), 443)?;
    let params = parse_query(query_str);

    let network = params
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let security = params
        .get("security")
        .cloned()
        .unwrap_or_else(|| {
            if protocol == OutboundProtocol::Trojan {
                "tls".into()
            } else {
                "none".into()
            }
        });
    let sni = params
        .get("sni")
        .or_else(|| params.get("servername"))
        .cloned()
        .unwrap_or_else(|| host.clone());
    let fingerprint = params
        .get("fp")
        .cloned()
        .unwrap_or_else(|| "chrome".into());
    let public_key = params.get("pbk").cloned().unwrap_or_default();
    let short_id = params.get("sid").cloned().unwrap_or_default();
    let flow = params.get("flow").cloned().unwrap_or_default();
    let path = params
        .get("path")
        .or_else(|| params.get("servicename"))
        .cloned()
        .unwrap_or_default();
    let host_header = params.get("host").cloned().unwrap_or_default();
    let alpn = params.get("alpn").cloned().unwrap_or_default();
    let mode = params.get("mode").cloned().unwrap_or_default();
    let spider_x = params.get("spx").cloned().unwrap_or_default();
    let pin_sha256 = params
        .get("pcs")
        .or_else(|| params.get("pinsha256"))
        .cloned()
        .unwrap_or_default();
    let allow_insecure = params
        .get("allowinsecure")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let raw_name = fragment
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let flag = guess_flag(&raw_name);
    let name = normalize_display_name(&raw_name);

    let proto_label = format!(
        "{} · {}",
        protocol.as_xray_name().to_uppercase(),
        if security != "none" {
            security.to_uppercase()
        } else {
            network.to_uppercase()
        }
    );

    Ok(Node {
        id,
        group: "Custom".into(),
        flag,
        name,
        host: host.clone(),
        port,
        proto: proto_label,
        sni,
        ping: 0,
        ip: host,
        protocol,
        credential: percent_decode(cred),
        flow,
        network,
        security,
        fingerprint,
        public_key,
        short_id,
        path,
        host_header,
        ss_method: String::new(),
        allow_insecure,
        alpn,
        mode,
        spider_x,
        obfs: String::new(),
        obfs_password: String::new(),
        hy_up: String::new(),
        hy_down: String::new(),
        pin_sha256,
    })
}

fn parse_vmess(rest: &str, id: String) -> Result<Node, String> {
    let raw_b64 = rest.split('#').next().unwrap_or(rest).trim();
    let decoded = base64_decode(raw_b64).ok_or_else(|| "Неверный base64 в vmess://".to_string())?;
    let v: Value =
        serde_json::from_slice(&decoded).map_err(|e| format!("Ошибка JSON в vmess://: {e}"))?;

    let host = v
        .get("add")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В vmess:// отсутствует add".to_string())?
        .to_string();
    let port = match v.get("port") {
        Some(Value::Number(n)) => u16::try_from(n.as_u64().ok_or("Некорректный порт в vmess://")?)
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Некорректный порт в vmess://".to_string())?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("Некорректный порт в vmess://: {s}"))?,
        None => 443,
        _ => return Err("Некорректный порт в vmess://".to_string()),
    };
    let uuid = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let network = v
        .get("net")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_string();
    let security = v
        .get("tls")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("none")
        .to_string();
    let host_header = v
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sni = v
        .get("sni")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| (!host_header.is_empty()).then_some(host_header.as_str()))
        .unwrap_or(&host)
        .to_string();
    let path = v
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let raw_name = v
        .get("ps")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host)
        .to_string();
    let flag = guess_flag(&raw_name);
    let name = normalize_display_name(&raw_name);

    let proto_label = format!("VMESS · {}", network.to_uppercase());
    Ok(Node {
        id,
        group: "Custom".into(),
        flag,
        name,
        host: host.clone(),
        port,
        proto: proto_label,
        sni,
        ping: 0,
        ip: host,
        protocol: OutboundProtocol::Vmess,
        credential: uuid,
        flow: String::new(),
        network,
        security,
        fingerprint: "chrome".into(),
        public_key: String::new(),
        short_id: String::new(),
        path,
        host_header,
        ss_method: String::new(),
        allow_insecure: false,
        alpn: String::new(),
        mode: String::new(),
        spider_x: String::new(),
        obfs: String::new(),
        obfs_password: String::new(),
        hy_up: String::new(),
        hy_down: String::new(),
        pin_sha256: String::new(),
    })
}

fn parse_ss(rest: &str, id: String) -> Result<Node, String> {
    let (main_part, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let main_clean = main_part.split('?').next().unwrap_or(main_part).trim_end_matches('/');

    let (method, password, host, port) = if let Some((user_info, host_port)) = main_clean.rsplit_once('@') {
        let (host, port) = split_host_port(host_port.trim_end_matches('/'), 8388)?;
        let decoded_auth = base64_decode(user_info)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| percent_decode(user_info));
        let (method, password) = decoded_auth
            .split_once(':')
            .ok_or_else(|| "Неверные учётные данные ss://".to_string())?;
        (method.to_string(), password.to_string(), host, port)
    } else {
        // Legacy format: ss://base64(method:password@host:port)#name
        let decoded = base64_decode(main_clean)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| "Неподдерживаемый формат ss://".to_string())?;
        let (auth, host_port) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "Неподдерживаемый формат ss://".to_string())?;
        let (host, port) = split_host_port(host_port.trim_end_matches('/'), 8388)?;
        let (method, password) = auth
            .split_once(':')
            .ok_or_else(|| "Неверные учётные данные ss://".to_string())?;
        if method.trim().is_empty() || password.is_empty() {
            return Err("Пустой method или password в ss://".to_string());
        }
        (method.trim().to_string(), password.to_string(), host, port)
    };

    let raw_name = fragment
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let flag = guess_flag(&raw_name);
    let name = normalize_display_name(&raw_name);

    Ok(Node {
        id,
        group: "Custom".into(),
        flag,
        name,
        host: host.clone(),
        port,
        proto: format!("SS · {}", method.to_uppercase()),
        sni: String::new(),
        ping: 0,
        ip: host,
        protocol: OutboundProtocol::Shadowsocks,
        credential: password,
        flow: String::new(),
        network: "tcp".into(),
        security: "none".into(),
        fingerprint: String::new(),
        public_key: String::new(),
        short_id: String::new(),
        path: String::new(),
        host_header: String::new(),
        ss_method: method,
        allow_insecure: false,
        alpn: String::new(),
        mode: String::new(),
        spider_x: String::new(),
        obfs: String::new(),
        obfs_password: String::new(),
        hy_up: String::new(),
        hy_down: String::new(),
        pin_sha256: String::new(),
    })
}

fn parse_hysteria(rest: &str, id: String) -> Result<Node, String> {
    let (main_part, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority, query_str) = match main_part.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main_part, ""),
    };
    let params = parse_query(query_str);

    let (cred_raw, host_port) = match authority.rsplit_once('@') {
        Some((c, hp)) => (c.to_string(), hp),
        None => (
            params.get("auth").cloned().unwrap_or_default(),
            authority,
        ),
    };
    // Handle multi-port syntax like host:443,10000-20000 or host:443/
    let hp_clean = host_port.trim_end_matches('/').split(',').next().unwrap_or(host_port);
    let (host, port) = split_host_port(hp_clean, 443)?;

    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .cloned()
        .unwrap_or_else(|| host.clone());
    let alpn = params
        .get("alpn")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "h3".into());
    let obfs = params.get("obfs").cloned().unwrap_or_default();
    let obfs_password = params
        .get("obfs-password")
        .or_else(|| params.get("obfsparam"))
        .cloned()
        .unwrap_or_default();
    let hy_up = params
        .get("up")
        .or_else(|| params.get("upmbps"))
        .cloned()
        .unwrap_or_default();
    let hy_down = params
        .get("down")
        .or_else(|| params.get("downmbps"))
        .cloned()
        .unwrap_or_default();
    let pin_sha256 = params
        .get("pinsha256")
        .or_else(|| params.get("pcs"))
        .cloned()
        .unwrap_or_default();
    let allow_insecure = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let raw_name = fragment
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let flag = guess_flag(&raw_name);
    let name = normalize_display_name(&raw_name);
    let proto_label = if !obfs.is_empty() && !obfs.eq_ignore_ascii_case("none") {
        format!("HYSTERIA2 · {}", obfs.to_uppercase())
    } else {
        "HYSTERIA2 · TLS".into()
    };

    Ok(Node {
        id,
        group: "Custom".into(),
        flag,
        name,
        host: host.clone(),
        port,
        proto: proto_label,
        sni,
        ping: 0,
        ip: host,
        protocol: OutboundProtocol::Hysteria,
        credential: percent_decode(&cred_raw),
        flow: String::new(),
        network: "hysteria".into(),
        security: "tls".into(),
        fingerprint: String::new(),
        public_key: String::new(),
        short_id: String::new(),
        path: String::new(),
        host_header: String::new(),
        ss_method: String::new(),
        allow_insecure,
        alpn,
        mode: String::new(),
        spider_x: String::new(),
        obfs,
        obfs_password,
        hy_up,
        hy_down,
        pin_sha256,
    })
}

pub fn strip_flag_emojis(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut iter = raw.chars().peekable();
    while let Some(ch) = iter.next() {
        let cp = ch as u32;
        if (0x1F1E6..=0x1F1FF).contains(&cp) || (0xE0020..=0xE007F).contains(&cp) {
            continue;
        }
        // Subdivision flags (🏴󠁧󠁢󠁥󠁮󠁧󠁿) or white/black flag emojis (🏳️, 🏴)
        if cp == 0x1F3F3 || cp == 0x1F3F4 {
            while let Some(&next_ch) = iter.peek() {
                let ncp = next_ch as u32;
                if matches!(ncp, 0xFE0E | 0xFE0F | 0x200D) || (0xE0020..=0xE007F).contains(&ncp) {
                    iter.next();
                } else {
                    break;
                }
            }
            continue;
        }
        cleaned.push(ch);
    }

    let mut out = String::with_capacity(cleaned.len());
    let mut prev_space = false;
    for ch in cleaned.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }

    let trimmed = out
        .trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .trim();
    if trimmed.is_empty() {
        raw.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn normalize_display_name(raw: &str) -> String {
    strip_flag_emojis(raw)
}

pub fn sanitize_display_name(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_unsupported_emoji_char(ch) {
            continue;
        }
        cleaned.push(ch);
    }

    // Collapse consecutive spaces and strip orphaned leading/trailing separators
    let mut out = String::with_capacity(cleaned.len());
    let mut prev_space = false;
    for ch in cleaned.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }

    let trimmed = out
        .trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .trim();
    if trimmed.is_empty() {
        raw.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_unsupported_emoji_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x200D          // ZWJ
        | 0x20E3        // Combining enclosing keycap
        | 0xFE00..=0xFE0F // Variation selectors
        | 0x2300..=0x23FF // Misc technical (e.g. ⏳, ⏱)
        | 0x2600..=0x27BF // Misc symbols & Dingbats (⚡, ✈, ✨, etc.; note · is 0x00B7)
        | 0x1F1E6..=0x1F1FF // Regional indicator flags
        | 0x1F300..=0x1FAFF // Emoji & Pictographs
        | 0xE0020..=0xE007F // Tag characters
    )
}

fn has_token(lower: &str, token: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == token)
}

fn guess_flag(name: &str) -> FlagKind {
    let l = name.to_lowercase();
    if l.contains("tokyo") || l.contains("japan") || has_token(&l, "jp") || name.contains("🇯🇵") {
        FlagKind::Jp
    } else if l.contains("singapore") || has_token(&l, "sg") || name.contains("🇸🇬") {
        FlagKind::Sg
    } else if l.contains("helsinki") || l.contains("finland") || has_token(&l, "fi") || name.contains("🇫🇮") {
        FlagKind::Fi
    } else if l.contains("frankfurt") || l.contains("germany") || has_token(&l, "de") || name.contains("🇩🇪") {
        FlagKind::De
    } else if l.contains("amsterdam") || l.contains("netherlands") || has_token(&l, "nl") || name.contains("🇳🇱") {
        FlagKind::Nl
    } else if l.contains("los angeles") || l.contains("usa") || has_token(&l, "us") || name.contains("🇺🇸") {
        FlagKind::Us
    } else {
        FlagKind::Globe
    }
}

fn split_host_port(hp: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(stripped) = hp.strip_prefix('[') {
        if let Some((h, rest)) = stripped.split_once(']') {
            if h.is_empty() {
                return Err("Пустой хост".into());
            }
            let port = if rest.is_empty() {
                default_port
            } else if let Some(p_str) = rest.strip_prefix(':') {
                let p = p_str
                    .parse::<u16>()
                    .map_err(|_| format!("Некорректный порт: {p_str}"))?;
                if p == 0 {
                    return Err("Некорректный порт: 0".into());
                }
                p
            } else {
                return Err("Некорректный IPv6 адрес".into());
            };
            return Ok((h.to_string(), port));
        }
        return Err("Некорректный IPv6 адрес".into());
    }
    if hp.matches(':').count() > 1 {
        if hp.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok((hp.to_string(), default_port));
        }
        return Err("Некорректный адрес/порт".into());
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        if h.is_empty() {
            return Err("Пустой хост".into());
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("Некорректный порт: {p}"))?;
        if port == 0 {
            return Err("Некорректный порт: 0".into());
        }
        Ok((h.to_string(), port))
    } else {
        if hp.is_empty() {
            return Err("Пустой хост".into());
        }
        Ok((hp.to_string(), default_port))
    }
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k).to_ascii_lowercase(), percent_decode(v));
        }
    }
    map
}

fn percent_decode_impl(s: &str, plus_to_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if plus_to_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_decode(s: &str) -> String {
    percent_decode_impl(s, false)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    let mut count = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        count += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if count % 4 == 1 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::default_rules;

    #[test]
    fn sha256_matches_nist_vector() {
        let hash = sha256_bytes(b"abc");
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_vless_reality_link() {
        let link = "vless://a8f31c90-7d1e-441b-9a12-8910e4ff3201@jp-shibuya.animeshield.moe:443?security=reality&sni=pixiv.net&fp=chrome&pbk=PUBKEY123&sid=ab12&flow=xtls-rprx-vision#Tokyo%20%C2%B7%20Shibuya";
        let node = parse_share_link(link, "test-1".into()).unwrap();
        assert_eq!(node.protocol, OutboundProtocol::Vless);
        assert_eq!(node.name, "Tokyo · Shibuya");
        assert_eq!(node.host, "jp-shibuya.animeshield.moe");
        assert_eq!(node.port, 443);
        assert_eq!(node.sni, "pixiv.net");
        assert_eq!(node.public_key, "PUBKEY123");
        assert_eq!(node.short_id, "ab12");
        assert_eq!(node.flow, "xtls-rprx-vision");
        assert_eq!(node.flag, FlagKind::Jp);
    }

    #[test]
    fn builds_valid_config_without_geo_assets() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&path=/ws#Test";
        let node = parse_share_link(link, "t".into()).unwrap();
        let rules = default_rules();
        let cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Manual,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Proxy,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: true,
            mux_concurrency: 8,
            fakedns: false,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1, 8.8.8.8",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: false,
            has_geosite: false,
        });
        assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
        assert!(cfg["outbounds"][0].get("mux").is_none());
        assert_eq!(cfg["outbounds"][0]["settings"]["multiplex"]["enabled"], true);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);

        let tun_cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Tun,
            domain_strategy: DomainStrategy::IPOnDemand,
            default_outbound: RuleAction::Direct,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 16,
            fakedns: true,
            ipv6: false,
            kill_switch: false,
            socks_port: 10818,
            http_port: 10819,
            allow_lan: true,
            log_level: XrayLogLevel::Info,
            default_fingerprint: UtlsFingerprint::Firefox,
            dns_servers: "9.9.9.9, 1.1.1.1",
            tun_name: "shield0",
            tun_mtu: 1420,
            has_geoip: true,
            has_geosite: true,
        });
        assert_eq!(tun_cfg["inbounds"][0]["protocol"], "tun");
        assert_eq!(tun_cfg["inbounds"][0]["settings"]["name"], "shield0");
        assert_eq!(tun_cfg["inbounds"][0]["settings"]["MTU"], 1420);
        assert_eq!(tun_cfg["inbounds"][1]["listen"], "0.0.0.0");
        assert_eq!(tun_cfg["inbounds"][1]["port"], 10818);
        assert_eq!(tun_cfg["log"]["loglevel"], "info");
        assert_eq!(
            tun_cfg["inbounds"][0]["settings"]["autoSystemRoutingTable"][0],
            "0.0.0.0/1"
        );
        assert_eq!(
            tun_cfg["inbounds"][0]["settings"]["autoSystemRoutingTable"][1],
            "128.0.0.0/1"
        );
        assert_eq!(
            tun_cfg["inbounds"][0]["settings"]["autoOutboundsInterface"],
            "auto"
        );
        assert_eq!(
            tun_cfg["inbounds"][0]["settings"]["gateway"][0],
            "172.19.0.1/30"
        );
        assert_eq!(tun_cfg["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(
            tun_cfg["routing"]["rules"].as_array().unwrap().last().unwrap()["outboundTag"],
            "direct"
        );
    }

    #[test]
    fn embedded_core_sync_skips_when_sha256_matches() {
        let tmp = std::env::temp_dir().join(format!(
            "animeshield_core_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("test.bin");
        let payload = b"embedded-xray-payload";
        let hash = sha256_bytes(payload);

        let len = payload.len() as u64;
        assert!(sync_embedded_file(&f, payload, len, &hash, true).unwrap());
        assert!(!sync_embedded_file(&f, payload, len, &hash, true).unwrap());

        // Corrupt on-disk file and verify mismatch triggers overwrite
        fs::write(&f, b"corrupted").unwrap();
        assert!(sync_embedded_file(&f, payload, len, &hash, true).unwrap());
        assert_eq!(fs::read(&f).unwrap(), payload);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_vless_trailing_slash_and_legacy_ss() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@de.example.com:8443/?type=xhttp&security=reality&sni=google.com&mode=auto#DE";
        let n1 = parse_share_link(vless, "1".into()).unwrap();
        assert_eq!(n1.host, "de.example.com");
        assert_eq!(n1.port, 8443);
        assert_eq!(n1.network, "xhttp");
        assert_eq!(n1.mode, "auto");

        // legacy ss: base64("aes-256-gcm:secret@ss.example.com:8388")
        let ss = "ss://YWVzLTI1Ni1nY206c2VjcmV0QHNzLmV4YW1wbGUuY29tOjgzODg=#LegacySS";
        let n2 = parse_share_link(ss, "2".into()).unwrap();
        assert_eq!(n2.protocol, OutboundProtocol::Shadowsocks);
        assert_eq!(n2.host, "ss.example.com");
        assert_eq!(n2.port, 8388);
        assert_eq!(n2.ss_method, "aes-256-gcm");
        assert_eq!(n2.credential, "secret");
        assert_eq!(n2.name, "LegacySS");
    }

    #[test]
    fn parses_base64_subscription_and_headers() {
        // base64("vless://11111111-2222-3333-4444-555555555555@a.com:443?security=tls#NodeA\ntrojan://pass@b.com:443#NodeB")
        let b64 = "dmxlc3M6Ly8xMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTVAYS5jb206NDQzP3NlY3VyaXR5PXRscyNOb2RlQQp0cm9qYW46Ly9wYXNzQGIuY29tOjQ0MyNOb2RlQg==";
        let nodes = parse_subscription_payload(b64, "MySub", "sub").unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].group, "MySub");
        assert_eq!(nodes[0].name, "NodeA");
        assert_eq!(nodes[1].name, "NodeB");

        let t1 = parse_subscription_userinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1900000000").unwrap();
        assert!((t1.used_gb - 3.0).abs() < 0.01);
        assert!((t1.remaining_gb.unwrap() - 7.0).abs() < 0.01);
        assert!((t1.total_gb.unwrap() - 10.0).abs() < 0.01);

        let t_unlim = parse_subscription_userinfo("upload=536870912; download=1073741824; total=0; expire=0").unwrap();
        assert!((t_unlim.used_gb - 1.5).abs() < 0.01);
        assert!(t_unlim.remaining_gb.is_none());
        assert!(t_unlim.total_gb.is_none());

        assert_eq!(decode_profile_title("base64:TXlWUE4=").as_deref(), Some("MyVPN"));
    }

    #[test]
    fn sanitizes_emoji_tofu_and_keeps_flag() {
        let raw = "🇫🇮 FI | ⚡ Основной · VLESS TCP";
        assert_eq!(guess_flag(raw), FlagKind::Fi);
        assert_eq!(sanitize_display_name(raw), "FI | Основной · VLESS TCP");

        let raw2 = "🇫🇮 📱 Резерв LTE/5G · VLESS IPv6";
        assert_eq!(guess_flag(raw2), FlagKind::Fi);
        assert_eq!(sanitize_display_name(raw2), "Резерв LTE/5G · VLESS IPv6");
    }

    #[test]
    fn builds_custom_process_and_domain_rule() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#Test";
        let node = parse_share_link(link, "t".into()).unwrap();
        let rules = vec![RouteRule {
            title: "Firefox Discord".into(),
            match_expr: String::new(),
            action: RuleAction::Proxy,
            enabled: true,
            domains: "discord.com, *.discordapp.com".into(),
            ips: String::new(),
            processes: "firefox, discord".into(),
            ports: "443".into(),
            network: "tcp".into(),
            protocols: "tls".into(),
            inbound_tag: "tun-in".into(),
        }];
        let cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Manual,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Direct,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 8,
            fakedns: false,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: true,
            has_geosite: true,
        });
        let r0 = &cfg["routing"]["rules"][0];
        assert_eq!(r0["domain"], json!(["domain:discord.com", "domain:discordapp.com"]));
        assert_eq!(r0["process"], json!(["firefox", "discord"]));
        assert_eq!(r0["port"], "443");
        assert_eq!(r0["network"], "tcp");
        assert_eq!(r0["protocol"], json!(["tls"]));
        assert_eq!(r0["inboundTag"], json!(["tun-in"]));
        assert_eq!(r0["outboundTag"], "proxy");
    }

    #[test]
    fn parses_hysteria2_and_builds_valid_xray_outbound() {
        let link = "hy2://my-pass@hy.example.com:8443/?sni=sni.example.com&obfs=salamander&obfs-password=obfs-pw&upmbps=50&downmbps=150&pinSHA256=deadbeef#%F0%9F%87%AF%F0%9F%87%B5%20%E2%9A%A1%20Tokyo%20Hy2";
        let node = parse_share_link(link, "hy-1".into()).unwrap();
        assert_eq!(node.protocol, OutboundProtocol::Hysteria);
        assert_eq!(node.host, "hy.example.com");
        assert_eq!(node.port, 8443);
        assert_eq!(node.credential, "my-pass");
        assert_eq!(node.sni, "sni.example.com");
        assert_eq!(node.obfs, "salamander");
        assert_eq!(node.obfs_password, "obfs-pw");
        assert_eq!(node.hy_up, "50");
        assert_eq!(node.hy_down, "150");
        assert_eq!(node.pin_sha256, "deadbeef");
        assert_eq!(node.flag, FlagKind::Jp);
        // Flag emojis are always stripped, other emojis are preserved in Node::name
        assert!(!node.name.contains('🇯'));
        assert!(node.name.contains('⚡'));
        assert_eq!(node.name, "⚡ Tokyo Hy2");
        assert_eq!(sanitize_display_name(&node.name), "Tokyo Hy2");

        let cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Manual,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Proxy,
            rules: &default_rules(),
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: true,
            mux_concurrency: 8,
            fakedns: false,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: false,
            has_geosite: false,
        });
        let ob = &cfg["outbounds"][0];
        assert_eq!(ob["protocol"], "hysteria");
        assert_eq!(ob["settings"]["version"], 2);
        assert_eq!(ob["settings"]["address"], "hy.example.com");
        assert_eq!(ob["settings"]["port"], 8443);
        assert_eq!(ob["streamSettings"]["network"], "hysteria");
        assert_eq!(ob["streamSettings"]["hysteriaSettings"]["auth"], "my-pass");
        assert_eq!(ob["streamSettings"]["hysteriaSettings"]["congestion"]["up"], "50 mbps");
        assert_eq!(ob["streamSettings"]["hysteriaSettings"]["congestion"]["down"], "150 mbps");
        assert_eq!(ob["streamSettings"]["finalmask"]["udp"][0]["type"], "salamander");
        assert_eq!(ob["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"], "obfs-pw");
        assert!(ob.get("mux").is_none());

        // Legacy hysteria:// query auth format
        let legacy = "hysteria://legacy.example.com:443?auth=secret1&peer=peer.example.com&upmbps=20&downmbps=100#LegacyHy";
        let node2 = parse_share_link(legacy, "hy-2".into()).unwrap();
        assert_eq!(node2.protocol, OutboundProtocol::Hysteria);
        assert_eq!(node2.credential, "secret1");
        assert_eq!(node2.sni, "peer.example.com");
        assert_eq!(node2.name, "LegacyHy");
    }

    #[test]
    fn parses_proc_route_and_direct_dns_packet() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
animeshield0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
animeshield0\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
";
        assert!(has_tun_split_route(route));
        assert_eq!(
            parse_physical_default_iface(route, "animeshield0").as_deref(),
            Some("wlan0")
        );
        assert!(is_fakedns_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_fakedns_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        let mut resp = build_dns_a_query("example.com", 0xA51E).unwrap();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ANCOUNT = 1
        // Answer: pointer to qname (0xC0 0x0C), TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4, 93.184.216.34
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let ips = parse_dns_a_response(&resp, 0xA51E);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn tun_fakedns_bypasses_direct_domains_and_uses_sockopt_strategy() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#Test";
        let node = parse_share_link(link, "t".into()).unwrap();
        let rules = default_rules();

        let smart_cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Tun,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Proxy,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 8,
            fakedns: true,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1, 8.8.8.8",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: true,
            has_geosite: true,
        });

        assert_eq!(
            smart_cfg["outbounds"][1]["streamSettings"]["sockopt"]["domainStrategy"],
            "UseIPv4"
        );
        assert_eq!(smart_cfg["dns"]["servers"][0]["tag"], "dns-direct");
        assert_eq!(smart_cfg["inbounds"][1]["sniffing"]["enabled"], true);
        assert_eq!(smart_cfg["inbounds"][1]["sniffing"]["destOverride"], json!(["http", "tls", "quic", "fakedns"]));
        assert_eq!(smart_cfg["inbounds"][2]["sniffing"]["destOverride"], json!(["http", "tls", "fakedns"]));
        assert!(smart_cfg["routing"]["rules"].as_array().unwrap().iter().any(|r| {
            r["inboundTag"] == json!(["dns-direct"]) && r["outboundTag"] == "direct"
        }));
        let servers = smart_cfg["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["address"], "tcp://1.1.1.1");
        assert_eq!(servers[0]["domains"], json!(["geosite:category-ru"]));
        assert_eq!(servers[1], "fakedns");

        let global_cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Tun,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Proxy,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 8,
            fakedns: true,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1, 8.8.8.8",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: true,
            has_geosite: true,
        });
        assert_eq!(global_cfg["dns"]["servers"][1], "fakedns");

        // FakeDNS pool (198.18.0.0/15) must be routed to proxy before geoip:private -> direct
        let rules_arr = smart_cfg["routing"]["rules"].as_array().unwrap();
        let fake_idx = rules_arr
            .iter()
            .position(|r| r["ip"] == json!(["198.18.0.0/15"]) && r["outboundTag"] == "proxy")
            .expect("FakeDNS pool rule missing");
        let priv_idx = rules_arr
            .iter()
            .position(|r| r["ip"] == json!(["geoip:private"]) && r["outboundTag"] == "direct")
            .expect("geoip:private rule missing");
        assert!(fake_idx < priv_idx);

        // Non-TUN mode must also include dns.servers for IPIfNonMatch/IPOnDemand
        let sys_cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::SystemProxy,
            domain_strategy: DomainStrategy::IPIfNonMatch,
            default_outbound: RuleAction::Proxy,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 8,
            fakedns: true,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1, 8.8.8.8",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: true,
            has_geosite: true,
        });
        assert_eq!(sys_cfg["dns"]["servers"], json!(["1.1.1.1", "8.8.8.8"]));
        assert_eq!(
            sys_cfg["outbounds"][0]["streamSettings"]["sockopt"]["tcpKeepAliveInterval"],
            15
        );
    }

    #[test]
    fn global_preset_preserves_private_lan_and_case_insensitive_parsers() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?SECURITY=tls&SNI=sni.test&SERVICENAME=my-grpc#Node";
        let node = parse_share_link(link, "t".into()).unwrap();
        assert_eq!(node.security, "tls");
        assert_eq!(node.sni, "sni.test");
        assert_eq!(node.path, "my-grpc");

        assert_eq!(
            parse_filename_from_cd("attachment; filename*=utf-8''My%20Sub").as_deref(),
            Some("My Sub")
        );

        let rules = default_rules();
        let cfg = build_xray_config(&CoreConfigParams {
            node: &node,
            mode: TunnelMode::Tun,
            domain_strategy: DomainStrategy::AsIs,
            default_outbound: RuleAction::Proxy,
            rules: &rules,
            opt_sniffing: true,
            sniffing_route_only: true,
            opt_adblock: true,
            opt_mux: false,
            mux_concurrency: 8,
            fakedns: true,
            ipv6: false,
            kill_switch: false,
            socks_port: 10808,
            http_port: 10809,
            allow_lan: false,
            log_level: XrayLogLevel::Warning,
            default_fingerprint: UtlsFingerprint::Chrome,
            dns_servers: "1.1.1.1",
            tun_name: "animeshield0",
            tun_mtu: 1500,
            has_geoip: true,
            has_geosite: true,
        });
        let arr = cfg["routing"]["rules"].as_array().unwrap();
        assert!(arr.iter().any(|r| {
            r.get("outboundTag") == Some(&json!("direct"))
                && r.get("ip").and_then(Value::as_array).is_some_and(|ips| {
                    ips.iter().any(|v| v.as_str() == Some("geoip:private"))
                })
        }));
    }
}
