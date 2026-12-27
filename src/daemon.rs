use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use serde::{Deserialize, Serialize};

use crate::model::{
    ConnectionState, LogEntry, LogLevel, Node, RouteRule, TunnelMode, default_rules,
};
use crate::storage::{self, PersistedState};
use crate::tray::{TrayCmd, TrayController};
use crate::xray::{self, CoreConfigParams, CoreEvent, XrayProcess};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub conn_state: ConnectionState,
    pub session_secs: u64,
    pub used_gb: Option<f32>,
    pub remaining_gb: Option<f32>,
    pub total_gb: Option<f32>,
    pub xray_ready: bool,
    pub xray_version_label: String,
    pub logs_seq: u64,
    pub logs: Option<Vec<LogEntry>>,
    #[serde(default)]
    pub pings_seq: u64,
    pub pings: Option<HashMap<String, u32>>,
    pub toast_seq: u64,
    pub toast_text: Option<String>,
    pub gui_focus_seq: u64,
    pub tun_authorized: bool,
    pub was_connected: bool,
    #[serde(default = "default_one")]
    pub monitor_scale: f32,
    #[serde(default = "default_win_w")]
    pub init_window_w: f32,
    #[serde(default = "default_win_h")]
    pub init_window_h: f32,
}

fn default_one() -> f32 {
    1.0
}
fn default_win_w() -> f32 {
    1040.0
}
fn default_win_h() -> f32 {
    660.0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonCmd {
    GetWindowInit,
    GetSnapshot,
    GetSnapshotSince {
        logs_seq: u64,
        #[serde(default)]
        pings_seq: u64,
    },
    ShowGui,
    Connect,
    Disconnect,
    PingAll,
    ReloadConfig { restart_if_active: bool },
    ClearLogs,
    PushLog { level: LogLevel, message: String },
    Quit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DaemonResp {
    Ok,
    WindowInit {
        monitor_scale: f32,
        init_window_w: f32,
        init_window_h: f32,
    },
    Snapshot(DaemonSnapshot),
    Err(String),
}

#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    // Prefer XDG_RUNTIME_DIR to stay well within Linux sun_path's 108-byte limit.
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR")
        && !rt.is_empty()
    {
        let p = PathBuf::from(rt).join("animeshield").join("daemon.sock");
        if p.as_os_str().len() < 104 {
            return p;
        }
    }
    let cfg = storage::app_data_dir().join("daemon.sock");
    if cfg.as_os_str().len() < 104 {
        cfg
    } else {
        std::env::temp_dir().join(format!(
            "animeshield-{}.sock",
            unsafe { libc::getuid() }
        ))
    }
}

#[cfg(unix)]
pub fn send_cmd(cmd: &DaemonCmd) -> Result<DaemonResp, String> {
    const MAX_RESP_BYTES: u64 = 4 * 1024 * 1024;
    let sock = socket_path();
    let mut stream = UnixStream::connect(&sock).map_err(|e| format!("IPC connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let line = serde_json::to_string(cmd).map_err(|e| e.to_string())?;
    stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|e| format!("IPC write: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_RESP_BYTES));
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("IPC read: {e}"))?;
    if n == 0 {
        return Err("IPC EOF: daemon closed connection".into());
    }
    if n as u64 >= MAX_RESP_BYTES {
        return Err("IPC response too large".into());
    }
    serde_json::from_str(resp_line.trim()).map_err(|e| format!("IPC parse: {e}"))
}

#[cfg(not(unix))]
fn endpoint_path() -> PathBuf {
    storage::app_data_dir().join("daemon.endpoint")
}

#[cfg(not(unix))]
fn read_tcp_endpoint() -> Result<(std::net::SocketAddr, String), String> {
    let raw = fs::read_to_string(endpoint_path()).map_err(|e| format!("IPC endpoint: {e}"))?;
    let (addr_str, token) = raw
        .trim()
        .split_once(' ')
        .ok_or_else(|| "IPC endpoint malformed".to_string())?;
    let addr = addr_str
        .parse::<std::net::SocketAddr>()
        .map_err(|e| format!("IPC addr: {e}"))?;
    if !addr.ip().is_loopback() || token.len() < 16 {
        return Err("IPC endpoint invalid".into());
    }
    Ok((addr, token.to_string()))
}

#[cfg(not(unix))]
pub fn send_cmd(cmd: &DaemonCmd) -> Result<DaemonResp, String> {
    use std::net::TcpStream;

    const MAX_RESP_BYTES: u64 = 4 * 1024 * 1024;
    let (addr, token) = read_tcp_endpoint()?;
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| format!("IPC connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let line = serde_json::to_string(cmd).map_err(|e| e.to_string())?;
    stream
        .write_all(token.as_bytes())
        .and_then(|()| stream.write_all(b" "))
        .and_then(|()| stream.write_all(line.as_bytes()))
        .and_then(|()| stream.write_all(b"\n"))
        .map_err(|e| format!("IPC write: {e}"))?;

    let mut reader = BufReader::new(stream.take(MAX_RESP_BYTES));
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("IPC read: {e}"))?;
    if n == 0 {
        return Err("IPC EOF: daemon closed connection".into());
    }
    if n as u64 >= MAX_RESP_BYTES {
        return Err("IPC response too large".into());
    }
    serde_json::from_str(resp_line.trim()).map_err(|e| format!("IPC parse: {e}"))
}

pub fn try_wake_existing_daemon() -> bool {
    matches!(send_cmd(&DaemonCmd::ShowGui), Ok(DaemonResp::Ok))
}

#[cfg(unix)]
struct SocketGuard(PathBuf);

type ProbeResult = (
    Option<PathBuf>,
    Option<String>,
    Result<xray::CoreSyncReport, String>,
);

#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct DaemonState {
    saved: PersistedState,
    nodes: Vec<Node>,
    rules: Vec<RouteRule>,
    pings: HashMap<String, u32>,
    pings_seq: u64,

    conn_state: ConnectionState,
    connect_started_at: Option<Instant>,
    connected_at: Option<Instant>,
    last_port_probe: Option<Instant>,
    reconnect_at: Option<Instant>,
    reconnect_attempts: u32,
    saw_tun_perm_err: bool,
    saw_pkexec_no_agent: bool,
    saw_fatal_helper_err: bool,
    manual_stop: bool,
    session_secs: u64,
    used_gb: Option<f32>,
    remaining_gb: Option<f32>,
    total_gb: Option<f32>,

    xray_bin: Option<PathBuf>,
    xray_version_label: String,
    xray_proc: Option<XrayProcess>,
    xray_rx: Option<mpsc::Receiver<CoreEvent>>,
    core_started: bool,
    system_proxy_active: bool,
    applied_proxy_ports: Option<(u16, u16)>,
    proxy_gen: std::sync::Arc<std::sync::atomic::AtomicU64>,
    proxy_lock: std::sync::Arc<std::sync::Mutex<()>>,

    probe_rx: Option<mpsc::Receiver<ProbeResult>>,
    ping_rx: Option<mpsc::Receiver<(String, u32)>>,
    traffic_rx: Option<mpsc::Receiver<Option<xray::SubscriptionTraffic>>>,

    logs: std::collections::VecDeque<LogEntry>,
    logs_seq: u64,
    toast_seq: u64,
    toast_text: Option<String>,

    gui_child: Option<Child>,
    gui_focus_seq: u64,
    auto_connect_done: bool,
    last_gui_open: bool,
    last_tray_connected: bool,
    last_tray_node: String,
    monitor_scale: f32,
    init_window_w: f32,
    init_window_h: f32,
    tray: TrayController,
}

impl DaemonState {
    fn new(
        tray: TrayController,
        saved: PersistedState,
        nodes: Vec<Node>,
    ) -> Self {
        let rules = storage::load_route_rules().unwrap_or_else(default_rules);
        let mut pings = HashMap::new();
        for n in &nodes {
            pings.insert(n.id.clone(), n.ping);
        }
        let used = saved.sub_used_gb;
        let rem = saved.sub_remaining_gb;
        let tot = saved.sub_total_gb;

        let (monitor_scale, init_window_w, init_window_h) =
            crate::model::detect_monitor_scale_and_window();

        let mut st = Self {
            saved,
            nodes,
            rules,
            pings,
            pings_seq: 1,
            conn_state: ConnectionState::Idle,
            connect_started_at: None,
            connected_at: None,
            last_port_probe: None,
            reconnect_at: None,
            reconnect_attempts: 0,
            saw_tun_perm_err: false,
            saw_pkexec_no_agent: false,
            saw_fatal_helper_err: false,
            manual_stop: false,
            session_secs: 0,
            used_gb: used,
            remaining_gb: rem,
            total_gb: tot,
            xray_bin: None,
            xray_version_label: "xray: поиск...".into(),
            xray_proc: None,
            xray_rx: None,
            core_started: false,
            system_proxy_active: false,
            applied_proxy_ports: None,
            proxy_gen: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            proxy_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
            probe_rx: None,
            ping_rx: None,
            traffic_rx: None,
            logs: std::collections::VecDeque::new(),
            logs_seq: 0,
            toast_seq: 0,
            toast_text: None,
            gui_child: None,
            gui_focus_seq: 0,
            auto_connect_done: false,
            last_gui_open: false,
            last_tray_connected: false,
            last_tray_node: String::new(),
            monitor_scale,
            init_window_w,
            init_window_h,
            tray,
        };

        st.push_log(LogLevel::Info, "AnimeShield daemon started");
        if let Some(n) = st.current_node() {
            let n_name = n.name.clone();
            st.push_log(LogLevel::Ok, format!("ready · selected {n_name}"));
        }
        st.start_probe();
        st.start_traffic_refresh();
        if st.saved.auto_ping_on_start {
            st.start_ping_all();
        }
        st
    }

    fn current_node(&self) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|n| n.id == self.saved.selected_id)
            .or_else(|| self.nodes.first())
    }

    fn start_traffic_refresh(&mut self) {
        if self.traffic_rx.is_some() {
            return;
        }
        let Some(url) = self.saved.sub_url.clone() else {
            return;
        };
        let send_hwid = self.saved.send_hwid;
        let (tx, rx) = mpsc::channel();
        self.traffic_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(xray::fetch_subscription_traffic(&url, send_hwid));
        });
    }

    fn push_log(&mut self, level: LogLevel, message: impl Into<String>) {
        let mut msg = message.into();
        const MAX_LOG_MSG_BYTES: usize = 1024;
        if msg.len() > MAX_LOG_MSG_BYTES {
            let mut cut = MAX_LOG_MSG_BYTES;
            while !msg.is_char_boundary(cut) {
                cut -= 1;
            }
            msg.truncate(cut);
            msg.push('…');
        }
        let (h, m, s) = local_hms_now();
        self.logs.push_back(LogEntry {
            time: format!("{h:02}:{m:02}:{s:02}"),
            level,
            message: msg,
        });
        while self.logs.len() > 500 {
            self.logs.pop_front();
        }
        self.logs_seq = self.logs_seq.wrapping_add(1);
    }

    fn notify(&mut self, text: impl Into<String>) {
        self.toast_seq = self.toast_seq.wrapping_add(1);
        self.toast_text = Some(text.into());
    }

    fn start_probe(&mut self) {
        if self.probe_rx.is_some() {
            return;
        }
        let custom = self.saved.xray_path.clone();
        let (tx, rx) = mpsc::channel();
        self.probe_rx = Some(rx);
        std::thread::spawn(move || {
            let sync_res = xray::ensure_embedded_core();
            let bin = xray::find_xray_binary(custom.as_deref());
            let ver = bin.as_deref().and_then(xray::detect_xray_version);
            let _ = tx.send((bin, ver, sync_res));
        });
    }

    fn start_ping_all(&mut self) {
        if self.ping_rx.is_some() || self.nodes.is_empty() {
            return;
        }
        if cfg!(target_os = "windows")
            && self.saved.tunnel_mode == TunnelMode::Tun
            && self.conn_state != ConnectionState::Idle
        {
            self.push_log(
                LogLevel::Warn,
                "ping skipped while Windows TUN is active (would measure local adapter ~1ms)",
            );
            self.notify("Отключите TUN для точного замера пинга на Windows");
            return;
        }
        let targets: Vec<(String, String, u16)> = self
            .nodes
            .iter()
            .map(|n| (n.id.clone(), n.host.clone(), n.port))
            .collect();
        self.ping_rx = Some(xray::measure_nodes_latency(
            targets,
            self.saved.tun_name.clone(),
        ));
        self.push_log(LogLevel::Info, "measuring TCP latency...");
    }

    fn reload_from_disk(&mut self, restart_if_active: bool) {
        let old_xray_path = self.saved.xray_path.clone();
        let old_sub_url = self.saved.sub_url.clone();
        self.saved = storage::load_state();
        self.nodes = storage::load_custom_nodes();
        let old_pings_len = self.pings.len();
        self.pings.retain(|id, _| self.nodes.iter().any(|n| &n.id == id));
        let mut pings_changed = self.pings.len() != old_pings_len;
        for n in &self.nodes {
            if let std::collections::hash_map::Entry::Vacant(e) = self.pings.entry(n.id.clone()) {
                e.insert(n.ping);
                pings_changed = true;
            }
        }
        if pings_changed {
            self.pings_seq = self.pings_seq.wrapping_add(1);
        }
        self.rules = storage::load_route_rules().unwrap_or_else(default_rules);
        self.used_gb = self.saved.sub_used_gb;
        self.remaining_gb = self.saved.sub_remaining_gb;
        self.total_gb = self.saved.sub_total_gb;

        if old_sub_url != self.saved.sub_url {
            self.traffic_rx = None;
            self.start_traffic_refresh();
        }

        let xray_path_changed = old_xray_path != self.saved.xray_path;
        if xray_path_changed {
            self.xray_bin = None;
            self.xray_version_label = "xray: поиск...".into();
            self.start_probe();
        }

        if (restart_if_active || xray_path_changed) && self.conn_state != ConnectionState::Idle {
            self.stop_xray(true);
            self.start_xray();
        } else {
            self.sync_tray();
        }
    }

    fn start_xray(&mut self) {
        self.reconnect_at = None;
        self.saw_tun_perm_err = false;
        self.saw_pkexec_no_agent = false;
        self.saw_fatal_helper_err = false;
        self.manual_stop = false;

        if self.xray_bin.is_none()
            && let Err(err) = xray::ensure_embedded_core()
        {
            self.push_log(LogLevel::Warn, format!("embedded core sync failed: {err}"));
        }

        let bin = self
            .xray_bin
            .clone()
            .or_else(|| xray::find_xray_binary(self.saved.xray_path.as_deref()));

        let Some(bin_path) = bin else {
            self.conn_state = ConnectionState::Idle;
            self.notify("Бинарник xray не найден");
            self.push_log(
                LogLevel::Warn,
                "xray binary not found in PATH or ~/.config/animeshield/xray",
            );
            return;
        };

        self.xray_bin = Some(bin_path.clone());
        let (asset_dir, has_geoip, has_geosite) = xray::find_asset_dir(Some(bin_path.as_path()));
        if !has_geoip || !has_geosite {
            self.push_log(
                LogLevel::Info,
                "geoip.dat / geosite.dat не найдены — гео-правила пропущены",
            );
        }

        let Some(current) = self.current_node().cloned() else {
            self.conn_state = ConnectionState::Idle;
            self.notify("Нет доступных узлов для подключения");
            self.push_log(LogLevel::Warn, "no nodes available to connect");
            return;
        };

        let cfg = xray::build_xray_config(&CoreConfigParams {
            node: &current,
            mode: self.saved.tunnel_mode,
            domain_strategy: self.saved.domain_strategy,
            default_outbound: self.saved.default_outbound,
            rules: &self.rules,
            opt_sniffing: self.saved.opt_sniffing,
            sniffing_route_only: self.saved.sniffing_route_only,
            opt_adblock: self.saved.opt_adblock,
            opt_mux: self.saved.opt_mux,
            mux_concurrency: self.saved.mux_concurrency,
            fakedns: self.saved.setting_fakedns,
            ipv6: self.saved.setting_ipv6,
            kill_switch: self.saved.setting_kill_switch,
            socks_port: self.saved.socks_port,
            http_port: self.saved.http_port,
            allow_lan: self.saved.allow_lan,
            log_level: self.saved.xray_log_level,
            default_fingerprint: self.saved.default_fingerprint,
            dns_servers: &self.saved.dns_servers,
            tun_name: &self.saved.tun_name,
            tun_mtu: self.saved.tun_mtu,
            has_geoip,
            has_geosite,
        });

        let cfg_path = match storage::write_runtime_config(&cfg) {
            Ok(p) => p,
            Err(err) => {
                self.conn_state = ConnectionState::Idle;
                self.notify("Ошибка записи config.json");
                self.push_log(LogLevel::Warn, format!("failed to write config.json: {err}"));
                return;
            }
        };

        let n = current;
        let use_pkexec = self.saved.tunnel_mode == TunnelMode::Tun;
        #[cfg(target_os = "linux")]
        if use_pkexec {
            // Wait briefly for a previously stopped TUN interface to be removed by the kernel
            // so rapid node/setting switches don't fail with "device or resource busy".
            let tun_iface = if self.saved.tun_name.trim().is_empty() {
                "animeshield0"
            } else {
                self.saved.tun_name.trim()
            };
            let sys_path = Path::new("/sys/class/net").join(tun_iface);
            for _ in 0..15 {
                if !sys_path.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        #[cfg(unix)]
        let need_helper = use_pkexec && unsafe { libc::geteuid() != 0 };
        #[cfg(not(unix))]
        let need_helper = use_pkexec;
        let helper_ready = need_helper && xray::is_tun_helper_ready(&bin_path, self.saved.tun_authorized);
        if helper_ready && !self.saved.tun_authorized {
            self.saved.tun_authorized = true;
            storage::save_runtime_state(&self.saved);
        }
        let tun_auth = self.saved.tun_authorized;

        self.push_log(
            LogLevel::Info,
            format!(
                "starting xray ({}{}) -> {}:{} [sni={}]",
                self.saved.tunnel_mode.log_name(self.saved.socks_port),
                if use_pkexec {
                    if helper_ready {
                        ", saved tun"
                    } else {
                        ", pkexec"
                    }
                } else {
                    ""
                },
                n.host,
                n.port,
                n.sni
            ),
        );

        let (tx, rx) = mpsc::channel();
        match XrayProcess::spawn(
            &bin_path,
            &cfg_path,
            asset_dir.as_deref(),
            use_pkexec,
            tun_auth,
            tx,
        ) {
            Ok(proc_handle) => {
                self.xray_proc = Some(proc_handle);
                self.xray_rx = Some(rx);
                self.core_started = false;
                self.last_port_probe = None;
                self.conn_state = ConnectionState::Connecting;
                self.connect_started_at = Some(Instant::now());
                if !self.saved.was_connected {
                    self.saved.was_connected = true;
                    storage::save_runtime_state(&self.saved);
                }
                if self.saved.tunnel_mode == TunnelMode::SystemProxy {
                    let sp = self.saved.socks_port;
                    let hp = self.saved.http_port;
                    let req_gen = self.proxy_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let gen_ref = self.proxy_gen.clone();
                    let lock_ref = self.proxy_lock.clone();
                    std::thread::spawn(move || {
                        let _guard = lock_ref.lock().unwrap_or_else(|e| e.into_inner());
                        if gen_ref.load(std::sync::atomic::Ordering::SeqCst) == req_gen {
                            xray::apply_system_proxy(true, sp, hp);
                        }
                    });
                    self.system_proxy_active = true;
                    self.applied_proxy_ports = Some((sp, hp));
                } else if cfg!(target_os = "windows") && self.saved.tunnel_mode == TunnelMode::Tun {
                    let tun_name = self.saved.tun_name.clone();
                    std::thread::spawn(move || xray::apply_windows_dns_leak_protection(true, &tun_name));
                }
                self.sync_tray();
            }
            Err(err) => {
                self.conn_state = ConnectionState::Idle;
                self.notify("Не удалось запустить xray");
                self.push_log(LogLevel::Warn, err);
            }
        }
    }

    fn stop_xray(&mut self, silent: bool) {
        self.manual_stop = true;
        self.reconnect_at = None;
        if let Some(mut proc_handle) = self.xray_proc.take() {
            proc_handle.stop();
        }
        self.xray_rx = None;
        self.core_started = false;
        self.last_port_probe = None;
        self.conn_state = ConnectionState::Idle;
        self.connected_at = None;
        self.connect_started_at = None;
        self.session_secs = 0;
        if self.system_proxy_active {
            let (sp, hp) = self
                .applied_proxy_ports
                .take()
                .unwrap_or((self.saved.socks_port, self.saved.http_port));
            let req_gen = self.proxy_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let gen_ref = self.proxy_gen.clone();
            let lock_ref = self.proxy_lock.clone();
            std::thread::spawn(move || {
                let _guard = lock_ref.lock().unwrap_or_else(|e| e.into_inner());
                if gen_ref.load(std::sync::atomic::Ordering::SeqCst) == req_gen {
                    xray::apply_system_proxy(false, sp, hp);
                }
            });
            self.system_proxy_active = false;
        }
        if cfg!(target_os = "windows") && self.saved.tunnel_mode == TunnelMode::Tun {
            let tun_name = self.saved.tun_name.clone();
            if silent {
                xray::apply_windows_dns_leak_protection(false, &tun_name);
            } else {
                std::thread::spawn(move || xray::apply_windows_dns_leak_protection(false, &tun_name));
            }
        }
        if !silent && self.saved.was_connected {
            self.saved.was_connected = false;
            storage::save_runtime_state(&self.saved);
        }
        self.sync_tray();
        if !silent {
            self.push_log(LogLevel::Warn, "xray core stopped");
        }
    }

    fn is_gui_alive(&mut self) -> bool {
        if let Some(child) = &mut self.gui_child {
            match child.try_wait() {
                Ok(None) => true,
                _ => {
                    self.gui_child = None;
                    false
                }
            }
        } else {
            false
        }
    }

    fn show_gui(&mut self) {
        if self.is_gui_alive() {
            self.gui_focus_seq = self.gui_focus_seq.wrapping_add(1);
            return;
        }
        if let Ok(exe) = std::env::current_exe()
            && let Ok(child) = Command::new(exe).arg("--gui").spawn()
        {
            self.gui_child = Some(child);
            self.sync_tray();
        }
    }

    fn hide_gui(&mut self) {
        if let Some(mut child) = self.gui_child.take() {
            if let Ok(Some(_)) = child.try_wait() {
                self.sync_tray();
                return;
            }
            #[cfg(unix)]
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            for _ in 0..10 {
                if let Ok(Some(_)) = child.try_wait() {
                    self.sync_tray();
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
            self.sync_tray();
        }
    }

    fn toggle_gui(&mut self) {
        if self.is_gui_alive() {
            self.hide_gui();
        } else {
            self.show_gui();
        }
    }

    fn sync_tray(&mut self) {
        let gui_open = self.is_gui_alive();
        let connected = self.conn_state == ConnectionState::Connected;
        let name = self.current_node().map(|n| n.name.as_str()).unwrap_or("");
        if gui_open != self.last_gui_open
            || connected != self.last_tray_connected
            || name != self.last_tray_node.as_str()
        {
            let name_owned = name.to_string();
            self.last_gui_open = gui_open;
            self.last_tray_connected = connected;
            self.last_tray_node = name_owned.clone();
            self.tray.update(connected, &name_owned, gui_open);
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();

        if let Some(rx) = &self.probe_rx
            && let Ok((bin, ver, sync_res)) = rx.try_recv()
        {
            self.probe_rx = None;
            match sync_res {
                Ok(report) => {
                    if report.updated_files.is_empty() {
                        self.push_log(
                            LogLevel::Info,
                            format!(
                                "embedded core verified (sha256: {})",
                                report.xray_sha256_short
                            ),
                        );
                    } else {
                        self.push_log(
                            LogLevel::Ok,
                            format!(
                                "updated embedded core: {} (sha256: {})",
                                report.updated_files.join(", "),
                                report.xray_sha256_short
                            ),
                        );
                    }
                }
                Err(err) => {
                    self.push_log(LogLevel::Warn, format!("embedded core sync error: {err}"));
                }
            }
            self.xray_bin = bin.clone();
            self.xray_version_label = match (&bin, &ver) {
                (Some(_), Some(v)) => v.clone(),
                (Some(_), None) => "xray (готов)".into(),
                (None, _) => "xray: не найден".into(),
            };
            if let Some(v) = ver {
                self.push_log(LogLevel::Ok, format!("detected {v}"));
            }
            if !self.auto_connect_done {
                self.auto_connect_done = true;
                if self.saved.remember_connection
                    && self.saved.was_connected
                    && self.xray_bin.is_some()
                    && self.conn_state == ConnectionState::Idle
                {
                    self.push_log(
                        LogLevel::Info,
                        "auto-connect: restoring previous tunnel session",
                    );
                    self.start_xray();
                }
            }
        }

        if let Some(rx) = &self.traffic_rx {
            match rx.try_recv() {
                Ok(Some(t)) => {
                    self.traffic_rx = None;
                    self.used_gb = Some(t.used_gb);
                    self.remaining_gb = t.remaining_gb;
                    self.total_gb = t.total_gb;
                    self.saved.sub_used_gb = Some(t.used_gb);
                    self.saved.sub_remaining_gb = t.remaining_gb;
                    self.saved.sub_total_gb = t.total_gb;
                    storage::save_runtime_state(&self.saved);
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.traffic_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        if let Some(rx) = &self.ping_rx {
            let mut disconnected = false;
            loop {
                match rx.try_recv() {
                    Ok((id, ms)) => {
                        self.pings.insert(id.clone(), ms);
                        self.pings_seq = self.pings_seq.wrapping_add(1);
                        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
                            node.ping = ms;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if disconnected {
                self.ping_rx = None;
                self.push_log(LogLevel::Ok, "latency test completed");
                self.notify("Пинг обновлён");
            }
        }

        let mut pending_logs = Vec::new();
        if let Some(rx) = &self.xray_rx {
            while let Ok(CoreEvent::Log(lvl, line)) = rx.try_recv() {
                pending_logs.push((lvl, line));
            }
        }
        for (lvl, line) in pending_logs {
            let is_err_line = matches!(lvl, LogLevel::Warn)
                || contains_ascii_icase(&line, b"error")
                || contains_ascii_icase(&line, b"failed");
            if !is_err_line
                && contains_ascii_icase(&line, b"xray")
                && contains_ascii_icase(&line, b"started")
            {
                self.core_started = true;
            }
            if contains_ascii_icase(&line, b"operation not permitted")
                || contains_ascii_icase(&line, b"permission denied")
            {
                self.saw_tun_perm_err = true;
            }
            if contains_ascii_icase(&line, b"no authentication agent") {
                self.saw_pkexec_no_agent = true;
            }
            if contains_ascii_icase(&line, b"animeshield-tun:")
                || contains_ascii_icase(&line, b"read-only file system")
                || contains_ascii_icase(&line, b"sha-256 verification failed")
            {
                self.saw_fatal_helper_err = true;
            }
            self.push_log(lvl, line);
        }

        let was_pkexec = self.xray_proc.as_ref().is_some_and(|p| p.is_pkexec);
        let was_helper_install = self
            .xray_proc
            .as_ref()
            .is_some_and(|p| p.used_helper_install);
        let was_manual = self.manual_stop;
        let saw_tun_perm_err = self.saw_tun_perm_err;
        let saw_pkexec_no_agent = self.saw_pkexec_no_agent;
        let saw_fatal_helper_err = self.saw_fatal_helper_err;
        let exited_code = self.xray_proc.as_mut().and_then(XrayProcess::try_wait);
        if let Some(code) = exited_code {
            let was_tun = self.saved.tunnel_mode == TunnelMode::Tun;
            self.stop_xray(true);
            let msg = match code {
                Some(c) => format!("xray exited with code {c}"),
                None => "xray process terminated".into(),
            };
            self.push_log(LogLevel::Warn, msg);
            if was_pkexec && code == Some(126) {
                self.reconnect_attempts = 0;
                if self.saved.tun_authorized || self.saved.was_connected {
                    self.saved.tun_authorized = false;
                    self.saved.was_connected = false;
                    storage::save_runtime_state(&self.saved);
                }
                self.push_log(LogLevel::Warn, "pkexec authorization dismissed by user");
                self.notify("Авторизация pkexec отменена");
            } else if was_pkexec && code == Some(127) {
                self.reconnect_attempts = 0;
                if self.saved.was_connected {
                    self.saved.was_connected = false;
                    storage::save_runtime_state(&self.saved);
                }
                if saw_pkexec_no_agent {
                    self.push_log(
                        LogLevel::Warn,
                        "polkit authentication agent not found; start polkit-kde-agent, hyprpolkitagent, or lxpolkit",
                    );
                    self.notify("Не найден polkit-агент для pkexec");
                } else {
                    self.push_log(LogLevel::Warn, "pkexec failed to execute TUN helper (exit 127)");
                    self.notify("Ошибка запуска TUN-хелпера (pkexec 127)");
                }
            } else if was_pkexec && (saw_fatal_helper_err || (was_helper_install && code != Some(0))) {
                self.reconnect_attempts = 0;
                if self.saved.was_connected {
                    self.saved.was_connected = false;
                    storage::save_runtime_state(&self.saved);
                }
                self.push_log(
                    LogLevel::Warn,
                    "TUN helper setup/validation failed; skipping auto-reconnect to avoid repeated pkexec prompts",
                );
                self.notify("Ошибка установки/проверки TUN-хелпера");
            } else if was_tun && saw_tun_perm_err {
                self.reconnect_attempts = 0;
                if self.saved.was_connected {
                    self.saved.was_connected = false;
                    storage::save_runtime_state(&self.saved);
                }
                self.push_log(
                    LogLevel::Info,
                    "Подсказка: для TUN нужны права root/CAP_NET_ADMIN — переключитесь на System Proxy или Manual",
                );
                self.notify("Для TUN нужны права root — выберите System Proxy");
            } else if !was_manual
                && (self.saved.auto_reconnect || self.saved.remember_connection)
                && self.reconnect_attempts < 2
            {
                let delay_secs = (2u64 << self.reconnect_attempts.min(1)).min(30);
                self.reconnect_attempts += 1;
                self.reconnect_at = Some(now + Duration::from_secs(delay_secs));
                self.push_log(
                    LogLevel::Info,
                    format!(
                        "auto-reconnect ({}/2) in {delay_secs}s...",
                        self.reconnect_attempts
                    ),
                );
                self.notify(format!("Переподключение через {delay_secs}с..."));
            } else if !was_manual && self.reconnect_attempts >= 2 {
                self.reconnect_attempts = 0;
                self.push_log(
                    LogLevel::Warn,
                    "auto-reconnect stopped after 2 failed attempts",
                );
                self.notify("Не удалось переподключить Xray");
            } else {
                self.reconnect_attempts = 0;
                self.notify("Xray остановился");
            }
        }

        match self.conn_state {
            ConnectionState::Connecting => {
                if self.xray_proc.is_some() {
                    let mut ready = self.core_started;

                    if !ready {
                        let should_probe = self
                            .last_port_probe
                            .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(160));
                        if should_probe {
                            self.last_port_probe = Some(now);
                            if xray::is_socks_port_ready(self.saved.socks_port) {
                                ready = true;
                            }
                        }
                    }

                    if ready {
                        let used_install = self
                            .xray_proc
                            .as_ref()
                            .is_some_and(|p| p.used_helper_install);
                        if used_install && Path::new(xray::TUN_HELPER_PATH).is_file() {
                            self.saved.tun_authorized = true;
                            storage::save_runtime_state(&self.saved);
                            self.push_log(
                                LogLevel::Ok,
                                "pkexec для TUN запомнен — повторный ввод пароля не потребуется",
                            );
                        }
                        self.conn_state = ConnectionState::Connected;
                        self.reconnect_attempts = 0;
                        self.connected_at = Some(now);
                        self.session_secs = 0;
                        let target = self
                            .current_node()
                            .map(|n| format!("{}:{}", n.host, n.port))
                            .unwrap_or_default();
                        self.push_log(LogLevel::Ok, format!("tunnel up · outbound {target}"));
                        self.sync_tray();
                    }
                }
            }
            ConnectionState::Connected => {
                if let Some(conn_t) = self.connected_at {
                    self.session_secs = now.duration_since(conn_t).as_secs();
                }
            }
            ConnectionState::Idle => {
                if let Some(target_t) = self.reconnect_at
                    && now >= target_t
                {
                    self.reconnect_at = None;
                    self.start_xray();
                }
            }
        }

        // Reap gui_child if user closed GUI window and update tray menu label
        self.sync_tray();
    }

    fn snapshot(&self, since_logs_seq: Option<u64>, since_pings_seq: Option<u64>) -> DaemonSnapshot {
        let include_logs = since_logs_seq.is_none_or(|seq| seq != self.logs_seq);
        let include_pings = since_pings_seq.is_none_or(|seq| seq != self.pings_seq);
        DaemonSnapshot {
            conn_state: self.conn_state,
            session_secs: self.session_secs,
            used_gb: self.used_gb,
            remaining_gb: self.remaining_gb,
            total_gb: self.total_gb,
            xray_ready: self.xray_bin.is_some(),
            xray_version_label: self.xray_version_label.clone(),
            logs_seq: self.logs_seq,
            logs: if include_logs {
                Some(self.logs.iter().cloned().collect())
            } else {
                None
            },
            pings_seq: self.pings_seq,
            pings: if include_pings {
                Some(self.pings.clone())
            } else {
                None
            },
            toast_seq: self.toast_seq,
            toast_text: self.toast_text.clone(),
            gui_focus_seq: self.gui_focus_seq,
            tun_authorized: self.saved.tun_authorized,
            was_connected: self.saved.was_connected,
            monitor_scale: self.monitor_scale,
            init_window_w: self.init_window_w,
            init_window_h: self.init_window_h,
        }
    }
}

#[cfg(unix)]
fn local_hms_now() -> (u32, u32, u32) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return (tm.tm_hour as u32, tm.tm_min as u32, tm.tm_sec as u32);
        }
    }
    let s = now as u64;
    (((s / 3600) % 24) as u32, ((s / 60) % 60) as u32, (s % 60) as u32)
}

#[cfg(not(unix))]
fn local_hms_now() -> (u32, u32, u32) {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (((s / 3600) % 24) as u32, ((s / 60) % 60) as u32, (s % 60) as u32)
}

#[cfg(unix)]
pub fn run_headless_daemon() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;

    let dir = storage::app_data_dir();
    let _ = storage::ensure_private_dir(&dir);

    let lock_path = dir.join("daemon.lock");
    let lock_file = match fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(_) => return,
    };
    let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if flock_rc != 0 {
        // Another daemon already holds the lock
        let _ = try_wake_existing_daemon();
        return;
    }

    let sock = socket_path();
    if let Some(parent) = sock.parent() {
        let _ = storage::ensure_private_dir(parent);
    }
    let _ = fs::remove_file(&sock);

    let listener = match UnixListener::bind(&sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("animeshield: failed to bind daemon socket {}: {e}", sock.display());
            return;
        }
    };
    let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));
    let _guard = SocketGuard(sock);
    let _ = listener.set_nonblocking(true);

    let (tray_tx, tray_rx) = mpsc::channel();
    let saved_init = storage::load_state();
    if saved_init.setting_autostart {
        storage::sync_autostart_desktop_entry(true);
    }
    let init_nodes = storage::load_custom_nodes();
    let init_node_name = init_nodes
        .iter()
        .find(|n| n.id == saved_init.selected_id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| init_nodes.first().map(|n| n.name.clone()).unwrap_or_default());

    let tray = TrayController::start(tray_tx, false, init_node_name, !saved_init.start_minimized);
    let mut state = DaemonState::new(tray, saved_init, init_nodes);

    if !state.saved.start_minimized {
        state.show_gui();
    }

    loop {
        if xray::shutdown_requested() {
            state.hide_gui();
            state.stop_xray(true);
            return;
        }
        while let Ok(cmd) = tray_rx.try_recv() {
            match cmd {
                TrayCmd::ToggleWindow => state.toggle_gui(),
                TrayCmd::ToggleConnect => match state.conn_state {
                    ConnectionState::Idle => state.start_xray(),
                    ConnectionState::Connecting | ConnectionState::Connected => state.stop_xray(false),
                },
                TrayCmd::Quit => {
                    state.hide_gui();
                    state.stop_xray(true);
                    return;
                }
            }
        }

        const MAX_ACCEPTS_PER_TICK: usize = 8;
        for _ in 0..MAX_ACCEPTS_PER_TICK {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    let mut line = String::new();
                    const MAX_REQ_BYTES: u64 = 64 * 1024;
                    let read_res = {
                        let mut reader = BufReader::new((&stream).take(MAX_REQ_BYTES));
                        reader.read_line(&mut line)
                    };
                    if let Ok(n) = read_res
                        && (n as u64) < MAX_REQ_BYTES
                        && let Ok(cmd) = serde_json::from_str::<DaemonCmd>(line.trim())
                    {
                        let (resp, should_quit) = handle_daemon_cmd(&mut state, cmd);
                        if let Ok(out) = serde_json::to_string(&resp) {
                            let _ = stream
                                .write_all(out.as_bytes())
                                .and_then(|()| stream.write_all(b"\n"));
                        }
                        if should_quit {
                            state.hide_gui();
                            state.stop_xray(true);
                            return;
                        }
                    } else if let Ok(n) = read_res
                        && (n as u64) >= MAX_REQ_BYTES
                        && let Ok(out) = serde_json::to_string(&DaemonResp::Err("Request too large".into()))
                    {
                        let _ = stream
                            .write_all(out.as_bytes())
                            .and_then(|()| stream.write_all(b"\n"));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        state.tick();
        let sleep_ms = if state.conn_state == ConnectionState::Connecting
            || state.probe_rx.is_some()
            || state.ping_rx.is_some()
            || state.traffic_rx.is_some()
        {
            50
        } else if state.last_gui_open {
            100
        } else {
            200
        };
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }
}

fn contains_ascii_icase(haystack: &str, needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    h.windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

#[cfg(not(unix))]
fn generate_ipc_token() -> String {
    use aes_gcm::aead::OsRng;
    use aes_gcm::aead::rand_core::RngCore as _;
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn handle_daemon_cmd(state: &mut DaemonState, cmd: DaemonCmd) -> (DaemonResp, bool) {
    match cmd {
        DaemonCmd::GetWindowInit => (
            DaemonResp::WindowInit {
                monitor_scale: state.monitor_scale,
                init_window_w: state.init_window_w,
                init_window_h: state.init_window_h,
            },
            false,
        ),
        DaemonCmd::GetSnapshot => (DaemonResp::Snapshot(state.snapshot(None, None)), false),
        DaemonCmd::GetSnapshotSince {
            logs_seq,
            pings_seq,
        } => (
            DaemonResp::Snapshot(state.snapshot(Some(logs_seq), Some(pings_seq))),
            false,
        ),
        DaemonCmd::ShowGui => {
            state.show_gui();
            (DaemonResp::Ok, false)
        }
        DaemonCmd::Connect => {
            if state.conn_state == ConnectionState::Idle {
                state.start_xray();
            }
            (DaemonResp::Ok, false)
        }
        DaemonCmd::Disconnect => {
            state.stop_xray(false);
            (DaemonResp::Ok, false)
        }
        DaemonCmd::PingAll => {
            state.start_ping_all();
            (DaemonResp::Ok, false)
        }
        DaemonCmd::ReloadConfig { restart_if_active } => {
            state.reload_from_disk(restart_if_active);
            (DaemonResp::Ok, false)
        }
        DaemonCmd::ClearLogs => {
            state.logs.clear();
            state.logs_seq = state.logs_seq.wrapping_add(1);
            (DaemonResp::Ok, false)
        }
        DaemonCmd::PushLog { level, message } => {
            state.push_log(level, message);
            (DaemonResp::Ok, false)
        }
        DaemonCmd::Quit => (DaemonResp::Ok, true),
    }
}

#[cfg(not(unix))]
struct EndpointGuard(PathBuf);

#[cfg(not(unix))]
impl Drop for EndpointGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(not(unix))]
struct WindowsLockGuard {
    _file: fs::File,
    path: PathBuf,
}

#[cfg(not(unix))]
impl Drop for WindowsLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(not(unix))]
fn try_acquire_windows_daemon_lock(dir: &Path) -> Option<WindowsLockGuard> {
    let lock_path = dir.join("daemon.lock");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(file) => Some(WindowsLockGuard {
            _file: file,
            path: lock_path,
        }),
        Err(_) => None,
    }
}

#[cfg(not(unix))]
pub fn run_headless_daemon() {
    use std::net::TcpListener;

    if try_wake_existing_daemon() {
        return;
    }

    let dir = storage::app_data_dir();
    let _ = storage::ensure_private_dir(&dir);

    let Some(_lock) = try_acquire_windows_daemon_lock(&dir) else {
        // Another instance is starting up; wait briefly and try waking it.
        std::thread::sleep(Duration::from_millis(150));
        let _ = try_wake_existing_daemon();
        return;
    };

    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let _ = listener.set_nonblocking(true);

    let token = generate_ipc_token();
    let ep = endpoint_path();
    let content = format!("{addr} {token}\n");
    if storage::atomic_write_public(&ep, content.as_bytes(), true).is_err() {
        return;
    }
    let _guard = EndpointGuard(ep);

    let (tray_tx, tray_rx) = mpsc::channel();
    let saved_init = storage::load_state();
    if saved_init.setting_autostart {
        storage::sync_autostart_desktop_entry(true);
    }
    let init_nodes = storage::load_custom_nodes();
    let init_node_name = init_nodes
        .iter()
        .find(|n| n.id == saved_init.selected_id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| init_nodes.first().map(|n| n.name.clone()).unwrap_or_default());

    let tray = TrayController::start(tray_tx, false, init_node_name, !saved_init.start_minimized);
    let mut state = DaemonState::new(tray, saved_init, init_nodes);

    if !state.saved.start_minimized {
        state.show_gui();
    }

    loop {
        if xray::shutdown_requested() {
            state.hide_gui();
            state.stop_xray(true);
            return;
        }
        while let Ok(cmd) = tray_rx.try_recv() {
            match cmd {
                TrayCmd::ToggleWindow => state.toggle_gui(),
                TrayCmd::ToggleConnect => match state.conn_state {
                    ConnectionState::Idle => state.start_xray(),
                    ConnectionState::Connecting | ConnectionState::Connected => {
                        state.stop_xray(false)
                    }
                },
                TrayCmd::Quit => {
                    state.hide_gui();
                    state.stop_xray(true);
                    return;
                }
            }
        }

        const MAX_ACCEPTS_PER_TICK: usize = 8;
        for _ in 0..MAX_ACCEPTS_PER_TICK {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                    let mut line = String::new();
                    const MAX_REQ_BYTES: u64 = 64 * 1024;
                    let read_res = {
                        let mut reader = BufReader::new((&stream).take(MAX_REQ_BYTES));
                        reader.read_line(&mut line)
                    };
                    if let Ok(n) = read_res
                        && (n as u64) < MAX_REQ_BYTES
                        && let Some((req_token, payload)) = line.trim().split_once(' ')
                        && req_token == token
                        && let Ok(cmd) = serde_json::from_str::<DaemonCmd>(payload)
                    {
                        let (resp, should_quit) = handle_daemon_cmd(&mut state, cmd);
                        if let Ok(out) = serde_json::to_string(&resp) {
                            let _ = stream
                                .write_all(out.as_bytes())
                                .and_then(|()| stream.write_all(b"\n"));
                        }
                        if should_quit {
                            state.hide_gui();
                            state.stop_xray(true);
                            return;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        state.tick();
        let sleep_ms = if state.conn_state == ConnectionState::Connecting
            || state.probe_rx.is_some()
            || state.ping_rx.is_some()
            || state.traffic_rx.is_some()
        {
            50
        } else if state.last_gui_open {
            100
        } else {
            200
        };
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }
}
