use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlagKind {
    Jp,
    Sg,
    Fi,
    De,
    Nl,
    Us,
    #[default]
    Globe,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundProtocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria,
}

impl OutboundProtocol {
    pub fn as_xray_name(&self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria => "hysteria",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub id: String,
    pub group: String,
    pub flag: FlagKind,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub proto: String,
    pub sni: String,
    pub ping: u32,
    pub ip: String,

    // Real Xray outbound fields
    #[serde(default = "default_protocol")]
    pub protocol: OutboundProtocol,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_security")]
    pub security: String,
    #[serde(default = "default_fp")]
    pub fingerprint: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host_header: String,
    #[serde(default)]
    pub ss_method: String,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub alpn: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub spider_x: String,

    // Hysteria2 fields
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub obfs_password: String,
    #[serde(default)]
    pub hy_up: String,
    #[serde(default)]
    pub hy_down: String,
    #[serde(default)]
    pub pin_sha256: String,
}

fn default_protocol() -> OutboundProtocol {
    OutboundProtocol::Vless
}
fn default_network() -> String {
    "tcp".into()
}
fn default_security() -> String {
    "reality".into()
}
fn default_fp() -> String {
    "chrome".into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    Tunnel,
    Routing,
    Logs,
    Settings,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsTab {
    #[default]
    General,
    Themes,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionEntry {
    pub id: String,
    pub name: String,
    pub url: String,
    pub used_gb: Option<f32>,
    pub remaining_gb: Option<f32>,
    pub total_gb: Option<f32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrbShape {
    #[default]
    Circle,
    Squircle,
    Square,
    Pill,
    Bar,
}

impl OrbShape {
    pub const ALL: [Self; 5] = [
        Self::Circle,
        Self::Squircle,
        Self::Square,
        Self::Pill,
        Self::Bar,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Circle => "Круг",
            Self::Squircle => "Скруглённый",
            Self::Square => "Квадрат",
            Self::Pill => "Капсула",
            Self::Bar => "Прямоугольник",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Circle => "circle",
            Self::Squircle => "squircle",
            Self::Square => "square",
            Self::Pill => "pill",
            Self::Bar => "bar",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "squircle" => Self::Squircle,
            "square" => Self::Square,
            "pill" => Self::Pill,
            "bar" => Self::Bar,
            _ => Self::Circle,
        }
    }

    pub fn is_wide(self) -> bool {
        matches!(self, Self::Pill | Self::Bar)
    }

    /// Returns `(width, height, border_radius)` for a given base size in logical px.
    pub fn dimensions(self, size: f32) -> (f32, f32, f32) {
        let s = size.clamp(72.0, 220.0);
        match self {
            Self::Circle => (s, s, s * 0.5),
            Self::Squircle => (s, s, (s * 0.24).clamp(12.0, 36.0)),
            Self::Square => (s, s, 8.0),
            Self::Pill => {
                let h = (s * 0.58).round().max(48.0);
                let w = (s * 1.95).round().max(138.0);
                (w, h, h * 0.5)
            }
            Self::Bar => {
                let h = (s * 0.58).round().max(48.0);
                let w = (s * 2.05).round().max(142.0);
                (w, h, 10.0)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelMode {
    Tun,
    SystemProxy,
    Manual,
}

impl TunnelMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tun => "TUN",
            Self::SystemProxy => "System Proxy",
            Self::Manual => "Manual",
        }
    }

    pub fn log_name(self, socks_port: u16) -> String {
        match self {
            Self::Tun => "TUN".into(),
            Self::SystemProxy => "System Proxy".into(),
            Self::Manual => format!("SOCKS :{socks_port}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutePreset {
    SmartRu,
    Global,
    Streaming,
    Custom,
}

impl RoutePreset {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::SmartRu => "Маршрут: Умный (RU Direct)",
            Self::Global => "Маршрут: Весь трафик",
            Self::Streaming => "Маршрут: Streaming / Anime",
            Self::Custom => "Маршрут: Свои правила",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::SmartRu => "Smart RU",
            Self::Global => "Global",
            Self::Streaming => "Streaming",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainStrategy {
    AsIs,
    IPIfNonMatch,
    IPOnDemand,
}

impl DomainStrategy {
    pub fn as_xray_str(self) -> &'static str {
        match self {
            Self::AsIs => "AsIs",
            Self::IPIfNonMatch => "IPIfNonMatch",
            Self::IPOnDemand => "IPOnDemand",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::AsIs => Self::IPIfNonMatch,
            Self::IPIfNonMatch => Self::IPOnDemand,
            Self::IPOnDemand => Self::AsIs,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum XrayLogLevel {
    Debug,
    Info,
    Warning,
    Error,
    None,
}

impl XrayLogLevel {
    pub fn as_xray_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::None => "none",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Debug => Self::Info,
            Self::Info => Self::Warning,
            Self::Warning => Self::Error,
            Self::Error => Self::None,
            Self::None => Self::Debug,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UtlsFingerprint {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Android,
    Edge,
    Random,
    Randomized,
}

impl UtlsFingerprint {
    pub fn as_xray_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Edge => "edge",
            Self::Random => "random",
            Self::Randomized => "randomized",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Chrome => Self::Firefox,
            Self::Firefox => Self::Safari,
            Self::Safari => Self::Ios,
            Self::Ios => Self::Android,
            Self::Android => Self::Edge,
            Self::Edge => Self::Random,
            Self::Random => Self::Randomized,
            Self::Randomized => Self::Chrome,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionState {
    Idle,
    Connecting,
    Connected,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Block,
    Direct,
    #[default]
    Proxy,
    Drop,
}

impl RuleAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Direct => "DIRECT",
            Self::Proxy => "PROXY",
            Self::Drop => "DROP",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Proxy => Self::Direct,
            Self::Direct => Self::Block,
            Self::Block => Self::Drop,
            Self::Drop => Self::Proxy,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteRule {
    pub title: String,
    #[serde(default)]
    pub match_expr: String,
    pub action: RuleAction,
    pub enabled: bool,

    #[serde(default)]
    pub domains: String,
    #[serde(default)]
    pub ips: String,
    #[serde(default)]
    pub processes: String,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub protocols: String,
    #[serde(default)]
    pub inbound_tag: String,
}

impl RouteRule {
    pub fn has_structured_fields(&self) -> bool {
        !self.domains.trim().is_empty()
            || !self.ips.trim().is_empty()
            || !self.processes.trim().is_empty()
            || !self.ports.trim().is_empty()
            || !self.network.trim().is_empty()
            || !self.protocols.trim().is_empty()
            || !self.inbound_tag.trim().is_empty()
    }

    pub fn display_summary(&self) -> String {
        if !self.has_structured_fields() {
            return self.match_expr.clone();
        }
        let mut parts = Vec::new();
        if !self.processes.trim().is_empty() {
            parts.push(format!("app: {}", self.processes.trim()));
        }
        if !self.domains.trim().is_empty() {
            parts.push(self.domains.trim().to_string());
        }
        if !self.ips.trim().is_empty() {
            parts.push(self.ips.trim().to_string());
        }
        if !self.ports.trim().is_empty() {
            parts.push(format!("port: {}", self.ports.trim()));
        }
        if !self.network.trim().is_empty() {
            parts.push(format!("net: {}", self.network.trim()));
        }
        if !self.protocols.trim().is_empty() {
            parts.push(format!("proto: {}", self.protocols.trim()));
        }
        if !self.inbound_tag.trim().is_empty() {
            parts.push(format!("in: {}", self.inbound_tag.trim()));
        }
        parts.join(" · ")
    }

    /// Populate structured fields from legacy `match_expr` when editing an older rule.
    pub fn populate_structured_from_expr(&mut self) {
        if self.has_structured_fields() {
            return;
        }
        let mut domains = Vec::new();
        let mut ips = Vec::new();
        let mut procs = Vec::new();
        let mut ports = Vec::new();
        let mut protos = Vec::new();
        let mut nets = Vec::new();
        let mut inbounds = Vec::new();

        for tok in self
            .match_expr
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lower = tok.to_ascii_lowercase();
            if lower.starts_with("network:") {
                nets.push(tok["network:".len()..].trim().to_string());
            } else if lower.starts_with("port:") {
                ports.push(tok["port:".len()..].trim().to_string());
            } else if lower.starts_with("process:") {
                procs.push(tok["process:".len()..].trim().to_string());
            } else if lower.starts_with("protocol:") {
                protos.push(tok["protocol:".len()..].trim().to_string());
            } else if lower.starts_with("inbound:") {
                inbounds.push(tok["inbound:".len()..].trim().to_string());
            } else if lower.starts_with("geoip:") || crate::xray::is_ip_or_cidr(tok) {
                ips.push(tok.to_string());
            } else {
                domains.push(tok.to_string());
            }
        }
        self.domains = domains.join(", ");
        self.ips = ips.join(", ");
        self.processes = procs.join(", ");
        self.ports = ports.join(", ");
        self.network = nets.join(", ");
        self.protocols = protos.join(", ");
        self.inbound_tag = inbounds.join(", ");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Ok,
    Warn,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Ok => "OK",
            Self::Warn => "WARN",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    pub time: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BgFitMode {
    Cover,
    Contain,
}

impl BgFitMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cover => "Cover",
            Self::Contain => "Contain",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModalMode {
    Import,
    Json,
}

pub fn detect_monitor_scale_and_window() -> (f32, f32, f32) {
    let size = detect_drm_monitor_size();
    let scale = size.map_or(1.0, |(w, h)| monitor_auto_scale(w, h));
    let (win_w, win_h) = match size {
        Some((w, h)) if scale > 1.0 => (
            (1040.0 * scale).min(w * 0.92),
            (660.0 * scale).min(h * 0.90),
        ),
        _ => (1040.0, 660.0),
    };
    (scale, win_w, win_h)
}

pub fn monitor_auto_scale(width: f32, height: f32) -> f32 {
    let base = (width / 1920.0).min(height / 1080.0);
    if base <= 1.0 {
        1.0
    } else {
        let s = 1.0 + (base - 1.0) * 0.75;
        ((s * 20.0).round() / 20.0).clamp(1.0, 1.50)
    }
}

fn detect_drm_monitor_size() -> Option<(f32, f32)> {
    #[cfg(target_os = "linux")]
    {
        let entries = std::fs::read_dir("/sys/class/drm").ok()?;
        let mut best: Option<(f32, (f32, f32))> = None;
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(status) = std::fs::read_to_string(p.join("status")) else {
                continue;
            };
            if status.trim() != "connected" {
                continue;
            }
            let Ok(modes) = std::fs::read_to_string(p.join("modes")) else {
                continue;
            };
            let Some(first) = modes.lines().next().map(str::trim) else {
                continue;
            };
            let Some((w_s, h_s)) = first.split_once('x') else {
                continue;
            };
            if let (Ok(w), Ok(h)) = (w_s.parse::<f32>(), h_s.parse::<f32>())
                && w > 0.0
                && h > 0.0
            {
                let area = w * h;
                if best.is_none_or(|(b_area, _)| area > b_area) {
                    best = Some((area, (w, h)));
                }
            }
        }
        best.map(|(_, s)| s)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn default_nodes() -> Vec<Node> {
    vec![
        Node {
            id: "jp".into(),
            group: "Asia".into(),
            flag: FlagKind::Jp,
            name: "Tokyo · Akihabara".into(),
            host: "jp.animeshield.moe".into(),
            port: 443,
            proto: "VLESS · REALITY".into(),
            sni: "yahoo.co.jp".into(),
            ping: 24,
            ip: "103.182.44.91".into(),
            protocol: OutboundProtocol::Vless,
            credential: "a8f31c90-7d1e-441b-9a12-8910e4ff3201".into(),
            flow: "xtls-rprx-vision".into(),
            network: "tcp".into(),
            security: "reality".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "".into(),
            host_header: "".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
        Node {
            id: "sg".into(),
            group: "Asia".into(),
            flag: FlagKind::Sg,
            name: "Singapore · Edge".into(),
            host: "sg.animeshield.moe".into(),
            port: 443,
            proto: "VMess · WS".into(),
            sni: "ws.animeshield.moe".into(),
            ping: 88,
            ip: "128.199.72.18".into(),
            protocol: OutboundProtocol::Vmess,
            credential: "b7c42d11-9e2f-410c-8a21-1120e4aa9012".into(),
            flow: "".into(),
            network: "ws".into(),
            security: "tls".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "/ws".into(),
            host_header: "ws.animeshield.moe".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
        Node {
            id: "fi".into(),
            group: "Europe".into(),
            flag: FlagKind::Fi,
            name: "Helsinki · North".into(),
            host: "fi.animeshield.moe".into(),
            port: 443,
            proto: "VLESS · REALITY".into(),
            sni: "dl.google.com".into(),
            ping: 19,
            ip: "95.217.14.208".into(),
            protocol: OutboundProtocol::Vless,
            credential: "c9d53e22-1a3b-421d-9b32-2230f5bb0123".into(),
            flow: "xtls-rprx-vision".into(),
            network: "tcp".into(),
            security: "reality".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "".into(),
            host_header: "".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
        Node {
            id: "de".into(),
            group: "Europe".into(),
            flag: FlagKind::De,
            name: "Frankfurt · Main".into(),
            host: "de.animeshield.moe".into(),
            port: 443,
            proto: "VLESS · XHTTP".into(),
            sni: "cdn.jsdelivr.net".into(),
            ping: 38,
            ip: "162.55.90.14".into(),
            protocol: OutboundProtocol::Vless,
            credential: "d1e64f33-2b4c-432e-ac43-334106cc1234".into(),
            flow: "".into(),
            network: "xhttp".into(),
            security: "tls".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "/xhttp".into(),
            host_header: "cdn.jsdelivr.net".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
        Node {
            id: "nl".into(),
            group: "Europe".into(),
            flag: FlagKind::Nl,
            name: "Amsterdam · Core".into(),
            host: "nl.animeshield.moe".into(),
            port: 8443,
            proto: "Trojan · gRPC".into(),
            sni: "ams.animeshield.moe".into(),
            ping: 44,
            ip: "185.220.101.77".into(),
            protocol: OutboundProtocol::Trojan,
            credential: "trojan-secret-key".into(),
            flow: "".into(),
            network: "grpc".into(),
            security: "tls".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "grpc-service".into(),
            host_header: "".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
        Node {
            id: "us".into(),
            group: "America".into(),
            flag: FlagKind::Us,
            name: "Los Angeles · West".into(),
            host: "us.animeshield.moe".into(),
            port: 443,
            proto: "VLESS · REALITY".into(),
            sni: "www.apple.com".into(),
            ping: 136,
            ip: "45.63.112.54".into(),
            protocol: OutboundProtocol::Vless,
            credential: "e2f75a44-3c5d-443f-bd54-445217dd2345".into(),
            flow: "xtls-rprx-vision".into(),
            network: "tcp".into(),
            security: "reality".into(),
            fingerprint: "chrome".into(),
            public_key: "".into(),
            short_id: "".into(),
            path: "".into(),
            host_header: "".into(),
            ss_method: "".into(),
            allow_insecure: false,
            alpn: "".into(),
            mode: "".into(),
            spider_x: "".into(),
            obfs: "".into(),
            obfs_password: "".into(),
            hy_up: "".into(),
            hy_down: "".into(),
            pin_sha256: "".into(),
        },
    ]
}

pub fn default_rules() -> Vec<RouteRule> {
    vec![
        RouteRule {
            title: "Реклама и трекеры".into(),
            match_expr: "geosite:category-ads-all".into(),
            action: RuleAction::Block,
            enabled: true,
            domains: "geosite:category-ads-all".into(),
            ..Default::default()
        },
        RouteRule {
            title: "Локальная сеть (LAN)".into(),
            match_expr: "geoip:private".into(),
            action: RuleAction::Direct,
            enabled: true,
            ips: "geoip:private".into(),
            ..Default::default()
        },
        RouteRule {
            title: "Российские домены и банки".into(),
            match_expr: "geosite:category-ru, geoip:ru".into(),
            action: RuleAction::Direct,
            enabled: true,
            domains: "geosite:category-ru".into(),
            ips: "geoip:ru".into(),
            ..Default::default()
        },
        RouteRule {
            title: "YouTube / Discord / Twitch".into(),
            match_expr: "geosite:youtube, geosite:discord, geosite:twitch".into(),
            action: RuleAction::Proxy,
            enabled: true,
            domains: "geosite:youtube, geosite:discord, geosite:twitch".into(),
            ..Default::default()
        },
        RouteRule {
            title: "QUIC / UDP 443".into(),
            match_expr: "network: udp, port: 443".into(),
            action: RuleAction::Drop,
            enabled: false,
            ports: "443".into(),
            network: "udp".into(),
            ..Default::default()
        },
    ]
}
