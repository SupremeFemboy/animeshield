use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iced::alignment::{Horizontal, Vertical};
use iced::widget::{
    Column, Row, Space, button, column, container, image as iced_image, mouse_area, opaque,
    pick_list, row, scrollable, slider, stack, text, text_editor, text_input, toggler,
};
use iced::{
    Alignment, ContentFit, Element, Event, Font, Length, Padding, Size, Subscription, Task, Theme,
    event, keyboard, window,
};

use crate::daemon::{self, DaemonCmd, DaemonResp, DaemonSnapshot};
use crate::glass::{GlassCtx, GlassPanel};
use crate::i18n;
use crate::icons::{self, IconKind};
use crate::marquee::MarqueeText;
use crate::model::{
    BgFitMode, ConnectionState, DomainStrategy, LogEntry, ModalMode, Node, OrbShape, Pane,
    RouteRule, RuleAction, SettingsTab, SubscriptionEntry, TunnelMode,
    UtlsFingerprint, XrayLogLevel, default_rules,
};
use crate::storage::{self, BgCache, PersistedState};
use crate::theme::{self, BLUE, COMMENT, CYAN, FG, FG_DIM, FG_MUTED, GREEN, PURPLE, RED, YELLOW};
use crate::themes;
use crate::tooltip::tip;
use crate::xray::{self, CoreConfigParams};

const ALL_GROUPS_LABEL: &str = "Все группы";

pub const APP_FONT: Font = Font::with_name("CaskaydiaCove Nerd Font");
const MONO: Font = APP_FONT;
const BOLD: Font = Font {
    weight: iced::font::Weight::Bold,
    ..APP_FONT
};
const MONO_BOLD: Font = BOLD;

const FS_TITLE: f32 = 20.0;
const FS_MODAL_TITLE: f32 = 16.5;
const FS_SECTION: f32 = 15.0;
const FS_BODY: f32 = 13.5;
const FS_META: f32 = 12.0;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalePct(pub u16);

impl std::fmt::Display for ScalePct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}%", self.0)
    }
}

const SCALE_OPTIONS: [ScalePct; 16] = [
    ScalePct(75),
    ScalePct(80),
    ScalePct(85),
    ScalePct(90),
    ScalePct(95),
    ScalePct(100),
    ScalePct(105),
    ScalePct(110),
    ScalePct(115),
    ScalePct(120),
    ScalePct(125),
    ScalePct(130),
    ScalePct(135),
    ScalePct(140),
    ScalePct(145),
    ScalePct(150),
];

fn thin_scrollbar() -> scrollable::Scrollbar {
    scrollable::Scrollbar::new()
        .width(4)
        .scroller_width(4)
        .margin(2)
}

#[derive(Debug, Clone)]
pub enum Message {
    Tick,
    SnapshotFetched(Option<DaemonSnapshot>),
    MarqueeTick,
    NodeHoverEnter(String),
    NodeHoverExit(String),
    KeyEvent(keyboard::Key),
    FileDropped(PathBuf),
    WindowResized(Size),
    WindowResizeDrag,
    WindowDrag,
    WindowMinimize,
    WindowToggleMaximize,
    WindowClose,

    SelectPane(Pane),
    SelectNode(String),
    ToggleHideNode(String),
    SelectGroup(String),
    DeleteGroup(String),
    ToggleShowHidden,
    PingAll,
    ToggleConnect,

    SetTunnelMode(TunnelMode),
    CycleDomainStrategy,
    CycleDefaultOutbound,
    ToggleSniffing,
    ToggleAdblock,
    ToggleMux,
    ToggleFakedns,
    ToggleIpv6,
    ToggleSendHwid,
    ToggleKillSwitch,
    ToggleAllowLan,
    ToggleSniffingRouteOnly,
    CycleLogLevel,
    CycleFingerprint,

    ToggleRuleEnabled(usize),
    CycleRuleAction(usize),
    MoveRuleUp(usize),
    MoveRuleDown(usize),
    DeleteRule(usize),
    ResetRules,
    QuickRuleChanged(String),
    SubmitQuickRule,
    OpenRuleEditor(Option<usize>),
    CloseRuleModal,
    RuleTitleChanged(String),
    RuleCycleAction,
    RuleToggleEnabled,
    RuleDomainsChanged(String),
    RuleIpsChanged(String),
    RuleProcessesChanged(String),
    RulePortsChanged(String),
    RuleNetworkChanged(String),
    RuleProtocolsChanged(String),
    RuleInboundChanged(String),
    ToggleProcPicker,
    ProcListLoaded(Option<Vec<String>>),
    ProcSearchChanged(String),
    PickProcess(String),
    SaveRuleModal,

    ClearLogs,
    CopyLogs,
    ScrollLogsToEnd,
    LogsEditorAction(text_editor::Action),

    ToggleAutostart(bool),
    ToggleStartMinimized(bool),
    ToggleMinimizeToTray(bool),
    ToggleRememberConn(bool),
    ToggleAutoReconnect(bool),
    ToggleAutoPing(bool),
    ToggleShowEmojis(bool),
    ToggleTooltips(bool),
    SelectLanguage(String),
    ToggleHideIps(bool),
    ToggleSidebar,
    SidebarAnimTick,
    ToggleNodeCard,

    PingYellowChanged(String),
    PingYellowSubmit,
    PingRedChanged(String),
    PingRedSubmit,
    HttpPortChanged(String),
    HttpPortSubmit,
    SocksPortChanged(String),
    SocksPortSubmit,
    DnsChanged(String),
    DnsSubmit,
    TunMtuChanged(String),
    TunMtuSubmit,
    TunNameChanged(String),
    TunNameSubmit,
    MuxConcurrencyChanged(f32),
    MuxConcurrencyRelease,

    PickXrayBinary,
    XrayPicked(Option<PathBuf>),
    ClearXrayBinary,

    PanelAlphaChanged(f32),
    PanelAlphaRelease,
    PanelBlurChanged(f32),
    PanelBlurRelease,
    BlurUpdated(u64, Option<(u32, u32, Vec<u8>)>),
    BgDimChanged(f32),
    BgDimRelease,
    ToggleFitMode,
    CornerRadiusChanged(f32),
    CornerRadiusRelease,
    SetOrbShape(OrbShape),
    OrbSizeChanged(f32),
    OrbSizeRelease,
    OrbOffsetXChanged(f32),
    OrbOffsetYChanged(f32),
    OrbOffsetRelease,
    ResetOrbStyle,
    ToggleOrbLock,
    OrbPointerDown,
    OrbPointerMoved(iced::Point),
    OrbPointerUp,
    SelectPendingScale(u16),
    ApplyUiScale,
    PickBackground,
    BackgroundFilePicked(Option<std::path::PathBuf>),
    SelectSettingsTab(SettingsTab),
    ThemeThumbsLoaded(Option<Vec<Option<iced_image::Handle>>>),
    ApplyTheme(&'static str),
    BgDecoded(u64, Result<Option<(String, BgCache)>, String>),
    ResetBackground,

    OpenImportModal,
    OpenJsonModal,
    CloseModal,
    ModalEditorAction(text_editor::Action),
    SubmitImport,
    SubscriptionFetched(u64, bool, Result<xray::SubscriptionResult, String>),
    RefreshSubscription,
    RefreshSingleSubscription(String),
    DeleteSubscription(String),
}

pub struct AnimeShieldApp {
    nodes: Vec<Node>,
    selected_id: String,
    selected_group: Option<String>,
    hidden_node_ids: Vec<String>,
    show_hidden_nodes: bool,
    show_emojis: bool,
    show_tooltips: bool,
    language: Option<String>,
    hide_ips: bool,
    ip_joke_idx: usize,
    sni_joke_idx: usize,

    pane: Pane,
    conn_state: ConnectionState,
    tunnel_mode: TunnelMode,
    domain_strategy: DomainStrategy,
    default_outbound: RuleAction,

    opt_sniffing: bool,
    opt_adblock: bool,
    opt_mux: bool,
    setting_autostart: bool,
    start_minimized: bool,
    minimize_to_tray_on_close: bool,
    remember_connection: bool,
    was_connected: bool,
    auto_reconnect: bool,
    auto_ping_on_start: bool,
    setting_fakedns: bool,
    setting_ipv6: bool,
    send_hwid: bool,
    setting_kill_switch: bool,
    tun_authorized: bool,
    allow_lan: bool,
    sniffing_route_only: bool,

    ping_yellow_ms: u32,
    ping_red_ms: u32,
    ping_yellow_input: String,
    ping_red_input: String,
    socks_port: u16,
    http_port: u16,
    socks_port_input: String,
    http_port_input: String,
    xray_log_level: XrayLogLevel,
    default_fingerprint: UtlsFingerprint,
    dns_servers: String,
    tun_name: String,
    tun_mtu: u16,
    tun_mtu_input: String,
    mux_concurrency: u16,

    session_secs: u64,
    used_gb: Option<f32>,
    remaining_gb: Option<f32>,
    total_gb: Option<f32>,

    rules: Vec<RouteRule>,
    quick_rule_input: String,
    logs: Vec<LogEntry>,
    logs_content: text_editor::Content,
    logs_follow_end: bool,
    logs_dirty: bool,

    has_synced_once: bool,
    sync_in_flight: bool,
    last_logs_seq: u64,
    last_pings_seq: u64,
    last_toast_seq: u64,
    last_focus_seq: u64,

    xray_custom_path: Option<String>,
    xray_ready: bool,
    xray_version_label: String,

    sub_url: Option<String>,
    sub_name: Option<String>,
    sub_loading: bool,
    sub_fetch_gen: u64,
    connect_in_flight: bool,
    subscriptions: Vec<SubscriptionEntry>,

    panel_alpha_pct: f32,
    panel_blur_px: f32,
    bg_dim_pct: f32,
    fit_mode: BgFitMode,
    corner_radius: f32,
    orb_shape: OrbShape,
    orb_size: f32,
    orb_offset_x: f32,
    orb_offset_y: f32,
    orb_locked: bool,
    orb_drag_start: Option<(Option<iced::Point>, f32, f32, bool)>,
    sidebar_collapsed: bool,
    node_card_hidden: bool,
    sidebar_anim: f32,
    sidebar_anim_at: Option<Instant>,
    ui_scale_pct: f32,
    pending_ui_scale_pct: u16,
    monitor_scale: f32,
    bg_name: Option<String>,
    bg_handle: Option<iced_image::Handle>,
    bg_blur_handle: Option<iced_image::Handle>,
    bg_img_size: Size,
    bg_gen: u64,
    settings_tab: SettingsTab,
    theme_thumbs: Vec<Option<iced_image::Handle>>,
    window_size: Size,

    modal_open: bool,
    modal_mode: ModalMode,
    modal_title: String,
    modal_content: text_editor::Content,

    rule_modal_open: bool,
    rule_edit_idx: Option<usize>,
    rule_draft: RouteRule,
    proc_picker_open: bool,
    proc_list: Vec<String>,
    proc_search: String,

    toast_text: Option<String>,
    toast_until: Option<Instant>,
    rng_seed: u64,
    is_maximized: bool,
    dns_dirty: bool,
    tun_name_dirty: bool,
    marquee_started_at: Instant,
    marquee_phase: f32,
    hovered_node_id: Option<String>,
}

impl AnimeShieldApp {
    pub fn boot() -> (Self, Task<Message>) {
        let saved = storage::load_state();
        i18n::init(saved.language.as_deref());
        let nodes = storage::load_custom_nodes();
        let selected_id = if nodes.iter().any(|n| n.id == saved.selected_id) {
            saved.selected_id.clone()
        } else {
            nodes.first().map(|n| n.id.clone()).unwrap_or_default()
        };
        let rules = storage::load_route_rules().unwrap_or_else(default_rules);

        let (bg_handle, bg_blur_handle, bg_img_size, bg_name) =
            if let Some(cache) = storage::load_bg_cache() {
                let sharp =
                    iced_image::Handle::from_rgba(cache.sharp_w, cache.sharp_h, cache.sharp_rgba);
                let (blur_w, blur_h, blur_rgba) = if let Some((bw, bh, _bp, br)) = storage::load_bg_blur_cache()
                    && bw == cache.thumb_w
                    && bh == cache.thumb_h
                {
                    (bw, bh, br)
                } else {
                    (cache.thumb_w, cache.thumb_h, cache.blur_rgba)
                };
                let blur = iced_image::Handle::from_rgba(blur_w, blur_h, blur_rgba);
                let sz = Size::new(cache.sharp_w as f32, cache.sharp_h as f32);
                (
                    Some(sharp),
                    Some(blur),
                    sz,
                    saved.bg_name.clone(),
                )
            } else {
                (None, None, Size::ZERO, None)
            };

        let (init_monitor_scale, init_win_w, init_win_h) =
            crate::model::detect_monitor_scale_and_window();
        let mut app = Self {
            nodes,
            selected_id,
            selected_group: None,
            hidden_node_ids: saved.hidden_node_ids.clone(),
            show_hidden_nodes: saved.show_hidden_nodes,
            show_emojis: saved.show_emojis,
            show_tooltips: saved.show_tooltips,
            language: saved.language.clone(),
            hide_ips: saved.hide_ips,
            ip_joke_idx: 0,
            sni_joke_idx: 0,

            pane: Pane::Tunnel,
            conn_state: ConnectionState::Idle,
            tunnel_mode: saved.tunnel_mode,
            domain_strategy: saved.domain_strategy,
            default_outbound: saved.default_outbound,

            opt_sniffing: saved.opt_sniffing,
            opt_adblock: saved.opt_adblock,
            opt_mux: saved.opt_mux,
            setting_autostart: saved.setting_autostart,
            start_minimized: saved.start_minimized,
            minimize_to_tray_on_close: saved.minimize_to_tray_on_close,
            remember_connection: saved.remember_connection,
            was_connected: saved.was_connected,
            auto_reconnect: saved.auto_reconnect,
            auto_ping_on_start: saved.auto_ping_on_start,
            setting_fakedns: saved.setting_fakedns,
            setting_ipv6: saved.setting_ipv6,
            send_hwid: saved.send_hwid,
            setting_kill_switch: saved.setting_kill_switch,
            tun_authorized: saved.tun_authorized,
            allow_lan: saved.allow_lan,
            sniffing_route_only: saved.sniffing_route_only,

            ping_yellow_ms: saved.ping_yellow_ms,
            ping_red_ms: saved.ping_red_ms,
            ping_yellow_input: saved.ping_yellow_ms.to_string(),
            ping_red_input: saved.ping_red_ms.to_string(),
            socks_port: saved.socks_port,
            http_port: saved.http_port,
            socks_port_input: saved.socks_port.to_string(),
            http_port_input: saved.http_port.to_string(),
            xray_log_level: saved.xray_log_level,
            default_fingerprint: saved.default_fingerprint,
            dns_servers: saved.dns_servers.clone(),
            tun_name: saved.tun_name.clone(),
            tun_mtu: saved.tun_mtu,
            tun_mtu_input: saved.tun_mtu.to_string(),
            mux_concurrency: saved.mux_concurrency,

            session_secs: 0,
            used_gb: saved.sub_used_gb,
            remaining_gb: saved.sub_remaining_gb,
            total_gb: saved.sub_total_gb,

            rules,
            quick_rule_input: String::new(),
            logs: Vec::new(),
            logs_content: text_editor::Content::new(),
            logs_follow_end: true,
            logs_dirty: false,

            has_synced_once: false,
            sync_in_flight: false,
            last_logs_seq: 0,
            last_pings_seq: 0,
            last_toast_seq: 0,
            last_focus_seq: 0,

            xray_custom_path: saved.xray_path.clone(),
            xray_ready: false,
            xray_version_label: "xray: поиск...".into(),

            sub_url: saved.sub_url.clone(),
            sub_name: saved.sub_name.clone(),
            sub_loading: false,
            sub_fetch_gen: 0,
            connect_in_flight: false,
            subscriptions: {
                let mut subs = storage::load_subscriptions();
                if subs.is_empty()
                    && let Some(url) = saved.sub_url.clone()
                {
                    subs.push(SubscriptionEntry {
                        id: "legacy".into(),
                        name: saved.sub_name.clone().unwrap_or_else(|| "Подписка".into()),
                        url,
                        used_gb: saved.sub_used_gb,
                        remaining_gb: saved.sub_remaining_gb,
                        total_gb: saved.sub_total_gb,
                    });
                }
                subs
            },

            panel_alpha_pct: saved.panel_alpha_pct,
            panel_blur_px: saved.panel_blur_px,
            bg_dim_pct: saved.bg_dim_pct,
            fit_mode: saved.fit_mode,
            corner_radius: saved.corner_radius,
            orb_shape: saved.orb_shape,
            orb_size: saved.orb_size,
            orb_offset_x: saved.orb_offset_x,
            orb_offset_y: saved.orb_offset_y,
            orb_locked: saved.orb_locked,
            orb_drag_start: None,
            sidebar_collapsed: saved.sidebar_collapsed,
            node_card_hidden: saved.node_card_hidden,
            sidebar_anim: if saved.sidebar_collapsed { 0.0 } else { 1.0 },
            sidebar_anim_at: None,
            ui_scale_pct: saved.ui_scale_pct,
            pending_ui_scale_pct: ((saved.ui_scale_pct / 5.0).round() as u16 * 5).clamp(75, 150),
            monitor_scale: init_monitor_scale,
            bg_name,
            bg_handle,
            bg_blur_handle,
            bg_img_size,
            bg_gen: 0,
            settings_tab: SettingsTab::General,
            theme_thumbs: Vec::new(),
            window_size: Size::new(init_win_w, init_win_h),

            modal_open: false,
            modal_mode: ModalMode::Import,
            modal_title: String::new(),
            modal_content: text_editor::Content::new(),

            rule_modal_open: false,
            rule_edit_idx: None,
            rule_draft: RouteRule::default(),
            proc_picker_open: false,
            proc_list: Vec::new(),
            proc_search: String::new(),

            toast_text: None,
            toast_until: None,
            rng_seed: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0x5A17_93F1_2345_6789, |d| d.as_nanos() as u64 ^ 0x5A17_93F1_2345_6789),
            is_maximized: false,
            dns_dirty: false,
            tun_name_dirty: false,
            marquee_started_at: Instant::now(),
            marquee_phase: 0.0,
            hovered_node_id: None,
        };

        let _ = app.sync_from_daemon();
        (app, Task::none())
    }

    pub fn scale_factor(&self) -> f32 {
        (self.ui_scale_pct / 100.0).clamp(0.75, 1.50)
    }

    fn fs_title(&self) -> f32 {
        FS_TITLE * self.monitor_scale
    }

    fn fs_modal_title(&self) -> f32 {
        FS_MODAL_TITLE * self.monitor_scale
    }

    fn fs_section(&self) -> f32 {
        FS_SECTION * self.monitor_scale
    }

    fn fs_body(&self) -> f32 {
        FS_BODY * self.monitor_scale
    }

    fn fs_meta(&self) -> f32 {
        FS_META * self.monitor_scale
    }

    pub fn theme(&self) -> Theme {
        theme::tokyo_night_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let interval = if self.conn_state == ConnectionState::Connecting {
            Duration::from_millis(80)
        } else {
            Duration::from_millis(1000)
        };
        let timer = iced::time::every(interval).map(|_| Message::Tick);
        let events = event::listen_with(|evt, _status, _id| match evt {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(keyboard::key::Named::Escape),
                ..
            }) => Some(Message::KeyEvent(keyboard::Key::Named(
                keyboard::key::Named::Escape,
            ))),
            Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
            Event::Window(window::Event::Resized(size)) => Some(Message::WindowResized(size)),
            _ => None,
        });
        let mut subs = vec![timer, events];
        if self.orb_drag_start.is_some() {
            subs.push(event::listen_with(|evt, _status, _id| match evt {
                Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
                    Some(Message::OrbPointerMoved(position))
                }
                Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => {
                    Some(Message::OrbPointerUp)
                }
                _ => None,
            }));
        }
        if self.has_long_visible_node() {
            // 33ms (~30 FPS) for smooth horizontal marquee scrolling with lower CPU/GPU wakeups
            subs.push(iced::time::every(Duration::from_millis(33)).map(|_| Message::MarqueeTick));
        }
        if self.sidebar_anim_at.is_some() {
            subs.push(
                iced::time::every(Duration::from_millis(16)).map(|_| Message::SidebarAnimTick),
            );
        }
        Subscription::batch(subs)
    }

    fn has_long_visible_node(&self) -> bool {
        if self.sidebar_collapsed {
            return false;
        }
        let Some(hovered_id) = self.hovered_node_id.as_deref() else {
            return false;
        };
        let Some(n) = self.nodes.iter().find(|n| n.id == hovered_id) else {
            return false;
        };
        n.name.chars().count() > 14 || n.proto.chars().count() > 16
    }

    fn glass_ctx(&self) -> GlassCtx {
        GlassCtx {
            window_size: self.window_size,
            blur_handle: self.bg_blur_handle.clone(),
            img_size: self.bg_img_size,
            fit_mode: self.fit_mode,
            panel_alpha: (self.panel_alpha_pct / 100.0).clamp(0.15, 0.95),
            bg_dim: (self.bg_dim_pct / 100.0).clamp(0.0, 0.80),
            corner_radius: self.corner_radius,
        }
    }

    fn next_rand(&mut self) -> u64 {
        let mut x = if self.rng_seed == 0 {
            0x5A17_C3B1_9E4D_2F01
        } else {
            self.rng_seed
        };
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_seed = x;
        x
    }

    fn persisted_state(&self) -> PersistedState {
        PersistedState {
            bg_name: self.bg_name.clone(),
            xray_path: self.xray_custom_path.clone(),
            sub_url: self.sub_url.clone(),
            sub_name: self.sub_name.clone(),
            sub_used_gb: self.used_gb,
            sub_remaining_gb: self.remaining_gb,
            sub_total_gb: self.total_gb,
            panel_alpha_pct: self.panel_alpha_pct,
            panel_blur_px: self.panel_blur_px,
            bg_dim_pct: self.bg_dim_pct,
            fit_mode: self.fit_mode,
            corner_radius: self.corner_radius,
            orb_shape: self.orb_shape,
            orb_size: self.orb_size,
            orb_offset_x: self.orb_offset_x,
            orb_offset_y: self.orb_offset_y,
            orb_locked: self.orb_locked,
            ui_scale_pct: self.ui_scale_pct,
            sidebar_collapsed: self.sidebar_collapsed,
            node_card_hidden: self.node_card_hidden,
            setting_autostart: self.setting_autostart,
            start_minimized: self.start_minimized,
            minimize_to_tray_on_close: self.minimize_to_tray_on_close,
            remember_connection: self.remember_connection,
            was_connected: self.was_connected,
            auto_reconnect: self.auto_reconnect,
            auto_ping_on_start: self.auto_ping_on_start,
            ping_yellow_ms: self.ping_yellow_ms,
            ping_red_ms: self.ping_red_ms,
            hidden_node_ids: self.hidden_node_ids.clone(),
            show_hidden_nodes: self.show_hidden_nodes,
            show_emojis: self.show_emojis,
            show_tooltips: self.show_tooltips,
            language: self.language.clone(),
            hide_ips: self.hide_ips,
            setting_fakedns: self.setting_fakedns,
            setting_ipv6: self.setting_ipv6,
            send_hwid: self.send_hwid,
            setting_kill_switch: self.setting_kill_switch,
            tun_authorized: self.tun_authorized,
            domain_strategy: self.domain_strategy,
            default_outbound: self.default_outbound,
            socks_port: self.socks_port,
            http_port: self.http_port,
            allow_lan: self.allow_lan,
            xray_log_level: self.xray_log_level,
            default_fingerprint: self.default_fingerprint,
            dns_servers: self.dns_servers.clone(),
            tun_name: self.tun_name.clone(),
            tun_mtu: self.tun_mtu,
            mux_concurrency: self.mux_concurrency,
            sniffing_route_only: self.sniffing_route_only,
            selected_id: self.selected_id.clone(),
            tunnel_mode: self.tunnel_mode,
            opt_sniffing: self.opt_sniffing,
            opt_adblock: self.opt_adblock,
            opt_mux: self.opt_mux,
        }
    }

    fn sidebar_width(&self) -> f32 {
        if self.sidebar_collapsed {
            0.0
        } else {
            (self.window_size.width * 0.28)
                .clamp(
                    156.0 * self.monitor_scale.min(1.2),
                    272.0 * self.monitor_scale,
                )
                .min(self.window_size.width * 0.42)
        }
    }

    fn persist_and_reload(&self, restart_if_active: bool) {
        storage::save_state(&self.persisted_state());
        drop(spawn_ipc(move || {
            let _ = daemon::send_cmd(&DaemonCmd::ReloadConfig { restart_if_active });
        }));
    }

    fn persist_visual_only(&self) {
        storage::save_state(&self.persisted_state());
    }

    fn flush_dirty_inputs(&mut self) -> (bool, bool) {
        let mut visual_changed = false;
        let mut core_changed = false;
        if let Ok(ms) = self.ping_yellow_input.trim().parse::<u32>()
            && ms > 0
            && ms != self.ping_yellow_ms
        {
            self.ping_yellow_ms = ms;
            self.ping_yellow_input = ms.to_string();
            if self.ping_red_ms < ms {
                self.ping_red_ms = ms;
                self.ping_red_input = ms.to_string();
            }
            visual_changed = true;
        }
        if let Ok(ms) = self.ping_red_input.trim().parse::<u32>()
            && ms > 0
        {
            let clamped = ms.max(self.ping_yellow_ms);
            if clamped != self.ping_red_ms {
                self.ping_red_ms = clamped;
                self.ping_red_input = clamped.to_string();
                visual_changed = true;
            }
        }
        if self.http_port_input.trim() != self.http_port.to_string() {
            if let Ok(p) = self.http_port_input.trim().parse::<u16>()
                && p >= 1024
                && p != self.socks_port
            {
                self.http_port = p;
                self.http_port_input = p.to_string();
                core_changed = true;
            } else {
                self.http_port_input = self.http_port.to_string();
                self.notify("Некорректный HTTP порт (1024–65535, отличный от SOCKS)");
            }
        }
        if self.socks_port_input.trim() != self.socks_port.to_string() {
            if let Ok(p) = self.socks_port_input.trim().parse::<u16>()
                && p >= 1024
                && p != self.http_port
            {
                self.socks_port = p;
                self.socks_port_input = p.to_string();
                core_changed = true;
            } else {
                self.socks_port_input = self.socks_port.to_string();
                self.notify("Некорректный SOCKS порт (1024–65535, отличный от HTTP)");
            }
        }
        if let Ok(m) = self.tun_mtu_input.trim().parse::<u16>() {
            let clamped = m.clamp(1280, 9000);
            if clamped != self.tun_mtu {
                self.tun_mtu = clamped;
                self.tun_mtu_input = clamped.to_string();
                core_changed = true;
            }
        }
        if self.dns_dirty {
            self.dns_dirty = false;
            core_changed = true;
        }
        if self.tun_name_dirty {
            self.tun_name_dirty = false;
            if let Some(valid) = xray::validate_tun_name(&self.tun_name) {
                self.tun_name = valid;
            } else {
                self.tun_name = "animeshield0".into();
                self.notify("Некорректное имя TUN-интерфейса; сброшено на animeshield0");
            }
            core_changed = true;
        }
        (visual_changed, core_changed)
    }

    fn save_rules_and_reload(&mut self) {
        storage::save_route_rules(&self.rules);
        self.persist_and_reload(true);
    }

    fn notify(&mut self, msg: impl Into<String>) {
        self.toast_text = Some(msg.into());
        self.toast_until = Some(Instant::now() + Duration::from_secs(3));
    }

    fn sync_from_daemon(&mut self) -> bool {
        let cmd = if self.has_synced_once {
            DaemonCmd::GetSnapshotSince {
                logs_seq: self.last_logs_seq,
                pings_seq: self.last_pings_seq,
            }
        } else {
            DaemonCmd::GetSnapshot
        };
        if let Ok(DaemonResp::Snapshot(snap)) = daemon::send_cmd(&cmd) {
            return self.apply_snapshot(snap);
        }
        false
    }

    fn apply_snapshot(&mut self, snap: DaemonSnapshot) -> bool {
        self.conn_state = snap.conn_state;
        self.session_secs = snap.session_secs;
        self.used_gb = snap.used_gb;
        self.remaining_gb = snap.remaining_gb;
        self.total_gb = snap.total_gb;
        self.xray_ready = snap.xray_ready;
        self.xray_version_label = snap.xray_version_label;
        if let Some(logs) = snap.logs {
            self.logs = logs;
            self.logs_dirty = true;
            if self.pane == Pane::Logs && self.logs_follow_end {
                self.sync_logs_editor();
            }
        }
        self.last_logs_seq = snap.logs_seq;
        self.tun_authorized = snap.tun_authorized;
        self.was_connected = snap.was_connected;
        if snap.monitor_scale > 0.0 {
            self.monitor_scale = snap.monitor_scale;
        }
        if let Some(pings) = snap.pings {
            for n in &mut self.nodes {
                if let Some(&ms) = pings.get(&n.id) {
                    n.ping = ms;
                }
            }
        }
        self.last_pings_seq = snap.pings_seq;
        let mut focus = false;
        if !self.has_synced_once {
            self.has_synced_once = true;
            self.last_focus_seq = snap.gui_focus_seq;
            self.last_toast_seq = snap.toast_seq;
        } else {
            if snap.gui_focus_seq != self.last_focus_seq {
                self.last_focus_seq = snap.gui_focus_seq;
                focus = true;
            }
            if snap.toast_seq != self.last_toast_seq {
                self.last_toast_seq = snap.toast_seq;
                if let Some(msg) = snap.toast_text {
                    self.notify(msg);
                }
            }
        }
        focus
    }

    fn sync_logs_editor(&mut self) {
        if !self.logs_dirty {
            return;
        }
        self.logs_dirty = false;
        let formatted = self.format_logs_display();
        self.logs_content = text_editor::Content::with_text(&formatted);
        if self.logs_follow_end {
            self.scroll_logs_to_end();
        }
    }

    fn current_ip_joke(&self) -> &'static str {
        IP_JOKES[self.ip_joke_idx % IP_JOKES.len()]
    }

    fn current_sni_joke(&self) -> &'static str {
        SNI_JOKES[self.sni_joke_idx % SNI_JOKES.len()]
    }

    fn rotate_ip_joke(&mut self) {
        if IP_JOKES.len() > 1 {
            let next = (self.next_rand() as usize) % IP_JOKES.len();
            self.ip_joke_idx = if next == self.ip_joke_idx {
                (next + 1) % IP_JOKES.len()
            } else {
                next
            };
        }
        if SNI_JOKES.len() > 1 {
            let next = (self.next_rand() as usize) % SNI_JOKES.len();
            self.sni_joke_idx = if next == self.sni_joke_idx {
                (next + 1) % SNI_JOKES.len()
            } else {
                next
            };
        }
    }

    fn mask_sensitive<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if !self.hide_ips {
            return std::borrow::Cow::Borrowed(text);
        }
        let ip_joke = self.current_ip_joke();
        let sni_joke = self.current_sni_joke();
        let mut out = mask_ips_in_text(text, ip_joke);
        for n in &self.nodes {
            for secret in [n.host.trim(), n.ip.trim()] {
                if secret.len() >= 7 && out.contains(secret) {
                    out = out.replace(secret, ip_joke);
                }
            }
            let sni = n.sni.trim();
            if sni.len() >= 4 && out.contains(sni) {
                out = out.replace(sni, sni_joke);
            }
        }
        std::borrow::Cow::Owned(out)
    }

    fn format_logs_display(&self) -> String {
        let raw = format_logs_text(&self.logs);
        if self.hide_ips {
            self.mask_sensitive(&raw).into_owned()
        } else {
            raw
        }
    }

    fn scroll_logs_to_end(&mut self) {
        self.logs_content
            .perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
    }

    fn current_node(&self) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|n| n.id == self.selected_id)
            .or_else(|| self.nodes.first())
    }

    fn display_node_name(&self, raw: &str) -> String {
        if self.show_emojis {
            xray::strip_flag_emojis(raw)
        } else {
            xray::sanitize_display_name(raw)
        }
    }

    fn build_live_config_json(&self) -> String {
        let Some(node) = self.current_node() else {
            return "{}".into();
        };
        let bin = xray::find_xray_binary(self.xray_custom_path.as_deref());
        let (_asset_dir, has_geoip, has_geosite) = xray::find_asset_dir(bin.as_deref());
        let cfg = xray::build_xray_config(&CoreConfigParams {
            node,
            mode: self.tunnel_mode,
            domain_strategy: self.domain_strategy,
            default_outbound: self.default_outbound,
            rules: &self.rules,
            opt_sniffing: self.opt_sniffing,
            sniffing_route_only: self.sniffing_route_only,
            opt_adblock: self.opt_adblock,
            opt_mux: self.opt_mux,
            mux_concurrency: self.mux_concurrency,
            fakedns: self.setting_fakedns,
            ipv6: self.setting_ipv6,
            kill_switch: self.setting_kill_switch,
            socks_port: self.socks_port,
            http_port: self.http_port,
            allow_lan: self.allow_lan,
            log_level: self.xray_log_level,
            default_fingerprint: self.default_fingerprint,
            dns_servers: &self.dns_servers,
            tun_name: &self.tun_name,
            tun_mtu: self.tun_mtu,
            has_geoip,
            has_geosite,
        });
        serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".into())
    }

    fn spawn_bg_decode(&mut self, path: PathBuf) -> Task<Message> {
        self.bg_gen = self.bg_gen.wrapping_add(1);
        let req_gen = self.bg_gen;
        let blur = self.panel_blur_px;
        let max_dim = bg_max_dim(self.window_size, self.monitor_scale);
        Task::perform(
            spawn_image_work(move || {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("image")
                    .to_string();
                let bytes = std::fs::read(&path).map_err(|e| format!("Ошибка чтения: {e}"))?;
                let _ = storage::save_background_bytes(&bytes);
                let cache = decode_to_bg_cache(&bytes, blur, max_dim)?;
                storage::save_bg_cache(&cache);
                storage::save_bg_blur_cache(cache.thumb_w, cache.thumb_h, cache.blur_px, &cache.blur_rgba);
                Ok(Some((name, cache)))
            }),
            move |res| {
                Message::BgDecoded(
                    req_gen,
                    res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                )
            },
        )
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => {
                if let Some(until) = self.toast_until
                    && Instant::now() >= until
                {
                    self.toast_text = None;
                    self.toast_until = None;
                }
                if !self.sync_in_flight {
                    self.sync_in_flight = true;
                    let cmd = if self.has_synced_once {
                        DaemonCmd::GetSnapshotSince {
                            logs_seq: self.last_logs_seq,
                            pings_seq: self.last_pings_seq,
                        }
                    } else {
                        DaemonCmd::GetSnapshot
                    };
                    return Task::perform(
                        spawn_ipc(move || match daemon::send_cmd(&cmd) {
                            Ok(DaemonResp::Snapshot(snap)) => Some(snap),
                            _ => None,
                        }),
                        |res| Message::SnapshotFetched(res.flatten()),
                    );
                }
            }
            Message::SnapshotFetched(opt) => {
                self.sync_in_flight = false;
                self.connect_in_flight = false;
                if let Some(snap) = opt
                    && self.apply_snapshot(snap)
                {
                    return window::oldest().and_then(window::gain_focus);
                }
            }
            Message::MarqueeTick => {
                self.marquee_phase = self.marquee_started_at.elapsed().as_secs_f32();
            }
            Message::NodeHoverEnter(id) => {
                if self.hovered_node_id.as_deref() != Some(id.as_str()) {
                    self.hovered_node_id = Some(id);
                    self.marquee_started_at = Instant::now();
                    self.marquee_phase = 0.0;
                }
            }
            Message::NodeHoverExit(id) => {
                if self.hovered_node_id.as_deref() == Some(id.as_str()) {
                    self.hovered_node_id = None;
                    self.marquee_phase = 0.0;
                }
            }
            Message::KeyEvent(keyboard::Key::Named(keyboard::key::Named::Escape)) => {
                if self.rule_modal_open {
                    self.rule_modal_open = false;
                    self.proc_picker_open = false;
                    self.proc_search.clear();
                } else if self.modal_open {
                    self.modal_open = false;
                }
            }
            Message::KeyEvent(_) => {}
            Message::FileDropped(path) => {
                return self.spawn_bg_decode(path);
            }
            Message::WindowResized(size) => {
                self.window_size = size;
            }
            Message::WindowResizeDrag => {
                return window::oldest()
                    .and_then(|id| window::drag_resize(id, window::Direction::SouthEast));
            }
            Message::WindowDrag => {
                return window::oldest().and_then(window::drag);
            }
            Message::WindowMinimize => {
                return window::oldest().and_then(|id| window::minimize(id, true));
            }
            Message::WindowToggleMaximize => {
                self.is_maximized = !self.is_maximized;
                return window::oldest().and_then(window::toggle_maximize);
            }
            Message::WindowClose => {
                let (_visual_dirty, core_dirty) = self.flush_dirty_inputs();
                storage::save_state(&self.persisted_state());
                if !self.minimize_to_tray_on_close {
                    let _ = daemon::send_cmd(&DaemonCmd::Quit);
                } else if core_dirty {
                    let _ = daemon::send_cmd(&DaemonCmd::ReloadConfig {
                        restart_if_active: true,
                    });
                }
                return window::oldest().and_then(window::close);
            }

            Message::SelectPane(p) => {
                let (visual_dirty, core_dirty) = self.flush_dirty_inputs();
                if core_dirty {
                    self.persist_and_reload(true);
                } else if visual_dirty {
                    self.persist_visual_only();
                }
                let prev = self.pane;
                self.pane = p;
                if prev == Pane::Logs && p != Pane::Logs {
                    self.logs_content = text_editor::Content::new();
                    self.logs_dirty = true;
                }
                if self.hide_ips {
                    self.rotate_ip_joke();
                    if p == Pane::Logs {
                        self.logs_dirty = true;
                    }
                }
                if p == Pane::Logs {
                    self.logs_follow_end = true;
                    if self.logs_dirty {
                        self.sync_logs_editor();
                    } else {
                        self.scroll_logs_to_end();
                    }
                }
            }
            Message::SelectNode(id) => {
                if self.selected_id != id {
                    self.selected_id = id;
                    self.persist_and_reload(true);
                }
            }
            Message::ToggleHideNode(id) => {
                if let Some(pos) = self.hidden_node_ids.iter().position(|x| x == &id) {
                    self.hidden_node_ids.remove(pos);
                    self.notify("Узел показан");
                } else {
                    self.hidden_node_ids.push(id);
                    self.notify("Узел скрыт");
                }
                self.persist_visual_only();
            }
            Message::SelectGroup(label) => {
                if label == ALL_GROUPS_LABEL {
                    self.selected_group = None;
                } else {
                    self.selected_group = Some(label);
                }
            }
            Message::DeleteGroup(group) => {
                self.sub_fetch_gen = self.sub_fetch_gen.wrapping_add(1);
                self.sub_loading = false;
                self.subscriptions.retain(|s| s.name != group);
                let before = self.nodes.len();
                self.nodes.retain(|n| n.group != group);
                let removed = before - self.nodes.len();
                self.hidden_node_ids
                    .retain(|id| self.nodes.iter().any(|n| &n.id == id));
                if self.selected_group.as_deref() == Some(group.as_str()) {
                    self.selected_group = None;
                }
                if !self.nodes.iter().any(|n| n.id == self.selected_id) {
                    self.selected_id = self
                        .nodes
                        .first()
                        .map(|n| n.id.clone())
                        .unwrap_or_default();
                }
                if self.sub_name.as_deref() == Some(group.as_str()) {
                    if let Some(first) = self.subscriptions.first() {
                        self.sub_url = Some(first.url.clone());
                        self.sub_name = Some(first.name.clone());
                        self.used_gb = first.used_gb;
                        self.remaining_gb = first.remaining_gb;
                        self.total_gb = first.total_gb;
                    } else {
                        self.sub_url = None;
                        self.sub_name = None;
                        self.used_gb = None;
                        self.remaining_gb = None;
                        self.total_gb = None;
                    }
                }
                storage::save_subscriptions(&self.subscriptions);
                storage::save_custom_nodes(&self.nodes);
                self.persist_and_reload(true);
                self.notify(format!("Группа удалена: {group} ({removed} узлов)"));
            }
            Message::ToggleShowHidden => {
                self.show_hidden_nodes = !self.show_hidden_nodes;
                self.persist_visual_only();
            }
            Message::PingAll => {
                return Task::perform(
                    spawn_blocking(|| {
                        let _ = daemon::send_cmd(&DaemonCmd::PingAll);
                        match daemon::send_cmd(&DaemonCmd::GetSnapshot) {
                            Ok(DaemonResp::Snapshot(snap)) => Some(snap),
                            _ => None,
                        }
                    }),
                    |res| Message::SnapshotFetched(res.flatten()),
                );
            }
            Message::ToggleConnect => {
                if self.connect_in_flight {
                    return Task::none();
                }
                let _ = self.flush_dirty_inputs();
                match self.conn_state {
                    ConnectionState::Idle => {
                        if self.current_node().is_none() {
                            self.notify("Нет доступных узлов для подключения");
                            return Task::none();
                        }
                        self.connect_in_flight = true;
                        let state = self.persisted_state();
                        return Task::perform(
                            spawn_ipc(move || {
                                storage::save_state(&state);
                                let _ = daemon::send_cmd(&DaemonCmd::ReloadConfig {
                                    restart_if_active: false,
                                });
                                let _ = daemon::send_cmd(&DaemonCmd::Connect);
                                match daemon::send_cmd(&DaemonCmd::GetSnapshot) {
                                    Ok(DaemonResp::Snapshot(snap)) => Some(snap),
                                    _ => None,
                                }
                            }),
                            |res| Message::SnapshotFetched(res.flatten()),
                        );
                    }
                    ConnectionState::Connecting | ConnectionState::Connected => {
                        self.connect_in_flight = true;
                        return Task::perform(
                            spawn_ipc(|| {
                                let _ = daemon::send_cmd(&DaemonCmd::Disconnect);
                                match daemon::send_cmd(&DaemonCmd::GetSnapshot) {
                                    Ok(DaemonResp::Snapshot(snap)) => Some(snap),
                                    _ => None,
                                }
                            }),
                            |res| Message::SnapshotFetched(res.flatten()),
                        );
                    }
                }
            }

            Message::SetTunnelMode(m) => {
                if self.tunnel_mode != m {
                    self.tunnel_mode = m;
                    self.persist_and_reload(true);
                }
            }
            Message::CycleDomainStrategy => {
                self.domain_strategy = self.domain_strategy.next();
                self.persist_and_reload(true);
            }
            Message::CycleDefaultOutbound => {
                self.default_outbound = match self.default_outbound {
                    RuleAction::Proxy => RuleAction::Direct,
                    _ => RuleAction::Proxy,
                };
                self.persist_and_reload(true);
            }
            Message::ToggleSniffing => {
                self.opt_sniffing = !self.opt_sniffing;
                self.persist_and_reload(true);
            }
            Message::ToggleAdblock => {
                self.opt_adblock = !self.opt_adblock;
                self.persist_and_reload(true);
            }
            Message::ToggleMux => {
                self.opt_mux = !self.opt_mux;
                self.persist_and_reload(true);
            }
            Message::ToggleFakedns => {
                self.setting_fakedns = !self.setting_fakedns;
                self.persist_and_reload(true);
            }
            Message::ToggleIpv6 => {
                self.setting_ipv6 = !self.setting_ipv6;
                self.persist_and_reload(true);
            }
            Message::ToggleSendHwid => {
                self.send_hwid = !self.send_hwid;
                self.persist_visual_only();
            }
            Message::ToggleKillSwitch => {
                self.setting_kill_switch = !self.setting_kill_switch;
                self.persist_and_reload(true);
            }
            Message::ToggleAllowLan => {
                self.allow_lan = !self.allow_lan;
                self.persist_and_reload(true);
            }
            Message::ToggleSniffingRouteOnly => {
                self.sniffing_route_only = !self.sniffing_route_only;
                self.persist_and_reload(true);
            }
            Message::CycleLogLevel => {
                self.xray_log_level = self.xray_log_level.next();
                self.persist_and_reload(true);
            }
            Message::CycleFingerprint => {
                self.default_fingerprint = self.default_fingerprint.next();
                self.persist_and_reload(true);
            }

            Message::ToggleRuleEnabled(i) => {
                if let Some(r) = self.rules.get_mut(i) {
                    r.enabled = !r.enabled;
                    self.save_rules_and_reload();
                }
            }
            Message::CycleRuleAction(i) => {
                if let Some(r) = self.rules.get_mut(i) {
                    r.action = r.action.next();
                    self.save_rules_and_reload();
                }
            }
            Message::MoveRuleUp(i) => {
                if i > 0 && i < self.rules.len() {
                    self.rules.swap(i, i - 1);
                    self.save_rules_and_reload();
                }
            }
            Message::MoveRuleDown(i) => {
                if i + 1 < self.rules.len() {
                    self.rules.swap(i, i + 1);
                    self.save_rules_and_reload();
                }
            }
            Message::DeleteRule(i) => {
                if i < self.rules.len() {
                    self.rules.remove(i);
                    self.save_rules_and_reload();
                    self.notify("Правило удалено");
                }
            }
            Message::ResetRules => {
                self.rules = default_rules();
                self.domain_strategy = DomainStrategy::AsIs;
                self.default_outbound = RuleAction::Proxy;
                self.save_rules_and_reload();
                self.notify("Маршруты сброшены");
            }
            Message::QuickRuleChanged(v) => self.quick_rule_input = v,
            Message::SubmitQuickRule => {
                let raw = self.quick_rule_input.trim().to_string();
                if !raw.is_empty() {
                    let mut r = RouteRule {
                        title: raw.clone(),
                        match_expr: raw,
                        action: RuleAction::Proxy,
                        enabled: true,
                        ..Default::default()
                    };
                    r.populate_structured_from_expr();
                    r.match_expr = r.display_summary();
                    self.rules.insert(0, r);
                    self.quick_rule_input.clear();
                    self.save_rules_and_reload();
                    self.notify("Правило добавлено");
                }
            }
            Message::OpenRuleEditor(idx) => {
                self.rule_edit_idx = idx;
                self.proc_picker_open = false;
                self.proc_search.clear();
                self.rule_draft = match idx.and_then(|i| self.rules.get(i)) {
                    Some(r) => {
                        let mut d = r.clone();
                        d.populate_structured_from_expr();
                        d
                    }
                    None => RouteRule {
                        enabled: true,
                        action: RuleAction::Proxy,
                        ..Default::default()
                    },
                };
                self.rule_modal_open = true;
            }
            Message::CloseRuleModal => {
                self.rule_modal_open = false;
                self.proc_picker_open = false;
                self.proc_search.clear();
                self.proc_list.clear();
            }
            Message::RuleTitleChanged(v) => self.rule_draft.title = v,
            Message::RuleCycleAction => self.rule_draft.action = self.rule_draft.action.next(),
            Message::RuleToggleEnabled => self.rule_draft.enabled = !self.rule_draft.enabled,
            Message::RuleDomainsChanged(v) => self.rule_draft.domains = v,
            Message::RuleIpsChanged(v) => self.rule_draft.ips = v,
            Message::RuleProcessesChanged(v) => self.rule_draft.processes = v,
            Message::RulePortsChanged(v) => self.rule_draft.ports = v,
            Message::RuleNetworkChanged(v) => self.rule_draft.network = v,
            Message::RuleProtocolsChanged(v) => self.rule_draft.protocols = v,
            Message::RuleInboundChanged(v) => self.rule_draft.inbound_tag = v,
            Message::ToggleProcPicker => {
                self.proc_picker_open = !self.proc_picker_open;
                if self.proc_picker_open {
                    return Task::perform(
                        spawn_blocking(xray::list_running_process_names),
                        Message::ProcListLoaded,
                    );
                }
            }
            Message::ProcListLoaded(Some(list)) => {
                if self.rule_modal_open && self.proc_picker_open {
                    self.proc_list = list;
                }
            }
            Message::ProcListLoaded(None) => {}
            Message::ProcSearchChanged(v) => self.proc_search = v,
            Message::PickProcess(name) => {
                let cur = self.rule_draft.processes.trim();
                if cur.is_empty() {
                    self.rule_draft.processes = name;
                } else if !cur.split(',').any(|p| p.trim().eq_ignore_ascii_case(&name)) {
                    self.rule_draft.processes = format!("{cur}, {name}");
                }
            }
            Message::SaveRuleModal => {
                if !self.rule_draft.has_structured_fields() {
                    self.notify("Укажите хотя бы один фильтр");
                    return Task::none();
                }
                let mut saved = self.rule_draft.clone();
                let moved_note = saved.normalize_ip_domain_fields();
                saved.match_expr = saved.display_summary();
                if saved.title.trim().is_empty() {
                    saved.title = saved.match_expr.clone();
                }
                match self.rule_edit_idx {
                    Some(i) if i < self.rules.len() => {
                        self.rules[i] = saved;
                        self.notify(if moved_note {
                            "Правило обновлено (домены перенесены из IP)"
                        } else {
                            "Правило обновлено"
                        });
                    }
                    _ => {
                        self.rules.insert(0, saved);
                        self.notify(if moved_note {
                            "Правило добавлено (домены перенесены из IP)"
                        } else {
                            "Правило добавлено"
                        });
                    }
                }
                self.save_rules_and_reload();
                self.rule_modal_open = false;
                self.proc_picker_open = false;
                self.proc_search.clear();
                self.proc_list.clear();
            }

            Message::ClearLogs => {
                self.logs.clear();
                self.logs_content = text_editor::Content::new();
                self.logs_follow_end = true;
                self.logs_dirty = false;
                drop(spawn_ipc(|| {
                    let _ = daemon::send_cmd(&DaemonCmd::ClearLogs);
                }));
            }
            Message::CopyLogs => {
                let text = self.format_logs_display();
                self.notify("Логи скопированы");
                return iced::clipboard::write(text);
            }
            Message::ScrollLogsToEnd => {
                self.logs_follow_end = true;
                if self.logs_dirty {
                    self.sync_logs_editor();
                } else {
                    self.scroll_logs_to_end();
                }
            }
            Message::LogsEditorAction(action) => {
                let scrolling_up = matches!(
                    action,
                    text_editor::Action::Scroll { lines } if lines < 0
                ) || matches!(
                    action,
                    text_editor::Action::Move(
                        text_editor::Motion::Up
                            | text_editor::Motion::PageUp
                            | text_editor::Motion::DocumentStart
                    )
                );
                if scrolling_up {
                    self.logs_follow_end = false;
                }
                if !action.is_edit() {
                    self.logs_content.perform(action);
                }
            }

            Message::ToggleAutostart(v) => {
                self.setting_autostart = v;
                storage::sync_autostart_desktop_entry(v);
                self.persist_and_reload(false);
            }
            Message::ToggleStartMinimized(v) => {
                self.start_minimized = v;
                self.persist_and_reload(false);
            }
            Message::ToggleMinimizeToTray(v) => {
                self.minimize_to_tray_on_close = v;
                self.persist_and_reload(false);
            }
            Message::ToggleRememberConn(v) => {
                self.remember_connection = v;
                self.persist_and_reload(false);
            }
            Message::ToggleAutoReconnect(v) => {
                self.auto_reconnect = v;
                self.persist_and_reload(false);
            }
            Message::ToggleAutoPing(v) => {
                self.auto_ping_on_start = v;
                self.persist_and_reload(false);
            }
            Message::ToggleShowEmojis(v) => {
                self.show_emojis = v;
                self.persist_visual_only();
            }
            Message::ToggleTooltips(v) => {
                self.show_tooltips = v;
                self.persist_visual_only();
            }
            Message::SelectLanguage(label) => {
                let auto_label = i18n::tr("common.auto").to_string();
                let code = if label == auto_label {
                    None
                } else {
                    i18n::available_locales()
                        .into_iter()
                        .find(|l| format!("{} ({})", l.name, l.code) == label)
                        .map(|l| l.code)
                };
                i18n::set_language(code.as_deref());
                self.language = code;
                self.persist_visual_only();
            }
            Message::ToggleHideIps(v) => {
                self.hide_ips = v;
                if v {
                    self.rotate_ip_joke();
                }
                self.logs_dirty = true;
                if self.pane == Pane::Logs {
                    self.sync_logs_editor();
                }
                self.persist_visual_only();
            }
            Message::ToggleSidebar => {
                self.sidebar_collapsed = !self.sidebar_collapsed;
                self.sidebar_anim_at = Some(Instant::now());
                self.persist_visual_only();
            }
            Message::ToggleNodeCard => {
                self.node_card_hidden = !self.node_card_hidden;
                self.persist_visual_only();
            }
            Message::SidebarAnimTick => {
                let target = if self.sidebar_collapsed { 0.0 } else { 1.0 };
                let now = Instant::now();
                let dt = self
                    .sidebar_anim_at
                    .map(|prev| now.duration_since(prev).as_secs_f32().clamp(0.0, 0.05))
                    .unwrap_or(0.016);
                let step = 1.0 - (-dt * 16.0).exp();
                self.sidebar_anim += (target - self.sidebar_anim) * step;
                if (self.sidebar_anim - target).abs() < 0.008 {
                    self.sidebar_anim = target;
                    self.sidebar_anim_at = None;
                } else {
                    self.sidebar_anim_at = Some(now);
                }
            }

            Message::PingYellowChanged(v) => self.ping_yellow_input = v,
            Message::PingYellowSubmit => {
                if let Ok(ms) = self.ping_yellow_input.trim().parse::<u32>()
                    && ms > 0
                {
                    self.ping_yellow_ms = ms;
                    self.ping_yellow_input = ms.to_string();
                    if self.ping_red_ms < ms {
                        self.ping_red_ms = ms;
                        self.ping_red_input = ms.to_string();
                    }
                    self.persist_visual_only();
                } else {
                    self.ping_yellow_input = self.ping_yellow_ms.to_string();
                }
            }
            Message::PingRedChanged(v) => self.ping_red_input = v,
            Message::PingRedSubmit => {
                if let Ok(ms) = self.ping_red_input.trim().parse::<u32>()
                    && ms > 0
                {
                    self.ping_red_ms = ms.max(self.ping_yellow_ms);
                    self.ping_red_input = self.ping_red_ms.to_string();
                    self.persist_visual_only();
                } else {
                    self.ping_red_input = self.ping_red_ms.to_string();
                }
            }
            Message::HttpPortChanged(v) => self.http_port_input = v,
            Message::HttpPortSubmit => {
                if let Ok(p) = self.http_port_input.trim().parse::<u16>()
                    && p >= 1024
                {
                    if p == self.socks_port {
                        self.http_port_input = self.http_port.to_string();
                        self.notify("HTTP порт не может совпадать с SOCKS");
                    } else {
                        self.http_port = p;
                        self.http_port_input = p.to_string();
                        self.persist_and_reload(true);
                    }
                } else {
                    self.http_port_input = self.http_port.to_string();
                    self.notify("Порт должен быть в диапазоне 1024–65535");
                }
            }
            Message::SocksPortChanged(v) => self.socks_port_input = v,
            Message::SocksPortSubmit => {
                if let Ok(p) = self.socks_port_input.trim().parse::<u16>()
                    && p >= 1024
                {
                    if p == self.http_port {
                        self.socks_port_input = self.socks_port.to_string();
                        self.notify("SOCKS порт не может совпадать с HTTP");
                    } else {
                        self.socks_port = p;
                        self.socks_port_input = p.to_string();
                        self.persist_and_reload(true);
                    }
                } else {
                    self.socks_port_input = self.socks_port.to_string();
                    self.notify("Порт должен быть в диапазоне 1024–65535");
                }
            }
            Message::DnsChanged(v) => {
                self.dns_servers = v;
                self.dns_dirty = true;
            }
            Message::DnsSubmit => {
                if self.dns_dirty {
                    self.dns_dirty = false;
                    self.persist_and_reload(true);
                }
            }
            Message::TunMtuChanged(v) => self.tun_mtu_input = v,
            Message::TunMtuSubmit => {
                if let Ok(m) = self.tun_mtu_input.trim().parse::<u16>() {
                    let clamped = m.clamp(1280, 9000);
                    self.tun_mtu = clamped;
                    self.tun_mtu_input = clamped.to_string();
                    self.persist_and_reload(true);
                } else {
                    self.tun_mtu_input = self.tun_mtu.to_string();
                }
            }
            Message::TunNameChanged(v) => {
                self.tun_name = v;
                self.tun_name_dirty = true;
            }
            Message::TunNameSubmit => {
                if self.tun_name_dirty {
                    self.tun_name_dirty = false;
                    if let Some(valid) = xray::validate_tun_name(&self.tun_name) {
                        self.tun_name = valid;
                        self.persist_and_reload(true);
                    } else {
                        self.tun_name = "animeshield0".into();
                        self.notify("Имя TUN: только латиница/цифры/-/_ (до 15 символов)");
                        self.persist_and_reload(true);
                    }
                }
            }
            Message::MuxConcurrencyChanged(v) => {
                self.mux_concurrency = v.round().clamp(1.0, 64.0) as u16;
            }
            Message::MuxConcurrencyRelease => {
                self.persist_and_reload(true);
            }

            Message::PickXrayBinary => {
                return Task::perform(
                    spawn_blocking(|| {
                        rfd::FileDialog::new()
                            .set_title("Выбрать исполняемый файл xray")
                            .pick_file()
                    }),
                    |opt| Message::XrayPicked(opt.flatten()),
                );
            }
            Message::XrayPicked(Some(path)) => {
                self.xray_custom_path = Some(path.to_string_lossy().into_owned());
                self.persist_and_reload(false);
                self.notify("Путь к xray обновлён");
            }
            Message::XrayPicked(None) => {}
            Message::ClearXrayBinary => {
                self.xray_custom_path = None;
                self.persist_and_reload(false);
                self.notify("Используется встроенный xray");
            }

            Message::PanelAlphaChanged(v) => {
                self.panel_alpha_pct = v.clamp(15.0, 95.0);
            }
            Message::PanelAlphaRelease => {
                self.persist_visual_only();
            }
            Message::PanelBlurChanged(v) => {
                self.panel_blur_px = v.clamp(0.0, 40.0);
            }
            Message::PanelBlurRelease => {
                let blur_px = self.panel_blur_px;
                self.bg_gen = self.bg_gen.wrapping_add(1);
                let req_gen = self.bg_gen;
                self.persist_visual_only();
                if self.bg_blur_handle.is_some() {
                    return Task::perform(
                        spawn_image_work(move || {
                            let (tw, th, rgba) = storage::load_bg_thumb_rgba()?;
                            let blur_rgba = blur_rgba_buf(&rgba, tw, th, blur_px);
                            storage::save_bg_blur_cache(tw, th, blur_px, &blur_rgba);
                            Some((tw, th, blur_rgba))
                        }),
                        move |opt| Message::BlurUpdated(req_gen, opt.flatten()),
                    );
                }
            }
            Message::BlurUpdated(req_gen, Some((tw, th, blur_rgba))) => {
                if req_gen == self.bg_gen {
                    self.bg_blur_handle = Some(iced_image::Handle::from_rgba(tw, th, blur_rgba));
                }
            }
            Message::BlurUpdated(_, None) => {}
            Message::BgDimChanged(v) => {
                self.bg_dim_pct = v.clamp(0.0, 80.0);
            }
            Message::BgDimRelease => {
                self.persist_visual_only();
            }
            Message::ToggleFitMode => {
                self.fit_mode = match self.fit_mode {
                    BgFitMode::Cover => BgFitMode::Contain,
                    BgFitMode::Contain => BgFitMode::Cover,
                };
                self.persist_visual_only();
            }
            Message::CornerRadiusChanged(v) => {
                self.corner_radius = v.clamp(0.0, 24.0);
            }
            Message::CornerRadiusRelease => {
                self.persist_visual_only();
            }
            Message::SetOrbShape(shape) => {
                self.orb_shape = shape;
                self.persist_visual_only();
            }
            Message::OrbSizeChanged(v) => {
                self.orb_size = v.clamp(72.0, 180.0);
            }
            Message::OrbSizeRelease => {
                self.persist_visual_only();
            }
            Message::OrbOffsetXChanged(v) => {
                self.orb_offset_x = v.clamp(-1.0, 1.0);
            }
            Message::OrbOffsetYChanged(v) => {
                self.orb_offset_y = v.clamp(-1.0, 1.0);
            }
            Message::OrbOffsetRelease => {
                self.persist_visual_only();
            }
            Message::ResetOrbStyle => {
                self.orb_shape = OrbShape::Circle;
                self.orb_size = 100.0;
                self.orb_offset_x = 0.0;
                self.orb_offset_y = 0.0;
                self.persist_visual_only();
                self.notify("Кнопка подключения сброшена");
            }
            Message::ToggleOrbLock => {
                self.orb_locked = !self.orb_locked;
                self.orb_drag_start = None;
                self.persist_visual_only();
                self.notify(if self.orb_locked {
                    "Позиция кнопки закреплена"
                } else {
                    "Позиция кнопки разблокирована"
                });
            }
            Message::OrbPointerDown => {
                self.orb_drag_start = Some((None, self.orb_offset_x, self.orb_offset_y, false));
            }
            Message::OrbPointerMoved(pos) => {
                if self.orb_locked {
                    return Task::none();
                }
                if let Some((start_opt, sx, sy, ref mut moved)) = self.orb_drag_start {
                    let Some(start) = start_opt else {
                        // Anchor drag origin on the very first cursor sample after press
                        self.orb_drag_start = Some((Some(pos), sx, sy, false));
                        return Task::none();
                    };
                    let dx = pos.x - start.x;
                    let dy = pos.y - start.y;
                    if !*moved && (dx * dx + dy * dy) >= 36.0 {
                        *moved = true;
                    }
                    if *moved {
                        let sidebar_w = if self.sidebar_collapsed {
                            0.0
                        } else {
                            (self.window_size.width * 0.28)
                                .clamp(
                                    156.0 * self.monitor_scale.min(1.2),
                                    272.0 * self.monitor_scale,
                                )
                                .min(self.window_size.width * 0.42)
                                + 12.0
                        };
                        let (orb_w, orb_h, _) = self
                            .orb_shape
                            .dimensions((self.orb_size * self.monitor_scale).round());
                        let content_w = (self.window_size.width - sidebar_w - 56.0).max(orb_w + 1.0);
                        let content_h = (self.window_size.height - 292.0).max(orb_h + 44.0);
                        let block_w = orb_w.max(180.0);
                        let block_h = orb_h + 38.0;
                        let avail_w = (content_w - block_w).max(1.0);
                        let avail_h = (content_h - block_h).max(1.0);
                        self.orb_offset_x = (sx + (2.0 * dx) / avail_w).clamp(-1.0, 1.0);
                        self.orb_offset_y = (sy + (2.0 * dy) / avail_h).clamp(-1.0, 1.0);
                    }
                }
            }
            Message::OrbPointerUp => {
                let Some((_, _, _, moved)) = self.orb_drag_start.take() else {
                    return Task::none();
                };
                if moved {
                    self.persist_visual_only();
                } else {
                    return self.update(Message::ToggleConnect);
                }
            }
            Message::SelectPendingScale(v) => {
                self.pending_ui_scale_pct = v.clamp(75, 150);
            }
            Message::ApplyUiScale => {
                let new_pct = self.pending_ui_scale_pct as f32;
                let old_scale = (self.ui_scale_pct / 100.0).clamp(0.75, 1.50);
                let new_scale = (new_pct / 100.0).clamp(0.75, 1.50);
                if (new_scale - old_scale).abs() > f32::EPSILON {
                    let ratio = old_scale / new_scale;
                    self.window_size = Size::new(
                        self.window_size.width * ratio,
                        self.window_size.height * ratio,
                    );
                }
                self.ui_scale_pct = new_pct;
                self.persist_visual_only();
                self.notify(format!("Масштаб: {}%", self.pending_ui_scale_pct));
            }
            Message::SelectSettingsTab(tab) => {
                self.settings_tab = tab;
                if tab == SettingsTab::Themes && self.theme_thumbs.is_empty() {
                    return Task::perform(
                        spawn_image_work(|| {
                            themes::THEMES
                                .iter()
                                .map(|t| {
                                    let img = image::load_from_memory(t.thumb_bytes).ok();
                                    xray::release_rodata_pages(t.thumb_bytes);
                                    let rgba = img?.to_rgba8();
                                    let (w, h) = rgba.dimensions();
                                    Some(iced_image::Handle::from_rgba(w, h, rgba.into_raw()))
                                })
                                .collect()
                        }),
                        Message::ThemeThumbsLoaded,
                    );
                }
            }
            Message::ThemeThumbsLoaded(Some(thumbs)) => {
                self.theme_thumbs = thumbs;
            }
            Message::ThemeThumbsLoaded(None) => {}
            Message::ApplyTheme(theme_id) => {
                let Some(preset) = themes::find_theme(theme_id) else {
                    return Task::none();
                };
                self.bg_gen = self.bg_gen.wrapping_add(1);
                let req_gen = self.bg_gen;
                let blur = self.panel_blur_px;
                let max_dim = bg_max_dim(self.window_size, self.monitor_scale);
                let name = preset.name.to_string();
                let bytes = preset.bytes;
                return Task::perform(
                    spawn_image_work(move || {
                        let _ = storage::save_background_bytes(bytes);
                        let cache = decode_to_bg_cache(bytes, blur, max_dim);
                        xray::release_rodata_pages(bytes);
                        let cache = cache?;
                        storage::save_bg_cache(&cache);
                        storage::save_bg_blur_cache(
                            cache.thumb_w,
                            cache.thumb_h,
                            cache.blur_px,
                            &cache.blur_rgba,
                        );
                        Ok(Some((name, cache)))
                    }),
                    move |res| {
                        Message::BgDecoded(
                            req_gen,
                            res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                        )
                    },
                );
            }
            Message::PickBackground => {
                return Task::perform(
                    spawn_blocking(|| {
                        rfd::FileDialog::new()
                            .set_title("Выбрать фоновое изображение")
                            .add_filter(
                                "Изображения",
                                &[
                                    "png", "jpg", "jpeg", "webp", "jfif", "PNG", "JPG", "JPEG",
                                    "WEBP", "JFIF",
                                ],
                            )
                            .add_filter("Все файлы", &["*"])
                            .pick_file()
                    }),
                    |path| Message::BackgroundFilePicked(path.flatten()),
                );
            }
            Message::BackgroundFilePicked(None) => {}
            Message::BackgroundFilePicked(Some(path)) => {
                self.bg_gen = self.bg_gen.wrapping_add(1);
                let req_gen = self.bg_gen;
                let blur = self.panel_blur_px;
                let max_dim = bg_max_dim(self.window_size, self.monitor_scale);
                return Task::perform(
                    spawn_image_work(move || {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("image")
                            .to_string();
                        let bytes =
                            std::fs::read(&path).map_err(|e| format!("Ошибка чтения: {e}"))?;
                        let _ = storage::save_background_bytes(&bytes);
                        let cache = decode_to_bg_cache(&bytes, blur, max_dim)?;
                        storage::save_bg_cache(&cache);
                        storage::save_bg_blur_cache(
                            cache.thumb_w,
                            cache.thumb_h,
                            cache.blur_px,
                            &cache.blur_rgba,
                        );
                        Ok(Some((name, cache)))
                    }),
                    move |res| {
                        Message::BgDecoded(
                            req_gen,
                            res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                        )
                    },
                );
            }
            Message::BgDecoded(req_gen, Ok(Some((name, cache)))) => {
                if req_gen != self.bg_gen {
                    return Task::none();
                }
                self.bg_handle =
                    Some(iced_image::Handle::from_rgba(cache.sharp_w, cache.sharp_h, cache.sharp_rgba));
                self.bg_blur_handle =
                    Some(iced_image::Handle::from_rgba(cache.thumb_w, cache.thumb_h, cache.blur_rgba));
                self.bg_img_size = Size::new(cache.sharp_w as f32, cache.sharp_h as f32);
                self.bg_name = Some(name);
                self.persist_visual_only();
                trim_heap();
                self.notify("Фон обновлён");
            }
            Message::BgDecoded(_, Ok(None)) => {}
            Message::BgDecoded(req_gen, Err(e)) => {
                if req_gen == self.bg_gen {
                    self.notify(e);
                }
            }
            Message::ResetBackground => {
                self.bg_gen = self.bg_gen.wrapping_add(1);
                self.bg_handle = None;
                self.bg_blur_handle = None;
                self.bg_img_size = Size::ZERO;
                self.bg_name = None;
                self.panel_alpha_pct = 62.0;
                self.panel_blur_px = 18.0;
                self.bg_dim_pct = 15.0;
                self.corner_radius = 12.0;
                self.fit_mode = BgFitMode::Cover;
                storage::clear_background_file();
                self.persist_visual_only();
                trim_heap();
                self.notify("Фон сброшен");
            }

            Message::OpenImportModal => {
                self.modal_mode = ModalMode::Import;
                self.modal_title = "Импорт ссылок или подписки".into();
                self.modal_content = text_editor::Content::new();
                self.modal_open = true;
            }
            Message::OpenJsonModal => {
                self.modal_mode = ModalMode::Json;
                self.modal_title = "Предпросмотр config.json".into();
                let preview = self.mask_sensitive(&self.build_live_config_json()).into_owned();
                self.modal_content = text_editor::Content::with_text(&preview);
                self.modal_open = true;
            }
            Message::CloseModal => self.modal_open = false,
            Message::ModalEditorAction(action) => {
                if self.modal_mode == ModalMode::Import || !action.is_edit() {
                    self.modal_content.perform(action);
                }
            }
            Message::SubmitImport => {
                let raw = self.modal_content.text();
                let val = raw.trim().to_string();
                if val.is_empty() {
                    return Task::none();
                }
                if xray::is_subscription_url(&val) {
                    if self.sub_loading {
                        return Task::none();
                    }
                    self.sub_loading = true;
                    self.sub_fetch_gen = self.sub_fetch_gen.wrapping_add(1);
                    let fetch_gen = self.sub_fetch_gen;
                    let prefix = format!("s-{}", self.next_rand());
                    let send_hwid = self.send_hwid;
                    return Task::perform(
                        spawn_blocking(move || xray::fetch_subscription(&val, &prefix, send_hwid)),
                        move |res| {
                            Message::SubscriptionFetched(
                                fetch_gen,
                                true,
                                res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                            )
                        },
                    );
                }
                let mut imported = 0usize;
                let mut first_id: Option<String> = None;
                for line in val.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let id = format!("c-{}", self.next_rand());
                    if let Ok(node) = xray::parse_share_link(line, id.clone()) {
                        self.nodes.insert(0, node);
                        if first_id.is_none() {
                            first_id = Some(id);
                        }
                        imported += 1;
                    }
                }
                if let Some(id) = first_id {
                    self.selected_id = id;
                    storage::save_custom_nodes(&self.nodes);
                    self.persist_and_reload(false);
                    self.notify(format!("Добавлено узлов: {imported}"));
                    self.modal_open = false;
                } else if let Ok(mut parsed) = xray::parse_subscription_payload(
                    &val,
                    "Custom",
                    &format!("c-{}", self.next_rand()),
                ) && let Some(first_node) = parsed.first()
                {
                    let count = parsed.len();
                    let first = first_node.id.clone();
                    parsed.reverse();
                    for n in parsed {
                        self.nodes.insert(0, n);
                    }
                    self.selected_id = first;
                    storage::save_custom_nodes(&self.nodes);
                    self.persist_and_reload(false);
                    self.notify(format!("Добавлено узлов: {count}"));
                    self.modal_open = false;
                } else {
                    self.notify("Не удалось распознать ссылку");
                }
            }
            Message::RefreshSubscription => {
                if let Some(url) = self
                    .sub_url
                    .clone()
                    .or_else(|| self.subscriptions.first().map(|s| s.url.clone()))
                    && !self.sub_loading
                {
                    self.sub_loading = true;
                    self.sub_fetch_gen = self.sub_fetch_gen.wrapping_add(1);
                    let fetch_gen = self.sub_fetch_gen;
                    let prefix = format!("s-{}", self.next_rand());
                    let send_hwid = self.send_hwid;
                    return Task::perform(
                        spawn_blocking(move || xray::fetch_subscription(&url, &prefix, send_hwid)),
                        move |res| {
                            Message::SubscriptionFetched(
                                fetch_gen,
                                false,
                                res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                            )
                        },
                    );
                }
            }
            Message::RefreshSingleSubscription(sub_id) => {
                if let Some(sub) = self.subscriptions.iter().find(|s| s.id == sub_id)
                    && !self.sub_loading
                {
                    let url = sub.url.clone();
                    self.sub_loading = true;
                    self.sub_fetch_gen = self.sub_fetch_gen.wrapping_add(1);
                    let fetch_gen = self.sub_fetch_gen;
                    let prefix = format!("s-{}", self.next_rand());
                    let send_hwid = self.send_hwid;
                    return Task::perform(
                        spawn_blocking(move || xray::fetch_subscription(&url, &prefix, send_hwid)),
                        move |res| {
                            Message::SubscriptionFetched(
                                fetch_gen,
                                false,
                                res.unwrap_or_else(|| Err("Фоновый поток прерван".into())),
                            )
                        },
                    );
                }
            }
            Message::DeleteSubscription(sub_id) => {
                let Some(pos) = self.subscriptions.iter().position(|s| s.id == sub_id) else {
                    return Task::none();
                };
                self.sub_fetch_gen = self.sub_fetch_gen.wrapping_add(1);
                self.sub_loading = false;
                let removed = self.subscriptions.remove(pos);
                self.nodes.retain(|n| n.group != removed.name);
                self.hidden_node_ids
                    .retain(|id| self.nodes.iter().any(|n| &n.id == id));
                if self.selected_group.as_deref() == Some(removed.name.as_str()) {
                    self.selected_group = None;
                }
                if !self.nodes.iter().any(|n| n.id == self.selected_id) {
                    self.selected_id = self
                        .nodes
                        .first()
                        .map(|n| n.id.clone())
                        .unwrap_or_default();
                }
                if self.sub_url.as_deref() == Some(removed.url.as_str()) {
                    if let Some(first) = self.subscriptions.first() {
                        self.sub_url = Some(first.url.clone());
                        self.sub_name = Some(first.name.clone());
                        self.used_gb = first.used_gb;
                        self.remaining_gb = first.remaining_gb;
                        self.total_gb = first.total_gb;
                    } else {
                        self.sub_url = None;
                        self.sub_name = None;
                        self.used_gb = None;
                        self.remaining_gb = None;
                        self.total_gb = None;
                    }
                }
                storage::save_subscriptions(&self.subscriptions);
                storage::save_custom_nodes(&self.nodes);
                self.persist_and_reload(true);
                self.notify(format!("Подписка удалена: {}", removed.name));
            }
            Message::SubscriptionFetched(fetch_gen, is_import, Ok(res)) => {
                if fetch_gen != self.sub_fetch_gen {
                    return Task::none();
                }
                self.sub_loading = false;
                let count = res.nodes.len();
                let prev_name = self
                    .subscriptions
                    .iter()
                    .find(|s| s.url == res.sub_url)
                    .map(|s| s.name.clone());
                let mut new_nodes: Vec<Node> = self
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.group != res.sub_name
                            && prev_name.as_deref().is_none_or(|p| n.group != p)
                    })
                    .cloned()
                    .collect();
                new_nodes.extend(res.nodes);
                self.hidden_node_ids
                    .retain(|id| new_nodes.iter().any(|n| &n.id == id));
                self.nodes = new_nodes;
                if let Some(first) = self
                    .nodes
                    .iter()
                    .find(|n| n.group == res.sub_name)
                    .or_else(|| self.nodes.first())
                {
                    if is_import || !self.nodes.iter().any(|n| n.id == self.selected_id) {
                        self.selected_id = first.id.clone();
                    }
                } else {
                    self.selected_id.clear();
                }
                let (used_gb, remaining_gb, total_gb) = match res.traffic {
                    Some(t) => (Some(t.used_gb), t.remaining_gb, t.total_gb),
                    None => (None, None, None),
                };
                if let Some(existing) = self
                    .subscriptions
                    .iter_mut()
                    .find(|s| s.url == res.sub_url)
                {
                    existing.name = res.sub_name.clone();
                    if used_gb.is_some() {
                        existing.used_gb = used_gb;
                        existing.remaining_gb = remaining_gb;
                        existing.total_gb = total_gb;
                    }
                } else {
                    let new_id = format!("sub-{}", self.next_rand());
                    self.subscriptions.push(SubscriptionEntry {
                        id: new_id,
                        name: res.sub_name.clone(),
                        url: res.sub_url.clone(),
                        used_gb,
                        remaining_gb,
                        total_gb,
                    });
                }
                let is_active = is_import
                    || self.sub_url.is_none()
                    || self.sub_url.as_deref() == Some(res.sub_url.as_str());
                if is_active {
                    self.selected_group = Some(res.sub_name.clone());
                    self.sub_url = Some(res.sub_url);
                    self.sub_name = Some(res.sub_name);
                    if used_gb.is_some() {
                        self.used_gb = used_gb;
                        self.remaining_gb = remaining_gb;
                        self.total_gb = total_gb;
                    }
                }
                storage::save_subscriptions(&self.subscriptions);
                storage::save_custom_nodes(&self.nodes);
                self.persist_and_reload(true);
                if self.modal_mode == ModalMode::Import {
                    self.modal_open = false;
                }
                self.notify(format!("Подписка обновлена: {count} узлов"));
            }
            Message::SubscriptionFetched(fetch_gen, _, Err(e)) => {
                if fetch_gen != self.sub_fetch_gen {
                    return Task::none();
                }
                self.sub_loading = false;
                self.notify(format!("Ошибка подписки: {e}"));
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, Message> {
        let win_r = if self.is_maximized {
            0.0
        } else {
            self.corner_radius
        };
        let panel_alpha = (self.panel_alpha_pct / 100.0).clamp(0.15, 0.95);
        let dim_alpha = (self.bg_dim_pct / 100.0).clamp(0.0, 0.80);

        let active_pane = container(match self.pane {
            Pane::Tunnel => self.view_tunnel_pane(panel_alpha),
            Pane::Routing => self.view_routing_pane(panel_alpha),
            Pane::Logs => self.view_logs_pane(panel_alpha),
            Pane::Settings => self.view_settings_pane(panel_alpha),
        })
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(Padding::from([12, 16]));

        let body_row: Element<'_, Message> = if self.sidebar_anim <= 0.01 {
            row![active_pane]
                .padding(Padding::from([8, 12]).bottom(12))
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            let gap = (12.0 * self.sidebar_anim).round();
            row![self.view_sidebar(panel_alpha), active_pane]
                .spacing(gap)
                .padding(Padding::from([8, 12]).bottom(12))
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        };

        let main_ui = column![
            container(self.view_titlebar(panel_alpha))
                .padding(Padding::from([8, 12]).bottom(0)),
            body_row,
        ]
        .width(Length::Fill)
        .height(Length::Fill);

        let mut layers: Vec<Element<'_, Message>> = Vec::with_capacity(5);

        if let Some(handle) = self.bg_handle.as_ref().or(self.bg_blur_handle.as_ref()) {
            let content_fit = match self.fit_mode {
                BgFitMode::Cover => ContentFit::Cover,
                BgFitMode::Contain => ContentFit::Contain,
            };
            layers.push(
                iced_image(handle.clone())
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .content_fit(content_fit)
                    .into(),
            );
            layers.push(
                container(Space::new())
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(theme::dim_overlay_style(dim_alpha, win_r))
                    .into(),
            );
        }

        layers.push(main_ui.into());

        if self.modal_open {
            layers.push(self.view_modal(panel_alpha));
        }
        if self.rule_modal_open {
            layers.push(self.view_rule_modal(panel_alpha));
        }
        if let Some(toast) = &self.toast_text {
            layers.push(
                container(
                    container(text(toast).size(self.fs_body()).color(FG))
                        .padding(Padding::from([8, 14]))
                        .style(theme::toast_style),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Bottom)
                .padding(Padding::from(16))
                .into(),
            );
        }

        // Bottom-right resize grip for frameless window
        layers.push(
            container(
                mouse_area(Space::new().width(14).height(14)).on_press(Message::WindowResizeDrag),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Horizontal::Right)
            .align_y(Vertical::Bottom)
            .into(),
        );

        container(stack(layers))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::window_shell_style(win_r))
            .into()
    }

    fn view_titlebar(&self, _alpha: f32) -> Element<'_, Message> {
        let tabs = [
            (Pane::Tunnel, i18n::tr("nav.tunnel")),
            (Pane::Routing, i18n::tr("nav.routing")),
            (Pane::Logs, i18n::tr("nav.logs")),
            (Pane::Settings, i18n::tr("nav.settings")),
        ];
        let nav: Row<'_, Message> = tabs.into_iter().fold(row![].spacing(4), |r, (p, label)| {
            r.push(
                button(text(label).font(BOLD).size(self.fs_body()))
                    .padding(Padding::from([5, 11]))
                    .style(theme::nav_btn_style(self.pane == p, 7.0))
                    .on_press(Message::SelectPane(p)),
            )
        });

        let drag_handle = || {
            mouse_area(
                container(Space::new().width(Length::Fill).height(Length::Fixed(28.0)))
                    .width(Length::Fill),
            )
            .on_press(Message::WindowDrag)
            .on_double_click(Message::WindowToggleMaximize)
        };

        let bar = row![
            button(icons::icon(
                IconKind::Sidebar {
                    collapsed: self.sidebar_collapsed,
                },
                16.0,
                if self.sidebar_collapsed { BLUE } else { FG_DIM },
            ))
            .padding(Padding::from([5, 6]))
            .style(theme::nav_btn_style(false, 6.0))
            .on_press(Message::ToggleSidebar),
            mouse_area(
                row![
                    icons::icon(IconKind::Shield, 16.0, BLUE),
                    text("AnimeShield").font(BOLD).size(self.fs_section()).color(FG),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
            )
            .on_press(Message::WindowDrag)
            .on_double_click(Message::WindowToggleMaximize),
            drag_handle(),
            nav,
            drag_handle(),
            button(icons::icon(IconKind::Code, 14.0, FG_DIM))
                .padding(Padding::from([5, 7]))
                .style(theme::subtle_btn_style(false, 6.0))
                .on_press(Message::OpenJsonModal),
            button(icons::icon(IconKind::Minimize, 13.0, FG_DIM))
                .padding(Padding::from([5, 7]))
                .style(theme::nav_btn_style(false, 6.0))
                .on_press(Message::WindowMinimize),
            button(icons::icon(IconKind::Maximize, 12.0, FG_DIM))
                .padding(Padding::from([5, 7]))
                .style(theme::nav_btn_style(false, 6.0))
                .on_press(Message::WindowToggleMaximize),
            button(icons::icon(IconKind::Close, 13.0, FG_DIM))
                .padding(Padding::from([5, 7]))
                .style(theme::danger_icon_btn_style(6.0))
                .on_press(Message::WindowClose),
        ]
        .spacing(6)
        .padding(Padding::from([8, 12]))
        .align_y(Alignment::Center);

        GlassPanel::new(
            container(bar).width(Length::Fill),
            self.glass_ctx(),
            self.corner_radius.min(12.0),
            false,
        )
        .width(Length::Fill)
        .into()
    }

    fn view_sidebar(&self, alpha: f32) -> Element<'_, Message> {
        let mut groups: Vec<String> = Vec::new();
        for n in &self.nodes {
            if !groups.iter().any(|g| g == &n.group) {
                groups.push(n.group.clone());
            }
        }
        let active_group = self
            .selected_group
            .as_deref()
            .filter(|g| groups.iter().any(|x| x == g));

        let hidden_set: std::collections::HashSet<&str> =
            self.hidden_node_ids.iter().map(String::as_str).collect();
        let hidden_count = self
            .nodes
            .iter()
            .filter(|n| hidden_set.contains(n.id.as_str()))
            .count();

        let mut grouped: Vec<(&str, Vec<&Node>)> = Vec::new();
        for n in &self.nodes {
            let is_hidden = hidden_set.contains(n.id.as_str());
            if is_hidden && !self.show_hidden_nodes {
                continue;
            }
            if let Some(g) = active_group
                && n.group != g
            {
                continue;
            }
            if let Some((_, list)) = grouped.iter_mut().find(|(g, _)| *g == n.group.as_str()) {
                list.push(n);
            } else {
                grouped.push((n.group.as_str(), vec![n]));
            }
        }

        let mut list_col: Column<'_, Message> = column![].spacing(3);
        if grouped.is_empty() {
            let empty_msg = if self.nodes.is_empty() {
                i18n::tr("sidebar.empty_nodes")
            } else {
                i18n::tr("sidebar.no_nodes_found")
            };
            list_col = list_col.push(
                container(
                    text(empty_msg)
                        .size(self.fs_body())
                        .color(COMMENT)
                        .align_x(Horizontal::Center),
                )
                .padding(Padding::from([20, 8]))
                .width(Length::Fill)
                .align_x(Horizontal::Center),
            );
        } else {
            for (group, nodes) in grouped {
                list_col = list_col.push(
                    container(text(group.to_uppercase()).font(MONO_BOLD).size(self.fs_meta()).color(FG_MUTED))
                        .padding(Padding::from([8, 6]).bottom(2)),
                );
                for n in nodes {
                    let is_sel = n.id == self.selected_id;
                    let is_hidden = hidden_set.contains(n.id.as_str());
                    let ping_text = if n.ping == xray::PING_UNREACHABLE {
                        "н/д".to_string()
                    } else if n.ping == 0 {
                        "—".to_string()
                    } else {
                        format!("{} ms", n.ping)
                    };
                    let ping_col = if n.ping == xray::PING_UNREACHABLE {
                        COMMENT
                    } else if n.ping == 0 {
                        FG_MUTED
                    } else if n.ping >= self.ping_red_ms {
                        RED
                    } else if n.ping >= self.ping_yellow_ms {
                        YELLOW
                    } else {
                        GREEN
                    };

                    let is_hovered = self.hovered_node_id.as_deref() == Some(n.id.as_str());
                    let name_text = self.display_node_name(&n.name);
                    let node_btn = mouse_area(
                        button(
                            row![
                                icons::flag(&n.flag, 18.0, 12.0),
                                container(
                                    column![
                                        MarqueeText::new(
                                            name_text,
                                            self.fs_body(),
                                            if is_hidden { COMMENT } else if is_sel { FG } else { FG_DIM },
                                            self.marquee_phase,
                                        )
                                        .active(is_hovered),
                                        MarqueeText::new(
                                            n.proto.clone(),
                                            self.fs_meta(),
                                            FG_MUTED,
                                            self.marquee_phase,
                                        )
                                        .font(MONO)
                                        .active(is_hovered),
                                    ]
                                    .spacing(1),
                                )
                                .width(Length::Fill)
                                .clip(true),
                                text(ping_text).font(MONO).size(self.fs_meta()).color(ping_col),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                        )
                        .width(Length::Fill)
                        .padding(Padding::from([7, 8]))
                        .style(theme::node_row_style(is_sel, 8.0))
                        .on_press(Message::SelectNode(n.id.clone())),
                    )
                    .on_enter(Message::NodeHoverEnter(n.id.clone()))
                    .on_exit(Message::NodeHoverExit(n.id.clone()));

                    let eye_btn = button(icons::icon(
                        IconKind::Eye { crossed: is_hidden },
                        13.0,
                        if is_hidden { YELLOW } else { COMMENT },
                    ))
                    .padding(Padding::from([6, 4]))
                    .style(theme::nav_btn_style(false, 5.0))
                    .on_press(Message::ToggleHideNode(n.id.clone()));

                    list_col = list_col.push(
                        row![node_btn, eye_btn]
                            .spacing(2)
                            .align_y(Alignment::Center),
                    );
                }
            }
        }

        let mut group_options: Vec<String> = Vec::with_capacity(groups.len() + 1);
        group_options.push(ALL_GROUPS_LABEL.to_string());
        group_options.extend(groups.iter().cloned());
        let selected_label = active_group
            .map(str::to_string)
            .unwrap_or_else(|| ALL_GROUPS_LABEL.to_string());

        let mut controls = row![
            pick_list(group_options, Some(selected_label), Message::SelectGroup)
                .padding(Padding::from([5, 8]))
                .text_size(self.fs_meta())
                .width(Length::Fill)
                .style(theme::tn_pick_list_style)
                .menu_style(theme::tn_menu_style),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        if let Some(g) = active_group {
            controls = controls.push(
                button(icons::icon(IconKind::Close, 13.0, RED))
                    .padding(Padding::from([5, 4]))
                    .style(theme::nav_btn_style(false, 6.0))
                    .on_press(Message::DeleteGroup(g.to_string())),
            );
        }

        controls = controls
            .push(
                button(icons::icon(
                    IconKind::Eye {
                        crossed: !self.show_hidden_nodes,
                    },
                    15.0,
                    if self.show_hidden_nodes && hidden_count > 0 {
                        BLUE
                    } else {
                        FG_DIM
                    },
                ))
                .padding(Padding::from([5, 4]))
                .style(theme::nav_btn_style(false, 6.0))
                .on_press(Message::ToggleShowHidden),
            )
            .push(
                button(icons::icon(IconKind::Ping, 15.0, FG_DIM))
                    .padding(Padding::from([5, 4]))
                    .style(theme::nav_btn_style(false, 6.0))
                    .on_press(Message::PingAll),
            )
            .push(
                button(icons::icon(IconKind::Plus, 15.0, BLUE))
                    .padding(Padding::from([5, 4]))
                    .style(theme::nav_btn_style(false, 6.0))
                    .on_press(Message::OpenImportModal),
            );

        let mut col = column![
            controls,
            scrollable(list_col)
                .direction(scrollable::Direction::Vertical(thin_scrollbar()))
                .style(theme::tn_scrollable_style)
                .width(Length::Fill)
                .height(Length::Fill),
        ]
        .spacing(8);

        if let Some(sub_name) = &self.sub_name {
            let traffic_text = match (self.used_gb, self.total_gb) {
                (Some(u), Some(t)) if t > 0.0 => format!("{u:.1} / {t:.1} GB"),
                (Some(u), _) => format!("{u:.1} GB / ∞"),
                _ => i18n::tr("sidebar.subscription").to_string(),
            };
            let foot = row![
                column![
                    text(sub_name.as_str()).size(self.fs_meta()).color(FG_DIM),
                    text(traffic_text).font(MONO).size(self.fs_meta()).color(CYAN),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(icons::icon(
                    IconKind::Refresh,
                    13.0,
                    if self.sub_loading { BLUE } else { FG_DIM },
                ))
                .padding(Padding::from([5, 6]))
                .style(theme::subtle_btn_style(false, 6.0))
                .on_press(Message::RefreshSubscription),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            col = col.push(
                container(foot)
                    .padding(Padding::from([8, 10]))
                    .width(Length::Fill)
                    .style(theme::glass_card_style(alpha, 8.0)),
            );
        }

        let sidebar_w = (self.window_size.width * 0.28)
            .clamp(
                156.0 * self.monitor_scale.min(1.2),
                272.0 * self.monitor_scale,
            )
            .min(self.window_size.width * 0.42);
        GlassPanel::new(
            container(col).padding(10).width(Length::Fill).height(Length::Fill),
            self.glass_ctx(),
            self.corner_radius.min(12.0),
            false,
        )
        .width(Length::Fixed(
            (sidebar_w * self.sidebar_anim).max(1.0),
        ))
        .height(Length::Fill)
        .into()
    }

    fn view_tunnel_pane(&self, alpha: f32) -> Element<'_, Message> {
        let (orb_col, status_label, is_active) = match self.conn_state {
            ConnectionState::Idle => (BLUE, i18n::tr("tunnel.status_idle"), false),
            ConnectionState::Connecting => (YELLOW, i18n::tr("tunnel.status_connecting"), true),
            ConnectionState::Connected => (GREEN, i18n::tr("tunnel.status_connected"), true),
        };
        let h = self.session_secs / 3600;
        let m = (self.session_secs % 3600) / 60;
        let s = self.session_secs % 60;
        let timer = format!("{h:02}:{m:02}:{s:02}");

        let (orb_w, orb_h, orb_r) = self
            .orb_shape
            .dimensions((self.orb_size * self.monitor_scale).round());
        let power_icon_sz = (orb_h * 0.26).clamp(18.0, 34.0).round();
        let orb_label = match self.conn_state {
            ConnectionState::Idle => i18n::tr("tunnel.connect"),
            ConnectionState::Connecting => i18n::tr("tunnel.connecting"),
            ConnectionState::Connected => i18n::tr("tunnel.disconnect"),
        };
        let orb_inner: Element<'_, Message> = if self.orb_shape.is_wide() {
            row![
                icons::icon(IconKind::Power, power_icon_sz, orb_col),
                text(orb_label).font(BOLD).size(self.fs_body()).color(orb_col),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .into()
        } else {
            column![
                icons::icon(IconKind::Power, power_icon_sz, orb_col),
                text(orb_label).size(self.fs_body()).color(orb_col),
            ]
            .spacing(3)
            .align_x(Alignment::Center)
            .into()
        };
        let orb_btn = GlassPanel::new(
            button(
                container(orb_inner)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .align_x(Horizontal::Center)
                    .align_y(Vertical::Center),
            )
            .width(Length::Fixed(orb_w))
            .height(Length::Fixed(orb_h))
            .style(theme::orb_btn_style(orb_col, is_active, orb_r)),
            self.glass_ctx(),
            orb_r,
            false,
        )
        .glow(theme::with_alpha(orb_col, if is_active { 0.38 } else { 0.18 }))
        .width(Length::Fixed(orb_w))
        .height(Length::Fixed(orb_h));
        let orb = mouse_area(orb_btn)
            .on_press(Message::OrbPointerDown)
            .interaction(if self.orb_drag_start.is_some() {
                iced::mouse::Interaction::Grabbing
            } else {
                iced::mouse::Interaction::Pointer
            });

        let badge = container(text(status_label).font(MONO).size(self.fs_meta()).color(orb_col))
            .padding(Padding::from([4, 10]))
            .style(theme::chip_style(orb_col, 999.0));

        let node_card: Element<'_, Message> = if let Some(n) = self.current_node() {
            let ping = if n.ping == xray::PING_UNREACHABLE {
                "н/д".to_string()
            } else if n.ping == 0 {
                "—".to_string()
            } else {
                format!("{} ms", n.ping)
            };
            GlassPanel::new(
                container(
                    column![
                        row![
                            icons::flag(&n.flag, 20.0, 14.0),
                            text(self.display_node_name(&n.name)).size(self.fs_modal_title()).color(FG),
                            Space::new().width(Length::Fill),
                            text(ping).font(MONO).size(self.fs_body()).color(CYAN),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                        container(
                            row![
                                chip(
                                    if self.hide_ips {
                                        self.current_ip_joke().to_string()
                                    } else {
                                        format!("{}:{}", n.host, n.port)
                                    },
                                    FG_DIM,
                                    self.fs_meta(),
                                ),
                                chip(n.proto.clone(), PURPLE, self.fs_meta()),
                            chip(
                                format!(
                                    "SNI: {}",
                                    if self.hide_ips {
                                        self.current_sni_joke()
                                    } else {
                                        &n.sni
                                    }
                                ),
                                FG_DIM,
                                self.fs_meta(),
                            ),
                        ]
                        .spacing(6),
                        )
                        .width(Length::Fill)
                        .clip(true),
                    ]
                    .spacing(10),
                )
                .padding(14)
                .width(Length::Fill),
                self.glass_ctx(),
                10.0,
                true,
            )
            .into()
        } else {
            container(text(i18n::tr("tunnel.select_node")).size(self.fs_section()).color(FG_MUTED))
                .padding(14)
                .width(Length::Fill)
                .style(theme::glass_card_style(alpha, 10.0))
                .into()
        };

        let modes = row![
            tip(
                self.show_tooltips,
                mode_btn_s(self.fs_body(), TunnelMode::Tun.label(), self.tunnel_mode == TunnelMode::Tun, Message::SetTunnelMode(TunnelMode::Tun)),
                i18n::tr("tip.tun"),
                self.fs_meta(),
            ),
            tip(
                self.show_tooltips,
                mode_btn_s(self.fs_body(), TunnelMode::SystemProxy.label(), self.tunnel_mode == TunnelMode::SystemProxy, Message::SetTunnelMode(TunnelMode::SystemProxy)),
                i18n::tr("tip.system_proxy"),
                self.fs_meta(),
            ),
            tip(
                self.show_tooltips,
                mode_btn_s(self.fs_body(), TunnelMode::Manual.label(), self.tunnel_mode == TunnelMode::Manual, Message::SetTunnelMode(TunnelMode::Manual)),
                i18n::tr("tip.manual"),
                self.fs_meta(),
            ),
        ]
        .spacing(8);

        let has_adblock_rule = self.rules.iter().any(|r| {
            r.enabled
                && (r.domains.contains("category-ads-all")
                    || r.match_expr.contains("category-ads-all"))
        });
        let supports_mux = self.current_node().is_some_and(Node::supports_mux);

        let mut toggles = row![
            tip(
                self.show_tooltips,
                toggler(self.opt_sniffing)
                    .label("Sniffing")
                    .on_toggle(|_| Message::ToggleSniffing)
                    .style(theme::tn_toggler_style),
                i18n::tr("tip.sniffing"),
                self.fs_meta(),
            ),
        ]
        .spacing(16)
        .align_y(Alignment::Center);

        if has_adblock_rule {
            toggles = toggles.push(tip(
                self.show_tooltips,
                toggler(self.opt_adblock)
                    .label("AdBlock")
                    .on_toggle(|_| Message::ToggleAdblock)
                    .style(theme::tn_toggler_style),
                i18n::tr("tip.adblock"),
                self.fs_meta(),
            ));
        }
        if supports_mux {
            toggles = toggles.push(tip(
                self.show_tooltips,
                toggler(self.opt_mux)
                    .label("Mux")
                    .on_toggle(|_| Message::ToggleMux)
                    .style(theme::tn_toggler_style),
                i18n::tr("tip.mux"),
                self.fs_meta(),
            ));
        }
        toggles = toggles.push(tip(
            self.show_tooltips,
            button(icons::icon(
                IconKind::Eye {
                    crossed: self.node_card_hidden,
                },
                15.0,
                if self.node_card_hidden { BLUE } else { FG_DIM },
            ))
            .padding(Padding::from([4, 6]))
            .style(theme::nav_btn_style(false, 6.0))
            .on_press(Message::ToggleNodeCard),
            i18n::tr("tip.node_card_eye"),
            self.fs_meta(),
        ));

        let sidebar_w = self.sidebar_width();
        let content_w = self.window_size.width - sidebar_w - 68.0;

        let orb_block = column![
            orb,
            row![badge, chip(timer, FG_DIM, self.fs_meta())]
                .spacing(10)
                .align_y(Alignment::Center),
        ]
        .spacing(10)
        .align_x(Alignment::Center);

        let left_w = ((1.0 + self.orb_offset_x) * 100.0).round().clamp(0.0, 200.0) as u16;
        let right_w = ((1.0 - self.orb_offset_x) * 100.0).round().clamp(0.0, 200.0) as u16;
        let top_h = ((1.0 + self.orb_offset_y) * 100.0).round().clamp(0.0, 200.0) as u16;
        let bot_h = ((1.0 - self.orb_offset_y) * 100.0).round().clamp(0.0, 200.0) as u16;

        let mut orb_h_row = Row::new().width(Length::Fill).align_y(Alignment::Center);
        if left_w > 0 {
            orb_h_row = orb_h_row.push(Space::new().width(Length::FillPortion(left_w)));
        }
        orb_h_row = orb_h_row.push(orb_block);
        if right_w > 0 {
            orb_h_row = orb_h_row.push(Space::new().width(Length::FillPortion(right_w)));
        }

        let mut orb_area = Column::new().width(Length::Fill).height(Length::Fill);
        if top_h > 0 {
            orb_area = orb_area.push(Space::new().height(Length::FillPortion(top_h)));
        }
        orb_area = orb_area.push(orb_h_row);
        if bot_h > 0 {
            orb_area = orb_area.push(Space::new().height(Length::FillPortion(bot_h)));
        }

        let mut pane_col = column![
            row![outlined_title(i18n::tr("tunnel.title"), self.fs_title(), FG)]
                .align_y(Alignment::Center),
            orb_area,
        ]
        .spacing(12)
        .width(Length::Fill)
        .height(Length::Fill);

        if !self.node_card_hidden {
            pane_col = pane_col.push(node_card);
        }

        pane_col.push(GlassPanel::new(
            container(if content_w < 600.0 * self.monitor_scale {
                Element::from(
                    column![modes, toggles]
                        .spacing(10)
                        .width(Length::Fill)
                        .align_x(Alignment::Center),
                )
            } else {
                Element::from(
                    row![modes, Space::new().width(Length::Fill), toggles]
                        .spacing(10)
                        .align_y(Alignment::Center),
                )
            })
            .padding(Padding::from([10, 14]))
            .width(Length::Fill),
            self.glass_ctx(),
            10.0,
            true,
        ))
        .into()
    }

    fn view_routing_pane(&self, _alpha: f32) -> Element<'_, Message> {
        let right_btns = row![
            tip(
                self.show_tooltips,
                button(
                    text(format!("DNS: {}", self.domain_strategy.as_xray_str()))
                        .font(MONO)
                        .size(self.fs_meta())
                        .wrapping(iced::widget::text::Wrapping::None),
                )
                .padding(Padding::from([5, 9]))
                .style(theme::subtle_btn_style(false, 6.0))
                .on_press(Message::CycleDomainStrategy),
                i18n::tr("tip.dns_strategy"),
                self.fs_meta(),
            ),
            tip(
                self.show_tooltips,
                button(
                    text(format!("Final: {}", self.default_outbound.label()))
                        .font(MONO)
                        .size(self.fs_meta())
                        .wrapping(iced::widget::text::Wrapping::None),
                )
                .padding(Padding::from([5, 9]))
                .style(theme::accent_btn_style(
                    if self.default_outbound == RuleAction::Direct { GREEN } else { BLUE },
                    6.0,
                ))
                .on_press(Message::CycleDefaultOutbound),
                i18n::tr("tip.final_outbound"),
                self.fs_meta(),
            ),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let presets_bar = GlassPanel::new(
            container(
                row![Space::new().width(Length::Fill), right_btns]
                    .spacing(6)
                    .align_y(Alignment::Center),
            )
            .padding(Padding::from([8, 10]))
            .width(Length::Fill),
            self.glass_ctx(),
            10.0,
            true,
        )
        .width(Length::Fill);

        let mut list_col: Column<'_, Message> = column![].spacing(6);
        for (i, r) in self.rules.iter().enumerate() {
            let act_col = match r.action {
                RuleAction::Proxy => BLUE,
                RuleAction::Direct => GREEN,
                RuleAction::Block => RED,
                RuleAction::Drop => YELLOW,
            };
            let card = container(
                row![
                    toggler(r.enabled)
                        .on_toggle(move |_| Message::ToggleRuleEnabled(i))
                        .style(theme::tn_toggler_style),
                    column![
                        text(r.title.as_str()).size(self.fs_body()).color(if r.enabled { FG } else { COMMENT }),
                        text(r.display_summary()).font(MONO).size(self.fs_meta()).color(FG_MUTED),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(text(r.action.label()).font(MONO).size(self.fs_meta()))
                        .padding(Padding::from([4, 8]))
                        .style(theme::accent_btn_style(act_col, 6.0))
                        .on_press(Message::CycleRuleAction(i)),
                    button(icons::icon(IconKind::ArrowUp, 14.0, FG_DIM))
                        .padding(Padding::from([5, 6]))
                        .style(theme::subtle_btn_style(false, 5.0))
                        .on_press(Message::MoveRuleUp(i)),
                    button(icons::icon(IconKind::ArrowDown, 14.0, FG_DIM))
                        .padding(Padding::from([5, 6]))
                        .style(theme::subtle_btn_style(false, 5.0))
                        .on_press(Message::MoveRuleDown(i)),
                    button(icons::icon(IconKind::Pencil, 14.0, FG_DIM))
                        .padding(Padding::from([5, 6]))
                        .style(theme::subtle_btn_style(false, 5.0))
                        .on_press(Message::OpenRuleEditor(Some(i))),
                    button(icons::icon(IconKind::Close, 14.0, FG_DIM))
                        .padding(Padding::from([5, 6]))
                        .style(theme::danger_icon_btn_style(5.0))
                        .on_press(Message::DeleteRule(i)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([8, 12]))
            .width(Length::Fill)
            .style(theme::section_card_style());

            list_col = list_col.push(card);
        }

        let quick_bar = GlassPanel::new(
            container(
                row![
                    text_input(
                        if cfg!(target_os = "windows") {
                            i18n::tr("routing.quick_placeholder_win")
                        } else {
                            i18n::tr("routing.quick_placeholder")
                        },
                        &self.quick_rule_input,
                    )
                    .on_input(Message::QuickRuleChanged)
                    .on_submit(Message::SubmitQuickRule)
                    .size(self.fs_body())
                    .padding(Padding::from([7, 10]))
                    .style(theme::input_style(7.0))
                    .width(Length::Fill),
                    button(text(i18n::tr("common.add")).size(self.fs_body()))
                        .padding(Padding::from([7, 14]))
                        .style(theme::accent_btn_style(BLUE, 7.0))
                        .on_press(Message::SubmitQuickRule),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([8, 10]))
            .width(Length::Fill),
            self.glass_ctx(),
            10.0,
            true,
        )
        .width(Length::Fill);

        column![
            row![
                outlined_title(i18n::tr("routing.title"), self.fs_title(), FG),
                Space::new().width(Length::Fill),
                GlassPanel::new(
                    container(
                        row![
                            button(text(i18n::tr("routing.builder")).size(self.fs_body()))
                                .padding(Padding::from([5, 11]))
                                .style(theme::accent_btn_style(BLUE, 7.0))
                                .on_press(Message::OpenRuleEditor(None)),
                            button(text(i18n::tr("common.reset")).size(self.fs_body()))
                                .padding(Padding::from([5, 11]))
                                .style(theme::subtle_btn_style(false, 7.0))
                                .on_press(Message::ResetRules),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding(Padding::from([6, 8])),
                    self.glass_ctx(),
                    9.0,
                    true,
                )
                .width(Length::Shrink),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            presets_bar,
            GlassPanel::new(
                container(
                    scrollable(list_col)
                        .direction(scrollable::Direction::Vertical(thin_scrollbar()))
                        .style(theme::tn_scrollable_style)
                        .width(Length::Fill)
                        .height(Length::Fill),
                )
                .padding(Padding::from([8, 10]))
                .width(Length::Fill)
                .height(Length::Fill),
                self.glass_ctx(),
                10.0,
                true,
            )
            .width(Length::Fill)
            .height(Length::Fill),
            quick_bar,
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_logs_pane(&self, _alpha: f32) -> Element<'_, Message> {
        column![
            row![
                outlined_title(i18n::tr("logs.title"), self.fs_title(), FG),
                chip(format!("{} {}", self.logs.len(), i18n::tr("logs.entries")), FG_MUTED, self.fs_meta()),
                Space::new().width(Length::Fill),
                button(text(i18n::tr("logs.to_end")).size(self.fs_body()))
                    .padding(Padding::from([5, 12]))
                    .style(theme::subtle_btn_style(self.logs_follow_end, 7.0))
                    .on_press(Message::ScrollLogsToEnd),
                button(text(i18n::tr("common.copy")).size(self.fs_body()))
                    .padding(Padding::from([5, 12]))
                    .style(theme::accent_btn_style(BLUE, 7.0))
                    .on_press(Message::CopyLogs),
                button(text(i18n::tr("common.clear")).size(self.fs_body()))
                    .padding(Padding::from([5, 12]))
                    .style(theme::subtle_btn_style(false, 7.0))
                    .on_press(Message::ClearLogs),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            GlassPanel::new(
                container(
                    text_editor(&self.logs_content)
                        .on_action(Message::LogsEditorAction)
                        .highlight_with::<LogHighlighter>((), log_highlight_format)
                        .style(theme::tn_log_editor_style)
                        .font(MONO)
                        .size(self.fs_body())
                        .line_height(1.38)
                        .height(Length::Fill),
                )
                .padding(10)
                .width(Length::Fill)
                .height(Length::Fill),
                self.glass_ctx(),
                10.0,
                true,
            )
            .width(Length::Fill)
            .height(Length::Fill),
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_settings_pane(&self, _alpha: f32) -> Element<'_, Message> {
        let auto_label = i18n::tr("common.auto").to_string();
        let avail = i18n::available_locales();
        let mut lang_options = Vec::with_capacity(avail.len() + 1);
        lang_options.push(auto_label.clone());
        let mut selected_lang = auto_label.clone();
        for l in avail {
            let opt = format!("{} ({})", l.name, l.code);
            if self.language.as_deref() == Some(l.code.as_str()) {
                selected_lang = opt.clone();
            }
            lang_options.push(opt);
        }

        let general = container(
            column![
                text(i18n::tr("settings.section_general")).font(BOLD).size(self.fs_section()).color(BLUE),
                row![
                    text(i18n::tr("settings.language")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    pick_list(lang_options, Some(selected_lang), Message::SelectLanguage)
                        .padding(Padding::from([4, 10]))
                        .text_size(self.fs_body())
                        .style(theme::tn_pick_list_style)
                        .menu_style(theme::tn_menu_style),
                ]
                .align_y(Alignment::Center),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.autostart"), self.setting_autostart, Message::ToggleAutostart),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.start_minimized"), self.start_minimized, Message::ToggleStartMinimized),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.minimize_to_tray"), self.minimize_to_tray_on_close, Message::ToggleMinimizeToTray),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.remember_conn"), self.remember_connection, Message::ToggleRememberConn),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.auto_reconnect"), self.auto_reconnect, Message::ToggleAutoReconnect),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.auto_ping"), self.auto_ping_on_start, Message::ToggleAutoPing),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.show_emojis"), self.show_emojis, Message::ToggleShowEmojis),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.show_tooltips"), self.show_tooltips, Message::ToggleTooltips),
                setting_toggle_s(self.fs_body(), i18n::tr("settings.hide_ips"), self.hide_ips, Message::ToggleHideIps),
                row![
                    text(i18n::tr("settings.ping_thresholds")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    icons::icon(IconKind::Dot, 9.0, YELLOW),
                    text_input("40", &self.ping_yellow_input)
                        .on_input(Message::PingYellowChanged)
                        .on_submit(Message::PingYellowSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(64.0)),
                    text("/").font(MONO).size(self.fs_body()).color(COMMENT),
                    icons::icon(IconKind::Dot, 9.0, RED),
                    text_input("100", &self.ping_red_input)
                        .on_input(Message::PingRedChanged)
                        .on_submit(Message::PingRedSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(64.0)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::section_card_style());

        let core_card =
            column![
                text(i18n::tr("settings.section_core")).font(BOLD).size(self.fs_section()).color(CYAN),
                row![
                    text(i18n::tr("settings.xray_binary")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    text(
                        self.xray_custom_path
                            .as_deref()
                            .unwrap_or(i18n::tr("common.built_in")),
                    )
                    .font(MONO)
                    .size(self.fs_meta())
                    .color(FG_MUTED),
                    button(text(i18n::tr("common.select")).size(self.fs_meta()))
                        .padding(Padding::from([4, 8]))
                        .style(theme::subtle_btn_style(false, 6.0))
                        .on_press(Message::PickXrayBinary),
                    button(text(i18n::tr("common.reset")).size(self.fs_meta()))
                        .padding(Padding::from([4, 8]))
                        .style(theme::subtle_btn_style(false, 6.0))
                        .on_press(Message::ClearXrayBinary),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                row![
                    text(i18n::tr("settings.ports_label")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    text_input("10809", &self.http_port_input)
                        .on_input(Message::HttpPortChanged)
                        .on_submit(Message::HttpPortSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(72.0)),
                    text("/").font(MONO).size(self.fs_body()).color(COMMENT),
                    text_input("10808", &self.socks_port_input)
                        .on_input(Message::SocksPortChanged)
                        .on_submit(Message::SocksPortSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(72.0)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.allow_lan"), self.allow_lan, |_| Message::ToggleAllowLan),
                    i18n::tr("tip.allow_lan"),
                    self.fs_meta(),
                ),
                row![
                    tip(
                        self.show_tooltips,
                        text(i18n::tr("settings.log_utls")).size(self.fs_body()).color(FG_DIM),
                        i18n::tr("tip.log_utls"),
                        self.fs_meta(),
                    ),
                    Space::new().width(Length::Fill),
                    button(text(self.xray_log_level.as_xray_str()).font(MONO).size(self.fs_meta()))
                        .padding(Padding::from([4, 9]))
                        .style(theme::accent_btn_style(CYAN, 6.0))
                        .on_press(Message::CycleLogLevel),
                    button(text(self.default_fingerprint.as_xray_str()).font(MONO).size(self.fs_meta()))
                        .padding(Padding::from([4, 9]))
                        .style(theme::accent_btn_style(PURPLE, 6.0))
                        .on_press(Message::CycleFingerprint),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                row![
                    text(i18n::tr("settings.dns_servers")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    text_input("1.1.1.1, 8.8.8.8", &self.dns_servers)
                        .on_input(Message::DnsChanged)
                        .on_submit(Message::DnsSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(200.0)),
                ]
                .align_y(Alignment::Center),
                row![
                    tip(
                        self.show_tooltips,
                        text(i18n::tr("settings.tun_mtu_name")).size(self.fs_body()).color(FG_DIM),
                        i18n::tr("tip.tun_mtu_name"),
                        self.fs_meta(),
                    ),
                    Space::new().width(Length::Fill),
                    text_input("1500", &self.tun_mtu_input)
                        .on_input(Message::TunMtuChanged)
                        .on_submit(Message::TunMtuSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(72.0)),
                    text_input("animeshield0", &self.tun_name)
                        .on_input(Message::TunNameChanged)
                        .on_submit(Message::TunNameSubmit)
                        .size(self.fs_body())
                        .padding(Padding::from([4, 8]))
                        .style(theme::input_style(6.0))
                        .width(Length::Fixed(120.0)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.fakedns"), self.setting_fakedns, |_| Message::ToggleFakedns),
                    i18n::tr("tip.fakedns"),
                    self.fs_meta(),
                ),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.ipv6_tun"), self.setting_ipv6, |_| Message::ToggleIpv6),
                    i18n::tr("tip.ipv6_tun"),
                    self.fs_meta(),
                ),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.send_hwid"), self.send_hwid, |_| Message::ToggleSendHwid),
                    i18n::tr("tip.send_hwid"),
                    self.fs_meta(),
                ),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.sniffing_route_only"), self.sniffing_route_only, |_| Message::ToggleSniffingRouteOnly),
                    i18n::tr("tip.sniffing_route_only"),
                    self.fs_meta(),
                ),
                tip(
                    self.show_tooltips,
                    setting_toggle_s(self.fs_body(), i18n::tr("settings.kill_switch"), self.setting_kill_switch, |_| Message::ToggleKillSwitch),
                    i18n::tr("tip.kill_switch"),
                    self.fs_meta(),
                ),
            ]
            .spacing(10);
        let core_card = if self.current_node().is_some_and(Node::supports_mux) {
            core_card.push(
                tip(
                    self.show_tooltips,
                    row![
                        text(format!("{}: {}", i18n::tr("settings.mux_concurrency"), self.mux_concurrency)).size(self.fs_body()).color(FG_DIM),
                        Space::new().width(Length::Fill),
                        slider(1.0..=64.0, self.mux_concurrency as f32, Message::MuxConcurrencyChanged)
                            .on_release(Message::MuxConcurrencyRelease)
                            .width(Length::Fixed(160.0))
                            .style(theme::tn_slider_style),
                    ]
                    .align_y(Alignment::Center),
                    i18n::tr("tip.mux_concurrency"),
                    self.fs_meta(),
                ),
            )
        } else {
            core_card
        };
        let core = container(core_card)
        .padding(14)
        .width(Length::Fill)
        .style(theme::section_card_style());

        let appearance = container(
            column![
                text(i18n::tr("settings.section_appearance")).font(BOLD).size(self.fs_section()).color(PURPLE),
                row![
                    container(
                        text(
                            self.bg_name
                                .as_deref()
                                .unwrap_or(i18n::tr("settings.bg_none"))
                        )
                        .font(MONO)
                        .size(self.fs_meta())
                        .color(FG_MUTED)
                        .wrapping(iced::widget::text::Wrapping::None),
                    )
                    .width(Length::Fill)
                    .clip(true),
                    button(text(i18n::tr("common.pick_file")).size(self.fs_meta()))
                        .padding(Padding::from([4, 10]))
                        .style(theme::accent_btn_style(BLUE, 6.0))
                        .on_press(Message::PickBackground),
                    button(text(self.fit_mode.label()).size(self.fs_meta()))
                        .padding(Padding::from([4, 10]))
                        .style(theme::subtle_btn_style(false, 6.0))
                        .on_press(Message::ToggleFitMode),
                    button(text(i18n::tr("common.reset")).size(self.fs_meta()))
                        .padding(Padding::from([4, 10]))
                        .style(theme::subtle_btn_style(false, 6.0))
                        .on_press(Message::ResetBackground),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                slider_row_s(self.fs_body(), 
                    format!("{}: {:.0}%", i18n::tr("settings.opacity"), self.panel_alpha_pct),
                    15.0..=95.0,
                    self.panel_alpha_pct,
                    Message::PanelAlphaChanged,
                    Some(Message::PanelAlphaRelease),
                ),
                slider_row_s(self.fs_body(), 
                    format!("{}: {:.0} px", i18n::tr("settings.blur"), self.panel_blur_px),
                    0.0..=40.0,
                    self.panel_blur_px,
                    Message::PanelBlurChanged,
                    Some(Message::PanelBlurRelease),
                ),
                slider_row_s(self.fs_body(), 
                    format!("{}: {:.0}%", i18n::tr("settings.dim"), self.bg_dim_pct),
                    0.0..=80.0,
                    self.bg_dim_pct,
                    Message::BgDimChanged,
                    Some(Message::BgDimRelease),
                ),
                slider_row_s(self.fs_body(), 
                    format!("{}: {:.0} px", i18n::tr("settings.radius"), self.corner_radius),
                    0.0..=24.0,
                    self.corner_radius,
                    Message::CornerRadiusChanged,
                    Some(Message::CornerRadiusRelease),
                ),
                row![
                    text(i18n::tr("settings.ui_scale")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    pick_list(
                        SCALE_OPTIONS,
                        Some(ScalePct(self.pending_ui_scale_pct)),
                        |opt| Message::SelectPendingScale(opt.0),
                    )
                    .padding(Padding::from([4, 10]))
                    .text_size(self.fs_body())
                    .style(theme::tn_pick_list_style)
                    .menu_style(theme::tn_menu_style),
                    button(text(i18n::tr("settings.apply")).size(self.fs_body()))
                        .padding(Padding::from([5, 12]))
                        .style(theme::accent_btn_style(
                            if (self.pending_ui_scale_pct as f32 - self.ui_scale_pct).abs() > 0.5 {
                                BLUE
                            } else {
                                FG_MUTED
                            },
                            6.0,
                        ))
                        .on_press(Message::ApplyUiScale),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::section_card_style());

        let tab_bar = GlassPanel::new(
            container(
                row![
                    button(text(i18n::tr("settings.tab_general")).font(BOLD).size(self.fs_body()))
                        .padding(Padding::from([5, 12]))
                        .style(theme::nav_btn_style(
                            self.settings_tab == SettingsTab::General,
                            7.0,
                        ))
                        .on_press(Message::SelectSettingsTab(SettingsTab::General)),
                    button(
                        text(format!("{} ({})", i18n::tr("settings.tab_themes"), themes::THEMES.len()))
                            .font(BOLD)
                            .size(self.fs_body())
                    )
                    .padding(Padding::from([5, 12]))
                    .style(theme::nav_btn_style(
                        self.settings_tab == SettingsTab::Themes,
                        7.0,
                    ))
                    .on_press(Message::SelectSettingsTab(SettingsTab::Themes)),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([4, 5])),
            self.glass_ctx(),
            9.0,
            true,
        )
        .width(Length::Shrink);

        let orb_shapes_row: Row<'_, Message> = OrbShape::ALL.into_iter().fold(
            row![].spacing(6).align_y(Alignment::Center),
            |r, shape| {
                r.push(
                    button(text(shape.label()).size(self.fs_meta()))
                        .padding(Padding::from([5, 10]))
                        .style(theme::subtle_btn_style(self.orb_shape == shape, 6.0))
                        .on_press(Message::SetOrbShape(shape)),
                )
            },
        );
        let orb_card = container(
            column![
                row![
                    text(i18n::tr("settings.section_orb")).font(BOLD).size(self.fs_section()).color(CYAN),
                    Space::new().width(Length::Fill),
                    button(
                        text(if self.orb_locked { i18n::tr("settings.orb_locked") } else { i18n::tr("settings.orb_lock") })
                            .size(self.fs_meta()),
                    )
                    .padding(Padding::from([4, 10]))
                    .style(theme::subtle_btn_style(self.orb_locked, 6.0))
                    .on_press(Message::ToggleOrbLock),
                    button(text(i18n::tr("common.reset")).size(self.fs_meta()))
                        .padding(Padding::from([4, 10]))
                        .style(theme::subtle_btn_style(false, 6.0))
                        .on_press(Message::ResetOrbStyle),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                row![
                    text(i18n::tr("settings.orb_shape")).size(self.fs_body()).color(FG_DIM),
                    Space::new().width(Length::Fill),
                    orb_shapes_row,
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                slider_row_s(
                    self.fs_body(),
                    format!("{}: {:.0} px", i18n::tr("settings.orb_size"), self.orb_size),
                    72.0..=180.0,
                    self.orb_size,
                    Message::OrbSizeChanged,
                    Some(Message::OrbSizeRelease),
                ),
                slider_row_s(
                    self.fs_body(),
                    format!("{}: {:.0}%", i18n::tr("settings.orb_pos_x"), self.orb_offset_x * 100.0),
                    -1.0..=1.0,
                    self.orb_offset_x,
                    Message::OrbOffsetXChanged,
                    Some(Message::OrbOffsetRelease),
                ),
                slider_row_s(
                    self.fs_body(),
                    format!("{}: {:.0}%", i18n::tr("settings.orb_pos_y"), self.orb_offset_y * 100.0),
                    -1.0..=1.0,
                    self.orb_offset_y,
                    Message::OrbOffsetYChanged,
                    Some(Message::OrbOffsetRelease),
                ),
                text(if self.orb_locked {
                    i18n::tr("settings.orb_hint_locked")
                } else {
                    i18n::tr("settings.orb_hint")
                })
                .size(self.fs_meta())
                .color(FG_MUTED),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(theme::section_card_style());

        let mut subs_col = column![
            row![
                text(format!("{} ({})", i18n::tr("settings.section_subs"), self.subscriptions.len()))
                    .font(BOLD)
                    .size(self.fs_section())
                    .color(GREEN),
                Space::new().width(Length::Fill),
                button(text(format!("+ {}", i18n::tr("common.add"))).size(self.fs_meta()))
                    .padding(Padding::from([4, 10]))
                    .style(theme::accent_btn_style(BLUE, 6.0))
                    .on_press(Message::OpenImportModal),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(8);

        if self.subscriptions.is_empty() {
            subs_col = subs_col.push(
                text("Подписки не добавлены. Нажмите «+ Добавить» для импорта URL.")
                    .size(self.fs_meta())
                    .color(FG_MUTED),
            );
        } else {
            for sub in &self.subscriptions {
                let traffic_str = match (sub.used_gb, sub.total_gb) {
                    (Some(u), Some(t)) => format!("{u:.1} / {t:.1} ГБ"),
                    (Some(u), None) => format!("{u:.1} ГБ"),
                    _ => "трафик н/д".to_string(),
                };
                subs_col = subs_col.push(
                    row![
                        column![
                            text(&sub.name).font(BOLD).size(self.fs_body()).color(FG),
                            text(traffic_str).font(MONO).size(self.fs_meta()).color(FG_MUTED),
                        ]
                        .spacing(2),
                        Space::new().width(Length::Fill),
                        button(icons::icon(IconKind::Refresh, 13.0, FG_DIM))
                            .padding(Padding::from([4, 7]))
                            .style(theme::subtle_btn_style(false, 6.0))
                            .on_press(Message::RefreshSingleSubscription(sub.id.clone())),
                        button(icons::icon(IconKind::Close, 12.0, FG_DIM))
                            .padding(Padding::from([4, 7]))
                            .style(theme::danger_icon_btn_style(6.0))
                            .on_press(Message::DeleteSubscription(sub.id.clone())),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                );
            }
        }

        let subs_card = container(subs_col)
            .padding(14)
            .width(Length::Fill)
            .style(theme::section_card_style());

        let body: Element<'_, Message> = match self.settings_tab {
            SettingsTab::General => scrollable(
                column![general, subs_card, core, appearance, orb_card]
                    .spacing(12)
                    .padding(Padding::from([4, 10]).bottom(16)),
            )
            .direction(scrollable::Direction::Vertical(thin_scrollbar()))
            .style(theme::tn_scrollable_style)
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
            SettingsTab::Themes => self.view_settings_themes_tab(),
        };

        column![
            row![
                outlined_title(i18n::tr("settings.title"), self.fs_title(), FG),
                tab_bar,
                Space::new().width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            GlassPanel::new(
                container(body)
                    .padding(Padding::from([4, 2]))
                    .width(Length::Fill)
                    .height(Length::Fill),
                self.glass_ctx(),
                10.0,
                true,
            )
            .width(Length::Fill)
            .height(Length::Fill),
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_settings_themes_tab(&self) -> Element<'_, Message> {
        let sidebar_w = self.sidebar_width();
        let content_w = (self.window_size.width - sidebar_w - 68.0) / self.monitor_scale.max(0.5);
        let cols: usize = if content_w >= 860.0 {
            4
        } else if content_w >= 580.0 {
            3
        } else {
            2
        };

        let header = row![
            column![
                text(i18n::tr("themes.title")).font(BOLD).size(self.fs_section()).color(PURPLE),
                text(i18n::tr_owned_fmt(
                    "themes.subtitle",
                    "{n}",
                    &themes::THEMES.len().to_string(),
                ))
                .size(self.fs_meta())
                .color(FG_MUTED),
            ]
            .spacing(2),
            Space::new().width(Length::Fill),
            button(text(i18n::tr("themes.reset_bg")).size(self.fs_meta()))
                .padding(Padding::from([5, 10]))
                .style(theme::subtle_btn_style(false, 6.0))
                .on_press(Message::ResetBackground),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut grid = Column::new().spacing(10).width(Length::Fill);
        let active_name = self.bg_name.as_deref();

        for chunk_start in (0..themes::THEMES.len()).step_by(cols) {
            let mut r = Row::new().spacing(10).width(Length::Fill);
            for col_idx in 0..cols {
                let idx = chunk_start + col_idx;
                if let Some(preset) = themes::THEMES.get(idx) {
                    let is_active = active_name == Some(preset.name);
                    let preview: Element<'_, Message> = match self
                        .theme_thumbs
                        .get(idx)
                        .and_then(Option::as_ref)
                    {
                        Some(handle) => iced_image(handle.clone())
                            .width(Length::Fill)
                            .height(Length::Fixed(96.0))
                            .content_fit(ContentFit::Cover)
                            .border_radius(6.0)
                            .into(),
                        None => container(Space::new().width(Length::Fill).height(Length::Fixed(96.0)))
                            .width(Length::Fill)
                            .height(Length::Fixed(96.0))
                            .style(theme::section_card_style())
                            .into(),
                    };

                    let status_label: Element<'_, Message> = if is_active {
                        text(i18n::tr("themes.active")).font(BOLD).size(self.fs_meta()).color(GREEN).into()
                    } else {
                        text(i18n::tr("themes.choose")).size(self.fs_meta()).color(FG_MUTED).into()
                    };

                    let card_content = column![
                        preview,
                        row![
                            text(preset.name)
                                .font(if is_active { BOLD } else { APP_FONT })
                                .size(self.fs_meta())
                                .color(if is_active { FG } else { FG_DIM }),
                            Space::new().width(Length::Fill),
                            status_label,
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(6)
                    .width(Length::Fill);

                    let card = button(card_content)
                        .padding(Padding::from([8, 8]))
                        .width(Length::FillPortion(1))
                        .style(theme::subtle_btn_style(is_active, 8.0))
                        .on_press(Message::ApplyTheme(preset.id));

                    r = r.push(card);
                } else {
                    r = r.push(Space::new().width(Length::FillPortion(1)));
                }
            }
            grid = grid.push(r);
        }

        scrollable(
            column![header, grid]
                .spacing(12)
                .padding(Padding::from([4, 10]).bottom(16)),
        )
        .direction(scrollable::Direction::Vertical(thin_scrollbar()))
        .style(theme::tn_scrollable_style)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_modal(&self, _alpha: f32) -> Element<'_, Message> {
        let mut footer = row![
            Space::new().width(Length::Fill),
            button(text(i18n::tr("common.close")).size(self.fs_body()))
                .padding(Padding::from([6, 14]))
                .style(theme::subtle_btn_style(false, 7.0))
                .on_press(Message::CloseModal),
        ]
        .spacing(8);

        if self.modal_mode == ModalMode::Import {
            footer = footer.push(
                button(text(if self.sub_loading { i18n::tr("common.loading") } else { i18n::tr("common.import") }).size(self.fs_body()))
                    .padding(Padding::from([6, 14]))
                    .style(theme::accent_btn_style(BLUE, 7.0))
                    .on_press(Message::SubmitImport),
            );
        }

        let modal_w = (self.window_size.width - 32.0).clamp(320.0, 540.0);
        let modal_h = (self.window_size.height - 32.0).clamp(220.0, 340.0);
        let card = GlassPanel::new(
            container(
                column![
                    row![
                        text(self.modal_title.as_str()).font(BOLD).size(self.fs_modal_title()).color(FG),
                        Space::new().width(Length::Fill),
                        button(text("×").size(self.fs_section()))
                            .padding(Padding::from([2, 7]))
                            .style(theme::danger_icon_btn_style(5.0))
                            .on_press(Message::CloseModal),
                    ]
                    .align_y(Alignment::Center),
                    text_editor(&self.modal_content)
                        .on_action(Message::ModalEditorAction)
                        .font(MONO)
                        .size(self.fs_body())
                        .line_height(1.38)
                        .height(Length::Fill),
                    footer,
                ]
                .spacing(10),
            )
            .padding(16)
            .width(Length::Fill)
            .height(Length::Fill),
            self.glass_ctx(),
            12.0,
            true,
        )
        .width(Length::Fixed(modal_w))
        .height(Length::Fixed(modal_h));

        opaque(
            container(card)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center)
                .style(theme::modal_backdrop_style),
        )
    }

    fn view_rule_modal(&self, _alpha: f32) -> Element<'_, Message> {
        let act_col = match self.rule_draft.action {
            RuleAction::Proxy => BLUE,
            RuleAction::Direct => GREEN,
            RuleAction::Block => RED,
            RuleAction::Drop => YELLOW,
        };

        let mut fields = column![
            row![
                text_input(i18n::tr("routing.rule_name"), &self.rule_draft.title)
                    .on_input(Message::RuleTitleChanged)
                    .size(self.fs_body())
                    .padding(Padding::from([6, 9]))
                    .style(theme::input_style(6.0))
                    .width(Length::Fill),
                button(text(self.rule_draft.action.label()).font(MONO).size(self.fs_meta()))
                    .padding(Padding::from([6, 11]))
                    .style(theme::accent_btn_style(act_col, 6.0))
                    .on_press(Message::RuleCycleAction),
            ]
            .spacing(8),
            labeled_input_s(self.fs_meta(), self.fs_body(), i18n::tr("routing.domains"), "geosite:youtube, *.moe", &self.rule_draft.domains, Message::RuleDomainsChanged),
            labeled_input_s(self.fs_meta(), self.fs_body(), i18n::tr("routing.ips"), "geoip:ru, 192.168.0.0/16", &self.rule_draft.ips, Message::RuleIpsChanged),
            column![
                row![
                    text(i18n::tr("routing.processes")).size(self.fs_meta()).color(FG_MUTED),
                    Space::new().width(Length::Fill),
                    button(text(if self.proc_picker_open { i18n::tr("routing.hide_list") } else { i18n::tr("routing.pick_process") }).size(self.fs_meta()))
                        .padding(Padding::from([3, 8]))
                        .style(theme::subtle_btn_style(self.proc_picker_open, 5.0))
                        .on_press(Message::ToggleProcPicker),
                ]
                .align_y(Alignment::Center),
                text_input(
                    if cfg!(target_os = "windows") {
                        "firefox.exe, discord.exe, steam.exe"
                    } else {
                        "firefox, discord, steam"
                    },
                    &self.rule_draft.processes,
                )
                    .on_input(Message::RuleProcessesChanged)
                    .size(self.fs_body())
                    .padding(Padding::from([6, 9]))
                    .style(theme::input_style(6.0)),
            ]
            .spacing(4),
        ]
        .spacing(8);

        if self.proc_picker_open {
            let pq = self.proc_search.trim().to_lowercase();
            let mut proc_col: Column<'_, Message> = column![].spacing(2);
            for p in self.proc_list.iter().filter(|p| pq.is_empty() || p.to_lowercase().contains(&pq)) {
                proc_col = proc_col.push(
                    button(text(p.as_str()).font(MONO).size(self.fs_meta()))
                        .width(Length::Fill)
                        .padding(Padding::from([4, 8]))
                        .style(theme::nav_btn_style(false, 5.0))
                        .on_press(Message::PickProcess(p.clone())),
                );
            }
            fields = fields.push(
                container(
                    column![
                        text_input(i18n::tr("routing.search_process"), &self.proc_search)
                            .on_input(Message::ProcSearchChanged)
                            .size(self.fs_meta())
                            .padding(Padding::from([4, 8]))
                            .style(theme::input_style(5.0)),
                        scrollable(proc_col)
                            .height(Length::Fixed(120.0))
                            .width(Length::Fill),
                    ]
                    .spacing(6),
                )
                .padding(8)
                .style(theme::section_card_style()),
            );
        }

        fields = fields
            .push(
                row![
                    labeled_input_s(self.fs_meta(), self.fs_body(), i18n::tr("routing.ports"), "443, 8000-9000", &self.rule_draft.ports, Message::RulePortsChanged),
                    labeled_input_s(self.fs_meta(), self.fs_body(), i18n::tr("routing.network"), "tcp, udp", &self.rule_draft.network, Message::RuleNetworkChanged),
                ]
                .spacing(8),
            )
            .push(
                row![
                    labeled_input_s(self.fs_meta(), self.fs_body(), i18n::tr("routing.protocols"), "http, tls, bittorrent", &self.rule_draft.protocols, Message::RuleProtocolsChanged),
                    labeled_input_s(self.fs_meta(), self.fs_body(), "Inbound tag", "tun-in, socks-in", &self.rule_draft.inbound_tag, Message::RuleInboundChanged),
                ]
                .spacing(8),
            );

        let modal_w = (self.window_size.width - 32.0).clamp(320.0, 520.0);
        let modal_h = (self.window_size.height - 32.0).clamp(240.0, 470.0);
        let card = GlassPanel::new(
            container(
                column![
                    row![
                        text(if self.rule_edit_idx.is_some() {
                            "Редактировать правило"
                        } else {
                            "Новое правило"
                        })
                        .font(BOLD)
                        .size(self.fs_modal_title())
                        .color(FG),
                        Space::new().width(Length::Fill),
                        button(text("×").size(self.fs_section()))
                            .padding(Padding::from([2, 7]))
                            .style(theme::danger_icon_btn_style(5.0))
                            .on_press(Message::CloseRuleModal),
                    ]
                    .align_y(Alignment::Center),
                    scrollable(fields)
                        .direction(scrollable::Direction::Vertical(thin_scrollbar()))
                        .style(theme::tn_scrollable_style)
                        .width(Length::Fill)
                        .height(Length::Fill),
                    row![
                        toggler(self.rule_draft.enabled)
                            .label("Включено")
                            .on_toggle(|_| Message::RuleToggleEnabled)
                            .style(theme::tn_toggler_style),
                        Space::new().width(Length::Fill),
                        button(text("Отмена").size(self.fs_body()))
                            .padding(Padding::from([6, 14]))
                            .style(theme::subtle_btn_style(false, 7.0))
                            .on_press(Message::CloseRuleModal),
                        button(text("Сохранить").size(self.fs_body()))
                            .padding(Padding::from([6, 14]))
                            .style(theme::accent_btn_style(BLUE, 7.0))
                            .on_press(Message::SaveRuleModal),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(10),
            )
            .padding(16)
            .width(Length::Fill)
            .height(Length::Fill),
            self.glass_ctx(),
            12.0,
            true,
        )
        .width(Length::Fixed(modal_w))
        .height(Length::Fixed(modal_h));

        opaque(
            container(card)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center)
                .style(theme::modal_backdrop_style),
        )
    }
}

const IP_JOKES: &[&str] = &[
    "где-то в интернете",
    "127.0.0.1 (нет, не твой)",
    "у соседа по роутеру",
    "в шкафу у провайдера",
    "под диваном у админа",
    "за семью NATами",
    "в Нарнии",
    "IP? Какой IP?",
    "секретная лунная база",
    "далеко-далеко",
    "прячется за кактусом",
    "в облаках",
    "не твоего ума адрес",
    "спроси у голубя",
    "вышел покурить",
    "на тёмной стороне Wi-Fi",
];

const SNI_JOKES: &[&str] = &[
    "точно-не-vpn.org",
    "котики-онлайн.рф",
    "рецепт-борща.net",
    "погода-на-марсе.io",
    "учусь-к-экзамену.edu",
    "сайт-моей-бабушки.ru",
    "обычный-трафик.com",
    "ничего-подозрительного.dev",
    "документация-по-уткам.wiki",
    "калькулятор-носков.app",
    "тихий-хомяк.xyz",
    "расписание-трамваев.info",
    "обновление-драйверов.lol",
    "не-подглядывай.top",
    "сервер-с-обоями.me",
    "привет-провайдер.gg",
    "раскурил-конфиг-xray.norm",
];

fn mask_ips_in_text(input: &str, replacement: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_bad = i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.');
        if !prev_bad
            && bytes[i].is_ascii_digit()
            && let Some(end) = try_match_ipv4(bytes, i)
        {
            out.push_str(replacement);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn try_match_ipv4(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for octet in 0..4 {
        let d_start = pos;
        let mut val: u16 = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            val = val * 10 + (bytes[pos] - b'0') as u16;
            pos += 1;
            if pos - d_start > 3 || val > 255 {
                return None;
            }
        }
        if pos == d_start {
            return None;
        }
        if octet < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    if pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
        return None;
    }
    Some(pos)
}

fn format_logs_text(logs: &[LogEntry]) -> String {
    let mut out = String::new();
    for entry in logs {
        use std::fmt::Write;
        let _ = writeln!(out, "{} [{}] {}", entry.time, entry.level.tag(), entry.message);
    }
    out
}

#[derive(Clone, Copy, Debug)]
enum LogSpanKind {
    Time,
    Info,
    Ok,
    Warn,
    Body,
}

fn log_highlight_format(
    kind: &LogSpanKind,
    _theme: &Theme,
) -> iced::advanced::text::highlighter::Format<Font> {
    let color = match kind {
        LogSpanKind::Time => COMMENT,
        LogSpanKind::Info => BLUE,
        LogSpanKind::Ok => GREEN,
        LogSpanKind::Warn => YELLOW,
        LogSpanKind::Body => FG_DIM,
    };
    iced::advanced::text::highlighter::Format {
        color: Some(color),
        font: None,
    }
}

struct LogHighlighter {
    current_line: usize,
}

impl iced::advanced::text::Highlighter for LogHighlighter {
    type Settings = ();
    type Highlight = LogSpanKind;
    type Iterator<'a> = std::vec::IntoIter<(std::ops::Range<usize>, Self::Highlight)>;

    fn new(_settings: &Self::Settings) -> Self {
        Self { current_line: 0 }
    }

    fn update(&mut self, _new_settings: &Self::Settings) {}

    fn change_line(&mut self, line: usize) {
        self.current_line = self.current_line.min(line);
    }

    fn highlight_line(&mut self, line: &str) -> Self::Iterator<'_> {
        self.current_line += 1;
        let mut spans = Vec::with_capacity(3);
        let len = line.len();
        if len >= 8
            && line.as_bytes().get(2) == Some(&b':')
            && line.as_bytes().get(5) == Some(&b':')
            && line.is_char_boundary(8)
        {
            spans.push((0..8, LogSpanKind::Time));
            let rest = &line[8..];
            if let Some(tag_rest) = rest.strip_prefix(" [INFO]") {
                let tag_end = 8 + " [INFO]".len();
                spans.push((9..tag_end, LogSpanKind::Info));
                if !tag_rest.is_empty() {
                    spans.push((tag_end..len, LogSpanKind::Body));
                }
            } else if let Some(tag_rest) = rest.strip_prefix(" [OK]") {
                let tag_end = 8 + " [OK]".len();
                spans.push((9..tag_end, LogSpanKind::Ok));
                if !tag_rest.is_empty() {
                    spans.push((tag_end..len, LogSpanKind::Body));
                }
            } else if let Some(tag_rest) = rest.strip_prefix(" [WARN]") {
                let tag_end = 8 + " [WARN]".len();
                spans.push((9..tag_end, LogSpanKind::Warn));
                if !tag_rest.is_empty() {
                    spans.push((tag_end..len, LogSpanKind::Body));
                }
            } else if let Some(tag_rest) = rest.strip_prefix(" [ERROR]") {
                let tag_end = 8 + " [ERROR]".len();
                spans.push((9..tag_end, LogSpanKind::Warn));
                if !tag_rest.is_empty() {
                    spans.push((tag_end..len, LogSpanKind::Body));
                }
            } else if let Some(tag_rest) = rest.strip_prefix(" [ERR]") {
                let tag_end = 8 + " [ERR]".len();
                spans.push((9..tag_end, LogSpanKind::Warn));
                if !tag_rest.is_empty() {
                    spans.push((tag_end..len, LogSpanKind::Body));
                }
            } else if len > 8 {
                spans.push((8..len, LogSpanKind::Body));
            }
        } else if len > 0 {
            spans.push((0..len, LogSpanKind::Body));
        }
        spans.into_iter()
    }

    fn current_line(&self) -> usize {
        self.current_line
    }
}

fn outlined_title<'a>(label: impl Into<String>, size: f32, color: iced::Color) -> Element<'a, Message> {
    let label = label.into();
    let outline = iced::Color::from_rgba(0.0, 0.0, 0.0, 0.82);
    let drop = iced::Color::from_rgba(0.0, 0.0, 0.0, 0.45);
    let layer = |left: f32, top: f32, col: iced::Color| {
        container(text(label.clone()).font(BOLD).size(size).color(col)).padding(Padding {
            top,
            right: (2.0 - left).max(0.0),
            bottom: (2.5 - top).max(0.0),
            left,
        })
    };
    stack![
        layer(2.0, 2.5, drop),
        layer(0.0, 1.0, outline),
        layer(2.0, 1.0, outline),
        layer(1.0, 0.0, outline),
        layer(1.0, 2.0, outline),
        layer(1.0, 1.0, color),
    ]
    .into()
}

fn chip(label: String, color: iced::Color, size: f32) -> Element<'static, Message> {
    container(text(label).font(MONO).size(size).color(color))
        .padding(Padding::from([3, 8]))
        .style(theme::chip_style(color, 6.0))
        .into()
}

fn mode_btn_s<'a>(size: f32, label: &'a str, active: bool, msg: Message) -> Element<'a, Message> {
    button(
        text(label)
            .size(size)
            .wrapping(iced::widget::text::Wrapping::None),
    )
    .padding(Padding::from([5, 11]))
    .style(theme::subtle_btn_style(active, 7.0))
    .on_press(msg)
    .into()
}

fn setting_toggle_s<'a>(
    size: f32,
    label: impl Into<String>,
    val: bool,
    on_toggle: fn(bool) -> Message,
) -> Element<'a, Message> {
    row![
        text(label.into()).size(size).color(FG_DIM),
        Space::new().width(Length::Fill),
        toggler(val)
            .on_toggle(on_toggle)
            .style(theme::tn_toggler_style),
    ]
    .align_y(Alignment::Center)
    .into()
}

fn slider_row_s<'a>(
    size: f32,
    label: String,
    range: std::ops::RangeInclusive<f32>,
    val: f32,
    on_change: fn(f32) -> Message,
    on_release: Option<Message>,
) -> Element<'a, Message> {
    let mut s = slider(range, val, on_change)
        .width(Length::Fill)
        .style(theme::tn_slider_style);
    if let Some(msg) = on_release {
        s = s.on_release(msg);
    }
    column![text(label).size(size).color(FG_DIM), s]
        .spacing(4)
        .into()
}

fn labeled_input_s<'a>(
    meta_size: f32,
    body_size: f32,
    label: impl Into<String>,
    placeholder: &'a str,
    value: &'a str,
    on_input: fn(String) -> Message,
) -> Element<'a, Message> {
    column![
        text(label.into()).size(meta_size).color(FG_MUTED),
        text_input(placeholder, value)
            .on_input(on_input)
            .size(body_size)
            .padding(Padding::from([6, 9]))
            .style(theme::input_style(6.0)),
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}

fn trim_heap() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

fn spawn_on_worker<T: Send + 'static>(
    slot: &std::sync::OnceLock<std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>>,
    name: &'static str,
    f: impl FnOnce() -> T + Send + 'static,
) -> impl std::future::Future<Output = Option<T>> {
    let tx_job = slot.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let _ = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job();
                }
            });
        tx
    });
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    let _ = tx_job.send(Box::new(move || {
        let _ = tx.send(f());
    }));
    async move { rx.await.ok() }
}

fn spawn_ipc<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> impl std::future::Future<Output = Option<T>> {
    static WORKER: std::sync::OnceLock<std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>> =
        std::sync::OnceLock::new();
    spawn_on_worker(&WORKER, "ipc-worker", f)
}

fn spawn_image_work<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> impl std::future::Future<Output = Option<T>> {
    static WORKER: std::sync::OnceLock<std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>> =
        std::sync::OnceLock::new();
    spawn_on_worker(&WORKER, "img-worker", f)
}

fn bg_max_dim(win: Size, monitor_scale: f32) -> u32 {
    let max_side = win.width.max(win.height) * monitor_scale.max(1.0) * 1.2;
    (max_side.ceil() as u32).clamp(1280, 1920)
}

fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> impl std::future::Future<Output = Option<T>> {
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    async move { rx.await.ok() }
}

fn resize_rgba_fast(
    src_rgba: &[u8],
    src_w: u32,
    src_h: u32,
    max_dim: u32,
) -> (u32, u32, Vec<u8>) {
    if src_w <= max_dim && src_h <= max_dim {
        return (src_w, src_h, src_rgba.to_vec());
    }
    let scale = (max_dim as f32 / src_w.max(src_h) as f32).min(1.0);
    let dst_w = ((src_w as f32 * scale).round() as u32).max(1);
    let dst_h = ((src_h as f32 * scale).round() as u32).max(1);
    if let Ok(src_img) = fast_image_resize::images::ImageRef::new(
        src_w,
        src_h,
        src_rgba,
        fast_image_resize::PixelType::U8x4,
    ) {
        let mut dst_img = fast_image_resize::images::Image::new(
            dst_w,
            dst_h,
            fast_image_resize::PixelType::U8x4,
        );
        let mut resizer = fast_image_resize::Resizer::new();
        let opts = fast_image_resize::ResizeOptions::new()
            .resize_alg(fast_image_resize::ResizeAlg::Convolution(
                fast_image_resize::FilterType::Bilinear,
            ));
        if resizer.resize(&src_img, &mut dst_img, &opts).is_ok() {
            return (dst_w, dst_h, dst_img.into_vec());
        }
    }
    if let Some(fallback) = image::RgbaImage::from_raw(src_w, src_h, src_rgba.to_vec()) {
        let resized = image::DynamicImage::ImageRgba8(fallback)
            .resize(max_dim, max_dim, image::imageops::FilterType::Triangle)
            .to_rgba8();
        let (w, h) = resized.dimensions();
        return (w, h, resized.into_raw());
    }
    (src_w, src_h, src_rgba.to_vec())
}

fn decode_to_bg_cache(bytes: &[u8], blur_px: f32, max_dim: u32) -> Result<BgCache, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("Ошибка декодирования: {e}"))?;
    let raw = match img {
        image::DynamicImage::ImageRgba8(buf) => buf,
        other => other.into_rgba8(),
    };
    let (raw_w, raw_h) = raw.dimensions();
    let (sharp_w, sharp_h, sharp_rgba) = resize_rgba_fast(raw.as_raw(), raw_w, raw_h, max_dim);
    drop(raw);
    let (thumb_w, thumb_h, thumb_rgba) = resize_rgba_fast(&sharp_rgba, sharp_w, sharp_h, 320);
    let blur_rgba = blur_rgba_buf(&thumb_rgba, thumb_w, thumb_h, blur_px);

    Ok(BgCache {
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

fn blur_rgba_buf(raw: &[u8], w: u32, h: u32, blur_px: f32) -> Vec<u8> {
    let sigma = (blur_px * 0.35).clamp(0.0, 14.0);
    if sigma < 0.25 {
        return raw.to_vec();
    }
    let Some(img) = image::ImageBuffer::<image::Rgba<u8>, _>::from_raw(w, h, raw) else {
        return raw.to_vec();
    };
    image::imageops::blur(&img, sigma).into_raw()
}
