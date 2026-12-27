mod app;
mod crypto;
mod daemon;
mod glass;
mod i18n;
mod icon;
mod icons;
mod marquee;
mod model;
mod storage;
mod theme;
mod themes;
mod tooltip;
mod tray;
mod xray;

use app::AnimeShieldApp;
use iced::{Size, window};

#[cfg(target_os = "linux")]
fn configure_glibc_allocator() {
    // Disable glibc's dynamic M_MMAP_THRESHOLD growth (which climbs to 32 MiB after the
    // first freed wallpaper buffer and traps subsequent 8-32 MiB RGBA buffers inside arenas)
    // and cap per-thread arenas so short-lived decode threads don't hoard 64 MiB each.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 256 * 1024);
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

fn main() -> iced::Result {
    #[cfg(target_os = "linux")]
    configure_glibc_allocator();

    let is_gui_mode = std::env::args().any(|a| a == "--gui");

    if !is_gui_mode {
        if daemon::try_wake_existing_daemon() {
            return Ok(());
        }
        xray::install_signal_handlers();
        daemon::run_headless_daemon();
        return Ok(());
    }

    let (_scale, init_w, init_h) = match daemon::send_cmd(&daemon::DaemonCmd::GetWindowInit) {
        Ok(daemon::DaemonResp::WindowInit {
            monitor_scale,
            init_window_w,
            init_window_h,
        }) => (monitor_scale, init_window_w, init_window_h),
        _ => model::detect_monitor_scale_and_window(),
    };

    let win = window::Settings {
        size: Size::new(init_w, init_h),
        min_size: Some(Size::new(780.0, 520.0)),
        resizable: true,
        decorations: false,
        transparent: true,
        icon: icon::window_icon(),
        #[cfg(target_os = "linux")]
        platform_specific: window::settings::PlatformSpecific {
            application_id: "animeshield".into(),
            ..Default::default()
        },
        ..Default::default()
    };

    iced::application(
        AnimeShieldApp::boot,
        AnimeShieldApp::update,
        AnimeShieldApp::view,
    )
    .title("AnimeShield — Tokyo Night Xray Client")
    .font(include_bytes!("../assets/fonts/CaskaydiaCoveNerdFont-Regular.ttf").as_slice())
    .font(include_bytes!("../assets/fonts/CaskaydiaCoveNerdFont-Bold.ttf").as_slice())
    .default_font(app::APP_FONT)
    .theme(AnimeShieldApp::theme)
    .antialiasing(true)
    .scale_factor(AnimeShieldApp::scale_factor)
    .subscription(AnimeShieldApp::subscription)
    .window(win)
    .run()
}
