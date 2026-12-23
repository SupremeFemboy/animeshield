use std::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum TrayCmd {
    ToggleWindow,
    ToggleConnect,
    Quit,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use crate::icon;
    use ksni::blocking::{Handle, TrayMethods};
    use ksni::{MenuItem, Tray, menu::StandardItem};

    struct AnimeShieldTray {
        tx: mpsc::Sender<TrayCmd>,
        connected: bool,
        node_name: String,
        gui_open: bool,
    }

    impl Tray for AnimeShieldTray {
        fn id(&self) -> String {
            "animeshield".into()
        }

        fn title(&self) -> String {
            if self.connected {
                format!("AnimeShield — Подключено ({})", self.node_name)
            } else {
                format!("AnimeShield — Отключено ({})", self.node_name)
            }
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            use std::sync::OnceLock;
            static ICON_OFF: OnceLock<ksni::Icon> = OnceLock::new();
            static ICON_ON: OnceLock<ksni::Icon> = OnceLock::new();
            let cached = if self.connected {
                ICON_ON.get_or_init(|| icon::tray_icon_argb(true))
            } else {
                ICON_OFF.get_or_init(|| icon::tray_icon_argb(false))
            };
            vec![cached.clone()]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            let _ = self.tx.send(TrayCmd::ToggleWindow);
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let win_label = if self.gui_open {
                "Скрыть окно"
            } else {
                "Показать окно"
            };
            let conn_label = if self.connected {
                format!("Отключить ({})", self.node_name)
            } else {
                format!("Подключить ({})", self.node_name)
            };
            vec![
                StandardItem {
                    label: win_label.into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCmd::ToggleWindow);
                    }),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: conn_label,
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCmd::ToggleConnect);
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "Выход".into(),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.tx.send(TrayCmd::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub struct TrayController {
        handle: Option<Handle<AnimeShieldTray>>,
        tx: mpsc::Sender<TrayCmd>,
        last_retry: std::time::Instant,
    }

    impl TrayController {
        pub fn start(
            tx: mpsc::Sender<TrayCmd>,
            connected: bool,
            node_name: String,
            gui_open: bool,
        ) -> Self {
            let tray = AnimeShieldTray {
                tx: tx.clone(),
                connected,
                node_name,
                gui_open,
            };
            let handle = match tray.assume_sni_available(true).spawn() {
                Ok(h) => Some(h),
                Err(e) => {
                    eprintln!("animeshield: failed to spawn tray icon: {e}");
                    None
                }
            };
            Self {
                handle,
                tx,
                last_retry: std::time::Instant::now(),
            }
        }

        pub fn update(&mut self, connected: bool, node_name: &str, gui_open: bool) {
            if self.handle.is_none() && self.last_retry.elapsed() >= std::time::Duration::from_secs(5) {
                self.last_retry = std::time::Instant::now();
                let tray = AnimeShieldTray {
                    tx: self.tx.clone(),
                    connected,
                    node_name: node_name.to_string(),
                    gui_open,
                };
                if let Ok(h) = tray.assume_sni_available(true).spawn() {
                    self.handle = Some(h);
                }
                return;
            }
            if let Some(h) = &self.handle {
                let name = node_name.to_string();
                h.update(move |tray| {
                    tray.connected = connected;
                    tray.node_name = name;
                    tray.gui_open = gui_open;
                });
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use muda::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    fn make_tray_icon(connected: bool) -> Option<Icon> {
        let size = 32u32;
        let mut rgba = vec![0u8; (size * size * 4) as usize];
        let (cr, cg, cb) = if connected {
            (158u8, 206u8, 106u8) // Tokyo Night GREEN
        } else {
            (122u8, 162u8, 247u8) // Tokyo Night BLUE
        };
        let half = size as f32 * 0.5;
        for y in 0..size {
            for x in 0..size {
                let dx = x as f32 + 0.5 - half;
                let dy = y as f32 + 0.5 - half;
                let dist = (dx * dx + dy * dy).sqrt();
                let alpha = if dist <= 11.5 {
                    255u8
                } else if dist <= 13.5 {
                    (((13.5 - dist) / 2.0) * 255.0).clamp(0.0, 255.0) as u8
                } else {
                    0u8
                };
                if alpha > 0 {
                    let i = ((y * size + x) * 4) as usize;
                    rgba[i] = cr;
                    rgba[i + 1] = cg;
                    rgba[i + 2] = cb;
                    rgba[i + 3] = alpha;
                }
            }
        }
        Icon::from_rgba(rgba, size, size).ok()
    }

    pub struct TrayController {
        _tray: Option<TrayIcon>,
        toggle_item: Option<MenuItem>,
        conn_item: Option<MenuItem>,
        last_connected: bool,
    }

    impl TrayController {
        pub fn start(
            tx: mpsc::Sender<TrayCmd>,
            connected: bool,
            node_name: String,
            gui_open: bool,
        ) -> Self {
            let menu = Menu::new();
            let toggle_item = MenuItem::new(
                if gui_open {
                    "Скрыть окно"
                } else {
                    "Показать окно"
                },
                true,
                None,
            );
            let conn_item = MenuItem::new(
                if connected {
                    format!("Отключить ({node_name})")
                } else {
                    format!("Подключить ({node_name})")
                },
                true,
                None,
            );
            let quit_item = MenuItem::new("Выход", true, None);
            let _ = menu.append(&toggle_item);
            let _ = menu.append(&conn_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&quit_item);

            let toggle_id = toggle_item.id().clone();
            let conn_id = conn_item.id().clone();
            let quit_id = quit_item.id().clone();

            let tx_menu = tx.clone();
            MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
                if ev.id == toggle_id {
                    let _ = tx_menu.send(TrayCmd::ToggleWindow);
                } else if ev.id == conn_id {
                    let _ = tx_menu.send(TrayCmd::ToggleConnect);
                } else if ev.id == quit_id {
                    let _ = tx_menu.send(TrayCmd::Quit);
                }
            }));

            let tx_tray = tx;
            TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = ev
                {
                    let _ = tx_tray.send(TrayCmd::ToggleWindow);
                }
            }));

            let mut builder = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(if connected {
                    format!("AnimeShield — Подключено ({node_name})")
                } else {
                    format!("AnimeShield — Отключено ({node_name})")
                });
            if let Some(icon) = make_tray_icon(connected) {
                builder = builder.with_icon(icon);
            }
            let tray = builder.build().ok();

            Self {
                _tray: tray,
                toggle_item: Some(toggle_item),
                conn_item: Some(conn_item),
                last_connected: connected,
            }
        }

        pub fn update(&mut self, connected: bool, node_name: &str, gui_open: bool) {
            if let Some(item) = &self.toggle_item {
                item.set_text(if gui_open {
                    "Скрыть окно"
                } else {
                    "Показать окно"
                });
            }
            if let Some(item) = &self.conn_item {
                item.set_text(if connected {
                    format!("Отключить ({node_name})")
                } else {
                    format!("Подключить ({node_name})")
                });
            }
            if let Some(tray) = &self._tray {
                let _ = tray.set_tooltip(Some(if connected {
                    format!("AnimeShield — Подключено ({node_name})")
                } else {
                    format!("AnimeShield — Отключено ({node_name})")
                }));
                if connected != self.last_connected {
                    self.last_connected = connected;
                    if let Some(icon) = make_tray_icon(connected) {
                        let _ = tray.set_icon(Some(icon));
                    }
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod imp {
    use super::*;

    pub struct TrayController;

    impl TrayController {
        pub fn start(
            _tx: mpsc::Sender<TrayCmd>,
            _connected: bool,
            _node_name: String,
            _gui_open: bool,
        ) -> Self {
            Self
        }

        pub fn update(&mut self, _connected: bool, _node_name: &str, _gui_open: bool) {}
    }
}

pub use imp::TrayController;
