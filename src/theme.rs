use iced::border::Radius;
use iced::widget::{button, container, slider, text_input, toggler};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

// Tokyo Night Palette
pub const BG_DARK: Color = Color::from_rgb8(0x16, 0x16, 0x1e);
pub const BG: Color = Color::from_rgb8(0x1a, 0x1b, 0x26);
pub const BG_HIGHLIGHT: Color = Color::from_rgb8(0x1f, 0x23, 0x35);
pub const SURFACE: Color = Color::from_rgb8(0x24, 0x28, 0x3b);
pub const FG: Color = Color::from_rgb8(0xc0, 0xca, 0xf5);
pub const FG_DIM: Color = Color::from_rgb8(0xb4, 0xbc, 0xe0);
pub const FG_MUTED: Color = Color::from_rgb8(0x9a, 0xa5, 0xce);
pub const COMMENT: Color = Color::from_rgb8(0x88, 0x92, 0xbd);

pub const BLUE: Color = Color::from_rgb8(0x7a, 0xa2, 0xf7);
pub const CYAN: Color = Color::from_rgb8(0x7d, 0xcf, 0xff);
pub const PURPLE: Color = Color::from_rgb8(0xbb, 0x9a, 0xf7);
pub const GREEN: Color = Color::from_rgb8(0x9e, 0xce, 0x6a);
pub const YELLOW: Color = Color::from_rgb8(0xe0, 0xaf, 0x68);
pub const RED: Color = Color::from_rgb8(0xf7, 0x76, 0x8e);

pub fn with_alpha(c: Color, alpha: f32) -> Color {
    Color {
        a: alpha.clamp(0.0, 1.0),
        ..c
    }
}

pub fn border_subtle() -> Color {
    with_alpha(FG_DIM, 0.14)
}

pub fn border_strong() -> Color {
    with_alpha(FG_DIM, 0.28)
}

pub fn tokyo_night_theme() -> Theme {
    Theme::custom(
        "Tokyo Night".to_string(),
        iced::theme::Palette {
            background: BG,
            text: FG,
            primary: BLUE,
            success: GREEN,
            warning: YELLOW,
            danger: RED,
        },
    )
}

pub fn window_shell_style(radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_t| container::Style {
        background: Some(Background::Color(BG_DARK)),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: Radius::from(radius),
        },
        text_color: Some(FG),
        ..Default::default()
    }
}

pub fn dim_overlay_style(dim_alpha: f32, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_t| container::Style {
        background: Some(Background::Color(with_alpha(BG_DARK, dim_alpha))),
        border: Border {
            radius: Radius::from(radius),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn glass_card_style(alpha: f32, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_t| container::Style {
        background: Some(Background::Color(with_alpha(BG_DARK, (alpha * 0.90).clamp(0.42, 0.94)))),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: Radius::from(radius),
        },
        text_color: Some(FG),
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.34),
            offset: Vector::new(0.0, 6.0),
            blur_radius: 18.0,
        },
        ..Default::default()
    }
}

pub fn modal_backdrop_style(_t: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba8(10, 10, 16, 0.46))),
        ..Default::default()
    }
}

pub fn tooltip_style(_t: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(with_alpha(BG_DARK, 0.94))),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: Radius::from(7.0),
        },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.45),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 12.0,
        },
        text_color: Some(FG),
        ..Default::default()
    }
}

pub fn toast_style(_t: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(with_alpha(BG_HIGHLIGHT, 0.95))),
        border: Border {
            color: with_alpha(BLUE, 0.45),
            width: 1.0,
            radius: Radius::from(8.0),
        },
        text_color: Some(FG),
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.45),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 12.0,
        },
        ..Default::default()
    }
}

pub fn chip_style(color: Color, radius: f32) -> impl Fn(&Theme) -> container::Style {
    move |_t| container::Style {
        background: Some(Background::Color(Color::from_rgba(
            BG_DARK.r * 0.76 + color.r * 0.24,
            BG_DARK.g * 0.76 + color.g * 0.24,
            BG_DARK.b * 0.76 + color.b * 0.24,
            0.86,
        ))),
        border: Border {
            color: with_alpha(color, 0.48),
            width: 1.0,
            radius: Radius::from(radius),
        },
        text_color: Some(color),
        ..Default::default()
    }
}

pub fn nav_btn_style(active: bool, radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if active {
            with_alpha(BLUE, 0.22)
        } else if hovered {
            with_alpha(SURFACE, 0.72)
        } else {
            Color::TRANSPARENT
        };
        let border_col = if active {
            with_alpha(BLUE, 0.50)
        } else if hovered {
            border_subtle()
        } else {
            Color::TRANSPARENT
        };
        let text_col = if active || hovered { FG } else { FG_DIM };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(radius),
            },
            ..Default::default()
        }
    }
}

pub fn accent_btn_style(accent: Color, radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let mix = match status {
            button::Status::Pressed => 0.36,
            button::Status::Hovered => 0.28,
            _ => 0.20,
        };
        button::Style {
            background: Some(Background::Color(Color::from_rgba(
                BG_DARK.r * (1.0 - mix) + accent.r * mix,
                BG_DARK.g * (1.0 - mix) + accent.g * mix,
                BG_DARK.b * (1.0 - mix) + accent.b * mix,
                0.88,
            ))),
            text_color: if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                FG
            } else {
                accent
            },
            border: Border {
                color: with_alpha(accent, 0.55),
                width: 1.0,
                radius: Radius::from(radius),
            },
            ..Default::default()
        }
    }
}

pub fn subtle_btn_style(active: bool, radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if active {
            Color::from_rgba(
                BG_DARK.r * 0.72 + BLUE.r * 0.28,
                BG_DARK.g * 0.72 + BLUE.g * 0.28,
                BG_DARK.b * 0.72 + BLUE.b * 0.28,
                0.90,
            )
        } else if hovered {
            with_alpha(SURFACE, 0.90)
        } else {
            with_alpha(BG_DARK, 0.80)
        };
        let border_c = if active {
            with_alpha(BLUE, 0.62)
        } else if hovered {
            border_strong()
        } else {
            border_subtle()
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active || hovered { FG } else { FG_DIM },
            border: Border {
                color: border_c,
                width: 1.0,
                radius: Radius::from(radius),
            },
            ..Default::default()
        }
    }
}

pub fn node_row_style(selected: bool, radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if selected {
            with_alpha(BLUE, 0.18)
        } else if hovered {
            with_alpha(SURFACE, 0.60)
        } else {
            Color::TRANSPARENT
        };
        let border_c = if selected {
            with_alpha(BLUE, 0.45)
        } else if hovered {
            border_subtle()
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if selected { FG } else { FG_DIM },
            border: Border {
                color: border_c,
                width: 1.0,
                radius: Radius::from(radius),
            },
            ..Default::default()
        }
    }
}

pub fn danger_icon_btn_style(radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                with_alpha(RED, 0.24)
            } else {
                Color::TRANSPARENT
            })),
            text_color: if hovered { RED } else { FG_DIM },
            border: Border {
                color: if hovered {
                    with_alpha(RED, 0.45)
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: Radius::from(radius),
            },
            ..Default::default()
        }
    }
}

pub fn section_card_style() -> impl Fn(&Theme) -> container::Style {
    |_t| container::Style {
        background: Some(Background::Color(with_alpha(BG_DARK, 0.36))),
        border: Border {
            color: border_subtle(),
            width: 1.0,
            radius: Radius::from(9.0),
        },
        text_color: Some(FG),
        ..Default::default()
    }
}

pub fn orb_btn_style(
    color: Color,
    active: bool,
    radius: f32,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let fill_a = if active {
            if hovered { 0.24 } else { 0.14 }
        } else if hovered {
            0.18
        } else {
            0.09
        };
        button::Style {
            background: Some(Background::Color(with_alpha(color, fill_a))),
            text_color: if hovered { FG } else { color },
            border: Border {
                color: with_alpha(color, if hovered { 0.85 } else { 0.62 }),
                width: 2.0,
                radius: Radius::from(radius),
            },
            shadow: Shadow::default(),
            snap: false,
        }
    }
}

pub fn input_style(radius: f32) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_t, status| {
        let focused = matches!(status, text_input::Status::Focused { .. });
        text_input::Style {
            background: Background::Color(with_alpha(BG_DARK, 0.75)),
            border: Border {
                color: if focused { BLUE } else { border_subtle() },
                width: 1.0,
                radius: Radius::from(radius),
            },
            icon: FG_DIM,
            placeholder: COMMENT,
            value: FG,
            selection: with_alpha(BLUE, 0.32),
        }
    }
}

pub fn tn_log_editor_style(
    _t: &Theme,
    _status: iced::widget::text_editor::Status,
) -> iced::widget::text_editor::Style {
    iced::widget::text_editor::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: Border::default(),
        placeholder: COMMENT,
        value: FG_DIM,
        selection: with_alpha(BLUE, 0.34),
    }
}

pub fn tn_slider_style(_t: &Theme, _status: slider::Status) -> slider::Style {
    slider::Style {
        rail: slider::Rail {
            backgrounds: (
                Background::Color(with_alpha(BLUE, 0.78)),
                Background::Color(with_alpha(FG_DIM, 0.22)),
            ),
            width: 4.0,
            border: Border {
                radius: Radius::from(2.0),
                ..Default::default()
            },
        },
        handle: slider::Handle {
            shape: slider::HandleShape::Circle { radius: 6.5 },
            background: Background::Color(BLUE),
            border_width: 2.0,
            border_color: BG_DARK,
        },
    }
}

pub fn tn_pick_list_style(
    _t: &Theme,
    status: iced::widget::pick_list::Status,
) -> iced::widget::pick_list::Style {
    let hovered = matches!(status, iced::widget::pick_list::Status::Hovered);
    let opened = matches!(status, iced::widget::pick_list::Status::Opened { .. });
    iced::widget::pick_list::Style {
        text_color: FG,
        placeholder_color: COMMENT,
        handle_color: FG_DIM,
        background: Background::Color(Color::TRANSPARENT),
        border: Border {
            color: if opened {
                BLUE
            } else if hovered {
                border_strong()
            } else {
                border_subtle()
            },
            width: 1.0,
            radius: Radius::from(6.0),
        },
    }
}

pub fn tn_menu_style(_t: &Theme) -> iced::overlay::menu::Style {
    iced::overlay::menu::Style {
        background: Background::Color(with_alpha(BG, 0.96)),
        border: Border {
            color: border_strong(),
            width: 1.0,
            radius: Radius::from(7.0),
        },
        text_color: FG_DIM,
        selected_text_color: FG,
        selected_background: Background::Color(with_alpha(BLUE, 0.28)),
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.45),
            offset: Vector::new(0.0, 6.0),
            blur_radius: 16.0,
        },
    }
}

pub fn tn_scrollable_style(_t: &Theme, status: iced::widget::scrollable::Status) -> iced::widget::scrollable::Style {
    use iced::widget::scrollable;
    let hovered = matches!(
        status,
        scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. }
    );
    let scroller = scrollable::Scroller {
        background: Background::Color(with_alpha(FG_DIM, if hovered { 0.48 } else { 0.24 })),
        border: Border {
            radius: Radius::from(3.0),
            ..Default::default()
        },
    };
    let rail = scrollable::Rail {
        background: None,
        border: Border::default(),
        scroller,
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(Color::TRANSPARENT),
            border: Border::default(),
            shadow: Shadow::default(),
            icon: FG_DIM,
        },
    }
}

pub fn tn_toggler_style(_t: &Theme, status: toggler::Status) -> toggler::Style {
    let is_toggled = matches!(
        status,
        toggler::Status::Active { is_toggled: true }
            | toggler::Status::Hovered { is_toggled: true }
            | toggler::Status::Disabled { is_toggled: true }
    );
    toggler::Style {
        background: Background::Color(if is_toggled {
            BLUE
        } else {
            with_alpha(SURFACE, 0.85)
        }),
        background_border_width: 1.0,
        background_border_color: if is_toggled { BLUE } else { border_strong() },
        foreground: Background::Color(if is_toggled { BG_DARK } else { FG }),
        foreground_border_width: 0.0,
        foreground_border_color: Color::TRANSPARENT,
        text_color: Some(FG_DIM),
        border_radius: Some(Radius::from(9.0)),
        padding_ratio: 0.16,
    }
}


