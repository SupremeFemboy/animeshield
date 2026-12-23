use std::cell::Cell;

use iced::mouse;
use iced::widget::canvas::{self, Cache, Frame, Geometry, Path, Stroke};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::model::FlagKind;
use crate::theme::BLUE;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Shield,
    Code,
    Minimize,
    Maximize,
    Close,
    Eye { crossed: bool },
    Ping,
    Plus,
    Power,
    Refresh,
    ArrowUp,
    ArrowDown,
    Pencil,
    Sidebar { collapsed: bool },
    Dot,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IconKey {
    kind: IconKind,
    color_bits: [u32; 4],
    stroke_w_bits: u32,
    size_bits: [u32; 2],
}

impl IconKey {
    fn new(kind: IconKind, color: Color, stroke_w: f32, size: Size) -> Self {
        Self {
            kind,
            color_bits: [
                color.r.to_bits(),
                color.g.to_bits(),
                color.b.to_bits(),
                color.a.to_bits(),
            ],
            stroke_w_bits: stroke_w.to_bits(),
            size_bits: [size.width.to_bits(), size.height.to_bits()],
        }
    }
}

#[derive(Default)]
struct IconCacheState {
    cache: Cache,
    key: Cell<Option<IconKey>>,
}

struct VectorIcon {
    kind: IconKind,
    color: Color,
    stroke_w: f32,
}

impl<Message> canvas::Program<Message> for VectorIcon {
    type State = IconCacheState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let key = IconKey::new(self.kind, self.color, self.stroke_w, bounds.size());
        if state.key.get() != Some(key) {
            state.cache.clear();
            state.key.set(Some(key));
        }

        let geom = state.cache.draw(renderer, bounds.size(), |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            let p = |x: f32, y: f32| Point::new((x / 24.0) * w, (y / 24.0) * h);
            let st = Stroke::default()
                .with_width(self.stroke_w)
                .with_color(self.color)
                .with_line_cap(canvas::LineCap::Round)
                .with_line_join(canvas::LineJoin::Round);

        match self.kind {
            IconKind::Shield => {
                let path = Path::new(|b| {
                    b.move_to(p(12.0, 2.0));
                    b.line_to(p(4.0, 5.5));
                    b.line_to(p(4.0, 11.7));
                    b.line_to(p(5.2, 16.5));
                    b.line_to(p(8.0, 20.2));
                    b.line_to(p(12.0, 22.0));
                    b.line_to(p(16.0, 20.2));
                    b.line_to(p(18.8, 16.5));
                    b.line_to(p(20.0, 11.7));
                    b.line_to(p(20.0, 5.5));
                    b.close();
                });
                frame.stroke(&path, st);
            }
            IconKind::Code => {
                let right = Path::new(|b| {
                    b.move_to(p(16.0, 18.0));
                    b.line_to(p(22.0, 12.0));
                    b.line_to(p(16.0, 6.0));
                });
                let left = Path::new(|b| {
                    b.move_to(p(8.0, 6.0));
                    b.line_to(p(2.0, 12.0));
                    b.line_to(p(8.0, 18.0));
                });
                frame.stroke(&right, st);
                frame.stroke(&left, st);
            }
            IconKind::Minimize => {
                let line = Path::line(p(5.0, 12.0), p(19.0, 12.0));
                frame.stroke(&line, st);
            }
            IconKind::Maximize => {
                let rect = Path::rectangle(p(5.5, 5.5), Size::new(w * (13.0 / 24.0), h * (13.0 / 24.0)));
                frame.stroke(&rect, st);
            }
            IconKind::Close => {
                frame.stroke(&Path::line(p(6.0, 6.0), p(18.0, 18.0)), st);
                frame.stroke(&Path::line(p(18.0, 6.0), p(6.0, 18.0)), st);
            }
            IconKind::Eye { crossed } => {
                let cx = w * 0.5;
                let cy = h * 0.5;
                let rx = w * 0.42;
                let ry = h * 0.25;
                let top = Path::new(|b| {
                    for i in 0..=8 {
                        let t = -1.0 + 2.0 * (i as f32 / 8.0);
                        let y_off = ry * (1.0 - t * t);
                        let pt = Point::new(cx + rx * t, cy - y_off);
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                let bot = Path::new(|b| {
                    for i in 0..=8 {
                        let t = -1.0 + 2.0 * (i as f32 / 8.0);
                        let y_off = ry * (1.0 - t * t);
                        let pt = Point::new(cx + rx * t, cy + y_off);
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                frame.stroke(&top, st);
                frame.stroke(&bot, st);
                frame.fill(&Path::circle(Point::new(cx, cy), w * 0.13), self.color);
                if crossed {
                    frame.stroke(&Path::line(p(4.0, 20.0), p(20.0, 4.0)), st);
                }
            }
            IconKind::Ping => {
                let path = Path::new(|b| {
                    b.move_to(p(22.0, 12.0));
                    b.line_to(p(18.0, 12.0));
                    b.line_to(p(15.0, 21.0));
                    b.line_to(p(9.0, 3.0));
                    b.line_to(p(6.0, 12.0));
                    b.line_to(p(2.0, 12.0));
                });
                frame.stroke(&path, st);
            }
            IconKind::Plus => {
                frame.stroke(&Path::line(p(12.0, 5.0), p(12.0, 19.0)), st);
                frame.stroke(&Path::line(p(5.0, 12.0), p(19.0, 12.0)), st);
            }
            IconKind::Power => {
                let c = Point::new(w * 0.5, h * 0.5);
                let rad = w.min(h) * 0.37;
                let steps = 24;
                let start = -std::f32::consts::FRAC_PI_2 + 0.62;
                let end = std::f32::consts::FRAC_PI_2 * 3.0 - 0.62;
                let arc = Path::new(|b| {
                    for i in 0..=steps {
                        let a = start + (end - start) * (i as f32 / steps as f32);
                        let pt = Point::new(c.x + rad * a.cos(), c.y + rad * a.sin());
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                frame.stroke(&arc, st);
                frame.stroke(&Path::line(Point::new(c.x, h * 0.11), c), st);
            }
            IconKind::Refresh => {
                let c = Point::new(w * 0.5, h * 0.5);
                let rad = w.min(h) * 0.34;
                let steps = 20;
                let start = -0.35;
                let end = std::f32::consts::PI * 1.55;
                let arc = Path::new(|b| {
                    for i in 0..=steps {
                        let a = start + (end - start) * (i as f32 / steps as f32);
                        let pt = Point::new(c.x + rad * a.cos(), c.y + rad * a.sin());
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                frame.stroke(&arc, st);
                let tip = Point::new(c.x + rad * start.cos(), c.y + rad * start.sin());
                let arrow = Path::new(|b| {
                    b.move_to(Point::new(tip.x - w * 0.18, tip.y - h * 0.04));
                    b.line_to(tip);
                    b.line_to(Point::new(tip.x - w * 0.02, tip.y - h * 0.20));
                });
                frame.stroke(&arrow, st);
            }
            IconKind::ArrowUp => {
                frame.stroke(&Path::line(p(12.0, 19.0), p(12.0, 5.0)), st);
                let head = Path::new(|b| {
                    b.move_to(p(6.5, 10.5));
                    b.line_to(p(12.0, 5.0));
                    b.line_to(p(17.5, 10.5));
                });
                frame.stroke(&head, st);
            }
            IconKind::ArrowDown => {
                frame.stroke(&Path::line(p(12.0, 5.0), p(12.0, 19.0)), st);
                let head = Path::new(|b| {
                    b.move_to(p(6.5, 13.5));
                    b.line_to(p(12.0, 19.0));
                    b.line_to(p(17.5, 13.5));
                });
                frame.stroke(&head, st);
            }
            IconKind::Pencil => {
                let body = Path::new(|b| {
                    b.move_to(p(15.5, 4.0));
                    b.line_to(p(20.0, 8.5));
                    b.line_to(p(9.0, 19.5));
                    b.line_to(p(4.0, 20.0));
                    b.line_to(p(4.5, 15.0));
                    b.close();
                });
                frame.stroke(&body, st);
                frame.stroke(&Path::line(p(13.2, 6.3), p(17.7, 10.8)), st);
            }
            IconKind::Sidebar { collapsed } => {
                // Rounded outer frame
                let rect = Path::rounded_rectangle(
                    p(3.0, 4.0),
                    Size::new((18.0 / 24.0) * w, (16.0 / 24.0) * h),
                    iced::border::Radius::from(3.0 * (w / 24.0)),
                );
                frame.stroke(&rect, st);
                // Vertical divider line for the sidebar pane
                frame.stroke(&Path::line(p(9.0, 4.0), p(9.0, 20.0)), st);
                if !collapsed {
                    // Subtle filled indicator on left rail when expanded
                    let rail = Path::rounded_rectangle(
                        p(5.0, 6.2),
                        Size::new((2.2 / 24.0) * w, (11.6 / 24.0) * h),
                        iced::border::Radius::from(1.0 * (w / 24.0)),
                    );
                    frame.fill(&rail, self.color);
                } else {
                    // Subtle chevron pointing right when collapsed
                    let chev = Path::new(|b| {
                        b.move_to(p(13.0, 9.5));
                        b.line_to(p(16.0, 12.0));
                        b.line_to(p(13.0, 14.5));
                    });
                    frame.stroke(&chev, st);
                }
            }
            IconKind::Dot => {
                frame.fill(
                    &Path::circle(Point::new(w * 0.5, h * 0.5), w.min(h) * 0.42),
                    self.color,
                );
            }
        }

        });

        vec![geom]
    }
}

pub fn icon<'a, Message: 'a>(kind: IconKind, size: f32, color: Color) -> Element<'a, Message> {
    let stroke_w = if size >= 24.0 { 2.0 } else { 1.6 };
    canvas::Canvas::new(VectorIcon {
        kind,
        color,
        stroke_w,
    })
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .into()
}

#[derive(Default)]
struct FlagCacheState {
    cache: Cache,
    key: Cell<Option<(FlagKind, Size)>>,
}

struct VectorFlag {
    kind: FlagKind,
}

impl<Message> canvas::Program<Message> for VectorFlag {
    type State = FlagCacheState;

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let sz = bounds.size();
        let needs_clear = match state.key.take() {
            Some((prev_kind, prev_sz)) => {
                let same = prev_kind == self.kind && prev_sz == sz;
                state.key.set(Some((if same { prev_kind } else { self.kind.clone() }, sz)));
                !same
            }
            None => {
                state.key.set(Some((self.kind.clone(), sz)));
                true
            }
        };
        if needs_clear {
            state.cache.clear();
        }

        let geom = state.cache.draw(renderer, bounds.size(), |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            let white = Color::from_rgb8(0xf4, 0xf6, 0xfb);

        match self.kind {
            FlagKind::Jp => {
                frame.fill_rectangle(Point::ORIGIN, bounds.size(), white);
                frame.fill(
                    &Path::circle(Point::new(w * 0.5, h * 0.5), h * 0.30),
                    Color::from_rgb8(0xe0, 0x3b, 0x52),
                );
            }
            FlagKind::Sg => {
                frame.fill_rectangle(
                    Point::ORIGIN,
                    Size::new(w, h * 0.5),
                    Color::from_rgb8(0xe3, 0x3b, 0x4b),
                );
                frame.fill_rectangle(Point::new(0.0, h * 0.5), Size::new(w, h * 0.5), white);
                frame.fill(
                    &Path::circle(Point::new(w * 0.26, h * 0.27), h * 0.145),
                    Color::WHITE,
                );
            }
            FlagKind::Fi => {
                frame.fill_rectangle(Point::ORIGIN, bounds.size(), white);
                let blue = Color::from_rgb8(0x2d, 0x62, 0xb8);
                frame.fill_rectangle(Point::new(0.0, h * 0.38), Size::new(w, h * 0.24), blue);
                frame.fill_rectangle(Point::new(w * 0.28, 0.0), Size::new(w * 0.16, h), blue);
            }
            FlagKind::De => {
                let sh = h / 3.0;
                frame.fill_rectangle(Point::ORIGIN, Size::new(w, sh), Color::from_rgb8(0x1f, 0x20, 0x28));
                frame.fill_rectangle(Point::new(0.0, sh), Size::new(w, sh), Color::from_rgb8(0xd8, 0x3b, 0x45));
                frame.fill_rectangle(Point::new(0.0, sh * 2.0), Size::new(w, sh), Color::from_rgb8(0xe8, 0xb8, 0x46));
            }
            FlagKind::Nl => {
                let sh = h / 3.0;
                frame.fill_rectangle(Point::ORIGIN, Size::new(w, sh), Color::from_rgb8(0xc6, 0x33, 0x44));
                frame.fill_rectangle(Point::new(0.0, sh), Size::new(w, sh), white);
                frame.fill_rectangle(Point::new(0.0, sh * 2.0), Size::new(w, sh), Color::from_rgb8(0x2f, 0x5c, 0xa8));
            }
            FlagKind::Us => {
                frame.fill_rectangle(Point::ORIGIN, bounds.size(), white);
                let sh = h / 5.0;
                let red = Color::from_rgb8(0xd6, 0x3b, 0x4b);
                for i in [0, 2, 4] {
                    frame.fill_rectangle(Point::new(0.0, i as f32 * sh), Size::new(w, sh), red);
                }
                frame.fill_rectangle(
                    Point::ORIGIN,
                    Size::new(w * 0.45, h * 0.55),
                    Color::from_rgb8(0x2f, 0x52, 0x99),
                );
            }
            FlagKind::Globe => {
                let c = Point::new(w * 0.5, h * 0.5);
                let rad = h * 0.44;
                let st = Stroke::default().with_width(1.2).with_color(BLUE);
                frame.stroke(&Path::circle(c, rad), st);
                frame.stroke(
                    &Path::line(Point::new(c.x - rad, c.y), Point::new(c.x + rad, c.y)),
                    st,
                );
                frame.stroke(
                    &Path::line(Point::new(c.x, c.y - rad), Point::new(c.x, c.y + rad)),
                    st,
                );
            }
        }

        if !matches!(self.kind, FlagKind::Globe) {
            frame.stroke(
                &Path::rectangle(Point::ORIGIN, bounds.size()),
                Stroke::default()
                    .with_width(0.8)
                    .with_color(Color::from_rgba8(255, 255, 255, 0.16)),
            );
        }

        });

        vec![geom]
    }
}

pub fn flag<'a, Message: 'a>(kind: &FlagKind, width: f32, height: f32) -> Element<'a, Message> {
    canvas::Canvas::new(VectorFlag { kind: kind.clone() })
        .width(Length::Fixed(width))
        .height(Length::Fixed(height))
        .into()
}
