use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text::{self, Alignment, LineHeight, Paragraph as _, Shaping, Text, Wrapping};
use iced::advanced::widget::{self, Tree, Widget};
use iced::alignment::Vertical;
use iced::mouse;
use iced::{Color, Element, Font, Length, Pixels, Point, Rectangle, Size, Theme};

const GAP_PX: f32 = 34.0;
const SPEED_PX_PER_SEC: f32 = 28.0;
const PAUSE_SECS: f32 = 0.6;

pub struct MarqueeText {
    content: String,
    size: f32,
    line_height: LineHeight,
    font: Font,
    color: Color,
    phase_secs: f32,
    active: bool,
}

#[derive(Default)]
struct MarqueeState {
    cached_content: String,
    cached_size_bits: u32,
    cached_font: Font,
    paragraph: Option<<iced::Renderer as text::Renderer>::Paragraph>,
    text_width: f32,
    text_height: f32,
    ellipsis_width_bits: u32,
    ellipsis_paragraph: Option<<iced::Renderer as text::Renderer>::Paragraph>,
}

impl MarqueeText {
    pub fn new(content: String, size: f32, color: Color, phase_secs: f32) -> Self {
        Self {
            content,
            size,
            line_height: LineHeight::default(),
            font: Font::DEFAULT,
            color,
            phase_secs,
            active: false,
        }
    }

    pub fn font(mut self, font: Font) -> Self {
        self.font = font;
        self
    }

    /// When `true`, overflowing text scrolls horizontally; otherwise it is truncated with `…`.
    pub fn active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    fn make_text<'a>(&'a self, content: &'a str) -> Text<&'a str, Font> {
        Text {
            content,
            bounds: Size::new(f32::INFINITY, f32::INFINITY),
            size: Pixels(self.size),
            line_height: self.line_height,
            font: self.font,
            align_x: Alignment::Left,
            align_y: Vertical::Top,
            shaping: Shaping::Advanced,
            wrapping: Wrapping::None,
        }
    }

    fn build_ellipsis(
        &self,
        max_width: f32,
    ) -> <iced::Renderer as text::Renderer>::Paragraph {
        let char_indices: Vec<usize> = self.content.char_indices().map(|(i, _)| i).collect();
        if char_indices.is_empty() || max_width <= 0.0 {
            return <iced::Renderer as text::Renderer>::Paragraph::with_text(self.make_text("…"));
        }
        let mut lo = 0usize;
        let mut hi = char_indices.len();
        let mut best: Option<<iced::Renderer as text::Renderer>::Paragraph> = None;
        let mut buf = String::with_capacity(self.content.len() + '…'.len_utf8());
        while lo <= hi {
            let mid = (lo + hi) / 2;
            buf.clear();
            if mid < char_indices.len() {
                buf.push_str(&self.content[..char_indices[mid]]);
            } else {
                buf.push_str(&self.content);
            }
            buf.push('…');
            let p = <iced::Renderer as text::Renderer>::Paragraph::with_text(self.make_text(&buf));
            if p.min_bounds().width <= max_width {
                best = Some(p);
                lo = mid + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        best.unwrap_or_else(|| {
            <iced::Renderer as text::Renderer>::Paragraph::with_text(self.make_text("…"))
        })
    }
}

impl<Message> Widget<Message, Theme, iced::Renderer> for MarqueeText {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<MarqueeState>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(MarqueeState::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        _renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<MarqueeState>();
        let size_bits = self.size.to_bits();
        let content_changed = state.cached_content != self.content
            || state.cached_size_bits != size_bits
            || state.cached_font != self.font
            || state.paragraph.is_none();
        if content_changed {
            let p = <iced::Renderer as text::Renderer>::Paragraph::with_text(
                self.make_text(&self.content),
            );
            let min_b = p.min_bounds();
            state.cached_content.clone_from(&self.content);
            state.cached_size_bits = size_bits;
            state.cached_font = self.font;
            state.text_width = min_b.width;
            state.text_height = min_b
                .height
                .max(self.line_height.to_absolute(Pixels(self.size)).0);
            state.paragraph = Some(p);
            state.ellipsis_paragraph = None;
        }

        let max_w = limits.max().width;
        let width = if max_w.is_finite() {
            max_w
        } else {
            state.text_width
        };
        let overflow = state.text_width - width;
        if overflow > 1.0 && !self.active {
            let width_bits = width.to_bits();
            if state.ellipsis_paragraph.is_none() || state.ellipsis_width_bits != width_bits {
                state.ellipsis_paragraph = Some(self.build_ellipsis(width));
                state.ellipsis_width_bits = width_bits;
            }
        }
        let height = limits
            .resolve(
                Length::Fill,
                Length::Shrink,
                Size::new(width, state.text_height),
            )
            .height;
        layout::Node::new(Size::new(width, height))
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        _theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let Some(clip) = bounds.intersection(viewport) else {
            return;
        };
        let state = tree.state.downcast_ref::<MarqueeState>();
        let Some(paragraph) = state.paragraph.as_ref() else {
            return;
        };
        let overflow = state.text_width - bounds.width;
        let top_y = bounds.y + (bounds.height - state.text_height) * 0.5;

        if overflow <= 1.0 {
            text::Renderer::fill_paragraph(
                renderer,
                paragraph,
                Point::new(bounds.x, top_y),
                self.color,
                clip,
            );
            return;
        }

        if !self.active {
            let ell = state.ellipsis_paragraph.as_ref().unwrap_or(paragraph);
            text::Renderer::fill_paragraph(
                renderer,
                ell,
                Point::new(bounds.x, top_y),
                self.color,
                clip,
            );
            return;
        }

        let loop_dist = state.text_width + GAP_PX;
        let scroll_secs = loop_dist / SPEED_PX_PER_SEC;
        let cycle = PAUSE_SECS + scroll_secs;
        let t = self.phase_secs.rem_euclid(cycle);
        let offset = if t <= PAUSE_SECS {
            0.0
        } else {
            (t - PAUSE_SECS) * SPEED_PX_PER_SEC
        };

        text::Renderer::fill_paragraph(
            renderer,
            paragraph,
            Point::new(bounds.x - offset, top_y),
            self.color,
            clip,
        );
        if bounds.x - offset + loop_dist < bounds.x + bounds.width {
            text::Renderer::fill_paragraph(
                renderer,
                paragraph,
                Point::new(bounds.x - offset + loop_dist, top_y),
                self.color,
                clip,
            );
        }
    }
}

impl<'a, Message: 'a> From<MarqueeText> for Element<'a, Message> {
    fn from(w: MarqueeText) -> Self {
        Self::new(w)
    }
}
