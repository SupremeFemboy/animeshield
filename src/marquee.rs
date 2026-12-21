use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text::{self, Alignment, LineHeight, Paragraph as _, Shaping, Text, Wrapping};
use iced::advanced::widget::{self, Tree, Widget};
use iced::alignment::Vertical;
use iced::mouse;
use iced::{Color, Element, Font, Length, Pixels, Point, Rectangle, Size, Theme};

const GAP_PX: f32 = 34.0;
const SPEED_PX_PER_SEC: f32 = 28.0;
const PAUSE_SECS: f32 = 1.4;

pub struct MarqueeText {
    content: String,
    size: f32,
    line_height: LineHeight,
    font: Font,
    color: Color,
    phase_secs: f32,
}

#[derive(Default)]
struct MarqueeState {
    cached_content: String,
    cached_size_bits: u32,
    cached_font: Font,
    text_width: f32,
    text_height: f32,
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
        }
    }

    pub fn font(mut self, font: Font) -> Self {
        self.font = font;
        self
    }

    fn make_text(&self) -> Text<&str, Font> {
        Text {
            content: &self.content,
            bounds: Size::new(f32::INFINITY, f32::INFINITY),
            size: Pixels(self.size),
            line_height: self.line_height,
            font: self.font,
            align_x: Alignment::Left,
            align_y: Vertical::Center,
            shaping: Shaping::Advanced,
            wrapping: Wrapping::None,
        }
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
        if state.cached_content != self.content
            || state.cached_size_bits != size_bits
            || state.cached_font != self.font
        {
            let p = <iced::Renderer as text::Renderer>::Paragraph::with_text(self.make_text());
            let min_b = p.min_bounds();
            state.cached_content.clone_from(&self.content);
            state.cached_size_bits = size_bits;
            state.cached_font = self.font;
            state.text_width = min_b.width;
            state.text_height = min_b.height.max(self.line_height.to_absolute(Pixels(self.size)).0);
        }

        let max_w = limits.max().width;
        let width = if max_w.is_finite() {
            max_w
        } else {
            state.text_width
        };
        let height = limits.resolve(Length::Fill, Length::Shrink, Size::new(width, state.text_height)).height;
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
        let overflow = state.text_width - bounds.width;
        let center_y = bounds.y + bounds.height * 0.5;

        let make_owned = || Text {
            content: self.content.clone(),
            bounds: Size::new(f32::INFINITY, bounds.height),
            size: Pixels(self.size),
            line_height: self.line_height,
            font: self.font,
            align_x: Alignment::Left,
            align_y: Vertical::Center,
            shaping: Shaping::Advanced,
            wrapping: Wrapping::None,
        };

        if overflow <= 1.0 {
            text::Renderer::fill_text(
                renderer,
                make_owned(),
                Point::new(bounds.x, center_y),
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

        text::Renderer::fill_text(
            renderer,
            make_owned(),
            Point::new(bounds.x - offset, center_y),
            self.color,
            clip,
        );
        if bounds.x - offset + loop_dist < bounds.x + bounds.width {
            text::Renderer::fill_text(
                renderer,
                make_owned(),
                Point::new(bounds.x - offset + loop_dist, center_y),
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
