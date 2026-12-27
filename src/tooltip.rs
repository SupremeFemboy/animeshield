use iced::advanced::layout::{self, Layout};
use iced::advanced::overlay;
use iced::advanced::renderer;
use iced::advanced::widget::{self, Widget};
use iced::advanced::{Clipboard, Shell};
use iced::mouse;
use iced::widget::{container, text};
use iced::window;
use iced::{Element, Event, Length, Padding, Point, Rectangle, Size, Theme, Vector};
use std::time::{Duration, Instant};

use crate::theme::{self, FG};

pub const TOOLTIP_DELAY: Duration = Duration::from_millis(1300);
const STILL_MOVE_SQ: f32 = 4.0; // 2 px jitter tolerance

/// Wraps `content` with a tooltip that appears only after 1.3s of cursor stillness.
/// Returns `content` unchanged when `enabled` is false.
/// Builds the popup widget tree lazily only when the tooltip is actually open.
pub fn tip<'a, M: 'a>(
    enabled: bool,
    content: impl Into<Element<'a, M>>,
    label: &'static str,
    font_size: f32,
) -> Element<'a, M> {
    if !enabled {
        return content.into();
    }
    Element::new(StillTooltip {
        content: content.into(),
        label,
        font_size,
        tooltip: None,
        delay: TOOLTIP_DELAY,
        gap: 6.0,
    })
}

struct StillTooltip<'a, M> {
    content: Element<'a, M>,
    label: &'static str,
    font_size: f32,
    tooltip: Option<Element<'a, M>>,
    delay: Duration,
    gap: f32,
}

#[derive(Clone, Copy, Debug, Default)]
enum TipState {
    #[default]
    Idle,
    Still {
        pos: Point,
        since: Instant,
    },
    Open {
        pos: Point,
    },
}

impl<'a, M: 'a> Widget<M, Theme, iced::Renderer> for StillTooltip<'a, M> {
    fn children(&self) -> Vec<widget::Tree> {
        vec![widget::Tree::new(&self.content), widget::Tree::empty()]
    }

    fn diff(&self, tree: &mut widget::Tree) {
        if let Some(tip) = self.tooltip.as_ref() {
            tree.diff_children(&[self.content.as_widget(), tip.as_widget()]);
        } else {
            tree.diff_children(&[self.content.as_widget()]);
            if tree.children.len() < 2 {
                tree.children.push(widget::Tree::empty());
            }
        }
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(TipState::default())
    }

    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<TipState>()
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        if matches!(
            event,
            Event::Mouse(_) | Event::Window(window::Event::RedrawRequested(_))
        ) {
            let state = tree.state.downcast_mut::<TipState>();
            let now = Instant::now();
            let over = cursor.position_over(layout.bounds());

            // Close immediately on clicks/scrolls so tooltips never obstruct interaction.
            if matches!(
                event,
                Event::Mouse(
                    mouse::Event::ButtonPressed(_) | mouse::Event::WheelScrolled { .. }
                )
            ) {
                if matches!(*state, TipState::Open { .. }) {
                    shell.invalidate_layout();
                }
                *state = match over {
                    Some(pos) => TipState::Still { pos, since: now },
                    None => TipState::Idle,
                };
                if over.is_some() {
                    shell.request_redraw_at(now + self.delay);
                }
            } else {
                match (*state, over) {
                    (TipState::Idle, Some(pos)) => {
                        *state = TipState::Still { pos, since: now };
                        shell.request_redraw_at(now + self.delay);
                    }
                    (TipState::Still { .. }, None) => {
                        *state = TipState::Idle;
                    }
                    (TipState::Still { pos: prev, since }, Some(pos)) => {
                        let dx = pos.x - prev.x;
                        let dy = pos.y - prev.y;
                        if dx * dx + dy * dy > STILL_MOVE_SQ {
                            *state = TipState::Still { pos, since: now };
                            shell.request_redraw_at(now + self.delay);
                        } else if since.elapsed() >= self.delay {
                            *state = TipState::Open { pos };
                            shell.invalidate_layout();
                        } else {
                            shell.request_redraw_at(now + self.delay - since.elapsed());
                        }
                    }
                    (TipState::Open { .. }, None) => {
                        *state = TipState::Idle;
                        shell.invalidate_layout();
                    }
                    (TipState::Open { pos: prev }, Some(pos)) => {
                        let dx = pos.x - prev.x;
                        let dy = pos.y - prev.y;
                        if dx * dx + dy * dy > STILL_MOVE_SQ {
                            // Reset stillness timer when the cursor moves significantly.
                            *state = TipState::Still { pos, since: now };
                            shell.invalidate_layout();
                            shell.request_redraw_at(now + self.delay);
                        }
                    }
                    (TipState::Idle, None) => {}
                }
            }
        }

        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, iced::Renderer>> {
        let state = tree.state.downcast_ref::<TipState>();
        let (content_tree, tip_tree) = tree.children.split_at_mut(1);
        let content_overlay = self.content.as_widget_mut().overlay(
            &mut content_tree[0],
            layout,
            renderer,
            viewport,
            translation,
        );
        if content_overlay.is_some() {
            return content_overlay;
        }
        let TipState::Open { pos } = *state else {
            return None;
        };
        let popup = self.tooltip.get_or_insert_with(|| {
            container(text(self.label).size(self.font_size).color(FG))
                .padding(Padding::from([6, 10]))
                .max_width(300.0)
                .style(theme::tooltip_style)
                .into()
        });
        tip_tree[0].diff(popup.as_widget());
        let bounds = layout.bounds();
        Some(overlay::Element::new(Box::new(TipOverlay {
            position: Point::new(bounds.x + translation.x, bounds.y + translation.y),
            target_size: bounds.size(),
            cursor_pos: Point::new(pos.x + translation.x, pos.y + translation.y),
            content: popup,
            tree: &mut tip_tree[0],
            gap: self.gap,
            viewport: *viewport,
        })))
    }
}

struct TipOverlay<'a, 'b, M> {
    position: Point,
    target_size: Size,
    cursor_pos: Point,
    content: &'b mut Element<'a, M>,
    tree: &'b mut widget::Tree,
    gap: f32,
    viewport: Rectangle,
}

impl<M> overlay::Overlay<M, Theme, iced::Renderer> for TipOverlay<'_, '_, M> {
    fn layout(&mut self, renderer: &iced::Renderer, bounds: Size) -> layout::Node {
        let max_w = (bounds.width - 16.0).clamp(120.0, 320.0);
        let max_h = (bounds.height - 16.0).max(40.0);
        let node = self.content.as_widget_mut().layout(
            self.tree,
            renderer,
            &layout::Limits::new(Size::ZERO, Size::new(max_w, max_h)),
        );
        let tip_size = node.size();

        let below_y = self.position.y + self.target_size.height + self.gap;
        let above_y = self.position.y - tip_size.height - self.gap;
        let y = if below_y + tip_size.height <= bounds.height - 8.0 {
            below_y
        } else if above_y >= 8.0 {
            above_y
        } else {
            (bounds.height - tip_size.height - 8.0).max(8.0)
        };

        let raw_x = self.cursor_pos.x - tip_size.width * 0.5;
        let x = raw_x.clamp(8.0, (bounds.width - tip_size.width - 8.0).max(8.0));

        node.move_to(Point::new(x.round(), y.round()))
    }

    fn draw(
        &self,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        self.content.as_widget().draw(
            self.tree,
            renderer,
            theme,
            style,
            layout,
            cursor,
            &self.viewport,
        );
    }

    fn mouse_interaction(
        &self,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        mouse::Interaction::None
    }
}
