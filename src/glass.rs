use iced::advanced::image::{self, Handle, Image};
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::Renderer as _;
use iced::advanced::widget::{self, Tree, Widget};
use iced::advanced::{Clipboard, Shell};
use iced::border::Radius;
use iced::mouse;
use iced::{Background, Border, Color, Element, Event, Length, Point, Rectangle, Shadow, Size, Theme, Vector};

use crate::model::BgFitMode;
use crate::theme::{self, BG_DARK};

#[derive(Clone)]
pub struct GlassCtx {
    pub window_size: Size,
    pub blur_handle: Option<Handle>,
    pub img_size: Size,
    pub fit_mode: BgFitMode,
    pub panel_alpha: f32,
    pub bg_dim: f32,
    pub corner_radius: f32,
}

impl GlassCtx {
    fn image_rect(&self) -> Rectangle {
        let w = self.window_size.width.max(1.0);
        let h = self.window_size.height.max(1.0);
        if self.img_size.width <= 0.0 || self.img_size.height <= 0.0 {
            return Rectangle::new(Point::ORIGIN, Size::new(w, h));
        }
        let img_aspect = self.img_size.width / self.img_size.height;
        let win_aspect = w / h;
        let (draw_w, draw_h) = match self.fit_mode {
            BgFitMode::Cover => {
                if img_aspect > win_aspect {
                    (h * img_aspect, h)
                } else {
                    (w, w / img_aspect)
                }
            }
            BgFitMode::Contain => {
                if img_aspect > win_aspect {
                    (w, w / img_aspect)
                } else {
                    (h * img_aspect, h)
                }
            }
        };
        Rectangle::new(
            Point::new((w - draw_w) * 0.5, (h - draw_h) * 0.5),
            Size::new(draw_w, draw_h),
        )
    }
}

pub struct GlassPanel<'a, Message> {
    content: Element<'a, Message, Theme, iced::Renderer>,
    ctx: GlassCtx,
    radius: f32,
    is_card: bool,
    glow: Option<Color>,
    width: Length,
    height: Length,
}

impl<'a, Message> GlassPanel<'a, Message> {
    pub fn new(
        content: impl Into<Element<'a, Message, Theme, iced::Renderer>>,
        ctx: GlassCtx,
        radius: f32,
        is_card: bool,
    ) -> Self {
        Self {
            content: content.into(),
            ctx,
            radius,
            is_card,
            glow: None,
            width: Length::Fill,
            height: Length::Shrink,
        }
    }

    pub fn glow(mut self, color: Color) -> Self {
        self.glow = Some(color);
        self
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.width = width.into();
        self
    }

    pub fn height(mut self, height: impl Into<Length>) -> Self {
        self.height = height.into();
        self
    }
}

impl<Message> Widget<Message, Theme, iced::Renderer> for GlassPanel<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> widget::tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        Size::new(self.width, self.height)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let limits = limits.width(self.width).height(self.height);
        let child = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, &limits);
        let size = limits.resolve(self.width, self.height, child.size());
        layout::Node::with_children(size, vec![child])
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        if let Some(child_layout) = layout.children().next() {
            self.content.as_widget_mut().operate(
                &mut tree.children[0],
                child_layout,
                renderer,
                operation,
            );
        }
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        if let Some(child_layout) = layout.children().next() {
            self.content.as_widget_mut().update(
                &mut tree.children[0],
                event,
                child_layout,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        if let Some(child_layout) = layout.children().next() {
            self.content.as_widget().mouse_interaction(
                &tree.children[0],
                child_layout,
                cursor,
                viewport,
                renderer,
            )
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let Some(visible) = bounds.intersection(viewport) else {
            return;
        };

        let rad = Radius::from(self.radius);

        // 1. Subtle drop shadow for cards (or unclipped circular glow for the orb)
        if let Some(glow_col) = self.glow {
            renderer::Renderer::fill_quad(
                renderer,
                Quad {
                    bounds,
                    border: Border {
                        radius: rad,
                        ..Default::default()
                    },
                    shadow: Shadow {
                        color: glow_col,
                        offset: Vector::ZERO,
                        blur_radius: 26.0,
                    },
                    snap: false,
                },
                Background::Color(Color::TRANSPARENT),
            );
        } else if self.is_card {
            renderer::Renderer::fill_quad(
                renderer,
                Quad {
                    bounds,
                    border: Border {
                        radius: rad,
                        ..Default::default()
                    },
                    shadow: Shadow {
                        color: Color::from_rgba8(0, 0, 0, 0.34),
                        offset: Vector::new(0.0, 6.0),
                        blur_radius: 16.0,
                    },
                    snap: false,
                },
                Background::Color(Color::TRANSPARENT),
            );
        }

        // 2. Blurred wallpaper slice clipped strictly to this panel's rounded bounds
        if let Some(blur_handle) = &self.ctx.blur_handle {
            let img_rect = self.ctx.image_rect();
            let mut img = Image::new(blur_handle.clone());
            img.border_radius = rad;
            image::Renderer::draw_image(renderer, img, img_rect, visible);
        }

        // 3. Draw dark glass tint + border + children on a NEW layer above the image
        // (iced_wgpu batches quads before images within the same layer)
        let fill_alpha = if self.is_card {
            (self.ctx.panel_alpha * 0.88).clamp(0.15, 0.94)
        } else {
            self.ctx.panel_alpha.clamp(0.15, 0.95)
        };
        let dim_alpha = self.ctx.bg_dim.clamp(0.0, 0.85);
        let combined_alpha = 1.0 - (1.0 - fill_alpha) * (1.0 - dim_alpha);

        renderer.with_layer(visible, |renderer| {
            renderer::Renderer::fill_quad(
                renderer,
                Quad {
                    bounds,
                    border: Border {
                        color: if self.is_card {
                            theme::border_subtle()
                        } else {
                            theme::border_strong()
                        },
                        width: 1.0,
                        radius: rad,
                    },
                    shadow: Shadow::default(),
                    snap: false,
                },
                Background::Color(theme::with_alpha(BG_DARK, combined_alpha)),
            );

            // 4. Render child widgets on top
            if let Some(child_layout) = layout.children().next() {
                self.content.as_widget().draw(
                    &tree.children[0],
                    renderer,
                    theme,
                    style,
                    child_layout,
                    cursor,
                    viewport,
                );
            }
        });
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<iced::advanced::overlay::Element<'b, Message, Theme, iced::Renderer>> {
        let child_layout = layout.children().next()?;
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            child_layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message: 'a> From<GlassPanel<'a, Message>> for Element<'a, Message> {
    fn from(panel: GlassPanel<'a, Message>) -> Self {
        Self::new(panel)
    }
}
