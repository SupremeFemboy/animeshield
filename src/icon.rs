use iced::window::{Icon, icon};

/// Renders the Tokyo Night AnimeShield icon into an RGBA8 buffer of size `size x size`.
pub fn render_app_icon_rgba(size: u32, connected_dot: bool) -> Vec<u8> {
    if size == 0 {
        return Vec::new();
    }
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;

    for py in 0..size {
        for px in 0..size {
            // Normalized coordinates in [-1.0, 1.0]
            let nx = ((px as f32 + 0.5) / s) * 2.0 - 1.0;
            let ny = ((py as f32 + 0.5) / s) * 2.0 - 1.0;

            let px_aa = 2.0 / s;

            // 1. Rounded squircle backdrop
            let box_d = sd_rounded_box(nx, ny, 0.88, 0.88, 0.34);
            let bg_cov = smooth_coverage(box_d, px_aa * 1.1);
            if bg_cov <= 0.001 {
                continue;
            }

            let t_y = ((ny + 0.88) / 1.76).clamp(0.0, 1.0);
            // #1f2335 -> #16161e
            let mut r = lerp(31.0, 22.0, t_y);
            let mut g = lerp(35.0, 22.0, t_y);
            let mut b = lerp(53.0, 30.0, t_y);

            // Soft radial blue/cyan aura in center
            let dist_c = (nx * nx + (ny + 0.05) * (ny + 0.05)).sqrt();
            let glow = (1.0 - (dist_c / 0.85)).clamp(0.0, 1.0).powf(2.2) * 0.34;
            r = lerp(r, 122.0, glow);
            g = lerp(g, 162.0, glow);
            b = lerp(b, 247.0, glow);

            // Outer squircle border (#7aa2f7 at 38% alpha)
            let border_cov = smooth_band(box_d, -px_aa * 1.4, px_aa * 0.3, px_aa);
            if border_cov > 0.0 {
                r = lerp(r, 122.0, border_cov * 0.42);
                g = lerp(g, 162.0, border_cov * 0.42);
                b = lerp(b, 247.0, border_cov * 0.42);
            }

            // 2. Shield SDF (aligned to titlebar shield proportions)
            let sh_d = sd_shield(nx, ny);
            let shield_fill_cov = smooth_coverage(sh_d, px_aa * 1.1);
            if shield_fill_cov > 0.0 {
                // Deep dark-blue shield interior (#1a1f36)
                r = lerp(r, 26.0, shield_fill_cov * 0.85);
                g = lerp(g, 33.0, shield_fill_cov * 0.85);
                b = lerp(b, 58.0, shield_fill_cov * 0.85);
            }

            // Shield glowing rim (#7aa2f7 -> #7dcfff gradient)
            let rim_cov = smooth_band(sh_d, -0.065, 0.015, px_aa * 1.1);
            if rim_cov > 0.0 {
                let grad = ((nx + ny + 1.0) * 0.5).clamp(0.0, 1.0);
                let sr = lerp(122.0, 125.0, grad);
                let sg = lerp(162.0, 207.0, grad);
                let sb = lerp(247.0, 255.0, grad);
                r = lerp(r, sr, rim_cov);
                g = lerp(g, sg, rim_cov);
                b = lerp(b, sb, rim_cov);
            }

            // 3. Inner cyber-anime diamond/chevron emblem (#bb9af7 -> #7dcfff)
            let gem_d = sd_diamond(nx, ny + 0.02, 0.22, 0.30);
            let gem_cov = smooth_coverage(gem_d, px_aa * 1.1);
            if gem_cov > 0.0 {
                let grad = ((ny + 0.30) / 0.60).clamp(0.0, 1.0);
                let gr = lerp(125.0, 187.0, grad);
                let gg = lerp(207.0, 154.0, grad);
                let gb = lerp(255.0, 247.0, grad);
                r = lerp(r, gr, gem_cov * 0.92);
                g = lerp(g, gg, gem_cov * 0.92);
                b = lerp(b, gb, gem_cov * 0.92);
            }

            // 4. Optional connected green status dot in bottom-right (for tray icon)
            if connected_dot {
                let dx = nx - 0.56;
                let dy = ny - 0.56;
                let dot_d = (dx * dx + dy * dy).sqrt() - 0.23;
                let ring_cov = smooth_coverage(dot_d - 0.06, px_aa);
                if ring_cov > 0.0 {
                    r = lerp(r, 22.0, ring_cov);
                    g = lerp(g, 22.0, ring_cov);
                    b = lerp(b, 30.0, ring_cov);
                }
                let dot_cov = smooth_coverage(dot_d, px_aa);
                if dot_cov > 0.0 {
                    r = lerp(r, 158.0, dot_cov);
                    g = lerp(g, 206.0, dot_cov);
                    b = lerp(b, 106.0, dot_cov);
                }
            }

            let idx = ((py * size + px) * 4) as usize;
            rgba[idx] = r.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (bg_cov * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    rgba
}

pub fn window_icon() -> Option<Icon> {
    let size = 64u32;
    icon::from_rgba(render_app_icon_rgba(size, false), size, size).ok()
}

#[cfg(target_os = "linux")]
pub fn tray_icon_argb(connected: bool) -> ksni::Icon {
    let size = 32u32;
    let mut data = render_app_icon_rgba(size, connected);
    let (pixels, _) = data.as_chunks_mut::<4>();
    for px in pixels {
        px.rotate_right(1); // RGBA -> ARGB
    }
    ksni::Icon {
        width: size as i32,
        height: size as i32,
        data,
    }
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

fn smooth_coverage(d: f32, aa: f32) -> f32 {
    ((-d / aa) + 0.5).clamp(0.0, 1.0)
}

fn smooth_band(d: f32, min_d: f32, max_d: f32, aa: f32) -> f32 {
    let inner = ((d - min_d) / aa + 0.5).clamp(0.0, 1.0);
    let outer = ((max_d - d) / aa + 0.5).clamp(0.0, 1.0);
    inner.min(outer)
}

fn sd_rounded_box(x: f32, y: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = x.abs() - bx + r;
    let qy = y.abs() - by + r;
    let out_d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    let in_d = qx.max(qy).min(0.0);
    out_d + in_d - r
}

fn sd_diamond(x: f32, y: f32, rx: f32, ry: f32) -> f32 {
    let d = (x.abs() / rx) + (y.abs() / ry) - 1.0;
    d * rx.min(ry) * 0.707
}

fn sd_shield(x: f32, y: f32) -> f32 {
    // 10-vertex symmetric shield polygon matching brand SVG
    const PTS: [(f32, f32); 10] = [
        (0.0, -0.58),
        (0.48, -0.38),
        (0.48, -0.02),
        (0.41, 0.25),
        (0.24, 0.45),
        (0.0, 0.58),
        (-0.24, 0.45),
        (-0.41, 0.25),
        (-0.48, -0.02),
        (-0.48, -0.38),
    ];
    sd_polygon(x, y, &PTS)
}

fn sd_polygon(px: f32, py: f32, poly: &[(f32, f32)]) -> f32 {
    let n = poly.len();
    let mut d2 = f32::MAX;
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let ex = xj - xi;
        let ey = yj - yi;
        let wx = px - xi;
        let wy = py - yi;
        let denom = (ex * ex + ey * ey).max(1e-8);
        let t = ((wx * ex + wy * ey) / denom).clamp(0.0, 1.0);
        let dx = wx - ex * t;
        let dy = wy - ey * t;
        d2 = d2.min(dx * dx + dy * dy);

        let cond = (yi > py) != (yj > py) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi);
        if cond {
            inside = !inside;
        }
        j = i;
    }
    let dist = d2.sqrt();
    if inside { -dist } else { dist }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_non_empty_app_icon() {
        let rgba = render_app_icon_rgba(64, false);
        assert_eq!(rgba.len(), 64 * 64 * 4);
        let center_idx = (32 * 64 + 32) * 4;
        assert!(rgba[center_idx + 3] > 200);
        // Corner should be transparent outside rounded squircle
        assert_eq!(rgba[3], 0);
    }
}
