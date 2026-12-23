use super::editor::snap;
use super::*;
/// Plain data handed to the paint closure (no borrows across the closure).
pub(super) struct FrameData {
    links: Vec<((f32, f32), (f32, f32), String, String, bool)>,
    devices: Vec<(NodeId, (f32, f32), &'static str, String, gpui::Hsla)>,
    anims: Vec<((f32, f32), (f32, f32), f32)>, // from, to, progress
    pending: Option<(f32, f32)>,
    pan: (f32, f32),
    zoom: f32,
}

impl SundApp {
    pub(super) fn build_frame_data(&self) -> FrameData {
        let links = self
            .studio
            .net
            .links()
            .iter()
            .filter_map(|l| {
                let a = self.positions.get(&NodeId(l.a.0))?;
                let b = self.positions.get(&NodeId(l.b.0))?;
                let end = |(i, p)| {
                    let d = self.studio.net.device(NodeId(i))?;
                    let blocked = self.studio.blocked(NodeId(i), p);
                    Some((
                        d.ports()[p as usize]
                            .name
                            .replace("FastEthernet", "Fa")
                            .replace("GigabitEthernet", "Gi")
                            + if blocked { " · STP" } else { "" },
                        d.port_state(p).ios_status() == ("up", "up") && !blocked,
                    ))
                };
                let (pa, up) = end(l.a)?;
                let (pb, other) = end(l.b)?;
                Some((*a, *b, pa, pb, up && other))
            })
            .collect();
        let devices = self
            .positions
            .iter()
            .map(|(id, p)| {
                let d = self.studio.net.device(*id);
                let kind_color = match d.map(|d| d.kind_name()) {
                    Some("Router") => theme::ROUTER,
                    Some("Switch" | "Hub") => theme::SWITCH,
                    _ => theme::PC,
                };
                (
                    *id,
                    *p,
                    d.map(|d| d.kind_name()).unwrap_or("?"),
                    self.studio.net.node_name(*id).to_string(),
                    if self.selection == Some(*id) || self.group.contains(id) {
                        theme::ACCENT
                    } else {
                        kind_color
                    },
                )
            })
            .collect();
        let now = Instant::now();
        let anims = self
            .anims
            .iter()
            .filter(|a| a.started <= now)
            .map(|a| {
                let t = (now.duration_since(a.started).as_secs_f64() / a.duration.as_secs_f64())
                    .clamp(0.0, 1.0) as f32;
                (a.from, a.to, t)
            })
            .collect();
        let pending = self
            .pending_cable
            .and_then(|id| self.positions.get(&id).copied());
        FrameData {
            links,
            devices,
            anims,
            pending,
            pan: self.pan,
            zoom: self.zoom,
        }
    }

    pub(super) fn render_canvas(
        &self,
        cx: &mut Context<Self>,
        frame: FrameData,
    ) -> gpui::AnyElement {
        let frame2 = frame;
        div()
            .flex_1()
            .relative()
            .on_drop(cx.listener(|a, kind: &&'static str, w, c| {
                a.add_device(kind, a.world_of(w.mouse_position()));
                c.notify()
            }))
            .bg(theme::BG)
            .overflow_hidden()
            .child(
                canvas(
                    move |bounds, _, _| bounds,
                    move |bounds, _, window, app| {
                        let pan = frame2.pan;
                        let zoom = frame2.zoom;
                        let to_screen =
                            |w: (f32, f32)| point(px(w.0 * zoom + pan.0), px(w.1 * zoom + pan.1));
                        // Grid dots every 20 world px.
                        let step = 20.0 * zoom;
                        let ox = pan.0 % step;
                        let oy = pan.1 % step;
                        let mut gx = ox;
                        while gx < bounds.right().as_f32() {
                            let mut gy = oy;
                            while gy < bounds.bottom().as_f32() {
                                window.paint_quad(fill(
                                    Bounds::new(point(px(gx), px(gy)), size(px(1.5), px(1.5))),
                                    theme::PANEL_EDGE,
                                ));
                                gy += step;
                            }
                            gx += step;
                        }
                        // Cables.
                        for (a, b, la, lb, up) in &frame2.links {
                            let pa = to_screen(*a);
                            let pb = to_screen(*b);
                            let mut builder = gpui::PathBuilder::stroke(px(2.0));
                            builder.move_to(pa);
                            builder.line_to(pb);
                            if let Ok(path) = builder.build() {
                                window.paint_path(
                                    path,
                                    if *up { theme::CABLE } else { theme::SELECT },
                                );
                                for (t, label) in [(0.28, la), (0.72, lb)] {
                                    let at =
                                        to_screen((a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t));
                                    let run = gpui::TextRun {
                                        len: label.len(),
                                        font: Default::default(),
                                        color: theme::TEXT,
                                        background_color: None,
                                        underline: None,
                                        strikethrough: None,
                                    };
                                    let line = window.text_system().shape_line(
                                        SharedString::from(label.clone()),
                                        px(10.),
                                        &[run],
                                        None,
                                    );
                                    let _ = line.paint(
                                        point(at.x - px(10.), at.y - px(17.)),
                                        px(12.),
                                        gpui::TextAlign::Left,
                                        None,
                                        window,
                                        app,
                                    );
                                }
                            }
                        }
                        // Pending cable.
                        if let Some(a) = frame2.pending {
                            let pa = to_screen(a);
                            window.paint_quad(gpui::quad(
                                Bounds::new(
                                    point(pa.x - px(44. * zoom), pa.y - px(30. * zoom)),
                                    size(px(88. * zoom), px(60. * zoom)),
                                ),
                                px(8.),
                                theme::SELECT,
                                px(1.),
                                theme::SELECT,
                                Default::default(),
                            ));
                        }
                        // Frame animation dots.
                        for (from, to, t) in &frame2.anims {
                            let wx = from.0 + (to.0 - from.0) * t;
                            let wy = from.1 + (to.1 - from.1) * t;
                            let s = to_screen((wx, wy));
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(px(s.x.as_f32() - 4.0), px(s.y.as_f32() - 4.0)),
                                    size(px(8.0), px(8.0)),
                                ),
                                theme::DOT,
                            ));
                        }
                        // Devices.
                        for (_, world, kind, name, color) in &frame2.devices {
                            let s = to_screen(*world);
                            let rect = |x: f32, y: f32, w: f32, h: f32| {
                                Bounds::new(
                                    point(s.x + px(x * zoom), s.y + px(y * zoom)),
                                    size(px(w * zoom), px(h * zoom)),
                                )
                            };
                            let radius = if *kind == "Router" { 20. } else { 5. };
                            window.paint_quad(gpui::quad(
                                rect(-31., -19., 62., 38.),
                                px(radius * zoom),
                                theme::PANEL,
                                px(2.),
                                *color,
                                Default::default(),
                            ));
                            match *kind {
                                "Hub" => {
                                    window.paint_quad(fill(rect(-24., -7., 48., 2.), *color));
                                    for col in 0..8 {
                                        window.paint_quad(fill(
                                            rect(-24. + col as f32 * 6., 0., 4., 6.),
                                            *color,
                                        ));
                                    }
                                }
                                "Switch" => {
                                    for col in 0..6 {
                                        for row in 0..2 {
                                            window.paint_quad(fill(
                                                rect(
                                                    -23. + col as f32 * 8.,
                                                    -7. + row as f32 * 9.,
                                                    5.,
                                                    5.,
                                                ),
                                                *color,
                                            ));
                                        }
                                    }
                                }
                                "Router" => {
                                    for (dx, dy) in [(1., 0.), (-1., 0.), (0., 1.), (0., -1.)] {
                                        let mut path = gpui::PathBuilder::stroke(px(2.));
                                        let at = |u: f32, v: f32| {
                                            point(
                                                s.x + px((u * dx - v * dy) * zoom),
                                                s.y + px((u * dy + v * dx) * zoom),
                                            )
                                        };
                                        path.move_to(at(3., 0.));
                                        path.line_to(at(13., 0.));
                                        path.line_to(at(9., -4.));
                                        path.move_to(at(13., 0.));
                                        path.line_to(at(9., 4.));
                                        if let Ok(p) = path.build() {
                                            window.paint_path(p, *color);
                                        }
                                    }
                                }
                                _ => {
                                    for r in [
                                        rect(-15., -7., 8., 3.),
                                        rect(-7., -2., 8., 3.),
                                        rect(-15., 3., 8., 3.),
                                        rect(-6., 19., 12., 5.),
                                        rect(-16., 24., 32., 2.),
                                    ] {
                                        window.paint_quad(fill(r, *color));
                                    }
                                }
                            }
                            {
                                let part = name.clone();
                                let runs = [gpui::TextRun {
                                    len: part.len(),
                                    font: gpui::Font::default(),
                                    color: theme::TEXT,
                                    background_color: None,
                                    underline: None,
                                    strikethrough: None,
                                }];
                                let line = window.text_system().shape_line(
                                    SharedString::from(part),
                                    px(11.0 * zoom),
                                    &runs,
                                    None,
                                );
                                let _ = line.paint(
                                    point(s.x - line.width / 2., s.y + px(28. * zoom)),
                                    px(13.0),
                                    gpui::TextAlign::Left,
                                    None,
                                    window,
                                    app,
                                );
                            }
                        }
                        frame2.minimap(bounds, window);
                    },
                )
                .size_full(),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, ev: &MouseDownEvent, window, cx| {
                    app.focus.focus(window, cx);
                    let world = app.world_of(ev.position);
                    match app.tool {
                        Tool::Select => {
                            if let Some(id) = app.device_at(world) {
                                if ev.modifiers.shift {
                                    if let Some(prev) = app.selection.filter(|prev| *prev != id) {
                                        app.group.retain(|n| *n != id);
                                        app.group.push(prev);
                                    }
                                } else if app.selection != Some(id) {
                                    app.group.clear();
                                }
                                app.selection = Some(id);
                                app.packet = None;
                                app.open_console(id);
                                let p = app.positions[&id];
                                app.dragging = Some((id, (world.0 - p.0, world.1 - p.1)));
                            } else {
                                app.selection = None;
                                app.group.clear();
                                app.panning =
                                    Some((ev.position.x.as_f32(), ev.position.y.as_f32()));
                            }
                        }
                        Tool::Place(kind) => {
                            app.add_device(kind, world);
                        }
                        Tool::Cable => {
                            if let Some(id) = app.device_at(world) {
                                app.selection = Some(id);
                                match app.pending_cable {
                                    None => app.pending_cable = Some(id),
                                    Some(first) if first != id => {
                                        app.connect(first, id, String::new());
                                        app.pending_cable = None;
                                    }
                                    _ => app.pending_cable = None,
                                }
                            }
                        }
                    }
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(|app, ev: &MouseMoveEvent, _, cx| {
                if let Some((id, offset)) = app.dragging {
                    let world = app.world_of(ev.position);
                    let (x, y) = app.positions[&id];
                    let dx = world.0 - offset.0 - x;
                    let dy = world.1 - offset.1 - y;
                    for other in app.group.iter().chain([&id]) {
                        let point = app.positions.get_mut(other).unwrap();
                        point.0 += dx;
                        point.1 += dy;
                    }
                    cx.notify();
                } else if let Some(start) = app.panning {
                    app.pan.0 += ev.position.x.as_f32() - start.0;
                    app.pan.1 += ev.position.y.as_f32() - start.1;
                    app.panning = Some((ev.position.x.as_f32(), ev.position.y.as_f32()));
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|app, _: &MouseUpEvent, _, cx| {
                    if let Some((id, _)) = app.dragging.take() {
                        let (x, y) = app.positions[&id];
                        let name = app.name(id);
                        let pos = (snap(x), snap(y));
                        if app.studio.doc.positions[&name] != pos {
                            app.edit(Edit::Move {
                                positions: app
                                    .group
                                    .iter()
                                    .chain([&id])
                                    .map(|i| {
                                        let (x, y) = app.positions[i];
                                        (app.name(*i), (snap(x), snap(y)))
                                    })
                                    .collect(),
                            });
                        }
                    }
                    app.sync();
                    app.panning = None;
                    cx.notify();
                }),
            )
            .on_scroll(cx.listener(|app, ev: &ScrollEvent, _, cx| {
                let delta = ev.delta.pixel_delta(px(10.0));
                let factor = if delta.y.as_f32() > 0.0 {
                    1.1
                } else {
                    1.0 / 1.1
                };
                app.zoom = (app.zoom * factor).clamp(0.3, 3.0);
                cx.notify();
            }))
            .into_any_element()
    }
}

impl FrameData {
    fn minimap(&self, bounds: Bounds<Pixels>, window: &mut Window) {
        if self.devices.is_empty() || bounds.size.width < px(400.) {
            return;
        }
        let left = bounds.right() - px(160.);
        let top = bounds.bottom() - px(96.);
        let panel = Bounds::new(point(left, top), size(px(144.), px(80.)));
        window.paint_quad(gpui::quad(
            panel,
            px(6.),
            theme::PANEL,
            px(1.),
            theme::PANEL_EDGE,
            Default::default(),
        ));
        let (mut x, mut y) = (
            (bounds.origin.x.as_f32() - self.pan.0) / self.zoom,
            (bounds.origin.y.as_f32() - self.pan.1) / self.zoom,
        );
        let (mut xmax, mut ymax) = (
            x + bounds.size.width.as_f32() / self.zoom,
            y + bounds.size.height.as_f32() / self.zoom,
        );
        let view = ((x, y), (xmax, ymax));
        for (_, p, ..) in &self.devices {
            x = x.min(p.0);
            y = y.min(p.1);
            xmax = xmax.max(p.0);
            ymax = ymax.max(p.1);
        }
        let scale = (128. / (xmax - x)).min(64. / (ymax - y));
        let at = |(u, v): (f32, f32)| {
            point(
                left + px(72. + (u - (x + xmax) / 2.) * scale),
                top + px(40. + (v - (y + ymax) / 2.) * scale),
            )
        };
        window.paint_quad(fill(
            Bounds::from_corners(at(view.0), at(view.1)),
            theme::PANEL_EDGE,
        ));
        for (a, b, ..) in &self.links {
            let mut line = gpui::PathBuilder::stroke(px(1.));
            line.move_to(at(*a));
            line.line_to(at(*b));
            if let Ok(p) = line.build() {
                window.paint_path(p, theme::CABLE);
            }
        }
        for (_, p, ..) in &self.devices {
            window.paint_quad(fill(
                Bounds::new(at(*p) - point(px(2.), px(2.)), size(px(4.), px(4.))),
                theme::ACCENT,
            ));
        }
    }
}
