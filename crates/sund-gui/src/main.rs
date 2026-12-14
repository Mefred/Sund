//! Sund GUI — a GPUI-based topology editor and simulation frontend.
//!
//! Phase 1 scope: canvas with pan/zoom, device placement, cable creation,
//! selection + inspector, per-device console, simulation playback with
//! animated frame dots, and a live event log. Dark ocean theme.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use gpui::{
    canvas, div, fill, point, prelude::*, px, size, App, Bounds, Context,
    KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels, Point,
    Render, ScrollEvent, SharedString, Window, WindowBounds, WindowOptions,
};
use gpui_platform::application;
use sund_core::NodeId;
use sund_devices::{create_device, DeviceKind, DeviceModel};
use sund_ios::session::{CliHost, CliSession};
use sund_ios::Mode;
use sund_sim::{LinkConfig, Network};
use sund_topology::{NodeSpec, TopologySpec};

// ----------------------------------------------------------------------
// Theme — restrained ocean-inspired dark palette (original to Sund)
// ----------------------------------------------------------------------
mod theme {
    pub const BG: gpui::Hsla = gpui::hsla(0.5833, 0.4211, 0.0745, 1.0);
    pub const PANEL: gpui::Hsla = gpui::hsla(0.5833, 0.4074, 0.1059, 1.0);
    pub const PANEL_EDGE: gpui::Hsla = gpui::hsla(0.5833, 0.3488, 0.1686, 1.0);
    pub const TEXT: gpui::Hsla = gpui::hsla(0.5694, 0.2791, 0.8314, 1.0);
    pub const TEXT_DIM: gpui::Hsla = gpui::hsla(0.5853, 0.1741, 0.5157, 1.0);
    pub const ACCENT: gpui::Hsla = gpui::hsla(0.5302, 0.5610, 0.5176, 1.0);
    pub const ACCENT_DIM: gpui::Hsla = gpui::hsla(0.5537, 0.5628, 0.4216, 1.0);
    pub const CABLE: gpui::Hsla = gpui::hsla(0.5760, 0.2603, 0.4294, 1.0);
    pub const SELECT: gpui::Hsla = gpui::hsla(0.1222, 0.7075, 0.5843, 1.0);
    pub const PC: gpui::Hsla = gpui::hsla(0.4087, 0.4522, 0.4510, 1.0);
    pub const SWITCH: gpui::Hsla = gpui::hsla(0.5487, 0.4728, 0.4686, 1.0);
    pub const ROUTER: gpui::Hsla = gpui::hsla(0.0656, 0.5304, 0.5490, 1.0);
    pub const DOT: gpui::Hsla = gpui::hsla(0.5417, 0.5333, 0.9412, 1.0);
}

// ----------------------------------------------------------------------
// Application state
// ----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Tool {
    Select,
    Place(DeviceKind),
    Cable,
}

struct Anim {
    from: (f32, f32),
    to: (f32, f32),
    started: Instant,
    duration: Duration,
}

struct SundApp {
    net: Network,
    positions: HashMap<NodeId, (f32, f32)>,
    pan: (f32, f32),
    zoom: f32,
    tool: Tool,
    pending_cable: Option<NodeId>,
    selection: Option<NodeId>,
    dragging: Option<(NodeId, (f32, f32))>, // node + grab offset
    panning: Option<(f32, f32)>,            // start screen pos
    playing: bool,
    snapshot: Option<sund_sim::Snapshot>,
    consumed_log: usize,
    anims: Vec<Anim>,
    console_device: Option<NodeId>,
    console_session: Option<CliSession>,
    console_out: Vec<SharedString>,
    console_input: String,
    console_focus: bool,
    log_lines: Vec<SharedString>,
}

impl SundApp {
    fn new() -> Self {
        // Start with the two-PC demo so the canvas is never empty.
        let spec = demo_spec();
        let (net, positions) = match spec.build() {
            Ok(mut net) => {
                let mut positions = HashMap::new();
                for (i, name) in ["PC0", "SW0", "PC1"].iter().enumerate() {
                    if let Some(id) = net.node_by_name(name) {
                        positions.insert(id, (120.0 + i as f32 * 240.0, 220.0));
                    }
                }
                let _ = &mut net;
                (net, positions)
            }
            Err(_) => (Network::new(), HashMap::new()),
        };
        let mut app = SundApp {
            net,
            positions,
            pan: (40.0, 20.0),
            zoom: 1.0,
            tool: Tool::Select,
            pending_cable: None,
            selection: None,
            dragging: None,
            panning: None,
            playing: false,
            snapshot: None,
            consumed_log: 0,
            anims: Vec::new(),
            console_device: None,
            console_session: None,
            console_out: vec!["Sund console — select a device, then press Console.".into()],
            console_input: String::new(),
            console_focus: false,
            log_lines: Vec::new(),
        };
        app.refresh_log();
        app
    }

    fn refresh_log(&mut self) {
        let entries: Vec<SharedString> = self
            .net
            .log()
            .entries()
            .skip(self.consumed_log)
            .map(|e| SharedString::from(e.to_string()))
            .collect();
        self.consumed_log += entries.len();
        self.log_lines.extend(entries);
        if self.log_lines.len() > 500 {
            let drop = self.log_lines.len() - 500;
            self.log_lines.drain(0..drop);
        }
    }

    fn world_of(&self, pos: Point<Pixels>) -> (f32, f32) {
        (
            (pos.x.as_f32() - self.pan.0) / self.zoom,
            (pos.y.as_f32() - self.pan.1) / self.zoom,
        )
    }

    fn device_at(&self, world: (f32, f32)) -> Option<NodeId> {
        // Devices are 76x48 world boxes centered on their position.
        for (id, (x, y)) in &self.positions {
            if world.0 >= x - 38.0
                && world.0 <= x + 38.0
                && world.1 >= y - 24.0
                && world.1 <= y + 24.0
            {
                return Some(*id);
            }
        }
        None
    }

    fn add_device(&mut self, kind: DeviceKind, world: (f32, f32)) {
        let name = format!(
            "{}{}",
            match kind {
                DeviceKind::Pc => "PC",
                DeviceKind::Switch => "SW",
                DeviceKind::Router => "R",
                _ => "D",
            },
            self.net.node_count() + 1
        );
        let model = match kind {
            DeviceKind::Switch => DeviceModel::Switch2960 {
                fast_ports: 8,
                gig_uplinks: 1,
            },
            DeviceKind::Router => DeviceModel::Router2911 {
                gig_ports: 2,
                serial_ports: 2,
            },
            _ => DeviceModel::Pc,
        };
        if let Ok(id) = self.net.add_node(name.clone(), |id, name| {
            create_device(kind, &model, id, name)
        }) {
            self.positions.insert(id, world);
            self.selection = Some(id);
        }
    }

    fn connect(&mut self, a: NodeId, b: NodeId) {
        // First free port on each side.
        let (pa, pb) = {
            let da = self.net.device(a).map(|d| d.ports().to_vec());
            let db = self.net.device(b).map(|d| d.ports().to_vec());
            let free = |node: NodeId, ports: Option<Vec<sund_sim::device::PortDesc>>| -> Option<u16> {
                let ports = ports?;
                (0..ports.len() as u16)
                    .find(|p| self.net.link_on_port(node, *p).is_none())
            };
            let pa = free(a, da);
            let pb = free(b, db);
            (pa, pb)
        };
        if let (Some(pa), Some(pb)) = (pa, pb) {
            let _ = self.net.connect((a, pa), (b, pb), LinkConfig::ethernet(100_000_000));
            self.refresh_log();
        }
    }

    fn tick(&mut self, cx: &mut Context<Self>) {
        if self.playing {
            self.net.run_for(Duration::from_millis(2));
            self.spawn_anims_from_log();
            self.refresh_log();
        }
        // Retire finished anims.
        let now = Instant::now();
        self.anims.retain(|a| now.duration_since(a.started) < a.duration * 2);
        cx.notify();
    }

    fn spawn_anims_from_log(&mut self) {
        let log = self.net.log();
        let total = log.len();
        // Walk the newly appended entries.
        let start = self.consumed_log;
        let _ = total;
        for e in log.entries().skip(start) {
            if e.kind == sund_sim::LogKind::FrameTx {
                if let (Some(node_id), Some(port)) = (e.node, e.port) {
                    // Find the far end of this link and its position.
                    if let Some(link_id) = self.net.link_on_port(node_id, port) {
                        let link = self.net.links().iter().find(|l| l.id == link_id);
                        if let Some(link) = link {
                            let end = if link.a.0 == node_id.0 { link.b } else { link.a };
                            if let (Some(p1), Some(p2)) = (
                                self.positions.get(&node_id),
                                self.positions.get(&NodeId(end.0)),
                            ) {
                                let bytes = 100.0;
                                let bw = link.config.bandwidth_bps as f64;
                                let ser_ms =
                                    (bytes * 8.0 / bw * 1000.0).max(0.05);
                                self.anims.push(Anim {
                                    from: *p1,
                                    to: *p2,
                                    started: Instant::now(),
                                    duration: Duration::from_millis(
                                        (ser_ms.max(60.0)).min(400.0) as u64,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    fn open_console(&mut self, node: NodeId) {
        let mut host = GuiHost {
            net: &mut self.net,
            node,
            out: Vec::new(),
        };
        self.console_session = Some(CliSession::for_device(&mut host));
        self.console_out.extend(host.out.into_iter().map(SharedString::from));
        self.console_device = Some(node);
        self.console_focus = true;
        self.console_out
            .push(format!("— console: {} —", self.net.node_name(node)).into());
    }

    fn console_submit(&mut self, cx: &mut Context<Self>) {
        let line = std::mem::take(&mut self.console_input);
        if line.trim().is_empty() {
            return;
        }
        if let Some(node) = self.console_device {
            self.console_out.push(format!("> {line}").into());
            let mut host = GuiHost {
                net: &mut self.net,
                node,
                out: Vec::new(),
            };
            if let Some(sess) = self.console_session.as_mut() {
                sess.execute(&mut host, &line);
            }
            let done = matches!(
                self.console_session.as_ref().map(|s| s.mode()),
                Some(Mode::UserExec) | Some(Mode::PrivExec) | Some(Mode::PcConsole)
            ) && host.out.iter().any(|l| l == "Goodbye.");
            self.console_out
                .extend(host.out.into_iter().map(SharedString::from));
            self.refresh_log();
            let _ = done;
        }
        if self.console_out.len() > 800 {
            let drop = self.console_out.len() - 800;
            self.console_out.drain(0..drop);
        }
        cx.notify();
    }
}

fn demo_spec() -> TopologySpec {
    TopologySpec::new("two-pcs")
        .with_node(NodeSpec {
            name: "PC0".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.1 255.255.255.0".into()],
        })
        .with_node(NodeSpec::new("SW0", "switch"))
        .with_node(NodeSpec {
            name: "PC1".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.2 255.255.255.0".into()],
        })
        .with_link(sund_topology::LinkSpec {
            a: sund_topology::Endpoint::new("PC0", "Fa0"),
            b: sund_topology::Endpoint::new("SW0", "Fa0/1"),
            bandwidth_bps: None,
            latency_us: None,
        })
        .with_link(sund_topology::LinkSpec {
            a: sund_topology::Endpoint::new("SW0", "Fa0/2"),
            b: sund_topology::Endpoint::new("PC1", "Fa0"),
            bandwidth_bps: None,
            latency_us: None,
        })
}

// ----------------------------------------------------------------------
// CLI host bridge
// ----------------------------------------------------------------------

struct GuiHost<'a> {
    net: &'a mut Network,
    node: NodeId,
    out: Vec<String>,
}

impl<'a> CliHost for GuiHost<'a> {
    fn network(&mut self) -> &mut Network {
        self.net
    }
    fn node(&mut self) -> NodeId {
        self.node
    }
    fn write_line(&mut self, line: &str) {
        self.out.push(line.to_string());
    }
}

// ----------------------------------------------------------------------
// Rendering
// ----------------------------------------------------------------------

impl Render for SundApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Drive the sim on a timer while playing. The loop exits when the
        // window closes (entity gone).
        if self.playing {
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(30))
                        .await;
                    if this.update(cx, |app, cx| app.tick(cx)).is_err() {
                        break;
                    }
                }
            })
            .detach();
        }

        let frame = self.build_frame_data();

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme::BG)
            .text_color(theme::TEXT)
            .font_family("System")
            .child(self.render_toolbar(cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(self.render_palette(cx))
                    .child(self.render_canvas(cx, frame))
                    .child(self.render_inspector(cx)),
            )
            .child(self.render_bottom(cx))
    }
}

/// Plain data handed to the paint closure (no borrows across the closure).
struct FrameData {
    links: Vec<((f32, f32), (f32, f32))>,
    devices: Vec<(NodeId, (f32, f32), &'static str, String, gpui::Hsla)>,
    anims: Vec<((f32, f32), (f32, f32), f32)>, // from, to, progress
    pending: Option<((f32, f32), (f32, f32))>,
    pan: (f32, f32),
    zoom: f32,
}

impl SundApp {
    fn build_frame_data(&self) -> FrameData {
        let links = self
            .net
            .links()
            .iter()
            .filter_map(|l| {
                let a = self.positions.get(&NodeId(l.a.0))?;
                let b = self.positions.get(&NodeId(l.b.0))?;
                Some((*a, *b))
            })
            .collect();
        let devices = self
            .positions
            .iter()
            .map(|(id, p)| {
                let d = self.net.device(*id);
                let kind_color = match d.map(|d| d.kind_name()) {
                    Some("Router") => theme::ROUTER,
                    Some("Switch") => theme::SWITCH,
                    _ => theme::PC,
                };
                (
                    *id,
                    *p,
                    d.map(|d| d.kind_name()).unwrap_or("?"),
                    self.net.node_name(*id).to_string(),
                    kind_color,
                )
            })
            .collect();
        let now = Instant::now();
        let anims = self
            .anims
            .iter()
            .map(|a| {
                let t = (now.duration_since(a.started).as_secs_f64()
                    / a.duration.as_secs_f64())
                .clamp(0.0, 1.0) as f32;
                (a.from, a.to, t)
            })
            .collect();
        let pending = self
            .pending_cable
            .and_then(|id| self.positions.get(&id).map(|p| (*p, p.clone())))
            .or(self
                .pending_cable
                .and_then(|id| self.positions.get(&id).copied())
                .map(|p| (p, p)));
        FrameData {
            links,
            devices,
            anims,
            pending,
            pan: self.pan,
            zoom: self.zoom,
        }
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let playing = self.playing;
        div()
            .flex()
            .gap_2()
            .p_2()
            .bg(theme::PANEL)
            .border_b_1()
            .border_color(theme::PANEL_EDGE)
            .child(self.tool_button(cx, if playing { "Pause" } else { "Run" }, |app, cx| {
                app.playing = !app.playing;
                if app.playing && app.snapshot.is_none() {
                    app.snapshot = Some(app.net.snapshot());
                }
                cx.notify();
            }))
            .child(self.tool_button(cx, "Step", |app, cx| {
                app.net.step();
                app.spawn_anims_from_log();
                app.refresh_log();
                cx.notify();
            }))
            .child(self.tool_button(cx, "Reset", |app, cx| {
                if let Some(snap) = app.snapshot.take() {
                    app.net.restore(snap);
                }
                app.playing = false;
                app.anims.clear();
                app.consumed_log = 0;
                app.log_lines.clear();
                app.refresh_log();
                cx.notify();
            }))
            .child(self.tool_button(cx, "Select", |app, cx| {
                app.tool = Tool::Select;
                cx.notify();
            }))
            .child(self.tool_button(cx, "+ PC", |app, cx| {
                app.tool = Tool::Place(DeviceKind::Pc);
                cx.notify();
            }))
            .child(self.tool_button(cx, "+ Switch", |app, cx| {
                app.tool = Tool::Place(DeviceKind::Switch);
                cx.notify();
            }))
            .child(self.tool_button(cx, "+ Router", |app, cx| {
                app.tool = Tool::Place(DeviceKind::Router);
                cx.notify();
            }))
            .child(self.tool_button(cx, "Cable", |app, cx| {
                app.tool = Tool::Cable;
                app.pending_cable = None;
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .child(SharedString::from(format!(
                        "tool: {}   zoom: {:.1}x   sim: {}   events: {}",
                        match self.tool {
                            Tool::Select => "select".to_string(),
                            Tool::Place(k) => format!("place {:?}", k).to_lowercase(),
                            Tool::Cable => "cable".to_string(),
                        },
                        self.zoom,
                        self.net.now(),
                        self.net.stats().events_processed
                    )))
                    .text_color(theme::TEXT_DIM),
            )
            .into_any_element()
    }

    fn tool_button(
        &self,
        cx: &mut Context<Self>,
        label: &str,
        f: impl Fn(&mut Self, &mut Context<Self>) + 'static,
    ) -> gpui::AnyElement {
        let label = SharedString::from(label.to_string());
        div()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(theme::PANEL_EDGE)
            .text_size(px(12.))
            .cursor_pointer()
            .hover(|s| s.bg(theme::ACCENT_DIM))
            .on_mouse_down(MouseButton::Left, cx.listener(move |app, _: &MouseDownEvent, _, cx| {
                f(app, cx);
            }))
            .child(label)
            .into_any_element()
    }

    fn render_palette(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let items = vec![
            ("PC", DeviceKind::Pc, theme::PC),
            ("Switch", DeviceKind::Switch, theme::SWITCH),
            ("Router", DeviceKind::Router, theme::ROUTER),
        ];
        let mut col = div().flex().flex_col().gap_2().w(px(150.)).p_2().bg(theme::PANEL).border_r_1().border_color(theme::PANEL_EDGE);
        col = col.child(
            div()
                .text_size(px(11.))
                .text_color(theme::TEXT_DIM)
                .child("DEVICES"),
        );
        for (label, kind, color) in items {
            col = col.child(
                div()
                    .px_2()
                    .py_2()
                    .rounded_sm()
                    .bg(theme::PANEL_EDGE)
                    .border_l_2()
                    .border_color(color)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::ACCENT_DIM))
                    .on_mouse_down(MouseButton::Left, cx.listener(move |app, _: &MouseDownEvent, _, cx| {
                        app.tool = Tool::Place(kind);
                        cx.notify();
                    }))
                    .child(SharedString::from(format!("+ {label}"))),
            );
        }
        col.child(
            div()
                .mt_4()
                .text_size(px(11.))
                .text_color(theme::TEXT_DIM)
                .child(SharedString::from(format!(
                    "{} devices, {} links",
                    self.net.node_count(),
                    self.net.links().len()
                ))),
        )
        .into_any_element()
    }

    fn render_canvas(&self, cx: &mut Context<Self>, frame: FrameData) -> gpui::AnyElement {
        let frame2 = FrameData {
            links: frame.links.clone(),
            devices: frame.devices.clone(),
            anims: frame.anims.clone(),
            pending: frame.pending,
            pan: frame.pan,
            zoom: frame.zoom,
        };
        div()
            .flex_1()
            .relative()
            .bg(theme::BG)
            .overflow_hidden()
            .child(
                canvas(
                    move |bounds, _, _| bounds,
                    move |bounds, _, window, app| {
                        let pan = frame2.pan;
                        let zoom = frame2.zoom;
                        let to_screen = |w: (f32, f32)| {
                            point(px(w.0 * zoom + pan.0), px(w.1 * zoom + pan.1))
                        };
                        // Grid dots every 32 world px.
                        let step = 32.0 * zoom;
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
                        for (a, b) in &frame2.links {
                            let pa = to_screen(*a);
                            let pb = to_screen(*b);
                            window.paint_quad(fill(
                                Bounds::new(
                                    point(px(pa.x.as_f32().min(pb.x.as_f32()) - 1.0), px(pa.y.as_f32().min(pb.y.as_f32()) - 1.0)),
                                    size(
                                        px((pa.x.as_f32() - pb.x.as_f32()).abs() + 2.0),
                                        px((pa.y.as_f32() - pb.y.as_f32()).abs() + 2.0),
                                    ),
                                ),
                                theme::CABLE,
                            ));
                            // Line is approximated by the bounding box quad for v1;
                            // draw a proper path for diagonal links:
                            let mut builder = gpui::PathBuilder::stroke(px(2.0));
                            builder.move_to(pa);
                            builder.line_to(pb);
                            if let Ok(path) = builder.build() {
                                window.paint_path(path, theme::CABLE);
                            }
                        }
                        // Pending cable.
                        if let Some((a, _)) = frame2.pending {
                            let pa = to_screen(a);
                            let mut builder = gpui::PathBuilder::stroke(px(2.0));
                            builder.move_to(pa);
                            if let Ok(path) = builder.build() {
                                window.paint_path(path, theme::SELECT);
                            }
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
                        for (id, world, kind, name, color) in &frame2.devices {
                            let s = to_screen(*world);
                            let w = 76.0 * zoom;
                            let h = 48.0 * zoom;
                            let b = Bounds::new(
                                point(px(s.x.as_f32() - w / 2.0), px(s.y.as_f32() - h / 2.0)),
                                size(px(w), px(h)),
                            );
                            window.paint_quad(gpui::quad(
                                b,
                                px(6.0),
                                *color,
                                px(1.5),
                                theme::PANEL_EDGE,
                                Default::default(),
                            ));
                            let _ = id;
                            // Label: shape kind and name as separate lines.
                            for (i, part) in [kind.to_string(), name.clone()]
                                .into_iter()
                                .enumerate()
                            {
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
                                    point(
                                        px(s.x.as_f32() - w / 2.0 + 8.0),
                                        px(s.y.as_f32() - h / 2.0 + 6.0 + 13.0 * i as f32),
                                    ),
                                    px(13.0),
                                    gpui::TextAlign::Left,
                                    None,
                                    window,
                                    app,
                                );
                            }
                        }
                    },
                )
                .size_full(),
            )
            .on_mouse_down(MouseButton::Left, cx.listener(|app, ev: &MouseDownEvent, _, cx| {
                let world = app.world_of(ev.position);
                match app.tool {
                    Tool::Select => {
                        if let Some(id) = app.device_at(world) {
                            app.selection = Some(id);
                            let p = app.positions[&id];
                            app.dragging = Some((id, (world.0 - p.0, world.1 - p.1)));
                        } else {
                            app.selection = None;
                            app.panning = Some((ev.position.x.as_f32(), ev.position.y.as_f32()));
                        }
                    }
                    Tool::Place(kind) => {
                        app.add_device(kind, world);
                    }
                    Tool::Cable => {
                        if let Some(id) = app.device_at(world) {
                            match app.pending_cable {
                                None => app.pending_cable = Some(id),
                                Some(first) if first != id => {
                                    app.connect(first, id);
                                    app.pending_cable = None;
                                }
                                _ => app.pending_cable = None,
                            }
                        }
                    }
                }
                cx.notify();
            }))
            .on_mouse_move(cx.listener(|app, ev: &MouseMoveEvent, _, cx| {
                if let Some((id, offset)) = app.dragging {
                    let world = app.world_of(ev.position);
                    app.positions.insert(id, (world.0 - offset.0, world.1 - offset.1));
                    cx.notify();
                } else if let Some(start) = app.panning {
                    app.pan.0 += ev.position.x.as_f32() - start.0;
                    app.pan.1 += ev.position.y.as_f32() - start.1;
                    app.panning = Some((ev.position.x.as_f32(), ev.position.y.as_f32()));
                    cx.notify();
                }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(|app, _: &MouseUpEvent, _, cx| {
                app.dragging = None;
                app.panning = None;
                cx.notify();
            }))
            .on_scroll(cx.listener(|app, ev: &ScrollEvent, _, cx| {
                let delta = ev.delta.pixel_delta(px(10.0));
                let factor = if delta.y.as_f32() > 0.0 { 1.1 } else { 1.0 / 1.1 };
                app.zoom = (app.zoom * factor).clamp(0.3, 3.0);
                cx.notify();
            }))
            .into_any_element()
    }

    fn render_inspector(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_2()
            .w(px(230.))
            .p_2()
            .bg(theme::PANEL)
            .border_l_1()
            .border_color(theme::PANEL_EDGE);
        panel = panel.child(
            div()
                .text_size(px(11.))
                .text_color(theme::TEXT_DIM)
                .child("INSPECTOR"),
        );
        match self.selection {
            None => {
                panel = panel.child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::TEXT_DIM)
                        .child("Nothing selected."),
                );
            }
            Some(id) => {
                let name = self.net.node_name(id).to_string();
                let info = self
                    .net
                    .device(id)
                    .map(|d| {
                        let ports: Vec<String> = d
                            .ports()
                            .iter()
                            .enumerate()
                            .map(|(i, p)| {
                                let linked = self.net.link_on_port(id, i as u16).is_some();
                                format!(
                                    "  {} {} [{}]",
                                    p.name,
                                    p.default_bandwidth_bps,
                                    if linked { "linked" } else { "free" }
                                )
                            })
                            .collect();
                        format!("{} ({})\n{}", name, d.kind_name(), ports.join("\n"))
                    })
                    .unwrap_or_default();
                panel = panel
                    .child(div().text_size(px(13.)).child(SharedString::from(info)))
                    .child(self.tool_button(cx, "Console", |app, cx| {
                        if let Some(id) = app.selection {
                            app.open_console(id);
                        }
                        cx.notify();
                    }));
            }
        }
        panel.into_any_element()
    }

    fn render_bottom(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let console_lines: Vec<gpui::AnyElement> = self
            .console_out
            .iter()
            .rev()
            .take(12)
            .rev()
            .map(|l| {
                div()
                    .text_size(px(11.))
                    .font_family("monospace")
                    .child(l.clone())
                    .into_any_element()
            })
            .collect();
        let log_tail: Vec<gpui::AnyElement> = self
            .net
            .log()
            .recent(14)
            .into_iter()
            .map(|e| {
                div()
                    .text_size(px(11.))
                    .font_family("monospace")
                    .text_color(theme::TEXT_DIM)
                    .child(SharedString::from(e.to_string()))
                    .into_any_element()
            })
            .collect();
        let input = self.console_input.clone();
        let focused = self.console_focus;

        div()
            .flex()
            .h(px(200.))
            .border_t_1()
            .border_color(theme::PANEL_EDGE)
            .bg(theme::PANEL)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .p_2()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::TEXT_DIM)
                            .child("CONSOLE"),
                    )
                    .child(div().flex().flex_col().flex_1().overflow_hidden().children(console_lines))
                    .child(self.render_console_input(cx, input, focused)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .p_2()
                    .border_l_1()
                    .border_color(theme::PANEL_EDGE)
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme::TEXT_DIM)
                            .child("EVENT LOG"),
                    )
                    .child(div().flex().flex_col().flex_1().overflow_hidden().children(log_tail)),
            )
            .into_any_element()
    }

    fn render_console_input(
        &self,
        cx: &mut Context<Self>,
        input: String,
        focused: bool,
    ) -> gpui::AnyElement {
        let prompt = self
            .console_session
            .as_ref()
            .map(|s| match s.mode() {
                Mode::GlobalConfig => "(config)# ".to_string(),
                Mode::IfConfig(_) => "(config-if)# ".to_string(),
                Mode::DhcpPoolConfig => "(config-dhcp)# ".to_string(),
                Mode::LineConfig => "(config-line)# ".to_string(),
                Mode::VlanConfig(_) => "(config-vlan)# ".to_string(),
                Mode::PrivExec => "# ".to_string(),
                Mode::UserExec | Mode::PcConsole => "> ".to_string(),
            })
            .unwrap_or_else(|| "—".to_string());
        div()
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(theme::BG)
            .border_1()
            .border_color(if focused { theme::ACCENT } else { theme::PANEL_EDGE })
            .cursor_text()
            .on_mouse_down(MouseButton::Left, cx.listener(|app, _: &MouseDownEvent, _, cx| {
                app.console_focus = true;
                cx.notify();
            }))
            .on_key_down(cx.listener(|app, ev: &KeyDownEvent, _, cx| {
                if !app.console_focus {
                    return;
                }
                let ks = &ev.keystroke;
                match ks.key.as_str() {
                    "enter" => app.console_submit(cx),
                    "backspace" => {
                        app.console_input.pop();
                        cx.notify();
                    }
                    _ => {
                        if let Some(ch) = &ks.key_char {
                            if !ch.is_empty()
                                && !ks.modifiers.control
                                && !ks.modifiers.alt
                                && !ks.modifiers.platform
                            {
                                app.console_input.push_str(ch);
                                cx.notify();
                            }
                        }
                    }
                }
            }))
            .child(
                div()
                    .text_size(px(12.))
                    .font_family("monospace")
                    .text_color(theme::ACCENT)
                    .child(SharedString::from(prompt)),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .font_family("monospace")
                    .text_color(theme::TEXT)
                    .child(SharedString::from(if input.is_empty() {
                        "type a command…".to_string()
                    } else {
                        input
                    })),
            )
            .into_any_element()
    }
}

fn main() {
    application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(gpui::TitlebarOptions {
                    title: Some("Sund — Network Simulation".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |_, cx| cx.new(|_| SundApp::new()),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
