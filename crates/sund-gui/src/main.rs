//! Sund GUI — a GPUI-based topology editor and simulation frontend.
//!
//! Native workspace with pan/zoom, device placement, cable creation,
//! selection + inspector, per-device console, simulation playback with
//! animated frame dots, and a live event log. Dark ocean theme.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use gpui::{
    App, Bounds, Context, KeyDownEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    Pixels, Point, Render, ScrollEvent, SharedString, Window, WindowBounds, WindowOptions, canvas,
    div, fill, point, prelude::*, px, size,
};
use gpui_platform::application;
use sund_app::{Edit, Studio, demo_spec};
use sund_core::NodeId;

use sund_topology::Endpoint;
mod canvas_view;
mod controls;
mod editor;
mod playback;
mod terminal;
mod theme;
#[derive(Clone, Copy, PartialEq)]
enum Tool {
    Select,
    Place(&'static str),
    Cable,
}

struct Anim {
    from: (f32, f32),
    to: (f32, f32),
    started: Instant,
    duration: Duration,
}

struct SundApp {
    studio: Studio,
    focus: gpui::FocusHandle,
    search: gpui::FocusHandle,
    query: String,
    scroll: gpui::ScrollHandle,
    cursor: usize,
    panel_height: f32,
    pending_port: String,
    speed: usize,
    positions: HashMap<NodeId, (f32, f32)>,
    pan: (f32, f32),
    zoom: f32,
    tool: Tool,
    pending_cable: Option<NodeId>,
    selection: Option<NodeId>,
    group: Vec<NodeId>,
    packet: Option<String>,
    filter: usize,
    rate: Option<u32>,
    library: bool,
    inspector: bool,
    bottom: bool,
    dragging: Option<(NodeId, (f32, f32))>, // node + grab offset
    panning: Option<(f32, f32)>,            // start screen pos
    playing: bool,

    consumed_log: usize,
    anims: Vec<Anim>,
    console_device: Option<NodeId>,
    prompt: String,
    history: Vec<String>,
    index: usize,
    console_out: Vec<SharedString>,
    console_input: String,
    console_focus: bool,
}

impl SundApp {
    fn new(cx: &mut Context<Self>) -> Self {
        let studio = Studio::new(demo_spec()).unwrap();
        let positions = HashMap::new();
        let mut app = SundApp {
            studio,
            focus: cx.focus_handle(),
            search: cx.focus_handle(),
            query: String::new(),
            scroll: gpui::ScrollHandle::new(),
            cursor: 0,
            panel_height: 220.,
            pending_port: String::new(),
            speed: 1,
            positions,
            pan: (190.0, 70.0),
            zoom: 1.0,
            tool: Tool::Select,
            pending_cable: None,
            selection: None,
            group: Vec::new(),
            packet: None,
            filter: 0,
            rate: None,
            library: true,
            inspector: true,
            bottom: true,
            dragging: None,
            panning: None,
            playing: false,

            consumed_log: 0,
            anims: Vec::new(),
            console_device: None,
            prompt: String::new(),
            history: vec![],
            index: 0,
            console_out: vec!["Sund console — select a device, then press Console.".into()],
            console_input: String::new(),
            console_focus: false,
        };
        app.sync();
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
        app
    }
}
impl Render for SundApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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
                    .when(self.library, |el| el.child(self.render_palette(cx)))
                    .child(self.render_canvas(cx, frame))
                    .when(self.inspector, |el| el.child(self.render_inspector(cx))),
            )
            .when(self.bottom, |el| el.child(self.render_bottom(cx)))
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
            |window, cx| {
                cx.new(|cx| {
                    let app = SundApp::new(cx);
                    app.focus.focus(window, cx);
                    app
                })
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
