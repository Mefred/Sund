use super::*;
struct Preview(&'static str);
impl Render for Preview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .rounded_md()
            .bg(theme::PANEL_EDGE)
            .p_2()
            .text_color(theme::ACCENT)
            .child(self.0)
    }
}
impl SundApp {
    pub(super) fn render_toolbar(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let playing = self.playing;
        div()
            .flex()
            .gap_2()
            .p_2()
            .bg(theme::PANEL)
            .border_b_1()
            .border_color(theme::PANEL_EDGE)
            .child(
                self.tool_button(cx, if playing { "Pause" } else { "Run" }, |app, cx| {
                    if !app.playing
                        && app.studio.net.pending_events() == 0
                        && app.consumed_log == app.studio.net.log().total()
                    {
                        app.consumed_log = 0;
                    }
                    app.playing = !app.playing;
                    cx.notify();
                }),
            )
            .child(self.tool_button(cx, "Step", |app, cx| {
                app.playing = false;
                app.next_event();

                cx.notify();
            }))
            .child(self.tool_button(cx, "+60s", |a, c| {
                a.playing = false;
                a.anims.clear();
                if !a.studio.skip_minute() {
                    a.notice("Event budget reached before 60 seconds".into());
                }
                a.consumed_log = a.studio.net.log().total();
                c.notify();
            }))
            .child(self.tool_button(cx, "Reset", |app, cx| {
                match Studio::new(app.studio.doc.clone()) {
                    Ok(studio) => app.replace(studio),
                    Err(e) => app.notice(e),
                }
                cx.notify();
            }))
            .child(self.tool_button(cx, "Select", |app, cx| {
                app.tool = Tool::Select;
                cx.notify();
            }))
            .child(self.tool_button(cx, "Library", |a, c| {
                a.library = !a.library;
                c.notify()
            }))
            .child(self.tool_button(cx, "Inspector", |a, c| {
                a.inspector = !a.inspector;
                c.notify()
            }))
            .child(self.tool_button(cx, "Terminal", |a, c| {
                a.bottom = !a.bottom;
                c.notify()
            }))
            .child(self.tool_button(
                cx,
                match self.rate {
                    None => "Auto rate",
                    Some(10) => "10 Mb/s",
                    _ => "100 Mb/s",
                },
                |a, c| {
                    a.rate = match a.rate {
                        None => Some(100),
                        Some(100) => Some(10),
                        _ => None,
                    };
                    c.notify()
                },
            ))
            .child(self.tool_button(cx, "Cable", |app, cx| {
                app.tool = Tool::Cable;
                app.pending_cable = None;
                app.pending_port.clear();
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
                        self.studio.net.now(),
                        self.studio.net.stats().events_processed
                    )))
                    .text_color(theme::TEXT_DIM),
            )
            .into_any_element()
    }

    pub(super) fn tool_button(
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
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |app, _: &MouseDownEvent, _, cx| {
                    f(app, cx);
                }),
            )
            .child(label)
            .into_any_element()
    }

    pub(super) fn render_palette(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let items = sund_topology::catalog::PROFILES.iter().map(|p| {
            (
                p.name,
                p.key,
                match p.kind {
                    "pc" => theme::PC,
                    "switch" | "hub" => theme::SWITCH,
                    _ => theme::ROUTER,
                },
            )
        });
        let mut col = div()
            .id("library")
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_2()
            .w(px(150.))
            .p_2()
            .bg(theme::PANEL)
            .border_r_1()
            .border_color(theme::PANEL_EDGE);
        col = col.child(
            div()
                .text_size(px(11.))
                .text_color(theme::TEXT_DIM)
                .child("DEVICES"),
        );
        col = col.child(
            div()
                .track_focus(&self.search)
                .p_1()
                .rounded_md()
                .bg(theme::BG)
                .text_size(px(12.))
                .cursor_text()
                .child(SharedString::from(if self.query.is_empty() {
                    "Search…".to_string()
                } else {
                    self.query.clone()
                }))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|a, _: &MouseDownEvent, w, c| {
                        a.search.focus(w, c);
                        c.notify()
                    }),
                )
                .on_key_down(cx.listener(|a, e: &KeyDownEvent, w, c| {
                    match e.keystroke.key.as_str() {
                        "escape" => {
                            a.query.clear();
                            a.focus.focus(w, c);
                        }
                        "backspace" => {
                            a.query.pop();
                        }
                        _ => {
                            if let Some(s) = &e.keystroke.key_char {
                                a.query.push_str(s)
                            }
                        }
                    }
                    c.notify()
                })),
        );
        for (label, kind, color) in items {
            if !label.to_lowercase().contains(&self.query.to_lowercase()) {
                continue;
            }
            col = col.child(
                div()
                    .id(kind)
                    .on_drag(kind, |k, _, _, cx| cx.new(|_| Preview(k)))
                    .text_size(px(12.))
                    .px_2()
                    .py_2()
                    .rounded_sm()
                    .bg(theme::PANEL_EDGE)
                    .border_l_2()
                    .border_color(color)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::ACCENT_DIM))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |app, _: &MouseDownEvent, _, cx| {
                            app.tool = Tool::Place(kind);
                            cx.notify();
                        }),
                    )
                    .child(SharedString::from(format!("+ {label}"))),
            );
        }
        col = col
            .child(self.tool_button(cx, "New", |a, c| {
                a.replace(Studio::new(sund_app::empty()).unwrap());
                c.notify()
            }))
            .child(self.tool_button(cx, "Open…", |_, c| Self::open(c)))
            .child(self.tool_button(cx, "Save as…", |a, c| a.save(c)))
            .child(self.tool_button(cx, "Undo", |a, c| {
                a.edit(Edit::Undo);
                c.notify()
            }))
            .child(self.tool_button(cx, "Redo", |a, c| {
                a.edit(Edit::Redo);
                c.notify()
            }))
            .child(self.tool_button(cx, "Duplicate", |a, c| {
                if a.selection.is_some() {
                    a.edit(Edit::Duplicate {
                        names: a.selected_names(),
                    });
                }
                c.notify()
            }))
            .child(self.tool_button(cx, "Delete", |a, c| {
                if a.selection.is_some() {
                    a.edit(Edit::Delete {
                        names: a.selected_names(),
                    });
                }
                c.notify()
            }))
            .child(
                self.tool_button(cx, &format!("Speed {}×", self.speed), |a, c| {
                    a.speed = if a.speed == 4 { 1 } else { a.speed * 2 };
                    c.notify()
                }),
            );
        if self.studio.doc.nodes.is_empty() {
            col = col.child(self.tool_button(cx, "ACL lab", |a, c| {
                match Studio::access_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "DHCP lab", |a, c| {
                match Studio::relay_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "Guarded access", |a, c| {
                match Studio::guarded_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "Routed bundle", |a, c| {
                match Studio::routed_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "DTP and VTP", |a, c| {
                match Studio::trunk_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "MST lab", |a, c| {
                match Studio::mst_lab() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "STP guards", |a, c| {
                match Studio::guards() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
            col = col.child(self.tool_button(cx, "STP lab", |a, c| {
                match Studio::triangle() {
                    Ok(s) => a.replace(s),
                    Err(e) => a.notice(e),
                }
                c.notify()
            }));
        }
        if let Some(activity) = &self.studio.doc.activity {
            col = col.child(div().text_size(px(11.)).child(SharedString::from(format!(
                "{} · Best {}/{} · {} attempts",
                activity.instructions,
                activity.best,
                activity.total(),
                activity.attempts
            ))));
            col = col.child(self.tool_button(cx, "Grade activity", |a, c| {
                let msg = a.studio.grade().unwrap_or_else(|e| e);
                a.bottom = true;
                a.notice(msg);
                a.scroll.scroll_to_bottom();
                c.notify()
            }));
        }
        col.child(
            div()
                .mt_4()
                .text_size(px(11.))
                .text_color(theme::TEXT_DIM)
                .child(SharedString::from(format!(
                    "{} devices, {} links",
                    self.studio.net.node_count(),
                    self.studio.net.links().len()
                ))),
        )
        .into_any_element()
    }

    pub(super) fn render_inspector(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let mut panel = div()
            .id("inspector")
            .overflow_y_scroll()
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
        if let Some(packet) = &self.packet {
            panel = panel.child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::ACCENT)
                    .child(SharedString::from(packet.clone())),
            );
        }
        if let Some(src) = self.pending_cable {
            panel = panel.child(SharedString::from(format!(
                "From {} {} · choose target",
                self.name(src),
                self.pending_port
            )));
        }
        if let Some(id) = self.selection {
            if let Some(device) = self.studio.net.device(id) {
                panel = panel.child(SharedString::from(format!(
                    "{} · {}",
                    device.name(),
                    device.kind_name()
                )));
                if device.is_repeater() {
                    panel = panel.child("Shared 100 Mb/s · half-duplex");
                } else {
                    panel = panel.child(self.tool_button(cx, "Console", move |a, c| {
                        a.bottom = true;
                        a.open_console(id);
                        c.notify()
                    }));
                }
                if device.kind_name() == "PC" {
                    for (label, cmd) in [
                        ("IP address", "ipconfig /ip "),
                        ("DNS server", "ipconfig /dns "),
                        ("Ping", "ping "),
                        ("Lookup", "nslookup "),
                    ] {
                        panel = panel.child(self.tool_button(cx, label, move |a, c| {
                            a.bottom = true;
                            a.open_console(id);
                            a.console_input = cmd.into();
                            a.cursor = cmd.len();
                            c.notify()
                        }));
                    }
                    for (label, cmd) in [
                        ("DHCP", "ipconfig /dhcp"),
                        ("SLAAC", "ipconfig /auto6"),
                        ("DHCPv6", "ipconfig /dhcp6"),
                        ("IPv6 lease", "show ipv6 dhcp interface"),
                    ] {
                        panel = panel.child(self.tool_button(cx, label, move |a, c| {
                            a.bottom = true;
                            a.open_console(id);
                            a.console_input = cmd.into();
                            a.console_submit(c)
                        }));
                    }
                }
                panel = panel.child("Connect interface");
                for (i, p) in device.ports().iter().enumerate() {
                    if let Some(link) = self.studio.net.link_on_port(id, i as u16) {
                        let index = self
                            .studio
                            .net
                            .links()
                            .iter()
                            .position(|l| l.id == link)
                            .unwrap();
                        let label = self
                            .studio
                            .tree_label(id, i as u16)
                            .or_else(|| self.studio.acl_label(id, i as u16))
                            .unwrap_or_else(|| format!("{:?}", device.port_state(i as u16)));
                        panel = panel.child(self.tool_button(
                            cx,
                            &format!("{} {} ×", p.name, label),
                            move |a, c| {
                                a.edit(Edit::Disconnect { index });
                                c.notify()
                            },
                        ));
                    } else if !p.name.starts_with("Serial")
                        && self.studio.net.link_on_port(id, i as u16).is_none()
                    {
                        let port = p.name.clone();
                        panel = panel.child(self.tool_button(cx, &p.name, move |a, c| {
                            if let Some(src) = a.pending_cable.filter(|src| *src != id) {
                                a.connect(src, id, port.clone());
                                a.pending_cable = None;
                            } else {
                                a.pending_cable = Some(id);
                                a.pending_port = port.clone();
                                a.tool = Tool::Select;
                            }
                            c.notify();
                        }));
                    }
                }
            }
        }
        panel.into_any_element()
    }
}
