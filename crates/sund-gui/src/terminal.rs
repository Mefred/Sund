use super::*;
impl SundApp {
    pub(super) fn render_bottom(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let console_lines: Vec<gpui::AnyElement> = self
            .console_out
            .iter()
            .rev()
            .take(200)
            .rev()
            .map(|l| {
                div()
                    .text_size(px(11.))
                    .font_family("monospace")
                    .child(l.clone())
                    .into_any_element()
            })
            .collect();
        let filters = [
            "All", "ARP", "ICMP", "UDP", "DNS", "DHCP", "DHCPv6", "STP", "DTP", "VTP", "CDP",
            "LLDP", "IGMP", "MLD", "QinQ", "ACL", "DROP", "NDP", "ICMPv6", "LACP", "PAgP", "RIP",
            "OSPF", "NAT",
        ];
        let filter = filters[self.filter];
        let log = self.studio.net.log();
        let start = log.total().saturating_sub(300);
        let log_tail: Vec<_> = log
            .since(start)
            .enumerate()
            .filter(|(_, e)| filter == "All" || e.kind.tag() == filter || e.text.contains(filter))
            .map(|(i, e)| {
                let text = e.to_string();
                div()
                    .text_size(px(11.))
                    .font_family("monospace")
                    .text_color(if start + i + 1 == self.consumed_log {
                        theme::ACCENT
                    } else {
                        theme::TEXT_DIM
                    })
                    .cursor_pointer()
                    .child(SharedString::from(text))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |a, _: &MouseDownEvent, _, cx| {
                            a.playing = false;
                            a.consumed_log = start + i;
                            a.next_event();
                            a.inspector = true;
                            cx.notify();
                        }),
                    )
                    .into_any_element()
            })
            .collect();
        let input = self.console_input.clone();
        let focused = self.console_focus;

        div()
            .flex()
            .h(px(self.panel_height))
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
                            .flex()
                            .gap_2()
                            .child("TERMINAL")
                            .child(self.tool_button(cx, "−", |a, c| {
                                a.panel_height = (a.panel_height - 40.).max(140.);
                                c.notify()
                            }))
                            .child(self.tool_button(cx, "+", |a, c| {
                                a.panel_height = (a.panel_height + 40.).min(480.);
                                c.notify()
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .id("output")
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .children(console_lines),
                    )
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
                    .child(div().text_size(px(11.)).text_color(theme::TEXT_DIM).child(
                        self.tool_button(cx, &format!("Events · {filter}"), move |a, c| {
                            a.filter = (a.filter + 1) % filters.len();
                            c.notify()
                        }),
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .id("events")
                            .overflow_y_scroll()
                            .children(log_tail),
                    ),
            )
            .into_any_element()
    }

    fn render_console_input(
        &self,
        cx: &mut Context<Self>,
        input: String,
        focused: bool,
    ) -> gpui::AnyElement {
        let prompt = self.prompt.clone();
        let mut input = input;
        if focused && input.is_char_boundary(self.cursor) {
            input.insert(self.cursor, '▏');
        }
        div()
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_sm()
            .bg(theme::BG)
            .border_1()
            .border_color(if focused {
                theme::ACCENT
            } else {
                theme::PANEL_EDGE
            })
            .track_focus(&self.focus)
            .cursor_text()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _: &MouseDownEvent, w, cx| {
                    app.focus.focus(w, cx);
                    app.console_focus = true;
                    cx.notify();
                }),
            )
            .on_key_down(cx.listener(|app, ev: &KeyDownEvent, _, cx| {
                if !app.console_focus {
                    return;
                }
                let ks = &ev.keystroke;
                let text = &mut app.console_input;
                let i = app.cursor.min(text.len());
                let prev = text[..i].char_indices().next_back().map_or(0, |(i, _)| i);
                let next = text[i..].chars().next().map_or(i, |ch| i + ch.len_utf8());
                match ks.key.as_str() {
                    "left" => app.cursor = prev,
                    "right" => app.cursor = next,
                    "home" => app.cursor = 0,
                    "end" => app.cursor = text.len(),
                    "delete" => {
                        text.replace_range(i..next, "");
                    }

                    "tab" => {
                        app.submit(true);
                        cx.notify();
                    }
                    "up" | "down" => {
                        if ks.key == "up" {
                            app.index = app.index.saturating_sub(1)
                        } else {
                            app.index = (app.index + 1).min(app.history.len())
                        }
                        app.console_input = app.history.get(app.index).cloned().unwrap_or_default();
                        app.cursor = app.console_input.len();
                        cx.notify();
                    }
                    "v" if ks.modifiers.control || ks.modifiers.platform => {
                        if let Some(s) = cx.read_from_clipboard().and_then(|i| i.text()) {
                            text.insert_str(i, &s);
                            app.cursor = i + s.len();
                        }
                        cx.notify();
                    }
                    "c" if ks.modifiers.control || ks.modifiers.platform => {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                            app.console_out
                                .iter()
                                .map(|s| s.as_ref())
                                .collect::<Vec<&str>>()
                                .join("\n"),
                        ));
                    }
                    "enter" if ks.modifiers.shift && text.starts_with("ping ") => {
                        if let Some(id) = app.console_device {
                            let target = text[5..].to_owned();

                            match app.studio.queue_ping(&app.name(id), &target) {
                                Ok(()) => {
                                    app.playing = false;
                                    app.consumed_log = app.studio.net.log().total();
                                    app.console_input.clear();
                                    app.cursor = 0;
                                    app.notice(format!(
                                        "Queued ping to {target}. Choose Run or Step."
                                    ));
                                }
                                Err(e) => app.notice(e),
                            }
                        }
                    }
                    "enter" => app.console_submit(cx),
                    "backspace" => {
                        text.replace_range(prev..i, "");
                        app.cursor = prev;
                        cx.notify();
                    }
                    _ => {
                        if let Some(ch) = &ks.key_char {
                            if !ch.is_empty()
                                && !ks.modifiers.control
                                && !ks.modifiers.alt
                                && !ks.modifiers.platform
                            {
                                text.insert_str(i, ch);
                                app.cursor = i + ch.len();
                                cx.notify();
                            }
                        }
                    }
                }
                cx.notify();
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
impl SundApp {
    pub(super) fn open_console(&mut self, node: NodeId) {
        if self
            .studio
            .net
            .device(node)
            .is_some_and(|d| d.is_repeater())
        {
            self.console_device = None;
            self.console_focus = false;
            self.notice("Unmanaged hub has no console".into());
            return;
        }
        self.console_device = Some(node);
        self.console_focus = true;
        self.console_input.clear();
        self.submit(false);
    }
    pub(super) fn console_submit(&mut self, cx: &mut Context<Self>) {
        self.submit(false);
        cx.notify();
    }
    fn submit(&mut self, tab: bool) {
        let Some(id) = self.console_device else {
            return;
        };
        let line = std::mem::take(&mut self.console_input);
        self.cursor = 0;
        let name = self.name(id);
        match self.studio.terminal(&name, &line, tab) {
            Ok(t) => {
                self.prompt = t.prompt;
                self.console_out = t.output.into_iter().map(SharedString::from).collect();
                self.history = t.history;
                self.scroll.scroll_to_bottom();
                self.index = self.history.len();
                if tab {
                    self.console_input = t.completion.unwrap_or_default();
                    self.cursor = self.console_input.len();
                }
            }
            Err(e) => self.notice(e),
        }
    }
}
