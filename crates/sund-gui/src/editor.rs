use super::*;
pub(super) fn snap(n: f32) -> i32 {
    (n / 20.).round() as i32 * 20
}
impl SundApp {
    pub(super) fn world_of(&self, pos: Point<Pixels>) -> (f32, f32) {
        (
            (pos.x.as_f32() - self.pan.0) / self.zoom,
            (pos.y.as_f32() - self.pan.1) / self.zoom,
        )
    }

    pub(super) fn device_at(&self, world: (f32, f32)) -> Option<NodeId> {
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

    pub(super) fn selected_names(&self) -> Vec<String> {
        self.selection
            .into_iter()
            .chain(self.group.iter().copied())
            .map(|id| self.name(id))
            .collect()
    }
    pub(super) fn name(&self, id: NodeId) -> String {
        self.studio.doc.nodes[id.0 as usize].name.clone()
    }
    pub(super) fn sync(&mut self) {
        self.positions = self
            .studio
            .doc
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let (x, y) = self.studio.doc.positions[&n.name];
                (NodeId(i as u32), (x as f32, y as f32))
            })
            .collect();
    }
    pub(super) fn notice(&mut self, s: String) {
        self.console_out.push(s.into())
    }
    pub(super) fn replace(&mut self, studio: Studio) {
        self.studio = studio;
        self.reset_ui();
        self.sync();
    }
    fn reset_ui(&mut self) {
        self.consumed_log = 0;
        self.playing = false;
        self.anims.clear();
        self.selection = None;
        self.group.clear();
        self.packet = None;
        self.pending_cable = None;
        self.pending_port.clear();
        self.dragging = None;
        self.console_device = None;
        self.console_focus = false;
        self.console_out.clear();
        self.console_input.clear();
        self.prompt.clear();
    }
    pub(super) fn edit(&mut self, edit: Edit) {
        let moving = matches!(edit, Edit::Move { .. });
        match self.studio.edit(edit) {
            Ok(names) => {
                if !moving {
                    self.reset_ui();
                    self.selection = names
                        .first()
                        .and_then(|name| self.studio.doc.nodes.iter().position(|n| n.name == *name))
                        .map(|i| NodeId(i as u32));
                }
                self.sync();
            }
            Err(e) => self.notice(e),
        }
    }
    pub(super) fn add_device(&mut self, k: &str, (x, y): (f32, f32)) {
        self.edit(Edit::Add {
            model: k.into(),
            x: snap(x),
            y: snap(y),
        });
        self.tool = Tool::Select;
    }
    pub(super) fn connect(&mut self, a: NodeId, b: NodeId, port: String) {
        let src = std::mem::take(&mut self.pending_port);
        self.edit(Edit::Connect {
            a: Endpoint::new(self.name(a), src),
            b: Endpoint::new(self.name(b), port),
            mbps: self.rate,
        });
    }
    pub(super) fn open(cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open .sund, .sbf, .pkt or .pka".into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = paths.await {
                if let Some(path) = paths.first() {
                    let result = std::fs::read(path)
                        .map_err(|e| e.to_string())
                        .and_then(|data| Studio::open(&path.to_string_lossy(), &data));
                    let _ = this.update(cx, |a, c| {
                        match result {
                            Ok((s, msg)) => {
                                a.replace(s);
                                a.notice(msg)
                            }
                            Err(e) => a.notice(e),
                        }
                        c.notify()
                    });
                }
            }
        })
        .detach();
    }
    pub(super) fn save(&self, cx: &mut Context<Self>) {
        let path = cx.prompt_for_new_path(std::path::Path::new("."), Some("lab.sund"));
        let doc = self.studio.doc.clone();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = path.await {
                let msg = doc
                    .file_bytes(&path.to_string_lossy())
                    .map_err(|e| e.to_string())
                    .and_then(|data| std::fs::write(&path, data).map_err(|e| e.to_string()))
                    .map(|_| format!("Saved {}", path.display()))
                    .unwrap_or_else(|e| e.to_string());
                let _ = this.update(cx, |a, c| {
                    a.notice(msg);
                    c.notify()
                });
            }
        })
        .detach();
    }
}
