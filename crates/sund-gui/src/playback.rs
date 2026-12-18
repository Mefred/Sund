use super::*;
impl SundApp {
    pub(super) fn tick(&mut self, cx: &mut Context<Self>) {
        let active = !self.anims.is_empty();
        self.anims.retain(|a| a.started.elapsed() < a.duration);
        if self.playing && self.anims.is_empty() {
            self.next_event();
            cx.notify()
        } else if active {
            cx.notify()
        }
    }

    pub(super) fn next_event(&mut self) {
        self.anims.clear();
        if self.consumed_log >= self.studio.net.log().total() && self.studio.advance(1) == 0 {
            self.playing = false;
            return;
        }
        let log = self.studio.net.log();
        self.consumed_log = self.consumed_log.max(log.total() - log.len());
        if let Some(e) = log.since(self.consumed_log).next() {
            self.consumed_log += 1;
            self.packet = Some(e.to_string());
            if let (Some(id), Some((to, end, bytes))) = (e.node, e.flight) {
                let elapsed = end.duration_since(e.time);
                self.packet = Some(format!(
                    "{}\n{} B · {} ns to {}",
                    e,
                    bytes,
                    elapsed.as_nanos(),
                    self.name(NodeId(to.0))
                ));
                self.anims.push(Anim {
                    from: self.positions[&id],
                    to: self.positions[&NodeId(to.0)],
                    started: Instant::now(),
                    duration: sund_app::presentation::display_duration(elapsed) / self.speed as u32,
                });
            }
        }
    }
}
