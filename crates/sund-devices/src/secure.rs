//! Per-access-port source authorization and virtual-time aging.
use crate::switch_kernel::{MacEntry, PortMode, PortSecurity, SwitchKernel};
use std::time::Duration;
use sund_sim::{NetCtx, device::DeviceTimerId};

pub const AGE: u16 = 107;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Action {
    #[default]
    Shutdown,
    Restrict,
    Protect,
}
impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Restrict => "restrict",
            Self::Protect => "protect",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dynamic,
    Static,
    Sticky,
}
#[derive(Clone, Copy, Debug)]
pub struct Address {
    pub kind: Kind,
    pub first: Duration,
    pub last: Duration,
}
impl Address {
    pub fn new(kind: Kind, now: Duration) -> Self {
        Self {
            kind,
            first: now,
            last: now,
        }
    }
}
impl PortSecurity {
    pub fn reset_dynamic(&mut self) {
        self.learned.retain(|_, a| a.kind != Kind::Dynamic)
    }
    pub fn config(&self, lines: &mut Vec<String>) {
        if self.action != Action::Shutdown {
            lines.push(format!(
                " switchport port-security violation {}",
                self.action.name()
            ))
        }
        if self.minutes != 0 {
            lines.push(format!(
                " switchport port-security aging time {}",
                self.minutes
            ))
        }
        if self.inactivity {
            lines.push(" switchport port-security aging type inactivity".into())
        }
        if self.sticky {
            lines.push(" switchport port-security mac-address sticky".into())
        }
        for (mac, a) in &self.learned {
            let kind = match a.kind {
                Kind::Dynamic => continue,
                Kind::Static => "",
                Kind::Sticky => "sticky ",
            };
            lines.push(format!(" switchport port-security mac-address {kind}{mac}"))
        }
    }
    pub fn schedule(&mut self, ctx: &mut NetCtx, i: u16) {
        if self.minutes == 0 || self.pending.is_some() {
            return;
        }
        let next = self
            .learned
            .values()
            .filter(|a| a.kind == Kind::Dynamic)
            .map(|a| if self.inactivity { a.last } else { a.first })
            .min();
        if let Some(start) = next {
            let deadline = start + Duration::from_secs(60 * u64::from(self.minutes));
            self.pending = Some(deadline);
            ctx.schedule_timer(
                deadline.saturating_sub(ctx.now().as_duration()),
                DeviceTimerId::new(AGE, u32::from(i)),
            );
        }
    }
}
impl SwitchKernel {
    pub fn age_secure(&mut self, ctx: &mut NetCtx, i: u16) {
        let Some(sec) = self
            .ports
            .get_mut(i as usize)
            .and_then(|p| p.security.as_mut())
        else {
            return;
        };
        let now = ctx.now().as_duration();
        if sec.pending.is_none_or(|due| due > now) {
            return;
        }
        sec.pending = None;
        if sec.minutes == 0 {
            return;
        }
        let ttl = Duration::from_secs(60 * u64::from(sec.minutes));
        sec.learned.retain(|_, a| {
            a.kind != Kind::Dynamic
                || now.saturating_sub(if sec.inactivity { a.last } else { a.first }) < ttl
        });
        sec.schedule(ctx, i);
        self.sync_secure(i, now);
    }
    pub fn sync_secure(&mut self, i: u16, now: Duration) {
        self.mac_table
            .retain(|_, e| e.port != i || e.entry_type != "SECURE");
        let p = &self.ports[i as usize];
        if let (Some(sec), PortMode::Access(v)) = (&p.security, &p.mode) {
            for &mac in sec.learned.keys() {
                self.mac_table.insert(
                    (*v, mac),
                    MacEntry {
                        port: i,
                        vlan: *v,
                        last_seen: now,
                        entry_type: "SECURE",
                    },
                );
            }
        }
    }
}
