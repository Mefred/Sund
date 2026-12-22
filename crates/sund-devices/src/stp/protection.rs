//! Per-interface policy is configuration. BPDU shutdown and edge detection
//! belong to the physical port, while inconsistencies belong to a tree.
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub portfast: bool,
    pub bpdu_guard: bool,
    pub filter: bool,
    pub guard: Guard,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Guard {
    #[default]
    None,
    Root,
    Loop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inconsistent {
    Root,
    Loop,
    Pvid,
}
impl Inconsistent {
    pub fn name(self) -> &'static str {
        match self {
            Self::Root => "root-inconsistent",
            Self::Loop => "loop-inconsistent",
            Self::Pvid => "PVID-inconsistent",
        }
    }
}
impl Policy {
    pub fn config(self, lines: &mut Vec<String>) {
        for (on, cmd) in [
            (self.portfast, "portfast"),
            (self.bpdu_guard, "bpduguard enable"),
            (self.filter, "bpdufilter enable"),
            (self.guard == Guard::Root, "guard root"),
            (self.guard == Guard::Loop, "guard loop"),
        ] {
            if on {
                lines.push(format!(" spanning-tree {cmd}"))
            }
        }
    }
}
pub const RECOVER: u16 = 501;
impl crate::switch_kernel::SwitchKernel {
    pub(crate) fn bpdu(&mut self, ctx: &mut NetCtx, i: u16, logical: u16, frame: Frame) {
        let port = &self.ports[i as usize];
        if port.policy.filter {
            return;
        }
        let valid = if frame.dst == GROUP {
            frame.payload.starts_with(&[66, 66, 3, 0, 0]) && frame.payload.len() >= 7
        } else {
            frame.payload.starts_with(&SNAP) && frame.payload.len() >= 12
        };
        if !valid {
            return;
        }
        if port.policy.bpdu_guard {
            let index = i as usize;
            let now = ctx.now().as_duration();
            self.ports[index].bpdu_disabled = Some(now);
            self.channels.invalidate(i);
            self.tree.invalidate(logical);
            self.topology_change();
            ctx.log(
                LogKind::IfState,
                Some(i),
                format!("STP BPDU Guard err-disabled {}", self.ports[index].name),
            );
            if self.bpdu_recovery {
                ctx.schedule_timer(
                    Duration::from_secs(self.recovery_interval.into()),
                    DeviceTimerId::new(RECOVER, i.into()),
                );
            }
            return;
        }
        if self
            .tree
            .dispatch(ctx, &self.ports[logical as usize], frame)
        {
            self.flush_tree_changes()
        }
    }
    pub(crate) fn recover_bpdu(&mut self, ctx: &mut NetCtx, i: u16) {
        let p = &mut self.ports[i as usize];
        if !self.bpdu_recovery || !p.admin_up {
            return;
        }
        if let Some(at) = p.bpdu_disabled {
            let elapsed = ctx.now().as_duration().saturating_sub(at);
            let interval = Duration::from_secs(self.recovery_interval.into());
            if elapsed < interval {
                ctx.schedule_timer(interval - elapsed, DeviceTimerId::new(RECOVER, i.into()));
                return;
            }
            p.bpdu_disabled = None;
            self.tree.invalidate(i);
            ctx.log(
                LogKind::IfState,
                Some(i),
                format!("STP BPDU Guard recovered {}", p.name),
            );
        }
    }
}
