//! Default routers age independently of SLAAC prefixes and DHCPv6 leases.
use super::*;

#[derive(Debug, Clone)]
pub(super) struct Advertisement {
    mac: MacAddr,
    networks: Vec<Prefix>,
    token: u32,
}

impl V6 {
    pub(super) fn learn_router(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        router: Ip,
        mac: MacAddr,
        networks: Vec<Prefix>,
        lifetime: u16,
    ) {
        if lifetime == 0 {
            self.routers.remove(&router);
        } else {
            if self.routers.len() >= 32 && !self.routers.contains_key(&router) {
                return;
            }
            let token = self.next_id();
            self.routers.insert(
                router,
                Advertisement {
                    mac,
                    networks,
                    token,
                },
            );
            c.schedule_timer(
                Duration::from_secs(lifetime.into()),
                DeviceTimerId::new(dhcp::ROUTER_EXPIRE, token),
            );
        }
        self.install_router(s, c);
    }
    pub(super) fn expire_router(&mut self, s: &mut IpStack, c: &mut NetCtx, token: u32) {
        let Some((&router, _)) = self.routers.iter().find(|(_, a)| a.token == token) else {
            return;
        };
        self.routers.remove(&router);
        self.install_router(s, c);
        if self.routers.is_empty() {
            self.restart(c, 0)
        }
    }
    pub(super) fn install_router(&mut self, s: &mut IpStack, c: &mut NetCtx) {
        let default = Prefix(Ip::UNSPECIFIED, 0);
        let current = self.routes.remove(&default);
        let Some(address) = self.addresses.get(&0) else {
            return;
        };
        // Keep the current router while eligible. Resolve ties by address for replay.
        let Some((&ip, entry)) = self
            .routers
            .iter()
            .filter(|(_, a)| {
                a.networks.is_empty()
                    || a.networks.contains(&address.network())
                    || self
                        .active()
                        .any(|(_, a2)| a.networks.contains(&a2.network()))
            })
            .min_by_key(|(ip, _)| (current != Some(**ip), **ip))
        else {
            return;
        };
        self.routes.insert(default, ip);
        if current != Some(ip)
            || self
                .neighbors
                .get(&(0, ip))
                .is_none_or(|p| p.0 != entry.mac)
        {
            self.learn(s, c, (0, ip), entry.mac);
        }
    }
}
