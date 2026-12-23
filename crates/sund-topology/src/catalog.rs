//! Stable, append-only editor hardware IDs. Profiles share simulation kernels.
use serde::Serialize;
use sund_devices::DeviceModel;

#[derive(Serialize)]
pub struct Profile {
    pub id: u16,
    pub key: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub fast: u16,
    pub gig: u16,
    pub serial: u16,
    pub multilayer: bool,
}
impl Profile {
    const fn new(
        id: u16,
        key: &'static str,
        name: &'static str,
        kind: &'static str,
        ports: (u16, u16, u16),
    ) -> Self {
        Self {
            id,
            key,
            name,
            kind,
            fast: ports.0,
            gig: ports.1,
            serial: ports.2,
            multilayer: false,
        }
    }
    const fn routed(mut self) -> Self {
        self.multilayer = true;
        self
    }
    pub fn hardware(&self) -> DeviceModel {
        match self.kind {
            "hub" => DeviceModel::Hub,
            "pc" => DeviceModel::Pc,
            "switch" if self.multilayer => DeviceModel::Multilayer {
                fast_ports: self.fast,
                gig_uplinks: self.gig,
            },
            "switch" => DeviceModel::Switch2960 {
                fast_ports: self.fast,
                gig_uplinks: self.gig,
            },
            _ => DeviceModel::RouterPorts {
                fast_ports: self.fast,
                gig_ports: self.gig,
                serial_ports: self.serial,
            },
        }
    }
}
pub static PROFILES: &[Profile] = &[
    Profile::new(1, "pc", "Workstation", "pc", (1, 0, 0)),
    Profile::new(2, "laptop", "Laptop · wired", "pc", (1, 0, 0)),
    Profile::new(10, "switch", "2960 Compact", "switch", (8, 1, 0)),
    Profile::new(11, "2960", "2960 Access", "switch", (24, 2, 0)),
    Profile::new(12, "l2", "Ethernet bridge", "switch", (0, 2, 0)),
    Profile::new(13, "gig", "Gigabit L2", "switch", (0, 24, 0)),
    Profile::new(14, "2960-48", "2960 Access 48", "switch", (48, 2, 0)),
    Profile::new(15, "gig48", "Gigabit L2 48", "switch", (0, 48, 0)),
    Profile::new(16, "3560", "3560 Multilayer", "switch", (24, 2, 0)).routed(),
    Profile::new(17, "3650", "3650 Multilayer", "switch", (0, 24, 0)).routed(),
    Profile::new(18, "l3", "Gigabit L3", "switch", (0, 8, 0)).routed(),
    Profile::new(30, "hub", "100BASE-TX Hub 8", "hub", (8, 0, 0)),
    Profile::new(20, "router", "2911 Router", "router", (0, 2, 2)),
    Profile::new(21, "1841", "1841 Router", "router", (2, 0, 0)),
    Profile::new(22, "1941", "1941 Router", "router", (0, 2, 0)),
    Profile::new(23, "2811", "2811 Router", "router", (2, 0, 0)),
    Profile::new(24, "4321", "4321 Router", "router", (0, 2, 0)),
    Profile::new(25, "4331", "4331 Router", "router", (0, 3, 0)),
];
pub fn by_id(id: u16) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}
