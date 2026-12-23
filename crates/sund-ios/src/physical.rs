//! Physical Ethernet configuration shared by routers and switches.
use crate::{
    CliHost, Mode,
    commands::{with_router, with_switch},
    handlers::{IF_DUPLEX, IF_SPEED},
};
use sund_sim::device::PortType;
pub const FRAME_MTU: u16 = 640;
pub const RESET_MTU: u16 = 641;
pub fn configure(
    host: &mut dyn CliHost,
    mode: Mode,
    h: u16,
    value: &str,
) -> Result<(), &'static str> {
    let Mode::IfConfig(i) = mode else {
        return Err("Select a physical Ethernet interface");
    };
    let node = host.node();
    let dev = host.network().device(node).ok_or("Unknown device")?;
    let port = dev
        .ports()
        .get(i as usize)
        .ok_or("Select a physical interface")?;
    if !matches!(
        port.port_type,
        PortType::Ethernet | PortType::GigabitEthernet
    ) {
        return Err("Requires Ethernet");
    }
    let mut e = dev.ethernet(i);
    let max = port.default_bandwidth_bps;
    match h {
        IF_SPEED => {
            e.speed = match value {
                "auto" => None,
                "10" => Some(10_000_000),
                "100" => Some(100_000_000),
                "1000" if max >= 1_000_000_000 => Some(1_000_000_000),
                _ => return Err("Speed unsupported on this port"),
            }
        }
        IF_DUPLEX => {
            e.half = match value {
                "auto" => None,
                "half" => Some(true),
                "full" => Some(false),
                _ => return Err("Expected auto, half or full"),
            }
        }
        FRAME_MTU => {
            e.mtu = Some(
                value
                    .parse::<u16>()
                    .ok()
                    .filter(|m| (1500..=9216).contains(m))
                    .ok_or("Expected switchport MTU 1500-9216")?,
            )
        }
        RESET_MTU => e.mtu = None,
        _ => unreachable!(),
    }
    if e.half == Some(true) && e.speed.is_some_and(|r| r > 100_000_000) {
        return Err("Half duplex requires speed 10 or 100");
    }
    if let Some(r) = with_switch(host, |s| {
        if s.kernel.channels.config.contains_key(&i) {
            return Err("Remove the channel member before changing its physical parameters");
        }
        s.phy.insert(i, e);
        s.kernel.ports[i as usize].bandwidth_bps = e.speed.unwrap_or(max);
        Ok(())
    }) {
        r?
    } else {
        with_router(host, |r| {
            r.phy.insert(i, e);
            r.stack.interface_mut(i).unwrap().bandwidth_bps = e.speed.unwrap_or(max);
        })
        .ok_or("Requires router or switch")?;
    }
    host.network().renegotiate(node, i);
    host.network().reset_bridge_link(node, i);
    Ok(())
}
