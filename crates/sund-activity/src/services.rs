//! Active service checks reuse the device protocol clients on the grading network.
use super::*;
pub(super) fn lease(
    net: &mut Network,
    device: &str,
    server: Ipv4Addr,
    gateway: Ipv4Addr,
) -> TaskResult {
    let mut acquire = || {
        let node = net.node_by_name(device)?;
        let xid = net.act_on_device(node, |d, c| {
            d.as_any_mut()
                .downcast_mut::<Pc>()?
                .stack
                .dhcp_start(c, 0)
                .ok()
        })??;
        if !net.run_until_done(100_000, |n| {
            n.device_as::<Pc>(node)
                .is_some_and(|p| !p.stack.dhcp_sessions.iter().any(|s| s.session.xid() == xid))
        }) {
            return None;
        }
        let pc = net.device_as_mut::<Pc>(node)?;
        let outcome = pc.stack.last_dhcp_result()?.outcome.as_ref()?;
        if outcome.xid != xid {
            return None;
        }
        pc.dns_server = outcome.dns.first().copied();
        Some((outcome.ip, outcome.server, outcome.gateway))
    };
    match acquire() {
        Some((ip, actual, gw)) => TaskResult {
            passed: actual == server && gw == Some(gateway),
            detail: format!(
                "{device} leased {ip} from {actual} via {}",
                gw.map_or_else(|| "no gateway".into(), |v| v.to_string())
            ),
        },
        None => TaskResult {
            passed: false,
            detail: format!("{device} did not acquire a DHCP lease"),
        },
    }
}
pub(super) fn dns(net: &mut Network, device: &str, name: &str, address: Ipv4Addr) -> TaskResult {
    let mut lookup = || {
        let node = net.node_by_name(device)?;
        let server = net.device_as::<Pc>(node)?.dns_server?;
        let id = net.act_on_device(node, |d, c| {
            d.as_any_mut()
                .downcast_mut::<Pc>()?
                .stack
                .dns_start(c, server, name)
                .ok()
        })??;
        if !net.run_until_done(100_000, |n| {
            n.device_as::<Pc>(node)
                .is_some_and(|p| !p.stack.dns_queries.iter().any(|q| q.session.id() == id))
        }) {
            return None;
        }
        Some(
            net.device_as::<Pc>(node)?
                .stack
                .last_dns_result_for(name)?
                .clone(),
        )
    };
    match lookup() {
        Some(result) => TaskResult {
            passed: result.error.is_none()
                && !result.nxdomain
                && result.addresses.contains(&address),
            detail: result.summary(),
        },
        None => TaskResult {
            passed: false,
            detail: format!("{device} could not query {name}"),
        },
    }
}
