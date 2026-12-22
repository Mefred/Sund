//! MST region configuration uses the same VLAN range parser as trunk commands.
use crate::{
    Arg, Node,
    ParamKind::{Number, VlanList, Word},
    Token::{Lit as L, Param as P},
    handlers::{END, EXIT},
    session::apply_vlan_list,
};
use sund_devices::switch_kernel::SwitchKernel;
pub const ENTER: u16 = 530;
pub const NAME: u16 = 531;
const REV: u16 = 532;
const MAP: u16 = 533;
const REMOVE: u16 = 534;
const RESET_NAME: u16 = 535;
const RESET_REV: u16 = 536;
const PRIORITY: u16 = 537;
const RESET_PRIORITY: u16 = 538;
pub const CONFIG: u16 = 539;
pub const SHOW: u16 = 540;
pub fn register(global: &mut Node, user: &mut Node) {
    global.add(
        &[L("spanning-tree"), L("mst"), L("configuration")],
        "Edit the MST region",
        ENTER,
    );
    global.add(
        &[
            L("spanning-tree"),
            L("mst"),
            P(Number),
            L("priority"),
            P(Number),
        ],
        "Bridge priority for CIST or MSTI",
        PRIORITY,
    );
    global.add(
        &[
            L("no"),
            L("spanning-tree"),
            L("mst"),
            P(Number),
            L("priority"),
        ],
        "Restore instance priority",
        RESET_PRIORITY,
    );
    user.add(
        &[L("show"), L("spanning-tree"), L("mst"), L("configuration")],
        "Region identifier and VLAN ranges",
        CONFIG,
    );
    user.add(
        &[L("show"), L("spanning-tree"), L("mst")],
        "CIST and regional roots",
        SHOW,
    );
    user.add(
        &[L("show"), L("spanning-tree"), L("mst"), P(Number)],
        "One MST instance",
        SHOW,
    );
}
pub fn table() -> Node {
    let mut n = Node::default();
    n.add(&[L("name"), P(Word)], "Region name (1-32 bytes)", NAME);
    n.add(
        &[L("revision"), P(Number)],
        "Region revision (0-65535)",
        REV,
    );
    n.add(
        &[L("instance"), P(Number), L("vlan"), P(VlanList)],
        "Assign VLANs to an instance",
        MAP,
    );
    n.add(
        &[L("no"), L("instance"), P(Number)],
        "Return instance VLANs to CIST",
        REMOVE,
    );
    n.add(
        &[L("no"), L("instance"), P(Number), L("vlan"), P(VlanList)],
        "Remove selected VLANs",
        REMOVE,
    );
    n.add(&[L("no"), L("name")], "Clear name", RESET_NAME);
    n.add(&[L("no"), L("revision")], "Clear revision", RESET_REV);
    n.add(&[L("show")], "Display current mapping", CONFIG);
    n.add(&[L("exit")], "Return to global configuration", EXIT);
    n.add(&[L("end")], "Return to privileged EXEC", END);
    n
}
pub fn execute(k: &mut SwitchKernel, h: u16, args: &[Arg]) -> Result<Vec<String>, String> {
    let last = args.last().unwrap().as_str();
    let tree = &mut k.tree;
    if h == PRIORITY || h == RESET_PRIORITY {
        let id = args[if h == PRIORITY { 2 } else { 3 }]
            .as_str()
            .parse::<u16>()
            .ok()
            .filter(|i| *i <= 4094)
            .ok_or("Expected MST instance 0-4094")?;
        if h == PRIORITY {
            let p = last
                .parse::<u16>()
                .ok()
                .filter(|n| n % 4096 == 0)
                .ok_or("Expected a multiple of 4096 through 61440")?;
            tree.mst_priorities.insert(id, p);
        } else {
            tree.mst_priorities.remove(&id);
        }
        return Ok(vec![]);
    }
    let mut region = tree.region().cloned().unwrap_or_default();
    match h {
        NAME => region.name = last.to_owned(),
        RESET_NAME => region.name.clear(),
        REV => region.revision = last.parse().map_err(|_| "Expected revision 0-65535")?,
        RESET_REV => region.revision = 0,
        MAP | REMOVE => {
            let id = args[if h == MAP { 1 } else { 2 }]
                .as_str()
                .parse::<u16>()
                .ok()
                .filter(|n| (1..=4094).contains(n))
                .ok_or("Expected MST instance 1-4094")?;
            if h == REMOVE && args.len() == 3 {
                region.map.retain(|_, i| *i != id);
            } else {
                if last.split(',').any(|x| x.is_empty()) {
                    return Err("Expected VLAN list".into());
                }
                let mut vlans = Default::default();
                apply_vlan_list(last, &mut vlans)?;
                if vlans.is_empty() {
                    return Err("Expected VLAN list".into());
                }
                for v in vlans {
                    if h == MAP {
                        region.map.insert(v, id);
                    } else if region.map.get(&v) == Some(&id) {
                        region.map.remove(&v);
                    }
                }
            }
        }
        CONFIG => {
            let mut lines = vec![
                format!(
                    "Name [{}] revision {} digest {}",
                    region.name,
                    region.revision,
                    region.digest()
                ),
                "MST0 all unmapped VLANs".into(),
            ];
            lines.extend(region.lines());
            return Ok(lines);
        }
        _ => return Err("Unsupported MST command".into()),
    }
    tree.configure_region(region)?;
    k.topology_change();
    Ok(vec![])
}
