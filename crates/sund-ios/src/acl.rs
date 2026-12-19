//! Registry and execution for numbered IPv4 filters.
use crate::{
    commands::with_routing_stack,
    handlers::*,
    parser::{
        Arg, Node,
        ParamKind::{Number, Rest},
        Token::{Lit as L, Param as P},
    },
    session::{CliHost, Mode},
};
use sund_devices::acl::{Direction, Rule, extended};

pub fn register(global: &mut Node, interface: &mut Node, privileged: &mut Node) {
    for (action, id) in [("permit", ACL_PERMIT), ("deny", ACL_DENY)] {
        global.add(
            &[L("access-list"), P(Number), L(action), P(Rest)],
            "Standard source or extended protocol, source and destination",
            id,
        );
    }
    global.add(
        &[L("no"), L("access-list"), P(Number)],
        "Remove all entries from a numbered list",
        ACL_DELETE,
    );
    bindings(interface);
    privileged.add(
        &[L("clear"), L("access-list"), L("counters"), P(Number)],
        "Clear hit counts for one list",
        ACL_CLEAR,
    );
}
pub fn show(table: &mut Node) {
    for mut tokens in [
        vec![L("show"), L("access-lists")],
        vec![L("show"), L("ip"), L("access-lists")],
    ] {
        table.add(
            &tokens,
            "IPv4 rules, hit counts and interface bindings",
            ACL_SHOW,
        );
        tokens.push(P(Number));
        table.add(&tokens, "Inspect a numbered IPv4 filter", ACL_SHOW);
    }
}
pub fn execute(
    host: &mut dyn CliHost,
    mode: Mode,
    handler: u16,
    args: &[Arg],
) -> Result<(), &'static str> {
    let number = args
        .iter()
        .find_map(|a| a.get(Number))
        .map(|v| v.parse::<u16>().map_err(|_| "Invalid access list number"))
        .transpose()?;
    if let Some(n) = number {
        extended(n)?;
    }
    let rows = with_routing_stack(host, |stack| -> Result<Vec<String>, &'static str> {
        let mut rows = vec![];
        if handler == ACL_SHOW {
            if let Some(f) = &stack.filters {
                for (&id, list) in &f.lists {
                    if number.is_some_and(|n| n != id) {
                        continue;
                    }
                    let ext = extended(id)?;
                    rows.push(format!(
                        "{} IP access list {id}",
                        if ext { "Extended" } else { "Standard" }
                    ));
                    for (i, (rule, hits)) in list.entries.iter().enumerate() {
                        rows.push(format!(
                            "  {} {} ({hits} matches)",
                            (i + 1) * 10,
                            rule.description(ext)
                        ));
                    }
                    rows.push(format!("  implicit deny ({} matches)", list.implicit));
                }
                for (&(port, dir), &id) in &f.bindings {
                    if number.is_some_and(|n| n != id) {
                        continue;
                    }
                    if let Some(iface) = stack.interface(port) {
                        rows.push(format!(
                            "{} {} ACL {id}{}",
                            iface.name,
                            dir.name(),
                            if f.lists.contains_key(&id) {
                                ""
                            } else {
                                " (undefined, permits traffic)"
                            }
                        ));
                    }
                }
            }
            if rows.is_empty() {
                rows.push("No matching IPv4 access lists".into());
            }
            return Ok(rows);
        }
        let id = number.ok_or("Expected ACL number")?;
        match handler {
            ACL_PERMIT | ACL_DENY => {
                let tail = args
                    .iter()
                    .find_map(|a| a.get(Rest))
                    .ok_or("Expected access-list operands")?;
                let rule = Rule::parse(id, handler == ACL_PERMIT, tail)?;
                let list = stack
                    .filters
                    .get_or_insert_with(Default::default)
                    .lists
                    .entry(id)
                    .or_default();
                if !list.entries.iter().any(|(r, _)| r == &rule) {
                    list.entries.push((rule, 0));
                }
            }
            ACL_CLEAR | ACL_DELETE => {
                let f = stack.filters.as_mut().ok_or("No such access list")?;
                let list = f.lists.get_mut(&id).ok_or("No such access list")?;
                if handler == ACL_CLEAR {
                    list.implicit = 0;
                    for (_, hits) in &mut list.entries {
                        *hits = 0;
                    }
                } else {
                    f.lists.remove(&id);
                }
            }
            ACL_IN | ACL_OUT | ACL_NO_IN | ACL_NO_OUT => {
                let Mode::IfConfig(port) = mode else {
                    return Err("Select an interface");
                };
                let dir = if matches!(handler, ACL_IN | ACL_NO_IN) {
                    Direction::In
                } else {
                    Direction::Out
                };
                let f = stack.filters.get_or_insert_with(Default::default);
                if matches!(handler, ACL_IN | ACL_OUT) {
                    f.bindings.insert((port, dir), id);
                } else if f.bindings.get(&(port, dir)) == Some(&id) {
                    f.bindings.remove(&(port, dir));
                } else {
                    return Err("This filter is not attached in that direction");
                }
            }
            _ => unreachable!(),
        }
        Ok(rows)
    })
    .ok_or("This command requires a router")??;
    for line in rows {
        host.write_line(&line);
    }
    Ok(())
}

pub fn bindings(interface: &mut Node) {
    for (dir, apply, remove) in [("in", ACL_IN, ACL_NO_IN), ("out", ACL_OUT, ACL_NO_OUT)] {
        interface.add(
            &[L("ip"), L("access-group"), P(Number), L(dir)],
            "Apply an IPv4 packet filter",
            apply,
        );
        interface.add(
            &[L("no"), L("ip"), L("access-group"), P(Number), L(dir)],
            "Detach this filter",
            remove,
        );
    }
}
