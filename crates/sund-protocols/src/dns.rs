//! Device-agnostic DNS query state machine and static authoritative zone.
//!
//! Like [`crate::ping`] and [`crate::dhcp`], this module is pure: it never
//! sees a simulator, socket, timer, or wire codec. The owning device sends
//! the query, feeds back the response (or a timeout), and renders the result.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Outcome of a DNS query session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsQueryState {
    /// Query sent, waiting for a matching response.
    Pending,
    /// One or more `A` records received.
    Resolved,
    /// Authoritative negative answer (NXDOMAIN).
    NotFound,
    /// No usable response before the deadline.
    Failed(String),
}

impl DnsQueryState {
    /// True once the session has produced a final result.
    pub fn is_finished(&self) -> bool {
        !matches!(self, DnsQueryState::Pending)
    }
}

/// A DNS lookup driven by its owning device.
#[derive(Debug, Clone)]
pub struct DnsQuerySession {
    id: u16,
    name: String,
    state: DnsQueryState,
    addresses: Vec<Ipv4Addr>,
    events: Vec<&'static str>,
}

impl DnsQuerySession {
    /// Starts a query for `name` with transaction id `id`.
    pub fn new(id: u16, name: impl Into<String>) -> Self {
        DnsQuerySession {
            id,
            name: canonical(name.into().as_str()),
            state: DnsQueryState::Pending,
            addresses: Vec::new(),
            events: vec!["query"],
        }
    }

    /// Transaction identifier that must be echoed by the response.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Canonical queried name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current state.
    pub fn state(&self) -> &DnsQueryState {
        &self.state
    }

    /// Addresses received, in answer order.
    pub fn addresses(&self) -> &[Ipv4Addr] {
        &self.addresses
    }

    /// Event transcript (useful for tests and inspection).
    pub fn events(&self) -> &[&'static str] {
        &self.events
    }

    /// Records that the query was transmitted. Returns false if the session
    /// was already finished.
    pub fn on_sent(&mut self) -> bool {
        if self.state.is_finished() {
            return false;
        }
        self.events.push("sent");
        true
    }

    /// Applies a response. Mismatched transaction IDs or echoed questions
    /// are ignored. `addresses` should contain only valid `A` records.
    pub fn on_response(
        &mut self,
        id: u16,
        question: &str,
        addresses: Vec<Ipv4Addr>,
        nxdomain: bool,
    ) -> bool {
        if self.state.is_finished() || id != self.id || canonical(question) != self.name {
            return false;
        }
        self.events.push("response");
        if nxdomain {
            self.state = DnsQueryState::NotFound;
        } else if addresses.is_empty() {
            self.state = DnsQueryState::Failed("DNS response had no A records".to_string());
        } else {
            self.addresses = addresses;
            self.state = DnsQueryState::Resolved;
        }
        true
    }

    /// Handles a timeout while pending.
    pub fn on_timeout(&mut self) -> bool {
        if self.state.is_finished() {
            return false;
        }
        self.state = DnsQueryState::Failed("DNS query timed out".to_string());
        self.events.push("timeout");
        true
    }
}

/// A deterministic static DNS zone ( authoritative `A` records only).
#[derive(Debug, Clone, Default)]
pub struct DnsZone {
    records: BTreeMap<String, Vec<Ipv4Addr>>,
}

impl DnsZone {
    /// Creates an empty zone.
    pub fn new() -> Self {
        DnsZone::default()
    }

    /// Adds an `A` record. Duplicate names keep insertion order; duplicate
    /// addresses are ignored. Fails on empty or malformed names.
    pub fn insert(&mut self, name: impl AsRef<str>, ip: Ipv4Addr) -> Result<(), String> {
        let name = canonical(name.as_ref());
        if name.is_empty() || name.split('.').any(|l| l.is_empty() || l.len() > 63) {
            return Err("invalid DNS host name".to_string());
        }
        let addresses = self.records.entry(name).or_default();
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
        Ok(())
    }

    /// Resolves a name to its `A` records, if present.
    pub fn resolve(&self, name: &str) -> Option<Vec<Ipv4Addr>> {
        self.records.get(&canonical(name)).cloned()
    }

    /// Removes all `A` records for a name. Returns true if any existed.
    pub fn remove(&mut self, name: &str) -> bool {
        self.records.remove(&canonical(name)).is_some()
    }

    /// Number of distinct names in the zone.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True when the zone has no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// All records in name order (deterministic).
    pub fn entries(&self) -> Vec<(String, Vec<Ipv4Addr>)> {
        self.records
            .iter()
            .map(|(name, ips)| (name.clone(), ips.clone()))
            .collect()
    }
}

fn canonical(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    #[test]
    fn query_resolves_with_echoed_id_and_name() {
        let mut query = DnsQuerySession::new(42, "WWW.Example.com.");
        assert_eq!(query.name(), "www.example.com");
        assert!(query.on_sent());
        assert!(query.on_response(42, "www.example.com", vec![ip(10)], false));
        assert_eq!(query.state(), &DnsQueryState::Resolved);
        assert_eq!(query.addresses(), &[ip(10)]);
        assert_eq!(query.events(), &["query", "sent", "response"]);
    }

    #[test]
    fn wrong_id_or_question_is_ignored() {
        let mut query = DnsQuerySession::new(1, "a.local");
        assert!(!query.on_response(2, "a.local", vec![ip(1)], false));
        assert!(!query.on_response(1, "b.local", vec![ip(1)], false));
        assert_eq!(query.state(), &DnsQueryState::Pending);
    }

    #[test]
    fn nxdomain_and_empty_and_timeout() {
        let mut nx = DnsQuerySession::new(1, "missing");
        assert!(nx.on_response(1, "missing", Vec::new(), true));
        assert_eq!(nx.state(), &DnsQueryState::NotFound);

        let mut empty = DnsQuerySession::new(2, "a");
        assert!(empty.on_response(2, "a", Vec::new(), false));
        assert!(matches!(empty.state(), DnsQueryState::Failed(_)));

        let mut timeout = DnsQuerySession::new(3, "a");
        assert!(timeout.on_timeout());
        assert!(matches!(timeout.state(), DnsQueryState::Failed(_)));
        assert!(!timeout.on_timeout());
    }

    #[test]
    fn zone_resolves_deterministically_and_ignores_duplicates() {
        let mut zone = DnsZone::new();
        zone.insert("PC0.Example.", ip(10)).expect("insert");
        zone.insert("pc0.example", ip(11)).expect("insert");
        zone.insert("pc0.example", ip(10)).expect("insert");
        assert_eq!(zone.len(), 1);
        assert_eq!(zone.resolve("PC0.EXAMPLE"), Some(vec![ip(10), ip(11)]));
        assert_eq!(zone.resolve("other"), None);
        assert_eq!(
            zone.entries(),
            vec![("pc0.example".to_string(), vec![ip(10), ip(11)])]
        );
    }

    #[test]
    fn invalid_zone_names_are_rejected() {
        let mut zone = DnsZone::new();
        assert!(zone.insert("", ip(1)).is_err());
        assert!(zone.insert("a..b", ip(1)).is_err());
    }

    #[test]
    fn records_can_be_removed() {
        let mut zone = DnsZone::new();
        zone.insert("a.local", ip(1)).unwrap();
        assert!(zone.remove("A.LOCAL."));
        assert!(!zone.remove("a.local"));
        assert!(zone.is_empty());
    }
}
