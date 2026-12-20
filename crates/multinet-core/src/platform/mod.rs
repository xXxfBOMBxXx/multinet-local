//! Operating-system integration: interface inventory, per-interface socket binding, probes.
//!
//! Every socket the core opens is *pinned to one interface* before it connects. That is what
//! keeps the data plane, the health probes and the proxy independent of the system's default
//! route, and it is why the engine does not need to rewrite the host routing table.

mod imp;

pub use imp::*;

/// How a socket was pinned to its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMethod {
    /// `SO_BINDTODEVICE` (Linux); no capability needed for a socket that is not bound yet.
    Device,
    /// `IP_UNICAST_IF` / `IPV6_UNICAST_IF` with the interface index (Windows).
    Index,
}

/// Privileges and socket options available to this process.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Capabilities {
    /// `SO_BINDTODEVICE` is accepted (Linux).
    pub bind_to_device: bool,
    /// `IP_UNICAST_IF` / `IPV6_UNICAST_IF` is accepted (Windows).
    pub bind_to_index: bool,
    /// Unprivileged ICMP echo sockets can be opened.
    pub icmp_ping: bool,
    /// Process may change routes/rules (`CAP_NET_ADMIN`) or is elevated on Windows.
    pub can_manage_routing: bool,
    /// `CAP_NET_RAW` (Linux) / elevated (Windows).
    pub raw_privilege: bool,
    pub running_as_root: bool,
    /// Human-readable summary shown in the UI and the CLI.
    pub summary: String,
}

impl Capabilities {
    /// True when sockets can be pinned without any privilege.
    pub fn unprivileged_binding(&self) -> bool {
        (self.bind_to_device || self.bind_to_index) && !self.raw_privilege
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_is_sorted_by_index_and_names_unique() {
        let ifaces = interfaces().expect("interface inventory");
        assert!(!ifaces.is_empty(), "at least loopback must exist");
        let names: std::collections::HashSet<_> = ifaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names.len(), ifaces.len(), "interface names must be unique");
        assert!(ifaces.windows(2).all(|w| w[0].index < w[1].index), "sorted by index");
    }

    #[test]
    fn every_inventory_entry_has_consistent_addresses() {
        for itf in interfaces().unwrap() {
            for a in &itf.addrs {
                assert!(a.prefix <= if a.addr.is_ipv4() { 32 } else { 128 }, "prefix sanity for {}", itf.name);
                assert!(!a.addr.is_loopback(), "{} carries a loopback address", itf.name);
            }
            if itf.has_default_route {
                assert!(!itf.addrs.is_empty(), "{} has a default route but no address", itf.name);
            }
        }
    }

    #[test]
    fn capabilities_reflect_a_real_socket_probe() {
        let caps = capabilities();
        assert!(caps.bind_to_device || caps.bind_to_index, "at least one pinning method must work");
        assert!(!caps.summary.is_empty());
    }
}
