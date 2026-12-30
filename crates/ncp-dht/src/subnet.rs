//! Subnet-based connection limits (Sybil defense, design §4.2 / §7.1 L5).
//!
//! To prevent an attacker from flooding the routing table with many identities
//! that all live on the same network, we track how many known nodes fall under
//! each subnet prefix (/64 for IPv6, /24 for IPv4) and refuse to admit a new
//! contact once the cap is reached.

use std::net::IpAddr;

/// Derive the "subnet key" for an endpoint host: /64 for IPv6, /24 for IPv4.
/// Returns `None` for hosts we cannot classify (e.g. hostnames).
pub fn subnet_key(host: &str) -> Option<String> {
    let addr: IpAddr = host.parse().ok()?;
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // /24 → first three octets.
            Some(format!("v4-{}.{}.{}", o[0], o[1], o[2]))
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            // /64 → first eight octets.
            let mut key = String::from("v6-");
            for i in 0..8 {
                key.push_str(&format!("{:02x}", o[i]));
                if i < 7 {
                    key.push('.');
                }
            }
            Some(key)
        }
    }
}

/// Tracks node counts per subnet and enforces a cap.
#[derive(Clone, Debug)]
pub struct SubnetTracker {
    cap: usize,
    counts: std::collections::HashMap<String, usize>,
}

impl SubnetTracker {
    pub fn new(cap: usize) -> Self {
        SubnetTracker {
            cap,
            counts: std::collections::HashMap::new(),
        }
    }

    /// Whether a new node may be admitted under `host`'s subnet.
    pub fn can_admit(&self, host: &str) -> bool {
        match subnet_key(host) {
            Some(key) => self.counts.get(&key).copied().unwrap_or(0) < self.cap,
            None => true, // unknown subnet (hostname) — allow
        }
    }

    /// Record that a node on `host`'s subnet is now known.
    pub fn add(&mut self, host: &str) {
        if let Some(key) = subnet_key(host) {
            *self.counts.entry(key).or_insert(0) += 1;
        }
    }

    /// Record that a node on `host`'s subnet is gone.
    pub fn remove(&mut self, host: &str) {
        if let Some(key) = subnet_key(host) {
            if let Some(c) = self.counts.get_mut(&key) {
                if *c <= 1 {
                    self.counts.remove(&key);
                } else {
                    *c -= 1;
                }
            }
        }
    }

    /// Count of known nodes under a host's subnet.
    pub fn count(&self, host: &str) -> usize {
        match subnet_key(host) {
            Some(key) => self.counts.get(&key).copied().unwrap_or(0),
            None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_subnet_key() {
        assert_eq!(subnet_key("10.0.0.5").as_deref(), Some("v4-10.0.0"));
        assert_eq!(subnet_key("10.0.0.6").as_deref(), Some("v4-10.0.0"));
        assert_eq!(subnet_key("10.0.1.6").as_deref(), Some("v4-10.0.1"));
    }

    #[test]
    fn v6_subnet_key() {
        let a = subnet_key("2001:db8::1").unwrap();
        let b = subnet_key("2001:db8::ff:1").unwrap();
        assert_eq!(a, b); // same /64
        let c = subnet_key("2001:dead::1").unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn cap_enforced() {
        let mut t = SubnetTracker::new(2);
        assert!(t.can_admit("10.0.0.1"));
        t.add("10.0.0.1");
        assert!(t.can_admit("10.0.0.2"));
        t.add("10.0.0.2");
        // Third on the same subnet is refused.
        assert!(!t.can_admit("10.0.0.3"));
        // Different subnet still allowed.
        assert!(t.can_admit("10.0.1.1"));
        // Remove one, admit again.
        t.remove("10.0.0.1");
        assert!(t.can_admit("10.0.0.3"));
    }

    #[test]
    fn hostname_allowed() {
        let t = SubnetTracker::new(1);
        // Unknown subnet (hostname) is always allowed.
        assert!(t.can_admit("bootstrap.example.com"));
        assert!(t.can_admit("another.example.com"));
    }
}
