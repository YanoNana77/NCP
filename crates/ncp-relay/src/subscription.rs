//! Subscription gating (design §7.1 L1).
//!
//! A relay only forwards a message to a recipient if that recipient has
//! explicitly subscribed to the message's channel (and the relay itself hosts
//! the channel). This is the first line of defense against uncontrolled
//! broadcast/amplification: without a subscription there is no forwarding
//! relationship to abuse.

use std::collections::{HashMap, HashSet};

use ncp_types::id::ChannelId;

/// Per-recipient set of subscribed channels.
#[derive(Clone, Debug, Default)]
pub struct Subscriptions {
    /// recipient (32B fingerprint) → set of channel ids they accept.
    by_recipient: HashMap<[u8; 32], HashSet<ChannelId>>,
    /// channel → set of recipients subscribed (for inbound fan-out limiting).
    by_channel: HashMap<ChannelId, HashSet<[u8; 32]>>,
}

impl Subscriptions {
    pub fn new() -> Self {
        Subscriptions::default()
    }

    /// Subscribe `recipient` to `channel`.
    pub fn subscribe(&mut self, recipient: [u8; 32], channel: ChannelId) {
        self.by_recipient
            .entry(recipient)
            .or_default()
            .insert(channel);
        self.by_channel.entry(channel).or_default().insert(recipient);
    }

    /// Unsubscribe `recipient` from `channel`.
    pub fn unsubscribe(&mut self, recipient: [u8; 32], channel: ChannelId) {
        if let Some(set) = self.by_recipient.get_mut(&recipient) {
            set.remove(&channel);
        }
        if let Some(set) = self.by_channel.get_mut(&channel) {
            set.remove(&recipient);
        }
    }

    /// Whether `recipient` accepts messages for `channel`.
    pub fn is_subscribed(&self, recipient: [u8; 32], channel: ChannelId) -> bool {
        self.by_recipient
            .get(&recipient)
            .map(|s| s.contains(&channel))
            .unwrap_or(false)
    }

    /// All recipients subscribed to `channel` (for delivery fan-out).
    pub fn subscribers(&self, channel: &ChannelId) -> Vec<[u8; 32]> {
        self.by_channel
            .get(channel)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Number of subscriptions held.
    pub fn count(&self) -> usize {
        self.by_recipient.values().map(|s| s.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recip(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    #[test]
    fn subscribe_and_check() {
        let mut s = Subscriptions::new();
        let ch = ChannelId::sha256(b"chan");
        s.subscribe(recip(1), ch);
        assert!(s.is_subscribed(recip(1), ch));
        assert!(!s.is_subscribed(recip(2), ch));
    }

    #[test]
    fn unsubscribe_removes() {
        let mut s = Subscriptions::new();
        let ch = ChannelId::sha256(b"chan");
        s.subscribe(recip(1), ch);
        s.unsubscribe(recip(1), ch);
        assert!(!s.is_subscribed(recip(1), ch));
        assert!(s.subscribers(&ch).is_empty());
    }

    #[test]
    fn fanout_lists_recipients() {
        let mut s = Subscriptions::new();
        let ch = ChannelId::sha256(b"chan");
        s.subscribe(recip(1), ch);
        s.subscribe(recip(2), ch);
        assert_eq!(s.subscribers(&ch).len(), 2);
    }
}
