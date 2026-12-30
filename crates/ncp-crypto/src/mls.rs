//! MLS-lite: epoch-based group key management (design §3.2, §0.4).
//!
//! Full RFC 9420 MLS is enormous; this module implements the properties that
//! matter for channel security without the tree machinery:
//!
//!   * **Epochs**: every membership change (add/remove) advances the group to a
//!     new epoch with a *fresh* 256-bit group secret.
//!   * **Key distribution**: the new epoch secret is sealed to each current
//!     member with HPKE ([`crate::sealed`]), so only they can read it.
//!   * **Forward secrecy on removal**: a removed member does not receive the
//!     next epoch secret, so it cannot decrypt any later message.
//!   * **Post-compromise security**: a member who leaked an old epoch secret
//!     still cannot read future epochs because every epoch re-derives from a
//!     fresh secret.
//!   * **Content encryption**: per-epoch content uses the symmetric AEAD in
//!     [`crate::group`] with a key derived from the epoch secret.
//!
//! This is deliberately a "flat" group (no ratchet trees) — acceptable for
//! channels up to a few thousand members, which is the design's stated scale.

use std::collections::HashMap;

use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{StaticSecret as XSecret};

use crate::error::{NcpError, NcpResult};
use crate::group::{self, Direction, SymmetricBlob};
use crate::sealed;

const HK_MLS_CONTENT: &[u8] = b"ncp-mls-content-v1";

/// A member's X25519 public key (32 bytes).
pub type MemberKey = [u8; 32];

/// The opaque 32-byte secret for one epoch.
pub type EpochSecret = [u8; 32];

/// The content of an epoch-update broadcast: the new epoch number plus, for
/// each current member, the epoch secret sealed to them (HPKE). A member opens
/// only their own slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochUpdate {
    pub group_id: [u8; 32],
    pub epoch: u64,
    /// Per-member sealed epoch secret.
    pub sealed: Vec<(MemberKey, Vec<u8>)>,
}

/// A ciphertext for a group message: which epoch + direction/counter it belongs
/// to, plus the AEAD payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCiphertext {
    pub epoch: u64,
    pub blob: SymmetricBlob,
}

/// An MLS group's local state.
#[derive(Clone, Debug)]
pub struct MlsGroup {
    group_id: [u8; 32],
    epoch: u64,
    members: Vec<MemberKey>,
    epoch_secret: EpochSecret,
}

impl MlsGroup {
    /// Create a group whose creator is the sole member of epoch 0.
    pub fn new(group_id: [u8; 32], creator_pk: MemberKey) -> NcpResult<Self> {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        Ok(MlsGroup {
            group_id,
            epoch: 0,
            members: vec![creator_pk],
            epoch_secret: secret,
        })
    }

    /// Rebuild a group from a received epoch update (used by a joining member).
    /// `my_pk` is the joining member's key; the group must already contain it
    /// (the update's sealed slice addressed to it must have been opened first).
    pub fn from_epoch_update(update: &EpochUpdate, epoch_secret: EpochSecret) -> NcpResult<Self> {
        // The member set is implicit in the update's sealed list.
        let members = update.sealed.iter().map(|(pk, _)| *pk).collect();
        Ok(MlsGroup {
            group_id: update.group_id,
            epoch: update.epoch,
            members,
            epoch_secret,
        })
    }

    /// Current epoch number.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current membership (public keys).
    pub fn members(&self) -> &[MemberKey] {
        &self.members
    }

    /// Group id.
    pub fn group_id(&self) -> [u8; 32] {
        self.group_id
    }

    /// The epoch secret key (for diagnostics / tests).
    pub fn epoch_secret(&self) -> EpochSecret {
        self.epoch_secret
    }

    /// Add a member. Returns an [`EpochUpdate`] to broadcast. The new member is
    /// included in the new epoch and receives the new epoch secret sealed to it.
    pub fn add_member(&mut self, new_pk: MemberKey) -> NcpResult<EpochUpdate> {
        if self.members.contains(&new_pk) {
            return Err(NcpError::Crypto("member already present".into()));
        }
        let secret = self.next_epoch_secret();
        self.apply_new_epoch(secret, true, new_pk)?;
        self.build_update(secret)
    }

    /// Remove a member. Returns an [`EpochUpdate`] to broadcast (or `None` if
    /// the group becomes empty). The removed member is excluded from the new
    /// epoch and never learns its secret.
    pub fn remove_member(&mut self, pk: MemberKey) -> NcpResult<Option<EpochUpdate>> {
        let pos = self
            .members
            .iter()
            .position(|m| *m == pk)
            .ok_or_else(|| NcpError::Crypto("member not found".into()))?;
        // Cannot remove the last member (group would vanish).
        if self.members.len() == 1 {
            return Err(NcpError::Crypto("cannot remove the last member".into()));
        }
        let secret = self.next_epoch_secret();
        // Update membership first so the update's sealed list excludes `pk`.
        self.members.remove(pos);
        self.epoch += 1;
        self.epoch_secret = secret;
        Ok(Some(self.build_update(secret)?))
    }

    /// Apply an epoch update received from another member. `my_pk` selects the
    /// sealed slice addressed to us; `my_sk` decrypts it. On success the local
    /// epoch and secret advance.
    pub fn apply_epoch_update(
        &mut self,
        update: &EpochUpdate,
        my_pk: MemberKey,
        my_sk: &XSecret,
    ) -> NcpResult<()> {
        if update.group_id != self.group_id {
            return Err(NcpError::Crypto("group id mismatch".into()));
        }
        if update.epoch <= self.epoch {
            // Stale update: ignore (we already at or past this epoch).
            return Ok(());
        }
        let sealed = update
            .sealed
            .iter()
            .find(|(pk, _)| *pk == my_pk)
            .map(|(_, blob)| blob)
            .ok_or_else(|| NcpError::Crypto("no epoch secret sealed to me".into()))?;
        let secret = sealed::open(my_sk, sealed)?
            .try_into()
            .map_err(|_| NcpError::Crypto("epoch secret wrong length".into()))?;
        self.epoch = update.epoch;
        self.epoch_secret = secret;
        // Track membership from the update (authoritative for the new epoch).
        self.members = update.sealed.iter().map(|(pk, _)| *pk).collect();
        Ok(())
    }

    /// Encrypt a group message on the current epoch.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> NcpResult<GroupCiphertext> {
        let key = self.content_key();
        let blob = group::seal_symmetric(&key, Direction::Sender, 0, plaintext)?;
        Ok(GroupCiphertext {
            epoch: self.epoch,
            blob,
        })
    }

    /// Decrypt a group message. The blob's counter must be replayed per epoch;
    /// here we accept a single message per call (the caller tracks counters).
    pub fn decrypt(&self, ct: &GroupCiphertext) -> NcpResult<Vec<u8>> {
        if ct.epoch > self.epoch {
            return Err(NcpError::Crypto("message from a future epoch".into()));
        }
        let key = self.content_key_for(ct.epoch);
        group::open_symmetric(&key, &ct.blob)
    }

    // ---- internals ---------------------------------------------------------

    /// Generate a fresh 256-bit epoch secret.
    fn next_epoch_secret(&self) -> EpochSecret {
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        secret
    }

    /// Advance to a new epoch with `secret`, optionally adding `new_pk`.
    fn apply_new_epoch(&mut self, secret: EpochSecret, add: bool, new_pk: MemberKey) -> NcpResult<()> {
        self.epoch += 1;
        if add {
            self.members.push(new_pk);
        }
        self.epoch_secret = secret;
        Ok(())
    }

    /// Build the broadcast [`EpochUpdate`] sealing the epoch secret to each
    /// current member.
    fn build_update(&self, secret: EpochSecret) -> NcpResult<EpochUpdate> {
        let mut sealed = Vec::with_capacity(self.members.len());
        for pk in &self.members {
            let blob = sealed::seal(pk, &secret)?;
            sealed.push((*pk, blob));
        }
        Ok(EpochUpdate {
            group_id: self.group_id,
            epoch: self.epoch,
            sealed,
        })
    }

    /// Content key for the *current* epoch.
    fn content_key(&self) -> [u8; 32] {
        self.content_key_for(self.epoch)
    }

    /// Content key for a given epoch, derived from the epoch secret with a
    /// domain-separated context binding group id + epoch.
    fn content_key_for(&self, epoch: u64) -> [u8; 32] {
        let mut ctx = Vec::with_capacity(2 + 32 + 8);
        ctx.extend_from_slice(HK_MLS_CONTENT);
        ctx.extend_from_slice(&self.group_id);
        ctx.extend_from_slice(&epoch.to_le_bytes());
        let mut out = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(&self.epoch_secret), &ctx);
        hk.expand(b"", &mut out).expect("32-byte output");
        out
    }
}

/// Verify that a set of epoch-update sealed slices is internally consistent:
/// every slice is non-empty and addressed to a distinct member. (A caller that
/// wants stronger guarantees opens each slice with the corresponding secret.)
pub fn validate_epoch_update(update: &EpochUpdate) -> NcpResult<()> {
    if update.sealed.is_empty() {
        return Err(NcpError::Crypto("empty epoch update".into()));
    }
    let mut seen: HashMap<MemberKey, ()> = HashMap::new();
    for (pk, blob) in &update.sealed {
        if blob.is_empty() {
            return Err(NcpError::Crypto("empty sealed slice".into()));
        }
        if seen.contains_key(pk) {
            return Err(NcpError::Crypto("duplicate member in update".into()));
        }
        seen.insert(*pk, ());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::PublicKey as XPublicKey;

    fn keypair() -> (MemberKey, XSecret) {
        let secret = XSecret::random_from_rng(rand::thread_rng());
        let pk = XPublicKey::from(&secret).to_bytes();
        (pk, secret)
    }

    #[test]
    fn creator_can_encrypt_decrypt_alone() {
        let (pk, _sk) = keypair();
        let mut g = MlsGroup::new([1u8; 32], pk).unwrap();
        let ct = g.encrypt(b"only me").unwrap();
        assert_eq!(g.decrypt(&ct).unwrap(), b"only me");
    }

    #[test]
    fn add_member_shares_new_epoch() {
        let (creator, _cs) = keypair();
        let (alice, alice_sk) = keypair();
        let mut g = MlsGroup::new([2u8; 32], creator).unwrap();
        let update = g.add_member(alice).unwrap();
        validate_epoch_update(&update).unwrap();
        assert_eq!(update.epoch, 1);
        // Build a fresh group for alice (she doesn't have the creator's state);
        // apply the update to learn the epoch secret.
        let mut alice_group = MlsGroup::new([2u8; 32], alice).unwrap();
        alice_group.apply_epoch_update(&update, alice, &alice_sk).unwrap();
        assert_eq!(alice_group.epoch(), 1);
        // Now both can talk in epoch 1.
        let ct = g.encrypt(b"hello alice").unwrap();
        assert_eq!(alice_group.decrypt(&ct).unwrap(), b"hello alice");
        let reply = alice_group.encrypt(b"hi creator").unwrap();
        assert_eq!(g.decrypt(&reply).unwrap(), b"hi creator");
    }

    #[test]
    fn removed_member_cannot_read_future_epochs() {
        let (creator, _cs) = keypair();
        let (alice, alice_sk) = keypair();
        let (bob, bob_sk) = keypair();
        let mut g = MlsGroup::new([3u8; 32], creator).unwrap();
        let u1 = g.add_member(alice).unwrap();
        let u2 = g.add_member(bob).unwrap();
        // Alice applies both updates (she was present for both epochs).
        let mut alice_group = MlsGroup::new([3u8; 32], alice).unwrap();
        alice_group.apply_epoch_update(&u1, alice, &alice_sk).unwrap();
        alice_group.apply_epoch_update(&u2, alice, &alice_sk).unwrap();
        // Bob joins at epoch 2: he only needs the latest update (u2), which is
        // the one that sealed his epoch secret. He was never in u1's list.
        let mut bob_group = MlsGroup::new([3u8; 32], bob).unwrap();
        bob_group.apply_epoch_update(&u2, bob, &bob_sk).unwrap();

        // Creator removes Bob.
        let u3 = g.remove_member(bob).unwrap().unwrap();
        assert_eq!(u3.epoch, 3);
        // Alice applies; Bob does NOT (he's gone).
        alice_group.apply_epoch_update(&u3, alice, &alice_sk).unwrap();
        assert_eq!(alice_group.epoch(), 3);
        assert_eq!(bob_group.epoch(), 2); // Bob stuck at epoch 2

        // Creator encrypts in epoch 3.
        let ct = g.encrypt(b"post-removal secret").unwrap();
        assert_eq!(ct.epoch, 3);
        // Alice (epoch 2) can read it.
        assert_eq!(alice_group.decrypt(&ct).unwrap(), b"post-removal secret");
        // Bob (epoch 1) cannot: wrong content key.
        assert!(bob_group.decrypt(&ct).is_err());
    }

    #[test]
    fn stale_update_ignored() {
        let (creator, _cs) = keypair();
        let (alice, alice_sk) = keypair();
        let mut g = MlsGroup::new([4u8; 32], creator).unwrap();
        let u1 = g.add_member(alice).unwrap();
        let mut ag = MlsGroup::new([4u8; 32], alice).unwrap();
        ag.apply_epoch_update(&u1, alice, &alice_sk).unwrap();
        // Re-applying the same (or older) epoch is a no-op.
        ag.apply_epoch_update(&u1, alice, &alice_sk).unwrap();
        assert_eq!(ag.epoch(), 1);
    }

    #[test]
    fn cannot_remove_last_member() {
        let (creator, _cs) = keypair();
        let mut g = MlsGroup::new([5u8; 32], creator).unwrap();
        assert!(g.remove_member(creator).is_err());
    }

    #[test]
    fn duplicate_add_rejected() {
        let (creator, _cs) = keypair();
        let (alice, _as) = keypair();
        let mut g = MlsGroup::new([6u8; 32], creator).unwrap();
        g.add_member(alice).unwrap();
        assert!(g.add_member(alice).is_err());
    }

    #[test]
    fn content_key_differs_per_epoch() {
        let (creator, _cs) = keypair();
        let (alice, _as) = keypair();
        let gid = [7u8; 32];
        let mut g = MlsGroup::new(gid, creator).unwrap();
        let k0 = g.content_key();
        g.add_member(alice).unwrap();
        let k1 = g.content_key();
        assert_ne!(k0, k1);
    }
}
