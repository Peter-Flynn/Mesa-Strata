//! In-memory authentication state for `strata-zfsd`: bounded single-use challenge table,
//! global Ed25519 handshake op budget, and ephemeral `Role::RestoreOnly` token keys.
//!
//! No per-client lockout is kept here, so invalid attempts for a client name cannot deny
//! service to the legitimate client.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use strata_proto::crypto::{Ed25519PublicKey, random32};
use strata_proto::msg::RejectReason;
use zeroize::Zeroizing;

pub const CHALLENGE_TTL: Duration = Duration::from_secs(5);
pub const MAX_PENDING_CHALLENGES: usize = 64;
pub const MAX_RESTORE_TOKENS_PER_CLIENT: usize = 4;
pub const MAX_RESTORE_TOKEN_TTL_SECS: u64 = 24 * 3600;
const HANDSHAKE_OPS_PER_SEC: f64 = 100.0;
const HANDSHAKE_BURST: f64 = 100.0;

struct PendingChallenge {
    nonce: Zeroizing<[u8; 32]>,
    created: Instant,
}

struct EphemeralKey {
    pubkey: Ed25519PublicKey,
    expires: Instant,
}

struct TokenBucket {
    tokens: f64,
    capacity: f64,
    rate_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, rate_per_sec: f64, now: Instant) -> Self {
        Self { tokens: capacity, capacity, rate_per_sec, last: now }
    }

    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct AuthStore {
    pending: HashMap<u64, PendingChallenge>,
    budget: TokenBucket,
    restore_tokens: HashMap<String, Vec<EphemeralKey>>,
    revoke_epochs: HashMap<String, u64>,
}

impl AuthStore {
    pub fn new(now: Instant) -> Self {
        Self {
            pending: HashMap::new(),
            budget: TokenBucket::new(HANDSHAKE_BURST, HANDSHAKE_OPS_PER_SEC, now),
            restore_tokens: HashMap::new(),
            revoke_epochs: HashMap::new(),
        }
    }

    pub fn take_op_budget(&mut self, now: Instant) -> bool {
        self.budget.take(now)
    }

    pub fn issue_challenge(&mut self, conn_id: u64, now: Instant) -> Result<[u8; 32], RejectReason> {
        self.pending.retain(|_, c| now.saturating_duration_since(c.created) <= CHALLENGE_TTL);
        if self.pending.contains_key(&conn_id) {
            return Err(RejectReason::Internal);
        }
        if self.pending.len() >= MAX_PENDING_CHALLENGES {
            return Err(RejectReason::Overloaded);
        }
        let nonce = random32();
        self.pending.insert(conn_id, PendingChallenge { nonce: Zeroizing::new(nonce), created: now });
        Ok(nonce)
    }

    /// Removes the pending challenge unconditionally (single-use) and returns it only if
    /// still within `CHALLENGE_TTL`.
    pub fn take_challenge(&mut self, conn_id: u64, now: Instant) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.pending.remove(&conn_id)?;
        (now.saturating_duration_since(entry.created) <= CHALLENGE_TTL).then_some(entry.nonce)
    }

    pub fn drop_challenge(&mut self, conn_id: u64) {
        self.pending.remove(&conn_id);
    }

    pub fn register_restore_token(
        &mut self,
        client: &str,
        pubkey: Ed25519PublicKey,
        ttl: Duration,
        now: Instant,
    ) -> Result<(), String> {
        let list = self.restore_tokens.entry(client.to_string()).or_default();
        list.retain(|k| k.expires > now);
        if list.len() >= MAX_RESTORE_TOKENS_PER_CLIENT {
            return Err(format!(
                "client {client} already has {MAX_RESTORE_TOKENS_PER_CLIENT} active restore tokens; revoke or wait for expiry"
            ));
        }
        list.push(EphemeralKey { pubkey, expires: now + ttl });
        Ok(())
    }

    pub fn revoke_epoch(&self, client: &str) -> u64 {
        self.revoke_epochs.get(client).copied().unwrap_or(0)
    }

    pub fn revoke_restore_tokens(&mut self, client: &str) -> u64 {
        self.restore_tokens.remove(client);
        // Increment even when restore_tokens was already empty or expired so already-authenticated
        // ephemeral sessions for this client are still invalidated.
        let epoch = self.revoke_epochs.entry(client.to_string()).or_insert(0);
        *epoch = epoch.checked_add(1).expect("restore-token revoke epoch overflow");
        *epoch
    }

    pub fn has_restore_token(&mut self, client: &str, pubkey: Ed25519PublicKey, now: Instant) -> bool {
        let Some(list) = self.restore_tokens.get_mut(client) else {
            return false;
        };
        list.retain(|k| k.expires > now);
        list.iter().any(|k| k.pubkey == pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    #[test]
    fn challenges_are_single_use_bounded_and_expire() {
        let t0 = Instant::now();
        let mut store = AuthStore::new(t0);
        let n1 = store.issue_challenge(1, t0).unwrap();
        assert_eq!(*store.take_challenge(1, t0 + Duration::from_secs(4)).unwrap(), n1);
        assert!(store.take_challenge(1, t0 + Duration::from_secs(4)).is_none(), "single-use");

        let _ = store.issue_challenge(2, t0).unwrap();
        assert!(store.take_challenge(2, t0 + CHALLENGE_TTL + Duration::from_millis(1)).is_none(), "expired");

        for id in 10..(10 + MAX_PENDING_CHALLENGES as u64) {
            store.issue_challenge(id, t0).unwrap();
        }
        assert_eq!(store.issue_challenge(999, t0), Err(RejectReason::Overloaded));
        // Once previous entries expire, new entries succeed.
        assert!(store.issue_challenge(999, t0 + CHALLENGE_TTL + Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn restore_token_cap_expiry_and_revoke() {
        let t0 = Instant::now();
        let mut store = AuthStore::new(t0);
        assert_eq!(store.revoke_epoch("nas"), 0);
        assert_eq!(store.revoke_epoch("other"), 0);
        let mut pks = Vec::new();
        for _ in 0..MAX_RESTORE_TOKENS_PER_CLIENT {
            let pk = Ed25519Seed::generate().public_key();
            store.register_restore_token("nas", pk, Duration::from_secs(60), t0).unwrap();
            pks.push(pk);
        }
        let extra = Ed25519Seed::generate().public_key();
        assert!(store.register_restore_token("nas", extra, Duration::from_secs(60), t0).is_err());
        assert!(store.has_restore_token("nas", pks[0], t0 + Duration::from_secs(30)));
        assert!(!store.has_restore_token("nas", pks[0], t0 + Duration::from_secs(61)));
        // Expired entries cleared; new registration succeeds.
        store.register_restore_token("nas", extra, Duration::from_secs(60), t0 + Duration::from_secs(61)).unwrap();
        assert!(store.has_restore_token("nas", extra, t0 + Duration::from_secs(62)));
        assert_eq!(store.revoke_restore_tokens("nas"), 1);
        assert_eq!(store.revoke_epoch("nas"), 1);
        assert_eq!(store.revoke_epoch("other"), 0);
        assert!(!store.has_restore_token("nas", extra, t0 + Duration::from_secs(62)));
        // Revoking again with no active tokens still advances the client's epoch.
        assert_eq!(store.revoke_restore_tokens("nas"), 2);
        assert_eq!(store.revoke_epoch("nas"), 2);
        assert_eq!(store.revoke_epoch("other"), 0);
    }
}
