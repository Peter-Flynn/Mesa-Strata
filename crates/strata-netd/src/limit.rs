//! Front-door pre-auth rate limiting: bounded 4,096-entry LRU per-IP (`/32` IPv4, `/64`
//! IPv6) token bucket + per-IP concurrent pre-auth cap + global pre-auth semaphore.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const MAX_IP_ENTRIES: usize = 4096;
pub const PER_IP_BURST: f64 = 10.0;
pub const PER_IP_REFILL_PER_SEC: f64 = 1.0;
pub const MAX_PREAUTH_PER_IP: usize = 4;
pub const MAX_GLOBAL_PREAUTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpKey {
    V4(u32),
    /// Top 64 bits of an IPv6 address (`/64` prefix).
    V6(u64),
}

impl From<IpAddr> for IpKey {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => IpKey::V4(u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpKey::V4(u32::from(v4)),
                None => IpKey::V6((u128::from(v6) >> 64) as u64),
            },
        }
    }
}

struct IpEntry {
    tokens: f64,
    last: Instant,
    preauth: usize,
    stamp: u64,
}

pub struct RateLimiter {
    max_entries: usize,
    burst: f64,
    refill_per_sec: f64,
    max_per_ip_preauth: usize,
    max_global_preauth: usize,
    global_preauth: usize,
    clock: u64,
    entries: HashMap<IpKey, IpEntry>,
    lru: VecDeque<(u64, IpKey)>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(MAX_IP_ENTRIES, PER_IP_BURST, PER_IP_REFILL_PER_SEC, MAX_PREAUTH_PER_IP, MAX_GLOBAL_PREAUTH)
    }
}

impl RateLimiter {
    pub fn new(
        max_entries: usize,
        burst: f64,
        refill_per_sec: f64,
        max_per_ip_preauth: usize,
        max_global_preauth: usize,
    ) -> Self {
        Self {
            max_entries: max_entries.max(1),
            burst,
            refill_per_sec,
            max_per_ip_preauth: max_per_ip_preauth.max(1),
            max_global_preauth: max_global_preauth.max(1),
            global_preauth: 0,
            clock: 0,
            entries: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    fn evict_one(&mut self) {
        let scan = self.lru.len();
        for _ in 0..scan {
            let Some((stamp, key)) = self.lru.pop_front() else { break };
            let Some(e) = self.entries.get(&key) else { continue };
            if e.stamp != stamp {
                continue;
            }
            if e.preauth == 0 {
                self.entries.remove(&key);
                return;
            }
            // Keep active pre-auth entries tracked so they remain evictable once released.
            self.lru.push_back((stamp, key));
        }
        // Fallback if every entry has active preauth (only possible if max_entries <= max_global_preauth).
        if let Some((&k, _)) = self.entries.iter().min_by_key(|(_, e)| e.stamp) {
            self.entries.remove(&k);
        }
    }

    fn compact_lru(&mut self) {
        if self.lru.len() <= self.max_entries * 4 {
            return;
        }
        let entries = &self.entries;
        self.lru.retain(|(stamp, key)| entries.get(key).is_some_and(|e| e.stamp == *stamp));
    }

    pub fn try_admit(&mut self, ip: IpAddr, now: Instant) -> Option<IpKey> {
        if self.global_preauth >= self.max_global_preauth {
            return None;
        }
        let key = IpKey::from(ip);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.max_entries {
                self.evict_one();
            }
            self.entries.insert(key, IpEntry { tokens: self.burst, last: now, preauth: 0, stamp: 0 });
        }
        let entry = self.entries.get_mut(&key).unwrap();
        let dt = now.saturating_duration_since(entry.last).as_secs_f64();
        entry.tokens = (entry.tokens + dt * self.refill_per_sec).min(self.burst);
        entry.last = now;
        self.clock = self.clock.wrapping_add(1);
        entry.stamp = self.clock;
        self.lru.push_back((entry.stamp, key));
        let ok = entry.preauth < self.max_per_ip_preauth && entry.tokens >= 1.0;
        if ok {
            entry.tokens -= 1.0;
            entry.preauth += 1;
            self.global_preauth += 1;
        }
        self.compact_lru();
        ok.then_some(key)
    }

    pub fn release_preauth(&mut self, key: IpKey) {
        self.global_preauth = self.global_preauth.saturating_sub(1);
        if let Some(e) = self.entries.get_mut(&key) {
            e.preauth = e.preauth.saturating_sub(1);
        }
    }
}

pub struct PreAuthPermit {
    limiter: Arc<Mutex<RateLimiter>>,
    key: IpKey,
}

impl PreAuthPermit {
    pub fn acquire(limiter: &Arc<Mutex<RateLimiter>>, ip: IpAddr, now: Instant) -> Option<Self> {
        let key = limiter.lock().unwrap().try_admit(ip, now)?;
        Some(Self { limiter: limiter.clone(), key })
    }
}

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        self.limiter.lock().unwrap().release_preauth(self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn per_ip_cap_bucket_and_isolation() {
        let t0 = Instant::now();
        let mut rl = RateLimiter::default();
        let attacker: IpAddr = "198.51.100.7".parse().unwrap();
        let honest: IpAddr = "198.51.100.8".parse().unwrap();
        let v6_a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();

        // Concurrent pre-auth cap (4 per IP, including IPv4-mapped IPv6).
        let mut keys = Vec::new();
        for _ in 0..MAX_PREAUTH_PER_IP {
            keys.push(rl.try_admit(attacker, t0).unwrap());
        }
        assert!(rl.try_admit(attacker, t0).is_none());
        assert!(rl.try_admit(v4_mapped, t0).is_none());

        // Unrelated IP is completely unaffected.
        let hk = rl.try_admit(honest, t0).unwrap();
        rl.release_preauth(hk);

        // Drain burst (10 total) by releasing and reacquiring; 11th fails until refill.
        for k in keys {
            rl.release_preauth(k);
        }
        for _ in 0..6 {
            let k = rl.try_admit(attacker, t0).unwrap();
            rl.release_preauth(k);
        }
        assert!(rl.try_admit(attacker, t0).is_none());
        let k = rl.try_admit(attacker, t0 + Duration::from_secs(1)).unwrap();
        rl.release_preauth(k);

        // Same IPv6 /64 shares one bucket.
        for _ in 0..MAX_PREAUTH_PER_IP {
            rl.try_admit(v6_a, t0).unwrap();
        }
        assert!(rl.try_admit(v6_b, t0).is_none());
    }

    #[test]
    fn lru_bound_and_global_cap() {
        let t0 = Instant::now();
        let mut rl = RateLimiter::new(4, 10.0, 1.0, 4, 3);
        let k1 = rl.try_admit("10.0.0.1".parse().unwrap(), t0).unwrap();
        let k2 = rl.try_admit("10.0.0.2".parse().unwrap(), t0).unwrap();
        let k3 = rl.try_admit("10.0.0.3".parse().unwrap(), t0).unwrap();
        assert!(rl.try_admit("10.0.0.4".parse().unwrap(), t0).is_none(), "global pre-auth cap");
        rl.release_preauth(k1);
        rl.release_preauth(k2);
        rl.release_preauth(k3);
        for i in 10..30u8 {
            let k = rl.try_admit(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, i)), t0).unwrap();
            rl.release_preauth(k);
        }
        assert!(rl.entries.len() <= 4);

        // An entry with active preauth skipped during eviction must remain in LRU once released.
        let mut rl = RateLimiter::new(2, 10.0, 1.0, 4, 4);
        let pinned = rl.try_admit("10.0.1.1".parse().unwrap(), t0).unwrap();
        let idle = rl.try_admit("10.0.1.2".parse().unwrap(), t0).unwrap();
        rl.release_preauth(idle);
        let third = rl.try_admit("10.0.1.3".parse().unwrap(), t0).unwrap();
        rl.release_preauth(third);
        assert!(rl.entries.contains_key(&pinned) && !rl.entries.contains_key(&idle));
        rl.release_preauth(pinned);
        let fourth = rl.try_admit("10.0.1.4".parse().unwrap(), t0).unwrap();
        rl.release_preauth(fourth);
        let fifth = rl.try_admit("10.0.1.5".parse().unwrap(), t0).unwrap();
        rl.release_preauth(fifth);
        assert!(!rl.entries.contains_key(&pinned), "released entry must remain evictable via LRU");
    }
}
