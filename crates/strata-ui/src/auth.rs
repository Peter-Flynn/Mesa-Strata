// SPDX-License-Identifier: CC0-1.0

//! Loopback dashboard session authentication, single-use launch tokens, Host pinning
//! (DNS-rebinding defense), and CSRF header validation.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SESSION_COOKIE_NAME: &str = "strata_session";
pub const MAX_LAUNCH_TOKENS: usize = 16;
pub const LAUNCH_TOKEN_TTL: Duration = Duration::from_secs(60);

#[derive(Zeroize, ZeroizeOnDrop)]
struct SecretToken(String);

impl SecretToken {
    fn generate() -> anyhow::Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|e| anyhow!("OS CSPRNG failed: {e}"))?;
        Ok(Self(hex::encode(raw.as_slice())))
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

struct LaunchToken {
    token: SecretToken,
    expires_at: Instant,
}

pub struct AuthManager {
    session_token: SecretToken,
    csrf_token: SecretToken,
    launch_tokens: Mutex<VecDeque<LaunchToken>>,
}

impl AuthManager {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            session_token: SecretToken::generate()?,
            csrf_token: SecretToken::generate()?,
            launch_tokens: Mutex::new(VecDeque::with_capacity(MAX_LAUNCH_TOKENS)),
        })
    }

    pub fn csrf_token(&self) -> &str {
        self.csrf_token.as_str()
    }

    pub fn mint_launch_token(&self) -> anyhow::Result<Zeroizing<String>> {
        self.mint_launch_token_at(Instant::now())
    }

    pub(crate) fn mint_launch_token_at(&self, now: Instant) -> anyhow::Result<Zeroizing<String>> {
        let secret = SecretToken::generate()?;
        let minted = Zeroizing::new(secret.as_str().to_string());
        let mut queue = self.launch_tokens.lock().unwrap_or_else(|p| p.into_inner());
        prune_expired(&mut queue, now);
        while queue.len() >= MAX_LAUNCH_TOKENS {
            // Dropping the popped `SecretToken` zeroizes it in place.
            queue.pop_front();
        }
        queue.push_back(LaunchToken { token: secret, expires_at: now + LAUNCH_TOKEN_TTL });
        Ok(minted)
    }

    pub fn exchange_launch_token(&self, token: &str) -> Option<Zeroizing<String>> {
        self.exchange_launch_token_at(token, Instant::now())
    }

    pub(crate) fn exchange_launch_token_at(&self, token: &str, now: Instant) -> Option<Zeroizing<String>> {
        let mut queue = self.launch_tokens.lock().unwrap_or_else(|p| p.into_inner());
        prune_expired(&mut queue, now);

        // Compare every live token without early exit so queue position is not leaked by timing.
        let mut matched_idx = None;
        for (idx, entry) in queue.iter().enumerate() {
            if ct_eq(entry.token.as_bytes(), token.as_bytes()) {
                matched_idx = Some(idx);
            }
        }
        let idx = matched_idx?;
        let _consumed = queue.remove(idx);
        Some(Zeroizing::new(self.session_token.as_str().to_string()))
    }

    pub fn validate_session(&self, cookie_header: Option<&str>) -> bool {
        extract_session_cookie(cookie_header).is_some_and(|val| ct_eq(val.as_bytes(), self.session_token.as_bytes()))
    }

    pub fn validate_csrf(
        &self,
        origin: Option<&str>,
        sec_fetch_site: Option<&str>,
        csrf_header: Option<&str>,
        port: u16,
    ) -> bool {
        let Some(token) = csrf_header else {
            return false;
        };
        if !ct_eq(token.as_bytes(), self.csrf_token.as_bytes()) {
            return false;
        }
        if let Some(orig) = origin {
            let expected = format!("http://127.0.0.1:{port}");
            if orig != expected {
                return false;
            }
        }
        if let Some(site) = sec_fetch_site
            && !site.eq_ignore_ascii_case("same-origin")
        {
            return false;
        }
        true
    }
}

fn prune_expired(queue: &mut VecDeque<LaunchToken>, now: Instant) {
    queue.retain(|entry| entry.expires_at > now);
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // `black_box` prevents the optimizer from lowering the XOR loop into a short-circuiting memcmp.
    std::hint::black_box(diff) == 0
}

pub fn validate_host(host: Option<&str>, port: u16) -> bool {
    let Some(host) = host else {
        return false;
    };
    host == format!("127.0.0.1:{port}")
}

pub fn extract_session_cookie(cookie_header: Option<&str>) -> Option<&str> {
    let header = cookie_header?;
    let mut found: Option<&str> = None;
    for part in header.split(';') {
        let trimmed = part.trim();
        let Some((name, val)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() == SESSION_COOKIE_NAME {
            let val = val.trim();
            if val.is_empty() || found.is_some() {
                return None;
            }
            found = Some(val);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_tokens_are_single_use_bounded_and_expire() {
        let auth = AuthManager::new().unwrap();
        let t0 = Instant::now();

        let tok = auth.mint_launch_token_at(t0).unwrap();
        assert_eq!(tok.len(), 64);
        let session = auth.exchange_launch_token_at(&tok, t0 + Duration::from_secs(1)).unwrap();
        assert_eq!(session.len(), 64);
        assert!(auth.exchange_launch_token_at(&tok, t0 + Duration::from_secs(2)).is_none());

        let expired = auth.mint_launch_token_at(t0).unwrap();
        assert!(auth.exchange_launch_token_at(&expired, t0 + LAUNCH_TOKEN_TTL).is_none());

        let oldest = auth.mint_launch_token_at(t0).unwrap();
        let mut newest = Zeroizing::new(String::new());
        for _ in 0..MAX_LAUNCH_TOKENS {
            newest = auth.mint_launch_token_at(t0).unwrap();
        }
        assert!(auth.exchange_launch_token_at(&oldest, t0 + Duration::from_secs(1)).is_none());
        assert!(auth.exchange_launch_token_at(&newest, t0 + Duration::from_secs(1)).is_some());
    }

    #[test]
    fn host_cookie_and_csrf_checks_enforce_exact_loopback_origin() {
        let auth = AuthManager::new().unwrap();
        let tok = auth.mint_launch_token().unwrap();
        let sess = auth.exchange_launch_token(&tok).unwrap();

        assert!(validate_host(Some("127.0.0.1:43210"), 43210));
        assert!(!validate_host(Some("localhost:43210"), 43210));
        assert!(!validate_host(Some("evil.example:43210"), 43210));
        assert!(!validate_host(Some("127.0.0.1:43211"), 43210));
        assert!(!validate_host(None, 43210));

        let header = format!("foo=bar; {SESSION_COOKIE_NAME}={}; theme=dark", sess.as_str());
        assert_eq!(extract_session_cookie(Some(&header)), Some(sess.as_str()));
        assert!(auth.validate_session(Some(&header)));
        assert!(!auth.validate_session(Some("strata_session=deadbeef")));
        assert!(!auth.validate_session(None));

        let csrf = auth.csrf_token();
        assert!(auth.validate_csrf(Some("http://127.0.0.1:9999"), Some("same-origin"), Some(csrf), 9999));
        assert!(auth.validate_csrf(None, Some("Same-Origin"), Some(csrf), 9999));
        assert!(!auth.validate_csrf(Some("http://localhost:9999"), Some("same-origin"), Some(csrf), 9999));
        assert!(!auth.validate_csrf(Some("http://127.0.0.1:9999"), Some("cross-site"), Some(csrf), 9999));
        assert!(!auth.validate_csrf(Some("http://127.0.0.1:9999"), Some("same-origin"), Some("wrong"), 9999));
        assert!(!auth.validate_csrf(Some("http://127.0.0.1:9999"), Some("same-origin"), None, 9999));
    }
}
