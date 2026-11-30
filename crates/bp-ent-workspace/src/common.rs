//! Small helpers shared by the workspace routes.

use bp_ent_core::rbac::Scopes;
use bp_ent_core::{AuthKind, Error, Principal, Result, Role};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// A person or their full-scope token. Narrow device tokens (KiCad's HTTP
/// library config) and scope-limited tokens never reach personal data.
pub(crate) fn require_user_auth(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken || p.scopes != Scopes::All {
        return Err(Error::Forbidden);
    }
    Ok(())
}

pub(crate) fn rfc3339(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339).unwrap_or_default()
}

pub(crate) fn rfc3339_opt(ts: Option<OffsetDateTime>) -> Option<String> {
    ts.map(rfc3339)
}

/// Trim, drop control characters, cap the length.
pub(crate) fn clean_text(s: &str, max: usize) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Like [`clean_text`] but keeps newlines and tabs (multi-line fields).
pub(crate) fn clean_multiline(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\t')).collect::<String>().trim().to_string()
}

/// Parse a role list for sharing. External reviewers are guests: nothing in
/// the workspace can be shared with them.
pub(crate) fn parse_share_roles(raw: &[String]) -> Result<Vec<Role>> {
    let mut out: Vec<Role> = Vec::new();
    for s in raw {
        let r = Role::parse(s)?;
        if r == Role::ExternalReviewer {
            return Err(Error::invalid("external reviewers cannot be given access"));
        }
        if !out.contains(&r) {
            out.push(r);
        }
    }
    Ok(out)
}

pub(crate) fn role_strings(roles: &[Role]) -> Vec<String> {
    roles.iter().map(|r| r.as_str().to_string()).collect()
}

const DEFAULT_MAX_TRACKED_KEYS: usize = 20_000;

/// Fixed-window counter per key (in-process backstop).
#[derive(Clone)]
pub(crate) struct RateLimiter {
    max: u32,
    window: Duration,
    max_keys: usize,
    hits: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl RateLimiter {
    pub(crate) fn new(max: u32, window: Duration) -> Self {
        Self::with_max_keys(max, window, DEFAULT_MAX_TRACKED_KEYS)
    }

    pub(crate) fn with_max_keys(max: u32, window: Duration, max_keys: usize) -> Self {
        Self {
            max: max.max(1),
            window,
            max_keys: max_keys.max(1),
            hits: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Count `n` hits; false when the key would go over its limit or when the
    /// table is full of active keys from a distinct-key flood.
    pub(crate) fn allow_n(&self, key: &str, n: u32) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() >= self.max_keys {
            let window = self.window;
            hits.retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        if !hits.contains_key(key) && hits.len() >= self.max_keys {
            return false;
        }
        let entry = hits.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(n);
        entry.1 <= self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_roles_reject_guests_and_dedupe() {
        assert!(parse_share_roles(&["external_reviewer".into()]).is_err());
        assert!(parse_share_roles(&["root".into()]).is_err());
        let r = parse_share_roles(&["engineer".into(), "engineer".into(), "librarian".into()]).unwrap();
        assert_eq!(r, vec![Role::Engineer, Role::Librarian]);
    }

    #[test]
    fn limiter_counts_batches() {
        let l = RateLimiter::new(3, Duration::from_secs(60));
        assert!(l.allow_n("a", 2));
        assert!(!l.allow_n("a", 2));
        assert!(l.allow_n("b", 3));
    }

    #[test]
    fn limiter_caps_tracked_keys_under_flood() {
        let l = RateLimiter::with_max_keys(3, Duration::from_millis(20), 2);
        assert!(l.allow_n("k1", 1));
        assert!(l.allow_n("k2", 1));
        assert!(!l.allow_n("k3", 1));
        std::thread::sleep(Duration::from_millis(25));
        assert!(l.allow_n("k3", 1));
    }

    #[test]
    fn text_cleaning() {
        assert_eq!(clean_text("  a\u{7}b\n ", 10), "ab");
        assert_eq!(clean_multiline(" a\n\tb\u{0} "), "a\n\tb");
    }
}
