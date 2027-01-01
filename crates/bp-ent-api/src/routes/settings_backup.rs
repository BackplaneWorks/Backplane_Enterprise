//! Backup of a Backplane desktop's shared settings, per signed-in user.
//!
//! The desktop hub (`native/host/src/net/settings_backup.rs` in the Backplane
//! repo) sends the approved shared-settings allowlist as
//! `{"v":1,"entries":{key:{"value":"..","at":unix_s}}}`. The server merges it
//! into the stored copy per key, last write wins by `at` (ties: the larger
//! value, as the hubs do), and answers the merged copy, so a new machine
//! restores from it and every machine converges.
//!
//! Only allowlisted keys are accepted (a mirror of the hub's `is_shared`):
//! never secrets, folders/paths, ports, pane or build state. A key outside it
//! is refused (422), never silently stored.
//!
//! - `GET    /v1/me/settings-backup` the stored copy (empty when none)
//! - `PUT    /v1/me/settings-backup` merge, answer the merged copy
//! - `DELETE /v1/me/settings-backup` forget it

use crate::state::{rfc3339, ApiState};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use bp_ent_core::{audit, AuthKind, Error, Principal, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::BTreeMap;

/// The document's version; another is refused so an old server never mangles a newer shape.
pub const VERSION: u64 = 1;
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_KEY: usize = 256;
pub const MAX_VALUE: usize = 4096;

pub fn router() -> Router<ApiState> {
    Router::new().route("/v1/me/settings-backup", get(get_backup).put(put_backup).delete(delete_backup))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub value: String,
    pub at: u64,
}

/// The Backplane hub's shared-settings allowlist (`settings_sync::is_shared`), mirrored.
/// Keep the two in step: a key added there is refused here until added here too.
pub fn is_shared(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_KEY || key.chars().any(|c| c.is_control()) {
        return false;
    }
    const EXACT: &[&str] = &[
        "ui.theme", "theme", "ui.lang", "lang", "agent.provider", "agent.model", "agent.thinking", "models.favorites", "sidebar.view", "sidebar.groups", "sidebar.attention",
    ];
    const PREFIXES: &[&str] = &[
        "notify.", "sidebar.pin.", "sidebar.group.of.", "sidebar.group.name.", "sidebar.group.pick.", "sidebar.archived.", "sidebar.fold.", "sidebar.folder.def.", "sidebar.folder.name.", "sidebar.folder.fold.", "project.icon.", "project.color.", "project.pick.",
    ];
    // belt and braces: nothing that names a credential, even under an allowed prefix
    let lower = key.to_ascii_lowercase();
    if ["secret", "token", "password", "apikey", "api_key", "credential"].iter().any(|w| lower.contains(w)) {
        return false;
    }
    EXACT.contains(&key) || PREFIXES.iter().any(|p| key.strip_prefix(p).is_some_and(|r| !r.is_empty()))
}

/// Read a sent document: its entries, or why it is refused.
pub fn parse(doc: &Value) -> std::result::Result<BTreeMap<String, Entry>, String> {
    if doc["v"].as_u64() != Some(VERSION) {
        return Err(format!("v must be {VERSION}"));
    }
    let Some(obj) = doc["entries"].as_object() else { return Err("entries must be an object".into()) };
    if obj.len() > MAX_ENTRIES {
        return Err(format!("at most {MAX_ENTRIES} entries"));
    }
    let mut out = BTreeMap::new();
    for (k, e) in obj {
        if !is_shared(k) {
            return Err(format!("{k:?} is not a shared setting"));
        }
        let (Some(value), Some(at)) = (e["value"].as_str(), e["at"].as_u64()) else { return Err(format!("{k:?} needs a string value and a numeric at")) };
        if value.len() > MAX_VALUE {
            return Err(format!("{k:?} is longer than {MAX_VALUE} bytes"));
        }
        out.insert(k.clone(), Entry { value: value.to_string(), at });
    }
    Ok(out)
}

/// The stored copy as entries (anything unreadable or no longer allowed is dropped).
pub fn stored(v: &Value) -> BTreeMap<String, Entry> {
    v.as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| is_shared(k))
        .filter_map(|(k, e)| Some((k.clone(), Entry { value: e["value"].as_str()?.to_string(), at: e["at"].as_u64()? })))
        .collect()
}

/// Per-key last write wins; a tie goes to the larger value (the hubs' rule, so every side agrees).
pub fn merge(mut base: BTreeMap<String, Entry>, incoming: BTreeMap<String, Entry>) -> (BTreeMap<String, Entry>, usize) {
    let mut changed = 0;
    for (k, e) in incoming {
        let take = match base.get(&k) {
            None => true,
            Some(cur) => e.value != cur.value && (e.at > cur.at || (e.at == cur.at && e.value > cur.value)),
        };
        if take {
            base.insert(k, e);
            changed += 1;
        }
    }
    (base, changed)
}

fn to_json(m: &BTreeMap<String, Entry>) -> Value {
    let mut o = Map::new();
    for (k, e) in m {
        o.insert(k.clone(), json!({"value": e.value, "at": e.at}));
    }
    Value::Object(o)
}

/// A person's own backup: their browser session or a full-scope user token (the desktop's), never a device token.
fn require_user(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken || p.scopes != bp_ent_core::rbac::Scopes::All {
        return Err(Error::Forbidden);
    }
    Ok(())
}

async fn load(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, p: &Principal) -> Result<(BTreeMap<String, Entry>, Option<time::OffsetDateTime>)> {
    let row = sqlx::query("SELECT entries, updated_at FROM settings_backups WHERE tenant_id = $1 AND user_id = $2")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(match row {
        Some(r) => (stored(&r.get::<Value, _>("entries")), Some(r.get("updated_at"))),
        None => (BTreeMap::new(), None),
    })
}

fn answer(m: &BTreeMap<String, Entry>, at: Option<time::OffsetDateTime>, changed: usize) -> Json<Value> {
    Json(json!({"v": VERSION, "entries": to_json(m), "updatedAt": at.map(rfc3339), "changed": changed}))
}

async fn get_backup(State(st): State<ApiState>, p: Principal) -> Result<Json<Value>> {
    require_user(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (m, at) = load(&mut tx, &p).await?;
    tx.commit().await?;
    Ok(answer(&m, at, 0))
}

async fn put_backup(State(st): State<ApiState>, p: Principal, Json(doc): Json<Value>) -> Result<Json<Value>> {
    require_user(&p)?;
    let incoming = parse(&doc).map_err(Error::invalid)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    // the row is locked for the merge, so two machines backing up at once both land
    sqlx::query("INSERT INTO settings_backups (tenant_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;
    let r = sqlx::query("SELECT entries FROM settings_backups WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .fetch_one(&mut *tx)
        .await?;
    let (merged, changed) = merge(stored(&r.get::<Value, _>("entries")), incoming);
    if merged.len() > MAX_ENTRIES {
        return Err(Error::invalid(format!("at most {MAX_ENTRIES} entries")));
    }
    let at: time::OffsetDateTime = if changed > 0 {
        let at = sqlx::query("UPDATE settings_backups SET entries = $3, updated_at = now() WHERE tenant_id = $1 AND user_id = $2 RETURNING updated_at")
            .bind(p.tenant_id.0)
            .bind(p.user_id.0)
            .bind(to_json(&merged))
            .fetch_one(&mut *tx)
            .await?
            .get("updated_at");
        audit::append(&mut tx, &p, "settings_backup.saved", "settings_backup", json!({"changed": changed, "entries": merged.len()})).await?;
        at
    } else {
        sqlx::query("SELECT updated_at FROM settings_backups WHERE tenant_id = $1 AND user_id = $2").bind(p.tenant_id.0).bind(p.user_id.0).fetch_one(&mut *tx).await?.get("updated_at")
    };
    tx.commit().await?;
    Ok(answer(&merged, Some(at), changed))
}

async fn delete_backup(State(st): State<ApiState>, p: Principal) -> Result<StatusCode> {
    require_user(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    sqlx::query("DELETE FROM settings_backups WHERE tenant_id = $1 AND user_id = $2").bind(p.tenant_id.0).bind(p.user_id.0).execute(&mut *tx).await?;
    audit::append(&mut tx, &p, "settings_backup.deleted", "settings_backup", json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(v: &str, at: u64) -> Entry { Entry { value: v.into(), at } }

    #[test]
    fn only_the_hubs_allowlist_is_accepted() {
        // every kind the hub shares (its `settings_sync::is_shared`): a kind missing here refuses the hub's whole document (422)
        for k in [
            "ui.theme", "theme", "ui.lang", "lang", "agent.provider", "agent.model", "agent.thinking", "models.favorites", "sidebar.view", "sidebar.groups", "sidebar.attention", "notify.quiet",
            "sidebar.pin.p1", "sidebar.group.of.p1", "sidebar.group.name.g1", "sidebar.group.pick.g1", "sidebar.archived.p1", "sidebar.fold.p1", "sidebar.folder.def.f1", "sidebar.folder.name.f1",
            "sidebar.folder.fold.f1", "project.icon.p2", "project.color.p2", "project.pick.p2",
        ] {
            assert!(is_shared(k), "{k}");
        }
        for k in ["", "secret.openai", "enterprise.url", "enterprise.token", "kicad.main.t1", "port", "notify.", "sidebar.pin.", "sidebar.folder.def.", "sidebar.folder.", "notify.api_token", "files.max.mb", "home.at"] {
            assert!(!is_shared(k), "{k}");
        }
    }

    #[test]
    fn a_document_with_a_machine_local_key_is_refused_whole() {
        let ok = json!({"v":1,"entries":{"ui.theme":{"value":"dark","at":5}}});
        assert_eq!(parse(&ok).unwrap().get("ui.theme"), Some(&e("dark", 5)));
        assert!(parse(&json!({"v":1,"entries":{"ui.theme":{"value":"dark","at":5},"secret.x":{"value":"k","at":1}}})).is_err());
        assert!(parse(&json!({"v":2,"entries":{}})).is_err());
        assert!(parse(&json!({"v":1,"entries":{"ui.theme":{"value":"dark"}}})).is_err());
        assert!(parse(&json!({"v":1,"entries":{"ui.theme":{"value":"x".repeat(MAX_VALUE + 1),"at":1}}})).is_err());
    }

    #[test]
    fn merge_is_last_write_wins_and_keeps_newer_and_clears() {
        let base: BTreeMap<_, _> = [("ui.theme".to_string(), e("dark", 10)), ("lang".to_string(), e("en", 10))].into();
        let inc: BTreeMap<_, _> = [("ui.theme".to_string(), e("light", 5)), ("lang".to_string(), e("", 11)), ("notify.quiet".to_string(), e("22:00-07:00", 3))].into();
        let (m, n) = merge(base, inc);
        assert_eq!(n, 2);
        assert_eq!(m["ui.theme"], e("dark", 10), "an older write never wins");
        assert_eq!(m["lang"], e("", 11), "a clear propagates");
        assert_eq!(m["notify.quiet"], e("22:00-07:00", 3));
        let (_, again) = merge(m.clone(), m);
        assert_eq!(again, 0, "merging the same copy changes nothing");
    }

    #[test]
    fn a_tie_goes_to_the_larger_value_on_every_side() {
        let a: BTreeMap<_, _> = [("theme".to_string(), e("a", 7))].into();
        let b: BTreeMap<_, _> = [("theme".to_string(), e("b", 7))].into();
        assert_eq!(merge(a.clone(), b.clone()).0, merge(b, a).0);
    }
}
