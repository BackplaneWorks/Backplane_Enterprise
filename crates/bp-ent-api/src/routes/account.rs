//! A person's own data: export it, or delete the account (GDPR Art. 15/17/20,
//! CCPA, App Store guideline 5.1.1(v)).
//!
//! - `GET    /v1/me/export` a JSON bundle of everything held about the caller
//! - `DELETE /v1/me`        delete the caller's account; body `{"confirm": "<their e-mail>"}`
//!
//! Deletion removes the person's credentials, devices, settings backup and
//! other private rows. The user row itself is deleted when nothing the org
//! keeps points at it; otherwise it stays as a tombstone with no personal data
//! (status `deleted`, synthetic address, no name, no IdP link), so the org's
//! orders, parts and reviews keep a stable, anonymous author.
//!
//! - The only active org admin of an org with other members is refused (409):
//!   they make someone else admin first (or remove the others).
//! - The only member closes the workspace with them: tenant status `deleted`,
//!   slug released, every background job stops seeing it, and the operator
//!   purge (`bp_purge_deleted_tenants`) removes it entirely later. It is
//!   refused while a paid subscription is live or a remote hub is running, so
//!   nothing keeps billing a workspace nobody can sign in to.
//!
//! Both answer to a browser session or a full-scope user token (the desktop
//! and mobile apps, which must offer in-app deletion); never a device token.

use crate::routes::me::{token_out, TOKEN_COLS};
use crate::routes::settings_backup;
use crate::state::{rfc3339, rfc3339_opt, ApiState};
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use bp_ent_core::{audit, AuthKind, Error, Principal, Result, Tx};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;

/// Version of the export document.
pub const EXPORT_VERSION: u64 = 1;
/// Most recent audit entries by the caller included in an export.
pub const EXPORT_AUDIT_LIMIT: i64 = 1000;
/// Subscription states in which closing a workspace would keep charging it.
pub const LIVE_SUBSCRIPTION: &[&str] = &["trialing", "active", "past_due", "unpaid", "incomplete", "paused"];

pub fn router() -> Router<ApiState> {
    Router::new().route("/v1/me/export", get(export)).route("/v1/me", axum::routing::delete(delete_me))
}

fn require_user(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken || p.scopes != bp_ent_core::rbac::Scopes::All {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn rate_limit(st: &ApiState, what: &str, p: &Principal) -> Result<()> {
    if st.limiter.allow(&format!("{what}:{}", p.user_id)) {
        Ok(())
    } else {
        Err(Error::TooManyRequests)
    }
}

async fn table_exists(tx: &mut Tx, name: &str) -> Result<bool> {
    Ok(sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL").bind(format!("public.{name}")).fetch_one(&mut **tx).await?)
}

// ------------------------------------------------------------------ export

async fn export(State(st): State<ApiState>, p: Principal) -> Result<Response> {
    require_user(&p)?;
    rate_limit(&st, "export", &p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let doc = build_export(&mut tx, &p).await?;
    audit::append(&mut tx, &p, "account.exported", &format!("user:{}", p.user_id), json!({})).await?;
    tx.commit().await?;
    let mut resp = Json(doc).into_response();
    resp.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"backplane-account-export.json\""));
    Ok(resp)
}

/// Everything held about the caller, as one JSON document. Secrets are never
/// included (token hashes, push tokens, sealed values), only their metadata.
pub async fn build_export(tx: &mut Tx, p: &Principal) -> Result<Value> {
    let (t, u) = (p.tenant_id.0, p.user_id.0);
    let r = sqlx::query(
        "SELECT u.email, u.name, u.role, u.status, u.created_at, u.last_login_at, i.kind AS idp_kind, i.display_name AS idp_name, \
                o.id AS org_id, o.slug, o.name AS org_name, o.created_at AS org_created, \
                (SELECT count(*) FROM users m WHERE m.tenant_id = o.id AND m.status <> 'deleted') AS members \
         FROM users u JOIN tenants o ON o.id = u.tenant_id LEFT JOIN identity_providers i ON i.tenant_id = u.tenant_id AND i.id = u.idp_id \
         WHERE u.tenant_id = $1 AND u.id = $2",
    )
    .bind(t)
    .bind(u)
    .fetch_one(&mut **tx)
    .await?;
    let profile = json!({
        "userId": p.user_id,
        "email": r.get::<String, _>("email"),
        "displayName": r.get::<String, _>("name"),
        "status": r.get::<String, _>("status"),
        "createdAt": rfc3339(r.get("created_at")),
        "lastLoginAt": rfc3339_opt(r.get("last_login_at")),
        "signInWith": r.get::<Option<String>, _>("idp_kind").map(|k| json!({"kind": k, "name": r.get::<Option<String>, _>("idp_name")})),
    });
    let membership = json!({
        "orgId": r.get::<uuid::Uuid, _>("org_id"),
        "orgSlug": r.get::<String, _>("slug"),
        "orgName": r.get::<String, _>("org_name"),
        "orgCreatedAt": rfc3339(r.get("org_created")),
        "role": r.get::<String, _>("role"),
        "members": r.get::<i64, _>("members"),
    });

    let tokens: Vec<Value> = sqlx::query(&format!("SELECT {TOKEN_COLS} FROM auth_tokens WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at DESC"))
        .bind(t)
        .bind(u)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|r| serde_json::to_value(token_out(r, p.token_id)).unwrap_or(Value::Null))
        .collect();

    let settings = sqlx::query("SELECT entries, updated_at FROM settings_backups WHERE tenant_id = $1 AND user_id = $2").bind(t).bind(u).fetch_optional(&mut **tx).await?;
    let settings_backup = match settings {
        Some(r) => {
            let entries = settings_backup::stored(&r.get::<Value, _>("entries"));
            let mut o = Map::new();
            for (k, e) in entries {
                o.insert(k, json!({"value": e.value, "at": e.at}));
            }
            json!({"entries": o, "updatedAt": rfc3339(r.get("updated_at"))})
        }
        None => Value::Null,
    };

    let mut push_devices = Vec::new();
    if table_exists(tx, "push_devices").await? {
        for r in sqlx::query("SELECT id, platform, bundle, kind, device_name, muted, created_at, updated_at FROM push_devices WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at")
            .bind(t)
            .bind(u)
            .fetch_all(&mut **tx)
            .await?
        {
            push_devices.push(json!({
                "id": r.get::<uuid::Uuid, _>("id"),
                "platform": r.get::<String, _>("platform"),
                "app": r.get::<String, _>("bundle"),
                "kind": r.get::<String, _>("kind"),
                "deviceName": r.get::<String, _>("device_name"),
                "muted": r.get::<bool, _>("muted"),
                "createdAt": rfc3339(r.get("created_at")),
                "updatedAt": rfc3339(r.get("updated_at")),
            }));
        }
    }

    // Google / GitHub accounts linked for sign-in (ids only, as stored).
    let mut linked_accounts = Vec::new();
    if table_exists(tx, "social_identities").await? {
        for r in sqlx::query("SELECT provider, subject, created_at FROM social_identities WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at")
            .bind(t)
            .bind(u)
            .fetch_all(&mut **tx)
            .await?
        {
            linked_accounts.push(json!({
                "provider": r.get::<String, _>("provider"),
                "subject": r.get::<String, _>("subject"),
                "linkedAt": rfc3339(r.get("created_at")),
            }));
        }
    }

    // Invitations addressed to this person in this workspace (never the
    // token, nor who sent it: that is another person's data).
    let mut invitations = Vec::new();
    if table_exists(tx, "invitations").await? {
        let email: String = r.get("email");
        for r in sqlx::query(
            "SELECT id, role, created_at, expires_at, accepted_at, revoked_at FROM invitations \
             WHERE tenant_id = $1 AND (email = $2 OR accepted_by = $3) ORDER BY created_at",
        )
        .bind(t)
        .bind(&email)
        .bind(u)
        .fetch_all(&mut **tx)
        .await?
        {
            invitations.push(json!({
                "id": r.get::<uuid::Uuid, _>("id"),
                "role": r.get::<String, _>("role"),
                "createdAt": rfc3339(r.get("created_at")),
                "expiresAt": rfc3339(r.get("expires_at")),
                "acceptedAt": rfc3339_opt(r.get("accepted_at")),
                "revokedAt": rfc3339_opt(r.get("revoked_at")),
            }));
        }
    }

    // The caller's own actions: counts per action, and the latest entries
    // (what and on which item; details can name other people, so they stay out).
    let actor = p.user_id.to_string();
    let mut by_action = Map::new();
    let mut total = 0i64;
    for r in sqlx::query("SELECT action, count(*) AS n FROM audit_log WHERE tenant_id = $1 AND actor = $2 AND actor_kind <> 'system' GROUP BY action ORDER BY action")
        .bind(t)
        .bind(&actor)
        .fetch_all(&mut **tx)
        .await?
    {
        let n: i64 = r.get("n");
        total += n;
        by_action.insert(r.get("action"), json!(n));
    }
    let recent: Vec<Value> = sqlx::query("SELECT at_us, action, target FROM audit_log WHERE tenant_id = $1 AND actor = $2 AND actor_kind <> 'system' ORDER BY seq DESC LIMIT $3")
        .bind(t)
        .bind(&actor)
        .bind(EXPORT_AUDIT_LIMIT)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|r| {
            let at = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(r.get::<i64, _>("at_us")) * 1000).map(rfc3339).unwrap_or_default();
            json!({"at": at, "action": r.get::<String, _>("action"), "target": r.get::<String, _>("target")})
        })
        .collect();

    Ok(json!({
        "v": EXPORT_VERSION,
        "exportedAt": rfc3339(time::OffsetDateTime::now_utc()),
        "profile": profile,
        "memberships": [membership],
        "credentials": tokens,
        "settingsBackup": settings_backup,
        "pushDevices": push_devices,
        "linkedAccounts": linked_accounts,
        "invitations": invitations,
        "audit": {"total": total, "byAction": by_action, "recent": recent, "recentLimit": EXPORT_AUDIT_LIMIT},
    }))
}

// ------------------------------------------------------------------ delete

#[derive(Deserialize)]
struct DeleteReq {
    /// The caller's e-mail, typed again: a deletion is never one stray request.
    confirm: String,
}

/// What a deletion did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The user row is gone.
    Deleted,
    /// The org keeps records pointing at the user: the row stays, scrubbed.
    Tombstoned,
}

async fn delete_me(State(st): State<ApiState>, p: Principal, Json(req): Json<DeleteReq>) -> Result<Response> {
    require_user(&p)?;
    rate_limit(&st, "delete", &p)?;
    if !req.confirm.trim().eq_ignore_ascii_case(&p.email) {
        return Err(Error::invalid("type your account e-mail to confirm"));
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (outcome, closed) = delete_account(&mut tx, &p).await?;
    tx.commit().await?;
    tracing::info!(tenant = %p.tenant_id, user = %p.user_id, ?outcome, workspace_closed = closed, "account deleted");
    let clear = crate::routes::sso::set_cookie(&st.ctx, st.ctx.config.session_cookie_name(), "", 0);
    Ok((StatusCode::OK, [(header::SET_COOKIE, clear)], Json(json!({"deleted": true, "workspaceClosed": closed, "tombstone": outcome == Outcome::Tombstoned}))).into_response())
}

/// Delete the caller's account inside `tx`. Returns what happened to the
/// user row and whether the workspace was closed with it.
pub async fn delete_account(tx: &mut Tx, p: &Principal) -> Result<(Outcome, bool)> {
    let (t, u) = (p.tenant_id.0, p.user_id.0);
    // Same lock as the admin console's role/status changes, so a concurrent
    // demotion or invite cannot slip past the checks below.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('bpe-admins:' || $1, 0))").bind(t.to_string()).execute(&mut **tx).await?;
    let me = sqlx::query("SELECT role, status FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE").bind(t).bind(u).fetch_one(&mut **tx).await?;
    let (role, status): (String, String) = (me.get("role"), me.get("status"));
    // Members who joined (active or suspended). Pending invitees never
    // joined: they do not keep a workspace open, their invitations are
    // revoked when it closes.
    let others: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant_id = $1 AND id <> $2 AND status IN ('active', 'suspended')").bind(t).bind(u).fetch_one(&mut **tx).await?;
    let close = others == 0;

    if close {
        ensure_nothing_billing(tx, p).await?;
    } else if role == "org_admin" && status == "active" {
        let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant_id = $1 AND id <> $2 AND role = 'org_admin' AND status = 'active'")
            .bind(t)
            .bind(u)
            .fetch_one(&mut **tx)
            .await?;
        if admins == 0 {
            return Err(Error::conflict("you are the only org admin: make another member an org admin first, or remove the other members"));
        }
    }

    // Audit before the row goes (the entry names the id only, never the address).
    audit::append(tx, p, "account.deleted", &format!("user:{u}"), json!({"role": role, "workspaceClosed": close})).await?;

    // Private rows first, whichever way the user row goes.
    remove_private_rows(tx, p).await?;

    sqlx::query("SAVEPOINT bp_delete_user").execute(&mut **tx).await?;
    let outcome = match sqlx::query("DELETE FROM users WHERE tenant_id = $1 AND id = $2").bind(t).bind(u).execute(&mut **tx).await {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT bp_delete_user").execute(&mut **tx).await?;
            Outcome::Deleted
        }
        // PostgreSQL 18 reports ON DELETE RESTRICT separately from other foreign key violations.
        Err(sqlx::Error::Database(e)) if matches!(e.code().as_deref(), Some("23001" | "23503")) => {
            sqlx::query("ROLLBACK TO SAVEPOINT bp_delete_user").execute(&mut **tx).await?;
            sqlx::query(
                "UPDATE users SET status = 'deleted', deleted_at = now(), email = 'deleted-' || id::text || '@deleted.invalid', name = '', \
                 idp_id = NULL, idp_subject = NULL, last_login_at = NULL WHERE tenant_id = $1 AND id = $2",
            )
            .bind(t)
            .bind(u)
            .execute(&mut **tx)
            .await?;
            Outcome::Tombstoned
        }
        Err(e) => return Err(e.into()),
    };

    if close {
        sqlx::query("UPDATE tenants SET status = 'deleted', deleted_at = now() WHERE id = $1").bind(t).execute(&mut **tx).await?;
        sqlx::query("DELETE FROM tenant_directory WHERE tenant_id = $1 AND kind = 'slug'").bind(t).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO deleted_tenants (tenant_id) VALUES ($1)").bind(t).execute(&mut **tx).await?;
        if table_exists(tx, "invitations").await? {
            sqlx::query("UPDATE invitations SET revoked_at = now() WHERE tenant_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL")
                .bind(t)
                .execute(&mut **tx)
                .await?;
        }
        audit::append_system(tx, p.tenant_id, "account", "tenant.closed", &format!("tenant:{t}"), json!({"reason": "last member deleted their account"})).await?;
    }
    Ok((outcome, close))
}

/// Refuse to close a workspace that is still paying for something.
async fn ensure_nothing_billing(tx: &mut Tx, p: &Principal) -> Result<()> {
    if table_exists(tx, "billing_accounts").await? {
        let live: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM billing_accounts WHERE tenant_id = $1 AND subscription_status = ANY($2))")
            .bind(p.tenant_id.0)
            .bind(LIVE_SUBSCRIPTION)
            .fetch_one(&mut **tx)
            .await?;
        if live {
            return Err(Error::conflict("cancel your subscription in Billing first, then delete your account"));
        }
    }
    if table_exists(tx, "boat_vms").await? {
        let running: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM boat_vms WHERE tenant_id = $1 AND state NOT IN ('stopped', 'terminated'))")
            .bind(p.tenant_id.0)
            .fetch_one(&mut **tx)
            .await?;
        if running {
            return Err(Error::conflict("stop your remote hubs first, then delete your account"));
        }
    }
    Ok(())
}

/// Every row that is the person's alone. The core ones by name, and then
/// whatever any feature crate cascades from `users` (or nulls on delete),
/// found in the catalog so a new table is never forgotten. Done explicitly
/// because a tombstoned user row does not fire those cascades.
async fn remove_private_rows(tx: &mut Tx, p: &Principal) -> Result<()> {
    let (t, u) = (p.tenant_id.0, p.user_id.0);
    for sql in [
        "DELETE FROM auth_tokens WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM desktop_codes WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM settings_backups WHERE tenant_id = $1 AND user_id = $2",
    ] {
        sqlx::query(sql).bind(t).bind(u).execute(&mut **tx).await?;
    }
    // (table, user column, on-delete action) for each composite FK
    // (tenant_id, <col>) -> users (tenant_id, id) that cascades or nulls.
    let fks = sqlx::query(
        "SELECT c.conrelid::regclass::text AS tbl, a.attname AS col, c.confdeltype::text AS act \
         FROM pg_constraint c \
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[2] \
         JOIN pg_attribute ta ON ta.attrelid = c.conrelid AND ta.attnum = c.conkey[1] AND ta.attname = 'tenant_id' \
         WHERE c.contype = 'f' AND c.confrelid = 'public.users'::regclass AND array_length(c.conkey, 1) = 2 \
           AND c.confdeltype IN ('c', 'n') \
           AND c.conrelid::regclass::text NOT IN ('auth_tokens', 'desktop_codes', 'settings_backups') \
           AND has_table_privilege(c.conrelid, CASE WHEN c.confdeltype = 'c' THEN 'DELETE' ELSE 'UPDATE' END) \
         ORDER BY 1, 2",
    )
    .fetch_all(&mut **tx)
    .await?;
    for r in fks {
        let (tbl, col, act): (String, String, String) = (r.get("tbl"), r.get("col"), r.get("act"));
        let (tbl, col) = (quote_ident(&tbl), quote_ident(&col));
        let sql = if act == "c" {
            format!("DELETE FROM {tbl} WHERE tenant_id = $1 AND {col} = $2")
        } else {
            format!("UPDATE {tbl} SET {col} = NULL WHERE tenant_id = $1 AND {col} = $2")
        };
        sqlx::query(&sql).bind(t).bind(u).execute(&mut **tx).await?;
    }
    Ok(())
}

/// Quote an identifier read from the catalog (`regclass::text` may already be
/// quoted or schema-qualified; those are passed through as Postgres printed them).
fn quote_ident(s: &str) -> String {
    if s.starts_with('"') || s.contains('.') {
        return s.to_string();
    }
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(quote_ident("push_devices"), "\"push_devices\"");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
        assert_eq!(quote_ident("\"Odd Name\""), "\"Odd Name\"");
    }
}
