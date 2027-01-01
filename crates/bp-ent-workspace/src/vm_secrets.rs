//! Credential handoff to a remote hub (remote hub).
//!
//! A person gives their remote hub a credential by *granting* it a vault secret:
//!
//! - `GET    /v1/vms/{vm}/secrets`              what this remote hub has been given
//! - `PUT    /v1/vms/{vm}/secrets/{secret}`     give it a secret
//! - `DELETE /v1/vms/{vm}/secrets/{secret}`     take it back
//!
//! The remote hub fetches what it was given on its own mTLS listener:
//!
//! - `POST   /v1/relay/vm/secrets`            (Boat device certificate only)
//!
//! Security & tenancy properties:
//! - Granting needs both halves: the caller must be allowed to use this remote hub
//!   (the same rule as connecting a desktop to it) AND be able to reveal the
//!   secret themselves. Nobody can hand a remote hub something they cannot read.
//! - A grant belongs to one tenure of the remote hub's assignment: giving
//!   the hub to someone else and back does not bring earlier grants back.
//! - A grant keeps working only while both stay true. Every sync re-checks
//!   that the granter is still active, still the remote hub's person, and can
//!   still reveal the secret; otherwise the secret silently drops out and
//!   the remote hub removes it.
//! - The remote hub's identity is `(tenant, vm)` from its verified certificate and
//!   nothing else: no request field can name another remote hub or tenant. The
//!   certificate must be unrevoked and the remote hub not stopped or terminated.
//! - Values stay envelope-encrypted in `vault_secrets`; a grant stores none.
//!   A value leaves only inside the mTLS response, and only when the remote hub
//!   does not already hold that version, so every disclosure is one audit
//!   entry (`vault.secret_revealed`, `via: vm_sync`) with no value in it.
//! - The same sync hands the remote hub a push-only credential
//!   (`bp_ent_push::vm_token`), so it can alert its person's phones without
//!   ever holding the person's API token.
//! - Rotating the secret in the vault reaches the remote hub at its next sync;
//!   revoking the grant, deleting the secret, or revoking the remote hub's
//!   certificates stops delivery at once.

use crate::common::{rfc3339, rfc3339_opt, RateLimiter};
use crate::vault::{aad, can_reveal, require_vault};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use bp_ent_core::{audit, AppCtx, Error, Permission, Principal, Result, Role, Tx};
use bp_ent_relay::routes::check_vm_connect_access;
use bp_ent_relay::VerifiedBoatIdentity;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

/// Secrets one remote hub may be given.
pub const MAX_GRANTS_PER_VM: i64 = 50;
/// Syncs one remote hub may run per minute.
pub const VM_SYNC_RATE_PER_MIN: u32 = 30;

#[derive(Clone)]
struct GrantState {
    ctx: AppCtx,
}

#[derive(Clone)]
struct SyncState {
    ctx: AppCtx,
    syncs: RateLimiter,
}

/// The person-facing routes (mounted behind authentication with the rest of
/// the workspace).
pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/vms/{vm}/secrets", get(list_grants))
        .route("/v1/vms/{vm}/secrets/{secret}", put(grant).delete(revoke))
        .with_state(GrantState { ctx })
}

/// The remote hub-facing route. Mount it ONLY on the remote hub mTLS listener: it trusts
/// the `VerifiedBoatIdentity` extension that listener injects, and answers
/// 401 anywhere else.
pub fn vm_mtls_router(ctx: AppCtx) -> Router {
    vm_mtls_router_with_rate(ctx, VM_SYNC_RATE_PER_MIN)
}

pub fn vm_mtls_router_with_rate(ctx: AppCtx, per_min: u32) -> Router {
    Router::new()
        .route("/v1/relay/vm/secrets", post(vm_sync))
        .with_state(SyncState { ctx, syncs: RateLimiter::new(per_min, Duration::from_secs(60)) })
}

/// The environment-variable name a remote hub loads a secret as: upper case,
/// anything but a letter, digit or `_` becomes `_`, never starting with a
/// digit (`anthropic-api-key` → `ANTHROPIC_API_KEY`). The same rule as
/// Backplane's own API keys file.
pub fn env_name(secret_name: &str) -> String {
    let n: String = secret_name
        .chars()
        .take(64)
        .map(|c| {
            let u = c.to_ascii_uppercase();
            if u.is_ascii_uppercase() || u.is_ascii_digit() || u == '_' {
                u
            } else {
                '_'
            }
        })
        .collect();
    if n.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{n}")
    } else {
        n
    }
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantOut {
    secret_id: Uuid,
    name: String,
    scope: String,
    /// The variable the remote hub's agents see it as.
    env_name: String,
    version: i32,
    granted_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    granted_by: Option<String>,
    /// `delivered` (the remote hub holds this version), `pending` (not fetched yet,
    /// or an older version) or `blocked` (the granter can no longer use the
    /// Boat or reveal the secret: nothing is delivered).
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    synced_version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    synced_at: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SyncReq {
    /// Versions the remote hub already holds, by secret id. Their values are not
    /// sent again.
    #[serde(default)]
    have: HashMap<Uuid, i32>,
    /// The push credential the remote hub holds, if any.
    #[serde(default)]
    have_push: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncSecret {
    id: Uuid,
    name: String,
    env_name: String,
    version: i32,
    /// Absent when the remote hub said it already holds this version.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncOut {
    /// Everything this remote hub may hold right now. Anything else it holds from
    /// an earlier sync must be removed.
    secrets: Vec<SyncSecret>,
    /// The remote hub's push credential: it can alert its person's phones
    /// and do nothing else (never the person's API token). Absent when it
    /// is entitled to none; the hub must then forget the one it held.
    #[serde(skip_serializing_if = "Option::is_none")]
    push: Option<SyncPush>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncPush {
    id: Uuid,
    /// Where the hub sends pushes (this control plane's API address).
    url: String,
    /// Absent when the remote hub said it already holds this credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

// ------------------------------------------------------------- shared SQL

/// A grant row joined with its secret, its granter and its remote hub.
const GRANT_COLS: &str = "g.secret_id, g.granted_by, g.created_at AS granted_at, g.synced_version, g.synced_at, \
    v.scope, v.owner_user_id, v.name, v.allowed_roles, v.version, v.value_enc, \
    u.status AS granter_status, u.role AS granter_role, u.seat_tier AS granter_seat_tier, u.email AS granter_email, \
    o.status AS tenant_status, b.assigned_user_id, \
    g.assignment_gen, b.assignment_gen AS vm_assignment_gen";

const GRANT_FROM: &str = "FROM vm_secret_grants g \
    JOIN vault_secrets v ON v.tenant_id = g.tenant_id AND v.id = g.secret_id \
    JOIN users u ON u.tenant_id = g.tenant_id AND u.id = g.granted_by \
    JOIN tenants o ON o.id = g.tenant_id \
    JOIN boat_vms b ON b.tenant_id = g.tenant_id AND b.id = g.vm_id";

/// Resolve effective permissions (org hard-denies + seat tier + per-user
/// overrides + role defaults) for each distinct active granter in `rows`.
async fn resolve_granter_perms(
    tx: &mut Tx,
    tenant: bp_ent_core::TenantId,
    rows: &[sqlx::postgres::PgRow],
) -> Result<HashMap<Uuid, Vec<Permission>>> {
    let mut out = HashMap::new();
    for row in rows {
        let granter: Uuid = row.get("granted_by");
        if out.contains_key(&granter) {
            continue;
        }
        if row.get::<String, _>("granter_status") != "active"
            || row.get::<String, _>("tenant_status") != "active"
        {
            continue;
        }
        let Ok(role) = Role::parse(&row.get::<String, _>("granter_role")) else {
            continue;
        };
        let Ok(seat_tier) = bp_ent_core::SeatTier::parse(&row.get::<String, _>("granter_seat_tier")) else {
            continue;
        };
        let (perms, _) = bp_ent_core::user_policy::resolve_principal_policy(
            tx,
            tenant,
            bp_ent_core::UserId(granter),
            role,
            seat_tier,
        )
        .await?;
        out.insert(granter, perms);
    }
    Ok(out)
}

/// Does this grant still deliver? The tenant and granter must be active, the
/// granter must still be the Boat's person (or, for an unassigned remote hub,
/// still manage remote hubs), and the granter's effective policy (org
/// hard-denies, seat tier, per-user overrides, role) must still allow
/// revealing the secret and using the remote hub.
fn grant_live(row: &sqlx::postgres::PgRow, granter_perms: &HashMap<Uuid, Vec<Permission>>) -> bool {
    let granter: Uuid = row.get("granted_by");
    if row.get::<String, _>("tenant_status") != "active"
        || row.get::<String, _>("granter_status") != "active"
    {
        return false;
    }
    // Made under an earlier tenure of the VM's assignment (it was given to
    // someone else since, even if it is back with the granter now).
    if row.get::<i64, _>("assignment_gen") != row.get::<i64, _>("vm_assignment_gen") {
        return false;
    }
    let Ok(role) = Role::parse(&row.get::<String, _>("granter_role")) else { return false };
    let Some(perms) = granter_perms.get(&granter) else { return false };
    if !perms.contains(&Permission::SecretsRead) {
        return false;
    }
    let boat_ok = match row.get::<Option<Uuid>, _>("assigned_user_id") {
        Some(owner) => owner == granter && perms.contains(&Permission::VmUse),
        None => perms.contains(&Permission::VmManage),
    };
    if !boat_ok {
        return false;
    }
    let roles: Vec<String> = row.get("allowed_roles");
    match row.get::<String, _>("scope").as_str() {
        "user" => row.get::<Option<Uuid>, _>("owner_user_id") == Some(granter),
        _ => role == Role::OrgAdmin || roles.iter().any(|r| r == role.as_str()),
    }
}

/// Of the live grants, the ones a remote hub actually loads: when two share a
/// name, the personal secret wins over the org one (as `vault/resolve`).
fn effective<'a>(
    rows: &'a [sqlx::postgres::PgRow],
    granter_perms: &HashMap<Uuid, Vec<Permission>>,
) -> Vec<&'a sqlx::postgres::PgRow> {
    let mut out: Vec<&'a sqlx::postgres::PgRow> = Vec::new();
    // rows are ordered by name, personal first
    for r in rows.iter().filter(|r| grant_live(r, granter_perms)) {
        let name: String = r.get("name");
        if !out.iter().any(|o| o.get::<String, _>("name") == name) {
            out.push(r);
        }
    }
    out
}

async fn grant_rows(tx: &mut Tx, tenant: bp_ent_core::TenantId, vm: Uuid, lock: bool) -> Result<Vec<sqlx::postgres::PgRow>> {
    Ok(sqlx::query(&format!(
        "SELECT {GRANT_COLS} {GRANT_FROM} WHERE g.tenant_id = $1 AND g.vm_id = $2 AND b.state <> 'terminated' \
         ORDER BY v.name, (v.scope = 'user') DESC{}",
        if lock { " FOR UPDATE OF g, v" } else { "" }
    ))
    .bind(tenant.0)
    .bind(vm)
    .fetch_all(&mut **tx)
    .await?)
}

/// The remote hub `vm`, if the caller may use it (else 404 / 403 exactly as for a
/// desktop connection).
async fn usable_vm(tx: &mut Tx, p: &Principal, vm: Uuid) -> Result<i64> {
    require_vault(p)?;
    let row = sqlx::query("SELECT assigned_user_id, state, assignment_gen FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR SHARE")
        .bind(p.tenant_id.0)
        .bind(vm)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    check_vm_connect_access(p, row.get("assigned_user_id"))?;
    if row.get::<String, _>("state") == "terminated" {
        return Err(Error::NotFound);
    }
    Ok(row.get("assignment_gen"))
}

// ---------------------------------------------------------------- handlers

async fn list_grants(State(st): State<GrantState>, p: Principal, Path(vm): Path<Uuid>) -> Result<Json<Vec<GrantOut>>> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    usable_vm(&mut tx, &p, vm).await?;
    let rows = grant_rows(&mut tx, p.tenant_id, vm, false).await?;
    let granter_perms = resolve_granter_perms(&mut tx, p.tenant_id, &rows).await?;
    tx.commit().await?;
    let loaded: Vec<Uuid> = effective(&rows, &granter_perms).iter().map(|r| r.get("secret_id")).collect();
    Ok(Json(
        rows.iter()
            .map(|r| {
                let id: Uuid = r.get("secret_id");
                let version: i32 = r.get("version");
                let synced: Option<i32> = r.get("synced_version");
                let name: String = r.get("name");
                GrantOut {
                    secret_id: id,
                    env_name: env_name(&name),
                    name,
                    scope: r.get("scope"),
                    version,
                    granted_at: rfc3339(r.get("granted_at")),
                    granted_by: r.get("granter_email"),
                    status: if !loaded.contains(&id) {
                        "blocked"
                    } else if synced == Some(version) {
                        "delivered"
                    } else {
                        "pending"
                    },
                    synced_version: synced,
                    synced_at: rfc3339_opt(r.get("synced_at")),
                }
            })
            .collect(),
    ))
}

async fn grant(State(st): State<GrantState>, p: Principal, Path((vm, secret)): Path<(Uuid, Uuid)>) -> Result<StatusCode> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let generation = usable_vm(&mut tx, &p, vm).await?;
    let row = sqlx::query("SELECT scope, owner_user_id, name, allowed_roles, version FROM vault_secrets WHERE tenant_id = $1 AND id = $2 FOR SHARE")
        .bind(p.tenant_id.0)
        .bind(secret)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
    let roles: Vec<String> = row.get("allowed_roles");
    let scope: String = row.get("scope");
    if !can_reveal(&p, &scope, row.get("owner_user_id"), &roles) {
        // A secret one cannot reveal is indistinguishable from a missing one.
        return Err(Error::NotFound);
    }
    // Two secrets whose names differ only in punctuation are one variable on
    // the hub (`gh.token` and `gh-token` are both GH_TOKEN): it keeps one and
    // drops the other without a word, while both would show as delivered here.
    // A workspace secret and a personal one of the SAME name are meant to be
    // given together (the personal one wins, see `effective`).
    let name: String = row.get("name");
    let others: Vec<String> = sqlx::query_scalar(
        "SELECT v.name FROM vm_secret_grants g JOIN vault_secrets v ON v.tenant_id = g.tenant_id AND v.id = g.secret_id \
         WHERE g.tenant_id = $1 AND g.vm_id = $2 AND g.secret_id <> $3",
    )
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(secret)
    .fetch_all(&mut *tx)
    .await?;
    if let Some(clash) = others.iter().find(|o| **o != name && env_name(o) == env_name(&name)) {
        return Err(Error::conflict(format!(
            "this Cloud Hub already has `{clash}`, which is the same variable there ({}); take that one back first, or rename one of them",
            env_name(&name)
        )));
    }
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM vm_secret_grants WHERE tenant_id = $1 AND vm_id = $2 AND secret_id <> $3")
        .bind(p.tenant_id.0)
        .bind(vm)
        .bind(secret)
        .fetch_one(&mut *tx)
        .await?;
    if held >= MAX_GRANTS_PER_VM {
        return Err(Error::conflict(format!("a remote hub can be given at most {MAX_GRANTS_PER_VM} secrets")));
    }
    // Granting again (by the remote hub's new person, or by the same person
    // in a new tenure) takes the grant over and makes the hub fetch afresh.
    let fresh = sqlx::query(
        "INSERT INTO vm_secret_grants (tenant_id, vm_id, secret_id, granted_by, assignment_gen) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, vm_id, secret_id) DO UPDATE \
           SET granted_by = EXCLUDED.granted_by, assignment_gen = EXCLUDED.assignment_gen, created_at = now(), synced_version = NULL, synced_at = NULL \
           WHERE vm_secret_grants.granted_by <> EXCLUDED.granted_by OR vm_secret_grants.assignment_gen <> EXCLUDED.assignment_gen",
    )
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(secret)
    .bind(p.user_id.0)
    .bind(generation)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if fresh > 0 {
        audit::append(
            &mut tx,
            &p,
            "vault.secret_granted_to_vm",
            &format!("vault_secret:{secret}"),
            serde_json::json!({ "vm": vm, "scope": scope, "name": row.get::<String, _>("name") }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke(State(st): State<GrantState>, p: Principal, Path((vm, secret)): Path<(Uuid, Uuid)>) -> Result<StatusCode> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    usable_vm(&mut tx, &p, vm).await?;
    let gone = sqlx::query("DELETE FROM vm_secret_grants WHERE tenant_id = $1 AND vm_id = $2 AND secret_id = $3")
        .bind(p.tenant_id.0)
        .bind(vm)
        .bind(secret)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if gone == 0 {
        return Err(Error::NotFound);
    }
    audit::append(&mut tx, &p, "vault.secret_revoked_from_vm", &format!("vault_secret:{secret}"), serde_json::json!({ "vm": vm })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The remote hub asks what it may hold. Identity comes only from the certificate.
async fn vm_sync(State(st): State<SyncState>, identity: Option<Extension<VerifiedBoatIdentity>>, body: Option<Json<SyncReq>>) -> Result<Json<SyncOut>> {
    let Extension(identity) = identity.ok_or(Error::Unauthorized)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let (have, have_push) = (body.have, body.have_push);
    if !st.syncs.allow_n(&format!("{}:{}", identity.tenant_id, identity.vm_id), 1) {
        return Err(Error::TooManyRequests);
    }
    let mut tx = st.ctx.db.tenant_tx(identity.tenant_id).await?;
    let vm_row: Option<(String, String)> = sqlx::query_as(
        "SELECT b.state, o.status FROM boat_vms b JOIN tenants o ON o.id = b.tenant_id WHERE b.tenant_id = $1 AND b.id = $2",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !matches!(
        vm_row.as_ref().map(|(s, o)| (s.as_str(), o.as_str())),
        Some(("provisioning" | "running", "active"))
    ) {
        return Err(Error::Forbidden);
    }
    // TLS proves the certificate was issued; this proves it was not revoked.
    let valid_cert: Option<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() FROM boat_device_certs WHERE tenant_id = $1 AND vm_id = $2 AND serial_hex = $3",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .bind(&identity.serial_hex)
    .fetch_optional(&mut *tx)
    .await?;
    if valid_cert != Some(true) {
        return Err(Error::Unauthorized);
    }

    let rows = grant_rows(&mut tx, identity.tenant_id, identity.vm_id, true).await?;
    let granter_perms = resolve_granter_perms(&mut tx, identity.tenant_id, &rows).await?;
    let mut secrets = Vec::new();
    for row in effective(&rows, &granter_perms) {
        let id: Uuid = row.get("secret_id");
        let name: String = row.get("name");
        let version: i32 = row.get("version");
        let value = if have.get(&id) == Some(&version) {
            None
        } else {
            let enc: Vec<u8> = row.get("value_enc");
            let value = st.ctx.cipher.open_str(identity.tenant_id, &aad(id), &enc).await?;
            sqlx::query("UPDATE vault_secrets SET last_revealed_at = now(), reveal_count = reveal_count + 1 WHERE tenant_id = $1 AND id = $2")
                .bind(identity.tenant_id.0)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            audit::append_system(
                &mut tx,
                identity.tenant_id,
                "vm",
                "vault.secret_revealed",
                &format!("vault_secret:{id}"),
                serde_json::json!({
                    "scope": row.get::<String, _>("scope"), "name": name, "version": version, "via": "vm_sync",
                    "vm": identity.vm_id, "grantedBy": row.get::<Uuid, _>("granted_by"), "certSerial": identity.serial_hex,
                }),
            )
            .await?;
            Some(value)
        };
        sqlx::query("UPDATE vm_secret_grants SET synced_version = $4, synced_at = now() WHERE tenant_id = $1 AND vm_id = $2 AND secret_id = $3")
            .bind(identity.tenant_id.0)
            .bind(identity.vm_id)
            .bind(id)
            .bind(version)
            .execute(&mut *tx)
            .await?;
        secrets.push(SyncSecret { id, env_name: env_name(&name), name, version, value });
    }
    let push = bp_ent_push::vm_token::ensure(&mut tx, identity.tenant_id, identity.vm_id, &identity.serial_hex, have_push)
        .await?
        .map(|p| SyncPush { id: p.id, url: st.ctx.config.api_base_url.clone(), token: p.token.map(|t| t.expose().clone()) });
    tx.commit().await?;
    Ok(Json(SyncOut { secrets, push }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_names() {
        assert_eq!(env_name("anthropic-api-key"), "ANTHROPIC_API_KEY");
        assert_eq!(env_name("digikey.client_secret"), "DIGIKEY_CLIENT_SECRET");
        assert_eq!(env_name("9k"), "_9K");
        assert_eq!(env_name("gh-token"), "GH_TOKEN");
    }
}
