//! The secrets vault.
//!
//! - **Org secrets** (`scope = "org"`) are created by people with
//!   `secrets:manage` and shared with the roles they list. Org admins can
//!   always reveal them.
//! - **Personal secrets** (`scope = "user"`) belong to one person. Nobody
//!   else can list, reveal, rotate or delete them: not an org admin either.
//!
//! Security & tenancy properties:
//! - Values are stored only envelope-encrypted with the tenant DEK, bound by
//!   AAD to their row. No endpoint returns a value except `reveal` and
//!   `resolve`.
//! - Every reveal is audited (who, which secret, which version) and rate
//!   limited per person. The audit entry never contains the value.
//! - Listing shows metadata only, and only the secrets the caller could
//!   reveal: the name of a secret one has no access to does not leak.
//! - Org secrets are written from a browser session only: an agent holding a
//!   token can use the secrets shared with it, but cannot change or widen them.
//! - Narrow device tokens are refused; a scope-limited user token needs
//!   `secrets:read`.

use crate::common::{clean_text, parse_share_roles, rfc3339, rfc3339_opt, role_strings, RateLimiter};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, Role, Secret, Tx};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::Row;
use std::time::Duration;
use uuid::Uuid;

/// Longest secret value, in bytes.
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
/// Personal secrets one person may keep.
pub const MAX_USER_SECRETS: i64 = 200;
/// Org secrets one org may keep.
pub const MAX_ORG_SECRETS: i64 = 1000;
/// Names one `resolve` call may ask for.
pub const MAX_RESOLVE: usize = 20;

#[derive(Clone)]
struct VaultState {
    ctx: AppCtx,
    reveals: RateLimiter,
}

pub(crate) fn router(ctx: AppCtx, reveal_rate_per_min: u32) -> Router {
    let state = VaultState { ctx, reveals: RateLimiter::new(reveal_rate_per_min, Duration::from_secs(60)) };
    Router::new()
        .route("/v1/vault/secrets", get(list_secrets).post(create_secret))
        .route("/v1/vault/secrets/{id}", get(get_secret).patch(update_secret).delete(delete_secret))
        .route("/v1/vault/secrets/{id}/reveal", post(reveal_secret))
        .route("/v1/vault/resolve", post(resolve))
        .with_state(state)
}

pub(crate) fn require_vault(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    p.require(Permission::SecretsRead)
}

pub(crate) fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn check_value(v: &Secret<String>) -> Result<()> {
    let s = v.expose();
    if s.is_empty() || s.len() > MAX_VALUE_BYTES {
        return Err(Error::invalid(format!("value must be 1 to {MAX_VALUE_BYTES} bytes")));
    }
    if s.contains('\0') {
        return Err(Error::invalid("value cannot contain NUL"));
    }
    Ok(())
}

pub(crate) fn aad(id: Uuid) -> Vec<u8> {
    format!("vault_secrets|{id}|value").into_bytes()
}

/// May `p` reveal the secret in this row?
pub(crate) fn can_reveal(p: &Principal, scope: &str, owner: Option<Uuid>, allowed_roles: &[String]) -> bool {
    match scope {
        "user" => owner == Some(p.user_id.0),
        _ => p.role == Role::OrgAdmin || allowed_roles.iter().any(|r| r == p.role.as_str()),
    }
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretOut {
    id: Uuid,
    scope: String,
    name: String,
    description: String,
    /// Roles an org secret is shared with (empty for personal secrets).
    allowed_roles: Vec<String>,
    version: i32,
    /// Length of the value in bytes. The value itself is never listed.
    value_length: i32,
    /// Key version of the tenant DEK the value is sealed under.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_version: Option<u32>,
    created_at: String,
    updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_revealed_at: Option<String>,
    reveal_count: i64,
    /// Whether the caller may change or delete it.
    can_manage: bool,
}

const COLS: &str = "v.id, v.scope, v.owner_user_id, v.name, v.description, v.allowed_roles, v.version, v.value_len, v.value_enc, \
    v.created_at, v.updated_at, v.last_revealed_at, v.reveal_count, \
    (SELECT u.email FROM users u WHERE u.tenant_id = v.tenant_id AND u.id = v.updated_by) AS updated_by_email";

fn can_manage(p: &Principal, scope: &str, owner: Option<Uuid>) -> bool {
    match scope {
        "user" => owner == Some(p.user_id.0),
        _ => p.auth == AuthKind::Session && p.can(Permission::SecretsManage),
    }
}

fn out(p: &Principal, r: &PgRow) -> SecretOut {
    let scope: String = r.get("scope");
    let owner: Option<Uuid> = r.get("owner_user_id");
    let enc: Vec<u8> = r.get("value_enc");
    SecretOut {
        id: r.get("id"),
        can_manage: can_manage(p, &scope, owner),
        scope,
        name: r.get("name"),
        description: r.get("description"),
        allowed_roles: r.get("allowed_roles"),
        version: r.get("version"),
        value_length: r.get("value_len"),
        key_version: bp_ent_core::EnvelopeCipher::blob_key_version(&enc),
        created_at: rfc3339(r.get("created_at")),
        updated_at: rfc3339(r.get("updated_at")),
        updated_by: r.get("updated_by_email"),
        last_revealed_at: rfc3339_opt(r.get("last_revealed_at")),
        reveal_count: r.get("reveal_count"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    scope: String,
    name: String,
    value: Secret<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    allowed_roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateReq {
    /// A new value rotates the secret (bumps `version`).
    #[serde(default)]
    value: Option<Secret<String>>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    allowed_roles: Option<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevealOut {
    id: Uuid,
    scope: String,
    name: String,
    version: i32,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveReq {
    names: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolveOut {
    secrets: Vec<RevealOut>,
    /// Names with no secret the caller can reveal (absent and forbidden are
    /// indistinguishable on purpose).
    missing: Vec<String>,
}

// ---------------------------------------------------------------- handlers

/// The rows `p` can see: their own personal secrets and the org secrets
/// shared with their role (all org secrets for people who manage them).
async fn visible_rows(tx: &mut Tx, p: &Principal, id: Option<Uuid>) -> Result<Vec<PgRow>> {
    let sees_all_org = p.role == Role::OrgAdmin || p.can(Permission::SecretsManage);
    Ok(sqlx::query(&format!(
        "SELECT {COLS} FROM vault_secrets v WHERE v.tenant_id = $1 AND ($4::uuid IS NULL OR v.id = $4) AND ( \
           (v.scope = 'user' AND v.owner_user_id = $2) OR (v.scope = 'org' AND ($3 OR $5 = ANY(v.allowed_roles)))) \
         ORDER BY v.scope, v.name"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .bind(sees_all_org)
    .bind(id)
    .bind(p.role.as_str())
    .fetch_all(&mut **tx)
    .await?)
}

async fn list_secrets(State(st): State<VaultState>, p: Principal) -> Result<Json<Vec<SecretOut>>> {
    require_vault(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = visible_rows(&mut tx, &p, None).await?;
    tx.commit().await?;
    Ok(Json(rows.iter().map(|r| out(&p, r)).collect()))
}

async fn get_secret(State(st): State<VaultState>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<SecretOut>> {
    require_vault(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = visible_rows(&mut tx, &p, Some(id)).await?;
    tx.commit().await?;
    rows.first().map(|r| Json(out(&p, r))).ok_or(Error::NotFound)
}

async fn create_secret(State(st): State<VaultState>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<SecretOut>)> {
    require_vault(&p)?;
    let name = req.name.trim();
    if !valid_name(name) {
        return Err(Error::invalid("name is 1-64 characters: lowercase letters, digits, `.`, `_`, `-`, starting with a letter or digit"));
    }
    check_value(&req.value)?;
    let description = clean_text(&req.description, 280);
    let (scope, owner, roles) = match req.scope.as_str() {
        "user" => {
            if !req.allowed_roles.is_empty() {
                return Err(Error::invalid("a personal secret cannot be shared with roles"));
            }
            ("user", Some(p.user_id.0), Vec::new())
        }
        "org" => {
            p.require(Permission::SecretsManage)?;
            p.require_interactive()?;
            ("org", None, parse_share_roles(&req.allowed_roles)?)
        }
        _ => return Err(Error::invalid("scope must be org or user")),
    };

    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (count, cap): (i64, i64) = if scope == "user" {
        let c = sqlx::query_scalar("SELECT count(*) FROM vault_secrets WHERE tenant_id = $1 AND scope = 'user' AND owner_user_id = $2")
            .bind(p.tenant_id.0)
            .bind(p.user_id.0)
            .fetch_one(&mut *tx)
            .await?;
        (c, MAX_USER_SECRETS)
    } else {
        let c = sqlx::query_scalar("SELECT count(*) FROM vault_secrets WHERE tenant_id = $1 AND scope = 'org'").bind(p.tenant_id.0).fetch_one(&mut *tx).await?;
        (c, MAX_ORG_SECRETS)
    };
    if count >= cap {
        return Err(Error::invalid(format!("vault limit reached (max {cap} {scope} secrets)")));
    }

    let id = Uuid::new_v4();
    let enc = st.ctx.cipher.seal_str(p.tenant_id, &aad(id), req.value.expose()).await?;
    let inserted = sqlx::query(
        "INSERT INTO vault_secrets (id, tenant_id, scope, owner_user_id, name, description, allowed_roles, value_enc, value_len, created_by, updated_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(p.tenant_id.0)
    .bind(scope)
    .bind(owner)
    .bind(name)
    .bind(&description)
    .bind(role_strings(&roles))
    .bind(&enc)
    .bind(req.value.expose().len() as i32)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(Error::conflict(format!("a {scope} secret named `{name}` already exists")));
    }
    audit::append(
        &mut tx,
        &p,
        "vault.secret_created",
        &format!("vault_secret:{id}"),
        serde_json::json!({ "scope": scope, "name": name, "allowedRoles": role_strings(&roles) }),
    )
    .await?;
    let rows = visible_rows(&mut tx, &p, Some(id)).await?;
    tx.commit().await?;
    let row = rows.first().ok_or_else(|| Error::internal(anyhow::anyhow!("created secret is not visible to its creator")))?;
    Ok((StatusCode::CREATED, Json(out(&p, row))))
}

/// Load a row the caller may change, locked. Not visible, or visible but not
/// theirs to manage: `NotFound` / `Forbidden` respectively.
async fn manageable(tx: &mut Tx, p: &Principal, id: Uuid) -> Result<(String, String, i32)> {
    let row = sqlx::query("SELECT scope, owner_user_id, name, allowed_roles, version FROM vault_secrets WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(p.tenant_id.0)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    let roles: Vec<String> = row.get("allowed_roles");
    if scope == "user" {
        // Someone else's personal secret does not exist as far as the caller can tell.
        if owner != Some(p.user_id.0) {
            return Err(Error::NotFound);
        }
    } else {
        if !(p.can(Permission::SecretsManage) || can_reveal(p, &scope, owner, &roles)) {
            return Err(Error::NotFound);
        }
        p.require(Permission::SecretsManage)?;
        p.require_interactive()?;
    }
    Ok((scope, row.get("name"), row.get("version")))
}

async fn update_secret(State(st): State<VaultState>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<UpdateReq>) -> Result<Json<SecretOut>> {
    require_vault(&p)?;
    if let Some(v) = &req.value {
        check_value(v)?;
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (scope, name, version) = manageable(&mut tx, &p, id).await?;
    let roles = match &req.allowed_roles {
        Some(_) if scope == "user" => return Err(Error::invalid("a personal secret cannot be shared with roles")),
        Some(list) => Some(role_strings(&parse_share_roles(list)?)),
        None => None,
    };
    let description = req.description.as_deref().map(|d| clean_text(d, 280));

    let mut changed: Vec<&str> = Vec::new();
    if let Some(v) = &req.value {
        let enc = st.ctx.cipher.seal_str(p.tenant_id, &aad(id), v.expose()).await?;
        sqlx::query("UPDATE vault_secrets SET value_enc = $3, value_len = $4, version = version + 1, updated_by = $5, updated_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(p.tenant_id.0)
            .bind(id)
            .bind(&enc)
            .bind(v.expose().len() as i32)
            .bind(p.user_id.0)
            .execute(&mut *tx)
            .await?;
        changed.push("value");
    }
    if let Some(d) = &description {
        sqlx::query("UPDATE vault_secrets SET description = $3, updated_by = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(p.tenant_id.0)
            .bind(id)
            .bind(d)
            .bind(p.user_id.0)
            .execute(&mut *tx)
            .await?;
        changed.push("description");
    }
    if let Some(r) = &roles {
        sqlx::query("UPDATE vault_secrets SET allowed_roles = $3, updated_by = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(p.tenant_id.0)
            .bind(id)
            .bind(r)
            .bind(p.user_id.0)
            .execute(&mut *tx)
            .await?;
        changed.push("allowedRoles");
    }
    if changed.is_empty() {
        return Err(Error::invalid("nothing to change"));
    }
    let action = if changed.contains(&"value") { "vault.secret_rotated" } else { "vault.secret_updated" };
    let mut details = serde_json::json!({ "scope": scope, "name": name, "changed": changed });
    if changed.contains(&"value") {
        details["version"] = serde_json::json!(version + 1);
    }
    if let Some(r) = &roles {
        details["allowedRoles"] = serde_json::json!(r);
    }
    audit::append(&mut tx, &p, action, &format!("vault_secret:{id}"), details).await?;
    let rows = visible_rows(&mut tx, &p, Some(id)).await?;
    tx.commit().await?;
    rows.first().map(|r| Json(out(&p, r))).ok_or(Error::NotFound)
}

async fn delete_secret(State(st): State<VaultState>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    require_vault(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (scope, name, _) = manageable(&mut tx, &p, id).await?;
    sqlx::query("DELETE FROM vault_secrets WHERE tenant_id = $1 AND id = $2").bind(p.tenant_id.0).bind(id).execute(&mut *tx).await?;
    audit::append(&mut tx, &p, "vault.secret_deleted", &format!("vault_secret:{id}"), serde_json::json!({ "scope": scope, "name": name })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Decrypt the value in `row`, count the reveal, and write the audit entry.
async fn reveal_row(st: &VaultState, tx: &mut Tx, p: &Principal, row: &PgRow, via: &str) -> Result<RevealOut> {
    let id: Uuid = row.get("id");
    let enc: Vec<u8> = row.get("value_enc");
    let scope: String = row.get("scope");
    let name: String = row.get("name");
    let version: i32 = row.get("version");
    let value = st.ctx.cipher.open_str(p.tenant_id, &aad(id), &enc).await?;
    sqlx::query("UPDATE vault_secrets SET last_revealed_at = now(), reveal_count = reveal_count + 1 WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    audit::append(
        tx,
        p,
        "vault.secret_revealed",
        &format!("vault_secret:{id}"),
        serde_json::json!({ "scope": scope, "name": name, "version": version, "via": via }),
    )
    .await?;
    Ok(RevealOut { id, scope, name, version, value })
}

async fn reveal_secret(State(st): State<VaultState>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<RevealOut>> {
    require_vault(&p)?;
    if !st.reveals.allow_n(&format!("{}:{}", p.tenant_id, p.user_id), 1) {
        return Err(Error::TooManyRequests);
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let row = sqlx::query(&format!("SELECT {COLS} FROM vault_secrets v WHERE v.tenant_id = $1 AND v.id = $2 FOR UPDATE OF v"))
        .bind(p.tenant_id.0)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
    let roles: Vec<String> = row.get("allowed_roles");
    if !can_reveal(&p, row.get::<String, _>("scope").as_str(), row.get("owner_user_id"), &roles) {
        // A secret one cannot reveal is indistinguishable from a missing one.
        return Err(Error::NotFound);
    }
    let revealed = reveal_row(&st, &mut tx, &p, &row, "reveal").await?;
    tx.commit().await?;
    Ok(Json(revealed))
}

/// Look secrets up by name, for agents and Boats: a personal secret wins
/// over an org secret of the same name.
async fn resolve(State(st): State<VaultState>, p: Principal, Json(req): Json<ResolveReq>) -> Result<Json<ResolveOut>> {
    require_vault(&p)?;
    let mut names: Vec<String> = Vec::new();
    for n in &req.names {
        let n = n.trim();
        if !valid_name(n) {
            return Err(Error::invalid("invalid secret name"));
        }
        if !names.iter().any(|x| x == n) {
            names.push(n.to_string());
        }
    }
    if names.is_empty() || names.len() > MAX_RESOLVE {
        return Err(Error::invalid(format!("ask for 1 to {MAX_RESOLVE} names")));
    }
    if !st.reveals.allow_n(&format!("{}:{}", p.tenant_id, p.user_id), names.len() as u32) {
        return Err(Error::TooManyRequests);
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLS} FROM vault_secrets v WHERE v.tenant_id = $1 AND v.name = ANY($2) ORDER BY v.name, (v.scope = 'user') DESC FOR UPDATE OF v"
    ))
    .bind(p.tenant_id.0)
    .bind(&names)
    .fetch_all(&mut *tx)
    .await?;
    let mut secrets: Vec<RevealOut> = Vec::new();
    for row in &rows {
        let name: String = row.get("name");
        if secrets.iter().any(|s| s.name == name) {
            continue;
        }
        let roles: Vec<String> = row.get("allowed_roles");
        if !can_reveal(&p, row.get::<String, _>("scope").as_str(), row.get("owner_user_id"), &roles) {
            continue;
        }
        secrets.push(reveal_row(&st, &mut tx, &p, row, "resolve").await?);
    }
    tx.commit().await?;
    let missing = names.into_iter().filter(|n| !secrets.iter().any(|s| &s.name == n)).collect();
    Ok(Json(ResolveOut { secrets, missing }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["openai-api-key", "a", "9k", "digikey.client_secret", &"a".repeat(64)] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "-a", ".a", "A", "a b", "a/b", "ключ", &"a".repeat(65)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn values() {
        assert!(check_value(&Secret::new("x".into())).is_ok());
        assert!(check_value(&Secret::new(String::new())).is_err());
        assert!(check_value(&Secret::new("a\0b".into())).is_err());
        assert!(check_value(&Secret::new("x".repeat(MAX_VALUE_BYTES + 1))).is_err());
    }
}
