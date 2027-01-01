//! The signed-in caller: profile, own credentials, and the policy answers
//! clients (portal, desktop app, agents) need.

use crate::state::{rfc3339, rfc3339_opt, ApiState};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bp_ent_core::policy::{self, LlmDecision, LlmProvider};
use bp_ent_core::rbac::Scopes;
use bp_ent_core::user_policy::{self, Capability, EffectiveUserPolicy, EffortCap, OrgGovernancePolicy};
use bp_ent_core::{audit, auth, AuthKind, Error, Permission, Principal, Result, Role, SeatTier, TenantId, UserId};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::time::Duration;
use uuid::Uuid;

pub fn router() -> Router<ApiState> {
    Router::new()
        .route("/v1/me", get(me))
        .route("/v1/me/tokens", get(list_tokens).post(create_token))
        .route("/v1/me/tokens/{id}", delete(revoke_token))
        .route("/v1/policy", get(get_policy))
        .route("/v1/llm/authorize", post(llm_authorize))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MeOut {
    tenant_id: TenantId,
    tenant_slug: String,
    tenant_name: String,
    user_id: UserId,
    email: String,
    display_name: String,
    role: Role,
    auth_kind: &'static str,
    /// Token scopes as stored (`*` or `parts:read`…).
    scopes: Vec<String>,
    /// What this credential can actually do: effective policy ∩ scopes. The portal
    /// renders from this; the server enforces it on every route regardless.
    permissions: Vec<Permission>,
    /// Assigned seat tier (`enterprise_full` $49/mo or `bot_only` $5/mo).
    seat_tier: SeatTier,
    /// Full effective capabilities resolved for this user and credential.
    effective_capabilities: Vec<Capability>,
    /// Number of explicit per-user capability overrides active on this user.
    override_count: usize,
    /// True if this principal can query `/v1/admin/approvals` without 403.
    can_view_approvals: bool,
}

pub fn auth_kind_str(k: AuthKind) -> &'static str {
    match k {
        AuthKind::Session => "session",
        AuthKind::UserToken => "user_token",
        AuthKind::DeviceToken => "device_token",
    }
}

async fn me(State(st): State<ApiState>, p: Principal) -> Result<Json<MeOut>> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let r = sqlx::query("SELECT o.slug, o.name AS org, u.name FROM tenants o JOIN users u ON u.tenant_id = o.id WHERE o.id = $1 AND u.id = $2")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .fetch_one(&mut *tx)
        .await?;
    let (llm_policy, gates) = policy::load(&mut tx, p.tenant_id).await?;
    let org_policy = user_policy::load_org_governance_policy(&mut tx, p.tenant_id).await?;
    let overrides = user_policy::load_user_overrides(&mut tx, p.tenant_id, p.user_id).await?;
    let effective = user_policy::resolve_effective_policy(
        &org_policy,
        &llm_policy,
        p.role,
        p.seat_tier,
        &overrides,
        Some(&p.scopes),
    );
    let can_view_approvals = if p.auth == AuthKind::DeviceToken {
        false
    } else if p.can(Permission::AdminManage) {
        true
    } else if p.scopes != Scopes::All {
        false
    } else {
        policy::ApprovalGates::GATES
            .iter()
            .any(|g| gates.rule(g).map(|r| r.approvers.contains(&p.role)).unwrap_or(false))
    };
    Ok(Json(MeOut {
        tenant_id: p.tenant_id,
        tenant_slug: r.get("slug"),
        tenant_name: r.get("org"),
        user_id: p.user_id,
        email: p.email.clone(),
        display_name: r.get("name"),
        role: p.role,
        auth_kind: auth_kind_str(p.auth),
        scopes: p.scopes.to_strings(),
        permissions: Permission::ALL.into_iter().filter(|x| p.can(*x)).collect(),
        seat_tier: p.seat_tier,
        effective_capabilities: effective.allowed_capabilities,
        override_count: overrides.capabilities.len(),
        can_view_approvals,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenOut {
    pub id: Uuid,
    pub user_id: UserId,
    pub kind: &'static str,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub expires_at: String,
    pub last_used_at: Option<String>,
    pub current: bool,
}

pub fn token_out(r: &sqlx::postgres::PgRow, current: Uuid) -> TokenOut {
    let id: Uuid = r.get("id");
    TokenOut {
        id,
        user_id: UserId(r.get("user_id")),
        kind: match r.get::<String, _>("kind").as_str() {
            "s" => "session",
            "u" => "user_token",
            _ => "device_token",
        },
        name: r.get("name"),
        scopes: r.get("scopes"),
        created_at: rfc3339(r.get("created_at")),
        expires_at: rfc3339(r.get("expires_at")),
        last_used_at: rfc3339_opt(r.get("last_used_at")),
        current: id == current,
    }
}

pub const TOKEN_COLS: &str = "id, user_id, kind, name, scopes, created_at, expires_at, last_used_at";

/// My live credentials: sessions, API tokens and device (KiCad) tokens.
async fn list_tokens(State(st): State<ApiState>, p: Principal) -> Result<Json<Vec<TokenOut>>> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {TOKEN_COLS} FROM auth_tokens WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(rows.iter().map(|r| token_out(r, p.token_id)).collect()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenReq {
    name: String,
    /// Scope strings (`parts:read`); omit for everything the role allows.
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ttl_days: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenResp {
    token: String,
    token_id: Uuid,
    expires_at: String,
}

/// Mint an API token for scripts and agents. Only from a browser session:
/// a token cannot mint further tokens.
async fn create_token(State(st): State<ApiState>, p: Principal, Json(req): Json<CreateTokenReq>) -> Result<(StatusCode, Json<CreateTokenResp>)> {
    p.require_interactive()?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(Error::invalid("name must be 1-100 characters"));
    }
    let scopes = match req.scopes {
        None => Scopes::All,
        Some(list) => {
            let mut perms = Vec::new();
            for s in &list {
                let perm = Permission::from_scope(s).ok_or_else(|| Error::invalid(format!("unknown scope {s}")))?;
                // Asking for a scope the user's effective policy lacks is an error, not a silent no-op.
                if !p.can(perm) {
                    return Err(Error::Forbidden);
                }
                perms.push(perm);
            }
            if perms.is_empty() {
                return Err(Error::invalid("scopes cannot be empty"));
            }
            Scopes::Only(perms)
        }
    };
    let days = req.ttl_days.unwrap_or(90);
    if !(1..=366).contains(&days) {
        return Err(Error::invalid("ttlDays must be between 1 and 366"));
    }
    let ttl = Duration::from_secs(days as u64 * 86_400);
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (id, token) = auth::issue_token(&mut tx, p.tenant_id, p.user_id, AuthKind::UserToken, name, &scopes, ttl).await?;
    audit::append(&mut tx, &p, "token.created", &format!("token:{id}"), serde_json::json!({ "name": name, "scopes": scopes.to_strings(), "ttlDays": days })).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateTokenResp { token: token.expose().clone(), token_id: id, expires_at: rfc3339(time::OffsetDateTime::now_utc() + ttl) }),
    ))
}

async fn revoke_token(State(st): State<ApiState>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let n = sqlx::query("UPDATE auth_tokens SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND user_id = $3 AND revoked_at IS NULL")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(Error::NotFound);
    }
    audit::append(&mut tx, &p, "token.revoked", &format!("token:{id}"), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyOut {
    llm_policy: policy::LlmPolicy,
    approval_gates: policy::ApprovalGates,
    mcp_skill_policy: policy::McpSkillPolicy,
    seat_tier: SeatTier,
    governance_policy: OrgGovernancePolicy,
    effective_policy: EffectiveUserPolicy,
}

/// The org's governance policy and the caller's resolved per-user effective policy,
/// readable by every member so clients can enforce and explain refusals locally.
async fn get_policy(State(st): State<ApiState>, p: Principal) -> Result<Json<PolicyOut>> {
    if p.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (llm_policy, approval_gates) = policy::load(&mut tx, p.tenant_id).await?;
    let mcp_skill_policy = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let governance_policy = user_policy::load_org_governance_policy(&mut tx, p.tenant_id).await?;
    let overrides = user_policy::load_user_overrides(&mut tx, p.tenant_id, p.user_id).await?;
    let effective_policy = user_policy::resolve_effective_policy(
        &governance_policy,
        &llm_policy,
        p.role,
        p.seat_tier,
        &overrides,
        Some(&p.scopes),
    );
    Ok(Json(PolicyOut {
        llm_policy,
        approval_gates,
        mcp_skill_policy,
        seat_tier: p.seat_tier,
        governance_policy,
        effective_policy,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LlmAuthorizeReq {
    provider: LlmProvider,
    model: String,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    effort: Option<EffortCap>,
}

fn evaluate_llm_with_effective_policy(
    llm: &policy::LlmPolicy,
    effective: &EffectiveUserPolicy,
    provider: LlmProvider,
    model: &str,
    base_url: Option<&str>,
    effort: Option<EffortCap>,
) -> LlmDecision {
    let decision = llm.evaluate(provider, model, base_url);
    if decision != LlmDecision::Allow {
        return decision;
    }
    if provider != LlmProvider::SelfHosted
        && !effective
            .allowed_capabilities
            .contains(&Capability::AiModelsExternalProviders)
    {
        return LlmDecision::Deny { reason: policy::DenyReason::ProviderNotAllowed };
    }
    if !effective.constraints.allowed_providers.contains(&provider) {
        return LlmDecision::Deny { reason: policy::DenyReason::ProviderNotAllowed };
    }
    if let Some(models) = &effective.constraints.allowed_models {
        let matched = models.iter().any(|pat| match pat.strip_suffix('*') {
            Some(prefix) => model.starts_with(prefix),
            None => pat == model,
        });
        if !matched {
            return LlmDecision::Deny { reason: policy::DenyReason::ModelNotAllowed };
        }
    }
    if let Some(req_effort) = effort {
        if matches!(req_effort, EffortCap::High | EffortCap::Max)
            && !effective
                .allowed_capabilities
                .contains(&Capability::AiModelsHighEffort)
        {
            return LlmDecision::Deny { reason: policy::DenyReason::EffortNotAllowed };
        }
        if let Some(max_effort) = effective.constraints.max_effort {
            if req_effort > max_effort {
                return LlmDecision::Deny { reason: policy::DenyReason::EffortNotAllowed };
            }
        }
    }
    LlmDecision::Allow
}

/// Ask whether an LLM call is allowed under the org policy (provider/model
/// allowlist, optional ZDR-only rule, pinned endpoints, per-user constraints,
/// and effort cap). Clients call this before routing a request; refusals are audited.
async fn llm_authorize(State(st): State<ApiState>, p: Principal, Json(req): Json<LlmAuthorizeReq>) -> Result<Json<LlmDecision>> {
    p.require(Permission::LlmUse)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let llm = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let org_policy = user_policy::load_org_governance_policy(&mut tx, p.tenant_id).await?;
    let overrides = user_policy::load_user_overrides(&mut tx, p.tenant_id, p.user_id).await?;
    let effective = user_policy::resolve_effective_policy(
        &org_policy,
        &llm,
        p.role,
        p.seat_tier,
        &overrides,
        Some(&p.scopes),
    );
    let decision = evaluate_llm_with_effective_policy(
        &llm,
        &effective,
        req.provider,
        &req.model,
        req.base_url.as_deref(),
        req.effort,
    );
    if let LlmDecision::Deny { reason } = &decision {
        let model: String = req.model.chars().take(200).collect();
        audit::append(
            &mut tx,
            &p,
            "llm.denied",
            "llm_policy",
            serde_json::json!({
                "provider": req.provider,
                "model": model,
                "effort": req.effort,
                "reason": reason,
            }),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(Json(decision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bp_ent_core::user_policy::{OverrideDecision, UserPermissionOverrides};

    #[test]
    fn llm_authorize_enforces_effort_cap_and_high_effort_capability() {
        let llm = policy::LlmPolicy::default();
        let org = OrgGovernancePolicy {
            max_effort: Some(EffortCap::High),
            ..Default::default()
        };
        let eff_eng = user_policy::resolve_effective_policy(
            &org,
            &llm,
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &UserPermissionOverrides::default(),
            None,
        );
        // High is within org max_effort=High and Engineer has AiModelsHighEffort -> Allow.
        assert_eq!(
            evaluate_llm_with_effective_policy(
                &llm,
                &eff_eng,
                LlmProvider::Anthropic,
                "claude-sonnet-4",
                None,
                Some(EffortCap::High),
            ),
            LlmDecision::Allow
        );
        // Max exceeds org max_effort=High -> Deny(EffortNotAllowed).
        assert_eq!(
            evaluate_llm_with_effective_policy(
                &llm,
                &eff_eng,
                LlmProvider::Anthropic,
                "claude-sonnet-4",
                None,
                Some(EffortCap::Max),
            ),
            LlmDecision::Deny { reason: policy::DenyReason::EffortNotAllowed }
        );

        // Denying AiModelsHighEffort blocks High even if max_effort is High.
        let mut ov = UserPermissionOverrides::default();
        ov.capabilities
            .insert(Capability::AiModelsHighEffort, OverrideDecision::Deny);
        let eff_no_high = user_policy::resolve_effective_policy(
            &org,
            &llm,
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &ov,
            None,
        );
        assert_eq!(
            evaluate_llm_with_effective_policy(
                &llm,
                &eff_no_high,
                LlmProvider::Anthropic,
                "claude-sonnet-4",
                None,
                Some(EffortCap::High),
            ),
            LlmDecision::Deny { reason: policy::DenyReason::EffortNotAllowed }
        );
        assert_eq!(
            evaluate_llm_with_effective_policy(
                &llm,
                &eff_no_high,
                LlmProvider::Anthropic,
                "claude-sonnet-4",
                None,
                Some(EffortCap::Medium),
            ),
            LlmDecision::Allow
        );
    }
}
