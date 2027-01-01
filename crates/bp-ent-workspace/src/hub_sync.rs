//! Hub configuration sync: delivers a caller's (or managed remote hub's)
//! effective, policy-filtered MCP servers and custom skills in an OSS-aligned
//! payload (`mcpx::model::Server` and `skillx::model::CustomSkill`).
//!
//! - `GET  /v1/hub/config`        for signed-in users and user tokens (desktop / CLI)
//! - `POST /v1/relay/vm/config`   for managed remote hubs over their mTLS listener
//!
//! Governance precedence:
//! - Org-level policy (`McpSkillPolicy`) is re-evaluated on every sync.
//! - Only `enabled && status == 'active'` items that pass policy and role
//!   checks are returned.
//! - If a personal (`scope = 'user'`) item shares a `slug` with an org catalog
//!   item, the org catalog entry wins.

use crate::common::RateLimiter;
use crate::mcp::{self, Kv, SealedConfig};
use crate::skills;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use bp_ent_core::crypto::sha256;
use bp_ent_core::policy::{self, McpSkillPolicy};
use bp_ent_core::user_policy;
use bp_ent_core::{AppCtx, AuthKind, Error, Permission, Principal, Result, Role, SeatTier, TenantId, Tx, UserId};
use bp_ent_relay::VerifiedBoatIdentity;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;
use uuid::Uuid;

pub const VM_CONFIG_RATE_PER_MIN: u32 = 60;

#[derive(Clone)]
struct SyncState {
    ctx: AppCtx,
    rate: RateLimiter,
}

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new().route("/v1/hub/config", get(user_hub_config)).with_state(ctx)
}

/// Mount ONLY on the remote hub mTLS listener: trusts `VerifiedBoatIdentity`
/// injected by the mTLS terminator and returns 401 anywhere else.
pub fn vm_mtls_router(ctx: AppCtx) -> Router {
    vm_mtls_router_with_rate(ctx, VM_CONFIG_RATE_PER_MIN)
}

pub fn vm_mtls_router_with_rate(ctx: AppCtx, per_min: u32) -> Router {
    Router::new()
        .route("/v1/relay/vm/config", post(vm_hub_config))
        .route("/v1/relay/vm/update/{job}/{action}", post(vm_update))
        .with_state(SyncState { ctx, rate: RateLimiter::new(per_min, Duration::from_secs(60)) })
}

// Only an operator with container access can stage a file. No client upload,
// listing, caller-selected VM or arbitrary filename. IMDS separately pins bytes.
async fn vm_update(
    State(st): State<SyncState>,
    identity: Option<Extension<VerifiedBoatIdentity>>,
    axum::extract::Path((job, action)): axum::extract::Path<(String, String)>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;
    let Extension(id) = identity.ok_or(Error::Unauthorized)?;
    if job.len() != 32 || !job.bytes().all(|c| c.is_ascii_hexdigit())
        || !matches!(action.as_str(), "fetch" | "ok" | "busy" | "failed" | "restored")
    {
        return Err(Error::NotFound);
    }
    if !st.rate.allow_n(&format!("update:{}:{}", id.tenant_id, id.vm_id), 10) {
        return Err(Error::TooManyRequests);
    }
    let mut tx = st.ctx.db.tenant_tx(id.tenant_id).await?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM boat_vms v JOIN boat_device_certs c
         ON v.tenant_id = c.tenant_id AND v.id = c.vm_id
         WHERE v.tenant_id = $1 AND v.id = $2 AND v.state = 'running'
         AND c.serial_hex = $3 AND c.revoked_at IS NULL AND c.expires_at > now())",
    )
    .bind(id.tenant_id.0)
    .bind(id.vm_id)
    .bind(&id.serial_hex)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    if !valid {
        return Err(Error::Unauthorized);
    }
    let path = format!("/tmp/bp-update-{}-{}-{job}", id.tenant_id, id.vm_id);
    let meta = tokio::fs::symlink_metadata(&path).await.map_err(|_| Error::NotFound)?;
    if !meta.is_file() || meta.len() > 48 * 1024 * 1024
        || !matches!(meta.modified().and_then(|t| t.elapsed().map_err(std::io::Error::other)), Ok(age) if age.as_secs() < 240)
    {
        return Err(Error::NotFound);
    }
    if action != "fetch" {
        tracing::info!("hub-update {} {} {} {}", id.tenant_id, id.vm_id, job, action);
        return Ok(http::StatusCode::NO_CONTENT.into_response());
    }
    let bytes = tokio::fs::read(path).await.map_err(|_| Error::NotFound)?;
    Ok(([(http::header::CACHE_CONTROL, "no-store")], bytes).into_response())
}

// ------------------------------------------------------------------- DTOs

/// OSS-compatible MCP server definition (`mcpx::model::Server` shape).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HubMcpServer {
    /// Slug agents call it by (`mcp__<id>__<tool>`).
    pub id: String,
    pub enterprise_id: Uuid,
    pub scope: String,
    pub name: String,
    pub transport: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<Kv>,
    pub cwd: String,
    pub url: String,
    pub headers: Vec<Kv>,
    pub enabled: bool,
    pub providers: Vec<String>,
    pub projects: Vec<String>,
    pub bots: Option<Vec<String>>,
    pub disabled_tools: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub source: String,
    pub revision: i32,
}

/// OSS-compatible custom skill definition (`skillx::model::CustomSkill` + files).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HubSkill {
    /// Skill slug (`$slug` and `<home>/skills/<id>/`).
    pub id: String,
    pub enterprise_id: Uuid,
    pub scope: String,
    pub name: String,
    pub description: String,
    pub source_kind: String,
    pub content: String,
    pub files: BTreeMap<String, String>,
    pub git_url: String,
    pub git_ref: String,
    pub subpath: String,
    pub scripts: Vec<String>,
    pub providers: Vec<String>,
    pub projects: Vec<String>,
    pub bots: Option<Vec<String>>,
    pub model_pattern: String,
    pub user_invocable: bool,
    pub disable_model_invocation: bool,
    pub enabled: bool,
    pub revision: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HubConfigOut {
    pub version: u32,
    pub unchanged: bool,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<McpSkillPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<HubMcpServer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skills: Option<Vec<HubSkill>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled_bundled_skills: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VmConfigReq {
    #[serde(default)]
    have_fingerprint: Option<String>,
}

// ------------------------------------------------------------- resolution

async fn build_hub_config(
    ctx: &AppCtx,
    tx: &mut Tx,
    tenant: TenantId,
    user: Option<(Uuid, Role)>,
    have_fingerprint: Option<&str>,
) -> Result<HubConfigOut> {
    let pol = policy::load_mcp_skill_policy(tx, tenant).await?;
    let user_id = user.map(|(id, _)| id);
    let user_role = user.map(|(_, r)| r);

    // Load candidate MCP servers: org first, then user (so org takes precedence on slug collision).
    let mcp_rows = sqlx::query(
        "SELECT id, scope, owner_user_id, slug, name, transport, command, args, cwd, url, config_enc, \
                providers, projects, bots, disabled_tools, allowed_tools, allowed_roles, source, revision \
         FROM mcp_servers \
         WHERE tenant_id = $1 AND enabled = true AND status = 'active' \
           AND (scope = 'org' OR ($2::uuid IS NOT NULL AND scope = 'user' AND owner_user_id = $2)) \
         ORDER BY (scope = 'org') DESC, slug ASC",
    )
    .bind(tenant.0)
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut seen_mcp = HashSet::new();
    let mut mcp_servers = Vec::new();
    for r in &mcp_rows {
        let scope: String = r.get("scope");
        let slug: String = r.get("slug");
        let transport: String = r.get("transport");
        let url: String = r.get("url");
        let allowed_roles: Vec<String> = r.get("allowed_roles");

        if mcp::policy_denial(&pol, &scope, &transport, &url).is_some() {
            continue;
        }
        if scope == "org" && !role_matches(user_role, &allowed_roles) {
            continue;
        }
        if !seen_mcp.insert(slug.clone()) {
            continue;
        }
        let id: Uuid = r.get("id");
        let enc: Vec<u8> = r.get("config_enc");
        let raw = ctx.cipher.open_str(tenant, &mcp::aad(id), &enc).await?;
        let cfg: SealedConfig = serde_json::from_str(&raw).map_err(|e| Error::internal(anyhow::anyhow!("mcp config unreadable: {e}")))?;
        mcp_servers.push(HubMcpServer {
            id: slug,
            enterprise_id: id,
            scope,
            name: r.get("name"),
            transport,
            command: r.get("command"),
            args: r.get("args"),
            env: cfg.env,
            cwd: r.get("cwd"),
            url,
            headers: cfg.headers,
            enabled: true,
            providers: r.get("providers"),
            projects: r.get("projects"),
            bots: r.get("bots"),
            disabled_tools: r.get("disabled_tools"),
            allowed_tools: r.get("allowed_tools"),
            source: r.get("source"),
            revision: r.get("revision"),
        });
    }

    // Load candidate skills: org first, then user.
    let skill_rows = sqlx::query(
        "SELECT id, scope, owner_user_id, slug, name, description, source_kind, content_enc, files_enc, \
                git_url, git_ref, subpath, scripts, providers, projects, bots, model_pattern, \
                allowed_roles, user_invocable, disable_model_invocation, revision \
         FROM skills \
         WHERE tenant_id = $1 AND enabled = true AND status = 'active' \
           AND (scope = 'org' OR ($2::uuid IS NOT NULL AND scope = 'user' AND owner_user_id = $2)) \
         ORDER BY (scope = 'org') DESC, slug ASC",
    )
    .bind(tenant.0)
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut seen_skills = HashSet::new();
    let mut skill_list = Vec::new();
    for r in &skill_rows {
        let scope: String = r.get("scope");
        let slug: String = r.get("slug");
        let source_kind: String = r.get("source_kind");
        let allowed_roles: Vec<String> = r.get("allowed_roles");

        if skills::policy_denial(&pol, &scope, &source_kind).is_some() {
            continue;
        }
        if scope == "org" && !role_matches(user_role, &allowed_roles) {
            continue;
        }
        if !seen_skills.insert(slug.clone()) {
            continue;
        }
        let id: Uuid = r.get("id");
        let c_enc: Vec<u8> = r.get("content_enc");
        let f_enc: Vec<u8> = r.get("files_enc");
        let content = ctx.cipher.open_str(tenant, &skills::content_aad(id), &c_enc).await?;
        let files_raw = ctx.cipher.open_str(tenant, &skills::files_aad(id), &f_enc).await?;
        let files: BTreeMap<String, String> =
            serde_json::from_str(&files_raw).map_err(|e| Error::internal(anyhow::anyhow!("skill files unreadable: {e}")))?;

        skill_list.push(HubSkill {
            id: slug,
            enterprise_id: id,
            scope,
            name: r.get("name"),
            description: r.get("description"),
            source_kind,
            content,
            files,
            git_url: r.get("git_url"),
            git_ref: r.get("git_ref"),
            subpath: r.get("subpath"),
            scripts: r.get("scripts"),
            providers: r.get("providers"),
            projects: r.get("projects"),
            bots: r.get("bots"),
            model_pattern: r.get("model_pattern"),
            user_invocable: r.get("user_invocable"),
            disable_model_invocation: r.get("disable_model_invocation"),
            enabled: true,
            revision: r.get("revision"),
        });
    }

    let fp = fingerprint(&pol, &mcp_servers, &skill_list);
    if have_fingerprint.is_some_and(|h| h == fp) {
        return Ok(HubConfigOut {
            version: 1,
            unchanged: true,
            fingerprint: fp,
            policy: None,
            mcp_servers: None,
            skills: None,
            disabled_bundled_skills: None,
        });
    }

    let disabled_bundled = pol.disabled_bundled_skills.clone();
    Ok(HubConfigOut {
        version: 1,
        unchanged: false,
        fingerprint: fp,
        policy: Some(pol),
        mcp_servers: Some(mcp_servers),
        skills: Some(skill_list),
        disabled_bundled_skills: Some(disabled_bundled),
    })
}

fn role_matches(role: Option<Role>, allowed_roles: &[String]) -> bool {
    if allowed_roles.is_empty() {
        return true;
    }
    match role {
        Some(Role::OrgAdmin) => true,
        Some(r) => allowed_roles.iter().any(|a| a == r.as_str()),
        None => false,
    }
}

fn fingerprint(pol: &McpSkillPolicy, servers: &[HubMcpServer], skills: &[HubSkill]) -> String {
    let payload = serde_json::json!({
        "v": 1,
        "policy": pol,
        "mcpServers": servers,
        "skills": skills,
    });
    hex::encode(sha256(payload.to_string().as_bytes()))
}

// ---------------------------------------------------------------- handlers

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct UserConfigQuery {
    #[serde(default)]
    have_fingerprint: Option<String>,
}

async fn user_hub_config(
    State(ctx): State<AppCtx>,
    p: Principal,
    Query(q): Query<UserConfigQuery>,
) -> Result<Json<HubConfigOut>> {
    if p.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    if !(p.can(Permission::LlmUse) || p.can(Permission::AdminManage)) {
        return Err(Error::Forbidden);
    }
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let out = build_hub_config(&ctx, &mut tx, p.tenant_id, Some((p.user_id.0, p.role)), q.have_fingerprint.as_deref()).await?;
    tx.commit().await?;
    Ok(Json(out))
}

async fn vm_hub_config(
    State(st): State<SyncState>,
    identity: Option<Extension<VerifiedBoatIdentity>>,
    body: Option<Json<VmConfigReq>>,
) -> Result<Json<HubConfigOut>> {
    let Extension(identity) = identity.ok_or(Error::Unauthorized)?;
    if !st.rate.allow_n(&format!("{}:{}", identity.tenant_id, identity.vm_id), 1) {
        return Err(Error::TooManyRequests);
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let mut tx = st.ctx.db.tenant_tx(identity.tenant_id).await?;

    let tenant_active: Option<bool> = sqlx::query_scalar(
        "SELECT status = 'active' FROM tenants WHERE id = $1",
    )
    .bind(identity.tenant_id.0)
    .fetch_optional(&mut *tx)
    .await?;
    if tenant_active != Some(true) {
        return Err(Error::Forbidden);
    }

    let vm_row = sqlx::query("SELECT state, assigned_user_id FROM boat_vms WHERE tenant_id = $1 AND id = $2")
        .bind(identity.tenant_id.0)
        .bind(identity.vm_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(vm_row) = vm_row else {
        return Err(Error::Forbidden);
    };
    let vm_state: String = vm_row.get("state");
    if !matches!(vm_state.as_str(), "provisioning" | "running") {
        return Err(Error::Forbidden);
    }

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

    // Resolve the assigned active user (if any) using their effective policy
    // (role + seat_tier + per-user overrides + org hard-denies) so personal
    // servers/skills and role-scoped org entries match what they are actually
    // allowed to use on this remote hub.
    let assigned_id: Option<Uuid> = vm_row.get("assigned_user_id");
    let user = match assigned_id {
        Some(uid) => {
            let urow = sqlx::query("SELECT role, status, seat_tier FROM users WHERE tenant_id = $1 AND id = $2")
                .bind(identity.tenant_id.0)
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
            match urow {
                Some(r) if r.get::<String, _>("status") == "active" => {
                    if let Ok(role) = Role::parse(&r.get::<String, _>("role")) {
                        let seat_tier = SeatTier::parse(&r.get::<String, _>("seat_tier"))
                            .unwrap_or(SeatTier::EnterpriseFull);
                        let (perms, _) = user_policy::resolve_principal_policy(
                            &mut tx,
                            identity.tenant_id,
                            UserId(uid),
                            role,
                            seat_tier,
                        )
                        .await?;
                        if perms.contains(&Permission::LlmUse) || perms.contains(&Permission::AdminManage) {
                            Some((uid, role))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        None => None,
    };

    let out = build_hub_config(&st.ctx, &mut tx, identity.tenant_id, user, req.have_fingerprint.as_deref()).await?;
    tx.commit().await?;
    Ok(Json(out))
}
