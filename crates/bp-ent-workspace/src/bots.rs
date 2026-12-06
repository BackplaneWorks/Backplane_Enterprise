//! Shared org bots.
//!
//! A bot is an agent definition the org publishes to its members: a model,
//! instructions, the built-in tools it may use, optional external MCP
//! servers, and the vault secrets it needs (by name). Desktop apps and Boats
//! read `GET /v1/bots` and offer the bots next to a person's own.
//!
//! Governance:
//! - Publishing and editing needs `bots:manage` from a browser session.
//! - The model is checked against the org LLM policy on every write, and
//!   again on every read: a bot whose model the policy no longer allows is
//!   reported `policyBlocked` and hidden from members.
//! - External MCP servers go through the `enable_external_mcp` approval
//!   gate. Until someone else approves, the bot is `pending_approval` and
//!   members do not see it. Changing the server list needs a new approval.
//! - Instructions are stored envelope-encrypted.

use crate::common::{clean_multiline, clean_text, parse_share_roles, rfc3339, role_strings};
use crate::vault::valid_name;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use bp_ent_core::policy::{self, Approval, DenyReason, GateKind, LlmDecision, LlmPolicy, LlmProvider};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, Tx};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

/// Built-in tool groups a bot can be given.
pub const TOOLS: [&str; 8] = ["kicad", "solidcraft", "librarian", "codev", "orders", "files", "shell", "web"];
pub const MAX_INSTRUCTIONS_BYTES: usize = 32 * 1024;
pub const MAX_BOTS: i64 = 200;
const MAX_MCP_SERVERS: usize = 8;
const MAX_SECRET_NAMES: usize = 16;

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/bots", get(list_bots).post(create_bot))
        .route("/v1/bots/{id}", get(get_bot).patch(update_bot).delete(delete_bot))
        .route("/v1/bots/{id}/activate", post(activate_bot))
        .route("/v1/bots/{id}/disable", post(disable_bot))
        .with_state(ctx)
}

fn require_member(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    if p.can(Permission::BotsManage) || p.can(Permission::LlmUse) {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

fn require_manager(p: &Principal) -> Result<()> {
    p.require(Permission::BotsManage)?;
    // Publishing an agent to the whole org is a person's decision.
    p.require_interactive()
}

fn valid_handle(h: &str) -> bool {
    let b = h.as_bytes();
    (2..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn provider_str(p: LlmProvider) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn parse_provider(s: &str) -> Result<LlmProvider> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|_| Error::invalid("unknown LLM provider"))
}

/// Is this provider/model usable under the org policy? The bot runs against
/// the endpoint the policy pins for the provider, so that is what is checked.
fn policy_denial(pol: &LlmPolicy, provider: LlmProvider, model: &str) -> Option<&'static str> {
    let base = pol.providers.iter().find(|r| r.provider == provider).and_then(|r| r.base_url.as_deref());
    match pol.evaluate(provider, model, base) {
        LlmDecision::Allow => None,
        LlmDecision::Deny { reason } => Some(match reason {
            DenyReason::ProviderNotAllowed => "the org LLM policy does not allow this provider",
            DenyReason::ModelNotAllowed => "the org LLM policy does not allow this model",
            DenyReason::ZdrRequired => "the org requires zero data retention and this provider is not marked ZDR",
            DenyReason::EndpointNotAllowed => "the org LLM policy has no endpoint for this provider",
            DenyReason::EffortNotAllowed => "the org or user policy does not allow this reasoning effort level",
        }),
    }
}

fn normalize_tools(raw: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for t in raw {
        let t = t.trim();
        if !TOOLS.contains(&t) {
            return Err(Error::invalid(format!("unknown tool `{}`", clean_text(t, 40))));
        }
        if !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out.sort();
    Ok(out)
}

/// External MCP servers: https only, no credentials in the URL, sorted and
/// de-duplicated so the approval hash is stable.
fn normalize_mcp_servers(raw: &[String]) -> Result<Vec<String>> {
    if raw.len() > MAX_MCP_SERVERS {
        return Err(Error::invalid(format!("at most {MAX_MCP_SERVERS} MCP servers")));
    }
    let mut out: Vec<String> = Vec::new();
    for s in raw {
        let u = url::Url::parse(s.trim()).map_err(|_| Error::invalid("MCP servers must be https URLs"))?;
        if u.scheme() != "https" || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
            return Err(Error::invalid("MCP servers must be https URLs without credentials or fragments"));
        }
        if u.query().is_some() {
            return Err(Error::invalid("MCP server URLs cannot carry a query string; keep keys in the vault"));
        }
        let s = u.to_string();
        if s.len() > 300 {
            return Err(Error::invalid("MCP server URL is too long"));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.sort();
    Ok(out)
}

fn normalize_secret_names(raw: &[String]) -> Result<Vec<String>> {
    if raw.len() > MAX_SECRET_NAMES {
        return Err(Error::invalid(format!("at most {MAX_SECRET_NAMES} secrets")));
    }
    let mut out: Vec<String> = Vec::new();
    for n in raw {
        let n = n.trim();
        if !valid_name(n) {
            return Err(Error::invalid("invalid secret name"));
        }
        if !out.iter().any(|x| x == n) {
            out.push(n.to_string());
        }
    }
    out.sort();
    Ok(out)
}

fn aad(id: Uuid) -> Vec<u8> {
    format!("org_bots|{id}|instructions").into_bytes()
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BotOut {
    id: Uuid,
    handle: String,
    name: String,
    description: String,
    provider: String,
    model: String,
    tools: Vec<String>,
    mcp_servers: Vec<String>,
    secret_names: Vec<String>,
    /// Roles that can use the bot; empty = everyone who may use LLMs.
    allowed_roles: Vec<String>,
    /// `active`, `disabled` or `pending_approval`.
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<Uuid>,
    /// Set when the current LLM policy no longer allows the bot's model.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_blocked: Option<&'static str>,
    revision: i32,
    created_at: String,
    updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
    can_manage: bool,
    /// Only on single-bot reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<String>,
}

const COLS: &str = "b.id, b.handle, b.name, b.description, b.provider, b.model, b.instructions_enc, b.tools, b.mcp_servers, \
    b.secret_names, b.allowed_roles, b.status, b.approval_id, b.revision, b.created_at, b.updated_at, \
    (SELECT u.email FROM users u WHERE u.tenant_id = b.tenant_id AND u.id = b.updated_by) AS updated_by_email";

fn out(p: &Principal, pol: &LlmPolicy, r: &PgRow) -> BotOut {
    let provider: String = r.get("provider");
    let model: String = r.get("model");
    let policy_blocked = match parse_provider(&provider) {
        Ok(pr) => policy_denial(pol, pr, &model),
        Err(_) => Some("the org LLM policy does not allow this provider"),
    };
    let manager = p.can(Permission::BotsManage);
    BotOut {
        id: r.get("id"),
        handle: r.get("handle"),
        name: r.get("name"),
        description: r.get("description"),
        provider,
        model,
        tools: r.get("tools"),
        mcp_servers: r.get("mcp_servers"),
        secret_names: r.get("secret_names"),
        allowed_roles: r.get("allowed_roles"),
        status: r.get("status"),
        approval_id: if manager { r.get("approval_id") } else { None },
        policy_blocked,
        revision: r.get("revision"),
        created_at: rfc3339(r.get("created_at")),
        updated_at: rfc3339(r.get("updated_at")),
        updated_by: if manager { r.get("updated_by_email") } else { None },
        can_manage: manager && p.auth == AuthKind::Session,
        instructions: None,
    }
}

/// Members see a bot when it is active, allowed by policy, and shared with
/// their role. Managers see everything.
fn visible(p: &Principal, b: &BotOut) -> bool {
    if p.can(Permission::BotsManage) {
        return true;
    }
    b.status == "active" && b.policy_blocked.is_none() && (b.allowed_roles.is_empty() || b.allowed_roles.iter().any(|r| r == p.role.as_str()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    handle: String,
    name: String,
    #[serde(default)]
    description: String,
    provider: String,
    model: String,
    #[serde(default)]
    instructions: String,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    mcp_servers: Vec<String>,
    #[serde(default)]
    secret_names: Vec<String>,
    #[serde(default)]
    allowed_roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateReq {
    name: Option<String>,
    description: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    instructions: Option<String>,
    tools: Option<Vec<String>>,
    mcp_servers: Option<Vec<String>>,
    secret_names: Option<Vec<String>>,
    allowed_roles: Option<Vec<String>>,
}

// ----------------------------------------------------------------- helpers

fn check_name(name: &str) -> Result<String> {
    let n = clean_text(name, 80);
    if n.is_empty() {
        return Err(Error::invalid("name is required"));
    }
    Ok(n)
}

fn check_model(model: &str) -> Result<String> {
    let m = model.trim();
    if m.is_empty() || m.len() > 200 || m.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::invalid("model must be a model id"));
    }
    Ok(m.to_string())
}

fn check_instructions(s: &str) -> Result<String> {
    let s = clean_multiline(s);
    if s.len() > MAX_INSTRUCTIONS_BYTES {
        return Err(Error::invalid(format!("instructions exceed {} KiB", MAX_INSTRUCTIONS_BYTES / 1024)));
    }
    Ok(s)
}

/// The org secrets a bot names must exist: a typo should fail at publish
/// time, not when the bot first runs.
async fn check_secrets_exist(tx: &mut Tx, p: &Principal, names: &[String]) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let found: Vec<String> = sqlx::query_scalar("SELECT name FROM vault_secrets WHERE tenant_id = $1 AND scope = 'org' AND name = ANY($2)")
        .bind(p.tenant_id.0)
        .bind(names)
        .fetch_all(&mut **tx)
        .await?;
    match names.iter().find(|n| !found.contains(n)) {
        Some(missing) => Err(Error::invalid(format!("no org secret named `{missing}` in the vault"))),
        None => Ok(()),
    }
}

/// What status may a bot with these MCP servers have right now? Opens (or
/// finds) the approval request when the gate applies.
async fn gate_mcp(tx: &mut Tx, p: &Principal, pol: &LlmPolicy, id: Uuid, handle: &str, servers: &[String]) -> Result<(&'static str, Option<Uuid>)> {
    if servers.is_empty() || pol.allow_external_mcp {
        return Ok(("active", None));
    }
    let summary = serde_json::json!({ "bot": handle, "mcpServers": servers });
    match policy::require_approval(tx, p, GateKind::EnableExternalMcp, &format!("bot:{id}"), summary).await? {
        Approval::NotRequired => Ok(("active", None)),
        Approval::Approved { request_id } => Ok(("active", Some(request_id))),
        Approval::Pending { request_id } => Ok(("pending_approval", Some(request_id))),
        Approval::Rejected { reason, .. } => Err(Error::conflict(match reason {
            Some(r) if !r.trim().is_empty() => format!("these MCP servers were rejected: {}", clean_text(&r, 200)),
            _ => "these MCP servers were rejected by an approver".to_string(),
        })),
    }
}

async fn load(tx: &mut Tx, p: &Principal, id: Uuid, for_update: bool) -> Result<PgRow> {
    let lock = if for_update { " FOR UPDATE OF b" } else { "" };
    sqlx::query(&format!("SELECT {COLS} FROM org_bots b WHERE b.tenant_id = $1 AND b.id = $2{lock}"))
        .bind(p.tenant_id.0)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)
}

// ---------------------------------------------------------------- handlers

async fn list_bots(State(ctx): State<AppCtx>, p: Principal) -> Result<Json<Vec<BotOut>>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let rows = sqlx::query(&format!("SELECT {COLS} FROM org_bots b WHERE b.tenant_id = $1 ORDER BY b.name, b.handle")).bind(p.tenant_id.0).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(rows.iter().map(|r| out(&p, &pol, r)).filter(|b| visible(&p, b)).collect()))
}

async fn get_bot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<BotOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let mut bot = out(&p, &pol, &row);
    if !visible(&p, &bot) {
        return Err(Error::NotFound);
    }
    let enc: Vec<u8> = row.get("instructions_enc");
    bot.instructions = Some(ctx.cipher.open_str(p.tenant_id, &aad(id), &enc).await?);
    Ok(Json(bot))
}

async fn create_bot(State(ctx): State<AppCtx>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<BotOut>)> {
    require_manager(&p)?;
    let handle = req.handle.trim().to_string();
    if !valid_handle(&handle) {
        return Err(Error::invalid("handle is 2-32 characters: lowercase letters, digits and `-`"));
    }
    let name = check_name(&req.name)?;
    let description = clean_text(&req.description, 280);
    let provider = parse_provider(req.provider.trim())?;
    let model = check_model(&req.model)?;
    let instructions = check_instructions(&req.instructions)?;
    let tools = normalize_tools(&req.tools)?;
    let servers = normalize_mcp_servers(&req.mcp_servers)?;
    let secret_names = normalize_secret_names(&req.secret_names)?;
    let roles = role_strings(&parse_share_roles(&req.allowed_roles)?);

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    if let Some(why) = policy_denial(&pol, provider, &model) {
        return Err(Error::invalid(why));
    }
    check_secrets_exist(&mut tx, &p, &secret_names).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM org_bots WHERE tenant_id = $1").bind(p.tenant_id.0).fetch_one(&mut *tx).await?;
    if count >= MAX_BOTS {
        return Err(Error::invalid(format!("bot limit reached (max {MAX_BOTS})")));
    }
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM org_bots WHERE tenant_id = $1 AND handle = $2)")
        .bind(p.tenant_id.0)
        .bind(&handle)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Err(Error::conflict(format!("a bot with the handle `{handle}` already exists")));
    }

    let id = Uuid::new_v4();
    let (status, approval_id) = gate_mcp(&mut tx, &p, &pol, id, &handle, &servers).await?;
    let enc = ctx.cipher.seal_str(p.tenant_id, &aad(id), &instructions).await?;
    sqlx::query(
        "INSERT INTO org_bots (id, tenant_id, handle, name, description, provider, model, instructions_enc, tools, mcp_servers, \
           secret_names, allowed_roles, status, approval_id, created_by, updated_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15)",
    )
    .bind(id)
    .bind(p.tenant_id.0)
    .bind(&handle)
    .bind(&name)
    .bind(&description)
    .bind(provider_str(provider))
    .bind(&model)
    .bind(&enc)
    .bind(&tools)
    .bind(&servers)
    .bind(&secret_names)
    .bind(&roles)
    .bind(status)
    .bind(approval_id)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &p,
        "bot.created",
        &format!("bot:{id}"),
        serde_json::json!({ "handle": handle, "provider": provider_str(provider), "model": model, "tools": tools, "mcpServers": servers, "status": status }),
    )
    .await?;
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let mut bot = out(&p, &pol, &row);
    bot.instructions = Some(instructions);
    Ok((StatusCode::CREATED, Json(bot)))
}

async fn update_bot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<UpdateReq>) -> Result<Json<BotOut>> {
    require_manager(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;
    let handle: String = row.get("handle");
    let cur_status: String = row.get("status");
    let cur_servers: Vec<String> = row.get("mcp_servers");

    let name = match &req.name {
        Some(n) => check_name(n)?,
        None => row.get("name"),
    };
    let description = match &req.description {
        Some(d) => clean_text(d, 280),
        None => row.get("description"),
    };
    let provider = parse_provider(req.provider.as_deref().map(str::trim).unwrap_or(row.get::<String, _>("provider").as_str()))?;
    let model = match &req.model {
        Some(m) => check_model(m)?,
        None => row.get("model"),
    };
    let tools = match &req.tools {
        Some(t) => normalize_tools(t)?,
        None => row.get("tools"),
    };
    let servers = match &req.mcp_servers {
        Some(s) => normalize_mcp_servers(s)?,
        None => cur_servers.clone(),
    };
    let secret_names = match &req.secret_names {
        Some(s) => normalize_secret_names(s)?,
        None => row.get("secret_names"),
    };
    let roles = match &req.allowed_roles {
        Some(r) => role_strings(&parse_share_roles(r)?),
        None => row.get("allowed_roles"),
    };
    if let Some(why) = policy_denial(&pol, provider, &model) {
        return Err(Error::invalid(why));
    }
    if req.secret_names.is_some() {
        check_secrets_exist(&mut tx, &p, &secret_names).await?;
    }

    // A changed server list is a new thing to approve. A disabled bot stays
    // disabled; it is gated when someone activates it.
    let (status, approval_id): (String, Option<Uuid>) = if servers != cur_servers && cur_status != "disabled" {
        let (s, a) = gate_mcp(&mut tx, &p, &pol, id, &handle, &servers).await?;
        (s.to_string(), a)
    } else {
        (cur_status.clone(), row.get("approval_id"))
    };

    let instructions = match &req.instructions {
        Some(i) => Some(check_instructions(i)?),
        None => None,
    };
    if let Some(i) = &instructions {
        let enc = ctx.cipher.seal_str(p.tenant_id, &aad(id), i).await?;
        sqlx::query("UPDATE org_bots SET instructions_enc = $3 WHERE tenant_id = $1 AND id = $2").bind(p.tenant_id.0).bind(id).bind(&enc).execute(&mut *tx).await?;
    }
    sqlx::query(
        "UPDATE org_bots SET name = $3, description = $4, provider = $5, model = $6, tools = $7, mcp_servers = $8, secret_names = $9, \
           allowed_roles = $10, status = $11, approval_id = $12, revision = revision + 1, updated_by = $13, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(p.tenant_id.0)
    .bind(id)
    .bind(&name)
    .bind(&description)
    .bind(provider_str(provider))
    .bind(&model)
    .bind(&tools)
    .bind(&servers)
    .bind(&secret_names)
    .bind(&roles)
    .bind(&status)
    .bind(approval_id)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &p,
        "bot.updated",
        &format!("bot:{id}"),
        serde_json::json!({
            "handle": handle, "provider": provider_str(provider), "model": model, "tools": tools, "mcpServers": servers,
            "status": status, "instructionsChanged": instructions.is_some(),
        }),
    )
    .await?;
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let mut bot = out(&p, &pol, &row);
    let enc: Vec<u8> = row.get("instructions_enc");
    bot.instructions = Some(ctx.cipher.open_str(p.tenant_id, &aad(id), &enc).await?);
    Ok(Json(bot))
}

/// Turn a disabled bot on, or pick up an approval that has since been given.
async fn activate_bot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<BotOut>> {
    require_manager(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;
    let handle: String = row.get("handle");
    let servers: Vec<String> = row.get("mcp_servers");
    let provider = parse_provider(row.get::<String, _>("provider").as_str())?;
    if let Some(why) = policy_denial(&pol, provider, row.get::<String, _>("model").as_str()) {
        return Err(Error::conflict(why));
    }
    let was: String = row.get("status");
    // An active bot already holds (and has used up) its approval.
    let (status, approval_id) = if was == "active" { ("active", row.get("approval_id")) } else { gate_mcp(&mut tx, &p, &pol, id, &handle, &servers).await? };
    sqlx::query("UPDATE org_bots SET status = $3, approval_id = $4, updated_by = $5, updated_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(status)
        .bind(approval_id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;
    if was != status {
        audit::append(&mut tx, &p, "bot.status_changed", &format!("bot:{id}"), serde_json::json!({ "handle": handle, "from": was, "to": status })).await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(out(&p, &pol, &row)))
}

async fn disable_bot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<BotOut>> {
    require_manager(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;
    let was: String = row.get("status");
    if was != "disabled" {
        sqlx::query("UPDATE org_bots SET status = 'disabled', updated_by = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2")
            .bind(p.tenant_id.0)
            .bind(id)
            .bind(p.user_id.0)
            .execute(&mut *tx)
            .await?;
        audit::append(
            &mut tx,
            &p,
            "bot.status_changed",
            &format!("bot:{id}"),
            serde_json::json!({ "handle": row.get::<String, _>("handle"), "from": was, "to": "disabled" }),
        )
        .await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(out(&p, &pol, &row)))
}

async fn delete_bot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    require_manager(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;
    sqlx::query("DELETE FROM org_bots WHERE tenant_id = $1 AND id = $2").bind(p.tenant_id.0).bind(id).execute(&mut *tx).await?;
    audit::append(&mut tx, &p, "bot.deleted", &format!("bot:{id}"), serde_json::json!({ "handle": row.get::<String, _>("handle") })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles() {
        for ok in ["dfm-review", "a1", "bom2"] {
            assert!(valid_handle(ok), "{ok}");
        }
        for bad in ["", "a", "-a", "A1", "a_b", "a b", &"a".repeat(33)] {
            assert!(!valid_handle(bad), "{bad}");
        }
    }

    #[test]
    fn mcp_servers_are_https_without_credentials() {
        let ok = normalize_mcp_servers(&["https://b.example/mcp".into(), "https://a.example/".into(), "https://a.example".into()]).unwrap();
        assert_eq!(ok, vec!["https://a.example/".to_string(), "https://b.example/mcp".to_string()]);
        for bad in ["http://a.example", "https://u:p@a.example", "https://a.example/?key=1", "ftp://a", "not a url", "https://a.example/#x"] {
            assert!(normalize_mcp_servers(&[bad.to_string()]).is_err(), "{bad}");
        }
        assert!(normalize_mcp_servers(&vec!["https://a.example".to_string(); MAX_MCP_SERVERS + 1]).is_err());
    }

    #[test]
    fn tools_are_an_allowlist() {
        assert_eq!(normalize_tools(&["web".into(), "kicad".into(), "web".into()]).unwrap(), vec!["kicad".to_string(), "web".to_string()]);
        assert!(normalize_tools(&["sudo".into()]).is_err());
    }

    #[test]
    fn provider_strings_round_trip() {
        for s in ["anthropic", "openai", "google", "aws_bedrock", "azure_openai", "self_hosted"] {
            assert_eq!(provider_str(parse_provider(s).unwrap()), s);
        }
        assert!(parse_provider("Anthropic").is_err());
    }

    #[test]
    fn policy_denial_follows_the_org_policy() {
        let pol = LlmPolicy::default();
        assert_eq!(policy_denial(&pol, LlmProvider::Anthropic, "claude-x"), None);
        assert!(policy_denial(&pol, LlmProvider::AwsBedrock, "m").is_some());
        let mut strict = LlmPolicy::default();
        strict.providers[0].models = vec!["claude-*".into()];
        assert!(policy_denial(&strict, LlmProvider::Anthropic, "gpt-x").is_some());
        strict.zdr_required = true;
        assert!(policy_denial(&strict, LlmProvider::Anthropic, "claude-x").is_some());
    }
}
