//! Org-level and personal workspace MCP server registry (`mcp_servers`).
//!
//! Aligns cleanly with Backplane OSS (`mcpx::model`):
//! - Transports: `stdio`, `http`, `sse`
//! - Env / header values are either non-secret literals or vault secret
//!   references (`secret: true`, `v: "<vault-secret-name>"`, optional `pre: "Bearer "`).
//!   Plaintext API keys/tokens are refused on write; `env` and `headers` are
//!   stored envelope-encrypted with the tenant DEK bound by AAD to the row.
//! - Scoping: `scope = "org"` (org-approved catalog managed by `OrgAdmin` via
//!   browser session, optionally restricted by `allowedRoles`) and
//!   `scope = "user"` (personal servers private to `owner_user_id`, governed by
//!   `McpSkillPolicy` and the `enable_external_mcp` approval gate).
//! - Targeting filters match Backplane hubs: `providers`, `projects`, `bots`
//!   (`null` = all bots, `[]` = no bots, `[...]` = specific bot handles),
//!   `disabledTools`, and optional `allowedTools`.

use crate::common::{clean_text, parse_share_roles, rfc3339, role_strings};
use crate::vault::valid_name as valid_vault_name;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use bp_ent_core::policy::{self, Approval, GateKind, LlmPolicy, McpSkillPolicy, MCP_TRANSPORTS};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, Tx};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

pub const RESERVED_SLUGS: [&str; 2] = ["backplane", "pcbparts"];
pub const PROVIDERS: [&str; 9] = ["claude", "codex", "antigravity", "agy", "grok", "opencode", "muse", "pi", "omp"];
pub const MAX_ORG_SERVERS: i64 = 200;
pub const MAX_USER_SERVERS: i64 = 100;
const MAX_ARGS: usize = 64;
const MAX_KV: usize = 64;
const MAX_TOOLS: usize = 200;
const MAX_SCOPE_ITEMS: usize = 100;

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/mcp/servers", get(list_servers).post(create_server))
        .route("/v1/mcp/servers/{id}", get(get_server).patch(update_server).delete(delete_server))
        .route("/v1/mcp/servers/{id}/activate", post(activate_server))
        .route("/v1/mcp/servers/{id}/disable", post(disable_server))
        .with_state(ctx)
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One environment variable or HTTP header. When `secret` is true, `v` names a
/// vault secret (never a raw credential value) and optional `pre` is prepended
/// at runtime (e.g. `"Bearer "`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Kv {
    pub k: String,
    pub v: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pre: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct SealedConfig {
    #[serde(default)]
    pub(crate) env: Vec<Kv>,
    #[serde(default)]
    pub(crate) headers: Vec<Kv>,
}

pub(crate) fn aad(id: Uuid) -> Vec<u8> {
    format!("mcp_servers|{id}|config").into_bytes()
}

pub fn valid_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
        && !RESERVED_SLUGS.contains(&slug)
}

/// A variable/header key name that typically holds a credential.
pub fn secretish(k: &str) -> bool {
    const WORDS: [&str; 13] = [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "CREDENTIAL",
        "CREDENTIALS",
        "PAT",
        "BEARER",
        "COOKIE",
        "AUTH",
        "AUTHORIZATION",
    ];
    k.to_ascii_uppercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|p| WORDS.contains(&p) || (p.ends_with("KEY") && p.len() > 3 && !p.ends_with("HOTKEY")) || p.ends_with("TOKEN") || p.ends_with("SECRET"))
}

/// A value that is clearly a placeholder rather than a live credential.
pub fn placeholder(v: &str) -> bool {
    let t = v.trim();
    let u = t.to_ascii_uppercase();
    t.is_empty()
        || (t.starts_with("${") && t.ends_with('}'))
        || (t.starts_with('<') && t.ends_with('>'))
        || u.starts_with("YOUR")
        || u.contains("YOUR_")
        || u.contains("YOUR-")
        || u.contains("<YOUR")
        || t.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.'))
        || u == "CHANGEME"
        || u.starts_with("REPLACE")
        || u.contains("HERE>")
        || u.ends_with("_HERE")
}

fn require_member(p: &Principal) -> Result<()> {
    if p.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    if p.can(Permission::AdminManage) || p.can(Permission::LlmUse) {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

fn require_org_manager(p: &Principal) -> Result<()> {
    p.require(Permission::AdminManage)?;
    p.require_interactive()
}

fn check_scope(raw: &str) -> Result<&'static str> {
    match raw.trim() {
        "org" => Ok("org"),
        "user" => Ok("user"),
        _ => Err(Error::invalid("scope must be `org` or `user`")),
    }
}

fn check_transport(raw: &str) -> Result<String> {
    let t = raw.trim().to_ascii_lowercase();
    if !MCP_TRANSPORTS.contains(&t.as_str()) {
        return Err(Error::invalid("transport must be stdio, http, or sse"));
    }
    Ok(t)
}

fn is_metadata_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    matches!(h.as_str(), "169.254.169.254" | "fd00:ec2::254" | "metadata.google.internal" | "metadata")
}

fn check_remote_url(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 500 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::invalid("remote MCP server needs a valid http or https URL"));
    }
    let u = url::Url::parse(trimmed).map_err(|_| Error::invalid("remote MCP server needs a valid http or https URL"))?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err(Error::invalid("remote MCP server URL must use http or https"));
    }
    let host = u.host_str().ok_or_else(|| Error::invalid("remote MCP server URL has no host"))?.to_ascii_lowercase();
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err(Error::invalid("remote MCP server URL cannot carry credentials or fragments"));
    }
    if is_metadata_host(&host) {
        return Err(Error::invalid("remote MCP server URL cannot target a metadata endpoint"));
    }
    Ok((u.to_string(), host))
}

fn check_command(raw: &str) -> Result<String> {
    let c = clean_text(raw, 500);
    if c.is_empty() {
        return Err(Error::invalid("a stdio MCP server needs a command"));
    }
    Ok(c)
}

fn check_args(raw: &[String]) -> Result<Vec<String>> {
    if raw.len() > MAX_ARGS {
        return Err(Error::invalid(format!("at most {MAX_ARGS} command arguments")));
    }
    let mut out = Vec::with_capacity(raw.len());
    for a in raw {
        if a.len() > 500 || a.chars().any(|c| c.is_control()) {
            return Err(Error::invalid("invalid command argument"));
        }
        out.push(a.clone());
    }
    Ok(out)
}

fn check_kvs(raw: &[Kv], kind: &str) -> Result<Vec<Kv>> {
    if raw.len() > MAX_KV {
        return Err(Error::invalid(format!("at most {MAX_KV} {kind} entries")));
    }
    let mut out = Vec::with_capacity(raw.len());
    for kv in raw {
        let k = kv.k.trim();
        if k.is_empty() || k.len() > 128 || k.chars().any(|c| c.is_control() || c == '=') {
            return Err(Error::invalid(format!("invalid {kind} key `{}`", clean_text(k, 40))));
        }
        if kv.v.len() > 512 || kv.v.chars().any(|c| c.is_control()) {
            return Err(Error::invalid(format!("invalid {kind} value for `{k}`")));
        }
        if kv.pre.len() > 64 || kv.pre.chars().any(|c| c.is_control()) {
            return Err(Error::invalid(format!("invalid prefix for `{k}`")));
        }
        if kv.secret {
            let name = kv.v.trim();
            if !valid_vault_name(name) {
                return Err(Error::invalid(format!("`{k}` references invalid vault secret name `{}`", clean_text(name, 40))));
            }
            out.push(Kv { k: k.to_string(), v: name.to_string(), secret: true, pre: kv.pre.clone() });
        } else {
            if secretish(k) && !placeholder(&kv.v) {
                return Err(Error::invalid(format!(
                    "`{k}` looks like a secret; store it in the vault and mark it as a vault reference instead of plaintext"
                )));
            }
            out.push(Kv { k: k.to_string(), v: kv.v.clone(), secret: false, pre: String::new() });
        }
    }
    Ok(out)
}

pub(crate) fn check_providers(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for p in raw {
        let p = p.trim().to_ascii_lowercase();
        if !PROVIDERS.contains(&p.as_str()) {
            return Err(Error::invalid(format!("unknown provider `{}`", clean_text(&p, 32))));
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) fn check_string_list(raw: &[String], max_items: usize, max_len: usize, label: &str) -> Result<Vec<String>> {
    if raw.len() > max_items {
        return Err(Error::invalid(format!("at most {max_items} {label}")));
    }
    let mut out = Vec::new();
    for item in raw {
        let s = clean_text(item, max_len);
        if s.is_empty() {
            continue;
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) fn check_bots_opt(raw: &Option<Vec<String>>) -> Result<Option<Vec<String>>> {
    match raw {
        None => Ok(None),
        Some(xs) => Ok(Some(check_string_list(xs, MAX_SCOPE_ITEMS, 64, "bot targets")?)),
    }
}

/// Evaluate org MCP/skill policy against a server. Checked on every write and on every read.
pub(crate) fn policy_denial(pol: &McpSkillPolicy, scope: &str, transport: &str, url: &str) -> Option<&'static str> {
    if scope == "user" && !pol.allow_user_mcp_servers {
        return Some("org policy does not allow personal MCP servers");
    }
    if !pol.transport_allowed(transport) {
        return Some("org policy does not allow this MCP transport");
    }
    if transport != "stdio" {
        let host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
        match host {
            Some(h) if pol.remote_host_allowed(&h) => {}
            _ => return Some("org policy does not allow this remote MCP host"),
        }
    }
    None
}

fn secret_names_of(cfg: &SealedConfig) -> Vec<String> {
    let mut out: Vec<String> = cfg
        .env
        .iter()
        .chain(cfg.headers.iter())
        .filter(|kv| kv.secret)
        .map(|kv| kv.v.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

struct McpGateInput<'a> {
    id: Uuid,
    slug: &'a str,
    transport: &'a str,
    command: &'a str,
    args: &'a [String],
    url: &'a str,
    secret_names: &'a [String],
}

async fn gate_user_mcp(
    tx: &mut Tx,
    p: &Principal,
    llm_pol: &LlmPolicy,
    mcp_pol: &McpSkillPolicy,
    input: &McpGateInput<'_>,
) -> Result<(&'static str, Option<Uuid>)> {
    if !mcp_pol.require_approval_for_user_mcp || llm_pol.allow_external_mcp {
        return Ok(("active", None));
    }
    let summary = serde_json::json!({
        "mcpServer": input.slug,
        "transport": input.transport,
        "target": if input.transport == "stdio" {
            if input.args.is_empty() { input.command.to_string() } else { format!("{} {}", input.command, input.args.join(" ")) }
        } else {
            input.url.to_string()
        },
        "vaultSecrets": input.secret_names,
    });
    match policy::require_approval(tx, p, GateKind::EnableExternalMcp, &format!("mcp_server:{}", input.id), summary).await? {
        Approval::NotRequired => Ok(("active", None)),
        Approval::Approved { request_id } => Ok(("active", Some(request_id))),
        Approval::Pending { request_id } => Ok(("pending_approval", Some(request_id))),
        Approval::Rejected { reason, .. } => Err(Error::conflict(match reason {
            Some(r) if !r.trim().is_empty() => format!("this MCP server was rejected: {}", clean_text(&r, 200)),
            _ => "this MCP server was rejected by an approver".to_string(),
        })),
    }
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerOut {
    pub id: Uuid,
    pub scope: String,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub transport: String,
    pub command: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub url: String,
    pub env: Vec<Kv>,
    pub headers: Vec<Kv>,
    pub secret_names: Vec<String>,
    pub providers: Vec<String>,
    pub projects: Vec<String>,
    pub bots: Option<Vec<String>>,
    pub disabled_tools: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub allowed_roles: Vec<String>,
    pub enabled: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_blocked: Option<&'static str>,
    pub source: String,
    pub revision: i32,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    pub can_manage: bool,
}

pub(crate) const COLS: &str = "m.id, m.scope, m.owner_user_id, m.slug, m.name, m.description, m.transport, \
    m.command, m.args, m.cwd, m.url, m.config_enc, m.providers, m.projects, m.bots, \
    m.disabled_tools, m.allowed_tools, m.allowed_roles, m.enabled, m.status, m.approval_id, \
    m.source, m.revision, m.created_at, m.updated_at, \
    (SELECT u.email FROM users u WHERE u.tenant_id = m.tenant_id AND u.id = m.updated_by) AS updated_by_email";

fn can_manage(p: &Principal, scope: &str, owner: Option<Uuid>) -> bool {
    match scope {
        "user" => owner == Some(p.user_id.0) && p.auth != AuthKind::DeviceToken && p.can(Permission::LlmUse),
        _ => p.auth == AuthKind::Session && p.can(Permission::AdminManage),
    }
}

fn visible(p: &Principal, scope: &str, owner: Option<Uuid>, status: &str, enabled: bool, allowed_roles: &[String], blocked: Option<&str>) -> bool {
    if scope == "user" {
        return owner == Some(p.user_id.0);
    }
    if p.can(Permission::AdminManage) {
        return true;
    }
    status == "active"
        && enabled
        && blocked.is_none()
        && (allowed_roles.is_empty() || allowed_roles.iter().any(|r| r == p.role.as_str()))
}

async fn row_to_out(ctx: &AppCtx, p: &Principal, pol: &McpSkillPolicy, r: &PgRow) -> Result<McpServerOut> {
    let id: Uuid = r.get("id");
    let scope: String = r.get("scope");
    let owner: Option<Uuid> = r.get("owner_user_id");
    let transport: String = r.get("transport");
    let url: String = r.get("url");
    let enc: Vec<u8> = r.get("config_enc");
    let raw = ctx.cipher.open_str(p.tenant_id, &aad(id), &enc).await?;
    let cfg: SealedConfig = serde_json::from_str(&raw).map_err(|e| Error::internal(anyhow::anyhow!("mcp config unreadable: {e}")))?;
    let secret_names = secret_names_of(&cfg);
    let policy_blocked = policy_denial(pol, &scope, &transport, &url);
    let show_meta = p.can(Permission::AdminManage) || owner == Some(p.user_id.0);
    Ok(McpServerOut {
        id,
        can_manage: can_manage(p, &scope, owner),
        scope,
        slug: r.get("slug"),
        name: r.get("name"),
        description: r.get("description"),
        transport,
        command: r.get("command"),
        args: r.get("args"),
        cwd: r.get("cwd"),
        url,
        env: cfg.env,
        headers: cfg.headers,
        secret_names,
        providers: r.get("providers"),
        projects: r.get("projects"),
        bots: r.get("bots"),
        disabled_tools: r.get("disabled_tools"),
        allowed_tools: r.get("allowed_tools"),
        allowed_roles: r.get("allowed_roles"),
        enabled: r.get("enabled"),
        status: r.get("status"),
        approval_id: if show_meta { r.get("approval_id") } else { None },
        policy_blocked,
        source: r.get("source"),
        revision: r.get("revision"),
        created_at: rfc3339(r.get("created_at")),
        updated_at: rfc3339(r.get("updated_at")),
        updated_by: if show_meta { r.get("updated_by_email") } else { None },
    })
}

#[derive(Deserialize, Default)]
struct ListQuery {
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    #[serde(default = "default_user_scope")]
    scope: String,
    slug: String,
    name: String,
    #[serde(default)]
    description: String,
    transport: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    env: Vec<Kv>,
    #[serde(default)]
    headers: Vec<Kv>,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    projects: Vec<String>,
    #[serde(default)]
    bots: Option<Vec<String>>,
    #[serde(default)]
    disabled_tools: Vec<String>,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    allowed_roles: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "default_source")]
    source: String,
}

fn default_user_scope() -> String {
    "user".into()
}
fn default_source() -> String {
    "manual".into()
}
fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateReq {
    name: Option<String>,
    description: Option<String>,
    transport: Option<String>,
    command: Option<String>,
    args: Option<Vec<String>>,
    cwd: Option<String>,
    url: Option<String>,
    env: Option<Vec<Kv>>,
    headers: Option<Vec<Kv>>,
    providers: Option<Vec<String>>,
    projects: Option<Vec<String>>,
    #[serde(default, deserialize_with = "double_opt_vec")]
    bots: Option<Option<Vec<String>>>,
    disabled_tools: Option<Vec<String>>,
    allowed_tools: Option<Vec<String>>,
    allowed_roles: Option<Vec<String>>,
    enabled: Option<bool>,
}

pub(crate) fn double_opt_vec<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Option<Vec<String>>>, D::Error> {
    Option::<Vec<String>>::deserialize(d).map(Some)
}

async fn load(tx: &mut Tx, p: &Principal, id: Uuid, for_update: bool) -> Result<PgRow> {
    let lock = if for_update { " FOR UPDATE OF m" } else { "" };
    sqlx::query(&format!("SELECT {COLS} FROM mcp_servers m WHERE m.tenant_id = $1 AND m.id = $2{lock}"))
        .bind(p.tenant_id.0)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)
}

// ---------------------------------------------------------------- handlers

async fn list_servers(State(ctx): State<AppCtx>, p: Principal, Query(q): Query<ListQuery>) -> Result<Json<Vec<McpServerOut>>> {
    require_member(&p)?;
    let filter_scope = match &q.scope {
        Some(s) => Some(check_scope(s)?),
        None => None,
    };
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLS} FROM mcp_servers m \
         WHERE m.tenant_id = $1 \
           AND ((m.scope = 'org') OR (m.scope = 'user' AND m.owner_user_id = $2)) \
         ORDER BY m.scope ASC, m.name ASC, m.slug ASC"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut out = Vec::new();
    for r in &rows {
        let scope: String = r.get("scope");
        if filter_scope.is_some_and(|f| f != scope) {
            continue;
        }
        let owner: Option<Uuid> = r.get("owner_user_id");
        let status: String = r.get("status");
        let enabled: bool = r.get("enabled");
        let allowed_roles: Vec<String> = r.get("allowed_roles");
        let transport: String = r.get("transport");
        let url: String = r.get("url");
        let blocked = policy_denial(&pol, &scope, &transport, &url);
        if !visible(&p, &scope, owner, &status, enabled, &allowed_roles, blocked) {
            continue;
        }
        out.push(row_to_out(&ctx, &p, &pol, r).await?);
    }
    Ok(Json(out))
}

async fn get_server(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<McpServerOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;

    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    let status: String = row.get("status");
    let enabled: bool = row.get("enabled");
    let allowed_roles: Vec<String> = row.get("allowed_roles");
    let transport: String = row.get("transport");
    let url: String = row.get("url");
    let blocked = policy_denial(&pol, &scope, &transport, &url);
    if !visible(&p, &scope, owner, &status, enabled, &allowed_roles, blocked) {
        return Err(Error::NotFound);
    }
    Ok(Json(row_to_out(&ctx, &p, &pol, &row).await?))
}

async fn create_server(State(ctx): State<AppCtx>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<McpServerOut>)> {
    let scope = check_scope(&req.scope)?;
    let owner_user_id = match scope {
        "org" => {
            require_org_manager(&p)?;
            None
        }
        _ => {
            if p.auth == AuthKind::DeviceToken {
                return Err(Error::Forbidden);
            }
            p.require(Permission::LlmUse)?;
            p.require_capability(bp_ent_core::user_policy::Capability::ToolsMcpRegisterPersonal)?;
            Some(p.user_id.0)
        }
    };

    let slug = req.slug.trim().to_string();
    if !valid_slug(&slug) {
        return Err(Error::invalid(if RESERVED_SLUGS.contains(&slug.as_str()) {
            format!("`{slug}` is reserved by Backplane")
        } else {
            "slug must be 1-40 lowercase letters, digits, `-`, or `_` starting with a letter or digit".into()
        }));
    }
    let name = clean_text(&req.name, 80);
    if name.is_empty() {
        return Err(Error::invalid("name is required"));
    }
    let description = clean_text(&req.description, 280);
    let transport = check_transport(&req.transport)?;
    let (command, args, cwd, url) = if transport == "stdio" {
        (check_command(&req.command)?, check_args(&req.args)?, clean_text(&req.cwd, 500), String::new())
    } else {
        let (u, _) = check_remote_url(&req.url)?;
        (String::new(), Vec::new(), String::new(), u)
    };
    let env = if transport == "stdio" { check_kvs(&req.env, "env")? } else { Vec::new() };
    let headers = if transport != "stdio" { check_kvs(&req.headers, "header")? } else { Vec::new() };
    let providers = check_providers(&req.providers)?;
    let projects = check_string_list(&req.projects, MAX_SCOPE_ITEMS, 80, "projects")?;
    let bots = check_bots_opt(&req.bots)?;
    let disabled_tools = check_string_list(&req.disabled_tools, MAX_TOOLS, 120, "disabled tools")?;
    let allowed_tools = check_string_list(&req.allowed_tools, MAX_TOOLS, 120, "allowed tools")?;
    let allowed_roles = if scope == "org" {
        role_strings(&parse_share_roles(&req.allowed_roles)?)
    } else {
        Vec::new()
    };
    let source = {
        let s = clean_text(&req.source, 120);
        if s.is_empty() { "manual".into() } else { s }
    };

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let llm_pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let mcp_pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;

    if let Some(why) = policy_denial(&mcp_pol, scope, &transport, &url) {
        return Err(Error::invalid(why));
    }

    let count: i64 = if scope == "org" {
        sqlx::query_scalar("SELECT count(*) FROM mcp_servers WHERE tenant_id = $1 AND scope = 'org'")
            .bind(p.tenant_id.0)
            .fetch_one(&mut *tx)
            .await?
    } else {
        sqlx::query_scalar("SELECT count(*) FROM mcp_servers WHERE tenant_id = $1 AND scope = 'user' AND owner_user_id = $2")
            .bind(p.tenant_id.0)
            .bind(p.user_id.0)
            .fetch_one(&mut *tx)
            .await?
    };
    let max = if scope == "org" { MAX_ORG_SERVERS } else { MAX_USER_SERVERS };
    if count >= max {
        return Err(Error::invalid(format!("MCP server limit reached (max {max})")));
    }

    let cfg = SealedConfig { env, headers };
    let secret_names = secret_names_of(&cfg);
    let id = Uuid::new_v4();
    let (status, approval_id) = if !req.enabled {
        ("disabled", None)
    } else if scope == "user" {
        gate_user_mcp(
            &mut tx,
            &p,
            &llm_pol,
            &mcp_pol,
            &McpGateInput { id, slug: &slug, transport: &transport, command: &command, args: &args, url: &url, secret_names: &secret_names },
        )
        .await?
    } else {
        ("active", None)
    };

    let cfg_json = serde_json::to_string(&cfg).map_err(Error::internal)?;
    let enc = ctx.cipher.seal_str(p.tenant_id, &aad(id), &cfg_json).await?;

    sqlx::query(
        "INSERT INTO mcp_servers (id, tenant_id, scope, owner_user_id, slug, name, description, transport, \
           command, args, cwd, url, config_enc, providers, projects, bots, disabled_tools, allowed_tools, \
           allowed_roles, enabled, status, approval_id, source, created_by, updated_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $24)",
    )
    .bind(id)
    .bind(p.tenant_id.0)
    .bind(scope)
    .bind(owner_user_id)
    .bind(&slug)
    .bind(&name)
    .bind(&description)
    .bind(&transport)
    .bind(&command)
    .bind(&args)
    .bind(&cwd)
    .bind(&url)
    .bind(&enc)
    .bind(&providers)
    .bind(&projects)
    .bind(&bots)
    .bind(&disabled_tools)
    .bind(&allowed_tools)
    .bind(&allowed_roles)
    .bind(req.enabled)
    .bind(status)
    .bind(approval_id)
    .bind(&source)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await
    .map_err(|e| match Error::from(e) {
        Error::Conflict(_) => Error::conflict(format!("an MCP server with slug `{slug}` already exists in this scope")),
        other => other,
    })?;

    audit::append(
        &mut tx,
        &p,
        "mcp_server.created",
        &format!("mcp_server:{id}"),
        serde_json::json!({ "scope": scope, "slug": slug, "transport": transport, "status": status, "vaultSecrets": secret_names }),
    )
    .await?;

    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(row_to_out(&ctx, &p, &mcp_pol, &row).await?)))
}

async fn update_server(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<UpdateReq>) -> Result<Json<McpServerOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let llm_pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let mcp_pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;

    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    if scope == "user" && owner != Some(p.user_id.0) {
        return Err(Error::NotFound);
    }
    if !can_manage(&p, &scope, owner) {
        return Err(Error::Forbidden);
    }

    let slug: String = row.get("slug");
    let cur_transport: String = row.get("transport");
    let cur_command: String = row.get("command");
    let cur_args: Vec<String> = row.get("args");
    let cur_cwd: String = row.get("cwd");
    let cur_url: String = row.get("url");
    let cur_status: String = row.get("status");
    let cur_enabled: bool = row.get("enabled");
    let cur_enc: Vec<u8> = row.get("config_enc");
    let cur_cfg: SealedConfig = serde_json::from_str(&ctx.cipher.open_str(p.tenant_id, &aad(id), &cur_enc).await?)
        .map_err(|e| Error::internal(anyhow::anyhow!("mcp config unreadable: {e}")))?;

    let name = match &req.name {
        Some(n) => {
            let n = clean_text(n, 80);
            if n.is_empty() {
                return Err(Error::invalid("name is required"));
            }
            n
        }
        None => row.get("name"),
    };
    let description = match &req.description {
        Some(d) => clean_text(d, 280),
        None => row.get("description"),
    };
    let transport = match &req.transport {
        Some(t) => check_transport(t)?,
        None => cur_transport.clone(),
    };
    let (command, args, cwd, url) = if transport == "stdio" {
        let cmd = match &req.command {
            Some(c) => check_command(c)?,
            None => check_command(&cur_command)?,
        };
        let a = match &req.args {
            Some(a) => check_args(a)?,
            None => cur_args.clone(),
        };
        let cw = match &req.cwd {
            Some(c) => clean_text(c, 500),
            None => cur_cwd.clone(),
        };
        (cmd, a, cw, String::new())
    } else {
        let raw_u = req.url.as_deref().unwrap_or(&cur_url);
        let (u, _) = check_remote_url(raw_u)?;
        (String::new(), Vec::new(), String::new(), u)
    };
    let env = if transport == "stdio" {
        match &req.env {
            Some(e) => check_kvs(e, "env")?,
            None => cur_cfg.env.clone(),
        }
    } else {
        Vec::new()
    };
    let headers = if transport != "stdio" {
        match &req.headers {
            Some(h) => check_kvs(h, "header")?,
            None => cur_cfg.headers.clone(),
        }
    } else {
        Vec::new()
    };
    let providers = match &req.providers {
        Some(v) => check_providers(v)?,
        None => row.get("providers"),
    };
    let projects = match &req.projects {
        Some(v) => check_string_list(v, MAX_SCOPE_ITEMS, 80, "projects")?,
        None => row.get("projects"),
    };
    let bots = match &req.bots {
        Some(v) => check_bots_opt(v)?,
        None => row.get("bots"),
    };
    let disabled_tools = match &req.disabled_tools {
        Some(v) => check_string_list(v, MAX_TOOLS, 120, "disabled tools")?,
        None => row.get("disabled_tools"),
    };
    let allowed_tools = match &req.allowed_tools {
        Some(v) => check_string_list(v, MAX_TOOLS, 120, "allowed tools")?,
        None => row.get("allowed_tools"),
    };
    let allowed_roles = if scope == "org" {
        match &req.allowed_roles {
            Some(r) => role_strings(&parse_share_roles(r)?),
            None => row.get("allowed_roles"),
        }
    } else {
        Vec::new()
    };
    let enabled = req.enabled.unwrap_or(cur_enabled);

    if let Some(why) = policy_denial(&mcp_pol, &scope, &transport, &url) {
        return Err(Error::invalid(why));
    }

    let new_cfg = SealedConfig { env, headers };
    let secret_names = secret_names_of(&new_cfg);
    let exec_changed = transport != cur_transport
        || command != cur_command
        || args != cur_args
        || url != cur_url
        || new_cfg.env != cur_cfg.env
        || new_cfg.headers != cur_cfg.headers;

    let (status, approval_id): (String, Option<Uuid>) = if !enabled {
        ("disabled".into(), row.get("approval_id"))
    } else if scope == "user" && (exec_changed || cur_status != "active") {
        let (s, a) = gate_user_mcp(
            &mut tx,
            &p,
            &llm_pol,
            &mcp_pol,
            &McpGateInput { id, slug: &slug, transport: &transport, command: &command, args: &args, url: &url, secret_names: &secret_names },
        )
        .await?;
        (s.to_string(), a)
    } else {
        ("active".into(), row.get("approval_id"))
    };

    let cfg_json = serde_json::to_string(&new_cfg).map_err(Error::internal)?;
    let enc = ctx.cipher.seal_str(p.tenant_id, &aad(id), &cfg_json).await?;

    sqlx::query(
        "UPDATE mcp_servers SET name = $3, description = $4, transport = $5, command = $6, args = $7, cwd = $8, url = $9, \
           config_enc = $10, providers = $11, projects = $12, bots = $13, disabled_tools = $14, allowed_tools = $15, \
           allowed_roles = $16, enabled = $17, status = $18, approval_id = $19, revision = revision + 1, updated_by = $20, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(p.tenant_id.0)
    .bind(id)
    .bind(&name)
    .bind(&description)
    .bind(&transport)
    .bind(&command)
    .bind(&args)
    .bind(&cwd)
    .bind(&url)
    .bind(&enc)
    .bind(&providers)
    .bind(&projects)
    .bind(&bots)
    .bind(&disabled_tools)
    .bind(&allowed_tools)
    .bind(&allowed_roles)
    .bind(enabled)
    .bind(&status)
    .bind(approval_id)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &p,
        "mcp_server.updated",
        &format!("mcp_server:{id}"),
        serde_json::json!({ "scope": scope, "slug": slug, "transport": transport, "enabled": enabled, "status": status }),
    )
    .await?;

    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(row_to_out(&ctx, &p, &mcp_pol, &row).await?))
}

async fn activate_server(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<McpServerOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let llm_pol = policy::load_llm_policy(&mut tx, p.tenant_id).await?;
    let mcp_pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;

    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    if scope == "user" && owner != Some(p.user_id.0) {
        return Err(Error::NotFound);
    }
    if !can_manage(&p, &scope, owner) {
        return Err(Error::Forbidden);
    }

    let slug: String = row.get("slug");
    let transport: String = row.get("transport");
    let command: String = row.get("command");
    let args: Vec<String> = row.get("args");
    let url: String = row.get("url");
    let was: String = row.get("status");
    if let Some(why) = policy_denial(&mcp_pol, &scope, &transport, &url) {
        return Err(Error::conflict(why));
    }

    let enc: Vec<u8> = row.get("config_enc");
    let cfg: SealedConfig = serde_json::from_str(&ctx.cipher.open_str(p.tenant_id, &aad(id), &enc).await?)
        .map_err(|e| Error::internal(anyhow::anyhow!("mcp config unreadable: {e}")))?;
    let secret_names = secret_names_of(&cfg);

    let (status, approval_id) = if was == "active" {
        ("active", row.get("approval_id"))
    } else if scope == "user" {
        gate_user_mcp(
            &mut tx,
            &p,
            &llm_pol,
            &mcp_pol,
            &McpGateInput { id, slug: &slug, transport: &transport, command: &command, args: &args, url: &url, secret_names: &secret_names },
        )
        .await?
    } else {
        ("active", None)
    };

    sqlx::query("UPDATE mcp_servers SET enabled = true, status = $3, approval_id = $4, updated_by = $5, updated_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(status)
        .bind(approval_id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;

    if was != status {
        audit::append(&mut tx, &p, "mcp_server.status_changed", &format!("mcp_server:{id}"), serde_json::json!({ "slug": slug, "from": was, "to": status })).await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(row_to_out(&ctx, &p, &mcp_pol, &row).await?))
}

async fn disable_server(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<McpServerOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let mcp_pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;

    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    if scope == "user" && owner != Some(p.user_id.0) {
        return Err(Error::NotFound);
    }
    if !can_manage(&p, &scope, owner) {
        return Err(Error::Forbidden);
    }

    let was: String = row.get("status");
    let slug: String = row.get("slug");
    sqlx::query("UPDATE mcp_servers SET enabled = false, status = 'disabled', updated_by = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;
    if was != "disabled" {
        audit::append(&mut tx, &p, "mcp_server.status_changed", &format!("mcp_server:{id}"), serde_json::json!({ "slug": slug, "from": was, "to": "disabled" })).await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(row_to_out(&ctx, &p, &mcp_pol, &row).await?))
}

async fn delete_server(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let row = load(&mut tx, &p, id, true).await?;

    let scope: String = row.get("scope");
    let owner: Option<Uuid> = row.get("owner_user_id");
    if scope == "user" && owner != Some(p.user_id.0) {
        return Err(Error::NotFound);
    }
    if !can_manage(&p, &scope, owner) {
        return Err(Error::Forbidden);
    }

    let slug: String = row.get("slug");
    sqlx::query("DELETE FROM mcp_servers WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &p, "mcp_server.deleted", &format!("mcp_server:{id}"), serde_json::json!({ "scope": scope, "slug": slug })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_reject_reserved_and_invalid() {
        assert!(valid_slug("github"));
        assert!(valid_slug("esp-components_2"));
        assert!(!valid_slug("backplane"));
        assert!(!valid_slug("pcbparts"));
        assert!(!valid_slug("-bad"));
        assert!(!valid_slug("Upper"));
        assert!(!valid_slug(""));
    }

    #[test]
    fn kvs_block_plaintext_secrets_and_allow_vault_refs() {
        assert!(check_kvs(&[Kv { k: "GITHUB_TOKEN".into(), v: "ghp_live_123456".into(), secret: false, pre: String::new() }], "env").is_err());
        assert!(check_kvs(&[Kv { k: "Authorization".into(), v: "Bearer sk-real-999".into(), secret: false, pre: String::new() }], "header").is_err());
        assert!(check_kvs(&[Kv { k: "GITHUB_TOKEN".into(), v: "${GITHUB_TOKEN}".into(), secret: false, pre: String::new() }], "env").is_ok());
        assert!(check_kvs(&[Kv { k: "Authorization".into(), v: "github-pat".into(), secret: true, pre: "Bearer ".into() }], "header").is_ok());
        assert!(check_kvs(&[Kv { k: "Authorization".into(), v: "Invalid Name!".into(), secret: true, pre: String::new() }], "header").is_err());
        assert!(check_kvs(&[Kv { k: "LOG_LEVEL".into(), v: "debug".into(), secret: false, pre: String::new() }], "env").is_ok());
    }

    #[test]
    fn remote_urls_block_credentials_and_metadata() {
        assert!(check_remote_url("https://mcp.corp.example/v1").is_ok());
        assert!(check_remote_url("http://127.0.0.1:8080/mcp").is_ok());
        for bad in [
            "ftp://mcp.example",
            "https://user:pass@mcp.example",
            "https://169.254.169.254/latest",
            "https://metadata.google.internal/",
            "https://mcp.example/path#frag",
            "https://mcp.example/with space",
        ] {
            assert!(check_remote_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn policy_enforces_transports_hosts_and_user_scope() {
        let mut pol = McpSkillPolicy::default();
        assert_eq!(policy_denial(&pol, "user", "stdio", ""), None);
        pol.allow_user_mcp_servers = false;
        assert!(policy_denial(&pol, "user", "stdio", "").is_some());
        assert_eq!(policy_denial(&pol, "org", "stdio", ""), None);

        pol.allowed_transports = vec!["http".into()];
        assert!(policy_denial(&pol, "org", "stdio", "").is_some());
        assert_eq!(policy_denial(&pol, "org", "http", "https://mcp.corp.example/v1"), None);

        pol.allowed_remote_hosts = vec!["*.corp.example".into()];
        assert_eq!(policy_denial(&pol, "org", "http", "https://mcp.corp.example/v1"), None);
        assert!(policy_denial(&pol, "org", "http", "https://evil.example/v1").is_some());
    }
}
