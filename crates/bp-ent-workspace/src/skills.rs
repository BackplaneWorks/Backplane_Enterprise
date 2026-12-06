//! Org-level and personal workspace custom skill registry (`skills`).
//!
//! Aligns cleanly with Backplane OSS (`skillx::model`):
//! - Supports inline markdown (`SKILL.md` + optional supporting `files` map) and
//!   Git repository (`gitUrl`, optional `gitRef`, optional `subpath`) sources.
//! - Automatically detects executable scripts (`.sh`, `.py`, `.js`, `.ts`, files
//!   under `scripts/` or `bin/`, `#!` shebangs, executable binary headers),
//!   frontmatter `hooks:`, and inline `` !`cmd` `` shell execution.
//! - Governed by `McpSkillPolicy` (`allowUserSkills`, `allowGitSkills`,
//!   `requireApprovalForScriptSkills`) and the `approve_skill_scripts` approval gate.
//! - Markdown content and extra files are stored envelope-encrypted with the
//!   tenant DEK bound by AAD to the row.

use crate::common::{clean_text, parse_share_roles, rfc3339, role_strings};
use crate::mcp::{check_bots_opt, check_providers, check_string_list, double_opt_vec};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use bp_ent_core::policy::{self, Approval, GateKind, McpSkillPolicy};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, Tx};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::Row;
use std::collections::BTreeMap;
use std::path::{Component, Path as FsPath};
use uuid::Uuid;

pub const MAX_ORG_SKILLS: i64 = 300;
pub const MAX_USER_SKILLS: i64 = 150;
pub const MAX_CONTENT_BYTES: usize = 256 * 1024;
pub const MAX_EXTRA_FILES: usize = 50;
pub const MAX_EXTRA_FILE_BYTES: usize = 128 * 1024;
pub const MAX_TOTAL_FILES_BYTES: usize = 512 * 1024;
const MAX_SCOPE_ITEMS: usize = 100;

const SCRIPT_EXTS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "py", "pyw", "rb", "pl", "js", "mjs", "cjs", "ts", "mts",
    "ps1", "bat", "cmd", "exe", "bin", "so", "dylib", "dll", "awk", "lua", "php", "go", "rs",
];

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/skills", get(list_skills).post(create_skill))
        .route("/v1/skills/{id}", get(get_skill).patch(update_skill).delete(delete_skill))
        .route("/v1/skills/{id}/activate", post(activate_skill))
        .route("/v1/skills/{id}/disable", post(disable_skill))
        .with_state(ctx)
}

pub(crate) fn content_aad(id: Uuid) -> Vec<u8> {
    format!("skills|{id}|content").into_bytes()
}

pub(crate) fn files_aad(id: Uuid) -> Vec<u8> {
    format!("skills|{id}|files").into_bytes()
}

pub fn valid_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

fn is_windows_reserved_name(comp: &str) -> bool {
    let stem = comp.split('.').next().unwrap_or(comp);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a relative path for a skill's supporting file or Git subpath.
pub fn validate_rel_path(rel: &str, reject_skill_md: bool) -> Result<String> {
    let clean = rel.trim().replace('\\', "/");
    if clean.is_empty() || clean.len() > 240 || clean.starts_with('/') || clean.contains('\0') {
        return Err(Error::invalid(format!("invalid relative file path `{}`", clean_text(rel, 60))));
    }
    if clean.as_bytes().get(1) == Some(&b':') && clean.as_bytes()[0].is_ascii_alphabetic() {
        return Err(Error::invalid(format!("invalid relative file path `{}`", clean_text(rel, 60))));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in FsPath::new(&clean).components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_string_lossy();
                if text == ".git" {
                    return Err(Error::invalid("path cannot touch .git"));
                }
                if text.chars().any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')) {
                    return Err(Error::invalid(format!("invalid character in path `{}`", clean_text(rel, 60))));
                }
                if text.ends_with('.') || text.ends_with(' ') || is_windows_reserved_name(&text) {
                    return Err(Error::invalid(format!("reserved or invalid file name `{}`", clean_text(rel, 60))));
                }
                parts.push(text.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::invalid("path traversal is not allowed"));
            }
        }
    }
    if parts.is_empty() {
        return Err(Error::invalid("invalid relative file path"));
    }
    let normalized = parts.join("/");
    if reject_skill_md && normalized.eq_ignore_ascii_case("SKILL.md") {
        return Err(Error::invalid("use content for SKILL.md rather than files[\"SKILL.md\"]"));
    }
    Ok(normalized)
}

fn has_valid_frontmatter(norm: &str) -> bool {
    let mut lines = norm.lines();
    let Some(first) = lines.next() else { return false };
    if first.trim() != "---" {
        return false;
    }
    lines.any(|l| l.trim() == "---")
}

/// Normalizes line endings and prepends YAML frontmatter if missing (OSS parity).
pub fn ensure_frontmatter(slug: &str, description: &str, content: &str) -> String {
    let norm = content.replace("\r\n", "\n");
    let trimmed = norm.trim_start_matches('\u{feff}').trim_start();
    if has_valid_frontmatter(trimmed) {
        return trimmed.to_string();
    }
    let desc = if description.trim().is_empty() {
        format!("Custom skill {slug}.")
    } else {
        description.trim().to_string()
    };
    let escaped_desc = desc.replace('\\', "\\\\").replace('"', "\\\"");
    let body = trimmed.trim();
    if body.is_empty() {
        format!("---\nname: {slug}\ndescription: \"{escaped_desc}\"\n---\n")
    } else {
        format!("---\nname: {slug}\ndescription: \"{escaped_desc}\"\n---\n\n{body}\n")
    }
}

fn has_inline_shell(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'!' && bytes[i + 1] == b'`' && bytes[i + 2] != b'`' {
            if let Some(end) = bytes[i + 2..].iter().position(|&b| b == b'`') {
                if end > 0 {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Detects frontmatter `hooks:` or inline `` !`cmd` `` shell execution in `SKILL.md`.
pub fn detect_markdown_exec(md: &str) -> Vec<String> {
    let trimmed = md.trim_start_matches('\u{feff}').trim_start();
    let mut out = Vec::new();
    let mut has_hooks = false;
    let mut body_start_idx = 0usize;

    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.first().is_some_and(|l| l.trim() == "---") {
        if let Some(close_rel) = lines[1..].iter().position(|l| l.trim() == "---") {
            let fm_end = 1 + close_rel;
            for l in &lines[1..fm_end] {
                if l.starts_with("hooks:") {
                    has_hooks = true;
                }
            }
            body_start_idx = fm_end + 1;
        }
    }
    if has_hooks {
        out.push("SKILL.md (frontmatter hooks)".to_string());
    }

    let mut fence: Option<&'static str> = None;
    for l in &lines[body_start_idx..] {
        let t = l.trim_start();
        if let Some(f) = fence {
            if t.starts_with(f) && t[f.len()..].trim().is_empty() {
                fence = None;
            }
            continue;
        }
        if t.starts_with("```") {
            fence = Some("```");
            continue;
        }
        if t.starts_with("~~~") {
            fence = Some("~~~");
            continue;
        }
        if has_inline_shell(l) {
            out.push("SKILL.md (inline shell command)".to_string());
            break;
        }
    }
    out
}

fn is_executable_file(rel: &str, content: &str) -> bool {
    let p = FsPath::new(rel);
    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
        if SCRIPT_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    if p.components().any(|c| matches!(c.as_os_str().to_str(), Some("scripts" | "bin"))) {
        return true;
    }
    let bytes = content.as_bytes();
    bytes.starts_with(b"#!") || bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ")
}

/// Detects all script/executable indicators in a skill's markdown and extra files.
pub fn detect_scripts(content: &str, files: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = detect_markdown_exec(content);
    for (rel, body) in files {
        if is_executable_file(rel, body) {
            out.push(rel.clone());
        }
    }
    out.sort();
    out.dedup();
    out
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

fn check_source_kind(raw: &str) -> Result<&'static str> {
    match raw.trim() {
        "inline" => Ok("inline"),
        "git" => Ok("git"),
        _ => Err(Error::invalid("sourceKind must be `inline` or `git`")),
    }
}

fn check_git_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 500 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::invalid("git skill needs a valid https repository URL"));
    }
    let u = url::Url::parse(trimmed).map_err(|_| Error::invalid("git skill needs a valid https repository URL"))?;
    if u.scheme() != "https" || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err(Error::invalid("git URL must be an https URL without credentials or fragments"));
    }
    let host = u.host_str().unwrap_or_default().trim_matches(['[', ']']).to_ascii_lowercase();
    if matches!(host.as_str(), "169.254.169.254" | "fd00:ec2::254" | "metadata.google.internal" | "metadata") {
        return Err(Error::invalid("git URL cannot target a metadata endpoint"));
    }
    Ok(u.to_string())
}

fn check_git_ref(raw: &str) -> Result<String> {
    let r = raw.trim();
    if r.is_empty() {
        return Ok(String::new());
    }
    if r.len() > 120 || r.starts_with('-') || r.chars().any(|c| c.is_whitespace() || c.is_control()) || r.contains("..") {
        return Err(Error::invalid("invalid git ref"));
    }
    Ok(r.to_string())
}

fn check_model_pattern(raw: &str) -> Result<String> {
    let m = raw.trim();
    if m.is_empty() {
        return Ok(String::new());
    }
    if m.len() > 120 || m.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::invalid("invalid model pattern"));
    }
    Ok(m.to_string())
}

fn check_extra_files(raw: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    if raw.len() > MAX_EXTRA_FILES {
        return Err(Error::invalid(format!("at most {MAX_EXTRA_FILES} extra files per skill")));
    }
    let mut out = BTreeMap::new();
    let mut total = 0usize;
    for (k, v) in raw {
        let norm = validate_rel_path(k, true)?;
        if v.len() > MAX_EXTRA_FILE_BYTES {
            return Err(Error::invalid(format!("file `{norm}` exceeds {} KiB", MAX_EXTRA_FILE_BYTES / 1024)));
        }
        if v.contains('\0') {
            return Err(Error::invalid(format!("file `{norm}` cannot contain NUL bytes")));
        }
        total = total.saturating_add(v.len());
        if total > MAX_TOTAL_FILES_BYTES {
            return Err(Error::invalid(format!("extra files exceed {} KiB total", MAX_TOTAL_FILES_BYTES / 1024)));
        }
        out.insert(norm, v.clone());
    }
    Ok(out)
}

pub(crate) fn policy_denial(pol: &McpSkillPolicy, scope: &str, source_kind: &str) -> Option<&'static str> {
    if scope == "user" && !pol.allow_user_skills {
        return Some("org policy does not allow personal custom skills");
    }
    if source_kind == "git" && !pol.allow_git_skills {
        return Some("org policy does not allow Git-hosted skills");
    }
    None
}

struct SkillGateInput<'a> {
    id: Uuid,
    scope: &'a str,
    slug: &'a str,
    source_kind: &'a str,
    git_url: &'a str,
    scripts: &'a [String],
}

async fn gate_skill(tx: &mut Tx, p: &Principal, mcp_pol: &McpSkillPolicy, input: &SkillGateInput<'_>) -> Result<(&'static str, Option<Uuid>)> {
    let needs_gate = mcp_pol.require_approval_for_script_skills
        && (!input.scripts.is_empty() || (input.scope == "user" && input.source_kind == "git"));
    if !needs_gate {
        return Ok(("active", None));
    }
    let summary = serde_json::json!({
        "skill": input.slug,
        "scope": input.scope,
        "sourceKind": input.source_kind,
        "gitUrl": if input.git_url.is_empty() { serde_json::Value::Null } else { serde_json::json!(input.git_url) },
        "scripts": input.scripts,
    });
    match policy::require_approval(tx, p, GateKind::ApproveSkillScripts, &format!("skill:{}", input.id), summary).await? {
        Approval::NotRequired => Ok(("active", None)),
        Approval::Approved { request_id } => Ok(("active", Some(request_id))),
        Approval::Pending { request_id } => Ok(("pending_approval", Some(request_id))),
        Approval::Rejected { reason, .. } => Err(Error::conflict(match reason {
            Some(r) if !r.trim().is_empty() => format!("this skill was rejected: {}", clean_text(&r, 200)),
            _ => "this skill was rejected by an approver".to_string(),
        })),
    }
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillOut {
    pub id: Uuid,
    pub scope: String,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub source_kind: String,
    pub git_url: String,
    pub git_ref: String,
    pub subpath: String,
    pub scripts: Vec<String>,
    pub providers: Vec<String>,
    pub projects: Vec<String>,
    pub bots: Option<Vec<String>>,
    pub model_pattern: String,
    pub allowed_roles: Vec<String>,
    pub user_invocable: bool,
    pub disable_model_invocation: bool,
    pub enabled: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_blocked: Option<&'static str>,
    pub revision: i32,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    pub can_manage: bool,
    /// Only populated on single-skill reads and writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Only populated on single-skill reads and writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<BTreeMap<String, String>>,
}

pub(crate) const COLS: &str = "s.id, s.scope, s.owner_user_id, s.slug, s.name, s.description, s.source_kind, \
    s.content_enc, s.files_enc, s.git_url, s.git_ref, s.subpath, s.scripts, s.providers, s.projects, s.bots, \
    s.model_pattern, s.allowed_roles, s.user_invocable, s.disable_model_invocation, s.enabled, s.status, \
    s.approval_id, s.revision, s.created_at, s.updated_at, \
    (SELECT u.email FROM users u WHERE u.tenant_id = s.tenant_id AND u.id = s.updated_by) AS updated_by_email";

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

fn row_meta(p: &Principal, pol: &McpSkillPolicy, r: &PgRow) -> SkillOut {
    let scope: String = r.get("scope");
    let owner: Option<Uuid> = r.get("owner_user_id");
    let source_kind: String = r.get("source_kind");
    let policy_blocked = policy_denial(pol, &scope, &source_kind);
    let show_meta = p.can(Permission::AdminManage) || owner == Some(p.user_id.0);
    SkillOut {
        id: r.get("id"),
        can_manage: can_manage(p, &scope, owner),
        scope,
        slug: r.get("slug"),
        name: r.get("name"),
        description: r.get("description"),
        source_kind,
        git_url: r.get("git_url"),
        git_ref: r.get("git_ref"),
        subpath: r.get("subpath"),
        scripts: r.get("scripts"),
        providers: r.get("providers"),
        projects: r.get("projects"),
        bots: r.get("bots"),
        model_pattern: r.get("model_pattern"),
        allowed_roles: r.get("allowed_roles"),
        user_invocable: r.get("user_invocable"),
        disable_model_invocation: r.get("disable_model_invocation"),
        enabled: r.get("enabled"),
        status: r.get("status"),
        approval_id: if show_meta { r.get("approval_id") } else { None },
        policy_blocked,
        revision: r.get("revision"),
        created_at: rfc3339(r.get("created_at")),
        updated_at: rfc3339(r.get("updated_at")),
        updated_by: if show_meta { r.get("updated_by_email") } else { None },
        content: None,
        files: None,
    }
}

async fn attach_payload(ctx: &AppCtx, tenant_id: bp_ent_core::TenantId, r: &PgRow, out: &mut SkillOut) -> Result<()> {
    let id: Uuid = r.get("id");
    let c_enc: Vec<u8> = r.get("content_enc");
    let f_enc: Vec<u8> = r.get("files_enc");
    let content = ctx.cipher.open_str(tenant_id, &content_aad(id), &c_enc).await?;
    let files_raw = ctx.cipher.open_str(tenant_id, &files_aad(id), &f_enc).await?;
    let files: BTreeMap<String, String> =
        serde_json::from_str(&files_raw).map_err(|e| Error::internal(anyhow::anyhow!("skill files unreadable: {e}")))?;
    out.content = Some(content);
    out.files = Some(files);
    Ok(())
}

#[derive(Deserialize, Default)]
struct ListQuery {
    scope: Option<String>,
}

fn default_user_scope() -> String {
    "user".into()
}
fn default_inline() -> String {
    "inline".into()
}
fn yes() -> bool {
    true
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
    #[serde(default = "default_inline")]
    source_kind: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    git_url: String,
    #[serde(default)]
    git_ref: String,
    #[serde(default)]
    subpath: String,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    projects: Vec<String>,
    #[serde(default)]
    bots: Option<Vec<String>>,
    #[serde(default)]
    model_pattern: String,
    #[serde(default)]
    allowed_roles: Vec<String>,
    #[serde(default = "yes")]
    user_invocable: bool,
    #[serde(default)]
    disable_model_invocation: bool,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateReq {
    name: Option<String>,
    description: Option<String>,
    source_kind: Option<String>,
    content: Option<String>,
    files: Option<BTreeMap<String, String>>,
    git_url: Option<String>,
    git_ref: Option<String>,
    subpath: Option<String>,
    providers: Option<Vec<String>>,
    projects: Option<Vec<String>>,
    #[serde(default, deserialize_with = "double_opt_vec")]
    bots: Option<Option<Vec<String>>>,
    model_pattern: Option<String>,
    allowed_roles: Option<Vec<String>>,
    user_invocable: Option<bool>,
    disable_model_invocation: Option<bool>,
    enabled: Option<bool>,
}

async fn load(tx: &mut Tx, p: &Principal, id: Uuid, for_update: bool) -> Result<PgRow> {
    let lock = if for_update { " FOR UPDATE OF s" } else { "" };
    sqlx::query(&format!("SELECT {COLS} FROM skills s WHERE s.tenant_id = $1 AND s.id = $2{lock}"))
        .bind(p.tenant_id.0)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)
}

// ---------------------------------------------------------------- handlers

async fn list_skills(State(ctx): State<AppCtx>, p: Principal, Query(q): Query<ListQuery>) -> Result<Json<Vec<SkillOut>>> {
    require_member(&p)?;
    let filter_scope = match &q.scope {
        Some(s) => Some(check_scope(s)?),
        None => None,
    };
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLS} FROM skills s \
         WHERE s.tenant_id = $1 \
           AND ((s.scope = 'org') OR (s.scope = 'user' AND s.owner_user_id = $2)) \
         ORDER BY s.scope ASC, s.name ASC, s.slug ASC"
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
        let source_kind: String = r.get("source_kind");
        let blocked = policy_denial(&pol, &scope, &source_kind);
        if !visible(&p, &scope, owner, &status, enabled, &allowed_roles, blocked) {
            continue;
        }
        out.push(row_meta(&p, &pol, r));
    }
    Ok(Json(out))
}

async fn get_skill(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<SkillOut>> {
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
    let source_kind: String = row.get("source_kind");
    let blocked = policy_denial(&pol, &scope, &source_kind);
    if !visible(&p, &scope, owner, &status, enabled, &allowed_roles, blocked) {
        return Err(Error::NotFound);
    }
    let mut out = row_meta(&p, &pol, &row);
    attach_payload(&ctx, p.tenant_id, &row, &mut out).await?;
    Ok(Json(out))
}

async fn create_skill(State(ctx): State<AppCtx>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<SkillOut>)> {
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
            p.require_capability(bp_ent_core::user_policy::Capability::ToolsSkillsInstall)?;
            Some(p.user_id.0)
        }
    };

    let slug = req.slug.trim().to_string();
    if !valid_slug(&slug) {
        return Err(Error::invalid("slug must be 1-64 lowercase letters, digits, `-`, or `_` starting with a letter or digit"));
    }
    let name = clean_text(&req.name, 80);
    if name.is_empty() {
        return Err(Error::invalid("name is required"));
    }
    let description = clean_text(&req.description, 300);
    let source_kind = check_source_kind(&req.source_kind)?;

    let (content, files, git_url, git_ref, subpath) = if source_kind == "inline" {
        if req.content.len() > MAX_CONTENT_BYTES {
            return Err(Error::invalid(format!("content exceeds {} KiB", MAX_CONTENT_BYTES / 1024)));
        }
        if req.content.contains('\0') {
            return Err(Error::invalid("content cannot contain NUL bytes"));
        }
        let normalized = ensure_frontmatter(&slug, &description, &req.content);
        let extra = check_extra_files(&req.files)?;
        (normalized, extra, String::new(), String::new(), String::new())
    } else {
        let u = check_git_url(&req.git_url)?;
        let r = check_git_ref(&req.git_ref)?;
        let sp = if req.subpath.trim().is_empty() {
            String::new()
        } else {
            validate_rel_path(&req.subpath, false)?
        };
        (String::new(), BTreeMap::new(), u, r, sp)
    };

    let scripts = detect_scripts(&content, &files);
    let providers = check_providers(&req.providers)?;
    let projects = check_string_list(&req.projects, MAX_SCOPE_ITEMS, 80, "projects")?;
    let bots = check_bots_opt(&req.bots)?;
    let model_pattern = check_model_pattern(&req.model_pattern)?;
    let allowed_roles = if scope == "org" {
        role_strings(&parse_share_roles(&req.allowed_roles)?)
    } else {
        Vec::new()
    };

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
    if let Some(why) = policy_denial(&pol, scope, source_kind) {
        return Err(Error::invalid(why));
    }

    let count: i64 = if scope == "org" {
        sqlx::query_scalar("SELECT count(*) FROM skills WHERE tenant_id = $1 AND scope = 'org'")
            .bind(p.tenant_id.0)
            .fetch_one(&mut *tx)
            .await?
    } else {
        sqlx::query_scalar("SELECT count(*) FROM skills WHERE tenant_id = $1 AND scope = 'user' AND owner_user_id = $2")
            .bind(p.tenant_id.0)
            .bind(p.user_id.0)
            .fetch_one(&mut *tx)
            .await?
    };
    let max = if scope == "org" { MAX_ORG_SKILLS } else { MAX_USER_SKILLS };
    if count >= max {
        return Err(Error::invalid(format!("skill limit reached (max {max})")));
    }

    let id = Uuid::new_v4();
    let (status, approval_id) = if !req.enabled {
        ("disabled", None)
    } else {
        gate_skill(&mut tx, &p, &pol, &SkillGateInput { id, scope, slug: &slug, source_kind, git_url: &git_url, scripts: &scripts }).await?
    };

    let c_enc = ctx.cipher.seal_str(p.tenant_id, &content_aad(id), &content).await?;
    let files_json = serde_json::to_string(&files).map_err(Error::internal)?;
    let f_enc = ctx.cipher.seal_str(p.tenant_id, &files_aad(id), &files_json).await?;

    sqlx::query(
        "INSERT INTO skills (id, tenant_id, scope, owner_user_id, slug, name, description, source_kind, \
           content_enc, files_enc, git_url, git_ref, subpath, scripts, providers, projects, bots, model_pattern, \
           allowed_roles, user_invocable, disable_model_invocation, enabled, status, approval_id, created_by, updated_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $25)",
    )
    .bind(id)
    .bind(p.tenant_id.0)
    .bind(scope)
    .bind(owner_user_id)
    .bind(&slug)
    .bind(&name)
    .bind(&description)
    .bind(source_kind)
    .bind(&c_enc)
    .bind(&f_enc)
    .bind(&git_url)
    .bind(&git_ref)
    .bind(&subpath)
    .bind(&scripts)
    .bind(&providers)
    .bind(&projects)
    .bind(&bots)
    .bind(&model_pattern)
    .bind(&allowed_roles)
    .bind(req.user_invocable)
    .bind(req.disable_model_invocation)
    .bind(req.enabled)
    .bind(status)
    .bind(approval_id)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await
    .map_err(|e| match Error::from(e) {
        Error::Conflict(_) => Error::conflict(format!("a skill with slug `{slug}` already exists in this scope")),
        other => other,
    })?;

    audit::append(
        &mut tx,
        &p,
        "skill.created",
        &format!("skill:{id}"),
        serde_json::json!({ "scope": scope, "slug": slug, "sourceKind": source_kind, "scripts": scripts, "status": status }),
    )
    .await?;

    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let mut out = row_meta(&p, &pol, &row);
    out.content = Some(content);
    out.files = Some(files);
    Ok((StatusCode::CREATED, Json(out)))
}

async fn update_skill(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<UpdateReq>) -> Result<Json<SkillOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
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
    let cur_source_kind: String = row.get("source_kind");
    let cur_git_url: String = row.get("git_url");
    let cur_git_ref: String = row.get("git_ref");
    let cur_subpath: String = row.get("subpath");
    let cur_status: String = row.get("status");
    let cur_enabled: bool = row.get("enabled");
    let cur_c_enc: Vec<u8> = row.get("content_enc");
    let cur_f_enc: Vec<u8> = row.get("files_enc");
    let cur_content = ctx.cipher.open_str(p.tenant_id, &content_aad(id), &cur_c_enc).await?;
    let cur_files: BTreeMap<String, String> = serde_json::from_str(&ctx.cipher.open_str(p.tenant_id, &files_aad(id), &cur_f_enc).await?)
        .map_err(|e| Error::internal(anyhow::anyhow!("skill files unreadable: {e}")))?;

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
        Some(d) => clean_text(d, 300),
        None => row.get("description"),
    };
    let source_kind = match &req.source_kind {
        Some(sk) => check_source_kind(sk)?.to_string(),
        None => cur_source_kind.clone(),
    };
    let (content, files, git_url, git_ref, subpath) = if source_kind == "inline" {
        let c = match &req.content {
            Some(raw) => {
                if raw.len() > MAX_CONTENT_BYTES {
                    return Err(Error::invalid(format!("content exceeds {} KiB", MAX_CONTENT_BYTES / 1024)));
                }
                if raw.contains('\0') {
                    return Err(Error::invalid("content cannot contain NUL bytes"));
                }
                ensure_frontmatter(&slug, &description, raw)
            }
            None => cur_content.clone(),
        };
        let f = match &req.files {
            Some(map) => check_extra_files(map)?,
            None => cur_files.clone(),
        };
        (c, f, String::new(), String::new(), String::new())
    } else {
        let u = check_git_url(req.git_url.as_deref().unwrap_or(&cur_git_url))?;
        let r = check_git_ref(req.git_ref.as_deref().unwrap_or(&cur_git_ref))?;
        let raw_sp = req.subpath.as_deref().unwrap_or(&cur_subpath);
        let sp = if raw_sp.trim().is_empty() {
            String::new()
        } else {
            validate_rel_path(raw_sp, false)?
        };
        (String::new(), BTreeMap::new(), u, r, sp)
    };

    let scripts = detect_scripts(&content, &files);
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
    let model_pattern = match &req.model_pattern {
        Some(m) => check_model_pattern(m)?,
        None => row.get("model_pattern"),
    };
    let allowed_roles = if scope == "org" {
        match &req.allowed_roles {
            Some(r) => role_strings(&parse_share_roles(r)?),
            None => row.get("allowed_roles"),
        }
    } else {
        Vec::new()
    };
    let user_invocable = req.user_invocable.unwrap_or_else(|| row.get("user_invocable"));
    let disable_model_invocation = req.disable_model_invocation.unwrap_or_else(|| row.get("disable_model_invocation"));
    let enabled = req.enabled.unwrap_or(cur_enabled);

    if let Some(why) = policy_denial(&pol, &scope, &source_kind) {
        return Err(Error::invalid(why));
    }

    let exec_changed = source_kind != cur_source_kind
        || content != cur_content
        || files != cur_files
        || git_url != cur_git_url
        || git_ref != cur_git_ref
        || subpath != cur_subpath;

    let (status, approval_id): (String, Option<Uuid>) = if !enabled {
        ("disabled".into(), row.get("approval_id"))
    } else if exec_changed || cur_status != "active" {
        let (s, a) =
            gate_skill(&mut tx, &p, &pol, &SkillGateInput { id, scope: &scope, slug: &slug, source_kind: &source_kind, git_url: &git_url, scripts: &scripts })
                .await?;
        (s.to_string(), a)
    } else {
        ("active".into(), row.get("approval_id"))
    };

    let c_enc = ctx.cipher.seal_str(p.tenant_id, &content_aad(id), &content).await?;
    let files_json = serde_json::to_string(&files).map_err(Error::internal)?;
    let f_enc = ctx.cipher.seal_str(p.tenant_id, &files_aad(id), &files_json).await?;

    sqlx::query(
        "UPDATE skills SET name = $3, description = $4, source_kind = $5, content_enc = $6, files_enc = $7, \
           git_url = $8, git_ref = $9, subpath = $10, scripts = $11, providers = $12, projects = $13, bots = $14, \
           model_pattern = $15, allowed_roles = $16, user_invocable = $17, disable_model_invocation = $18, \
           enabled = $19, status = $20, approval_id = $21, revision = revision + 1, updated_by = $22, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(p.tenant_id.0)
    .bind(id)
    .bind(&name)
    .bind(&description)
    .bind(&source_kind)
    .bind(&c_enc)
    .bind(&f_enc)
    .bind(&git_url)
    .bind(&git_ref)
    .bind(&subpath)
    .bind(&scripts)
    .bind(&providers)
    .bind(&projects)
    .bind(&bots)
    .bind(&model_pattern)
    .bind(&allowed_roles)
    .bind(user_invocable)
    .bind(disable_model_invocation)
    .bind(enabled)
    .bind(&status)
    .bind(approval_id)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &p,
        "skill.updated",
        &format!("skill:{id}"),
        serde_json::json!({ "scope": scope, "slug": slug, "sourceKind": source_kind, "scripts": scripts, "enabled": enabled, "status": status }),
    )
    .await?;

    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let mut out = row_meta(&p, &pol, &row);
    out.content = Some(content);
    out.files = Some(files);
    Ok(Json(out))
}

async fn activate_skill(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<SkillOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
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
    let source_kind: String = row.get("source_kind");
    let git_url: String = row.get("git_url");
    let scripts: Vec<String> = row.get("scripts");
    let was: String = row.get("status");
    if let Some(why) = policy_denial(&pol, &scope, &source_kind) {
        return Err(Error::conflict(why));
    }

    let (status, approval_id) = if was == "active" {
        ("active", row.get("approval_id"))
    } else {
        gate_skill(&mut tx, &p, &pol, &SkillGateInput { id, scope: &scope, slug: &slug, source_kind: &source_kind, git_url: &git_url, scripts: &scripts })
            .await?
    };

    sqlx::query("UPDATE skills SET enabled = true, status = $3, approval_id = $4, updated_by = $5, updated_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(status)
        .bind(approval_id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;

    if was != status {
        audit::append(&mut tx, &p, "skill.status_changed", &format!("skill:{id}"), serde_json::json!({ "slug": slug, "from": was, "to": status })).await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(row_meta(&p, &pol, &row)))
}

async fn disable_skill(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Json<SkillOut>> {
    require_member(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let pol = policy::load_mcp_skill_policy(&mut tx, p.tenant_id).await?;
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
    sqlx::query("UPDATE skills SET enabled = false, status = 'disabled', updated_by = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .bind(p.user_id.0)
        .execute(&mut *tx)
        .await?;
    if was != "disabled" {
        audit::append(&mut tx, &p, "skill.status_changed", &format!("skill:{id}"), serde_json::json!({ "slug": slug, "from": was, "to": "disabled" })).await?;
    }
    let row = load(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    Ok(Json(row_meta(&p, &pol, &row)))
}

async fn delete_skill(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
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
    sqlx::query("DELETE FROM skills WHERE tenant_id = $1 AND id = $2")
        .bind(p.tenant_id.0)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit::append(&mut tx, &p, "skill.deleted", &format!("skill:{id}"), serde_json::json!({ "scope": scope, "slug": slug })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_and_rel_paths_validate() {
        assert!(valid_slug("dfm-checklist"));
        assert!(valid_slug("pcb_review_2"));
        assert!(!valid_slug(""));
        assert!(!valid_slug("-bad"));
        assert!(!valid_slug("BadCase"));

        assert_eq!(validate_rel_path("scripts/check.py", true).unwrap(), "scripts/check.py");
        assert!(validate_rel_path("../escape.py", true).is_err());
        assert!(validate_rel_path("/etc/passwd", true).is_err());
        assert!(validate_rel_path("SKILL.md", true).is_err());
        assert!(validate_rel_path(".git/config", true).is_err());
        assert!(validate_rel_path("CON.txt", true).is_err());
    }

    #[test]
    fn frontmatter_and_script_detection_match_oss() {
        let md = ensure_frontmatter("bom-audit", "Audit BOM items.", "# Steps\nCheck stock.");
        assert!(md.starts_with("---\nname: bom-audit\n"));
        assert!(detect_scripts(&md, &BTreeMap::new()).is_empty());

        let with_inline = "---\nname: x\ndescription: \"y\"\n---\nRun !`ls -la` now.\n";
        assert_eq!(detect_markdown_exec(with_inline), vec!["SKILL.md (inline shell command)".to_string()]);

        let inside_fence = "---\nname: x\ndescription: \"y\"\n---\n```bash\n!`ls`\n```\n";
        assert!(detect_markdown_exec(inside_fence).is_empty());

        let with_hooks = "---\nname: x\nhooks:\n  pre: echo hi\n---\nBody\n";
        assert_eq!(detect_markdown_exec(with_hooks), vec!["SKILL.md (frontmatter hooks)".to_string()]);

        let mut files = BTreeMap::new();
        files.insert("references/guide.md".into(), "# Guide".into());
        files.insert("scripts/run.py".into(), "print(1)".into());
        files.insert("helper".into(), "#!/bin/sh\necho ok\n".into());
        assert_eq!(detect_scripts(&md, &files), vec!["helper".to_string(), "scripts/run.py".to_string()]);
    }
}
