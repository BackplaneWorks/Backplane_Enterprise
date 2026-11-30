//! Self-serve signup and social sign-in (Google, GitHub).
//!
//! - `GET  /v1/signup/config`             which providers are enabled
//! - `GET  /v1/signup/slug-check?slug=`   is a team slug valid and free
//! - `GET|POST /v1/signup/start`          begin: redirect to the provider
//! - `GET  /v1/signup/callback/{provider}` finish: verify, provision, sign in
//!
//! One flow serves three intents: `signup` (create a personal Cloud Home
//! workspace or a team Enterprise org, the person becoming its `org_admin`),
//! `login` (a returning social user) and an invitation acceptance (`invite`).
//! Like org SSO, the desktop app can run any of them in the system browser
//! and get a one-time code on its loopback listener, which it trades with its
//! PKCE verifier at `/v1/auth/desktop/token`.
//!
//! Security: the state value is single use, expires in 10 minutes, and must
//! come back to the browser that started the flow (a `__Host-` cookie holds
//! the same value). Only provider-verified e-mail addresses are accepted.
//! Every entry point is rate limited per client IP. Tokens, codes and
//! addresses are never logged.

use crate::social::{SocialIdentity, SocialProvider};
use crate::state::{client_ip, ApiState};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use bp_ent_core::crypto::{ct_eq, random_token, sha256};
use bp_ent_core::rbac::Scopes;
use bp_ent_core::{audit, auth, AppCtx, AuthKind, Error, Result, TenantId, Tx, UserId};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::net::SocketAddr;
use uuid::Uuid;

const FLOW_TTL_SECS: i64 = 600;
const DESKTOP_CODE_TTL_SECS: i64 = 120;
/// Workspaces one social account may own (anti-abuse; an operator can
/// create more by hand).
pub const MAX_OWNED_WORKSPACES: i64 = 5;
/// The one isolation scope of in-flight sign-ups (no real tenant has the nil id).
const SIGNUP_SCOPE: TenantId = TenantId(Uuid::nil());

pub fn router() -> Router<ApiState> {
    Router::new()
        .route("/v1/signup/config", get(config))
        .route("/v1/signup/slug-check", get(slug_check))
        .route("/v1/signup/start", get(start_get).post(start_post))
        .route("/v1/signup/callback/{provider}", get(callback))
}

fn cookie_name(ctx: &AppCtx) -> &'static str {
    if ctx.config.cookie_secure {
        "__Host-bpe_signup"
    } else {
        "bpe_signup"
    }
}

fn rate_limit(st: &ApiState, headers: &HeaderMap, peer: SocketAddr) -> Result<()> {
    let ip = client_ip(headers, Some(peer), st.cfg.trusted_proxy_hops).map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into());
    if st.limiter.allow(&format!("signup|{ip}")) {
        Ok(())
    } else {
        Err(Error::TooManyRequests)
    }
}

pub fn redirect_uri(ctx: &AppCtx, provider: &str) -> String {
    format!("{}/v1/signup/callback/{provider}", ctx.config.api_base_url)
}

// ------------------------------------------------------------------ slugs

/// Why a team slug cannot be used, if it cannot.
pub fn slug_problem(slug: &str) -> Option<&'static str> {
    let ok_shape = (2..=63).contains(&slug.len())
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && !slug.contains("--");
    if !ok_shape {
        return Some("invalid");
    }
    if bp_ent_core::db::is_reserved_slug(slug) {
        return Some("reserved");
    }
    None
}

/// A slug for a personal workspace: the address's local part, cleaned, plus
/// a random suffix so it never collides or reveals the whole address.
pub fn personal_slug(email: &str) -> String {
    let local = email.split('@').next().unwrap_or_default();
    let mut base: String = local
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(40);
    let base = base.trim_end_matches('-');
    let base = if base.len() < 2 { "home" } else { base };
    let suffix: String = random_token(16).chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).take(6).collect();
    format!("{base}-{suffix}")
}

#[derive(Deserialize)]
struct SlugQuery {
    slug: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SlugOut {
    slug: String,
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

async fn slug_check(State(st): State<ApiState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<SlugQuery>) -> Result<Json<SlugOut>> {
    rate_limit(&st, &headers, peer)?;
    let slug = q.slug.trim().to_ascii_lowercase();
    if slug.len() > 63 {
        return Err(Error::invalid("slug is too long"));
    }
    let reason = match slug_problem(&slug) {
        Some(r) => Some(r),
        None if st.ctx.db.tenant_by_slug(&slug).await?.is_some() => Some("taken"),
        None => None,
    };
    Ok(Json(SlugOut { slug, available: reason.is_none(), reason }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigOut {
    enabled: bool,
    providers: Vec<&'static str>,
}

async fn config(State(st): State<ApiState>) -> Json<ConfigOut> {
    Json(ConfigOut { enabled: !st.social.is_empty(), providers: st.social.ids() })
}

// ------------------------------------------------------------------ start

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartReq {
    pub provider: String,
    /// `signup` (default) or `login`.
    #[serde(default)]
    pub intent: Option<String>,
    /// `personal` (Cloud Home, default) or `team` (Enterprise).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub org_name: Option<String>,
    #[serde(default)]
    pub org_slug: Option<String>,
    /// Invitation token from the accept link.
    #[serde(default)]
    pub invite: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
    #[serde(default)]
    pub desktop_redirect: Option<String>,
    #[serde(default)]
    pub desktop_challenge: Option<String>,
}

/// What the person asked for; kept server-side for the length of the flow.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum Intent {
    Login {
        #[serde(default)]
        org_slug: Option<String>,
        return_to: String,
        desktop: Option<(String, String)>,
    },
    SignupPersonal {
        desktop: Option<(String, String)>,
    },
    SignupTeam {
        org_name: String,
        org_slug: String,
        desktop: Option<(String, String)>,
    },
    Invite {
        tenant: Uuid,
        /// SHA-256 of the invitation token (never the token itself).
        token_hash: Vec<u8>,
        desktop: Option<(String, String)>,
    },
}

impl Intent {
    fn desktop(&self) -> Option<&(String, String)> {
        match self {
            Intent::Login { desktop, .. } | Intent::SignupPersonal { desktop } | Intent::SignupTeam { desktop, .. } | Intent::Invite { desktop, .. } => desktop.as_ref(),
        }
    }

    /// Where a failed flow sends the browser.
    fn fail_page(&self) -> &'static str {
        match self {
            Intent::Login { .. } => "/login",
            Intent::Invite { .. } => "/invite",
            _ => "/signup",
        }
    }
}

fn check_desktop(req: &StartReq) -> Result<Option<(String, String)>> {
    match (&req.desktop_redirect, &req.desktop_challenge) {
        (Some(r), Some(c)) => {
            if c.len() != 43 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
                return Err(Error::invalid("desktopChallenge must be a base64url SHA-256"));
            }
            Ok(Some((crate::routes::sso::check_desktop_redirect(r)?, c.clone())))
        }
        (None, None) => Ok(None),
        _ => Err(Error::invalid("desktopRedirect and desktopChallenge go together")),
    }
}

/// Split `<tenant-uuid-simple>.<secret>` (state values, invitation tokens).
pub fn split_token(raw: &str) -> Option<(TenantId, &str)> {
    let (t, secret) = raw.split_once('.')?;
    if secret.len() < 32 || secret.len() > 128 {
        return None;
    }
    Some((TenantId(Uuid::try_parse(t).ok()?), secret))
}

pub async fn intent_from(st: &ApiState, req: &StartReq) -> Result<Intent> {
    let desktop = check_desktop(req)?;
    if let Some(token) = req.invite.as_deref() {
        let (tenant, _) = split_token(token).ok_or_else(|| Error::invalid("invalid invitation link"))?;
        let token_hash = sha256(token.as_bytes()).to_vec();
        // Fail early on a dead link (the callback checks again, under lock).
        let mut tx = st.ctx.db.tenant_tx(tenant).await?;
        let open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM invitations WHERE tenant_id = $1 AND token_hash = $2 \
             AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()) \
             AND EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND status = 'active')",
        )
        .bind(tenant.0)
        .bind(&token_hash)
        .fetch_one(&mut *tx)
        .await?;
        let sso = has_org_sso(&mut tx, tenant).await?;
        tx.commit().await?;
        if !open {
            return Err(Error::conflict("this invitation has expired, was revoked or was already used"));
        }
        if sso {
            return Err(Error::conflict(SSO_REQUIRED));
        }
        return Ok(Intent::Invite { tenant: tenant.0, token_hash, desktop });
    }
    match req.intent.as_deref().unwrap_or("signup") {
        "login" => Ok(Intent::Login {
            org_slug: req.org_slug.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s.len() <= 63),
            return_to: crate::routes::sso::safe_return_path(req.return_to.as_deref()),
            desktop,
        }),
        "signup" => match req.kind.as_deref().unwrap_or("personal") {
            "personal" => Ok(Intent::SignupPersonal { desktop }),
            "team" => {
                let name = req.org_name.as_deref().unwrap_or("").trim();
                if name.is_empty() || name.chars().count() > 200 || name.chars().any(|c| c.is_control()) {
                    return Err(Error::invalid("organisation name must be 1-200 characters"));
                }
                let slug = req.org_slug.as_deref().unwrap_or("").trim().to_ascii_lowercase();
                if let Some(why) = slug_problem(&slug) {
                    return Err(Error::invalid(if why == "reserved" {
                        "this organisation slug is reserved"
                    } else {
                        "slug must be 2-63 lowercase letters, digits or single dashes"
                    }));
                }
                if st.ctx.db.tenant_by_slug(&slug).await?.is_some() {
                    return Err(Error::conflict("organisation slug is taken"));
                }
                Ok(Intent::SignupTeam { org_name: name.to_string(), org_slug: slug, desktop })
            }
            _ => Err(Error::invalid("kind must be personal or team")),
        },
        _ => Err(Error::invalid("intent must be signup or login")),
    }
}

async fn start_inner(st: &ApiState, req: StartReq) -> Result<(String, HeaderValue)> {
    let ctx = &st.ctx;
    let provider: std::sync::Arc<dyn SocialProvider> = st.social.get(&req.provider).ok_or(Error::NotFound)?;
    let intent = intent_from(st, &req).await?;

    let state = random_token(32);
    let nonce = random_token(24);
    let verifier = random_token(48);
    let url = provider.authorize_url(&redirect_uri(ctx, provider.id()), &state, &nonce, &verifier).await?;

    let mut tx = ctx.db.tenant_tx(SIGNUP_SCOPE).await?;
    // Abandoned flows go as new ones start.
    sqlx::query("DELETE FROM signup_states WHERE expires_at < now()").execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO signup_states (tenant_id, state_hash, provider, pkce_verifier, nonce, intent, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))",
    )
    .bind(SIGNUP_SCOPE.0)
    .bind(sha256(state.as_bytes()).as_slice())
    .bind(provider.id())
    .bind(&verifier)
    .bind(&nonce)
    .bind(serde_json::to_value(&intent).map_err(Error::internal)?)
    .bind(FLOW_TTL_SECS as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((url, crate::routes::sso::set_cookie(ctx, cookie_name(ctx), &state, FLOW_TTL_SECS)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StartResp {
    authorize_url: String,
}

async fn start_post(State(st): State<ApiState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<StartReq>) -> Result<Response> {
    rate_limit(&st, &headers, peer)?;
    let (url, cookie) = start_inner(&st, req).await?;
    Ok(([(header::SET_COOKIE, cookie)], Json(StartResp { authorize_url: url })).into_response())
}

/// Plain navigation (the desktop app opens this URL in the system browser).
async fn start_get(State(st): State<ApiState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(req): Query<StartReq>) -> Result<Response> {
    rate_limit(&st, &headers, peer)?;
    let (url, cookie) = start_inner(&st, req).await?;
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(&url)).into_response())
}

// --------------------------------------------------------------- callback

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

struct Pending {
    provider: String,
    verifier: String,
    nonce: String,
    intent: Intent,
}

/// Consume the flow named by `state` (single use), in the browser that began it.
async fn take_pending(ctx: &AppCtx, headers: &HeaderMap, state: &str) -> Result<Pending> {
    if state.len() < 32 || state.len() > 128 {
        return Err(Error::Unauthorized);
    }
    let cookie = bp_ent_core::http::cookie(headers, cookie_name(ctx)).ok_or(Error::Unauthorized)?;
    if !ct_eq(cookie.as_bytes(), state.as_bytes()) {
        return Err(Error::Unauthorized);
    }
    let mut tx = ctx.db.tenant_tx(SIGNUP_SCOPE).await?;
    let row = sqlx::query(
        "DELETE FROM signup_states WHERE tenant_id = $1 AND state_hash = $2 AND expires_at > now() \
         RETURNING provider, pkce_verifier, nonce, intent",
    )
    .bind(SIGNUP_SCOPE.0)
    .bind(sha256(state.as_bytes()).as_slice())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::Unauthorized)?;
    tx.commit().await?;
    Ok(Pending {
        provider: row.get("provider"),
        verifier: row.get("pkce_verifier"),
        nonce: row.get("nonce"),
        intent: serde_json::from_value(row.get("intent")).map_err(|_| Error::Unauthorized)?,
    })
}

fn fail(ctx: &AppCtx, page: &str, e: &Error) -> Response {
    let code = match e {
        Error::Forbidden => "not_allowed",
        Error::TooManyRequests => "rate_limited",
        Error::Upstream(_) => "idp_unavailable",
        Error::NotFound => "no_account",
        Error::Conflict(m) if m.contains("own SSO") => "sso_required",
        Error::Conflict(m) if m.contains("slug") => "slug_taken",
        Error::Conflict(m) if m.contains("workspaces") => "too_many_workspaces",
        Error::Conflict(m) if m.contains("invitation") => "invite_invalid",
        _ => "failed",
    };
    if let Error::Internal(c) | Error::Upstream(c) = e {
        tracing::warn!(cause = format!("{c:#}"), "signup failed");
    }
    let clear = crate::routes::sso::set_cookie(ctx, cookie_name(ctx), "", 0);
    ([(header::SET_COOKIE, clear)], Redirect::to(&format!("{}{page}?error={code}", ctx.config.public_origin))).into_response()
}

async fn callback(
    State(st): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let ctx = &st.ctx;
    let mut page = "/signup";
    let run = async {
        rate_limit(&st, &headers, peer)?;
        let state = q.state.as_deref().ok_or(Error::Unauthorized)?;
        // Consume the state first, also when the provider reports an error.
        let pending = take_pending(ctx, &headers, state).await?;
        page = pending.intent.fail_page();
        if q.error.is_some() || pending.provider != provider_id {
            return Err(Error::Forbidden);
        }
        let provider = st.social.get(&pending.provider).ok_or(Error::NotFound)?;
        let code = q.code.as_deref().filter(|c| !c.is_empty() && c.len() <= 2048).ok_or(Error::Unauthorized)?;
        let who = provider.exchange(&redirect_uri(ctx, provider.id()), code, &pending.verifier, &pending.nonce).await?;
        complete(&st, &pending.intent, &who).await
    };
    match run.await {
        Ok(resp) => resp,
        Err(e) => fail(ctx, page, &e),
    }
}

// --------------------------------------------------------------- complete

/// Run the intent for a verified identity, then sign the person in.
pub async fn complete(st: &ApiState, intent: &Intent, who: &SocialIdentity) -> Result<Response> {
    let ctx = &st.ctx;
    let (tenant, user, mut tx, landing, action) = match intent {
        Intent::Login { org_slug, return_to, .. } => {
            let (tenant, user) = find_login(ctx, who, org_slug.as_deref()).await?;
            let tx = ctx.db.tenant_tx(tenant).await?;
            (tenant, user, tx, return_to.clone(), "auth.social_login")
        }
        Intent::SignupPersonal { .. } | Intent::SignupTeam { .. } => {
            ensure_workspace_quota(ctx, who).await?;
            let (name, slug, edition) = match intent {
                Intent::SignupTeam { org_name, org_slug, .. } => (org_name.clone(), org_slug.clone(), "enterprise"),
                _ => {
                    let base: String = format!("{}'s workspace", who.name).chars().take(200).collect();
                    (base, personal_slug(&who.email), "cloud_home")
                }
            };
            let (tenant, mut tx) = bp_ent_core::db::create_tenant(&ctx.db, &name, &slug).await?;
            sqlx::query("UPDATE tenants SET edition = $2 WHERE id = $1").bind(tenant.0).bind(edition).execute(&mut *tx).await?;
            let user = UserId::new();
            sqlx::query("INSERT INTO users (id, tenant_id, email, name, role, status, last_login_at) VALUES ($1, $2, $3, $4, 'org_admin', 'active', now())")
                .bind(user.0)
                .bind(tenant.0)
                .bind(&who.email)
                .bind(&who.name)
                .execute(&mut *tx)
                .await?;
            link_identity(&mut tx, tenant, user, who).await?;
            audit::append_system(&mut tx, tenant, "signup", "tenant.signed_up", &format!("user:{user}"), serde_json::json!({ "provider": who.provider, "edition": edition, "slug": slug })).await?;
            // New workspaces land on billing to pick a plan.
            (tenant, user, tx, "/admin/billing?welcome=1".to_string(), "auth.signup")
        }
        Intent::Invite { tenant, token_hash, .. } => {
            let tenant = TenantId(*tenant);
            let mut tx = ctx.db.tenant_tx(tenant).await?;
            let user = accept_invitation(&mut tx, tenant, token_hash, who).await?;
            (tenant, user, tx, "/".to_string(), "auth.invite_login")
        }
    };

    if let Some((redirect, challenge)) = intent.desktop() {
        let code = format!("{}.{}", tenant.0.simple(), random_token(32));
        sqlx::query("INSERT INTO desktop_codes (tenant_id, code_hash, user_id, challenge, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))")
            .bind(tenant.0)
            .bind(sha256(code.as_bytes()).as_slice())
            .bind(user.0)
            .bind(challenge)
            .bind(DESKTOP_CODE_TTL_SECS as f64)
            .execute(&mut *tx)
            .await?;
        audit::append_system(&mut tx, tenant, "signup", "auth.desktop_code_issued", &format!("user:{user}"), serde_json::json!({ "provider": who.provider })).await?;
        tx.commit().await?;
        let mut u = url::Url::parse(redirect).map_err(Error::internal)?;
        u.query_pairs_mut().append_pair("code", &code);
        let clear = crate::routes::sso::set_cookie(ctx, cookie_name(ctx), "", 0);
        return Ok(([(header::SET_COOKIE, clear)], Redirect::to(u.as_str())).into_response());
    }

    let (token_id, token) = auth::issue_token(&mut tx, tenant, user, AuthKind::Session, "browser session", &Scopes::All, ctx.config.session_ttl).await?;
    audit::append_system(&mut tx, tenant, "signup", action, &format!("user:{user}"), serde_json::json!({ "provider": who.provider, "session": token_id })).await?;
    tx.commit().await?;
    let session = crate::routes::sso::set_cookie(ctx, ctx.config.session_cookie_name(), token.expose(), ctx.config.session_ttl.as_secs() as i64);
    let clear = crate::routes::sso::set_cookie(ctx, cookie_name(ctx), "", 0);
    let mut resp = Redirect::to(&format!("{}{}", ctx.config.public_origin, landing)).into_response();
    resp.headers_mut().append(header::SET_COOKIE, session);
    resp.headers_mut().append(header::SET_COOKIE, clear);
    Ok(resp)
}

/// Whether the workspace signs in through its own identity provider. Such
/// an org controls who may enter (and de-provisions people there), so a
/// Google / GitHub account must never become a second way in.
pub async fn has_org_sso(tx: &mut Tx, tenant: TenantId) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND enabled)")
        .bind(tenant.0)
        .fetch_one(&mut **tx)
        .await?)
}

const SSO_REQUIRED: &str = "this organisation signs in with its own SSO";

async fn link_identity(tx: &mut Tx, tenant: TenantId, user: UserId, who: &SocialIdentity) -> Result<()> {
    sqlx::query("INSERT INTO social_identities (provider, subject, tenant_id, user_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
        .bind(who.provider)
        .bind(&who.subject)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Workspaces (tenant, user) this social account is linked to.
async fn memberships(ctx: &AppCtx, who: &SocialIdentity) -> Result<Vec<(TenantId, UserId)>> {
    // Global lookup by verified (provider, subject); RLS allows reads, like
    // the slug directory. Any tenant transaction will do.
    let mut tx = ctx.db.tenant_tx(SIGNUP_SCOPE).await?;
    let rows = sqlx::query("SELECT tenant_id, user_id FROM social_identities WHERE provider = $1 AND subject = $2 ORDER BY created_at LIMIT 100")
        .bind(who.provider)
        .bind(&who.subject)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows.iter().map(|r| (TenantId(r.get("tenant_id")), UserId(r.get("user_id")))).collect())
}

async fn ensure_workspace_quota(ctx: &AppCtx, who: &SocialIdentity) -> Result<()> {
    let mut owned = 0;
    for (tenant, user) in memberships(ctx, who).await? {
        let mut tx = ctx.db.tenant_tx(tenant).await?;
        let admin: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND role = 'org_admin')")
            .bind(tenant.0)
            .bind(user.0)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        owned += i64::from(admin);
    }
    if owned >= MAX_OWNED_WORKSPACES {
        return Err(Error::conflict("this account already owns the maximum number of workspaces"));
    }
    Ok(())
}

/// The workspace to sign a returning social user into: the one named, else
/// the one they used most recently. Only active members.
async fn find_login(ctx: &AppCtx, who: &SocialIdentity, org_slug: Option<&str>) -> Result<(TenantId, UserId)> {
    let wanted = match org_slug {
        Some(s) => Some(ctx.db.tenant_by_slug(s).await?.ok_or(Error::NotFound)?),
        None => None,
    };
    let mut best: Option<(Option<time::OffsetDateTime>, TenantId, UserId)> = None;
    let mut sso_only = false;
    for (tenant, user) in memberships(ctx, who).await? {
        if wanted.is_some_and(|w| w != tenant) {
            continue;
        }
        let mut tx = ctx.db.tenant_tx(tenant).await?;
        // An org that added SSO after this link was made: SSO only from now on.
        if has_org_sso(&mut tx, tenant).await? {
            tx.commit().await?;
            sso_only = true;
            continue;
        }
        // Only an active workspace (not suspended, not closed).
        let row = sqlx::query(
            "SELECT u.status, u.last_login_at FROM users u JOIN tenants t ON t.id = u.tenant_id \
             WHERE u.tenant_id = $1 AND u.id = $2 AND t.status = 'active'",
        )
            .bind(tenant.0)
            .bind(user.0)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        let Some(row) = row else { continue };
        if row.get::<String, _>("status") != "active" {
            continue;
        }
        let last: Option<time::OffsetDateTime> = row.get("last_login_at");
        if best.as_ref().is_none_or(|(b, _, _)| last > *b) {
            best = Some((last, tenant, user));
        }
    }
    let (_, tenant, user) = match best {
        Some(b) => b,
        None if sso_only => return Err(Error::conflict(SSO_REQUIRED)),
        None => return Err(Error::NotFound),
    };
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    sqlx::query("UPDATE users SET last_login_at = now() WHERE tenant_id = $1 AND id = $2").bind(tenant.0).bind(user.0).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((tenant, user))
}

/// Accept an open invitation for exactly the invited, verified address:
/// activate (or create) the member with the invited role, mark the
/// invitation used, link the social account. Single use under row lock.
pub async fn accept_invitation(tx: &mut Tx, tenant: TenantId, token_hash: &[u8], who: &SocialIdentity) -> Result<UserId> {
    // A closed or suspended workspace takes no one in. FOR SHARE: a
    // concurrent close (UPDATE tenants) waits for us, or we see its result.
    let active: Option<bool> = sqlx::query_scalar("SELECT status = 'active' FROM tenants WHERE id = $1 FOR SHARE")
        .bind(tenant.0)
        .fetch_optional(&mut **tx)
        .await?;
    if active != Some(true) {
        return Err(Error::conflict("this invitation has expired, was revoked or was already used"));
    }
    let inv = sqlx::query(
        "SELECT id, email, role FROM invitations WHERE tenant_id = $1 AND token_hash = $2 \
         AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now() FOR UPDATE",
    )
    .bind(tenant.0)
    .bind(token_hash)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| Error::conflict("this invitation has expired, was revoked or was already used"))?;
    let inv_id: Uuid = inv.get("id");
    if has_org_sso(tx, tenant).await? {
        return Err(Error::conflict(SSO_REQUIRED));
    }
    let email: String = inv.get("email");
    if !ct_eq(email.as_bytes(), who.email.as_bytes()) {
        // The link was forwarded, or the person signed in with another account.
        audit::append_system(tx, tenant, "signup", "invitation.email_mismatch", &format!("invitation:{inv_id}"), serde_json::json!({ "provider": who.provider })).await?;
        return Err(Error::Forbidden);
    }
    let role: String = inv.get("role");
    let existing = sqlx::query("SELECT id, status FROM users WHERE tenant_id = $1 AND email = $2 FOR UPDATE")
        .bind(tenant.0)
        .bind(&email)
        .fetch_optional(&mut **tx)
        .await?;
    let user = match existing {
        Some(r) => {
            if r.get::<String, _>("status") == "suspended" {
                return Err(Error::Forbidden);
            }
            let id = UserId(r.get("id"));
            // An invited (not yet active) member takes the invited role;
            // an existing active member keeps theirs.
            sqlx::query(
                "UPDATE users SET role = CASE WHEN status = 'invited' THEN $3 ELSE role END, status = 'active', last_login_at = now(), \
                   name = CASE WHEN name = '' THEN $4 ELSE name END WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant.0)
            .bind(id.0)
            .bind(&role)
            .bind(&who.name)
            .execute(&mut **tx)
            .await?;
            id
        }
        None => {
            let id = UserId::new();
            sqlx::query("INSERT INTO users (id, tenant_id, email, name, role, status, last_login_at) VALUES ($1, $2, $3, $4, $5, 'active', now())")
                .bind(id.0)
                .bind(tenant.0)
                .bind(&email)
                .bind(&who.name)
                .bind(&role)
                .execute(&mut **tx)
                .await?;
            id
        }
    };
    sqlx::query("UPDATE invitations SET accepted_at = now(), accepted_by = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(inv_id)
        .bind(user.0)
        .execute(&mut **tx)
        .await?;
    link_identity(tx, tenant, user, who).await?;
    audit::append_system(tx, tenant, "signup", "invitation.accepted", &format!("invitation:{inv_id}"), serde_json::json!({ "user": user, "role": role, "provider": who.provider })).await?;
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slug_problem("acme"), None);
        assert_eq!(slug_problem("acme-hw2"), None);
        for bad in ["a", "-acme", "acme-", "ac--me", "Acme", "ac me", "ac_me", &"a".repeat(64)] {
            assert_eq!(slug_problem(bad), Some("invalid"), "{bad}");
        }
        assert_eq!(slug_problem("admin"), Some("reserved"));
        assert_eq!(slug_problem("signup"), Some("reserved"));
    }

    #[test]
    fn personal_slugs_are_valid_and_unpredictable() {
        for email in ["ada.lovelace+x@example.com", "x@example.com", "!!!@example.com", "UPPER@example.com"] {
            let s = personal_slug(email);
            assert_eq!(slug_problem(&s), None, "{s}");
            assert_ne!(s, personal_slug(email));
        }
        assert!(personal_slug("ada.lovelace@example.com").starts_with("ada-lovelace-"));
    }

    #[test]
    fn tokens_split() {
        let t = Uuid::new_v4();
        let good = format!("{}.{}", t.simple(), "x".repeat(43));
        assert_eq!(split_token(&good).map(|(a, _)| a.0), Some(t));
        assert!(split_token("nope").is_none());
        assert!(split_token(&format!("{}.short", t.simple())).is_none());
    }
}
