//! Team e-mail invitations.
//!
//! - `POST   /v1/admin/invitations`       invite an address with a role (mails a link)
//! - `GET    /v1/admin/invitations`       open and recent invitations
//! - `DELETE /v1/admin/invitations/{id}`  revoke
//! - `GET    /v1/invites/preview?token=`  public: what the link is for (no secrets)
//!
//! The link is `<portal>/invite?token=<tenant>.<secret>`; only a SHA-256 of
//! the token is stored. Accepting runs through `/v1/signup/start` with
//! `invite=<token>` (Google / GitHub; the verified address must be the
//! invited one) and is single use. Members invited here can also simply sign
//! in through their org's SSO with the invited address.

use crate::mailer::Mail;
use crate::routes::signup::split_token;
use crate::state::{client_ip, rfc3339, ApiState};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get};
use axum::{Json, Router};
use bp_ent_core::crypto::{random_token, sha256};
use bp_ent_core::{audit, Error, Permission, Principal, Result, Role, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::net::SocketAddr;
use uuid::Uuid;

pub const INVITE_TTL_DAYS: i64 = 7;

/// Authenticated admin routes (mount behind `with_auth`).
pub fn admin_router() -> Router<ApiState> {
    Router::new()
        .route("/v1/admin/invitations", get(list).post(create))
        .route("/v1/admin/invitations/{id}", delete(revoke))
}

/// Public routes.
pub fn public_router() -> Router<ApiState> {
    Router::new().route("/v1/invites/preview", get(preview))
}

fn admin(p: &Principal) -> Result<()> {
    p.require(Permission::AdminManage)?;
    p.require_interactive()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    email: String,
    role: Role,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InvitationOut {
    id: Uuid,
    email: String,
    role: String,
    status: &'static str,
    expires_at: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedOut {
    #[serde(flatten)]
    invitation: InvitationOut,
    /// The pre-provisioned (`invited`) member.
    user_id: Uuid,
    /// The link, for the admin to share by hand if mail is not set up.
    accept_url: String,
    email_sent: bool,
}

fn status_of(r: &sqlx::postgres::PgRow) -> &'static str {
    if r.get::<Option<time::OffsetDateTime>, _>("accepted_at").is_some() {
        "accepted"
    } else if r.get::<Option<time::OffsetDateTime>, _>("revoked_at").is_some() {
        "revoked"
    } else if r.get::<time::OffsetDateTime, _>("expires_at") <= time::OffsetDateTime::now_utc() {
        "expired"
    } else {
        "pending"
    }
}

fn out(r: &sqlx::postgres::PgRow) -> InvitationOut {
    InvitationOut {
        id: r.get("id"),
        email: r.get("email"),
        role: r.get("role"),
        status: status_of(r),
        expires_at: rfc3339(r.get("expires_at")),
        created_at: rfc3339(r.get("created_at")),
    }
}

const COLS: &str = "id, email, role, expires_at, accepted_at, revoked_at, created_at";

fn invite_mail(org: &str, inviter: &str, role: &str, url: &str, to: &str, sso: bool) -> Mail {
    let how = if sso {
        format!("Sign in with {org}'s single sign-on using {to}.")
    } else {
        format!("Sign in with the Google or GitHub account for {to}.")
    };
    Mail {
        to: to.to_string(),
        subject: format!("You're invited to {org} on Backplane"),
        text: format!(
            "{inviter} invited you to join {org} on Backplane as {role}.\n\n\
             Accept the invitation (valid for {INVITE_TTL_DAYS} days, single use):\n{url}\n\n\
             {how} If you did not expect this, ignore this message.\n"
        ),
    }
}

async fn create(State(st): State<ApiState>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<CreatedOut>)> {
    admin(&p)?;
    let email = crate::routes::sso::normalize_email(&req.email).map_err(|_| Error::invalid("invalid e-mail address"))?;
    let tenant = p.tenant_id;
    let token = format!("{}.{}", tenant.0.simple(), random_token(32));
    let id = Uuid::new_v4();

    let mut tx = st.ctx.db.tenant_tx(tenant).await?;
    let member: Option<String> = sqlx::query_scalar("SELECT status FROM users WHERE tenant_id = $1 AND email = $2")
        .bind(tenant.0)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    match member.as_deref() {
        Some("active") => return Err(Error::conflict("this address is already a member")),
        Some("suspended") => return Err(Error::conflict("this member is suspended; reactivate them instead")),
        _ => {}
    }
    // A new invitation replaces any open one for the address.
    sqlx::query("UPDATE invitations SET revoked_at = now() WHERE tenant_id = $1 AND email = $2 AND accepted_at IS NULL AND revoked_at IS NULL")
        .bind(tenant.0)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(&format!(
        "INSERT INTO invitations (id, tenant_id, email, role, token_hash, invited_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(days => $7)) RETURNING {COLS}"
    ))
    .bind(id)
    .bind(tenant.0)
    .bind(&email)
    .bind(req.role.as_str())
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(p.user_id.0)
    .bind(INVITE_TTL_DAYS as i32)
    .fetch_one(&mut *tx)
    .await?;
    // Pre-provision the member so org SSO also recognises them (only an
    // `invited` or absent row reaches this point).
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, $4, 'invited') \
         ON CONFLICT (tenant_id, email) DO UPDATE SET role = EXCLUDED.role WHERE users.status = 'invited' RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(&email)
    .bind(req.role.as_str())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| Error::conflict("this address is already a member"))?;
    let org: String = sqlx::query_scalar("SELECT name FROM tenants WHERE id = $1").bind(tenant.0).fetch_one(&mut *tx).await?;
    let sso = crate::routes::signup::has_org_sso(&mut tx, tenant).await?;
    let inviter: String = sqlx::query_scalar("SELECT CASE WHEN name = '' THEN email ELSE name END FROM users WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(p.user_id.0)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or_else(|| "A workspace admin".into());
    audit::append(&mut tx, &p, "invitation.created", &format!("invitation:{id}"), serde_json::json!({ "role": req.role })).await?;
    tx.commit().await?;

    let mut url = url::Url::parse(&format!("{}/invite", st.ctx.config.public_origin)).map_err(Error::internal)?;
    url.query_pairs_mut().append_pair("token", &token);
    let email_sent = match st.mailer.send(&invite_mail(&org, &inviter, req.role.as_str(), url.as_str(), &email, sso)).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, invitation = %id, "invitation e-mail not sent");
            false
        }
    };
    Ok((StatusCode::CREATED, Json(CreatedOut { invitation: out(&row), user_id, accept_url: url.into(), email_sent })))
}

async fn list(State(st): State<ApiState>, p: Principal) -> Result<Json<Vec<InvitationOut>>> {
    p.require(Permission::AdminManage)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = sqlx::query(&format!("SELECT {COLS} FROM invitations WHERE tenant_id = $1 AND created_at > now() - interval '90 days' ORDER BY created_at DESC LIMIT 500"))
        .bind(p.tenant_id.0)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(rows.iter().map(out).collect()))
}

async fn revoke(State(st): State<ApiState>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    admin(&p)?;
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let email: Option<String> = sqlx::query_scalar(
        "UPDATE invitations SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL RETURNING email",
    )
    .bind(p.tenant_id.0)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let email = email.ok_or(Error::NotFound)?;
    // The pre-provisioned, never-activated member goes too (unless something
    // already refers to them; then they stay `invited`, unable to sign in
    // through this link).
    sqlx::query("SAVEPOINT drop_invited").execute(&mut *tx).await?;
    let dropped = sqlx::query("DELETE FROM users WHERE tenant_id = $1 AND email = $2 AND status = 'invited'")
        .bind(p.tenant_id.0)
        .bind(&email)
        .execute(&mut *tx)
        .await;
    let stmt = if dropped.is_ok() { "RELEASE SAVEPOINT drop_invited" } else { "ROLLBACK TO SAVEPOINT drop_invited" };
    sqlx::query(stmt).execute(&mut *tx).await?;
    audit::append(&mut tx, &p, "invitation.revoked", &format!("invitation:{id}"), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PreviewQuery {
    token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewOut {
    org_name: String,
    /// The org signs in with its own SSO: accept there, not with Google / GitHub.
    sso_required: bool,
    /// Only when `sso_required` (for the SSO sign-in page).
    #[serde(skip_serializing_if = "Option::is_none")]
    org_slug: Option<String>,
    role: String,
    /// `a***@example.com`: enough to pick the right account, not to harvest.
    email_hint: String,
    expires_at: String,
}

pub fn email_hint(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => format!("{}***@{domain}", local.chars().next().unwrap_or('*')),
        None => "***".into(),
    }
}

async fn preview(State(st): State<ApiState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Query(q): Query<PreviewQuery>) -> Result<Json<PreviewOut>> {
    let ip = client_ip(&headers, Some(peer), st.cfg.trusted_proxy_hops).map(|ip| ip.to_string()).unwrap_or_else(|| "unknown".into());
    if !st.limiter.allow(&format!("signup|{ip}")) {
        return Err(Error::TooManyRequests);
    }
    let (tenant, _): (TenantId, _) = split_token(&q.token).ok_or(Error::NotFound)?;
    let mut tx = st.ctx.db.tenant_tx(tenant).await?;
    let row = sqlx::query(
        "SELECT i.email, i.role, i.expires_at, t.name, t.slug, \
                EXISTS (SELECT 1 FROM identity_providers p WHERE p.tenant_id = i.tenant_id AND p.enabled) AS sso \
         FROM invitations i JOIN tenants t ON t.id = i.tenant_id \
         WHERE i.tenant_id = $1 AND t.status = 'active' AND i.token_hash = $2 AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > now()",
    )
    .bind(tenant.0)
    .bind(sha256(q.token.as_bytes()).as_slice())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;
    tx.commit().await?;
    let sso: bool = row.get("sso");
    Ok(Json(PreviewOut {
        org_name: row.get("name"),
        sso_required: sso,
        org_slug: sso.then(|| row.get("slug")),
        role: row.get("role"),
        email_hint: email_hint(&row.get::<String, _>("email")),
        expires_at: rfc3339(row.get("expires_at")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints_hide_the_address() {
        assert_eq!(email_hint("ada@example.com"), "a***@example.com");
        assert_eq!(email_hint("bad"), "***");
    }

    #[test]
    fn mail_carries_link_and_no_html() {
        let m = invite_mail("Acme", "Ada", "engineer", "https://x/invite?token=t", "bob@acme.io", false);
        assert!(m.text.contains("https://x/invite?token=t"));
        assert_eq!(m.to, "bob@acme.io");
        assert!(!m.subject.contains('\n'));
    }
}
