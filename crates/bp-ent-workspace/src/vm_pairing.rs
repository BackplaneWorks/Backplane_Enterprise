//! Pairing a desktop hub with a headless remote hub (VM).
//!
//! Two Backplane hubs pair with a code made on one and a check code a person
//! compares on both before approving. A VM has no screen and no shell, so
//! nobody can read its code or press approve there. The control plane carries
//! exactly those two short values between the VM and its person's desktop:
//!
//! - `POST /v1/vms/{vm}/pairing`        the person asks to pair (desktop)
//! - `GET  /v1/vms/{vm}/pairing`        where it stands; hands the code out once
//! - `PUT  /v1/vms/{vm}/pairing/check`  the check code the desktop hub showed
//! - `POST /v1/relay/vm/pairing`        the VM (device certificate only): what
//!   is wanted of it, its code, and that it approved
//!
//! Why this is safe to automate:
//! - Only the VM's own person can ask, read the code or deposit the check
//!   code (the same rule as connecting a desktop to the VM), and only that
//!   person's desktop gets through the relay to the VM's hub at all.
//! - The VM side acts only for its own `(tenant, vm)`, taken from its
//!   verified certificate, which must be unrevoked and the VM running.
//! - The code proves the request reached this VM's hub; the check code binds
//!   the approval to the one request the person's desktop made. The VM
//!   approves a waiting request only if its check code is the deposited one.
//! - Every ask gets a fresh id that each later step must name: a delayed
//!   answer to an earlier ask cannot advance the one that replaced it.
//! - The code is stored sealed (bound to that id), handed out once and erased; the exchange
//!   lives three minutes and is bound to the VM's assignment generation and
//!   start time, so a reassignment or a stop and wake ends it.
//! - The control plane never holds a pairing secret of lasting value: both
//!   values are single use inside the hubs' own pairing protocol.

use crate::common::RateLimiter;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::http::StatusCode;
use axum::routing::{post, put};
use axum::{Extension, Json, Router};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, Role, SeatTier, Secret, TenantId, Tx, UserId};
use bp_ent_relay::routes::check_vm_connect_access;
use bp_ent_relay::VerifiedBoatIdentity;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::time::Duration;
use uuid::Uuid;

/// How long one exchange may take, start to approval.
pub const PAIRING_TTL_SECS: i64 = 180;
/// How often one VM may ask what is wanted of it.
pub const VM_POLL_RATE_PER_MIN: u32 = 60;

#[derive(Clone)]
struct PairState {
    ctx: AppCtx,
}

#[derive(Clone)]
struct VmPairState {
    ctx: AppCtx,
    polls: RateLimiter,
}

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/vms/{vm}/pairing", post(ask).get(status))
        .route("/v1/vms/{vm}/pairing/check", put(deposit_check))
        .with_state(PairState { ctx })
}

/// The VM-facing route. Mount it ONLY on the VM mTLS listener.
pub fn vm_mtls_router(ctx: AppCtx) -> Router {
    vm_mtls_router_with_rate(ctx, VM_POLL_RATE_PER_MIN)
}

pub fn vm_mtls_router_with_rate(ctx: AppCtx, per_min: u32) -> Router {
    Router::new()
        .route("/v1/relay/vm/pairing", post(vm_step))
        .with_state(VmPairState { ctx, polls: RateLimiter::new(per_min, Duration::from_secs(60)) })
}

fn aad(vm: Uuid, exchange: Uuid) -> Vec<u8> {
    format!("vm_pairings|{vm}|{exchange}|code").into_bytes()
}

/// Nothing here may be kept by a cache: a response can hold the pairing code.
fn no_store<T>(body: T) -> ([(axum::http::HeaderName, &'static str); 1], T) {
    ([(axum::http::header::CACHE_CONTROL, "no-store")], body)
}

/// A pairing code as the hub makes it: short, upper-case letters and digits.
fn valid_code(c: &str) -> bool {
    (4..=32).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// A check code as the hub shows it: digits.
fn valid_check(c: &str) -> bool {
    (4..=10).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit())
}

/// The exchange for this VM, if it is still the current one: not expired and
/// made under the VM's present assignment and run. An unassigned VM can
/// pair with its requesting manager. Assignment generation also changes
/// when a VM enters or leaves the unassigned pool.
const LIVE: &str = "p.expires_at > now() AND b.assignment_gen = p.assignment_gen AND b.started_at = p.vm_started_at \
    AND b.state IN ('provisioning', 'running') AND (b.assigned_user_id IS NULL OR b.assigned_user_id = p.requested_by)";

// ------------------------------------------------------------- the person

/// The VM, if the caller is its person (or manages an unassigned one): its
/// assignment generation and start time. A full user credential is needed.
async fn own_vm(tx: &mut Tx, p: &Principal, vm: Uuid) -> Result<(i64, time::OffsetDateTime)> {
    if p.auth == AuthKind::DeviceToken || p.scopes != bp_ent_core::rbac::Scopes::All {
        return Err(Error::Forbidden);
    }
    let row = sqlx::query("SELECT assigned_user_id, state, assignment_gen, started_at FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR SHARE")
        .bind(p.tenant_id.0)
        .bind(vm)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    check_vm_connect_access(p, row.get("assigned_user_id"))?;
    let state: String = row.get("state");
    if state == "terminated" {
        return Err(Error::NotFound);
    }
    let started: Option<time::OffsetDateTime> = row.get("started_at");
    match (state.as_str(), started) {
        ("provisioning" | "running", Some(started)) => Ok((row.get("assignment_gen"), started)),
        _ => Err(Error::conflict("the remote hub is not running: connect to it first")),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusOut {
    /// This ask's id: name it in every later step.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Uuid>,
    /// `none` (no exchange, or not this one any more) | `wanted` | `code` |
    /// `taken` | `check` | `done`
    state: String,
    /// The VM hub's pairing code. Present once, when `state` is `code`; the
    /// next read says `taken`.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<i64>,
}

async fn ask(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>) -> Result<impl IntoResponse> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (generation, started) = own_vm(&mut tx, &p, vm).await?;
    // A new ask replaces whatever exchange was under way, under a new id:
    // steps still arriving for the old one no longer match anything.
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO vm_pairings (tenant_id, vm_id, id, requested_by, assignment_gen, vm_started_at, state, expires_at) \
         VALUES ($1, $2, $7, $3, $4, $5, 'wanted', now() + make_interval(secs => $6)) \
         ON CONFLICT (tenant_id, vm_id) DO UPDATE SET id = EXCLUDED.id, requested_by = EXCLUDED.requested_by, assignment_gen = EXCLUDED.assignment_gen, \
           vm_started_at = EXCLUDED.vm_started_at, state = 'wanted', code_enc = NULL, check_code = NULL, created_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(p.user_id.0)
    .bind(generation)
    .bind(started)
    .bind(PAIRING_TTL_SECS as f64)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &p, "vm.pairing_requested", &format!("vm:{vm}"), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, no_store(Json(StatusOut { id: Some(id), state: "wanted".into(), code: None, expires_in_secs: Some(PAIRING_TTL_SECS) }))))
}

#[derive(Deserialize)]
struct ExchangeQuery {
    id: Uuid,
}

async fn status(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>, Query(q): Query<ExchangeQuery>) -> Result<impl IntoResponse> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    own_vm(&mut tx, &p, vm).await?;
    // This ask, by this person, still current. Anything else is "none".
    let row = sqlx::query(&format!(
        "SELECT p.state, p.code_enc, extract(epoch FROM p.expires_at - now())::bigint AS left_secs \
         FROM vm_pairings p JOIN boat_vms b ON b.tenant_id = p.tenant_id AND b.id = p.vm_id \
         WHERE p.tenant_id = $1 AND p.vm_id = $2 AND p.id = $3 AND p.requested_by = $4 AND {LIVE} FOR UPDATE OF p"
    ))
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(q.id)
    .bind(p.user_id.0)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(no_store(Json(StatusOut { id: None, state: "none".into(), code: None, expires_in_secs: None })));
    };
    let state: String = row.get("state");
    let left: i64 = row.get("left_secs");
    if state != "code" {
        return Ok(no_store(Json(StatusOut { id: Some(q.id), state, code: None, expires_in_secs: Some(left) })));
    }
    // Hand the code out once, then forget it.
    let enc: Vec<u8> = row.get("code_enc");
    let code = st.ctx.cipher.open_str(p.tenant_id, &aad(vm, q.id), &enc).await?;
    sqlx::query("UPDATE vm_pairings SET state = 'taken', code_enc = NULL WHERE tenant_id = $1 AND vm_id = $2 AND id = $3")
        .bind(p.tenant_id.0)
        .bind(vm)
        .bind(q.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(no_store(Json(StatusOut { id: Some(q.id), state: "code".into(), code: Some(code), expires_in_secs: Some(left) })))
}

#[derive(Deserialize)]
struct CheckReq {
    id: Uuid,
    check: String,
}

async fn deposit_check(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>, Json(req): Json<CheckReq>) -> Result<impl IntoResponse> {
    let check = req.check.trim();
    if !valid_check(check) {
        return Err(Error::invalid("the check code is the digits your hub showed"));
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    own_vm(&mut tx, &p, vm).await?;
    // Only after this person took the code, and only once.
    let n = sqlx::query(&format!(
        "UPDATE vm_pairings p SET state = 'check', check_code = $3 FROM boat_vms b \
         WHERE b.tenant_id = p.tenant_id AND b.id = p.vm_id AND p.tenant_id = $1 AND p.vm_id = $2 AND p.requested_by = $4 AND p.id = $5 AND p.state = 'taken' AND {LIVE}"
    ))
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(check)
    .bind(p.user_id.0)
    .bind(req.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(Error::conflict("no pairing is waiting for a check code: ask to pair again"));
    }
    tx.commit().await?;
    Ok(no_store(StatusCode::NO_CONTENT))
}

// ----------------------------------------------------------------- the VM

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VmStepReq {
    /// The exchange an answer belongs to (as told in `id`). An answer for
    /// any other exchange is ignored.
    #[serde(default)]
    id: Option<Uuid>,
    /// The pairing code the VM's hub just made (answering `want: "code"`).
    #[serde(default)]
    code: Option<Secret<String>>,
    /// The check code of the request the VM just approved (answering `want: "approve"`).
    #[serde(default)]
    approved: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VmStepOut {
    /// The exchange this is about: send it back with the answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Uuid>,
    /// `code`: make a pairing code and send it. `approve`: approve the one
    /// waiting request whose check code is `check`. Absent: nothing to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    want: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check: Option<String>,
}

async fn vm_step(State(st): State<VmPairState>, identity: Option<Extension<VerifiedBoatIdentity>>, body: Option<Json<VmStepReq>>) -> Result<impl IntoResponse> {
    let Extension(identity) = identity.ok_or(Error::Unauthorized)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let (tenant, vm): (TenantId, Uuid) = (identity.tenant_id, identity.vm_id);
    if !st.polls.allow_n(&format!("{tenant}:{vm}"), 1) {
        return Err(Error::TooManyRequests);
    }
    if let Some(code) = &body.code {
        if !valid_code(code.expose()) {
            return Err(Error::invalid("not a pairing code"));
        }
    }
    // Seal outside the transaction (the key store has its own), bound to the
    // exchange the VM says it answers.
    let sealed = match (&body.code, body.id) {
        (Some(code), Some(id)) => Some(st.ctx.cipher.seal_str(tenant, &aad(vm, id), code.expose()).await?),
        _ => None,
    };
    let mut tx = st.ctx.db.tenant_tx(tenant).await?;
    // TLS proves the certificate was issued; this proves it was not revoked.
    let valid_cert: Option<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() FROM boat_device_certs WHERE tenant_id = $1 AND vm_id = $2 AND serial_hex = $3",
    )
    .bind(tenant.0)
    .bind(vm)
    .bind(&identity.serial_hex)
    .fetch_optional(&mut *tx)
    .await?;
    if valid_cert != Some(true) {
        return Err(Error::Unauthorized);
    }
    let row = sqlx::query(&format!(
        "SELECT p.id, p.state, p.check_code, p.requested_by, b.assigned_user_id, u.role, u.seat_tier, \
                (u.status = 'active' AND o.status = 'active') AS active \
         FROM vm_pairings p JOIN boat_vms b ON b.tenant_id = p.tenant_id AND b.id = p.vm_id \
         JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.requested_by \
         JOIN tenants o ON o.id = p.tenant_id \
         WHERE p.tenant_id = $1 AND p.vm_id = $2 AND {LIVE} FOR UPDATE OF p"
    ))
    .bind(tenant.0)
    .bind(vm)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        // Clear a leftover that is over (expired, or from an earlier
        // assignment or run) and only such a one: an ask that arrives while
        // we look is live, does not satisfy this condition, and stays.
        sqlx::query(&format!(
            "DELETE FROM vm_pairings p USING boat_vms b WHERE b.tenant_id = p.tenant_id AND b.id = p.vm_id AND p.tenant_id = $1 AND p.vm_id = $2 AND NOT ({LIVE})"
        ))
        .bind(tenant.0)
        .bind(vm)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(no_store(Json(VmStepOut { id: None, want: None, check: None })));
    };
    let id: Uuid = row.get("id");
    let state: String = row.get("state");
    let nothing = VmStepOut { id: None, want: None, check: None };
    // The VM polls independently of the desktop. The requester must
    // still have the permission that allowed them to start this exchange.
    let permission = match row.get::<Option<Uuid>, _>("assigned_user_id") {
        Some(_) => Permission::VmUse,
        None => Permission::VmManage,
    };
    let allowed = if row.get::<bool, _>("active") {
        let (permissions, _) = bp_ent_core::user_policy::resolve_principal_policy(
            &mut tx,
            tenant,
            UserId(row.get("requested_by")),
            Role::parse(row.get("role"))?,
            SeatTier::parse(row.get("seat_tier"))?,
        ).await?;
        permissions.contains(&permission)
    } else {
        false
    };
    if !allowed {
        sqlx::query("DELETE FROM vm_pairings WHERE tenant_id = $1 AND vm_id = $2 AND id = $3")
            .bind(tenant.0)
            .bind(vm)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(no_store(Json(nothing)));
    }
    // An answer counts only for the exchange it names.
    let answers_this = body.id == Some(id);
    let out = match (state.as_str(), sealed.filter(|_| answers_this), body.approved.as_deref().filter(|_| answers_this)) {
        ("wanted", Some(sealed), _) => {
            sqlx::query("UPDATE vm_pairings SET state = 'code', code_enc = $4 WHERE tenant_id = $1 AND vm_id = $2 AND id = $3")
                .bind(tenant.0)
                .bind(vm)
                .bind(id)
                .bind(sealed)
                .execute(&mut *tx)
                .await?;
            nothing
        }
        ("wanted", None, _) => VmStepOut { id: Some(id), want: Some("code"), check: None },
        ("check", _, Some(approved)) if Some(approved) == row.get::<Option<String>, _>("check_code").as_deref() => {
            sqlx::query("UPDATE vm_pairings SET state = 'done', check_code = NULL WHERE tenant_id = $1 AND vm_id = $2 AND id = $3").bind(tenant.0).bind(vm).bind(id).execute(&mut *tx).await?;
            audit::append_system(
                &mut tx,
                tenant,
                "vm",
                "vm.pairing_approved",
                &format!("vm:{vm}"),
                serde_json::json!({ "requestedBy": row.get::<Uuid, _>("requested_by"), "certSerial": identity.serial_hex }),
            )
            .await?;
            nothing
        }
        ("check", _, _) => VmStepOut { id: Some(id), want: Some("approve"), check: row.get("check_code") },
        _ => nothing,
    };
    tx.commit().await?;
    Ok(no_store(Json(out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_shapes() {
        assert!(valid_code("UPY33MC2") && valid_code("AB12"));
        for bad in ["", "abc123zz", "UPY 33", "A1", &"A".repeat(33), "UPY33MC2\n"] {
            assert!(!valid_code(bad), "{bad:?}");
        }
        assert!(valid_check("616010") && valid_check("1234"));
        for bad in ["", "61601a", "123", "12345678901", "616 010"] {
            assert!(!valid_check(bad), "{bad:?}");
        }
    }
}
