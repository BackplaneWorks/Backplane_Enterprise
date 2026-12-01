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
//! - The code is stored sealed, handed out once and erased; the exchange
//!   lives three minutes and is bound to the VM's assignment generation and
//!   start time, so a reassignment or a stop and wake ends it.
//! - The control plane never holds a pairing secret of lasting value: both
//!   values are single use inside the hubs' own pairing protocol.

use crate::common::RateLimiter;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{post, put};
use axum::{Extension, Json, Router};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Principal, Result, Secret, TenantId, Tx};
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

fn aad(vm: Uuid) -> Vec<u8> {
    format!("vm_pairings|{vm}|code").into_bytes()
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
/// made under the VM's present assignment and run.
const LIVE: &str = "p.expires_at > now() AND b.assignment_gen = p.assignment_gen AND b.started_at = p.vm_started_at \
    AND b.state IN ('provisioning', 'running') AND b.assigned_user_id IS NOT DISTINCT FROM p.requested_by";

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
    /// `none` | `wanted` | `code` | `taken` | `check` | `done`
    state: String,
    /// The VM hub's pairing code. Present once, when `state` is `code`; the
    /// next read says `taken`.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_secs: Option<i64>,
}

async fn ask(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>) -> Result<(StatusCode, Json<StatusOut>)> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    let (generation, started) = own_vm(&mut tx, &p, vm).await?;
    // A new ask replaces whatever exchange was under way.
    sqlx::query(
        "INSERT INTO vm_pairings (tenant_id, vm_id, requested_by, assignment_gen, vm_started_at, state, expires_at) \
         VALUES ($1, $2, $3, $4, $5, 'wanted', now() + make_interval(secs => $6)) \
         ON CONFLICT (tenant_id, vm_id) DO UPDATE SET requested_by = EXCLUDED.requested_by, assignment_gen = EXCLUDED.assignment_gen, \
           vm_started_at = EXCLUDED.vm_started_at, state = 'wanted', code_enc = NULL, check_code = NULL, created_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(p.user_id.0)
    .bind(generation)
    .bind(started)
    .bind(PAIRING_TTL_SECS as f64)
    .execute(&mut *tx)
    .await?;
    audit::append(&mut tx, &p, "vm.pairing_requested", &format!("vm:{vm}"), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(StatusOut { state: "wanted".into(), code: None, expires_in_secs: Some(PAIRING_TTL_SECS) })))
}

async fn status(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>) -> Result<Json<StatusOut>> {
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    own_vm(&mut tx, &p, vm).await?;
    let row = sqlx::query(&format!(
        "SELECT p.state, p.code_enc, p.requested_by, extract(epoch FROM p.expires_at - now())::bigint AS left_secs \
         FROM vm_pairings p JOIN boat_vms b ON b.tenant_id = p.tenant_id AND b.id = p.vm_id \
         WHERE p.tenant_id = $1 AND p.vm_id = $2 AND {LIVE} FOR UPDATE OF p"
    ))
    .bind(p.tenant_id.0)
    .bind(vm)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(Json(StatusOut { state: "none".into(), code: None, expires_in_secs: None }));
    };
    // Only whoever asked reads the code (for an unassigned VM, another manager does not).
    if row.get::<Uuid, _>("requested_by") != p.user_id.0 {
        return Err(Error::NotFound);
    }
    let state: String = row.get("state");
    let left: i64 = row.get("left_secs");
    if state != "code" {
        return Ok(Json(StatusOut { state, code: None, expires_in_secs: Some(left) }));
    }
    // Hand the code out once, then forget it.
    let enc: Vec<u8> = row.get("code_enc");
    let code = st.ctx.cipher.open_str(p.tenant_id, &aad(vm), &enc).await?;
    sqlx::query("UPDATE vm_pairings SET state = 'taken', code_enc = NULL WHERE tenant_id = $1 AND vm_id = $2")
        .bind(p.tenant_id.0)
        .bind(vm)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(StatusOut { state: "code".into(), code: Some(code), expires_in_secs: Some(left) }))
}

#[derive(Deserialize)]
struct CheckReq {
    check: String,
}

async fn deposit_check(State(st): State<PairState>, p: Principal, Path(vm): Path<Uuid>, Json(req): Json<CheckReq>) -> Result<StatusCode> {
    let check = req.check.trim();
    if !valid_check(check) {
        return Err(Error::invalid("the check code is the digits your hub showed"));
    }
    let mut tx = st.ctx.db.tenant_tx(p.tenant_id).await?;
    own_vm(&mut tx, &p, vm).await?;
    // Only after this person took the code, and only once.
    let n = sqlx::query(&format!(
        "UPDATE vm_pairings p SET state = 'check', check_code = $3 FROM boat_vms b \
         WHERE b.tenant_id = p.tenant_id AND b.id = p.vm_id AND p.tenant_id = $1 AND p.vm_id = $2 AND p.requested_by = $4 AND p.state = 'taken' AND {LIVE}"
    ))
    .bind(p.tenant_id.0)
    .bind(vm)
    .bind(check)
    .bind(p.user_id.0)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(Error::conflict("no pairing is waiting for a check code: ask to pair again"));
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------- the VM

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VmStepReq {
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
    /// `code`: make a pairing code and send it. `approve`: approve the one
    /// waiting request whose check code is `check`. Absent: nothing to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    want: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check: Option<String>,
}

async fn vm_step(State(st): State<VmPairState>, identity: Option<Extension<VerifiedBoatIdentity>>, body: Option<Json<VmStepReq>>) -> Result<Json<VmStepOut>> {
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
    // Seal outside the transaction (the key store has its own).
    let sealed = match &body.code {
        Some(code) => Some(st.ctx.cipher.seal_str(tenant, &aad(vm), code.expose()).await?),
        None => None,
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
        "SELECT p.state, p.check_code, p.requested_by FROM vm_pairings p JOIN boat_vms b ON b.tenant_id = p.tenant_id AND b.id = p.vm_id \
         JOIN users u ON u.tenant_id = p.tenant_id AND u.id = p.requested_by \
         WHERE p.tenant_id = $1 AND p.vm_id = $2 AND u.status = 'active' AND {LIVE} FOR UPDATE OF p"
    ))
    .bind(tenant.0)
    .bind(vm)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        // Nothing live: clear what is left over (expired, or from an earlier assignment or run).
        sqlx::query("DELETE FROM vm_pairings WHERE tenant_id = $1 AND vm_id = $2").bind(tenant.0).bind(vm).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Json(VmStepOut { want: None, check: None }));
    };
    let state: String = row.get("state");
    let out = match (state.as_str(), sealed, body.approved.as_deref()) {
        ("wanted", Some(sealed), _) => {
            sqlx::query("UPDATE vm_pairings SET state = 'code', code_enc = $3 WHERE tenant_id = $1 AND vm_id = $2")
                .bind(tenant.0)
                .bind(vm)
                .bind(sealed)
                .execute(&mut *tx)
                .await?;
            VmStepOut { want: None, check: None }
        }
        ("wanted", None, _) => VmStepOut { want: Some("code"), check: None },
        ("check", _, Some(approved)) if Some(approved) == row.get::<Option<String>, _>("check_code").as_deref() => {
            sqlx::query("UPDATE vm_pairings SET state = 'done', check_code = NULL WHERE tenant_id = $1 AND vm_id = $2").bind(tenant.0).bind(vm).execute(&mut *tx).await?;
            audit::append_system(
                &mut tx,
                tenant,
                "vm",
                "vm.pairing_approved",
                &format!("vm:{vm}"),
                serde_json::json!({ "requestedBy": row.get::<Uuid, _>("requested_by"), "certSerial": identity.serial_hex }),
            )
            .await?;
            VmStepOut { want: None, check: None }
        }
        ("check", _, _) => VmStepOut { want: Some("approve"), check: row.get("check_code") },
        _ => VmStepOut { want: None, check: None },
    };
    tx.commit().await?;
    Ok(Json(out))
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
