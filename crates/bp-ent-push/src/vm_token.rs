//! The push credential of a remote hub (VM).
//!
//! `bpe_v_<tenant>_<random>`: a credential type of its own. It is NOT an API
//! token: the generic authentication (`bp_ent_core::http::authenticate`)
//! does not know the `v` kind and refuses it, so no route that merely asks
//! for "an authenticated caller" can ever be reached with it. Exactly one
//! handler, `POST /v1/push/send`, calls [`verify`], and what it gets back is
//! not a `Principal` but only "send to this person's devices, on behalf of
//! this VM".
//!
//! [`ensure`] is called from the VM's mTLS credential sync (the VM proves
//! its identity with its device certificate) and hands the VM its token.
//! [`verify`] re-checks, at every use, everything the token was issued on:
//! the VM is running and was not restarted since, it is still assigned to
//! the same active person in the same tenure of that assignment (giving the
//! VM to someone else and back is a new tenure), in an active workspace, and the certificate it
//! was issued to is neither revoked nor expired. A stop and wake, a
//! reassignment, a certificate revocation or a suspension each end it; none
//! of them can be undone into reviving an old token.

use bp_ent_core::crypto::{random_token, sha256};
use bp_ent_core::{audit, AppCtx, Error, Result, Secret, TenantId, Tx, UserId};
use sqlx::Row;
use uuid::Uuid;

const PREFIX: &str = "bpe_v_";

/// Is this bearer value a VM push credential (by shape)?
pub fn looks_like(token: &str) -> bool {
    token.starts_with(PREFIX)
}

/// Who a verified VM push credential may send to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmSender {
    pub tenant_id: TenantId,
    /// The person the VM is assigned to: the only devices it can reach.
    pub user_id: UserId,
    pub vm_id: Uuid,
    pub token_id: Uuid,
}

/// The conditions a credential lives under, as SQL over
/// `vm_push_tokens t`, `boat_vms b`, `users u`, `tenants o`, `boat_device_certs c`.
const LIVE: &str = "t.revoked_at IS NULL AND t.expires_at > now() \
    AND b.state IN ('provisioning', 'running') AND b.started_at IS NOT NULL AND b.started_at = t.vm_started_at \
    AND b.assigned_user_id = t.user_id AND b.assignment_gen = t.assignment_gen AND u.status = 'active' AND o.status = 'active' \
    AND c.revoked_at IS NULL AND c.expires_at > now()";

const FROM: &str = "FROM vm_push_tokens t \
    JOIN boat_vms b ON b.tenant_id = t.tenant_id AND b.id = t.vm_id \
    JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.user_id \
    JOIN tenants o ON o.id = t.tenant_id \
    JOIN boat_device_certs c ON c.tenant_id = t.tenant_id AND c.vm_id = t.vm_id AND c.serial_hex = t.cert_serial";

/// Check a presented credential. Anything wrong, unknown, or no longer
/// entitled is the same `Unauthorized`.
pub async fn verify(ctx: &AppCtx, token: &str) -> Result<VmSender> {
    let rest = token.strip_prefix(PREFIX).ok_or(Error::Unauthorized)?;
    let (tenant_hex, secret) = rest.split_once('_').ok_or(Error::Unauthorized)?;
    if secret.len() < 32 || secret.len() > 128 {
        return Err(Error::Unauthorized);
    }
    let tenant = TenantId(Uuid::try_parse(tenant_hex).map_err(|_| Error::Unauthorized)?);
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    let row = sqlx::query(&format!("SELECT t.id, t.user_id, t.vm_id {FROM} WHERE t.tenant_id = $1 AND t.token_hash = $2 AND {LIVE}"))
        .bind(tenant.0)
        .bind(sha256(token.as_bytes()).as_slice())
        .fetch_optional(&mut *tx)
        .await
        // Without the VM tables (a build with no remote hubs) there is no such credential.
        .map_err(|_| Error::Unauthorized)?
        .ok_or(Error::Unauthorized)?;
    let id: Uuid = row.get("id");
    sqlx::query("UPDATE vm_push_tokens SET last_used_at = now() WHERE tenant_id = $1 AND id = $2 AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')")
        .bind(tenant.0)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(VmSender { tenant_id: tenant, user_id: UserId(row.get("user_id")), vm_id: row.get("vm_id"), token_id: id })
}

/// What the VM is told at a sync.
pub struct Issued {
    pub id: Uuid,
    /// Present only when a new credential was made in this call.
    pub token: Option<Secret<String>>,
}

/// The VM's push credential, for the certificate it is talking with: the
/// live one it already holds (`have`), or a new one (older ones for this VM
/// are revoked). `None` when the VM is entitled to none (unassigned, not
/// running, its person suspended) — whatever it held is revoked.
///
/// The caller has already verified the device certificate `cert_serial` of
/// `(tenant, vm)` over mutual TLS and that it is unrevoked.
pub async fn ensure(tx: &mut Tx, tenant: TenantId, vm: Uuid, cert_serial: &str, have: Option<Uuid>) -> Result<Option<Issued>> {
    let row = sqlx::query(
        "SELECT b.assigned_user_id, b.assignment_gen, b.started_at, c.expires_at \
         FROM boat_vms b \
         JOIN boat_device_certs c ON c.tenant_id = b.tenant_id AND c.vm_id = b.id AND c.serial_hex = $3 \
         JOIN users u ON u.tenant_id = b.tenant_id AND u.id = b.assigned_user_id \
         WHERE b.tenant_id = $1 AND b.id = $2 AND b.state IN ('provisioning', 'running') AND b.started_at IS NOT NULL \
           AND u.status = 'active' AND c.revoked_at IS NULL AND c.expires_at > now() \
         FOR SHARE OF b",
    )
    .bind(tenant.0)
    .bind(vm)
    .bind(cert_serial)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        revoke_for_vm(tx, tenant, vm, None).await?;
        return Ok(None);
    };
    let user: Uuid = row.get("assigned_user_id");
    let generation: i64 = row.get("assignment_gen");
    let started: time::OffsetDateTime = row.get("started_at");
    let expires: time::OffsetDateTime = row.get("expires_at");

    // The one the VM says it holds, if it is still exactly right.
    if let Some(have) = have {
        let live: Option<Uuid> = sqlx::query_scalar(&format!(
            "SELECT t.id {FROM} WHERE t.tenant_id = $1 AND t.id = $2 AND t.vm_id = $3 AND t.cert_serial = $4 AND {LIVE}"
        ))
        .bind(tenant.0)
        .bind(have)
        .bind(vm)
        .bind(cert_serial)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(id) = live {
            revoke_for_vm(tx, tenant, vm, Some(id)).await?;
            return Ok(Some(Issued { id, token: None }));
        }
    }

    revoke_for_vm(tx, tenant, vm, None).await?;
    let token = format!("{PREFIX}{}_{}", tenant.0.simple(), random_token(32));
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO vm_push_tokens (id, tenant_id, vm_id, user_id, cert_serial, vm_started_at, token_hash, expires_at, assignment_gen) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(tenant.0)
    .bind(vm)
    .bind(user)
    .bind(cert_serial)
    .bind(started)
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(expires)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    audit::append_system(
        tx,
        tenant,
        "vm",
        "push.vm_credential_issued",
        &format!("user:{user}"),
        serde_json::json!({ "vm": vm, "credential": id, "certSerial": cert_serial }),
    )
    .await?;
    Ok(Some(Issued { id, token: Some(Secret::new(token)) }))
}

/// Revoke the VM's credentials, except `keep`.
pub async fn revoke_for_vm(tx: &mut Tx, tenant: TenantId, vm: Uuid, keep: Option<Uuid>) -> Result<u64> {
    Ok(sqlx::query("UPDATE vm_push_tokens SET revoked_at = now() WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL AND ($3::uuid IS NULL OR id <> $3)")
        .bind(tenant.0)
        .bind(vm)
        .bind(keep)
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape() {
        assert!(looks_like("bpe_v_0123_abc"));
        for no in ["bpe_u_x_y", "bpe_s_x_y", "bpe_d_x_y", "v_", ""] {
            assert!(!looks_like(no), "{no}");
        }
    }
}
