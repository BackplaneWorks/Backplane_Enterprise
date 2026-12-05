//! Narrow lease-bound bot credential (`bpe_b_<tenant>_<random>`).
//!
//! Modeled directly on `bp-ent-push/src/vm_token.rs`:
//! - Unknown to `bp_ent_core::http::authenticate`, so no generic user-authenticated
//!   endpoint can ever accept it.
//! - Yields [`BotPrincipal`], NEVER a user `Principal`.
//! - Re-verifies on every use that the lease row still names this `(machine_id, term, cert_serial)`,
//!   the lease is `held` and unexpired, the bot is `active`, and the tenant is `active`.

use bp_ent_core::crypto::{random_token, sha256};
use bp_ent_core::{AppCtx, Error, Result, Secret, TenantId, Tx};
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

pub const PREFIX: &str = "bpe_b_";

/// Shape check for a bot lease credential.
pub fn looks_like(token: &str) -> bool {
    token.starts_with(PREFIX)
}

/// Verified narrow bot principal. Intentionally NOT a `bp_ent_core::Principal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotPrincipal {
    pub tenant_id: TenantId,
    pub bot_id: Uuid,
    pub bot_name: String,
    pub machine_id: Uuid,
    pub term: i64,
    pub cert_serial: String,
}

/// Issue a fresh `bpe_b_...` credential inside the lease-grant transaction,
/// revoking any older active tokens for this bot.
pub async fn issue(
    tx: &mut Tx,
    tenant: TenantId,
    bot_id: Uuid,
    machine_id: Uuid,
    term: i64,
    cert_serial: &str,
    expires_at: OffsetDateTime,
) -> Result<Secret<String>> {
    revoke_for_bot(tx, tenant, bot_id).await?;
    let token = format!("{PREFIX}{}_{}", tenant.0.simple(), random_token(32));
    sqlx::query(
        "INSERT INTO bot_lease_tokens (token_hash, tenant_id, bot_id, machine_id, term, cert_serial, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(tenant.0)
    .bind(bot_id)
    .bind(machine_id)
    .bind(term)
    .bind(cert_serial)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(Secret::new(token))
}

/// Revoke all active lease tokens for `(tenant, bot_id)`.
pub async fn revoke_for_bot(tx: &mut Tx, tenant: TenantId, bot_id: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE bot_lease_tokens SET revoked_at = now() \
         WHERE tenant_id = $1 AND bot_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Verify a presented `bpe_b_...` credential inside an existing tenant-scoped transaction.
pub async fn verify_in_tx(tx: &mut Tx, expected_tenant: TenantId, token: &str) -> Result<BotPrincipal> {
    let rest = token.strip_prefix(PREFIX).ok_or(Error::Unauthorized)?;
    let (tenant_hex, secret) = rest.split_once('_').ok_or(Error::Unauthorized)?;
    if secret.len() < 32 || secret.len() > 128 {
        return Err(Error::Unauthorized);
    }
    let tenant = TenantId(Uuid::try_parse(tenant_hex).map_err(|_| Error::Unauthorized)?);
    if tenant != expected_tenant {
        return Err(Error::Unauthorized);
    }
    let hash = sha256(token.as_bytes());
    let row = sqlx::query(
        "SELECT t.bot_id, b.name AS bot_name, t.machine_id, t.term, t.cert_serial \
         FROM bot_lease_tokens t \
         JOIN bot_leases l ON l.tenant_id = t.tenant_id AND l.bot_id = t.bot_id \
         JOIN org_bots b ON b.tenant_id = t.tenant_id AND b.id = t.bot_id \
         JOIN tenants o ON o.id = t.tenant_id \
         WHERE t.tenant_id = $1 AND t.token_hash = $2 \
           AND t.revoked_at IS NULL AND t.expires_at > now() \
           AND l.state = 'held' AND l.holder_machine = t.machine_id \
           AND l.term = t.term AND l.cert_serial = t.cert_serial \
           AND l.expires_at > now() \
           AND b.status = 'active' AND o.status = 'active'",
    )
    .bind(tenant.0)
    .bind(hash.as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| Error::Unauthorized)?
    .ok_or(Error::Unauthorized)?;

    sqlx::query(
        "UPDATE bot_lease_tokens SET last_used_at = now() \
         WHERE tenant_id = $1 AND token_hash = $2 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')",
    )
    .bind(tenant.0)
    .bind(hash.as_slice())
    .execute(&mut **tx)
    .await?;

    Ok(BotPrincipal {
        tenant_id: tenant,
        bot_id: row.get("bot_id"),
        bot_name: row.get("bot_name"),
        machine_id: row.get("machine_id"),
        term: row.get("term"),
        cert_serial: row.get("cert_serial"),
    })
}

/// Verify a presented `bpe_b_...` credential against live lease, bot, and tenant state.
/// Anything wrong, stale, revoked, or expired returns `Error::Unauthorized`.
pub async fn verify(ctx: &AppCtx, token: &str) -> Result<BotPrincipal> {
    let rest = token.strip_prefix(PREFIX).ok_or(Error::Unauthorized)?;
    let (tenant_hex, secret) = rest.split_once('_').ok_or(Error::Unauthorized)?;
    if secret.len() < 32 || secret.len() > 128 {
        return Err(Error::Unauthorized);
    }
    let tenant = TenantId(Uuid::try_parse(tenant_hex).map_err(|_| Error::Unauthorized)?);
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    let principal = verify_in_tx(&mut tx, tenant, token).await?;
    tx.commit().await?;
    Ok(principal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bot_token_shape_is_distinct_from_user_and_vm_tokens() {
        assert!(looks_like("bpe_b_0123456789abcdef0123456789abcdef_secret"));
        assert!(!looks_like("bpe_v_0123456789abcdef0123456789abcdef_secret"));
        assert!(!looks_like("bpe_u_0123456789abcdef0123456789abcdef_secret"));
    }
}
