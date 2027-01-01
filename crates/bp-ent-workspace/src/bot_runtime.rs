//! Enterprise bot runtime: compare-and-swap lease arbiter, scoped capability grants,
//! and transactional online authority admission claims.
//!
//! Critical invariant: `admit_action` verifies `(holder_machine, term, expires_at > now())`
//! on `bot_leases ... FOR UPDATE` in the **same serial database transaction** that checks
//! `human ∩ bot` permissions, evaluates `bot_grants`, runs `policy::require_approval_for_bot`,
//! and inserts the `bot_action_admissions` row.

use crate::bot_token::{self, BotPrincipal};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use bp_ent_core::audit::{self, BotAuditActor};
use bp_ent_core::policy::{self, Approval, GateKind};
use bp_ent_core::{AppCtx, Error, Permission, Principal, Result, Role, Secret, TenantId, Tx, UserId};
use bp_ent_relay::VerifiedBoatIdentity;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

pub const LEASE_TTL_SECS: i64 = 120;
pub const ARBITER_GRACE_SECS: i64 = 10;
pub const ADMISSION_TTL_SECS: i64 = 30;

/// Closed set of structured admission denial reason codes so portal & clients
/// can clearly explain which side (`human` vs `bot`) lacked permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionDenialReason {
    BotInactive,
    StaleLease,
    HumanInactive,
    HumanLacksPermission,
    BotLacksGrant,
    GrantExplicitlyDenied,
    DigestMismatch,
    OutcomeUnknownNoAutoRetry,
    InsufficientCredits,
    AlreadyCompleted,
}

impl AdmissionDenialReason {
    pub fn as_str(self) -> &'static str {
        match self {
            AdmissionDenialReason::BotInactive => "bot.deny.inactive",
            AdmissionDenialReason::StaleLease => "bot.deny.stale_lease",
            AdmissionDenialReason::HumanInactive => "bot.deny.human_inactive",
            AdmissionDenialReason::HumanLacksPermission => "bot.deny.human_lacks_permission",
            AdmissionDenialReason::BotLacksGrant => "bot.deny.bot_lacks_grant",
            AdmissionDenialReason::GrantExplicitlyDenied => "bot.deny.grant_explicitly_denied",
            AdmissionDenialReason::DigestMismatch => "bot.deny.digest_mismatch",
            AdmissionDenialReason::OutcomeUnknownNoAutoRetry => "bot.deny.outcome_unknown",
            AdmissionDenialReason::InsufficientCredits => "bot.deny.insufficient_credits",
            AdmissionDenialReason::AlreadyCompleted => "bot.deny.already_completed",
        }
    }
}

/// Complete list of core admission denial reason codes for catalog parity tests.
pub const ALL_DENIAL_CODES: &[&str] = &[
    "bot.deny.inactive",
    "bot.deny.stale_lease",
    "bot.deny.human_inactive",
    "bot.deny.human_lacks_permission",
    "bot.deny.bot_lacks_grant",
    "bot.deny.grant_explicitly_denied",
    "bot.deny.digest_mismatch",
    "bot.deny.outcome_unknown",
];

/// Credit-metered Cloud Workspace wake denial codes checked when a Bot Home
/// requests `workspace.wake`.
pub const WORKSPACE_WAKE_DENIAL_CODES: &[&str] = &["bot.deny.insufficient_credits"];

/// Denial codes for replaying an action whose outcome was already reported
/// through `POST /v1/relay/vm/bots/act/outcome`.
pub const ACTION_REPLAY_DENIAL_CODES: &[&str] = &["bot.deny.already_completed"];

/// Credit reservation preflight checked atomically during `workspace.wake`
/// admission before waking a Tier 2 Credit-Metered Cloud Workspace.
///
/// Security invariant: `sponsor_tenant_id`, `available_credits`,
/// `spend_cap_credits`, and `spent_this_period_credits` MUST come from
/// authoritative server-side state, never from an untrusted guest HTTP payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceWakeReservation {
    pub workspace_vm_id: Uuid,
    pub sponsor_tenant_id: TenantId,
    pub sponsor_user_id: Option<UserId>,
    pub reserve_credits: i64,
    pub available_credits: i64,
    pub spend_cap_credits: Option<i64>,
    pub spent_this_period_credits: i64,
}

/// Authoritative server-side sponsor credit balance & spend cap snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsorCreditSnapshot {
    pub available_credits: i64,
    pub spend_cap_credits: Option<i64>,
    pub spent_this_period_credits: i64,
}

/// Server-side lookup for authoritative sponsor credit balances & spend caps.
/// Never trusts guest-supplied credit balances on the wire.
pub trait CreditBalanceLookup: Send + Sync {
    fn lookup_sponsor_credits<'a>(
        &'a self,
        tenant_id: TenantId,
        sponsor_user_id: Option<UserId>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<SponsorCreditSnapshot>>> + Send + 'a>,
    >;
}

/// Default fail-closed balance lookup used when no authoritative credit store
/// is wired into `vm_mtls_router`. Always denies `workspace.wake`.
pub struct FailClosedCreditLookup;

impl CreditBalanceLookup for FailClosedCreditLookup {
    fn lookup_sponsor_credits<'a>(
        &'a self,
        _tenant_id: TenantId,
        _sponsor_user_id: Option<UserId>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<SponsorCreditSnapshot>>> + Send + 'a>,
    > {
        Box::pin(async { Ok(None) })
    }
}

/// Whole credits per `workspace_credit_accounts` microcredit column unit.
const MICROCREDITS_PER_CREDIT: i64 = bp_ent_relay::credit_ledger::MICROCREDITS_PER_CREDIT;

/// Convert an authoritative microcredit account row into the whole-credit
/// snapshot the wake preflight compares against. Rounds against the bot:
/// spendable amounts round down, amounts already committed round up, and
/// active reservations count as committed spend against the monthly cap.
pub fn sponsor_snapshot_from_microcredits(
    balance: i64,
    monthly_cap: Option<i64>,
    spent_this_period: i64,
    reserved: i64,
) -> SponsorCreditSnapshot {
    let committed = spent_this_period.max(0).saturating_add(reserved.max(0));
    SponsorCreditSnapshot {
        available_credits: balance.saturating_sub(reserved).max(0) / MICROCREDITS_PER_CREDIT,
        spend_cap_credits: monthly_cap.map(|cap| cap.max(0) / MICROCREDITS_PER_CREDIT),
        spent_this_period_credits: committed
            .saturating_add(MICROCREDITS_PER_CREDIT - 1)
            / MICROCREDITS_PER_CREDIT,
    }
}

/// Authoritative [`CreditBalanceLookup`] over `workspace_credit_accounts`, the
/// same rows `WorkspaceCreditLedger` reserves against when a wake is actuated.
///
/// Fails closed: no named sponsor yields `None`; an active sponsor with no
/// account row has a zero balance and a zero cap; an unknown or inactive
/// sponsor yields `None`. This is a read-only preflight: the binding
/// reservation is still taken atomically by the ledger at wake time.
pub struct PgCreditLookup {
    db: bp_ent_core::Db,
}

impl PgCreditLookup {
    pub fn new(db: bp_ent_core::Db) -> Self {
        Self { db }
    }
}

impl CreditBalanceLookup for PgCreditLookup {
    fn lookup_sponsor_credits<'a>(
        &'a self,
        tenant_id: TenantId,
        sponsor_user_id: Option<UserId>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<SponsorCreditSnapshot>>> + Send + 'a>,
    > {
        Box::pin(async move {
            let Some(sponsor) = sponsor_user_id else {
                return Ok(None);
            };
            let mut tx = self.db.tenant_tx(tenant_id).await?;
            let row = sqlx::query(
                "SELECT a.balance_microcredits, a.monthly_cap_microcredits, \
                        a.spent_this_period_microcredits, a.reserved_microcredits, \
                        (a.user_id IS NOT NULL) AS has_account \
                 FROM users u \
                 LEFT JOIN workspace_credit_accounts a \
                   ON a.tenant_id = u.tenant_id AND a.user_id = u.id \
                 WHERE u.tenant_id = $1 AND u.id = $2 AND u.status = 'active'",
            )
            .bind(tenant_id.0)
            .bind(sponsor.0)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            let Some(row) = row else {
                return Ok(None);
            };
            if !row.get::<bool, _>("has_account") {
                return Ok(Some(sponsor_snapshot_from_microcredits(0, Some(0), 0, 0)));
            }
            Ok(Some(sponsor_snapshot_from_microcredits(
                row.get("balance_microcredits"),
                row.get("monthly_cap_microcredits"),
                row.get("spent_this_period_microcredits"),
                row.get("reserved_microcredits"),
            )))
        })
    }
}

/// Pure validation of a Bot Home's credit reservation before waking a Cloud Workspace.
/// Enforces tenant isolation (`sponsor_tenant_id == bot_tenant_id`), positive
/// reservation, sufficient balance, and spend cap.
pub fn check_workspace_wake_reservation_for_tenant(
    bot_tenant_id: TenantId,
    res: &WorkspaceWakeReservation,
) -> std::result::Result<(), (AdmissionDenialReason, String)> {
    if res.sponsor_tenant_id != bot_tenant_id {
        return Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.cross_tenant_sponsor_forbidden".into(),
        ));
    }
    check_workspace_wake_reservation(res)
}

/// Pure validation of credit balance and spend cap for a workspace wake reservation.
pub fn check_workspace_wake_reservation(
    res: &WorkspaceWakeReservation,
) -> std::result::Result<(), (AdmissionDenialReason, String)> {
    if res.reserve_credits <= 0 {
        return Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.reservation_must_be_positive".into(),
        ));
    }
    if res.available_credits < res.reserve_credits {
        return Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.insufficient_balance".into(),
        ));
    }
    if let Some(cap) = res.spend_cap_credits {
        if res.spent_this_period_credits.saturating_add(res.reserve_credits) > cap {
            return Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.spend_cap_exceeded".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseOutcome {
    pub term: i64,
    pub state: String,
    pub ttl_ms: i64,
    pub expires_at: OffsetDateTime,
}

/// Claim a bot lease by compare-and-swap inside `tx`.
/// Succeeds iff vacant, expired past `expires_at + ARBITER_GRACE_SECS`, or `offered` to `machine_id`
/// at `expect_term`. Issues a narrow `bpe_b_...` credential on success.
#[allow(clippy::too_many_arguments)]
pub async fn claim_lease(
    tx: &mut Tx,
    tenant: TenantId,
    bot_id: Uuid,
    machine_id: Uuid,
    machine_name: &str,
    cert_serial: &str,
    expect_term: i64,
) -> Result<(LeaseOutcome, Secret<String>)> {
    let bot_row = sqlx::query("SELECT name, status FROM org_bots WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(bot_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::NotFound)?;
    if bot_row.get::<String, _>("status") != "active" {
        return Err(Error::Forbidden);
    }
    let bot_name: String = bot_row.get("name");

    // Ensure a lease row exists, then lock it FOR UPDATE for linearizable CAS.
    sqlx::query(
        "INSERT INTO bot_leases (tenant_id, bot_id, term, state, cert_serial) \
         VALUES ($1, $2, 0, 'vacant', '') \
         ON CONFLICT (tenant_id, bot_id) DO NOTHING",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .execute(&mut **tx)
    .await?;

    let row = sqlx::query(
        "SELECT term, state, holder_machine, offered_to, \
                (expires_at + make_interval(secs => $3) <= now()) AS grace_expired \
         FROM bot_leases WHERE tenant_id = $1 AND bot_id = $2 FOR UPDATE",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(ARBITER_GRACE_SECS as f64)
    .fetch_one(&mut **tx)
    .await?;

    let cur_term: i64 = row.get("term");
    let state: String = row.get("state");
    let offered_to: Option<Uuid> = row.get("offered_to");
    let grace_expired: bool = row.get("grace_expired");

    if state == "revoked" {
        return Err(Error::Forbidden);
    }
    let may_claim = match state.as_str() {
        "vacant" => cur_term == expect_term,
        "offered" => cur_term == expect_term && offered_to == Some(machine_id),
        "held" => cur_term == expect_term && grace_expired,
        _ => false,
    };
    if !may_claim {
        return Err(Error::Conflict(format!(
            "lease cannot be claimed at term {expect_term} (current term {cur_term}, state {state})"
        )));
    }

    let next_term = cur_term + 1;
    let now = OffsetDateTime::now_utc();
    let expires_at = now + Duration::seconds(LEASE_TTL_SECS);
    sqlx::query(
        "UPDATE bot_leases \
         SET term = $3, state = 'held', holder_machine = $4, offered_to = NULL, \
             granted_at = $5, expires_at = $6, cert_serial = $7 \
         WHERE tenant_id = $1 AND bot_id = $2",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(next_term)
    .bind(machine_id)
    .bind(now)
    .bind(expires_at)
    .bind(cert_serial)
    .execute(&mut **tx)
    .await?;

    // A takeover orphans whatever the previous term admitted but never reported
    // on: the old holder may or may not have carried those actions out, so they
    // are marked `outcome_unknown` and a replay is refused rather than re-run.
    let orphaned = sqlx::query(
        "UPDATE bot_action_admissions SET status = 'outcome_unknown' \
         WHERE tenant_id = $1 AND bot_id = $2 AND term < $3 AND status IN ('reserved', 'running')",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(next_term)
    .execute(&mut **tx)
    .await?
    .rows_affected();

    let token = bot_token::issue(tx, tenant, bot_id, machine_id, next_term, cert_serial, expires_at).await?;
    let actor = BotAuditActor {
        tenant_id: tenant,
        bot_id,
        bot_name,
        machine_id,
        machine_name: machine_name.to_string(),
        term: next_term,
        on_behalf_of: None,
        on_behalf_of_name: None,
    };
    audit::append_bot(
        tx,
        &actor,
        "bot.lease_claimed",
        &format!("bot:{bot_id}"),
        serde_json::json!({ "prevTerm": cur_term, "term": next_term, "orphanedActions": orphaned }),
    )
    .await?;

    Ok((
        LeaseOutcome {
            term: next_term,
            state: "held".into(),
            ttl_ms: LEASE_TTL_SECS * 1000,
            expires_at,
        },
        token,
    ))
}

/// Renew an active lease for the current holder inside `tx`, extending `expires_at`
/// on BOTH `bot_leases` and the active `bot_lease_tokens` row.
#[allow(clippy::too_many_arguments)]
pub async fn renew_lease(
    tx: &mut Tx,
    tenant: TenantId,
    bot_id: Uuid,
    holder_machine: Uuid,
    cert_serial: &str,
    expect_term: i64,
) -> Result<LeaseOutcome> {
    let row = sqlx::query(
        "SELECT l.term, l.state, l.holder_machine, l.cert_serial, (l.expires_at > now()) AS live, \
                b.status AS bot_status \
         FROM bot_leases l JOIN org_bots b ON b.tenant_id = l.tenant_id AND b.id = l.bot_id \
         WHERE l.tenant_id = $1 AND l.bot_id = $2 FOR UPDATE OF l",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;

    if row.get::<String, _>("bot_status") != "active" {
        return Err(Error::Forbidden);
    }
    let cur_term: i64 = row.get("term");
    let state: String = row.get("state");
    let cur_holder: Option<Uuid> = row.get("holder_machine");
    let cur_serial: String = row.get("cert_serial");
    let live: bool = row.get("live");

    if state != "held"
        || cur_holder != Some(holder_machine)
        || cur_term != expect_term
        || cur_serial != cert_serial
        || !live
    {
        return Err(Error::Conflict("cannot renew expired or non-held lease".into()));
    }

    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(LEASE_TTL_SECS);
    sqlx::query(
        "UPDATE bot_leases SET expires_at = $3 WHERE tenant_id = $1 AND bot_id = $2",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE bot_lease_tokens SET expires_at = $6 \
         WHERE tenant_id = $1 AND bot_id = $2 AND machine_id = $3 AND term = $4 \
           AND cert_serial = $5 AND revoked_at IS NULL",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(holder_machine)
    .bind(cur_term)
    .bind(cert_serial)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;

    Ok(LeaseOutcome {
        term: cur_term,
        state: "held".into(),
        ttl_ms: LEASE_TTL_SECS * 1000,
        expires_at,
    })
}

/// Offer an active lease to `target_machine` (`Held(S, t) -> Offered(T, t+1)`),
/// immediately revoking S's `bpe_b_...` credential.
#[allow(clippy::too_many_arguments)]
pub async fn offer_lease(
    tx: &mut Tx,
    tenant: TenantId,
    bot_id: Uuid,
    holder_machine: Uuid,
    holder_name: &str,
    target_machine: Uuid,
    expect_term: i64,
) -> Result<LeaseOutcome> {
    let row = sqlx::query(
        "SELECT l.term, l.state, l.holder_machine, b.name AS bot_name \
         FROM bot_leases l JOIN org_bots b ON b.tenant_id = l.tenant_id AND b.id = l.bot_id \
         WHERE l.tenant_id = $1 AND l.bot_id = $2 FOR UPDATE OF l",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;

    let cur_term: i64 = row.get("term");
    let state: String = row.get("state");
    let cur_holder: Option<Uuid> = row.get("holder_machine");
    let bot_name: String = row.get("bot_name");

    if state != "held" || cur_holder != Some(holder_machine) || cur_term != expect_term {
        return Err(Error::Conflict("caller does not hold current lease term".into()));
    }

    let next_term = cur_term + 1;
    let now = OffsetDateTime::now_utc();
    sqlx::query(
        "UPDATE bot_leases \
         SET term = $3, state = 'offered', holder_machine = NULL, offered_to = $4, granted_at = $5 \
         WHERE tenant_id = $1 AND bot_id = $2",
    )
    .bind(tenant.0)
    .bind(bot_id)
    .bind(next_term)
    .bind(target_machine)
    .bind(now)
    .execute(&mut **tx)
    .await?;

    bot_token::revoke_for_bot(tx, tenant, bot_id).await?;
    let actor = BotAuditActor {
        tenant_id: tenant,
        bot_id,
        bot_name,
        machine_id: holder_machine,
        machine_name: holder_name.to_string(),
        term: next_term,
        on_behalf_of: None,
        on_behalf_of_name: None,
    };
    audit::append_bot(
        tx,
        &actor,
        "bot.lease_offered",
        &format!("bot:{bot_id}"),
        serde_json::json!({ "offeredTo": target_machine, "term": next_term }),
    )
    .await?;

    Ok(LeaseOutcome {
        term: next_term,
        state: "offered".into(),
        ttl_ms: 0,
        expires_at: now,
    })
}

/// Request payload for an online authority admission claim.
#[derive(Clone, Debug)]
pub struct AdmitActionRequest {
    pub action_id: String,
    pub input_digest: [u8; 32],
    pub capability: String,
    pub resource_kind: String,
    pub resource: String,
    pub machine_name: String,
    pub on_behalf_of: Option<UserId>,
    pub summary: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    Admitted {
        admission_id: Uuid,
        term: i64,
        expires_at: OffsetDateTime,
    },
    PendingApproval {
        request_id: Uuid,
    },
    Denied {
        reason: AdmissionDenialReason,
        rule: String,
    },
}

/// Map a bot capability string to the org user `Permission` required for `human ∩ bot` intersection.
pub fn required_user_permission(capability: &str) -> Option<Permission> {
    match capability {
        "design.read" | "thread.read" | "project.list" | "projection.read" => {
            Some(Permission::BoardsRead)
        }
        "design.write" | "thread.launch" | "thread.steer" | "build.run" | "board.write" => {
            Some(Permission::BoardsWrite)
        }
        "order.place" => Some(Permission::OrdersWrite),
        "workspace.wake" => Some(Permission::BotsOperate),
        cap if cap.starts_with("secret.use") => Some(Permission::SecretsRead),
        _ => Some(Permission::BotsOperate),
    }
}

fn match_grant_specificity(
    g_cap: &str,
    g_kind: &str,
    g_res: &str,
    cap: &str,
    kind: &str,
    res: &str,
) -> Option<u8> {
    if g_cap != "*" && g_cap != cap {
        return None;
    }
    if g_kind != "*" && g_kind != kind {
        return None;
    }
    if g_res == res {
        Some(3)
    } else if let Some(prefix) = g_res.strip_suffix('*') {
        if prefix.is_empty() {
            Some(1)
        } else if res.starts_with(prefix) {
            Some(2)
        } else {
            None
        }
    } else {
        None
    }
}

/// Online authority admission claim executed inside the SAME serial transaction (`FOR UPDATE`)
/// that verifies `(holder_machine, term, expires_at > now())` on `bot_leases`.
pub async fn admit_action(
    tx: &mut Tx,
    bot: &BotPrincipal,
    req: &AdmitActionRequest,
) -> Result<AdmitOutcome> {
    admit_action_inner(tx, bot, req, None).await
}

/// Admit a Bot Home's request to wake a Tier 2 Credit-Metered Cloud Workspace.
/// In one serial transaction, verifies:
/// 1. Bot Home holds the live `bot_leases` row (`FOR UPDATE`),
/// 2. `human ∩ bot` permissions and active `bot_grants` allow `workspace.wake`,
/// 3. The sponsor's credit balance and spend cap cover `reservation.reserve_credits`.
pub async fn admit_workspace_wake(
    tx: &mut Tx,
    bot: &BotPrincipal,
    req: &AdmitActionRequest,
    reservation: &WorkspaceWakeReservation,
) -> Result<AdmitOutcome> {
    if req.capability != "workspace.wake" {
        return Err(Error::invalid(
            "admit_workspace_wake requires capability \"workspace.wake\"",
        ));
    }
    admit_action_inner(tx, bot, req, Some(reservation)).await
}

async fn admit_action_inner(
    tx: &mut Tx,
    bot: &BotPrincipal,
    req: &AdmitActionRequest,
    wake_reservation: Option<&WorkspaceWakeReservation>,
) -> Result<AdmitOutcome> {
    // 1. Lock bot_leases row FOR UPDATE and verify live (holder, term, expiry, cert_serial).
    let lease = sqlx::query(
        "SELECT l.state, l.holder_machine, l.term, l.cert_serial, (l.expires_at > now()) AS live, \
                b.status AS bot_status, b.name AS bot_name \
         FROM bot_leases l \
         JOIN org_bots b ON b.tenant_id = l.tenant_id AND b.id = l.bot_id \
         WHERE l.tenant_id = $1 AND l.bot_id = $2 FOR UPDATE OF l",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some(lease) = lease else {
        return Ok(AdmitOutcome::Denied {
            reason: AdmissionDenialReason::StaleLease,
            rule: "lease.missing".into(),
        });
    };

    if lease.get::<String, _>("bot_status") != "active" {
        return Ok(AdmitOutcome::Denied {
            reason: AdmissionDenialReason::BotInactive,
            rule: "bot.inactive".into(),
        });
    }
    let state: String = lease.get("state");
    let holder: Option<Uuid> = lease.get("holder_machine");
    let term: i64 = lease.get("term");
    let cert_serial: String = lease.get("cert_serial");
    let live: bool = lease.get("live");
    if state != "held" || holder != Some(bot.machine_id) || term != bot.term || cert_serial != bot.cert_serial || !live {
        return Ok(AdmitOutcome::Denied {
            reason: AdmissionDenialReason::StaleLease,
            rule: "lease.not_current_holder".into(),
        });
    }

    // 2. Human ∩ Bot permission intersection for interactive calls.
    let mut on_behalf_of_name: Option<String> = None;
    if let Some(uid) = req.on_behalf_of {
        let urow = sqlx::query(
            "SELECT role, seat_tier, status, name FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(bot.tenant_id.0)
        .bind(uid.0)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(urow) = urow else {
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::HumanInactive,
                rule: "human.not_found".into(),
            });
        };
        if urow.get::<String, _>("status") != "active" {
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::HumanInactive,
                rule: "human.inactive".into(),
            });
        }
        on_behalf_of_name = Some(urow.get("name"));
        let role = Role::parse(&urow.get::<String, _>("role"))?;
        if let Some(perm) = required_user_permission(&req.capability) {
            // The person's effective permissions, not their role's defaults:
            // seat tier, per-user overrides and org hard-denies all narrow
            // what a bot may do in their name.
            let seat_tier = bp_ent_core::SeatTier::parse(&urow.get::<String, _>("seat_tier"))?;
            let (perms, _) = bp_ent_core::user_policy::resolve_principal_policy(
                tx,
                bot.tenant_id,
                uid,
                role,
                seat_tier,
            )
            .await?;
            if !perms.contains(&perm) {
                return Ok(AdmitOutcome::Denied {
                    reason: AdmissionDenialReason::HumanLacksPermission,
                    rule: format!("human.lacks.{}", perm.scope()),
                });
            }
        }
    }

    // 3. Evaluate active bot_grants (most specific resource first, deny > approve > allow, default deny).
    let grant_rows = sqlx::query(
        "SELECT id, capability, resource_kind, resource, effect \
         FROM bot_grants \
         WHERE tenant_id = $1 AND bot_id = $2 \
           AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .fetch_all(&mut **tx)
    .await?;

    let mut best_spec = 0u8;
    let mut best_effect: Option<(String, Uuid)> = None;
    for r in grant_rows {
        let g_id: Uuid = r.get("id");
        let g_cap: String = r.get("capability");
        let g_kind: String = r.get("resource_kind");
        let g_res: String = r.get("resource");
        let g_eff: String = r.get("effect");
        let Some(spec) = match_grant_specificity(
            &g_cap,
            &g_kind,
            &g_res,
            &req.capability,
            &req.resource_kind,
            &req.resource,
        ) else {
            continue;
        };
        let rank = |e: &str| match e {
            "deny" => 3u8,
            "approve" => 2,
            "allow" => 1,
            _ => 0,
        };
        if spec > best_spec
            || (spec == best_spec && best_effect.as_ref().is_none_or(|(cur, _)| rank(&g_eff) > rank(cur)))
        {
            best_spec = spec;
            best_effect = Some((g_eff, g_id));
        }
    }

    let actor = BotAuditActor {
        tenant_id: bot.tenant_id,
        bot_id: bot.bot_id,
        bot_name: lease.get("bot_name"),
        machine_id: bot.machine_id,
        machine_name: req.machine_name.clone(),
        term: bot.term,
        on_behalf_of: req.on_behalf_of,
        on_behalf_of_name,
    };

    match best_effect {
        None => {
            audit::append_bot(
                tx,
                &actor,
                "bot.act_denied",
                &format!("{}:{}", req.resource_kind, req.resource),
                serde_json::json!({ "cap": req.capability, "reason": AdmissionDenialReason::BotLacksGrant.as_str() }),
            )
            .await?;
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::BotLacksGrant,
                rule: "default.deny".into(),
            });
        }
        Some((ref eff, gid)) if eff == "deny" => {
            audit::append_bot(
                tx,
                &actor,
                "bot.act_denied",
                &format!("{}:{}", req.resource_kind, req.resource),
                serde_json::json!({ "cap": req.capability, "grantId": gid, "reason": AdmissionDenialReason::GrantExplicitlyDenied.as_str() }),
            )
            .await?;
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::GrantExplicitlyDenied,
                rule: format!("grant:{gid}"),
            });
        }
        Some((ref eff, _)) if eff == "approve" => {
            let subject = format!("bot:{}:{}:{}:{}", bot.bot_id, req.capability, req.resource_kind, req.resource);
            let what_changes = req
                .summary
                .get("whatChanges")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({ "key": format!("bot.cap.{}", req.capability), "resource": req.resource }));
            let approval = policy::require_approval_for_bot(
                tx,
                &actor,
                GateKind::BotAction {
                    capability: req.capability.clone(),
                },
                &subject,
                &req.resource,
                what_changes,
                req.summary.clone(),
                true,
            )
            .await?;
            match approval {
                Approval::Approved { .. } | Approval::NotRequired => {}
                Approval::Pending { request_id } => {
                    return Ok(AdmitOutcome::PendingApproval { request_id });
                }
                Approval::Rejected { request_id, .. } => {
                    return Ok(AdmitOutcome::Denied {
                        reason: AdmissionDenialReason::GrantExplicitlyDenied,
                        rule: format!("approval:{request_id}:rejected"),
                    });
                }
            }
        }
        _ => {}
    }

    // 3b. For `workspace.wake` from a Bot Home, ALWAYS require and verify an
    // authoritative server-side credit reservation (same tenant, balance, cap)
    // BEFORE inserting `bot_action_admissions`. Never allow bare fallthrough.
    if req.capability == "workspace.wake" {
        let Some(res) = wake_reservation else {
            audit::append_bot(
                tx,
                &actor,
                "bot.act_denied",
                &format!("{}:{}", req.resource_kind, req.resource),
                serde_json::json!({
                    "cap": req.capability,
                    "reason": AdmissionDenialReason::InsufficientCredits.as_str(),
                    "rule": "credits.reservation_required",
                }),
            )
            .await?;
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::InsufficientCredits,
                rule: "credits.reservation_required".into(),
            });
        };
        if let Err((reason, rule)) =
            check_workspace_wake_reservation_for_tenant(bot.tenant_id, res)
        {
            audit::append_bot(
                tx,
                &actor,
                "bot.act_denied",
                &format!("{}:{}", req.resource_kind, req.resource),
                serde_json::json!({
                    "cap": req.capability,
                    "workspaceVmId": res.workspace_vm_id,
                    "reserveCredits": res.reserve_credits,
                    "availableCredits": res.available_credits,
                    "reason": reason.as_str(),
                    "rule": rule,
                }),
            )
            .await?;
            return Ok(AdmitOutcome::Denied { reason, rule });
        }
    }

    // 4. Transactional idempotency + `outcome_unknown` check in `bot_action_admissions`.
    let existing = sqlx::query(
        "SELECT admission_id, input_digest, status, term, expires_at \
         FROM bot_action_admissions \
         WHERE tenant_id = $1 AND bot_id = $2 AND action_id = $3 FOR UPDATE",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .bind(&req.action_id)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(ex) = existing {
        let ex_dig: Vec<u8> = ex.get("input_digest");
        if ex_dig.as_slice() != req.input_digest.as_slice() {
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::DigestMismatch,
                rule: "admission.digest_mismatch".into(),
            });
        }
        let ex_status: String = ex.get("status");
        if ex_status == "outcome_unknown" {
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::OutcomeUnknownNoAutoRetry,
                rule: "admission.outcome_unknown".into(),
            });
        }
        // A finished action is never handed out again: re-admitting it would
        // invite the bot to carry out a completed side effect a second time.
        if matches!(ex_status.as_str(), "succeeded" | "failed" | "cancelled") {
            return Ok(AdmitOutcome::Denied {
                reason: AdmissionDenialReason::AlreadyCompleted,
                rule: format!("admission.{ex_status}"),
            });
        }
        return Ok(AdmitOutcome::Admitted {
            admission_id: ex.get("admission_id"),
            term: ex.get("term"),
            expires_at: ex.get("expires_at"),
        });
    }

    let admission_id = Uuid::new_v4();
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(ADMISSION_TTL_SECS);
    sqlx::query(
        "INSERT INTO bot_action_admissions \
         (tenant_id, bot_id, action_id, admission_id, machine_id, term, input_digest, capability, resource_kind, resource, on_behalf_of, status, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'reserved', $12)",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .bind(&req.action_id)
    .bind(admission_id)
    .bind(bot.machine_id)
    .bind(bot.term)
    .bind(req.input_digest.as_slice())
    .bind(&req.capability)
    .bind(&req.resource_kind)
    .bind(&req.resource)
    .bind(req.on_behalf_of.map(|u| u.0))
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;

    audit::append_bot(
        tx,
        &actor,
        "bot.act_admitted",
        &format!("{}:{}", req.resource_kind, req.resource),
        serde_json::json!({
            "admissionId": admission_id,
            "actionId": req.action_id,
            "cap": req.capability,
        }),
    )
    .await?;

    Ok(AdmitOutcome::Admitted {
        admission_id,
        term: bot.term,
        expires_at,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ApprovalScope {
    Once,
    UntilTime { until: OffsetDateTime },
    ThisProject { until: Option<OffsetDateTime> },
}

/// Convert an approved bot request with a chosen time-boxed/project scope into an
/// active `bot_grants` row (with `granted_by` and `expires_at`), so subsequent matching
/// requests inside the window succeed without re-asking and requests after `expires_at`
/// automatically require approval again.
#[allow(clippy::too_many_arguments)]
pub async fn apply_scoped_approval_grant(
    tx: &mut Tx,
    tenant: TenantId,
    bot_id: Uuid,
    approver_id: UserId,
    capability: &str,
    resource_kind: &str,
    resource: &str,
    scope: &ApprovalScope,
) -> Result<Option<Uuid>> {
    let expires_at = match scope {
        ApprovalScope::Once => return Ok(None),
        ApprovalScope::UntilTime { until } => Some(*until),
        ApprovalScope::ThisProject { until } => *until,
    };
    if let Some(exp) = expires_at {
        let now = OffsetDateTime::now_utc();
        if exp <= now {
            return Err(Error::invalid("approval grant expiry must be in the future"));
        }
        if exp > now + Duration::days(90) {
            return Err(Error::invalid("approval grant expiry cannot exceed 90 days"));
        }
    }
    let grant_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO bot_grants (id, tenant_id, bot_id, capability, resource_kind, resource, effect, granted_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'allow', $7, $8)",
    )
    .bind(grant_id)
    .bind(tenant.0)
    .bind(bot_id)
    .bind(capability)
    .bind(resource_kind)
    .bind(resource)
    .bind(approver_id.0)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(Some(grant_id))
}

/// Admin/member routes for listing, creating and revoking per-bot capability grants
/// (`GET`/`POST /v1/bots/{id}/grants`, `DELETE /v1/bots/{id}/grants/{grant_id}`).
pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/bots/{id}/grants", get(list_bot_grants).post(create_bot_grant))
        .route("/v1/bots/{id}/grants/{grant_id}", delete(revoke_bot_grant))
        .with_state(ctx)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantedByOut {
    id: Uuid,
    name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceRefOut {
    kind: String,
    id: String,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BotGrantOut {
    id: Uuid,
    bot_id: Uuid,
    capability: String,
    resource_kind: String,
    resource: String,
    resource_ref: ResourceRefOut,
    effect: String,
    granted_by: GrantedByOut,
    created_at: String,
    expires_at: Option<String>,
    until_revoked: bool,
    revoked_at: Option<String>,
}

async fn list_bot_grants(
    State(ctx): State<AppCtx>,
    p: Principal,
    Path(bot_id): Path<Uuid>,
) -> Result<Json<Vec<BotGrantOut>>> {
    p.require(Permission::BotsOperate)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = sqlx::query(
        "SELECT g.id, g.bot_id, g.capability, g.resource_kind, g.resource, g.effect, \
                g.granted_by, u.name AS granted_by_name, g.created_at, g.expires_at, g.revoked_at \
         FROM bot_grants g \
         LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id = g.granted_by \
         WHERE g.tenant_id = $1 AND g.bot_id = $2 ORDER BY g.created_at DESC",
    )
    .bind(p.tenant_id.0)
    .bind(bot_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(rows.iter().map(grant_out).collect()))
}

fn grant_out(r: &sqlx::postgres::PgRow) -> BotGrantOut {
    let exp: Option<OffsetDateTime> = r.get("expires_at");
    let rev: Option<OffsetDateTime> = r.get("revoked_at");
    let rk: String = r.get("resource_kind");
    let res: String = r.get("resource");
    BotGrantOut {
        id: r.get("id"),
        bot_id: r.get("bot_id"),
        capability: r.get("capability"),
        resource_ref: ResourceRefOut {
            kind: rk.clone(),
            id: res.clone(),
            name: res.clone(),
        },
        resource_kind: rk,
        resource: res,
        effect: r.get("effect"),
        granted_by: GrantedByOut {
            id: r.get("granted_by"),
            name: r.get("granted_by_name"),
        },
        created_at: crate::common::rfc3339(r.get("created_at")),
        until_revoked: exp.is_none(),
        expires_at: crate::common::rfc3339_opt(exp),
        revoked_at: crate::common::rfc3339_opt(rev),
    }
}

/// Most standing grants one bot may hold at once (active, unexpired).
pub const MAX_ACTIVE_GRANTS_PER_BOT: i64 = 200;
/// Longest a time-boxed grant may run, matching scoped approval grants.
pub const MAX_GRANT_DAYS: i64 = 90;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateGrantReq {
    capability: String,
    resource_kind: String,
    resource: String,
    effect: String,
    #[serde(default)]
    expires_at: Option<String>,
}

fn grant_token_ok(s: &str, max: usize, extra: &[char]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(&c))
}

/// Validate the shape of a standing grant. `*` is a whole-field wildcard for
/// capability and resource kind; a resource may end in one `*` (prefix match).
/// A wildcard capability can only narrow a bot (`deny`): widening it would
/// hand out capabilities whose human permission nobody checked.
pub fn validate_grant_shape(
    capability: &str,
    resource_kind: &str,
    resource: &str,
    effect: &str,
) -> Result<()> {
    if !matches!(effect, "allow" | "deny" | "approve") {
        return Err(Error::invalid("effect must be allow, deny or approve"));
    }
    if capability != "*" && !grant_token_ok(capability, 80, &['.', '_', '-']) {
        return Err(Error::invalid("capability must be a dotted lowercase name or *"));
    }
    if capability == "*" && effect != "deny" {
        return Err(Error::invalid("a wildcard capability may only be denied"));
    }
    if resource_kind != "*" && !grant_token_ok(resource_kind, 40, &['_', '-']) {
        return Err(Error::invalid("resourceKind must be a lowercase name or *"));
    }
    let body = resource.strip_suffix('*').unwrap_or(resource);
    if resource.is_empty()
        || resource.len() > 240
        || body.contains('*')
        || resource.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::invalid(
            "resource must be 1-240 visible characters with at most one trailing *",
        ));
    }
    Ok(())
}

/// Give a bot a standing capability grant (`allow`, `approve` = ask a person
/// each time, or `deny`). The granter needs `bots:grant` and, to widen the bot
/// (`allow`/`approve`), must hold the human permission behind the capability
/// themself: nobody hands a bot authority they do not have.
async fn create_bot_grant(
    State(ctx): State<AppCtx>,
    p: Principal,
    Path(bot_id): Path<Uuid>,
    Json(req): Json<CreateGrantReq>,
) -> Result<(StatusCode, Json<BotGrantOut>)> {
    p.require(Permission::BotsGrant)?;
    p.require_interactive()?;
    validate_grant_shape(&req.capability, &req.resource_kind, &req.resource, &req.effect)?;
    if req.effect != "deny" {
        if let Some(perm) = required_user_permission(&req.capability) {
            p.require(perm)?;
        }
    }
    let now = OffsetDateTime::now_utc();
    let expires_at = match req.expires_at.as_deref() {
        None => None,
        Some(raw) => {
            let ts = OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
                .map_err(|_| Error::invalid("expiresAt must be an RFC 3339 timestamp"))?;
            if ts <= now {
                return Err(Error::invalid("expiresAt must be in the future"));
            }
            if ts > now + Duration::days(MAX_GRANT_DAYS) {
                return Err(Error::invalid("expiresAt cannot be more than 90 days away"));
            }
            Some(ts)
        }
    };

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    // Lock the bot row: serializes concurrent grants so the cap below holds.
    sqlx::query("SELECT id FROM org_bots WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(p.tenant_id.0)
        .bind(bot_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bot_grants WHERE tenant_id = $1 AND bot_id = $2 \
           AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(p.tenant_id.0)
    .bind(bot_id)
    .fetch_one(&mut *tx)
    .await?;
    if active >= MAX_ACTIVE_GRANTS_PER_BOT {
        return Err(Error::conflict("this bot already has the maximum number of active grants"));
    }
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM bot_grants WHERE tenant_id = $1 AND bot_id = $2 \
           AND capability = $3 AND resource_kind = $4 AND resource = $5 AND effect = $6 \
           AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()))",
    )
    .bind(p.tenant_id.0)
    .bind(bot_id)
    .bind(&req.capability)
    .bind(&req.resource_kind)
    .bind(&req.resource)
    .bind(&req.effect)
    .fetch_one(&mut *tx)
    .await?;
    if duplicate {
        return Err(Error::conflict("an identical active grant already exists"));
    }

    let grant_id = Uuid::new_v4();
    let row = sqlx::query(
        "WITH g AS (INSERT INTO bot_grants \
           (id, tenant_id, bot_id, capability, resource_kind, resource, effect, granted_by, expires_at) \
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
           RETURNING id, tenant_id, bot_id, capability, resource_kind, resource, effect, \
                     granted_by, created_at, expires_at, revoked_at) \
         SELECT g.id, g.bot_id, g.capability, g.resource_kind, g.resource, g.effect, \
                g.granted_by, u.name AS granted_by_name, g.created_at, g.expires_at, g.revoked_at \
         FROM g LEFT JOIN users u ON u.tenant_id = g.tenant_id AND u.id = g.granted_by",
    )
    .bind(grant_id)
    .bind(p.tenant_id.0)
    .bind(bot_id)
    .bind(&req.capability)
    .bind(&req.resource_kind)
    .bind(&req.resource)
    .bind(&req.effect)
    .bind(p.user_id.0)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &p,
        "bot.grant_created",
        &format!("bot:{bot_id}:grant:{grant_id}"),
        serde_json::json!({
            "botId": bot_id,
            "grantId": grant_id,
            "cap": req.capability,
            "resourceKind": req.resource_kind,
            "resource": req.resource,
            "effect": req.effect,
            "expiresAt": crate::common::rfc3339_opt(expires_at),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(grant_out(&row))))
}

async fn revoke_bot_grant(
    State(ctx): State<AppCtx>,
    p: Principal,
    Path((bot_id, grant_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    p.require(Permission::BotsGrant)?;
    p.require_interactive()?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let res = sqlx::query(
        "UPDATE bot_grants SET revoked_at = now() \
         WHERE tenant_id = $1 AND bot_id = $2 AND id = $3 AND revoked_at IS NULL",
    )
    .bind(p.tenant_id.0)
    .bind(bot_id)
    .bind(grant_id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    audit::append(
        &mut tx,
        &p,
        "bot.grant_revoked",
        &format!("bot:{bot_id}:grant:{grant_id}"),
        serde_json::json!({ "botId": bot_id, "grantId": grant_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone)]
struct VmMtlsState {
    ctx: AppCtx,
    credits: std::sync::Arc<dyn CreditBalanceLookup>,
}

/// Mount the remote-hub mTLS bot runtime routes (`POST /v1/relay/vm/bots/lease`,
/// `POST /v1/relay/vm/bots/act`). Mount ONLY on the mTLS listener that injects
/// `VerifiedBoatIdentity`. `workspace.wake` is checked against the sponsor's
/// authoritative `workspace_credit_accounts` row via [`PgCreditLookup`].
pub fn vm_mtls_router(ctx: AppCtx) -> Router {
    let credits = std::sync::Arc::new(PgCreditLookup::new(ctx.db.clone()));
    vm_mtls_router_with_credits(ctx, credits)
}

/// Mount the remote-hub mTLS bot runtime routes with an authoritative
/// server-side [`CreditBalanceLookup`] for `workspace.wake` reservations.
pub fn vm_mtls_router_with_credits(
    ctx: AppCtx,
    credits: std::sync::Arc<dyn CreditBalanceLookup>,
) -> Router {
    let state = VmMtlsState { ctx, credits };
    Router::new()
        .route("/v1/relay/vm/bots/lease", post(handle_vm_lease))
        .route("/v1/relay/vm/bots/act", post(handle_vm_act))
        .route("/v1/relay/vm/bots/act/outcome", post(handle_vm_act_outcome))
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VmLeaseReq {
    bot_id: Uuid,
    op: String,
    expect_term: i64,
    #[serde(default)]
    to: Option<Uuid>,
    #[serde(default)]
    machine_name: Option<String>,
}

/// What the mTLS caller may still do. TLS proves the certificate was issued;
/// this proves it was not revoked or outlived, that its organization is active,
/// and that its VM still exists in `provisioning`/`running` (the same rule as `vm_sync`, `vm_pairing` and
/// `hub_sync`). Returns the VM's assigned user, the only human this VM may
/// act for.
async fn live_vm_binding(tx: &mut Tx, id: &VerifiedBoatIdentity) -> Result<Option<Uuid>> {
    let row = sqlx::query(
        "SELECT b.state, b.assigned_user_id, \
                (SELECT o.status = 'active' FROM tenants o WHERE o.id = b.tenant_id) AS org_ok, \
                (SELECT c.revoked_at IS NULL AND c.expires_at > now() FROM boat_device_certs c \
                  WHERE c.tenant_id = b.tenant_id AND c.vm_id = b.id AND c.serial_hex = $3) AS cert_ok \
         FROM boat_vms b WHERE b.tenant_id = $1 AND b.id = $2",
    )
    .bind(id.tenant_id.0)
    .bind(id.vm_id)
    .bind(&id.serial_hex)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Err(Error::Forbidden);
    };
    if !matches!(row.get::<String, _>("state").as_str(), "provisioning" | "running") {
        return Err(Error::Forbidden);
    }
    if row.get::<Option<bool>, _>("cert_ok") != Some(true) || row.get::<Option<bool>, _>("org_ok") != Some(true) {
        return Err(Error::Unauthorized);
    }
    Ok(row.get("assigned_user_id"))
}

/// The human a VM-side bot call acts for (or spends credits of). Never what the
/// VM says alone: a VM assigned to a person acts only for that person (an absent
/// value means them, so the `human ∩ bot` leg always applies); an unassigned,
/// org-managed VM acts for no one but the bot's own grants.
pub fn bind_vm_human(assigned: Option<Uuid>, asserted: Option<Uuid>) -> Result<Option<Uuid>> {
    match (assigned, asserted) {
        (Some(owner), None) => Ok(Some(owner)),
        (Some(owner), Some(u)) if u == owner => Ok(Some(owner)),
        (None, None) => Ok(None),
        _ => Err(Error::Forbidden),
    }
}

async fn handle_vm_lease(
    State(state): State<VmMtlsState>,
    ident: Option<Extension<VerifiedBoatIdentity>>,
    Json(req): Json<VmLeaseReq>,
) -> Result<Json<serde_json::Value>> {
    let Extension(id) = ident.ok_or(Error::Unauthorized)?;
    let machine_name = req.machine_name.as_deref().unwrap_or("remote-hub");
    let mut tx = state.ctx.db.tenant_tx(id.tenant_id).await?;
    live_vm_binding(&mut tx, &id).await?;
    let resp = match req.op.as_str() {
        "claim" => {
            let (out, tok) = claim_lease(
                &mut tx,
                id.tenant_id,
                req.bot_id,
                id.vm_id,
                machine_name,
                &id.serial_hex,
                req.expect_term,
            )
            .await?;
            serde_json::json!({
                "term": out.term,
                "state": out.state,
                "ttlMs": out.ttl_ms,
                "token": tok.expose(),
            })
        }
        "renew" => {
            let out = renew_lease(
                &mut tx,
                id.tenant_id,
                req.bot_id,
                id.vm_id,
                &id.serial_hex,
                req.expect_term,
            )
            .await?;
            serde_json::json!({
                "term": out.term,
                "state": out.state,
                "ttlMs": out.ttl_ms,
            })
        }
        "offer" => {
            let target = req.to.ok_or_else(|| Error::invalid("offer requires `to` machine id"))?;
            let out = offer_lease(
                &mut tx,
                id.tenant_id,
                req.bot_id,
                id.vm_id,
                machine_name,
                target,
                req.expect_term,
            )
            .await?;
            serde_json::json!({
                "term": out.term,
                "state": out.state,
            })
        }
        _ => return Err(Error::invalid("unsupported lease op")),
    };
    tx.commit().await?;
    Ok(Json(resp))
}

/// Untrusted wire payload for `workspace.wake`. Intentionally contains ONLY
/// intent (`workspace_vm_id`, `reserve_credits`, `sponsor_user_id`) — never
/// `sponsor_tenant_id`, `available_credits`, or `spend_cap_credits`, which are
/// resolved strictly server-side from the authenticated tenant and credit store.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmWorkspaceWakeReq {
    pub workspace_vm_id: Uuid,
    pub reserve_credits: i64,
    #[serde(default)]
    pub sponsor_user_id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VmActReq {
    action_id: String,
    input_digest_hex: String,
    capability: String,
    resource_kind: String,
    resource: String,
    #[serde(default)]
    machine_name: Option<String>,
    #[serde(default)]
    on_behalf_of: Option<Uuid>,
    #[serde(default)]
    summary: serde_json::Value,
    #[serde(default)]
    workspace_wake: Option<VmWorkspaceWakeReq>,
}

/// A bot may only spend the credits of the person it is acting for right now.
/// The sponsor named on the wire must therefore be the `onBehalfOf` human,
/// whose standing and `bots:operate` permission admission then verifies; a
/// bot acting on its own, or naming anyone else, has no credits to commit.
pub fn check_wake_sponsor(
    wake_req: Option<&VmWorkspaceWakeReq>,
    on_behalf_of: Option<Uuid>,
) -> std::result::Result<(), (AdmissionDenialReason, String)> {
    let Some(wake) = wake_req else {
        return Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.reservation_required".into(),
        ));
    };
    match (wake.sponsor_user_id, on_behalf_of) {
        (Some(sponsor), Some(human)) if sponsor == human => Ok(()),
        _ => Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.sponsor_must_be_acting_human".into(),
        )),
    }
}

/// Resolve an untrusted wire `VmWorkspaceWakeReq` into an authoritative
/// [`WorkspaceWakeReservation`] using the authenticated `bot_tenant_id` and
/// server-side [`CreditBalanceLookup`]. Fails closed if the request is missing
/// or no authoritative balance snapshot is available.
pub async fn resolve_workspace_wake_reservation(
    credits: &dyn CreditBalanceLookup,
    bot_tenant_id: TenantId,
    wake_req: Option<&VmWorkspaceWakeReq>,
) -> Result<std::result::Result<WorkspaceWakeReservation, (AdmissionDenialReason, String)>> {
    let Some(wake) = wake_req else {
        return Ok(Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.reservation_required".into(),
        )));
    };
    let sponsor_user = wake.sponsor_user_id.map(UserId);
    let Some(snap) = credits
        .lookup_sponsor_credits(bot_tenant_id, sponsor_user)
        .await?
    else {
        return Ok(Err((
            AdmissionDenialReason::InsufficientCredits,
            "credits.balance_lookup_unavailable".into(),
        )));
    };
    Ok(Ok(WorkspaceWakeReservation {
        workspace_vm_id: wake.workspace_vm_id,
        sponsor_tenant_id: bot_tenant_id,
        sponsor_user_id: sponsor_user,
        reserve_credits: wake.reserve_credits,
        available_credits: snap.available_credits,
        spend_cap_credits: snap.spend_cap_credits,
        spent_this_period_credits: snap.spent_this_period_credits,
    }))
}

async fn handle_vm_act(
    State(state): State<VmMtlsState>,
    ident: Option<Extension<VerifiedBoatIdentity>>,
    headers: HeaderMap,
    Json(req): Json<VmActReq>,
) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let Extension(id) = ident.ok_or(Error::Unauthorized)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Error::Unauthorized)?;
    if !bot_token::looks_like(bearer) {
        return Err(Error::Unauthorized);
    }
    let mut req = req;
    // Bind the human (and any credit sponsor) to this VM's assigned user
    // before anything is resolved on their behalf.
    {
        let mut tx = state.ctx.db.tenant_tx(id.tenant_id).await?;
        let assigned = live_vm_binding(&mut tx, &id).await?;
        tx.commit().await?;
        req.on_behalf_of = bind_vm_human(assigned, req.on_behalf_of)?;
        if let Some(wake) = req.workspace_wake.as_mut() {
            wake.sponsor_user_id = bind_vm_human(assigned, wake.sponsor_user_id)?;
        }
    }
    let raw_dig = hex::decode(&req.input_digest_hex).map_err(|_| Error::invalid("invalid inputDigestHex"))?;
    let input_digest: [u8; 32] = raw_dig
        .try_into()
        .map_err(|_| Error::invalid("inputDigestHex must be 32 bytes"))?;

    // For `workspace.wake`, resolve authoritative credit balance server-side
    // BEFORE entering the serial DB transaction (fail-closed if missing/unavailable).
    let resolved_wake = if req.capability == "workspace.wake" {
        let resolved = match check_wake_sponsor(req.workspace_wake.as_ref(), req.on_behalf_of) {
            Err(denied) => Err(denied),
            Ok(()) => {
                resolve_workspace_wake_reservation(
                    state.credits.as_ref(),
                    id.tenant_id,
                    req.workspace_wake.as_ref(),
                )
                .await?
            }
        };
        match resolved {
            Ok(res) => Some(res),
            Err((reason, rule)) => {
                return Ok((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "decision": "denied",
                        "reasonCode": reason.as_str(),
                        "rule": rule,
                    })),
                ));
            }
        }
    } else {
        None
    };

    // Single serial transaction: verify `bpe_b_...` credential AND lock `bot_leases ... FOR UPDATE`
    // AND evaluate `human ∩ bot` / `bot_grants` / `bot_action_admissions` atomically!
    let mut tx = state.ctx.db.tenant_tx(id.tenant_id).await?;
    // Re-checked in the serial transaction: a revoke or reassignment since the
    // binding above wins.
    if bind_vm_human(live_vm_binding(&mut tx, &id).await?, req.on_behalf_of).is_err() {
        return Err(Error::Forbidden);
    }
    let bot = bot_token::verify_in_tx(&mut tx, id.tenant_id, bearer).await?;
    if bot.tenant_id != id.tenant_id || bot.machine_id != id.vm_id || bot.cert_serial != id.serial_hex {
        return Err(Error::Unauthorized);
    }
    let admit_req = AdmitActionRequest {
        action_id: req.action_id,
        input_digest,
        capability: req.capability,
        resource_kind: req.resource_kind,
        resource: req.resource,
        machine_name: req.machine_name.unwrap_or_else(|| "remote-hub".into()),
        on_behalf_of: req.on_behalf_of.map(UserId),
        summary: req.summary,
    };
    let out = match resolved_wake.as_ref() {
        Some(res) => admit_workspace_wake(&mut tx, &bot, &admit_req, res).await?,
        None => admit_action(&mut tx, &bot, &admit_req).await?,
    };
    tx.commit().await?;

    Ok(match out {
        AdmitOutcome::Admitted {
            admission_id,
            term,
            expires_at,
        } => (
            StatusCode::OK,
            Json(serde_json::json!({
                "decision": "admitted",
                "admissionId": admission_id,
                "term": term,
                "expiresAtMs": (expires_at.unix_timestamp_nanos() / 1_000_000) as i64,
            })),
        ),
        AdmitOutcome::PendingApproval { request_id } => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "decision": "pending_approval",
                "requestId": request_id,
            })),
        ),
        AdmitOutcome::Denied { reason, rule } => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "decision": "denied",
                "reasonCode": reason.as_str(),
                "rule": rule,
            })),
        ),
    })
}

/// What a bot may report about an admitted action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl ActionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionOutcome::Running => "running",
            ActionOutcome::Succeeded => "succeeded",
            ActionOutcome::Failed => "failed",
            ActionOutcome::Cancelled => "cancelled",
        }
    }
}

/// Record what became of an admitted action, inside the transaction that
/// verified the bot's live lease credential.
///
/// Only the lease term that was admitted may report on it; anything admitted
/// under an earlier term was already marked `outcome_unknown` at takeover.
/// `reserved -> running -> succeeded | failed | cancelled` (a terminal outcome
/// may skip `running`). Repeating the recorded status is a no-op; any other
/// change to a finished action is a conflict. `running` must arrive before
/// the admission expires; a terminal outcome is accepted whenever it is true.
/// Returns the recorded status.
pub async fn report_action_outcome(
    tx: &mut Tx,
    bot: &BotPrincipal,
    action_id: &str,
    admission_id: Uuid,
    outcome: ActionOutcome,
    machine_name: &str,
) -> Result<&'static str> {
    let row = sqlx::query(
        "SELECT admission_id, machine_id, term, status, capability, resource_kind, resource, \
                on_behalf_of, (expires_at > now()) AS fresh \
         FROM bot_action_admissions \
         WHERE tenant_id = $1 AND bot_id = $2 AND action_id = $3 FOR UPDATE",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .bind(action_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    if row.get::<Uuid, _>("admission_id") != admission_id {
        return Err(Error::NotFound);
    }
    if row.get::<Uuid, _>("machine_id") != bot.machine_id || row.get::<i64, _>("term") != bot.term {
        return Err(Error::conflict("action was admitted under another lease term"));
    }
    let current: String = row.get("status");
    let next = outcome.as_str();
    if current == next {
        return Ok(next);
    }
    let allowed = match current.as_str() {
        "reserved" => outcome != ActionOutcome::Running || row.get::<bool, _>("fresh"),
        "running" => outcome != ActionOutcome::Running,
        _ => false,
    };
    if !allowed {
        return Err(Error::conflict(format!(
            "action is {current} and cannot become {next}"
        )));
    }
    sqlx::query(
        "UPDATE bot_action_admissions SET status = $4 \
         WHERE tenant_id = $1 AND bot_id = $2 AND action_id = $3",
    )
    .bind(bot.tenant_id.0)
    .bind(bot.bot_id)
    .bind(action_id)
    .bind(next)
    .execute(&mut **tx)
    .await?;
    if outcome != ActionOutcome::Running {
        let on_behalf_of: Option<Uuid> = row.get("on_behalf_of");
        let actor = BotAuditActor {
            tenant_id: bot.tenant_id,
            bot_id: bot.bot_id,
            bot_name: bot.bot_name.clone(),
            machine_id: bot.machine_id,
            machine_name: machine_name.to_string(),
            term: bot.term,
            on_behalf_of: on_behalf_of.map(UserId),
            on_behalf_of_name: None,
        };
        audit::append_bot(
            tx,
            &actor,
            &format!("bot.act_{next}"),
            &format!(
                "{}:{}",
                row.get::<String, _>("resource_kind"),
                row.get::<String, _>("resource")
            ),
            serde_json::json!({
                "admissionId": admission_id,
                "actionId": action_id,
                "cap": row.get::<String, _>("capability"),
            }),
        )
        .await?;
    }
    Ok(next)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VmActOutcomeReq {
    action_id: String,
    admission_id: Uuid,
    status: ActionOutcome,
    #[serde(default)]
    machine_name: Option<String>,
}

async fn handle_vm_act_outcome(
    State(state): State<VmMtlsState>,
    ident: Option<Extension<VerifiedBoatIdentity>>,
    headers: HeaderMap,
    Json(req): Json<VmActOutcomeReq>,
) -> Result<Json<serde_json::Value>> {
    let Extension(id) = ident.ok_or(Error::Unauthorized)?;
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Error::Unauthorized)?;
    if !bot_token::looks_like(bearer) {
        return Err(Error::Unauthorized);
    }
    let mut tx = state.ctx.db.tenant_tx(id.tenant_id).await?;
    live_vm_binding(&mut tx, &id).await?;
    let bot = bot_token::verify_in_tx(&mut tx, id.tenant_id, bearer).await?;
    if bot.tenant_id != id.tenant_id || bot.machine_id != id.vm_id || bot.cert_serial != id.serial_hex {
        return Err(Error::Unauthorized);
    }
    let status = report_action_outcome(
        &mut tx,
        &bot,
        &req.action_id,
        req.admission_id,
        req.status,
        req.machine_name.as_deref().unwrap_or("remote-hub"),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({
        "actionId": req.action_id,
        "admissionId": req.admission_id,
        "status": status,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_human_is_bound_to_the_assigned_user() {
        let owner = Uuid::new_v4();
        let admin = Uuid::new_v4();
        // Assigned VM: absent means the owner; the owner is accepted; anyone else is refused.
        assert_eq!(bind_vm_human(Some(owner), None).unwrap(), Some(owner));
        assert_eq!(bind_vm_human(Some(owner), Some(owner)).unwrap(), Some(owner));
        assert_eq!(bind_vm_human(Some(owner), Some(admin)).unwrap_err().status(), StatusCode::FORBIDDEN);
        // Unassigned (org-managed) VM: acts for no human, and may not name one.
        assert_eq!(bind_vm_human(None, None).unwrap(), None);
        assert_eq!(bind_vm_human(None, Some(admin)).unwrap_err().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn workspace_wake_reservation_enforces_balance_and_spend_cap() {
        let base = WorkspaceWakeReservation {
            workspace_vm_id: Uuid::new_v4(),
            sponsor_tenant_id: TenantId::new(),
            sponsor_user_id: Some(UserId::new()),
            reserve_credits: 20,
            available_credits: 450,
            spend_cap_credits: Some(500),
            spent_this_period_credits: 100,
        };
        assert!(check_workspace_wake_reservation(&base).is_ok());
        assert_eq!(
            required_user_permission("workspace.wake"),
            Some(Permission::BotsOperate)
        );

        let low_balance = WorkspaceWakeReservation {
            available_credits: 10,
            ..base.clone()
        };
        assert_eq!(
            check_workspace_wake_reservation(&low_balance),
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.insufficient_balance".into()
            ))
        );

        let over_cap = WorkspaceWakeReservation {
            spent_this_period_credits: 490,
            ..base.clone()
        };
        assert_eq!(
            check_workspace_wake_reservation(&over_cap),
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.spend_cap_exceeded".into()
            ))
        );

        let zero_reserve = WorkspaceWakeReservation {
            reserve_credits: 0,
            ..base.clone()
        };
        assert_eq!(
            check_workspace_wake_reservation(&zero_reserve),
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.reservation_must_be_positive".into()
            ))
        );

        // Cross-tenant sponsor_tenant_id MUST be rejected.
        let other_tenant = TenantId::new();
        assert_eq!(
            check_workspace_wake_reservation_for_tenant(other_tenant, &base),
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.cross_tenant_sponsor_forbidden".into()
            ))
        );
    }

    #[tokio::test]
    async fn workspace_wake_resolution_fails_closed_when_missing_or_unconfigured() {
        let tenant = TenantId::new();
        let lookup = FailClosedCreditLookup;

        // Missing workspace_wake payload must be denied (never fall through).
        let missing = resolve_workspace_wake_reservation(&lookup, tenant, None)
            .await
            .unwrap();
        assert_eq!(
            missing,
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.reservation_required".into()
            ))
        );

        // Unconfigured balance lookup must fail closed even with a valid wire payload.
        let req = VmWorkspaceWakeReq {
            workspace_vm_id: Uuid::new_v4(),
            reserve_credits: 20,
            sponsor_user_id: Some(Uuid::new_v4()),
        };
        let unconfigured = resolve_workspace_wake_reservation(&lookup, tenant, Some(&req))
            .await
            .unwrap();
        assert_eq!(
            unconfigured,
            Err((
                AdmissionDenialReason::InsufficientCredits,
                "credits.balance_lookup_unavailable".into()
            ))
        );
    }
}
