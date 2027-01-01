//! Credit-metered Cloud Workspace ledger, generation-scoped readiness receipts
//! (bound to server-issued `attempt_nonce`), atomic sponsor handoff, free 60s
//! save-and-drain, and idempotent Stripe settlement outbox.
//!
//! All database writes run through `bp_ent_core::Db::tenant_tx` under `bp_app`
//! with forced Row-Level Security.

use async_trait::async_trait;
use bp_ent_core::{Db, Error, Result, TenantId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

/// 1 credit = $0.01 = 1,000,000 microcredits.
pub const MICROCREDITS_PER_CREDIT: i64 = 1_000_000;
/// Standard Cloud Workspace (4 vCPU / 16 GiB): 40 credits/hr ($0.40/hr).
pub const STANDARD_WORKSPACE_CREDITS_PER_HOUR: i64 = 40;
/// Exact per-second microcredit rate for 40 credits/hr (11,111 µcr/s).
pub const STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC: i64 = 11_111;
/// Included free idle grace window before auto-sleep (10 minutes).
pub const FREE_IDLE_GRACE_SECS: i64 = 600;
/// Platform-funded save-and-drain checkpoint budget on cap hit or revocation (60 seconds).
pub const FREE_SAVE_DRAIN_BUDGET_SECS: i64 = 60;
/// Included durable S3 workspace storage per workspace (5 GB free).
pub const INCLUDED_S3_STORAGE_GB: i64 = 5;
/// Overage rate above included S3 storage ($0.05/GB-mo = 5 credits/GB-mo).
pub const S3_OVERAGE_CREDITS_PER_GB_MO: i64 = 5;

/// Classification of a Cloud Workspace metering interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntervalKind {
    Paid,
    IdleGrace,
    Outage,
    SaveDrain,
}

impl IntervalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Paid => "paid",
            Self::IdleGrace => "idle_grace",
            Self::Outage => "outage",
            Self::SaveDrain => "save_drain",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "paid" => Ok(Self::Paid),
            "idle_grace" => Ok(Self::IdleGrace),
            "outage" => Ok(Self::Outage),
            "save_drain" => Ok(Self::SaveDrain),
            _ => Err(Error::invalid("unknown workspace metering interval kind")),
        }
    }
}

/// Delivery state of a `workspace_settlement_outbox` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementStatus {
    Pending,
    Flushing,
    Flushed,
    Failed,
}

impl SettlementStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Flushing => "flushing",
            Self::Flushed => "flushed",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "flushing" => Ok(Self::Flushing),
            "flushed" => Ok(Self::Flushed),
            "failed" => Ok(Self::Failed),
            _ => Err(Error::invalid("unknown settlement outbox status")),
        }
    }
}

/// Server-issued launch/reconnect readiness attempt nonce.
/// Kept internal to the relay and readiness gate — never exposed to portal UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessAttempt {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub attempt_nonce: Uuid,
    pub expected_manifest_rev: i64,
    pub minted_at: OffsetDateTime,
    pub invalidated_at: Option<OffsetDateTime>,
    pub consumed_at: Option<OffsetDateTime>,
}

/// Guest readiness assertion submitted over authenticated mTLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReceiptSubmission {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub attempt_nonce: Uuid,
    pub expected_manifest_rev: i64,
    pub tool_name: String,
    pub tool_ready_ok: bool,
    pub cert_serial: String,
}

/// Verified and persisted generation-scoped readiness receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedReadinessReceipt {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub receipt_id: Uuid,
    pub attempt_nonce: Uuid,
    pub expected_manifest_rev: i64,
    pub tool_name: String,
    pub cert_serial: String,
    #[serde(with = "time::serde::rfc3339")]
    pub accepted_at: OffsetDateTime,
}

/// A single paid or free interval in `workspace_meter_intervals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterInterval {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub transition_id: Uuid,
    pub sponsor_tenant_id: TenantId,
    pub sponsor_user_id: Option<Uuid>,
    pub kind: IntervalKind,
    pub rate_microcredits_per_sec: i64,
    pub cursor_start_sec: Option<i64>,
    pub cursor_end_sec: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub wall_started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub wall_ended_at: Option<OffsetDateTime>,
    pub wall_duration_sec: Option<i64>,
}

impl MeterInterval {
    /// Ready seconds billed by this interval (0 for open or free intervals).
    pub fn ready_seconds(&self) -> i64 {
        if self.kind != IntervalKind::Paid {
            return 0;
        }
        match (self.cursor_start_sec, self.cursor_end_sec) {
            (Some(s), Some(e)) if e > s => e - s,
            _ => 0,
        }
    }

    /// Total microcredits charged by this interval (0 for open or free intervals).
    pub fn microcredits_charged(&self) -> i64 {
        self.ready_seconds()
            .saturating_mul(self.rate_microcredits_per_sec)
    }
}

/// Delivery state of a `workspace_generation_reservations` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Active,
    Released,
    Settled,
}

impl ReservationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Released => "released",
            Self::Settled => "settled",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "released" => Ok(Self::Released),
            "settled" => Ok(Self::Settled),
            _ => Err(Error::invalid("unknown generation reservation status")),
        }
    }
}

/// Persisted credit reservation bound to a specific `(vm_id, generation)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationReservation {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub sponsor_tenant_id: TenantId,
    pub sponsor_user_id: Uuid,
    pub reserved_microcredits: i64,
    pub status: ReservationStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub released_at: Option<OffsetDateTime>,
}

/// Outcome of atomically advancing `boat_vms.workspace_generation` and
/// reserving sponsor credits in a single transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationWakeReservation {
    pub generation: i64,
    pub s3_manifest_rev: i64,
    pub reservation: GenerationReservation,
    pub account: CreditAccountSnapshot,
}

/// Request to atomically consume an incoming sponsor's preauthorized credit
/// reservation, release the prior sponsor's active reservation, close `[t0, t1)`,
/// enqueue settlement, and open `[t1, NULL)` in one transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorHandoffWithReservationRequest {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub cursor_handoff_sec: i64,
    pub new_sponsor_tenant_id: TenantId,
    pub new_sponsor_user_id: Uuid,
    pub reserve_microcredits: i64,
    pub rate_microcredits_per_sec: i64,
}

/// Outcome of an atomic sponsor handoff with reservation transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorHandoffWithReservationOutcome {
    pub handoff: SponsorHandoffOutcome,
    pub released_reservation: Option<GenerationReservation>,
    pub active_reservation: GenerationReservation,
    pub new_sponsor_account: CreditAccountSnapshot,
}

/// Request to atomically hand off billing sponsorship at an exact ready-second cursor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorHandoffRequest {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub cursor_handoff_sec: i64,
    pub new_sponsor_tenant_id: TenantId,
    pub new_sponsor_user_id: Option<Uuid>,
    pub rate_microcredits_per_sec: i64,
}

/// Result of an atomic sponsor handoff transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorHandoffOutcome {
    pub closed_interval: MeterInterval,
    pub opened_interval: MeterInterval,
    pub settlement_outbox: SettlementOutboxEntry,
}

/// Result of triggering cap-exhaustion / revocation free 60s save-and-drain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveDrainOutcome {
    pub closed_paid_interval: Option<MeterInterval>,
    pub settlement_outbox: Option<SettlementOutboxEntry>,
    pub save_drain_interval: MeterInterval,
    pub budget_secs: i64,
}

/// Idempotent Stripe credit settlement outbox entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementOutboxEntry {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub transition_id: Uuid,
    pub sponsor_tenant_id: TenantId,
    pub sponsor_user_id: Option<Uuid>,
    pub idempotency_key: String,
    pub ready_seconds: i64,
    pub microcredits_charged: i64,
    pub status: SettlementStatus,
    pub stripe_usage_record_id: Option<String>,
    pub attempt_count: i32,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub flushed_at: Option<OffsetDateTime>,
}

/// Authoritative server-side credit balance, monthly spend cap, and active
/// reservation state for a workspace sponsor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditAccountSnapshot {
    pub tenant_id: TenantId,
    pub user_id: Uuid,
    pub balance_microcredits: i64,
    pub monthly_cap_microcredits: Option<i64>,
    pub spent_this_period_microcredits: i64,
    pub reserved_microcredits: i64,
    /// Unreserved balance currently available to reserve or spend.
    pub available_microcredits: i64,
    /// Remaining monthly spend cap (`None` if uncapped).
    pub cap_remaining_microcredits: Option<i64>,
}

/// Where a credit grant came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreditGrantKind {
    /// An administrator added (or clawed back) credits by hand.
    AdminGrant,
    /// Credits included with the seat's plan for a billing period.
    PlanIncluded,
    /// A paid top-up.
    Purchase,
}

impl CreditGrantKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AdminGrant => "admin_grant",
            Self::PlanIncluded => "plan_included",
            Self::Purchase => "purchase",
        }
    }
}

/// Result of [`WorkspaceCreditLedger::grant_credits`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditGrantOutcome {
    /// `false` when the idempotency key had already been applied.
    pub applied: bool,
    pub account: CreditAccountSnapshot,
}

impl CreditAccountSnapshot {
    pub fn new(
        tenant_id: TenantId,
        user_id: Uuid,
        balance_microcredits: i64,
        monthly_cap_microcredits: Option<i64>,
        spent_this_period_microcredits: i64,
        reserved_microcredits: i64,
    ) -> Self {
        let available_microcredits = balance_microcredits
            .saturating_sub(reserved_microcredits)
            .max(0);
        let cap_remaining_microcredits = monthly_cap_microcredits.map(|cap| {
            cap.saturating_sub(spent_this_period_microcredits)
                .saturating_sub(reserved_microcredits)
                .max(0)
        });
        Self {
            tenant_id,
            user_id,
            balance_microcredits,
            monthly_cap_microcredits,
            spent_this_period_microcredits,
            reserved_microcredits,
            available_microcredits,
            cap_remaining_microcredits,
        }
    }
}

/// Server-confirmed billing snapshot for a workspace generation, safe to
/// return to the Portal UI (contains zero internal `attempt_nonce` values).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationBillingSnapshot {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub billing_active: bool,
    pub current_sponsor_tenant_id: Option<TenantId>,
    pub current_sponsor_user_id: Option<Uuid>,
    pub ready_seconds_total: i64,
    pub microcredits_charged_total: i64,
    /// Charged credits rounded to hundredths (e.g. `2000` = `20.00 credits` = `$0.20`).
    pub credits_charged_hundredths: i64,
    pub free_idle_grace_sec: i64,
    pub free_outage_sec: i64,
    pub free_save_drain_sec: i64,
    pub latest_receipt_manifest_rev: Option<i64>,
    pub latest_receipt_tool: Option<String>,
    pub intervals: Vec<MeterInterval>,
}

/// Build a deterministic idempotency key for a closed paid interval so Stripe
/// settlement retries never double-bill.
pub fn settlement_idempotency_key(
    tenant_id: TenantId,
    vm_id: Uuid,
    generation: i64,
    transition_id: Uuid,
) -> String {
    let mut h = Sha256::new();
    h.update(b"bpe-ws-credit-settle-v1:");
    h.update(tenant_id.0.as_bytes());
    h.update(vm_id.as_bytes());
    h.update(generation.to_be_bytes());
    h.update(transition_id.as_bytes());
    format!("ws_settle_{}", hex::encode(h.finalize()))
}

/// Convert microcredits to hundredths of a credit (rounded half-up).
/// Example: 20,000,000 microcredits -> 2000 (= 20.00 credits = $0.20).
pub fn microcredits_to_credit_hundredths(microcredits: i64) -> i64 {
    if microcredits <= 0 {
        return 0;
    }
    let divisor = MICROCREDITS_PER_CREDIT / 100; // 10_000
    (microcredits + (divisor / 2)) / divisor
}

/// Sink that flushes `workspace_settlement_outbox` rows to Stripe (or a test double).
#[async_trait]
pub trait CreditSettlementSink: Send + Sync {
    /// Deliver one settlement entry to Stripe using `entry.idempotency_key`
    /// and return the remote Stripe usage record identifier.
    async fn flush_settlement(&self, entry: &SettlementOutboxEntry) -> Result<String>;
}

/// In-memory idempotent Stripe settlement sink for unit and integration tests.
#[derive(Default)]
pub struct InMemoryCreditSettlementSink {
    flushed: Mutex<HashMap<String, SettlementOutboxEntry>>,
    fail_next: Mutex<Option<String>>,
}

impl InMemoryCreditSettlementSink {
    pub async fn fail_next_with(&self, message: impl Into<String>) {
        *self.fail_next.lock().await = Some(message.into());
    }

    pub async fn flushed_entries(&self) -> Vec<SettlementOutboxEntry> {
        self.flushed.lock().await.values().cloned().collect()
    }

    pub async fn flushed_count(&self) -> usize {
        self.flushed.lock().await.len()
    }
}

#[async_trait]
impl CreditSettlementSink for InMemoryCreditSettlementSink {
    async fn flush_settlement(&self, entry: &SettlementOutboxEntry) -> Result<String> {
        if let Some(msg) = self.fail_next.lock().await.take() {
            return Err(Error::upstream(anyhow::anyhow!(msg)));
        }
        let mut guard = self.flushed.lock().await;
        guard
            .entry(entry.idempotency_key.clone())
            .or_insert_with(|| entry.clone());
        Ok(format!(
            "mbur_{}",
            &entry.idempotency_key[..entry.idempotency_key.len().min(24)]
        ))
    }
}

fn map_ledger_sqlx_err(e: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db) = e {
        if db.code().as_deref() == Some("23P01") {
            return Error::conflict("overlapping paid workspace metering interval");
        }
    }
    Error::from(e)
}

fn row_to_interval(row: &sqlx::postgres::PgRow) -> Result<MeterInterval> {
    let kind_str: String = row.try_get("kind")?;
    Ok(MeterInterval {
        tenant_id: TenantId(row.try_get("tenant_id")?),
        vm_id: row.try_get("vm_id")?,
        generation: row.try_get("generation")?,
        transition_id: row.try_get("transition_id")?,
        sponsor_tenant_id: TenantId(row.try_get("sponsor_tenant_id")?),
        sponsor_user_id: row.try_get("sponsor_user_id")?,
        kind: IntervalKind::parse(&kind_str)?,
        rate_microcredits_per_sec: row.try_get("rate_microcredits_per_sec")?,
        cursor_start_sec: row.try_get("cursor_start_sec")?,
        cursor_end_sec: row.try_get("cursor_end_sec")?,
        wall_started_at: row.try_get("wall_started_at")?,
        wall_ended_at: row.try_get("wall_ended_at")?,
        wall_duration_sec: row.try_get("wall_duration_sec")?,
    })
}

fn row_to_outbox(row: &sqlx::postgres::PgRow) -> Result<SettlementOutboxEntry> {
    let status_str: String = row.try_get("status")?;
    Ok(SettlementOutboxEntry {
        id: row.try_get("id")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        vm_id: row.try_get("vm_id")?,
        generation: row.try_get("generation")?,
        transition_id: row.try_get("transition_id")?,
        sponsor_tenant_id: TenantId(row.try_get("sponsor_tenant_id")?),
        sponsor_user_id: row.try_get("sponsor_user_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        ready_seconds: row.try_get("ready_seconds")?,
        microcredits_charged: row.try_get("microcredits_charged")?,
        status: SettlementStatus::parse(&status_str)?,
        stripe_usage_record_id: row.try_get("stripe_usage_record_id")?,
        attempt_count: row.try_get("attempt_count")?,
        last_error: row.try_get("last_error")?,
        created_at: row.try_get("created_at")?,
        flushed_at: row.try_get("flushed_at")?,
    })
}

fn build_snapshot(
    tenant_id: TenantId,
    vm_id: Uuid,
    generation: i64,
    intervals: Vec<MeterInterval>,
    latest_receipt_manifest_rev: Option<i64>,
    latest_receipt_tool: Option<String>,
) -> GenerationBillingSnapshot {
    let mut billing_active = false;
    let mut current_sponsor_tenant_id = None;
    let mut current_sponsor_user_id = None;
    let mut ready_seconds_total = 0i64;
    let mut microcredits_charged_total = 0i64;
    let mut free_idle_grace_sec = 0i64;
    let mut free_outage_sec = 0i64;
    let mut free_save_drain_sec = 0i64;

    for iv in &intervals {
        match iv.kind {
            IntervalKind::Paid => {
                if iv.cursor_end_sec.is_none() {
                    billing_active = true;
                    current_sponsor_tenant_id = Some(iv.sponsor_tenant_id);
                    current_sponsor_user_id = iv.sponsor_user_id;
                } else {
                    ready_seconds_total = ready_seconds_total.saturating_add(iv.ready_seconds());
                    microcredits_charged_total =
                        microcredits_charged_total.saturating_add(iv.microcredits_charged());
                    if current_sponsor_tenant_id.is_none() {
                        current_sponsor_tenant_id = Some(iv.sponsor_tenant_id);
                        current_sponsor_user_id = iv.sponsor_user_id;
                    }
                }
            }
            IntervalKind::IdleGrace => {
                free_idle_grace_sec =
                    free_idle_grace_sec.saturating_add(iv.wall_duration_sec.unwrap_or(0));
            }
            IntervalKind::Outage => {
                free_outage_sec =
                    free_outage_sec.saturating_add(iv.wall_duration_sec.unwrap_or(0));
            }
            IntervalKind::SaveDrain => {
                free_save_drain_sec =
                    free_save_drain_sec.saturating_add(iv.wall_duration_sec.unwrap_or(0));
            }
        }
    }

    GenerationBillingSnapshot {
        tenant_id,
        vm_id,
        generation,
        billing_active,
        current_sponsor_tenant_id,
        current_sponsor_user_id,
        ready_seconds_total,
        microcredits_charged_total,
        credits_charged_hundredths: microcredits_to_credit_hundredths(microcredits_charged_total),
        free_idle_grace_sec,
        free_outage_sec,
        free_save_drain_sec,
        latest_receipt_manifest_rev,
        latest_receipt_tool,
        intervals,
    }
}

/// Postgres-backed Cloud Workspace credit ledger service (`bp_app` under forced RLS).
#[derive(Clone)]
pub struct WorkspaceCreditLedger {
    db: Db,
}

impl WorkspaceCreditLedger {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Mint a fresh server-issued `attempt_nonce` on workspace launch or relay
    /// reconnect, invalidating all earlier attempt nonces (including previously
    /// consumed ones) for this generation so pre-reconnect receipts cannot
    /// authorize paid metering.
    pub async fn mint_attempt_nonce(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        expected_manifest_rev: i64,
    ) -> Result<ReadinessAttempt> {
        if generation < 1 || expected_manifest_rev < 0 {
            return Err(Error::invalid("invalid workspace generation or manifest revision"));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        sqlx::query(
            "UPDATE workspace_readiness_attempts
                SET invalidated_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND invalidated_at IS NULL",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;

        let attempt_nonce = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO workspace_readiness_attempts
               (tenant_id, vm_id, generation, attempt_nonce, expected_manifest_rev)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING tenant_id, vm_id, generation, attempt_nonce, expected_manifest_rev,
                       minted_at, invalidated_at, consumed_at",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(attempt_nonce)
        .bind(expected_manifest_rev)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(ReadinessAttempt {
            tenant_id: TenantId(row.try_get("tenant_id")?),
            vm_id: row.try_get("vm_id")?,
            generation: row.try_get("generation")?,
            attempt_nonce: row.try_get("attempt_nonce")?,
            expected_manifest_rev: row.try_get("expected_manifest_rev")?,
            minted_at: row.try_get("minted_at")?,
            invalidated_at: row.try_get("invalidated_at")?,
            consumed_at: row.try_get("consumed_at")?,
        })
    }

    /// Invalidate all readiness attempt nonces (including previously consumed
    /// ones, preserving `consumed_at` so old nonces remain non-replayable) on
    /// relay disconnect. Paid metering cannot resume until a fresh reconnect
    /// `attempt_nonce` and readiness receipt are accepted.
    pub async fn invalidate_attempt_nonces(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Result<u64> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let res = sqlx::query(
            "UPDATE workspace_readiness_attempts
                SET invalidated_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND invalidated_at IS NULL",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }

    /// Verify and accept a generation-scoped readiness receipt bound to an
    /// unconsumed, non-invalidated server-issued `attempt_nonce`.
    pub async fn accept_readiness_receipt(
        &self,
        sub: &ReadinessReceiptSubmission,
    ) -> Result<AcceptedReadinessReceipt> {
        if !sub.tool_ready_ok {
            return Err(Error::invalid(
                "workspace readiness receipt rejected: tool_ready_ok must be true",
            ));
        }
        if sub.tool_name.is_empty() || sub.tool_name.len() > 64 {
            return Err(Error::invalid("invalid workspace tool_name"));
        }
        if sub.cert_serial.len() < 8 || sub.cert_serial.len() > 64 {
            return Err(Error::invalid("invalid device certificate serial"));
        }

        let mut tx = self.db.tenant_tx(sub.tenant_id).await?;
        let consumed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE workspace_readiness_attempts
                SET consumed_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND attempt_nonce = $4 AND expected_manifest_rev = $5
                AND invalidated_at IS NULL AND consumed_at IS NULL
              RETURNING attempt_nonce",
        )
        .bind(sub.tenant_id.0)
        .bind(sub.vm_id)
        .bind(sub.generation)
        .bind(sub.attempt_nonce)
        .bind(sub.expected_manifest_rev)
        .fetch_optional(&mut *tx)
        .await?;

        if consumed.is_none() {
            return Err(Error::conflict(
                "readiness receipt rejected: stale, invalidated, mismatched, or replayed attempt nonce",
            ));
        }

        let receipt_id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO workspace_readiness_receipts
               (tenant_id, vm_id, generation, receipt_id, attempt_nonce,
                expected_manifest_rev, tool_name, tool_ready_ok, cert_serial)
             VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8)
             RETURNING tenant_id, vm_id, generation, receipt_id, attempt_nonce,
                       expected_manifest_rev, tool_name, cert_serial, accepted_at",
        )
        .bind(sub.tenant_id.0)
        .bind(sub.vm_id)
        .bind(sub.generation)
        .bind(receipt_id)
        .bind(sub.attempt_nonce)
        .bind(sub.expected_manifest_rev)
        .bind(&sub.tool_name)
        .bind(&sub.cert_serial)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(AcceptedReadinessReceipt {
            tenant_id: TenantId(row.try_get("tenant_id")?),
            vm_id: row.try_get("vm_id")?,
            generation: row.try_get("generation")?,
            receipt_id: row.try_get("receipt_id")?,
            attempt_nonce: row.try_get("attempt_nonce")?,
            expected_manifest_rev: row.try_get("expected_manifest_rev")?,
            tool_name: row.try_get("tool_name")?,
            cert_serial: row.try_get("cert_serial")?,
            accepted_at: row.try_get("accepted_at")?,
        })
    }

    /// Open a paid ready-second interval for `(tenant_id, vm_id, generation)`.
    /// Requires an active (non-invalidated, consumed) readiness attempt with an
    /// accepted receipt for the current connection/generation.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_paid_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        cursor_start_sec: i64,
        rate_microcredits_per_sec: i64,
    ) -> Result<MeterInterval> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if cursor_start_sec < 0 || rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid(
                "paid interval requires cursor_start_sec >= 0 and positive rate",
            ));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let has_active_receipt: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1
                 FROM workspace_readiness_attempts a
                 JOIN workspace_readiness_receipts r
                   USING (tenant_id, vm_id, generation, attempt_nonce)
                WHERE a.tenant_id = $1 AND a.vm_id = $2 AND a.generation = $3
                  AND a.consumed_at IS NOT NULL
                  AND a.invalidated_at IS NULL
             )",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_one(&mut *tx)
        .await?;
        if !has_active_receipt {
            return Err(Error::conflict(
                "cannot start paid metering without an active accepted generation readiness receipt",
            ));
        }

        let transition_id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO workspace_meter_intervals
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec, cursor_end_sec)
             VALUES ($1, $2, $3, $4, $5, $6, 'paid', $7, $8, NULL)
             RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                       sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                       cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(transition_id)
        .bind(sponsor_tenant_id.0)
        .bind(sponsor_user_id)
        .bind(rate_microcredits_per_sec)
        .bind(cursor_start_sec)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_ledger_sqlx_err)?;
        tx.commit().await?;
        row_to_interval(&row)
    }

    /// Close an open paid interval at `cursor_end_sec` and atomically enqueue
    /// its idempotent Stripe settlement outbox row in the same transaction.
    pub async fn close_paid_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        transition_id: Uuid,
        cursor_end_sec: i64,
    ) -> Result<(MeterInterval, SettlementOutboxEntry)> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let closed = Self::close_paid_interval_tx(
            &mut tx,
            tenant_id,
            vm_id,
            generation,
            transition_id,
            cursor_end_sec,
        )
        .await?;
        let outbox = Self::enqueue_settlement_tx(&mut tx, &closed).await?;
        tx.commit().await?;
        Ok((closed, outbox))
    }

    async fn close_paid_interval_tx(
        tx: &mut Transaction<'static, Postgres>,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        transition_id: Uuid,
        cursor_end_sec: i64,
    ) -> Result<MeterInterval> {
        let row = sqlx::query(
            "UPDATE workspace_meter_intervals
                SET cursor_end_sec = $5,
                    wall_ended_at = now(),
                    wall_duration_sec = GREATEST(0, EXTRACT(EPOCH FROM (now() - wall_started_at))::bigint)
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND transition_id = $4 AND kind = 'paid' AND cursor_end_sec IS NULL
              RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                        sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                        cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(transition_id)
        .bind(cursor_end_sec)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_ledger_sqlx_err)?;

        let row = row.ok_or_else(|| Error::conflict("no matching open paid metering interval"))?;
        row_to_interval(&row)
    }

    async fn enqueue_settlement_tx(
        tx: &mut Transaction<'static, Postgres>,
        interval: &MeterInterval,
    ) -> Result<SettlementOutboxEntry> {
        if interval.kind != IntervalKind::Paid || interval.cursor_end_sec.is_none() {
            return Err(Error::invalid(
                "settlement outbox requires a closed paid interval",
            ));
        }
        let idem_key = settlement_idempotency_key(
            interval.tenant_id,
            interval.vm_id,
            interval.generation,
            interval.transition_id,
        );
        let ready_seconds = interval.ready_seconds();
        let microcredits_charged = interval.microcredits_charged();

        let inserted = sqlx::query(
            "INSERT INTO workspace_settlement_outbox
               (id, tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, idempotency_key, ready_seconds, microcredits_charged)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(interval.tenant_id.0)
        .bind(interval.vm_id)
        .bind(interval.generation)
        .bind(interval.transition_id)
        .bind(interval.sponsor_tenant_id.0)
        .bind(interval.sponsor_user_id)
        .bind(&idem_key)
        .bind(ready_seconds)
        .bind(microcredits_charged)
        .execute(&mut **tx)
        .await?
        .rows_affected();

        // The outbox row is the exactly-once marker for this interval: only the
        // transaction that inserts it debits the sponsor.
        if inserted == 1 {
            let debited = Self::debit_closed_interval_tx(tx, interval, microcredits_charged).await?;
            if debited > 0 {
                sqlx::query(
                    "UPDATE workspace_settlement_outbox SET microcredits_debited = $3
                      WHERE tenant_id = $1 AND idempotency_key = $2",
                )
                .bind(interval.tenant_id.0)
                .bind(&idem_key)
                .bind(debited)
                .execute(&mut **tx)
                .await?;
            }
        }

        let row = sqlx::query(
            "SELECT id, tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                    sponsor_user_id, idempotency_key, ready_seconds, microcredits_charged,
                    status, stripe_usage_record_id, attempt_count, last_error, created_at, flushed_at
               FROM workspace_settlement_outbox
              WHERE tenant_id = $1 AND idempotency_key = $2",
        )
        .bind(interval.tenant_id.0)
        .bind(&idem_key)
        .fetch_one(&mut **tx)
        .await?;
        row_to_outbox(&row)
    }

    /// Reset `spent_this_period_microcredits` when the account's period is from
    /// an earlier calendar month (UTC). Call before reading the account
    /// `FOR UPDATE` anywhere the monthly cap is checked or spend is recorded.
    async fn roll_period_tx(
        tx: &mut Transaction<'static, Postgres>,
        tenant_id: TenantId,
        user_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE workspace_credit_accounts
                SET spent_this_period_microcredits = 0,
                    period_started_at = date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
                AND period_started_at < date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Take a closed paid interval's charge from its sponsor's account, in the
    /// transaction that enqueues its settlement. The part covered by the
    /// sponsor's still-active reservation for this generation moves from
    /// `reserved` to spent (and is remembered on the reservation so a later
    /// release returns only the remainder); a charge whose reservation was
    /// already released (sponsor handoff) comes straight off the balance.
    /// Never takes the balance below what other reservations hold. Returns the
    /// microcredits debited (0 when the interval has no sponsor account).
    async fn debit_closed_interval_tx(
        tx: &mut Transaction<'static, Postgres>,
        interval: &MeterInterval,
        charged: i64,
    ) -> Result<i64> {
        let Some(sponsor) = interval.sponsor_user_id else {
            return Ok(0);
        };
        if charged <= 0 {
            return Ok(0);
        }
        let tenant = interval.sponsor_tenant_id;
        Self::roll_period_tx(tx, tenant, sponsor).await?;
        let Some(acct) = sqlx::query(
            "SELECT balance_microcredits, reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2
              FOR UPDATE",
        )
        .bind(tenant.0)
        .bind(sponsor)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(0);
        };
        let balance: i64 = acct.try_get("balance_microcredits")?;
        let reserved: i64 = acct.try_get("reserved_microcredits")?;

        let from_reservation: i64 = sqlx::query_scalar(
            "WITH r AS (
               SELECT id, LEAST($5, reserved_microcredits - settled_microcredits) AS take
                 FROM workspace_generation_reservations
                WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                  AND sponsor_user_id = $4 AND status = 'active'
                  AND created_at <= $6
                ORDER BY created_at DESC
                LIMIT 1
                FOR UPDATE
             )
             UPDATE workspace_generation_reservations g
                SET settled_microcredits = g.settled_microcredits + r.take
               FROM r
              WHERE g.id = r.id
              RETURNING r.take",
        )
        .bind(interval.tenant_id.0)
        .bind(interval.vm_id)
        .bind(interval.generation)
        .bind(sponsor)
        .bind(charged)
        .bind(interval.wall_started_at)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);

        let new_reserved = reserved.saturating_sub(from_reservation).max(0);
        let debit = charged.min(balance.saturating_sub(new_reserved)).max(0);
        sqlx::query(
            "UPDATE workspace_credit_accounts
                SET balance_microcredits = balance_microcredits - $3,
                    reserved_microcredits = $4,
                    spent_this_period_microcredits = spent_this_period_microcredits + $3,
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.0)
        .bind(sponsor)
        .bind(debit)
        .bind(new_reserved)
        .execute(&mut **tx)
        .await?;
        Ok(debit)
    }

    /// Add credits to (or, with a negative amount, claw back from) a user's
    /// account, recording the grant. Additive and idempotent on
    /// `(tenant, idempotency_key)`: a replay changes nothing and returns
    /// `applied = false`. Creates the account on first grant. A clawback may
    /// not take the balance below what is currently reserved.
    #[allow(clippy::too_many_arguments)]
    pub async fn grant_credits_tx(
        tx: &mut Transaction<'static, Postgres>,
        tenant_id: TenantId,
        user_id: Uuid,
        microcredits: i64,
        kind: CreditGrantKind,
        reason: Option<&str>,
        granted_by: Option<Uuid>,
        idempotency_key: &str,
    ) -> Result<CreditGrantOutcome> {
        if microcredits == 0 {
            return Err(Error::invalid("a credit grant must be non-zero"));
        }
        if !(8..=128).contains(&idempotency_key.len()) {
            return Err(Error::invalid("idempotencyKey must be 8 to 128 characters"));
        }
        if reason.is_some_and(|r| r.chars().count() > 500) {
            return Err(Error::invalid("reason must be at most 500 characters"));
        }
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await?;
        if !member {
            return Err(Error::NotFound);
        }
        let inserted = sqlx::query(
            "INSERT INTO workspace_credit_grants
               (id, tenant_id, user_id, microcredits, kind, reason, granted_by, idempotency_key)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id.0)
        .bind(user_id)
        .bind(microcredits)
        .bind(kind.as_str())
        .bind(reason)
        .bind(granted_by)
        .bind(idempotency_key)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        let applied = inserted == 1;
        if !applied {
            // A key names one grant: replaying it for someone else, or for a
            // different amount, is a caller bug and must not look like success.
            let same: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM workspace_credit_grants
                  WHERE tenant_id = $1 AND idempotency_key = $2
                    AND user_id = $3 AND microcredits = $4)",
            )
            .bind(tenant_id.0)
            .bind(idempotency_key)
            .bind(user_id)
            .bind(microcredits)
            .fetch_one(&mut **tx)
            .await?;
            if !same {
                return Err(Error::conflict(
                    "idempotencyKey was already used for a different credit grant",
                ));
            }
        } else {
            Self::roll_period_tx(tx, tenant_id, user_id).await?;
            sqlx::query(
                "INSERT INTO workspace_credit_accounts (tenant_id, user_id)
                 VALUES ($1, $2) ON CONFLICT (tenant_id, user_id) DO NOTHING",
            )
            .bind(tenant_id.0)
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
            let ok = sqlx::query(
                "UPDATE workspace_credit_accounts
                    SET balance_microcredits = balance_microcredits + $3,
                        updated_at = now()
                  WHERE tenant_id = $1 AND user_id = $2
                    AND balance_microcredits + $3 >= reserved_microcredits",
            )
            .bind(tenant_id.0)
            .bind(user_id)
            .bind(microcredits)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            if ok != 1 {
                return Err(Error::conflict(
                    "a clawback cannot take the balance below credits that are reserved or already spent",
                ));
            }
        }
        let row = sqlx::query(
            "SELECT balance_microcredits, monthly_cap_microcredits,
                    spent_this_period_microcredits, reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await?;
        Ok(CreditGrantOutcome {
            applied,
            account: CreditAccountSnapshot::new(
                tenant_id,
                user_id,
                row.try_get("balance_microcredits")?,
                row.try_get("monthly_cap_microcredits")?,
                row.try_get("spent_this_period_microcredits")?,
                row.try_get("reserved_microcredits")?,
            ),
        })
    }

    /// [`Self::grant_credits_tx`] in its own transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn grant_credits(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        microcredits: i64,
        kind: CreditGrantKind,
        reason: Option<&str>,
        granted_by: Option<Uuid>,
        idempotency_key: &str,
    ) -> Result<CreditGrantOutcome> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let out = Self::grant_credits_tx(
            &mut tx, tenant_id, user_id, microcredits, kind, reason, granted_by, idempotency_key,
        )
        .await?;
        tx.commit().await?;
        Ok(out)
    }

    /// Make an existing account's monthly spend cap equal `cap` (the effective
    /// org/user policy cap; `None` is uncapped). A user with no account has
    /// nothing to spend, so none is created.
    pub async fn set_monthly_cap_tx(
        tx: &mut Transaction<'static, Postgres>,
        tenant_id: TenantId,
        user_id: Uuid,
        cap_microcredits: Option<i64>,
    ) -> Result<()> {
        if cap_microcredits.is_some_and(|c| c < 0) {
            return Err(Error::invalid("monthly cap must be non-negative"));
        }
        sqlx::query(
            "UPDATE workspace_credit_accounts
                SET monthly_cap_microcredits = $3, updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
                AND monthly_cap_microcredits IS DISTINCT FROM $3",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .bind(cap_microcredits)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Record a free wall-clock window (`idle_grace`, `outage`, or `save_drain`).
    /// Never advances or overlaps the paid ready-second cursor.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_free_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        kind: IntervalKind,
        wall_started_at: OffsetDateTime,
        wall_ended_at: Option<OffsetDateTime>,
    ) -> Result<MeterInterval> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if kind == IntervalKind::Paid {
            return Err(Error::invalid("use open_paid_interval for paid intervals"));
        }
        let wall_duration_sec = match wall_ended_at {
            Some(end) => {
                if end < wall_started_at {
                    return Err(Error::invalid("wall_ended_at must be >= wall_started_at"));
                }
                Some((end - wall_started_at).whole_seconds())
            }
            None => None,
        };
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let transition_id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO workspace_meter_intervals
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, NULL, NULL, $8, $9, $10)
             RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                       sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                       cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(transition_id)
        .bind(sponsor_tenant_id.0)
        .bind(sponsor_user_id)
        .bind(kind.as_str())
        .bind(wall_started_at)
        .bind(wall_ended_at)
        .bind(wall_duration_sec)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        row_to_interval(&row)
    }

    /// Atomically hand off sponsorship in ONE Postgres transaction:
    /// closes `[t0, t1)` for the prior sponsor, enqueues its idempotent
    /// settlement outbox entry, and opens `[t1, NULL)` for the new sponsor at
    /// the exact same ready-second cursor `t1`.
    pub async fn handoff_sponsor(
        &self,
        req: &SponsorHandoffRequest,
    ) -> Result<SponsorHandoffOutcome> {
        if req.new_sponsor_tenant_id != req.tenant_id {
            return Err(Error::Forbidden);
        }
        if req.rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid("handoff rate must be positive"));
        }
        let mut tx = self.db.tenant_tx(req.tenant_id).await?;
        let open_row = sqlx::query(
            "SELECT transition_id, cursor_start_sec
               FROM workspace_meter_intervals
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND kind = 'paid' AND cursor_end_sec IS NULL
              FOR UPDATE",
        )
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .fetch_optional(&mut *tx)
        .await?;

        let open_row =
            open_row.ok_or_else(|| Error::conflict("no open paid interval to hand off"))?;
        let old_transition_id: Uuid = open_row.try_get("transition_id")?;
        let old_start: i64 = open_row.try_get("cursor_start_sec")?;
        if req.cursor_handoff_sec <= old_start {
            return Err(Error::invalid(
                "cursor_handoff_sec must be strictly greater than current cursor_start_sec",
            ));
        }

        let closed_interval = Self::close_paid_interval_tx(
            &mut tx,
            req.tenant_id,
            req.vm_id,
            req.generation,
            old_transition_id,
            req.cursor_handoff_sec,
        )
        .await?;
        let settlement_outbox = Self::enqueue_settlement_tx(&mut tx, &closed_interval).await?;

        let new_transition_id = Uuid::new_v4();
        let opened_row = sqlx::query(
            "INSERT INTO workspace_meter_intervals
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec, cursor_end_sec)
             VALUES ($1, $2, $3, $4, $5, $6, 'paid', $7, $8, NULL)
             RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                       sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                       cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .bind(new_transition_id)
        .bind(req.new_sponsor_tenant_id.0)
        .bind(req.new_sponsor_user_id)
        .bind(req.rate_microcredits_per_sec)
        .bind(req.cursor_handoff_sec)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_ledger_sqlx_err)?;

        let opened_interval = row_to_interval(&opened_row)?;
        tx.commit().await?;

        Ok(SponsorHandoffOutcome {
            closed_interval,
            opened_interval,
            settlement_outbox,
        })
    }

    /// Cap-exhaustion or revocation handler: atomically closes any open paid
    /// interval at `cursor_stop_sec`, enqueues its settlement outbox entry, and
    /// opens a platform-funded 60-second `save_drain` interval (0 credits).
    pub async fn trigger_save_and_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        cursor_stop_sec: i64,
    ) -> Result<SaveDrainOutcome> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let open_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT transition_id
               FROM workspace_meter_intervals
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND kind = 'paid' AND cursor_end_sec IS NULL
              FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?;

        let (closed_paid_interval, settlement_outbox) = match open_id {
            Some(tid) => {
                let closed = Self::close_paid_interval_tx(
                    &mut tx,
                    tenant_id,
                    vm_id,
                    generation,
                    tid,
                    cursor_stop_sec,
                )
                .await?;
                let outbox = Self::enqueue_settlement_tx(&mut tx, &closed).await?;
                (Some(closed), Some(outbox))
            }
            None => (None, None),
        };

        let drain_tid = Uuid::new_v4();
        let drain_row = sqlx::query(
            "INSERT INTO workspace_meter_intervals
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec, cursor_end_sec)
             VALUES ($1, $2, $3, $4, $5, $6, 'save_drain', 0, NULL, NULL)
             RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                       sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                       cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(drain_tid)
        .bind(sponsor_tenant_id.0)
        .bind(sponsor_user_id)
        .fetch_one(&mut *tx)
        .await?;

        let save_drain_interval = row_to_interval(&drain_row)?;
        tx.commit().await?;

        Ok(SaveDrainOutcome {
            closed_paid_interval,
            settlement_outbox,
            save_drain_interval,
            budget_secs: FREE_SAVE_DRAIN_BUDGET_SECS,
        })
    }

    /// Complete an open `save_drain` free interval once checkpoint finishes or
    /// the 60-second platform-funded budget elapses.
    pub async fn complete_save_and_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        transition_id: Uuid,
        wall_duration_sec: i64,
    ) -> Result<MeterInterval> {
        if wall_duration_sec < 0 {
            return Err(Error::invalid("wall_duration_sec must be >= 0"));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "UPDATE workspace_meter_intervals
                SET wall_ended_at = now(),
                    wall_duration_sec = $5
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND transition_id = $4 AND kind = 'save_drain' AND wall_ended_at IS NULL
              RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                        sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                        cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .bind(transition_id)
        .bind(wall_duration_sec)
        .fetch_optional(&mut *tx)
        .await?;
        let row = row.ok_or_else(|| Error::conflict("no matching open save_drain interval"))?;
        tx.commit().await?;
        row_to_interval(&row)
    }

    /// Idempotently enqueue a closed paid interval into `workspace_settlement_outbox`.
    pub async fn enqueue_settlement(
        &self,
        interval: &MeterInterval,
    ) -> Result<SettlementOutboxEntry> {
        let mut tx = self.db.tenant_tx(interval.tenant_id).await?;
        let outbox = Self::enqueue_settlement_tx(&mut tx, interval).await?;
        tx.commit().await?;
        Ok(outbox)
    }

    /// Atomically claim (`FOR UPDATE SKIP LOCKED` -> `status = 'flushing'`)
    /// and flush all pending or previously failed settlement outbox entries
    /// for a tenant so concurrent flushers never race on the same row.
    pub async fn flush_pending_settlements(
        &self,
        tenant_id: TenantId,
        sink: &dyn CreditSettlementSink,
    ) -> Result<Vec<SettlementOutboxEntry>> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            "WITH claimed AS (
               SELECT id
                 FROM workspace_settlement_outbox
                WHERE tenant_id = $1 AND status IN ('pending', 'failed')
                ORDER BY created_at ASC
                FOR UPDATE SKIP LOCKED
             )
             UPDATE workspace_settlement_outbox o
                SET status = 'flushing'
               FROM claimed
              WHERE o.tenant_id = $1 AND o.id = claimed.id
              RETURNING o.id, o.tenant_id, o.vm_id, o.generation, o.transition_id,
                        o.sponsor_tenant_id, o.sponsor_user_id, o.idempotency_key,
                        o.ready_seconds, o.microcredits_charged, o.status,
                        o.stripe_usage_record_id, o.attempt_count, o.last_error,
                        o.created_at, o.flushed_at",
        )
        .bind(tenant_id.0)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            let entry = row_to_outbox(&row)?;
            match sink.flush_settlement(&entry).await {
                Ok(stripe_id) => {
                    let mut utx = self.db.tenant_tx(tenant_id).await?;
                    let updated = sqlx::query(
                        "UPDATE workspace_settlement_outbox
                            SET status = 'flushed',
                                stripe_usage_record_id = $3,
                                attempt_count = attempt_count + 1,
                                last_error = NULL,
                                flushed_at = now()
                          WHERE tenant_id = $1 AND id = $2
                          RETURNING id, tenant_id, vm_id, generation, transition_id,
                                    sponsor_tenant_id, sponsor_user_id, idempotency_key,
                                    ready_seconds, microcredits_charged, status,
                                    stripe_usage_record_id, attempt_count, last_error,
                                    created_at, flushed_at",
                    )
                    .bind(tenant_id.0)
                    .bind(entry.id)
                    .bind(&stripe_id)
                    .fetch_one(&mut *utx)
                    .await?;
                    utx.commit().await?;
                    results.push(row_to_outbox(&updated)?);
                }
                Err(err) => {
                    let mut utx = self.db.tenant_tx(tenant_id).await?;
                    let updated = sqlx::query(
                        "UPDATE workspace_settlement_outbox
                            SET status = 'failed',
                                attempt_count = attempt_count + 1,
                                last_error = $3
                          WHERE tenant_id = $1 AND id = $2
                          RETURNING id, tenant_id, vm_id, generation, transition_id,
                                    sponsor_tenant_id, sponsor_user_id, idempotency_key,
                                    ready_seconds, microcredits_charged, status,
                                    stripe_usage_record_id, attempt_count, last_error,
                                    created_at, flushed_at",
                    )
                    .bind(tenant_id.0)
                    .bind(entry.id)
                    .bind(err.to_string())
                    .fetch_one(&mut *utx)
                    .await?;
                    utx.commit().await?;
                    results.push(row_to_outbox(&updated)?);
                }
            }
        }
        Ok(results)
    }

    /// Return the authoritative server-confirmed billing summary for a
    /// workspace generation (safe for Portal UI; never includes `attempt_nonce`).
    pub async fn summarize_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Result<GenerationBillingSnapshot> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let rows = sqlx::query(
            "SELECT tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                    sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                    cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec
               FROM workspace_meter_intervals
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
              ORDER BY wall_started_at ASC, cursor_start_sec ASC NULLS LAST",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_all(&mut *tx)
        .await?;

        let latest_receipt = sqlx::query(
            "SELECT expected_manifest_rev, tool_name
               FROM workspace_readiness_receipts
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
              ORDER BY accepted_at DESC
              LIMIT 1",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;

        let intervals: Vec<MeterInterval> = rows
            .iter()
            .map(row_to_interval)
            .collect::<Result<Vec<_>>>()?;
        let (manifest_rev, tool_name) = match latest_receipt {
            Some(r) => (
                Some(r.try_get("expected_manifest_rev")?),
                Some(r.try_get("tool_name")?),
            ),
            None => (None, None),
        };

        Ok(build_snapshot(
            tenant_id,
            vm_id,
            generation,
            intervals,
            manifest_rev,
            tool_name,
        ))
    }

    /// Fetch the authoritative credit balance, monthly spend cap, and active
    /// reservation state for a user within `tenant_id`.
    pub async fn get_credit_account(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
    ) -> Result<CreditAccountSnapshot> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "SELECT balance_microcredits, monthly_cap_microcredits,
                    CASE WHEN period_started_at
                              < date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                         THEN 0 ELSE spent_this_period_microcredits
                    END AS spent_this_period_microcredits,
                    reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        match row {
            Some(r) => Ok(CreditAccountSnapshot::new(
                tenant_id,
                user_id,
                r.try_get("balance_microcredits")?,
                r.try_get("monthly_cap_microcredits")?,
                r.try_get("spent_this_period_microcredits")?,
                r.try_get("reserved_microcredits")?,
            )),
            None => Ok(CreditAccountSnapshot::new(tenant_id, user_id, 0, Some(0), 0, 0)),
        }
    }

    /// Create or update a user's credit balance and monthly cap.
    pub async fn upsert_credit_account(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        balance_microcredits: i64,
        monthly_cap_microcredits: Option<i64>,
        spent_this_period_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if balance_microcredits < 0
            || spent_this_period_microcredits < 0
            || monthly_cap_microcredits.is_some_and(|c| c < 0)
        {
            return Err(Error::invalid("credit account amounts must be non-negative"));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "INSERT INTO workspace_credit_accounts
               (tenant_id, user_id, balance_microcredits, monthly_cap_microcredits, spent_this_period_microcredits)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, user_id) DO UPDATE
                SET balance_microcredits = EXCLUDED.balance_microcredits,
                    monthly_cap_microcredits = EXCLUDED.monthly_cap_microcredits,
                    spent_this_period_microcredits = EXCLUDED.spent_this_period_microcredits,
                    updated_at = now()
             RETURNING balance_microcredits, monthly_cap_microcredits,
                       spent_this_period_microcredits, reserved_microcredits",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .bind(balance_microcredits)
        .bind(monthly_cap_microcredits)
        .bind(spent_this_period_microcredits)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            row.try_get("balance_microcredits")?,
            row.try_get("monthly_cap_microcredits")?,
            row.try_get("spent_this_period_microcredits")?,
            row.try_get("reserved_microcredits")?,
        ))
    }

    /// Atomically reserve credits under `FOR UPDATE`, verifying both unreserved
    /// balance and remaining monthly cap.
    pub async fn reserve_credits(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        reserve_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if reserve_microcredits <= 0 {
            return Err(Error::invalid("reserve_microcredits must be positive"));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        Self::roll_period_tx(&mut tx, tenant_id, user_id).await?;
        let row = sqlx::query(
            "SELECT balance_microcredits, monthly_cap_microcredits,
                    spent_this_period_microcredits, reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2
              FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| Error::conflict("insufficient credits: no credit account"))?;

        let snap = CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            row.try_get("balance_microcredits")?,
            row.try_get("monthly_cap_microcredits")?,
            row.try_get("spent_this_period_microcredits")?,
            row.try_get("reserved_microcredits")?,
        );
        if snap.available_microcredits < reserve_microcredits {
            return Err(Error::conflict("insufficient credit balance for reservation"));
        }
        if snap
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < reserve_microcredits)
        {
            return Err(Error::conflict("monthly spend cap exceeded for reservation"));
        }

        let updated = sqlx::query(
            "UPDATE workspace_credit_accounts
                SET reserved_microcredits = reserved_microcredits + $3,
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
              RETURNING balance_microcredits, monthly_cap_microcredits,
                        spent_this_period_microcredits, reserved_microcredits",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .bind(reserve_microcredits)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            updated.try_get("balance_microcredits")?,
            updated.try_get("monthly_cap_microcredits")?,
            updated.try_get("spent_this_period_microcredits")?,
            updated.try_get("reserved_microcredits")?,
        ))
    }

    /// Release previously reserved credits (e.g. on failed wake or sleep).
    pub async fn release_reservation(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        release_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if release_microcredits < 0 {
            return Err(Error::invalid("release_microcredits must be non-negative"));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let updated = sqlx::query(
            "UPDATE workspace_credit_accounts
                SET reserved_microcredits = GREATEST(0, reserved_microcredits - $3),
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
              RETURNING balance_microcredits, monthly_cap_microcredits,
                        spent_this_period_microcredits, reserved_microcredits",
        )
        .bind(tenant_id.0)
        .bind(user_id)
        .bind(release_microcredits)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            updated.try_get("balance_microcredits")?,
            updated.try_get("monthly_cap_microcredits")?,
            updated.try_get("spent_this_period_microcredits")?,
            updated.try_get("reserved_microcredits")?,
        ))
    }

    /// Verify a candidate sponsor belongs to `tenant_id` and has at least
    /// `min_microcredits` of unreserved balance and remaining monthly cap.
    pub async fn authorize_sponsor(
        &self,
        tenant_id: TenantId,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Uuid,
        min_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        let snap = self.get_credit_account(tenant_id, sponsor_user_id).await?;
        if snap.available_microcredits < min_microcredits {
            return Err(Error::conflict("sponsor has insufficient available credits"));
        }
        if snap
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < min_microcredits)
        {
            return Err(Error::conflict("sponsor has insufficient monthly spend cap remaining"));
        }
        Ok(snap)
    }

    /// Atomically verify `expected_generation` on `boat_vms`, advance
    /// `boat_vms.workspace_generation` by 1, reserve `reserve_microcredits`
    /// from the sponsor's credit account, and persist the active
    /// `workspace_generation_reservations` row in ONE Postgres transaction.
    pub async fn wake_reserve_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
        sponsor_user_id: Uuid,
        reserve_microcredits: i64,
    ) -> Result<GenerationWakeReservation> {
        if expected_generation < 1 || reserve_microcredits <= 0 {
            return Err(Error::invalid(
                "expected_generation must be >= 1 and reserve_microcredits must be > 0",
            ));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;

        let vm_row = sqlx::query(
            "SELECT workspace_generation, s3_manifest_rev
               FROM boat_vms
              WHERE tenant_id = $1 AND id = $2
              FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;

        let current_gen: i64 = vm_row.try_get("workspace_generation")?;
        let s3_manifest_rev: i64 = vm_row.try_get("s3_manifest_rev")?;
        if current_gen != expected_generation {
            return Err(Error::conflict(format!(
                "stale workspace generation: expected {expected_generation}, current {current_gen}"
            )));
        }
        let new_generation = current_gen + 1;

        Self::roll_period_tx(&mut tx, tenant_id, sponsor_user_id).await?;
        let acct_row = sqlx::query(
            "SELECT balance_microcredits, monthly_cap_microcredits,
                    spent_this_period_microcredits, reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2
              FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(sponsor_user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| Error::conflict("insufficient credits: no credit account"))?;

        let snap = CreditAccountSnapshot::new(
            tenant_id,
            sponsor_user_id,
            acct_row.try_get("balance_microcredits")?,
            acct_row.try_get("monthly_cap_microcredits")?,
            acct_row.try_get("spent_this_period_microcredits")?,
            acct_row.try_get("reserved_microcredits")?,
        );
        if snap.available_microcredits < reserve_microcredits {
            return Err(Error::conflict("insufficient credit balance for wake reservation"));
        }
        if snap
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < reserve_microcredits)
        {
            return Err(Error::conflict("monthly spend cap exceeded for wake reservation"));
        }

        let updated_acct = sqlx::query(
            "UPDATE workspace_credit_accounts
                SET reserved_microcredits = reserved_microcredits + $3,
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
              RETURNING balance_microcredits, monthly_cap_microcredits,
                        spent_this_period_microcredits, reserved_microcredits",
        )
        .bind(tenant_id.0)
        .bind(sponsor_user_id)
        .bind(reserve_microcredits)
        .fetch_one(&mut *tx)
        .await?;

        // Publish the boot and reservation together. Relay admission and
        // pairing need this timestamp before the guest can become ready.
        let updated = sqlx::query(
            "UPDATE boat_vms
                SET workspace_generation = $3, state='running', started_at=now(),
                    last_active_at=now(), stopped_at=NULL
              WHERE tenant_id=$1 AND id=$2 AND state='stopped'
                AND kind='cloud' AND vm_tier='cloud_workspace'",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(new_generation)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Error::conflict("cloud workspace is no longer stopped"));
        }

        let res_id = Uuid::new_v4();
        let res_row = sqlx::query(
            "INSERT INTO workspace_generation_reservations
               (id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id, reserved_microcredits)
             VALUES ($1, $2, $3, $4, $2, $5, $6)
             RETURNING id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id,
                       reserved_microcredits, status, created_at, released_at",
        )
        .bind(res_id)
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(new_generation)
        .bind(sponsor_user_id)
        .bind(reserve_microcredits)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;

        let status_str: String = res_row.try_get("status")?;
        let reservation = GenerationReservation {
            id: res_row.try_get("id")?,
            tenant_id: TenantId(res_row.try_get("tenant_id")?),
            vm_id: res_row.try_get("vm_id")?,
            generation: res_row.try_get("generation")?,
            sponsor_tenant_id: TenantId(res_row.try_get("sponsor_tenant_id")?),
            sponsor_user_id: res_row.try_get("sponsor_user_id")?,
            reserved_microcredits: res_row.try_get("reserved_microcredits")?,
            status: ReservationStatus::parse(&status_str)?,
            created_at: res_row.try_get("created_at")?,
            released_at: res_row.try_get("released_at")?,
        };
        let account = CreditAccountSnapshot::new(
            tenant_id,
            sponsor_user_id,
            updated_acct.try_get("balance_microcredits")?,
            updated_acct.try_get("monthly_cap_microcredits")?,
            updated_acct.try_get("spent_this_period_microcredits")?,
            updated_acct.try_get("reserved_microcredits")?,
        );
        Ok(GenerationWakeReservation {
            generation: new_generation,
            s3_manifest_rev,
            reservation,
            account,
        })
    }

    /// Atomically consume the incoming sponsor's preauthorized credit
    /// reservation, release the prior sponsor's active reservation for this
    /// generation, close `[t0, t1)`, enqueue settlement, and open `[t1, NULL)`
    /// in ONE Postgres transaction.
    pub async fn handoff_sponsor_with_reservation(
        &self,
        req: &SponsorHandoffWithReservationRequest,
    ) -> Result<SponsorHandoffWithReservationOutcome> {
        if req.new_sponsor_tenant_id != req.tenant_id {
            return Err(Error::Forbidden);
        }
        if req.reserve_microcredits <= 0 || req.rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid(
                "reserve_microcredits and rate_microcredits_per_sec must be positive",
            ));
        }

        let mut tx = self.db.tenant_tx(req.tenant_id).await?;

        let open_row = sqlx::query(
            "SELECT transition_id, cursor_start_sec
               FROM workspace_meter_intervals
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3
                AND kind = 'paid' AND cursor_end_sec IS NULL
              FOR UPDATE",
        )
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| Error::conflict("no open paid interval to hand off"))?;
        let old_transition_id: Uuid = open_row.try_get("transition_id")?;
        let old_start: i64 = open_row.try_get("cursor_start_sec")?;
        if req.cursor_handoff_sec <= old_start {
            return Err(Error::invalid(
                "cursor_handoff_sec must be strictly greater than current cursor_start_sec",
            ));
        }

        Self::roll_period_tx(&mut tx, req.tenant_id, req.new_sponsor_user_id).await?;
        let incoming_acct = sqlx::query(
            "SELECT balance_microcredits, monthly_cap_microcredits,
                    spent_this_period_microcredits, reserved_microcredits
               FROM workspace_credit_accounts
              WHERE tenant_id = $1 AND user_id = $2
              FOR UPDATE",
        )
        .bind(req.tenant_id.0)
        .bind(req.new_sponsor_user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| Error::conflict("incoming sponsor has no credit account"))?;
        let incoming_snap = CreditAccountSnapshot::new(
            req.tenant_id,
            req.new_sponsor_user_id,
            incoming_acct.try_get("balance_microcredits")?,
            incoming_acct.try_get("monthly_cap_microcredits")?,
            incoming_acct.try_get("spent_this_period_microcredits")?,
            incoming_acct.try_get("reserved_microcredits")?,
        );
        if incoming_snap.available_microcredits < req.reserve_microcredits {
            return Err(Error::conflict(
                "incoming sponsor has insufficient available credits",
            ));
        }
        if incoming_snap
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < req.reserve_microcredits)
        {
            return Err(Error::conflict(
                "incoming sponsor has insufficient monthly spend cap remaining",
            ));
        }

        let prev_res_row = sqlx::query(
            "UPDATE workspace_generation_reservations
                SET status = 'released',
                    released_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND status = 'active'
              RETURNING id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id,
                        reserved_microcredits, settled_microcredits, status, created_at, released_at",
        )
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .fetch_optional(&mut *tx)
        .await?;

        let released_reservation = match prev_res_row {
            Some(r) => {
                let prev_user: Uuid = r.try_get("sponsor_user_id")?;
                let prev_amt: i64 = r.try_get("reserved_microcredits")?;
                let prev_unsettled =
                    prev_amt.saturating_sub(r.try_get::<i64, _>("settled_microcredits")?);
                sqlx::query(
                    "UPDATE workspace_credit_accounts
                        SET reserved_microcredits = GREATEST(0, reserved_microcredits - $3),
                            updated_at = now()
                      WHERE tenant_id = $1 AND user_id = $2",
                )
                .bind(req.tenant_id.0)
                .bind(prev_user)
                .bind(prev_unsettled)
                .execute(&mut *tx)
                .await?;
                let st: String = r.try_get("status")?;
                Some(GenerationReservation {
                    id: r.try_get("id")?,
                    tenant_id: TenantId(r.try_get("tenant_id")?),
                    vm_id: r.try_get("vm_id")?,
                    generation: r.try_get("generation")?,
                    sponsor_tenant_id: TenantId(r.try_get("sponsor_tenant_id")?),
                    sponsor_user_id: prev_user,
                    reserved_microcredits: prev_amt,
                    status: ReservationStatus::parse(&st)?,
                    created_at: r.try_get("created_at")?,
                    released_at: r.try_get("released_at")?,
                })
            }
            None => None,
        };

        let updated_incoming = sqlx::query(
            "UPDATE workspace_credit_accounts
                SET reserved_microcredits = reserved_microcredits + $3,
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2
              RETURNING balance_microcredits, monthly_cap_microcredits,
                        spent_this_period_microcredits, reserved_microcredits",
        )
        .bind(req.tenant_id.0)
        .bind(req.new_sponsor_user_id)
        .bind(req.reserve_microcredits)
        .fetch_one(&mut *tx)
        .await?;

        let new_res_row = sqlx::query(
            "INSERT INTO workspace_generation_reservations
               (id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id, reserved_microcredits)
             VALUES ($1, $2, $3, $4, $2, $5, $6)
             RETURNING id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id,
                       reserved_microcredits, status, created_at, released_at",
        )
        .bind(Uuid::new_v4())
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .bind(req.new_sponsor_user_id)
        .bind(req.reserve_microcredits)
        .fetch_one(&mut *tx)
        .await?;

        let closed_interval = Self::close_paid_interval_tx(
            &mut tx,
            req.tenant_id,
            req.vm_id,
            req.generation,
            old_transition_id,
            req.cursor_handoff_sec,
        )
        .await?;
        let settlement_outbox = Self::enqueue_settlement_tx(&mut tx, &closed_interval).await?;

        let opened_row = sqlx::query(
            "INSERT INTO workspace_meter_intervals
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec, cursor_end_sec)
             VALUES ($1, $2, $3, $4, $5, $6, 'paid', $7, $8, NULL)
             RETURNING tenant_id, vm_id, generation, transition_id, sponsor_tenant_id,
                       sponsor_user_id, kind, rate_microcredits_per_sec, cursor_start_sec,
                       cursor_end_sec, wall_started_at, wall_ended_at, wall_duration_sec",
        )
        .bind(req.tenant_id.0)
        .bind(req.vm_id)
        .bind(req.generation)
        .bind(Uuid::new_v4())
        .bind(req.new_sponsor_tenant_id.0)
        .bind(Some(req.new_sponsor_user_id))
        .bind(req.rate_microcredits_per_sec)
        .bind(req.cursor_handoff_sec)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_ledger_sqlx_err)?;

        let opened_interval = row_to_interval(&opened_row)?;
        tx.commit().await?;

        let new_st: String = new_res_row.try_get("status")?;
        let active_reservation = GenerationReservation {
            id: new_res_row.try_get("id")?,
            tenant_id: TenantId(new_res_row.try_get("tenant_id")?),
            vm_id: new_res_row.try_get("vm_id")?,
            generation: new_res_row.try_get("generation")?,
            sponsor_tenant_id: TenantId(new_res_row.try_get("sponsor_tenant_id")?),
            sponsor_user_id: new_res_row.try_get("sponsor_user_id")?,
            reserved_microcredits: new_res_row.try_get("reserved_microcredits")?,
            status: ReservationStatus::parse(&new_st)?,
            created_at: new_res_row.try_get("created_at")?,
            released_at: new_res_row.try_get("released_at")?,
        };
        let new_sponsor_account = CreditAccountSnapshot::new(
            req.tenant_id,
            req.new_sponsor_user_id,
            updated_incoming.try_get("balance_microcredits")?,
            updated_incoming.try_get("monthly_cap_microcredits")?,
            updated_incoming.try_get("spent_this_period_microcredits")?,
            updated_incoming.try_get("reserved_microcredits")?,
        );
        Ok(SponsorHandoffWithReservationOutcome {
            handoff: SponsorHandoffOutcome {
                closed_interval,
                opened_interval,
                settlement_outbox,
            },
            released_reservation,
            active_reservation,
            new_sponsor_account,
        })
    }

    /// Release the active generation reservation on sleep completion or wake rollback.
    pub async fn release_generation_reservation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Result<Option<GenerationReservation>> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        // Lock in the same order as wake. A delayed release must never
        // stop a newer boot. A failed checkpoint retains its reservation.
        sqlx::query(
            "UPDATE boat_vms v SET state='stopped', started_at=NULL, stopped_at=now()
             WHERE tenant_id=$1 AND id=$2 AND workspace_generation=$3 AND state='running'
               AND kind='cloud' AND vm_tier='cloud_workspace'
               AND EXISTS (SELECT 1 FROM workspace_generation_reservations r
                 WHERE r.tenant_id=v.tenant_id AND r.vm_id=v.id AND r.generation=$3 AND r.status='active')",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query(
            "UPDATE workspace_generation_reservations
                SET status = 'released',
                    released_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND status = 'active'
              RETURNING id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id,
                        reserved_microcredits, settled_microcredits, status, created_at, released_at",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(r) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let sponsor_user_id: Uuid = r.try_get("sponsor_user_id")?;
        let amt: i64 = r.try_get("reserved_microcredits")?;
        let unsettled = amt.saturating_sub(r.try_get::<i64, _>("settled_microcredits")?);
        sqlx::query(
            "UPDATE workspace_credit_accounts
                SET reserved_microcredits = GREATEST(0, reserved_microcredits - $3),
                    updated_at = now()
              WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant_id.0)
        .bind(sponsor_user_id)
        .bind(unsettled)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let st: String = r.try_get("status")?;
        Ok(Some(GenerationReservation {
            id: r.try_get("id")?,
            tenant_id: TenantId(r.try_get("tenant_id")?),
            vm_id: r.try_get("vm_id")?,
            generation: r.try_get("generation")?,
            sponsor_tenant_id: TenantId(r.try_get("sponsor_tenant_id")?),
            sponsor_user_id,
            reserved_microcredits: amt,
            status: ReservationStatus::parse(&st)?,
            created_at: r.try_get("created_at")?,
            released_at: r.try_get("released_at")?,
        }))
    }

    /// Finalize any open paid/free metering intervals, enqueue pending settlement
    /// outbox rows, release any active generation credit reservations, and
    /// invalidate unconsumed readiness attempts for a VM being deleted — all
    /// inside the caller's tenant-scoped transaction so deleting a Cloud Hub
    /// never leaves an orphan billing session or locked credit reservation.
    pub async fn close_open_metering_for_vm_tx(
        tx: &mut Transaction<'static, Postgres>,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> Result<()> {
        // 1. Close any open paid intervals and enqueue their settlement outbox rows.
        let open_paid = sqlx::query(
            "SELECT generation, transition_id, cursor_start_sec, wall_started_at
               FROM workspace_meter_intervals
              WHERE tenant_id = $1 AND vm_id = $2
                AND kind = 'paid' AND cursor_end_sec IS NULL
              FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_all(&mut **tx)
        .await?;

        let now = OffsetDateTime::now_utc();
        for row in open_paid {
            let generation: i64 = row.try_get("generation")?;
            let transition_id: Uuid = row.try_get("transition_id")?;
            let cursor_start_sec: i64 = row.try_get("cursor_start_sec")?;
            let wall_started_at: OffsetDateTime = row.try_get("wall_started_at")?;
            let elapsed_sec = (now - wall_started_at).whole_seconds().max(1);
            let cursor_end_sec = cursor_start_sec.saturating_add(elapsed_sec);
            let closed = Self::close_paid_interval_tx(
                tx,
                tenant_id,
                vm_id,
                generation,
                transition_id,
                cursor_end_sec,
            )
            .await?;
            let _ = Self::enqueue_settlement_tx(tx, &closed).await?;
        }

        // 2. Close any open free intervals (`idle_grace`, `outage`, `save_drain`).
        sqlx::query(
            "UPDATE workspace_meter_intervals
                SET wall_ended_at = now(),
                    wall_duration_sec = GREATEST(0, EXTRACT(EPOCH FROM (now() - wall_started_at))::bigint)
              WHERE tenant_id = $1 AND vm_id = $2
                AND kind <> 'paid' AND wall_ended_at IS NULL",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut **tx)
        .await?;

        // 3. Release any active generation reservations and return reserved credits.
        let released = sqlx::query(
            "UPDATE workspace_generation_reservations
                SET status = 'released',
                    released_at = now()
              WHERE tenant_id = $1 AND vm_id = $2 AND status = 'active'
              RETURNING sponsor_user_id, reserved_microcredits - settled_microcredits AS unsettled",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_all(&mut **tx)
        .await?;

        for row in released {
            let sponsor_user_id: Uuid = row.try_get("sponsor_user_id")?;
            let amt: i64 = row.try_get("unsettled")?;
            sqlx::query(
                "UPDATE workspace_credit_accounts
                    SET reserved_microcredits = GREATEST(0, reserved_microcredits - $3),
                        updated_at = now()
                  WHERE tenant_id = $1 AND user_id = $2",
            )
            .bind(tenant_id.0)
            .bind(sponsor_user_id)
            .bind(amt)
            .execute(&mut **tx)
            .await?;
        }

        // 4. Invalidate any unconsumed readiness attempts so no late receipt can land.
        sqlx::query(
            "UPDATE workspace_readiness_attempts
                SET invalidated_at = now()
              WHERE tenant_id = $1 AND vm_id = $2
                AND invalidated_at IS NULL AND consumed_at IS NULL",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }
}

/// Pure-Rust in-memory credit ledger mirroring every SQL constraint and
/// transaction invariant (`btree_gist` non-overlap, single-use `attempt_nonce`,
/// disconnect invalidation, atomic sponsor handoff, free 60s save-and-drain,
/// idempotent outbox flush) for deterministic unit tests.
#[derive(Default)]
pub struct InMemoryCreditLedger {
    attempts: Mutex<Vec<ReadinessAttempt>>,
    receipts: Mutex<Vec<AcceptedReadinessReceipt>>,
    consumed_nonces: Mutex<HashSet<(TenantId, Uuid, i64, Uuid)>>,
    intervals: Mutex<Vec<MeterInterval>>,
    outbox: Mutex<Vec<SettlementOutboxEntry>>,
    accounts: Mutex<HashMap<(TenantId, Uuid), CreditAccountSnapshot>>,
    vm_generations: Mutex<HashMap<(TenantId, Uuid), (i64, i64)>>,
    reservations: Mutex<Vec<GenerationReservation>>,
}

impl InMemoryCreditLedger {
    fn paid_ranges_overlap(a_start: i64, a_end: Option<i64>, b_start: i64, b_end: Option<i64>) -> bool {
        let a_hi = a_end.unwrap_or(i64::MAX);
        let b_hi = b_end.unwrap_or(i64::MAX);
        a_start < b_hi && b_start < a_hi
    }

    pub async fn mint_attempt_nonce(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        expected_manifest_rev: i64,
    ) -> Result<ReadinessAttempt> {
        if generation < 1 || expected_manifest_rev < 0 {
            return Err(Error::invalid("invalid workspace generation or manifest revision"));
        }
        let now = OffsetDateTime::now_utc();
        let mut attempts = self.attempts.lock().await;
        for a in attempts.iter_mut() {
            if a.tenant_id == tenant_id
                && a.vm_id == vm_id
                && a.generation == generation
                && a.invalidated_at.is_none()
            {
                a.invalidated_at = Some(now);
            }
        }
        let attempt = ReadinessAttempt {
            tenant_id,
            vm_id,
            generation,
            attempt_nonce: Uuid::new_v4(),
            expected_manifest_rev,
            minted_at: now,
            invalidated_at: None,
            consumed_at: None,
        };
        attempts.push(attempt.clone());
        Ok(attempt)
    }

    pub async fn invalidate_attempt_nonces(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> u64 {
        let now = OffsetDateTime::now_utc();
        let mut attempts = self.attempts.lock().await;
        let mut n = 0u64;
        for a in attempts.iter_mut() {
            if a.tenant_id == tenant_id
                && a.vm_id == vm_id
                && a.generation == generation
                && a.invalidated_at.is_none()
            {
                a.invalidated_at = Some(now);
                n += 1;
            }
        }
        n
    }

    pub async fn accept_readiness_receipt(
        &self,
        sub: &ReadinessReceiptSubmission,
    ) -> Result<AcceptedReadinessReceipt> {
        if !sub.tool_ready_ok {
            return Err(Error::invalid(
                "workspace readiness receipt rejected: tool_ready_ok must be true",
            ));
        }
        if sub.tool_name.is_empty() || sub.tool_name.len() > 64 {
            return Err(Error::invalid("invalid workspace tool_name"));
        }
        if sub.cert_serial.len() < 8 || sub.cert_serial.len() > 64 {
            return Err(Error::invalid("invalid device certificate serial"));
        }
        let now = OffsetDateTime::now_utc();
        let mut attempts = self.attempts.lock().await;
        let matching = attempts.iter_mut().find(|a| {
            a.tenant_id == sub.tenant_id
                && a.vm_id == sub.vm_id
                && a.generation == sub.generation
                && a.attempt_nonce == sub.attempt_nonce
                && a.expected_manifest_rev == sub.expected_manifest_rev
                && a.invalidated_at.is_none()
                && a.consumed_at.is_none()
        });
        let Some(attempt) = matching else {
            return Err(Error::conflict(
                "readiness receipt rejected: stale, invalidated, mismatched, or replayed attempt nonce",
            ));
        };
        let key = (sub.tenant_id, sub.vm_id, sub.generation, sub.attempt_nonce);
        let mut consumed = self.consumed_nonces.lock().await;
        if !consumed.insert(key) {
            return Err(Error::conflict("readiness attempt nonce already consumed"));
        }
        attempt.consumed_at = Some(now);

        let receipt = AcceptedReadinessReceipt {
            tenant_id: sub.tenant_id,
            vm_id: sub.vm_id,
            generation: sub.generation,
            receipt_id: Uuid::new_v4(),
            attempt_nonce: sub.attempt_nonce,
            expected_manifest_rev: sub.expected_manifest_rev,
            tool_name: sub.tool_name.clone(),
            cert_serial: sub.cert_serial.clone(),
            accepted_at: now,
        };
        self.receipts.lock().await.push(receipt.clone());
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_paid_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        cursor_start_sec: i64,
        rate_microcredits_per_sec: i64,
    ) -> Result<MeterInterval> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if cursor_start_sec < 0 || rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid(
                "paid interval requires cursor_start_sec >= 0 and positive rate",
            ));
        }
        let active_nonces: HashSet<Uuid> = self
            .attempts
            .lock()
            .await
            .iter()
            .filter(|a| {
                a.tenant_id == tenant_id
                    && a.vm_id == vm_id
                    && a.generation == generation
                    && a.consumed_at.is_some()
                    && a.invalidated_at.is_none()
            })
            .map(|a| a.attempt_nonce)
            .collect();
        let has_active_receipt = self.receipts.lock().await.iter().any(|r| {
            r.tenant_id == tenant_id
                && r.vm_id == vm_id
                && r.generation == generation
                && active_nonces.contains(&r.attempt_nonce)
        });
        if !has_active_receipt {
            return Err(Error::conflict(
                "cannot start paid metering without an active accepted generation readiness receipt",
            ));
        }
        let mut intervals = self.intervals.lock().await;
        for existing in intervals.iter() {
            if existing.tenant_id == tenant_id
                && existing.vm_id == vm_id
                && existing.generation == generation
                && existing.kind == IntervalKind::Paid
            {
                let ex_start = existing.cursor_start_sec.unwrap_or(0);
                if Self::paid_ranges_overlap(ex_start, existing.cursor_end_sec, cursor_start_sec, None) {
                    return Err(Error::conflict(
                        "overlapping paid workspace metering interval",
                    ));
                }
            }
        }
        let iv = MeterInterval {
            tenant_id,
            vm_id,
            generation,
            transition_id: Uuid::new_v4(),
            sponsor_tenant_id,
            sponsor_user_id,
            kind: IntervalKind::Paid,
            rate_microcredits_per_sec,
            cursor_start_sec: Some(cursor_start_sec),
            cursor_end_sec: None,
            wall_started_at: OffsetDateTime::now_utc(),
            wall_ended_at: None,
            wall_duration_sec: None,
        };
        intervals.push(iv.clone());
        Ok(iv)
    }

    /// Insert a pre-closed paid interval directly (primarily to verify
    /// `btree_gist`-equivalent overlap rejection on closed ranges in unit tests).
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_closed_paid_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        cursor_start_sec: i64,
        cursor_end_sec: i64,
        rate_microcredits_per_sec: i64,
    ) -> Result<MeterInterval> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if cursor_start_sec < 0 || cursor_end_sec <= cursor_start_sec || rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid("invalid closed paid interval bounds or rate"));
        }
        let mut intervals = self.intervals.lock().await;
        for existing in intervals.iter() {
            if existing.tenant_id == tenant_id
                && existing.vm_id == vm_id
                && existing.generation == generation
                && existing.kind == IntervalKind::Paid
            {
                let ex_start = existing.cursor_start_sec.unwrap_or(0);
                if Self::paid_ranges_overlap(
                    ex_start,
                    existing.cursor_end_sec,
                    cursor_start_sec,
                    Some(cursor_end_sec),
                ) {
                    return Err(Error::conflict(
                        "overlapping paid workspace metering interval",
                    ));
                }
            }
        }
        let now = OffsetDateTime::now_utc();
        let iv = MeterInterval {
            tenant_id,
            vm_id,
            generation,
            transition_id: Uuid::new_v4(),
            sponsor_tenant_id,
            sponsor_user_id,
            kind: IntervalKind::Paid,
            rate_microcredits_per_sec,
            cursor_start_sec: Some(cursor_start_sec),
            cursor_end_sec: Some(cursor_end_sec),
            wall_started_at: now,
            wall_ended_at: Some(now),
            wall_duration_sec: Some(cursor_end_sec - cursor_start_sec),
        };
        intervals.push(iv.clone());
        Ok(iv)
    }

    pub async fn close_paid_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        transition_id: Uuid,
        cursor_end_sec: i64,
    ) -> Result<(MeterInterval, SettlementOutboxEntry)> {
        let mut intervals = self.intervals.lock().await;
        let idx = intervals
            .iter()
            .position(|iv| {
                iv.tenant_id == tenant_id
                    && iv.vm_id == vm_id
                    && iv.generation == generation
                    && iv.transition_id == transition_id
                    && iv.kind == IntervalKind::Paid
                    && iv.cursor_end_sec.is_none()
            })
            .ok_or_else(|| Error::conflict("no matching open paid metering interval"))?;
        let start = intervals[idx].cursor_start_sec.unwrap_or(0);
        if cursor_end_sec <= start {
            return Err(Error::invalid("cursor_end_sec must be > cursor_start_sec"));
        }
        for (i, other) in intervals.iter().enumerate() {
            if i != idx
                && other.tenant_id == tenant_id
                && other.vm_id == vm_id
                && other.generation == generation
                && other.kind == IntervalKind::Paid
            {
                let ex_start = other.cursor_start_sec.unwrap_or(0);
                if Self::paid_ranges_overlap(ex_start, other.cursor_end_sec, start, Some(cursor_end_sec)) {
                    return Err(Error::conflict(
                        "overlapping paid workspace metering interval",
                    ));
                }
            }
        }
        let now = OffsetDateTime::now_utc();
        intervals[idx].cursor_end_sec = Some(cursor_end_sec);
        intervals[idx].wall_ended_at = Some(now);
        intervals[idx].wall_duration_sec =
            Some((now - intervals[idx].wall_started_at).whole_seconds().max(0));
        let closed = intervals[idx].clone();
        drop(intervals);
        let outbox = self.enqueue_settlement(&closed).await?;
        Ok((closed, outbox))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_free_interval(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        kind: IntervalKind,
        wall_started_at: OffsetDateTime,
        wall_ended_at: Option<OffsetDateTime>,
    ) -> Result<MeterInterval> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if kind == IntervalKind::Paid {
            return Err(Error::invalid("use open_paid_interval for paid intervals"));
        }
        let wall_duration_sec = match wall_ended_at {
            Some(end) => {
                if end < wall_started_at {
                    return Err(Error::invalid("wall_ended_at must be >= wall_started_at"));
                }
                Some((end - wall_started_at).whole_seconds())
            }
            None => None,
        };
        let iv = MeterInterval {
            tenant_id,
            vm_id,
            generation,
            transition_id: Uuid::new_v4(),
            sponsor_tenant_id,
            sponsor_user_id,
            kind,
            rate_microcredits_per_sec: 0,
            cursor_start_sec: None,
            cursor_end_sec: None,
            wall_started_at,
            wall_ended_at,
            wall_duration_sec,
        };
        self.intervals.lock().await.push(iv.clone());
        Ok(iv)
    }

    pub async fn handoff_sponsor(
        &self,
        req: &SponsorHandoffRequest,
    ) -> Result<SponsorHandoffOutcome> {
        if req.new_sponsor_tenant_id != req.tenant_id {
            return Err(Error::Forbidden);
        }
        if req.rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid("handoff rate must be positive"));
        }
        let mut intervals = self.intervals.lock().await;
        let idx = intervals
            .iter()
            .position(|iv| {
                iv.tenant_id == req.tenant_id
                    && iv.vm_id == req.vm_id
                    && iv.generation == req.generation
                    && iv.kind == IntervalKind::Paid
                    && iv.cursor_end_sec.is_none()
            })
            .ok_or_else(|| Error::conflict("no open paid interval to hand off"))?;
        let old_start = intervals[idx].cursor_start_sec.unwrap_or(0);
        if req.cursor_handoff_sec <= old_start {
            return Err(Error::invalid(
                "cursor_handoff_sec must be strictly greater than current cursor_start_sec",
            ));
        }
        let now = OffsetDateTime::now_utc();
        intervals[idx].cursor_end_sec = Some(req.cursor_handoff_sec);
        intervals[idx].wall_ended_at = Some(now);
        intervals[idx].wall_duration_sec =
            Some((now - intervals[idx].wall_started_at).whole_seconds().max(0));
        let closed_interval = intervals[idx].clone();

        let opened_interval = MeterInterval {
            tenant_id: req.tenant_id,
            vm_id: req.vm_id,
            generation: req.generation,
            transition_id: Uuid::new_v4(),
            sponsor_tenant_id: req.new_sponsor_tenant_id,
            sponsor_user_id: req.new_sponsor_user_id,
            kind: IntervalKind::Paid,
            rate_microcredits_per_sec: req.rate_microcredits_per_sec,
            cursor_start_sec: Some(req.cursor_handoff_sec),
            cursor_end_sec: None,
            wall_started_at: now,
            wall_ended_at: None,
            wall_duration_sec: None,
        };
        intervals.push(opened_interval.clone());
        drop(intervals);

        let settlement_outbox = self.enqueue_settlement(&closed_interval).await?;
        Ok(SponsorHandoffOutcome {
            closed_interval,
            opened_interval,
            settlement_outbox,
        })
    }

    pub async fn trigger_save_and_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Option<Uuid>,
        cursor_stop_sec: i64,
    ) -> Result<SaveDrainOutcome> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        let mut intervals = self.intervals.lock().await;
        let open_idx = intervals.iter().position(|iv| {
            iv.tenant_id == tenant_id
                && iv.vm_id == vm_id
                && iv.generation == generation
                && iv.kind == IntervalKind::Paid
                && iv.cursor_end_sec.is_none()
        });
        let now = OffsetDateTime::now_utc();
        let closed_paid_interval = if let Some(idx) = open_idx {
            let start = intervals[idx].cursor_start_sec.unwrap_or(0);
            if cursor_stop_sec <= start {
                return Err(Error::invalid("cursor_stop_sec must be > cursor_start_sec"));
            }
            intervals[idx].cursor_end_sec = Some(cursor_stop_sec);
            intervals[idx].wall_ended_at = Some(now);
            intervals[idx].wall_duration_sec =
                Some((now - intervals[idx].wall_started_at).whole_seconds().max(0));
            Some(intervals[idx].clone())
        } else {
            None
        };

        let save_drain_interval = MeterInterval {
            tenant_id,
            vm_id,
            generation,
            transition_id: Uuid::new_v4(),
            sponsor_tenant_id,
            sponsor_user_id,
            kind: IntervalKind::SaveDrain,
            rate_microcredits_per_sec: 0,
            cursor_start_sec: None,
            cursor_end_sec: None,
            wall_started_at: now,
            wall_ended_at: None,
            wall_duration_sec: None,
        };
        intervals.push(save_drain_interval.clone());
        drop(intervals);

        let settlement_outbox = match &closed_paid_interval {
            Some(closed) => Some(self.enqueue_settlement(closed).await?),
            None => None,
        };

        Ok(SaveDrainOutcome {
            closed_paid_interval,
            settlement_outbox,
            save_drain_interval,
            budget_secs: FREE_SAVE_DRAIN_BUDGET_SECS,
        })
    }

    pub async fn complete_save_and_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        transition_id: Uuid,
        wall_duration_sec: i64,
    ) -> Result<MeterInterval> {
        if wall_duration_sec < 0 {
            return Err(Error::invalid("wall_duration_sec must be >= 0"));
        }
        let mut intervals = self.intervals.lock().await;
        let iv = intervals
            .iter_mut()
            .find(|iv| {
                iv.tenant_id == tenant_id
                    && iv.vm_id == vm_id
                    && iv.generation == generation
                    && iv.transition_id == transition_id
                    && iv.kind == IntervalKind::SaveDrain
                    && iv.wall_ended_at.is_none()
            })
            .ok_or_else(|| Error::conflict("no matching open save_drain interval"))?;
        iv.wall_ended_at = Some(OffsetDateTime::now_utc());
        iv.wall_duration_sec = Some(wall_duration_sec);
        Ok(iv.clone())
    }

    pub async fn enqueue_settlement(
        &self,
        interval: &MeterInterval,
    ) -> Result<SettlementOutboxEntry> {
        if interval.kind != IntervalKind::Paid || interval.cursor_end_sec.is_none() {
            return Err(Error::invalid(
                "settlement outbox requires a closed paid interval",
            ));
        }
        let idem_key = settlement_idempotency_key(
            interval.tenant_id,
            interval.vm_id,
            interval.generation,
            interval.transition_id,
        );
        let mut outbox = self.outbox.lock().await;
        if let Some(existing) = outbox
            .iter()
            .find(|e| e.tenant_id == interval.tenant_id && e.idempotency_key == idem_key)
        {
            return Ok(existing.clone());
        }
        let entry = SettlementOutboxEntry {
            id: Uuid::new_v4(),
            tenant_id: interval.tenant_id,
            vm_id: interval.vm_id,
            generation: interval.generation,
            transition_id: interval.transition_id,
            sponsor_tenant_id: interval.sponsor_tenant_id,
            sponsor_user_id: interval.sponsor_user_id,
            idempotency_key: idem_key,
            ready_seconds: interval.ready_seconds(),
            microcredits_charged: interval.microcredits_charged(),
            status: SettlementStatus::Pending,
            stripe_usage_record_id: None,
            attempt_count: 0,
            last_error: None,
            created_at: OffsetDateTime::now_utc(),
            flushed_at: None,
        };
        outbox.push(entry.clone());
        Ok(entry)
    }

    pub async fn flush_pending_settlements(
        &self,
        tenant_id: TenantId,
        sink: &dyn CreditSettlementSink,
    ) -> Result<Vec<SettlementOutboxEntry>> {
        let candidates: Vec<SettlementOutboxEntry> = {
            let mut outbox = self.outbox.lock().await;
            let mut claimed = Vec::new();
            for e in outbox.iter_mut() {
                if e.tenant_id == tenant_id
                    && matches!(e.status, SettlementStatus::Pending | SettlementStatus::Failed)
                {
                    e.status = SettlementStatus::Flushing;
                    claimed.push(e.clone());
                }
            }
            claimed
        };

        let mut results = Vec::with_capacity(candidates.len());
        for entry in candidates {
            let res = sink.flush_settlement(&entry).await;
            let mut outbox = self.outbox.lock().await;
            if let Some(row) = outbox.iter_mut().find(|e| e.id == entry.id) {
                row.attempt_count += 1;
                match res {
                    Ok(stripe_id) => {
                        row.status = SettlementStatus::Flushed;
                        row.stripe_usage_record_id = Some(stripe_id);
                        row.last_error = None;
                        row.flushed_at = Some(OffsetDateTime::now_utc());
                    }
                    Err(err) => {
                        row.status = SettlementStatus::Failed;
                        row.last_error = Some(err.to_string());
                    }
                }
                results.push(row.clone());
            }
        }
        Ok(results)
    }

    pub async fn summarize_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> GenerationBillingSnapshot {
        let intervals: Vec<MeterInterval> = self
            .intervals
            .lock()
            .await
            .iter()
            .filter(|iv| {
                iv.tenant_id == tenant_id && iv.vm_id == vm_id && iv.generation == generation
            })
            .cloned()
            .collect();
        let latest = self
            .receipts
            .lock()
            .await
            .iter()
            .rev()
            .find(|r| r.tenant_id == tenant_id && r.vm_id == vm_id && r.generation == generation)
            .cloned();
        let (manifest_rev, tool_name) = match latest {
            Some(r) => (Some(r.expected_manifest_rev), Some(r.tool_name)),
            None => (None, None),
        };
        build_snapshot(
            tenant_id,
            vm_id,
            generation,
            intervals,
            manifest_rev,
            tool_name,
        )
    }

    pub async fn get_credit_account(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
    ) -> CreditAccountSnapshot {
        self.accounts
            .lock()
            .await
            .get(&(tenant_id, user_id))
            .cloned()
            .unwrap_or_else(|| CreditAccountSnapshot::new(tenant_id, user_id, 0, Some(0), 0, 0))
    }

    pub async fn upsert_credit_account(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        balance_microcredits: i64,
        monthly_cap_microcredits: Option<i64>,
        spent_this_period_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if balance_microcredits < 0
            || spent_this_period_microcredits < 0
            || monthly_cap_microcredits.is_some_and(|c| c < 0)
        {
            return Err(Error::invalid("credit account amounts must be non-negative"));
        }
        let mut accounts = self.accounts.lock().await;
        let existing_reserved = accounts
            .get(&(tenant_id, user_id))
            .map(|a| a.reserved_microcredits)
            .unwrap_or(0)
            .min(balance_microcredits);
        let snap = CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            balance_microcredits,
            monthly_cap_microcredits,
            spent_this_period_microcredits,
            existing_reserved,
        );
        accounts.insert((tenant_id, user_id), snap.clone());
        Ok(snap)
    }

    pub async fn reserve_credits(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        reserve_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if reserve_microcredits <= 0 {
            return Err(Error::invalid("reserve_microcredits must be positive"));
        }
        let mut accounts = self.accounts.lock().await;
        let current = accounts
            .get(&(tenant_id, user_id))
            .cloned()
            .ok_or_else(|| Error::conflict("insufficient credits: no credit account"))?;
        if current.available_microcredits < reserve_microcredits {
            return Err(Error::conflict("insufficient credit balance for reservation"));
        }
        if current
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < reserve_microcredits)
        {
            return Err(Error::conflict("monthly spend cap exceeded for reservation"));
        }
        let updated = CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            current.balance_microcredits,
            current.monthly_cap_microcredits,
            current.spent_this_period_microcredits,
            current.reserved_microcredits + reserve_microcredits,
        );
        accounts.insert((tenant_id, user_id), updated.clone());
        Ok(updated)
    }

    pub async fn release_reservation(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        release_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if release_microcredits < 0 {
            return Err(Error::invalid("release_microcredits must be non-negative"));
        }
        let mut accounts = self.accounts.lock().await;
        let current = accounts
            .get(&(tenant_id, user_id))
            .cloned()
            .ok_or(Error::NotFound)?;
        let updated = CreditAccountSnapshot::new(
            tenant_id,
            user_id,
            current.balance_microcredits,
            current.monthly_cap_microcredits,
            current.spent_this_period_microcredits,
            (current.reserved_microcredits - release_microcredits).max(0),
        );
        accounts.insert((tenant_id, user_id), updated.clone());
        Ok(updated)
    }

    pub async fn authorize_sponsor(
        &self,
        tenant_id: TenantId,
        sponsor_tenant_id: TenantId,
        sponsor_user_id: Uuid,
        min_microcredits: i64,
    ) -> Result<CreditAccountSnapshot> {
        if sponsor_tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        let snap = self.get_credit_account(tenant_id, sponsor_user_id).await;
        if snap.available_microcredits < min_microcredits {
            return Err(Error::conflict("sponsor has insufficient available credits"));
        }
        if snap
            .cap_remaining_microcredits
            .is_some_and(|rem| rem < min_microcredits)
        {
            return Err(Error::conflict("sponsor has insufficient monthly spend cap remaining"));
        }
        Ok(snap)
    }

    pub async fn seed_vm_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        s3_manifest_rev: i64,
    ) {
        self.vm_generations
            .lock()
            .await
            .insert((tenant_id, vm_id), (generation, s3_manifest_rev));
    }

    pub async fn wake_reserve_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
        sponsor_user_id: Uuid,
        reserve_microcredits: i64,
    ) -> Result<GenerationWakeReservation> {
        if expected_generation < 1 || reserve_microcredits <= 0 {
            return Err(Error::invalid(
                "expected_generation must be >= 1 and reserve_microcredits must be > 0",
            ));
        }
        let mut gens = self.vm_generations.lock().await;
        let (cur_gen, manifest_rev) = gens
            .get(&(tenant_id, vm_id))
            .copied()
            .unwrap_or((1, 0));
        if cur_gen != expected_generation {
            return Err(Error::conflict(format!(
                "stale workspace generation: expected {expected_generation}, current {cur_gen}"
            )));
        }
        let account = self
            .reserve_credits(tenant_id, sponsor_user_id, reserve_microcredits)
            .await?;
        let new_generation = cur_gen + 1;
        gens.insert((tenant_id, vm_id), (new_generation, manifest_rev));
        drop(gens);

        let reservation = GenerationReservation {
            id: Uuid::new_v4(),
            tenant_id,
            vm_id,
            generation: new_generation,
            sponsor_tenant_id: tenant_id,
            sponsor_user_id,
            reserved_microcredits: reserve_microcredits,
            status: ReservationStatus::Active,
            created_at: OffsetDateTime::now_utc(),
            released_at: None,
        };
        self.reservations.lock().await.push(reservation.clone());
        Ok(GenerationWakeReservation {
            generation: new_generation,
            s3_manifest_rev: manifest_rev,
            reservation,
            account,
        })
    }

    pub async fn handoff_sponsor_with_reservation(
        &self,
        req: &SponsorHandoffWithReservationRequest,
    ) -> Result<SponsorHandoffWithReservationOutcome> {
        if req.new_sponsor_tenant_id != req.tenant_id {
            return Err(Error::Forbidden);
        }
        if req.reserve_microcredits <= 0 || req.rate_microcredits_per_sec <= 0 {
            return Err(Error::invalid(
                "reserve_microcredits and rate_microcredits_per_sec must be positive",
            ));
        }
        self.authorize_sponsor(
            req.tenant_id,
            req.new_sponsor_tenant_id,
            req.new_sponsor_user_id,
            req.reserve_microcredits,
        )
        .await?;

        let handoff = self
            .handoff_sponsor(&SponsorHandoffRequest {
                tenant_id: req.tenant_id,
                vm_id: req.vm_id,
                generation: req.generation,
                cursor_handoff_sec: req.cursor_handoff_sec,
                new_sponsor_tenant_id: req.new_sponsor_tenant_id,
                new_sponsor_user_id: Some(req.new_sponsor_user_id),
                rate_microcredits_per_sec: req.rate_microcredits_per_sec,
            })
            .await?;

        let released_reservation = self
            .release_generation_reservation(req.tenant_id, req.vm_id, req.generation)
            .await?;
        let new_sponsor_account = self
            .reserve_credits(
                req.tenant_id,
                req.new_sponsor_user_id,
                req.reserve_microcredits,
            )
            .await?;
        let active_reservation = GenerationReservation {
            id: Uuid::new_v4(),
            tenant_id: req.tenant_id,
            vm_id: req.vm_id,
            generation: req.generation,
            sponsor_tenant_id: req.tenant_id,
            sponsor_user_id: req.new_sponsor_user_id,
            reserved_microcredits: req.reserve_microcredits,
            status: ReservationStatus::Active,
            created_at: OffsetDateTime::now_utc(),
            released_at: None,
        };
        self.reservations
            .lock()
            .await
            .push(active_reservation.clone());
        Ok(SponsorHandoffWithReservationOutcome {
            handoff,
            released_reservation,
            active_reservation,
            new_sponsor_account,
        })
    }

    pub async fn release_generation_reservation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Result<Option<GenerationReservation>> {
        let mut reservations = self.reservations.lock().await;
        let Some(res) = reservations.iter_mut().find(|r| {
            r.tenant_id == tenant_id
                && r.vm_id == vm_id
                && r.generation == generation
                && r.status == ReservationStatus::Active
        }) else {
            return Ok(None);
        };
        res.status = ReservationStatus::Released;
        res.released_at = Some(OffsetDateTime::now_utc());
        let released = res.clone();
        drop(reservations);
        self.release_reservation(
            tenant_id,
            released.sponsor_user_id,
            released.reserved_microcredits,
        )
        .await?;
        Ok(Some(released))
    }
}
