//! Boat VM cost guardrails.
//!
//! A Boat VM costs real money per minute, so before any VM is created or
//! started three things must hold:
//!
//! 1. The tenant is entitled to compute ([`ComputeGate`]): on the hosted
//!    service that means an active paid subscription (or an operator-set
//!    exemption). A tenant without a payment method, or in dunning grace,
//!    cannot start VMs. This is what stops a free signup from becoming a
//!    crypto miner. Self-hosted servers without billing use [`AllowAll`].
//! 2. The tenant is under its hard monthly VM-minute cap ([`minutes_used`],
//!    [`monthly_cap`], per active member by default): finished runs this
//!    month plus the live time of everything still running.
//! 3. The [`enforce_once`] sweep stops running VMs of tenants that have
//!    crossed their cap or lost entitlement, and [`reconcile_once`] heals rows
//!    left in a transitional state by a crashed request, and VMs that the
//!    provider still runs although the database says they are stopped, so a
//!    crash never leaks billable minutes.

use crate::lifecycle::{record_usage_in_tx, UsageMeterSink, UsageRecord, VmProvisioner};
use crate::registry::TunnelRegistry;
use async_trait::async_trait;
use bp_ent_core::{audit, Db, Error, Result, TenantId, Tx};
use sqlx::Row;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// What the billing system says about a tenant's right to run compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComputeVerdict {
    /// Paid up (or exempt): VMs may be created and started.
    Allow,
    /// No new starts, but running VMs may finish (e.g. never subscribed).
    Deny,
    /// No new starts, and running VMs are to be stopped (dunning grace,
    /// lapsed subscription).
    DenyAndStop,
}

impl ComputeVerdict {
    pub fn allows_start(self) -> bool {
        self == Self::Allow
    }
    pub fn must_stop(self) -> bool {
        self == Self::DenyAndStop
    }
}

/// Decides whether a tenant may run Boat VMs. Implemented in `bp-ent-api`
/// on top of the Stripe billing state; the relay never reads billing tables.
#[async_trait]
pub trait ComputeGate: Send + Sync {
    async fn verdict(&self, tenant: TenantId) -> Result<ComputeVerdict>;
}

/// No billing on this server (self-hosted): every tenant may run compute.
/// The monthly minute cap still applies.
#[derive(Default)]
pub struct AllowAll;

#[async_trait]
impl ComputeGate for AllowAll {
    async fn verdict(&self, _tenant: TenantId) -> Result<ComputeVerdict> {
        Ok(ComputeVerdict::Allow)
    }
}

/// Guardrail settings.
#[derive(Clone, Debug)]
pub struct GuardConfig {
    /// Hard cap of VM minutes per active member per calendar month (UTC);
    /// a tenant's cap is this times its active members (at least one). A
    /// per-tenant row in `boat_vm_quotas` overrides it. `None`: no default
    /// cap (self-hosted servers that pay their own compute).
    pub monthly_minutes_per_seat: Option<i64>,
    /// A row stuck in `provisioning` / `stopping` longer than this is healed
    /// by the reconciler.
    pub stuck_after: Duration,
    /// Start an always-on VM again when its machine is found not running
    /// although nobody stopped it. Off by default.
    pub always_on_restart: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            // 250,000 VM-minutes/seat/month covers >5 always-on hubs (1 always-on
            // hub = 44,640 min in a 31-day month) while keeping an anti-abuse cap.
            monthly_minutes_per_seat: Some(250_000),
            stuck_after: Duration::from_secs(600),
            always_on_restart: false,
        }
    }
}

fn parse_monthly_minutes_per_seat(raw: Option<&str>, default: Option<i64>) -> anyhow::Result<Option<i64>> {
    match raw.map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) if v.is_empty() => Ok(default),
        Some(v) if v == "off" => Ok(None),
        Some(v) => Ok(Some(
            v.parse::<i64>()
                .map_err(|_| {
                    anyhow::anyhow!(
                        "BP_VM_MONTHLY_MINUTES_PER_SEAT must be a number of minutes or `off`"
                    )
                })?
                .max(0),
        )),
    }
}

/// How many times in [`ALWAYS_ON_RESTART_WINDOW`] the reconciler starts one
/// always-on VM again by itself. When exhausted, recovery waits until an
/// attempt falls outside the window.
/// Counted from the audit log, so a restart of this server does not reset it.
pub const ALWAYS_ON_RESTARTS_PER_WINDOW: i64 = 3;
pub const ALWAYS_ON_RESTART_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

impl GuardConfig {
    /// `BP_VM_MONTHLY_MINUTES_PER_SEAT` (default 250000 = >5 always-on hubs;
    /// `off` for no default cap), `BP_VM_STUCK_AFTER_SECS` (default 600, min 60) and
    /// `BP_VM_ALWAYS_ON_RESTART` (`1` or `true` to turn it on; off otherwise).
    pub fn from_env() -> anyhow::Result<Self> {
        let d = Self::default();
        let raw = std::env::var("BP_VM_MONTHLY_MINUTES_PER_SEAT").ok();
        let per_seat = parse_monthly_minutes_per_seat(raw.as_deref(), d.monthly_minutes_per_seat)?;
        Ok(Self {
            monthly_minutes_per_seat: per_seat,
            stuck_after: Duration::from_secs(
                bp_ent_core::config::env_parse("BP_VM_STUCK_AFTER_SECS", d.stuck_after.as_secs())?
                    .max(60),
            ),
            always_on_restart: matches!(
                std::env::var("BP_VM_ALWAYS_ON_RESTART").ok().map(|v| v.trim().to_ascii_lowercase()).as_deref(),
                Some("1" | "true")
            ),
        })
    }
}

/// The tenant's cap in minutes (`None`: uncapped): its override row, else
/// the per-seat default times its active members.
pub async fn monthly_cap(tx: &mut Tx, tenant: TenantId, cfg: &GuardConfig) -> Result<Option<i64>> {
    let over: Option<i64> =
        sqlx::query_scalar("SELECT monthly_minute_cap FROM boat_vm_quotas WHERE tenant_id = $1")
            .bind(tenant.0)
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
    if let Some(cap) = over {
        return Ok(Some(cap.max(0)));
    }
    let Some(per_seat) = cfg.monthly_minutes_per_seat else {
        return Ok(None);
    };
    let seats: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE tenant_id = $1 AND status = 'active'")
            .bind(tenant.0)
            .fetch_one(&mut **tx)
            .await?;
    Ok(Some(per_seat.saturating_mul(seats.max(1))))
}

/// Billable seconds this calendar month (UTC): finished runs that stopped
/// this month, plus the elapsed time of running VMs without a credit reservation.
pub async fn seconds_used(tx: &mut Tx, tenant: TenantId) -> Result<i64> {
    let secs: i64 = sqlx::query_scalar(
        "SELECT (COALESCE((SELECT sum(duration_seconds) FROM boat_vm_usage_records \
                   WHERE tenant_id = $1 AND stopped_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'), 0) \
               + COALESCE((SELECT sum(GREATEST(0, extract(epoch FROM now() - GREATEST(started_at, date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')))) \
                   FROM boat_vms WHERE tenant_id = $1 AND started_at IS NOT NULL \
                   AND state IN ('provisioning', 'running', 'stopping')
                   AND NOT EXISTS (SELECT 1 FROM workspace_generation_reservations r
                     WHERE r.tenant_id=boat_vms.tenant_id AND r.vm_id=boat_vms.id AND r.status='active')), 0))::bigint",
    )
    .bind(tenant.0)
    .fetch_one(&mut **tx)
    .await?;
    Ok(secs.max(0))
}

/// Minutes used this month, rounded up (a started minute counts).
pub async fn minutes_used(tx: &mut Tx, tenant: TenantId) -> Result<i64> {
    Ok((seconds_used(tx, tenant).await? + 59) / 60)
}

/// Refuse to create or start a VM unless the tenant is entitled to compute
/// and still under its monthly cap. Call inside the request's tenant
/// transaction, before the provisioner is asked to start anything.
pub async fn ensure_may_start(
    tx: &mut Tx,
    gate: &dyn ComputeGate,
    cfg: &GuardConfig,
    tenant: TenantId,
) -> Result<()> {
    if !gate.verdict(tenant).await?.allows_start() {
        return Err(Error::conflict(
            "Cloud VMs need an active subscription with a valid payment method; update billing to start one",
        ));
    }
    if let Some(cap) = monthly_cap(tx, tenant, cfg).await? {
        if minutes_used(tx, tenant).await? >= cap {
            return Err(Error::conflict("this workspace has used its Cloud VM minutes for the month; raise the cap or wait for the next cycle"));
        }
    }
    Ok(())
}

/// Stop one running VM for a guardrail reason, closing its billing interval
/// at `now`. Returns whether it was stopped.
#[allow(clippy::too_many_arguments)]
async fn stop_for(
    db: &Db,
    tenant: TenantId,
    vm_id: Uuid,
    provisioner: &dyn VmProvisioner,
    sink: &dyn UsageMeterSink,
    actor: &str,
    action: &str,
    detail: serde_json::Value,
) -> Result<bool> {
    let mut tx = db.tenant_tx(tenant).await?;
    let row = sqlx::query(
        "SELECT started_at, EXISTS (
            SELECT 1 FROM workspace_generation_reservations r
            WHERE r.tenant_id=boat_vms.tenant_id AND r.vm_id=boat_vms.id AND r.status='active'
         ) AS credit_boot FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud' \
         AND state IN ('provisioning', 'running', 'stopping') FOR UPDATE SKIP LOCKED",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    if row.get::<bool, _>("credit_boot") && action == "boat_vm.stopped_minute_cap" {
        return Ok(false);
    }
    let started_at: Option<OffsetDateTime> = row.get("started_at");
    let now = OffsetDateTime::now_utc();
    provisioner.stop_vm(tenant, vm_id).await?;
    sqlx::query("UPDATE boat_vms SET state = 'stopped', started_at = NULL, stopped_at = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(vm_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    if row.get::<bool, _>("credit_boot") {
        crate::WorkspaceCreditLedger::close_open_metering_for_vm_tx(&mut tx, tenant, vm_id).await?;
    } else if let Some(start) = started_at {
        record_usage_in_tx(&mut tx, sink, &UsageRecord::new(tenant, vm_id, start, now)?).await?;
    }
    audit::append_system(
        &mut tx,
        tenant,
        actor,
        action,
        &format!("vm:{vm_id}"),
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

async fn active_vms(db: &Db, tenant: TenantId) -> Result<Vec<Uuid>> {
    let mut tx = db.tenant_tx(tenant).await?;
    let ids = sqlx::query_scalar("SELECT id FROM boat_vms WHERE tenant_id = $1 AND kind = 'cloud' AND state IN ('provisioning', 'running', 'stopping')")
        .bind(tenant.0)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ids)
}

/// Everything the background guardrail jobs need.
#[derive(Clone)]
pub struct GuardJob {
    pub db: Db,
    pub provisioner: Arc<dyn VmProvisioner>,
    pub sink: Arc<dyn UsageMeterSink>,
    pub gate: Arc<dyn ComputeGate>,
    pub cfg: GuardConfig,
    pub registry: Option<TunnelRegistry>,
}

async fn enforce_tenant(job: &GuardJob, tenant: TenantId) -> Result<u64> {
    let vms = active_vms(&job.db, tenant).await?;
    if vms.is_empty() {
        return Ok(0);
    }
    let verdict = job.gate.verdict(tenant).await?;
    let (over, used, cap) = {
        let mut tx = job.db.tenant_tx(tenant).await?;
        let cap = monthly_cap(&mut tx, tenant, &job.cfg).await?;
        let used = minutes_used(&mut tx, tenant).await?;
        tx.commit().await?;
        (cap.is_some_and(|c| used >= c), used, cap)
    };
    let (action, detail) = if verdict.must_stop() {
        (
            "boat_vm.stopped_billing",
            serde_json::json!({ "reason": "billing" }),
        )
    } else if over {
        (
            "boat_vm.stopped_minute_cap",
            serde_json::json!({ "reason": "monthly_minute_cap", "used_minutes": used, "cap_minutes": cap }),
        )
    } else {
        return Ok(0);
    };
    let mut n = 0;
    for vm in vms {
        match stop_for(
            &job.db,
            tenant,
            vm,
            job.provisioner.as_ref(),
            job.sink.as_ref(),
            "relay-guard",
            action,
            detail.clone(),
        )
        .await
        {
            Ok(true) => {
                if let Some(reg) = &job.registry {
                    reg.force_disconnect_vm(tenant, vm).await;
                }
                n += 1;
            }
            Ok(false) => {}
            Err(e) => tracing::warn!(%tenant, vm_id = %vm, error = %e, "guardrail stop failed"),
        }
    }
    Ok(n)
}

/// Stop the running VMs of every tenant over its monthly cap or no longer
/// entitled to compute. Errors are isolated per tenant.
pub async fn enforce_once(job: &GuardJob) -> Result<u64> {
    let mut n = 0;
    for tenant in job.db.all_tenants().await? {
        match enforce_tenant(job, tenant).await {
            Ok(k) => n += k,
            Err(e) => tracing::warn!(%tenant, error = %e, "guardrail sweep failed for tenant"),
        }
    }
    Ok(n)
}

/// Counts from one reconciler pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Rows stuck in `provisioning` / `stopping` that were settled to stopped.
    pub stuck_settled: u64,
    /// Rows marked running whose VM the provider no longer runs.
    pub vanished_settled: u64,
    /// VMs the provider runs although no row says they should (stopped,
    /// terminated or unknown): stopped at the provider.
    pub orphans_stopped: u64,
    /// Always-on VMs whose machine had gone and that were started again.
    pub always_on_restarted: u64,
}

/// Recover only a reconciler stop. A refused or interrupted attempt can retry
/// after 15 minutes, subject to the rolling limit. Never create a blank disk.
async fn restart_always_on(job: &GuardJob, tenant: TenantId, vm: Uuid) -> Result<bool> {
    // Only lifecycle decisions supersede recovery. Session disconnects, token
    // issuance and orphan cleanup after an interrupted attempt do not.
    const LAST: &str = "SELECT seq, action, at_us, actor, details FROM audit_log
        WHERE tenant_id = $1 AND target = $2 AND action IN (
            'boat_vm.created', 'boat_vm.started', 'boat_vm.stopped', 'boat_vm.deleted',
            'boat_vm.always_on_changed', 'boat_vm.idle_stopped', 'boat_vm.stopped_billing',
            'boat_vm.stopped_minute_cap', 'boat_vm.reconciled_stuck', 'boat_vm.reconciled_vanished',
            'boat_vm.always_on_restart_attempted', 'boat_vm.always_on_restart_failed',
            'boat_vm.always_on_restart_skipped', 'boat_vm.always_on_restarted')
        ORDER BY seq DESC LIMIT 1";
    let target = format!("vm:{vm}");
    let still_stopped_and_always_on = |row: Option<sqlx::postgres::PgRow>| {
        row.map(|r| (r.get::<String, _>("state"), r.get::<bool, _>("always_on"))) == Some(("stopped".to_string(), true))
    };
    // (NO KEY UPDATE, as Wake takes: the provisioner writes rows that reference this one)
    const LOCK_ROW: &str =
        "SELECT state, always_on FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud' FOR NO KEY UPDATE";

    // 1. Decide, and put the attempt on record BEFORE anything is started. The
    //    bound counts attempts, not outcomes: if this server dies, or the
    //    database fails, after the provider has started the machine and before
    //    the outcome is written, the try is still counted. Otherwise a start
    //    that keeps succeeding at the provider and failing here could repeat
    //    without limit.
    let (tried, attempt, seen) = {
        let mut tx = job.db.tenant_tx(tenant).await?;
        let row = sqlx::query(LOCK_ROW).bind(tenant.0).bind(vm).fetch_optional(&mut *tx).await?;
        if !still_stopped_and_always_on(row) || crate::routes::is_credit_metered(&mut tx, tenant, vm).await? {
            // Deleted, woken by its person, or no longer always-on since the settle.
            tx.commit().await?;
            return Ok(false);
        }
        let Some(last) = sqlx::query(LAST).bind(tenant.0).bind(&target).fetch_optional(&mut *tx).await? else {
            return Ok(false);
        };
        if last.get::<&str, _>("actor") != "relay-reconciler" {
            return Ok(false);
        }
        let retry_at = last.get::<i64, _>("at_us").saturating_add(900_000_000);
        match last.get::<&str, _>("action") {
            "boat_vm.reconciled_vanished" | "boat_vm.always_on_restart_skipped" => {}
            "boat_vm.always_on_restart_failed" | "boat_vm.always_on_restart_attempted"
                if OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000 >= i128::from(retry_at) => {}
            _ => return Ok(false),
        }
        let Some(seen) = job.provisioner.describe_vm(tenant, vm).await? else {
            tracing::warn!(%tenant, vm_id = %vm, "no unique machine to resume");
            return Ok(false);
        };
        if seen.state != "stopped" {
            return Ok(false);
        }
        let since_us = (OffsetDateTime::now_utc() - time::Duration::seconds(ALWAYS_ON_RESTART_WINDOW.as_secs() as i64)).unix_timestamp_nanos() / 1_000;
        let tried: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND target = $2 AND at_us > $3 \
             AND action = 'boat_vm.always_on_restart_attempted'",
        )
        .bind(tenant.0)
        .bind(&target)
        .bind(since_us as i64)
        .fetch_one(&mut *tx)
        .await?;
        let skip = if tried >= ALWAYS_ON_RESTARTS_PER_WINDOW {
            Some("restarted too often")
        } else {
            match ensure_may_start(&mut tx, job.gate.as_ref(), &job.cfg, tenant).await {
                Ok(()) => None,
                Err(Error::Conflict(_)) => Some("the workspace may not start machines now"),
                Err(e) => return Err(e),
            }
        };
        if let Some(reason) = skip {
            if last.get::<&str, _>("action") == "boat_vm.always_on_restart_skipped"
                && serde_json::from_str::<serde_json::Value>(last.get("details"))
                    .is_ok_and(|details| details["reason"] == reason)
            {
                return Ok(false);
            }
            tracing::warn!(%tenant, vm_id = %vm, reason, tried, "always-on vm left stopped");
            audit::append_system(
                &mut tx,
                tenant,
                "relay-reconciler",
                "boat_vm.always_on_restart_skipped",
                &target,
                serde_json::json!({ "reason": reason, "tried_in_window": tried, "seen": seen }),
            )
            .await?;
            tx.commit().await?;
            return Ok(false);
        }
        let attempt = audit::append_system(
            &mut tx,
            tenant,
            "relay-reconciler",
            "boat_vm.always_on_restart_attempted",
            &target,
            serde_json::json!({ "attempt_in_window": tried + 1, "seen": seen }),
        )
        .await?;
        tx.commit().await?;
        (tried, attempt, seen)
    };

    // 2. Start it, and write what came of it. The row is read again: the lock
    //    was let go to commit the attempt.
    let mut tx = job.db.tenant_tx(tenant).await?;
    let row = sqlx::query(LOCK_ROW).bind(tenant.0).bind(vm).fetch_optional(&mut *tx).await?;
    if !still_stopped_and_always_on(row) || crate::routes::is_credit_metered(&mut tx, tenant, vm).await? {
        tx.commit().await?;
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, i64>(LAST).bind(tenant.0).bind(&target).fetch_optional(&mut *tx).await?;
    if latest != Some(attempt) {
        return Ok(false);
    }
    ensure_may_start(&mut tx, job.gate.as_ref(), &job.cfg, tenant).await?;
    if let Err(e) = job.provisioner.resume_vm(tenant, vm, &seen.instance_id).await {
        tracing::warn!(%tenant, vm_id = %vm, error = %e, "always-on vm could not be started again; left stopped");
        audit::append_system(
            &mut tx,
            tenant,
            "relay-reconciler",
            "boat_vm.always_on_restart_failed",
            &target,
            serde_json::json!({ "error": e.code(), "message": e.to_string(), "seen": seen }),
        )
        .await?;
        tx.commit().await?;
        return Ok(false);
    }
    let now = OffsetDateTime::now_utc();
    sqlx::query(
        "UPDATE boat_vms SET state = 'running', started_at = $3, stopped_at = NULL, last_active_at = $3 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    audit::append_system(
        &mut tx,
        tenant,
        "relay-reconciler",
        "boat_vm.always_on_restarted",
        &target,
        serde_json::json!({ "seen": seen, "attempt_in_window": tried + 1 }),
    )
    .await?;
    tx.commit().await?;
    tracing::warn!(%tenant, vm_id = %vm, ?seen, "always-on vm was not running; started it again");
    Ok(true)
}

async fn settle_row(
    db: &Db,
    tenant: TenantId,
    vm_id: Uuid,
    sink: &dyn UsageMeterSink,
    vanished_before: Option<OffsetDateTime>,
    action: &str,
) -> Result<bool> {
    let mut tx = db.tenant_tx(tenant).await?;
    let row = sqlx::query(
        "SELECT started_at, last_active_at, EXISTS (
            SELECT 1 FROM workspace_generation_reservations r
            WHERE r.tenant_id=boat_vms.tenant_id AND r.vm_id=boat_vms.id AND r.status='active'
         ) AS credit_boot FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud' \
         AND state IN ('provisioning', 'running', 'stopping') AND ($3::timestamptz IS NULL OR
             (state = 'running' AND greatest(started_at, last_active_at) < $3)) FOR UPDATE SKIP LOCKED",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .bind(vanished_before)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    let started_at: Option<OffsetDateTime> = row.get("started_at");
    let last: OffsetDateTime = row.get("last_active_at");
    let now = OffsetDateTime::now_utc();
    // A VM that vanished at the provider is billed up to its last sign of
    // life, never up to "now": the customer is not charged for our crash.
    let end = match (vanished_before.is_some(), started_at) {
        (true, Some(s)) => last.max(s).min(now),
        _ => now,
    };
    sqlx::query("UPDATE boat_vms SET state = 'stopped', started_at = NULL, stopped_at = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(vm_id)
        .bind(end)
        .execute(&mut *tx)
        .await?;
    if row.get::<bool, _>("credit_boot") {
        crate::WorkspaceCreditLedger::close_open_metering_for_vm_tx(&mut tx, tenant, vm_id).await?;
    } else if let Some(start) = started_at {
        record_usage_in_tx(&mut tx, sink, &UsageRecord::new(tenant, vm_id, start, end)?).await?;
    }
    audit::append_system(
        &mut tx,
        tenant,
        "relay-reconciler",
        action,
        &format!("vm:{vm_id}"),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

async fn reconcile_tenant(
    job: &GuardJob,
    tenant: TenantId,
    live: Option<HashSet<Uuid>>,
    report: &mut ReconcileReport,
) -> Result<()> {
    let stuck_cutoff =
        OffsetDateTime::now_utc() - time::Duration::seconds(job.cfg.stuck_after.as_secs() as i64);
    let (stuck, running, known): (Vec<Uuid>, Vec<Uuid>, HashSet<Uuid>) = {
        let mut tx = job.db.tenant_tx(tenant).await?;
        let rows = sqlx::query("SELECT id, state, last_active_at, started_at FROM boat_vms WHERE tenant_id = $1 AND kind = 'cloud' AND state <> 'terminated'")
            .bind(tenant.0)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        let mut stuck = vec![];
        let mut running = vec![];
        let mut known = HashSet::new();
        for r in rows {
            let id: Uuid = r.get("id");
            let state: String = r.get("state");
            let last: OffsetDateTime = r.get("last_active_at");
            let started: Option<OffsetDateTime> = r.get("started_at");
            let since = started.unwrap_or(last).max(last);
            match state.as_str() {
                "provisioning" | "stopping" if since < stuck_cutoff => {
                    // Handled below; never also treated as an orphan.
                    stuck.push(id);
                    known.insert(id);
                }
                "running" => {
                    // A VM just woken may not be listed by the provider yet.
                    if since < stuck_cutoff {
                        running.push(id);
                    }
                    known.insert(id);
                }
                "provisioning" | "stopping" => {
                    known.insert(id);
                }
                _ => {}
            }
        }
        (stuck, running, known)
    };

    for vm in stuck {
        // Make sure the provider is not still running it, then settle.
        if let Err(e) = job.provisioner.stop_vm(tenant, vm).await {
            tracing::warn!(%tenant, vm_id = %vm, error = %e, "reconciler could not stop stuck vm");
            continue;
        }
        if settle_row(
            &job.db,
            tenant,
            vm,
            job.sink.as_ref(),
            None,
            "boat_vm.reconciled_stuck",
        )
        .await?
        {
            if let Some(reg) = &job.registry {
                reg.force_disconnect_vm(tenant, vm).await;
            }
            report.stuck_settled += 1;
        }
    }

    // Drift against the provider, when it can tell us what it runs.
    let Some(live) = live else {
        return Ok(());
    };
    for vm in running.iter().filter(|v| !live.contains(v)) {
        if settle_row(
            &job.db,
            tenant,
            *vm,
            job.sink.as_ref(),
            Some(stuck_cutoff),
            "boat_vm.reconciled_vanished",
        )
        .await?
        {
            if let Some(reg) = &job.registry {
                reg.force_disconnect_vm(tenant, *vm).await;
            }
            report.vanished_settled += 1;
        }
    }
    // Include rows settled by an earlier process, even before the flag was enabled.
    if job.cfg.always_on_restart {
        let mut tx = job.db.tenant_tx(tenant).await?;
        let stopped: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM boat_vms WHERE tenant_id = $1 AND kind = 'cloud' AND always_on AND state = 'stopped'
               AND NOT EXISTS (SELECT 1 FROM workspace_generation_reservations r
                   WHERE r.tenant_id=boat_vms.tenant_id AND r.vm_id=boat_vms.id)
               AND NOT EXISTS (SELECT 1 FROM workspace_meter_intervals i
                   WHERE i.tenant_id=boat_vms.tenant_id AND i.vm_id=boat_vms.id
                     AND (i.kind <> 'outage' OR i.sponsor_user_id IS NOT NULL))",
        )
        .bind(tenant.0)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        for vm in stopped.into_iter().filter(|v| !live.contains(v)) {
            match restart_always_on(job, tenant, vm).await {
                Ok(true) => report.always_on_restarted += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(%tenant, vm_id = %vm, error = %e, "could not restart always-on VM"),
            }
        }
    }
    for vm in live.iter().filter(|v| !known.contains(v)) {
        // Re-check under the row lock: a wake that started the VM but has
        // not committed yet holds this lock, and we then see it running.
        let mut tx = job.db.tenant_tx(tenant).await?;
        let state: Option<String> = sqlx::query_scalar(
            "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant.0)
        .bind(vm)
        .fetch_optional(&mut *tx)
        .await?;
        if matches!(
            state.as_deref(),
            Some("provisioning" | "running" | "stopping")
        ) {
            tx.commit().await?;
            continue;
        }
        // The machine of a Cloud Hub its person deleted is terminated, as the
        // delete meant it to be: only stopped, it and its disk would stay in the
        // cloud account for good, billed and shown nowhere here. Any other
        // unexpected machine may hold someone's work and is only stopped.
        let deleted = state.as_deref() == Some("terminated");
        let stopped = if deleted {
            job.provisioner.terminate_vm(tenant, *vm).await
        } else {
            job.provisioner.stop_vm(tenant, *vm).await
        };
        tx.commit().await?;
        match stopped {
            Ok(()) => {
                report.orphans_stopped += 1;
                tracing::warn!(%tenant, vm_id = %vm, deleted, "reconciler stopped a VM the database did not expect to be running");
                if let Ok(mut tx) = job.db.tenant_tx(tenant).await {
                    let _ = audit::append_system(
                        &mut tx,
                        tenant,
                        "relay-reconciler",
                        if deleted { "boat_vm.orphan_terminated" } else { "boat_vm.orphan_stopped" },
                        &format!("vm:{vm}"),
                        serde_json::json!({}),
                    )
                    .await;
                    let _ = tx.commit().await;
                }
            }
            Err(e) => {
                tracing::warn!(%tenant, vm_id = %vm, error = %e, "reconciler could not stop orphan vm")
            }
        }
    }
    Ok(())
}

/// One reconciler pass over every tenant.
pub async fn reconcile_once(job: &GuardJob) -> Result<ReconcileReport> {
    let mut report = ReconcileReport::default();
    let tenants = job.db.all_tenants().await?;
    // What the provider runs, grouped by tenant (None: it cannot tell us).
    let mut live: Option<std::collections::HashMap<TenantId, HashSet<Uuid>>> = None;
    if let Some(all) = job.provisioner.list_running_all().await? {
        let mut by: std::collections::HashMap<TenantId, HashSet<Uuid>> = Default::default();
        for (t, vm) in all {
            by.entry(t).or_default().insert(vm);
        }
        live = Some(by);
    }
    for tenant in &tenants {
        let mine = live
            .as_ref()
            .map(|m| m.get(tenant).cloned().unwrap_or_default());
        if let Err(e) = reconcile_tenant(job, *tenant, mine, &mut report).await {
            tracing::warn!(%tenant, error = %e, "vm reconcile failed for tenant");
        }
    }
    // Instances of tenants that no longer exist (closed workspaces drop out
    // of the tenant list): nothing can bill or use them, stop them.
    if let Some(by) = live {
        let known: HashSet<TenantId> = tenants.into_iter().collect();
        for (tenant, vms) in by.into_iter().filter(|(t, _)| !known.contains(t)) {
            for vm in vms {
                match job.provisioner.stop_vm(tenant, vm).await {
                    Ok(()) => {
                        report.orphans_stopped += 1;
                        tracing::warn!(%tenant, vm_id = %vm, "reconciler stopped a VM of an unknown or closed tenant");
                    }
                    Err(e) => {
                        tracing::warn!(%tenant, vm_id = %vm, error = %e, "reconciler could not stop orphan vm")
                    }
                }
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        assert!(ComputeVerdict::Allow.allows_start());
        assert!(!ComputeVerdict::Deny.allows_start());
        assert!(!ComputeVerdict::DenyAndStop.allows_start());
        assert!(ComputeVerdict::DenyAndStop.must_stop());
        assert!(!ComputeVerdict::Deny.must_stop());
    }

    #[test]
    fn default_cap_is_bounded() {
        let c = GuardConfig::default();
        assert!(c.monthly_minutes_per_seat.is_some_and(|m| m > 0));
        assert!(c.stuck_after >= Duration::from_secs(60));
    }

    #[test]
    fn default_cap_covers_more_than_two_always_on_hubs() {
        const MINUTES_PER_31D_MONTH: i64 = 31 * 24 * 60;
        let cap = GuardConfig::default().monthly_minutes_per_seat.unwrap();
        assert!(
            cap > 3 * MINUTES_PER_31D_MONTH,
            "default cap {cap} must comfortably cover >2 always-on hubs ({} min for 3)",
            3 * MINUTES_PER_31D_MONTH
        );
    }

    #[test]
    fn parse_monthly_minutes_handles_default_numeric_and_off() {
        assert_eq!(parse_monthly_minutes_per_seat(None, Some(250_000)).unwrap(), Some(250_000));
        assert_eq!(parse_monthly_minutes_per_seat(Some("  "), Some(250_000)).unwrap(), Some(250_000));
        assert_eq!(parse_monthly_minutes_per_seat(Some("OFF"), Some(250_000)).unwrap(), None);
        assert_eq!(parse_monthly_minutes_per_seat(Some("300000"), Some(250_000)).unwrap(), Some(300_000));
        assert_eq!(parse_monthly_minutes_per_seat(Some("-5"), Some(250_000)).unwrap(), Some(0));
        assert!(parse_monthly_minutes_per_seat(Some("abc"), Some(250_000)).is_err());
    }
}
