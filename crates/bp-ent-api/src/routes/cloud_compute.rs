//! User-scoped compute status. The portal only reports active billing when the
//! connected guest and the persistent ledger agree on the current generation.

use axum::{
    extract::State,
    http::header::CACHE_CONTROL,
    routing::{get, post},
    Json, Router,
};
use bp_ent_core::{audit, http::with_auth, user_policy, Error, Permission, Principal, Result};
use bp_ent_relay::{
    credit_ledger::{
        CreditGrantKind, GenerationBillingSnapshot, IntervalKind, SponsorHandoffWithReservationRequest,
        WorkspaceCreditLedger, STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
    },
    lifecycle::{CheckpointOutcome, WorkspaceLifecycleController, WorkspaceMeterRuntime},
    mtls_server::{ReadinessGate, ReadinessPhase, ReadinessSnapshot},
    RelayState,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
struct ComputeState {
    relay: RelayState,
    readiness: ReadinessGate,
    meter: Arc<WorkspaceMeterRuntime>,
}

pub fn router(relay: RelayState, readiness: ReadinessGate) -> Router {
    let ctx = relay.ctx.clone();
    let controller = Arc::new(WorkspaceLifecycleController::production(
        ctx.db.clone(),
        relay.provisioner.clone(),
        readiness.clone(),
        relay.registry.clone(),
    ));
    let meter = Arc::new(WorkspaceMeterRuntime::new(
        ctx.db.clone(),
        readiness.clone(),
        controller,
    ));
    meter.clone().spawn(std::time::Duration::from_secs(1));
    with_auth(
        Router::new()
            .route("/v1/cloud-compute", get(status).post(command))
            .route("/v1/cloud-compute/export", post(export_files))
            .route("/v1/cloud-compute/credits", get(list_credits))
            .route("/v1/cloud-compute/credits/grant", post(grant_credits))
            .with_state(ComputeState {
                relay,
                readiness,
                meter,
            }),
        &ctx,
    )
}

#[derive(FromRow)]
struct ComputeVm {
    id: Uuid,
    arch: String,
    state: String,
    generation: i64,
    manifest_rev: i64,
    lease_active: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ComputeStatus {
    home: Option<HomeStatus>,
    workspace: Option<WorkspaceStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HomeStatus {
    online: bool,
    arch: String,
    lease: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceStatus {
    #[serde(skip)]
    vm_id: Uuid,
    #[serde(skip)]
    generation: i64,
    #[serde(skip)]
    reservation_id: Option<Uuid>,
    revision: String,
    phase: &'static str,
    billing: &'static str,
    viewer_balance_credits: f64,
    current_sponsor: Option<Sponsor>,
    eligible_sponsors: Vec<Sponsor>,
    cap_credits: Option<f64>,
    remaining_credits: Option<f64>,
    free_until: Option<String>,
    manifest_rev: Option<i64>,
    save_reason: Option<&'static str>,
    checkpoint_failed: bool,
    can_wake: bool,
    can_sleep: bool,
    can_export: bool,
    can_handoff: bool,
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[derive(Clone)]
struct Sponsor {
    id: Uuid,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    balance_credits: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    generation: i64,
    ready_seconds: i64,
    charges: f64,
    viewer_charges: f64,
    free: Vec<FreeInterval>,
}

#[derive(Serialize)]
struct FreeInterval {
    kind: &'static str,
    seconds: i64,
}

const MICROCREDITS_PER_CREDIT: f64 = 1_000_000.0;

fn portal_phase(
    vm: &ComputeVm,
    before: &ReadinessSnapshot,
    after: &ReadinessSnapshot,
    ledger: &GenerationBillingSnapshot,
) -> (&'static str, &'static str) {
    let phase = match after.phase {
        ReadinessPhase::Asleep if vm.state == "running" => "reconnecting",
        ReadinessPhase::Asleep => "asleep",
        ReadinessPhase::Hydrating => "restoring",
        ReadinessPhase::ResumeFallback => "resume_fallback",
        ReadinessPhase::Ready => "ready",
        ReadinessPhase::OutagePaused => "reconnecting",
        ReadinessPhase::SaveDrain => "save_drain",
    };
    let known_asleep = before.phase == ReadinessPhase::Asleep
        && after.phase == ReadinessPhase::Asleep
        && vm.state == "stopped"
        && !ledger.billing_active;
    let agrees = known_asleep
        || (before.workspace_generation == after.workspace_generation
            && before.phase == after.phase
            && before.billing_active == after.billing_active
            && after.workspace_generation == vm.generation
            && ledger.generation == vm.generation
            && ledger.billing_active == after.billing_active
            && (!ledger.billing_active
                || ledger.latest_receipt_manifest_rev == Some(after.expected_manifest_rev)));
    let billing = match (agrees, ledger.billing_active) {
        (false, _) => "updating",
        (true, true) => "charging",
        (true, false) => "free",
    };
    (phase, billing)
}

type StatusResponse = (
    [(axum::http::HeaderName, &'static str); 1],
    Json<ComputeStatus>,
);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandRequest {
    revision: String,
    #[serde(flatten)]
    action: ComputeAction,
}

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
enum ComputeAction {
    Wake { cap_credits: i64 },
    Sleep,
    Handoff { sponsor_id: Uuid, cap_credits: i64 },
}

fn microcredits(credits: i64) -> Result<i64> {
    credits
        .checked_mul(MICROCREDITS_PER_CREDIT as i64)
        .filter(|amount| *amount > 0)
        .ok_or_else(|| Error::invalid("Enter a positive whole-credit spend cap."))
}

async fn status(State(state): State<ComputeState>, principal: Principal) -> Result<StatusResponse> {
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(read_status(&state, &principal).await?),
    ))
}

async fn command(
    State(state): State<ComputeState>,
    principal: Principal,
    Json(request): Json<CommandRequest>,
) -> Result<StatusResponse> {
    principal.require(Permission::VmUse)?;
    let tenant = principal.tenant_id;
    let user = principal.user_id.0;
    let current = read_status(&state, &principal).await?;
    let workspace = current.workspace.ok_or(Error::NotFound)?;
    if workspace.revision != request.revision || workspace.billing == "updating" {
        return Err(Error::conflict(
            "The session changed. Review the current terms and try again.",
        ));
    }

    let ledger = WorkspaceCreditLedger::new(state.relay.ctx.db.clone());
    match request.action {
        ComputeAction::Wake { cap_credits } if workspace.can_wake => {
            if !state.relay.gate.verdict(tenant).await?.allows_start() {
                return Err(Error::Forbidden);
            }
            let reserved = ledger
                .wake_reserve_generation(
                    tenant,
                    workspace.vm_id,
                    workspace.generation,
                    user,
                    microcredits(cap_credits)?,
                )
                .await?;
            if let Err(error) = state
                .meter
                .start_reserved_generation(
                    tenant,
                    workspace.vm_id,
                    reserved.generation,
                    reserved.s3_manifest_rev,
                )
                .await
            {
                ledger
                    .release_generation_reservation(tenant, workspace.vm_id, reserved.generation)
                    .await?;
                return Err(error);
            }
        }
        ComputeAction::Sleep if workspace.can_sleep => {
            state
                .meter
                .sleep_or_retry_drain(
                    tenant,
                    workspace.vm_id,
                    workspace.generation,
                    workspace.reservation_id,
                    workspace.current_sponsor.map(|s| s.id),
                )
                .await?;
        }
        ComputeAction::Handoff {
            sponsor_id,
            cap_credits,
        } if workspace.can_handoff => {
            if sponsor_id != user {
                return Err(Error::Forbidden);
            }
            state
                .meter
                .handoff_sponsor_with_reservation(
                    &SponsorHandoffWithReservationRequest {
                        tenant_id: tenant,
                        vm_id: workspace.vm_id,
                        generation: workspace.generation,
                        cursor_handoff_sec: 0,
                        new_sponsor_tenant_id: tenant,
                        new_sponsor_user_id: user,
                        reserve_microcredits: microcredits(cap_credits)?,
                        rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
                    },
                    workspace.reservation_id,
                )
                .await?;
        }
        _ => {
            return Err(Error::conflict(
                "This action is unavailable in the current workspace state.",
            ))
        }
    }
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(read_status(&state, &principal).await?),
    ))
}

#[derive(Deserialize)]
struct ExportRequest {
    revision: String,
}

async fn export_files(
    State(state): State<ComputeState>,
    principal: Principal,
    Json(request): Json<ExportRequest>,
) -> Result<impl axum::response::IntoResponse> {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};

    principal.require(Permission::VmUse)?;
    let status = read_status(&state, &principal).await?;
    let workspace = status.workspace.ok_or(Error::NotFound)?;
    if !workspace.can_export || workspace.revision != request.revision {
        return Err(Error::conflict(
            "Export is available while a failed save is still reachable.",
        ));
    }
    let archive = state
        .meter
        .export_unsaved_files(principal.tenant_id, workspace.vm_id, workspace.generation)
        .await?;
    if archive.generation != workspace.generation {
        return Err(Error::conflict(
            "The workspace changed during export. Try again.",
        ));
    }
    Ok((
        [
            (CACHE_CONTROL, "no-store"),
            (CONTENT_TYPE, "application/octet-stream"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=cloud-workspace-unsaved-files.tar.gz",
            ),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        archive.data,
    ))
}

#[derive(Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
struct CreditAccountRow {
    user_id: Uuid,
    name: String,
    email: String,
    #[serde(serialize_with = "as_credits")]
    balance_credits: i64,
    #[serde(serialize_with = "as_credits")]
    reserved_credits: i64,
    #[serde(serialize_with = "as_credits")]
    spent_this_period_credits: i64,
    #[serde(serialize_with = "as_optional_credits")]
    monthly_cap_credits: Option<i64>,
}

fn as_credits<S: serde::Serializer>(microcredits: &i64, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_f64(*microcredits as f64 / MICROCREDITS_PER_CREDIT)
}

fn as_optional_credits<S: serde::Serializer>(
    microcredits: &Option<i64>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match microcredits {
        Some(value) => as_credits(value, s),
        None => s.serialize_none(),
    }
}

#[derive(Serialize)]
struct CreditAccounts {
    accounts: Vec<CreditAccountRow>,
}

const CREDIT_ACCOUNT_SELECT: &str = "SELECT u.id AS user_id, COALESCE(u.name, '') AS name, u.email::text AS email,
            COALESCE(a.balance_microcredits, 0) AS balance_credits,
            COALESCE(a.reserved_microcredits, 0) AS reserved_credits,
            CASE WHEN a.period_started_at
                      < date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                 THEN 0 ELSE COALESCE(a.spent_this_period_microcredits, 0)
            END AS spent_this_period_credits,
            a.monthly_cap_microcredits AS monthly_cap_credits
       FROM users u
       LEFT JOIN workspace_credit_accounts a
         ON (a.tenant_id, a.user_id) = (u.tenant_id, u.id)
      WHERE u.tenant_id = $1";

/// Every member's Cloud Workspace credit account (zeroes for members who have
/// never been granted credits), for whoever manages billing.
async fn list_credits(
    State(state): State<ComputeState>,
    principal: Principal,
) -> Result<Json<CreditAccounts>> {
    principal.require(Permission::BillingManage)?;
    let mut tx = state.relay.ctx.db.tenant_tx(principal.tenant_id).await?;
    let accounts = sqlx::query_as::<_, CreditAccountRow>(&format!(
        "{CREDIT_ACCOUNT_SELECT} AND u.status = 'active' ORDER BY lower(u.email::text), u.id"
    ))
    .bind(principal.tenant_id.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(CreditAccounts { accounts }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantRequest {
    user_id: Uuid,
    /// Whole credits; negative claws back unreserved credits.
    credits: i64,
    reason: Option<String>,
    idempotency_key: String,
}

#[derive(Serialize)]
struct GrantResponse {
    /// `false` when this idempotency key had already been applied.
    applied: bool,
    account: CreditAccountRow,
}

/// The most one grant may move (10,000 credits = $100): a typo is not a windfall.
const MAX_GRANT_CREDITS: i64 = 10_000;

/// Add credits to a member's account (or claw unreserved credits back). This is
/// the only way credits enter an account until plan-included and purchased
/// credits are wired to billing; it is audited and idempotent.
async fn grant_credits(
    State(state): State<ComputeState>,
    principal: Principal,
    Json(request): Json<GrantRequest>,
) -> Result<Json<GrantResponse>> {
    principal.require(Permission::BillingManage)?;
    if request.credits == 0 || request.credits.abs() > MAX_GRANT_CREDITS {
        return Err(Error::invalid(
            "credits must be a non-zero whole number of at most 10,000 either way",
        ));
    }
    let reason = request
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|reason| !reason.is_empty());
    if reason.is_some_and(|reason| reason.chars().any(char::is_control)) {
        return Err(Error::invalid("reason must be one line of text"));
    }
    let tenant = principal.tenant_id;
    let mut tx = state.relay.ctx.db.tenant_tx(tenant).await?;
    let outcome = WorkspaceCreditLedger::grant_credits_tx(
        &mut tx,
        tenant,
        request.user_id,
        request.credits * MICROCREDITS_PER_CREDIT as i64,
        CreditGrantKind::AdminGrant,
        reason,
        Some(principal.user_id.0),
        &request.idempotency_key,
    )
    .await?;
    if outcome.applied {
        audit::append(
            &mut tx,
            &principal,
            "cloud_compute.credits_granted",
            &format!("user:{}", request.user_id),
            serde_json::json!({
                "credits": request.credits,
                "reason": reason,
                "balance_microcredits": outcome.account.balance_microcredits,
            }),
        )
        .await?;
    }
    let account = sqlx::query_as::<_, CreditAccountRow>(&format!(
        "{CREDIT_ACCOUNT_SELECT} AND u.id = $2"
    ))
    .bind(tenant.0)
    .bind(request.user_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(GrantResponse {
        applied: outcome.applied,
        account,
    }))
}

async fn read_status(state: &ComputeState, principal: &Principal) -> Result<ComputeStatus> {
    if !principal.can(Permission::VmManage) {
        principal.require(Permission::VmUse)?;
    }
    let tenant = principal.tenant_id;
    let user = principal.user_id.0;
    let mut tx = state.relay.ctx.db.tenant_tx(tenant).await?;
    let home = sqlx::query_as::<_, ComputeVm>(
        "SELECT v.id, v.arch, v.state, v.workspace_generation AS generation,
                v.s3_manifest_rev AS manifest_rev,
                EXISTS (
                  SELECT 1 FROM bot_leases l JOIN org_bots b
                    ON (b.tenant_id, b.id) = (l.tenant_id, l.bot_id)
                  WHERE l.tenant_id = v.tenant_id AND l.holder_machine = v.id
                    AND l.state = 'held' AND l.expires_at > now() AND b.status = 'active'
                ) AS lease_active
           FROM boat_vms v
          WHERE v.tenant_id = $1 AND v.assigned_user_id = $2
            AND v.vm_tier = 'bot_home' AND v.state <> 'terminated'
          ORDER BY v.created_at DESC, v.id LIMIT 1",
    )
    .bind(tenant.0)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?;
    // Existing cloud hubs also carry the migration's default tier. Require a
    // credit account before showing a workspace with the new billing terms.
    let vm = sqlx::query_as::<_, ComputeVm>(
        "SELECT v.id, v.arch, v.state, v.workspace_generation AS generation,
                v.s3_manifest_rev AS manifest_rev, false AS lease_active
           FROM boat_vms v
           JOIN workspace_credit_accounts a
             ON (a.tenant_id, a.user_id) = (v.tenant_id, v.assigned_user_id)
          WHERE v.tenant_id = $1 AND v.assigned_user_id = $2 AND v.kind = 'cloud'
            AND v.vm_tier = 'cloud_workspace' AND v.state <> 'terminated'
          ORDER BY v.created_at DESC, v.id LIMIT 1",
    )
    .bind(tenant.0)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?;
    // The admin-set compute credit cap (org policy, tightened per user) is the
    // source of truth for the account's monthly cap. Every wake and handoff
    // reads status first, so the ledger always reserves against the current cap.
    let org_policy = user_policy::load_org_governance_policy(&mut tx, tenant).await?;
    let overrides = user_policy::load_user_overrides(&mut tx, tenant, principal.user_id).await?;
    let policy_cap = match (
        org_policy.monthly_compute_credit_cap,
        overrides.constraints.monthly_compute_credit_cap,
    ) {
        (Some(org), Some(own)) => Some(org.min(own)),
        (cap, None) | (None, cap) => cap,
    }
    .map(|credits| credits.saturating_mul(MICROCREDITS_PER_CREDIT as i64));
    WorkspaceCreditLedger::set_monthly_cap_tx(&mut tx, tenant, user, policy_cap).await?;
    tx.commit().await?;

    let home = if let Some(row) = home {
        Some(HomeStatus {
            online: state.relay.registry.is_connected(tenant, row.id).await,
            arch: row.arch,
            lease: if row.lease_active {
                "active"
            } else {
                "standby"
            },
        })
    } else {
        None
    };
    let workspace = if let Some(vm) = vm {
        let before = state.readiness.snapshot(tenant, vm.id);
        let ledger = WorkspaceCreditLedger::new(state.relay.ctx.db.clone());
        let account = ledger.get_credit_account(tenant, user).await?;
        let summary = ledger
            .summarize_generation(tenant, vm.id, vm.generation)
            .await?;
        let mut tx = state.relay.ctx.db.tenant_tx(tenant).await?;
        let reservation = sqlx::query_as::<_, (Uuid, Uuid, String, i64, time::OffsetDateTime)>(
            "SELECT r.id, r.sponsor_user_id, COALESCE(NULLIF(u.name, ''), u.email),
                    r.reserved_microcredits, r.created_at
               FROM workspace_generation_reservations r
               JOIN users u ON (u.tenant_id, u.id) = (r.tenant_id, r.sponsor_user_id)
              WHERE r.tenant_id = $1 AND r.vm_id = $2 AND r.generation = $3
                AND r.status = 'active'",
        )
        .bind(tenant.0)
        .bind(vm.id)
        .bind(vm.generation)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;

        let after = state.readiness.snapshot(tenant, vm.id);
        let (mut phase, mut billing) = portal_phase(&vm, &before, &after, &summary);
        let outcome = state
            .meter
            .latest_drain_outcome(tenant, vm.id, vm.generation);
        let (checkpoint_failed, can_retry) = match outcome.as_ref().map(|result| &result.checkpoint)
        {
            Some(CheckpointOutcome::Failed {
                workspace_reachable,
                ..
            }) => (true, *workspace_reachable),
            _ => (false, false),
        };
        if outcome.as_ref().is_some_and(|result| result.stopped) && !summary.billing_active {
            phase = "asleep";
        }
        let open_paid = summary.intervals.iter().find(|interval| {
            interval.kind == IntervalKind::Paid && interval.cursor_end_sec.is_none()
        });
        if let Some(interval) = open_paid {
            let sponsor_matches = reservation.as_ref().is_some_and(|(_, sponsor, _, _, _)| {
                interval.sponsor_user_id == Some(*sponsor)
                    && interval.sponsor_user_id == summary.current_sponsor_user_id
            });
            if !sponsor_matches {
                billing = "updating";
            }
        }

        let mut free_until = None;
        if billing == "free" {
            if let Some(interval) = summary
                .intervals
                .iter()
                .rev()
                .find(|entry| entry.wall_ended_at.is_none())
            {
                let limit = match interval.kind {
                    IntervalKind::IdleGrace if phase != "asleep" => {
                        phase = "idle_grace";
                        Some(600)
                    }
                    IntervalKind::SaveDrain if phase == "save_drain" => Some(60),
                    _ => None,
                };
                free_until = limit.and_then(|seconds| {
                    (interval.wall_started_at + time::Duration::seconds(seconds))
                        .format(&time::format_description::well_known::Rfc3339)
                        .ok()
                });
            }
        }

        let reservation_id = reservation.as_ref().map(|(id, _, _, _, _)| *id);
        let revision = reservation.as_ref().map_or_else(
            || format!("{}:{}", vm.id, vm.generation),
            |(id, _, _, _, _)| format!("{}:{}:{id}", vm.id, vm.generation),
        );
        let (sponsor, cap_credits, remaining_credits) = if billing != "updating" {
            reservation.map_or((None, None, None), |(_, id, name, cap, reserved_at)| {
                let spent = summary
                    .intervals
                    .iter()
                    .filter(|interval| {
                        interval.kind == IntervalKind::Paid
                            && interval.sponsor_user_id == Some(id)
                            && interval.wall_started_at >= reserved_at
                    })
                    .fold(0_i64, |total, interval| {
                        let end = interval.cursor_end_sec.unwrap_or(after.cursor_ready_secs);
                        let seconds = end.saturating_sub(interval.cursor_start_sec.unwrap_or(end));
                        total.saturating_add(
                            seconds
                                .max(0)
                                .saturating_mul(interval.rate_microcredits_per_sec),
                        )
                    });
                (
                    Some(Sponsor {
                        id,
                        name,
                        balance_credits: None,
                    }),
                    Some(cap as f64 / MICROCREDITS_PER_CREDIT),
                    Some(cap.saturating_sub(spent).max(0) as f64 / MICROCREDITS_PER_CREDIT),
                )
            })
        } else {
            (None, None, None)
        };
        let receipt = if phase == "asleep" && billing == "free" && !summary.intervals.is_empty() {
            Some(Receipt {
                generation: vm.generation,
                ready_seconds: summary.ready_seconds_total,
                charges: summary.microcredits_charged_total as f64 / MICROCREDITS_PER_CREDIT,
                viewer_charges: summary
                    .intervals
                    .iter()
                    .filter(|interval| interval.sponsor_user_id == Some(user))
                    .map(|interval| interval.microcredits_charged())
                    .fold(0_i64, i64::saturating_add) as f64
                    / MICROCREDITS_PER_CREDIT,
                free: [
                    ("idle_grace", summary.free_idle_grace_sec),
                    ("outage", summary.free_outage_sec),
                    ("save_drain", summary.free_save_drain_sec),
                ]
                .into_iter()
                .filter(|(_, seconds)| *seconds > 0)
                .map(|(kind, seconds)| FreeInterval { kind, seconds })
                .collect(),
            })
        } else {
            None
        };
        let available = account
            .cap_remaining_microcredits
            .map_or(account.available_microcredits, |cap| {
                cap.min(account.available_microcredits)
            }) as f64
            / MICROCREDITS_PER_CREDIT;
        let can_act = principal.can(Permission::VmUse) && billing != "updating";
        let can_wake = can_act && phase == "asleep" && cap_credits.is_none() && available >= 1.0;
        let checkpoint_failed = checkpoint_failed && free_until.is_none();
        let can_sleep = can_act
            && (matches!(phase, "ready" | "idle_grace" | "reconnecting")
                || (phase == "save_drain" && checkpoint_failed && can_retry))
            && cap_credits.is_some();
        let can_handoff = can_act
            && billing == "charging"
            && sponsor.as_ref().is_some_and(|payer| payer.id != user)
            && available >= 1.0;
        let eligible_sponsors = can_handoff
            .then(|| Sponsor {
                id: user,
                name: "You".into(),
                balance_credits: Some(available),
            })
            .into_iter()
            .collect();
        Some(WorkspaceStatus {
            vm_id: vm.id,
            generation: vm.generation,
            reservation_id,
            revision,
            phase,
            billing,
            viewer_balance_credits: available,
            current_sponsor: sponsor,
            eligible_sponsors,
            cap_credits,
            remaining_credits,
            free_until,
            manifest_rev: Some(vm.manifest_rev),
            save_reason: (phase == "save_drain"
                && remaining_credits.is_some_and(|remaining| {
                    remaining
                        < STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC as f64
                            / MICROCREDITS_PER_CREDIT
                }))
            .then_some("cap_reached"),
            checkpoint_failed,
            can_wake,
            can_sleep,
            can_export: can_act && phase == "save_drain" && checkpoint_failed && can_retry,
            can_handoff,
            receipt,
        })
    } else {
        None
    };
    Ok(ComputeStatus { home, workspace })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bp_ent_core::TenantId;

    struct RecoveringGuest(std::sync::atomic::AtomicBool);

    #[async_trait::async_trait]
    impl bp_ent_relay::lifecycle::GuestCheckpointCoordinator for RecoveringGuest {
        async fn export_unsaved_files(
            &self,
            _tenant: bp_ent_core::TenantId,
            _vm: Uuid,
            generation: i64,
        ) -> Result<bp_ent_relay::lifecycle::WorkspaceExportBundle> {
            Ok(bp_ent_relay::lifecycle::WorkspaceExportBundle {
                filename: "ignored".into(),
                content_type: "text/html".into(),
                data: b"guest archive".to_vec(),
                generation,
            })
        }

        async fn initiate_checkpoint(
            &self,
            _tenant: bp_ent_core::TenantId,
            _vm: Uuid,
            _generation: i64,
            _budget: i64,
        ) -> Result<CheckpointOutcome> {
            if !self.0.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return Ok(CheckpointOutcome::Failed {
                    last_confirmed_manifest_rev: 0,
                    reason: "simulated interrupted save".into(),
                    workspace_reachable: true,
                });
            }
            Ok(CheckpointOutcome::Committed {
                manifest_rev: 1,
                duration_secs: 1,
            })
        }
    }

    #[tokio::test]
    async fn credit_commands_enforce_ownership_consent_and_reservation_revision() {
        use bp_ent_core::{testkit::TestDb, Role};
        use bp_ent_relay::lifecycle::DbWorkspaceGenerationStore;
        let Some(db) = TestDb::new(crate::migrators().into_iter().skip(1)).await else {
            return;
        };
        let tenant = db.tenant("compute").await;
        let owner = db.user(tenant, Role::OrgAdmin).await;
        let other = db.user(tenant, Role::Engineer).await;
        let other_id = other.user_id.0;
        let ctx = db.app_ctx();
        let vm = Uuid::new_v4();
        let mut tx = ctx.db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, assigned_user_id, name) VALUES ($1, $2, $3, 'Test workspace')")
            .bind(vm).bind(tenant.0).bind(owner.user_id.0).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();

        let ledger = WorkspaceCreditLedger::new(ctx.db.clone());
        ledger
            .upsert_credit_account(tenant, owner.user_id.0, 50_000_000, None, 0)
            .await
            .unwrap();
        let ca = Arc::new(bp_ent_relay::BoatCa::generate_ephemeral("compute-test").unwrap());
        let mut relay = RelayState::with_ca(ctx.clone(), ca);
        relay.provisioner = Arc::new(bp_ent_relay::LocalMockProvisioner::default());
        let readiness = relay.readiness_gate.clone();
        let controller = Arc::new(WorkspaceLifecycleController::with_store_and_checkpoint(
            relay.provisioner.clone(),
            readiness.clone(),
            Arc::new(DbWorkspaceGenerationStore::new(ctx.db.clone())),
            Arc::new(RecoveringGuest(std::sync::atomic::AtomicBool::new(false))),
        ));
        let meter = Arc::new(WorkspaceMeterRuntime::new(
            ctx.db.clone(),
            readiness.clone(),
            controller,
        ));
        let state = ComputeState {
            relay,
            readiness,
            meter,
        };

        assert!(read_status(&state, &other)
            .await
            .unwrap()
            .workspace
            .is_none());
        let asleep = read_status(&state, &owner)
            .await
            .unwrap()
            .workspace
            .unwrap();
        assert_eq!(asleep.phase, "asleep");
        assert!(asleep.can_wake);
        let make_request = || {
            serde_json::from_value(serde_json::json!({
                "action": "wake",
                "capCredits": 20,
                "revision": asleep.revision
            }))
            .unwrap()
        };
        let (_, Json(result)) = command(State(state.clone()), owner.clone(), Json(make_request()))
            .await
            .unwrap();
        let workspace = result.workspace.unwrap();
        assert_eq!((workspace.phase, workspace.billing), ("restoring", "free"));
        assert_eq!(workspace.current_sponsor.unwrap().id, owner.user_id.0);
        assert_eq!(workspace.cap_credits, Some(20.0));
        assert_eq!(workspace.viewer_balance_credits, 30.0);
        assert!(matches!(
            command(State(state.clone()), owner.clone(), Json(make_request())).await,
            Err(Error::Conflict(_))
        ));

        let generation = workspace.generation;
        let attempt = ledger
            .mint_attempt_nonce(tenant, vm, generation, 0)
            .await
            .unwrap();
        state.readiness.register_minted_attempt_nonce(
            tenant,
            vm,
            generation,
            0,
            "test-cert",
            attempt.attempt_nonce,
        );
        ledger
            .accept_readiness_receipt(&bp_ent_relay::credit_ledger::ReadinessReceiptSubmission {
                tenant_id: tenant,
                vm_id: vm,
                generation,
                attempt_nonce: attempt.attempt_nonce,
                expected_manifest_rev: 0,
                tool_name: "KiCad".into(),
                tool_ready_ok: true,
                cert_serial: "test-cert".into(),
            })
            .await
            .unwrap();
        ledger
            .open_paid_interval(
                tenant,
                vm,
                generation,
                tenant,
                Some(owner.user_id.0),
                0,
                STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
            )
            .await
            .unwrap();
        state
            .readiness
            .accept_receipt(&bp_ent_relay::mtls_server::ReadinessReceiptSubmission {
                tenant_id: tenant,
                vm_id: vm,
                generation,
                attempt_nonce: attempt.attempt_nonce,
                hydrated_manifest_rev: 0,
                tool_name: "KiCad".into(),
                tool_ready_ok: true,
                cert_serial: "test-cert".into(),
            })
            .unwrap();
        state
            .readiness
            .advance_ready_cursor(tenant, vm, 90)
            .unwrap();

        ledger
            .upsert_credit_account(tenant, other.user_id.0, 50_000_000, None, 0)
            .await
            .unwrap();
        state
            .meter
            .handoff_sponsor_with_reservation(
                &SponsorHandoffWithReservationRequest {
                    tenant_id: tenant,
                    vm_id: vm,
                    generation,
                    cursor_handoff_sec: 0,
                    new_sponsor_tenant_id: tenant,
                    new_sponsor_user_id: other.user_id.0,
                    reserve_microcredits: 20_000_000,
                    rate_microcredits_per_sec: STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
                },
                workspace.reservation_id,
            )
            .await
            .unwrap();
        state
            .readiness
            .advance_ready_cursor(tenant, vm, 90)
            .unwrap();
        let ready = read_status(&state, &owner)
            .await
            .unwrap()
            .workspace
            .unwrap();
        assert!(ready.can_handoff);
        assert_eq!(ready.current_sponsor.as_ref().unwrap().id, other.user_id.0);
        let take_over = |sponsor_id| {
            serde_json::from_value(serde_json::json!({
            "action": "handoff", "revision": ready.revision, "sponsorId": sponsor_id, "capCredits": 10,
        })).unwrap()
        };
        assert!(matches!(
            command(
                State(state.clone()),
                owner.clone(),
                Json(take_over(other.user_id.0))
            )
            .await,
            Err(Error::Forbidden)
        ));
        let (_, Json(status)) = command(
            State(state.clone()),
            owner.clone(),
            Json(take_over(owner.user_id.0)),
        )
        .await
        .unwrap();
        let sponsored = status.workspace.unwrap();
        assert_eq!(
            sponsored.current_sponsor.as_ref().unwrap().id,
            owner.user_id.0
        );
        assert_eq!(sponsored.cap_credits, Some(10.0));
        assert!(!sponsored.can_handoff);
        assert_ne!(ready.revision, sponsored.revision);
        state
            .readiness
            .advance_ready_cursor(tenant, vm, 90)
            .unwrap();

        let stop = || {
            serde_json::from_value(serde_json::json!({
                "action": "sleep", "revision": sponsored.revision,
            }))
            .unwrap()
        };
        let (_, Json(failed)) = command(State(state.clone()), owner.clone(), Json(stop()))
            .await
            .unwrap();
        assert!(failed.workspace.unwrap().checkpoint_failed);
        let retry = read_status(&state, &owner)
            .await
            .unwrap()
            .workspace
            .unwrap();
        assert_eq!((retry.phase, retry.billing), ("save_drain", "free"));
        assert!(retry.checkpoint_failed && retry.can_sleep);
        use axum::response::IntoResponse;
        assert!(retry.can_export);
        let request = || {
            Json(ExportRequest {
                revision: retry.revision.clone(),
            })
        };
        assert!(matches!(
            export_files(State(state.clone()), other, request()).await,
            Err(Error::NotFound)
        ));
        let archive = export_files(State(state.clone()), owner.clone(), request())
            .await
            .unwrap()
            .into_response();
        assert_eq!(
            archive.headers()[axum::http::header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(
            axum::body::to_bytes(archive.into_body(), 1024)
                .await
                .unwrap(),
            b"guest archive".as_slice()
        );
        let (_, Json(stopped)) = command(State(state), owner, Json(stop())).await.unwrap();
        let stopped = stopped.workspace.unwrap();
        assert_eq!(stopped.phase, "asleep");
        let receipt = stopped.receipt.unwrap();
        assert_eq!(receipt.ready_seconds, 270);
        assert_eq!(receipt.viewer_charges, 1.99998);
        assert_eq!(receipt.charges, 2.99997);
        // The session's spend left the payers' balances; nothing stays reserved.
        assert!((stopped.viewer_balance_credits - (50.0 - 1.99998)).abs() < 1e-9);
        let other_account = ledger
            .get_credit_account(tenant, other_id)
            .await
            .unwrap();
        assert_eq!(other_account.balance_microcredits, 50_000_000 - 999_990);
        assert_eq!(other_account.reserved_microcredits, 0);
        assert!(
            !ledger
                .summarize_generation(tenant, vm, generation)
                .await
                .unwrap()
                .billing_active
        );
    }

    #[tokio::test]
    async fn credits_are_granted_by_billing_admins_and_capped_by_policy() {
        use bp_ent_core::{testkit::TestDb, Role};
        let Some(db) = TestDb::new(crate::migrators().into_iter().skip(1)).await else {
            return;
        };
        let tenant = db.tenant("credits").await;
        let admin = db.user(tenant, Role::OrgAdmin).await;
        let engineer = db.user(tenant, Role::Engineer).await;
        let ctx = db.app_ctx();
        let vm = Uuid::new_v4();
        let mut tx = ctx.db.tenant_tx(tenant).await.unwrap();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, assigned_user_id, name) VALUES ($1, $2, $3, 'Bench')")
            .bind(vm).bind(tenant.0).bind(engineer.user_id.0).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let ca = Arc::new(bp_ent_relay::BoatCa::generate_ephemeral("credits-test").unwrap());
        let mut relay = RelayState::with_ca(ctx.clone(), ca);
        relay.provisioner = Arc::new(bp_ent_relay::LocalMockProvisioner::default());
        let readiness = relay.readiness_gate.clone();
        let controller = Arc::new(WorkspaceLifecycleController::production(
            ctx.db.clone(),
            relay.provisioner.clone(),
            readiness.clone(),
            relay.registry.clone(),
        ));
        let meter = Arc::new(WorkspaceMeterRuntime::new(
            ctx.db.clone(),
            readiness.clone(),
            controller,
        ));
        let state = ComputeState {
            relay,
            readiness,
            meter,
        };
        let grant = |credits: i64, key: &str| {
            Json(
                serde_json::from_value::<GrantRequest>(serde_json::json!({
                    "userId": engineer.user_id.0, "credits": credits,
                    "reason": "pilot", "idempotencyKey": key,
                }))
                .unwrap(),
            )
        };

        // Unfunded: the workspace exists but the portal has nothing to offer yet.
        assert!(read_status(&state, &engineer).await.unwrap().workspace.is_none());
        // Only whoever manages billing sees accounts or moves credits.
        assert!(matches!(
            list_credits(State(state.clone()), engineer.clone()).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            grant_credits(State(state.clone()), engineer.clone(), grant(50, "grant-key-1")).await,
            Err(Error::Forbidden)
        ));
        for bad in [0, 10_001, -10_001] {
            assert!(matches!(
                grant_credits(State(state.clone()), admin.clone(), grant(bad, "grant-key-0")).await,
                Err(Error::Invalid(_))
            ));
        }

        let Json(first) = grant_credits(State(state.clone()), admin.clone(), grant(50, "grant-key-1"))
            .await
            .unwrap();
        assert!(first.applied);
        let Json(replay) = grant_credits(State(state.clone()), admin.clone(), grant(50, "grant-key-1"))
            .await
            .unwrap();
        assert!(!replay.applied);
        assert_eq!(replay.account.balance_credits, 50_000_000);
        let audited: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'cloud_compute.credits_granted'",
        )
        .bind(tenant.0)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
        assert_eq!(audited, 1, "a replay is not a second grant");

        let Json(listed) = list_credits(State(state.clone()), admin.clone()).await.unwrap();
        let listed = serde_json::to_value(&listed).unwrap();
        let row = listed["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["userId"] == serde_json::json!(engineer.user_id.0))
            .unwrap();
        assert_eq!(row["balanceCredits"], 50.0);
        assert_eq!(row["monthlyCapCredits"], serde_json::Value::Null);
        assert_eq!(listed["accounts"].as_array().unwrap().len(), 2);

        // Funded: the workspace appears and can be woken.
        let asleep = read_status(&state, &engineer).await.unwrap().workspace.unwrap();
        assert!(asleep.can_wake);
        assert_eq!(asleep.viewer_balance_credits, 50.0);

        // The org's compute credit cap now binds the ledger, not just the settings page.
        let mut tx = ctx.db.tenant_tx(tenant).await.unwrap();
        user_policy::save_org_governance_policy(
            &mut tx,
            &admin,
            &user_policy::OrgGovernancePolicy {
                monthly_compute_credit_cap: Some(10),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let capped = read_status(&state, &engineer).await.unwrap().workspace.unwrap();
        assert_eq!(capped.viewer_balance_credits, 10.0);
        let wake = |cap: i64| {
            Json(
                serde_json::from_value::<CommandRequest>(serde_json::json!({
                    "action": "wake", "capCredits": cap, "revision": capped.revision,
                }))
                .unwrap(),
            )
        };
        assert!(matches!(
            command(State(state.clone()), engineer.clone(), wake(20)).await,
            Err(Error::Conflict(_))
        ));
        let (_, Json(woken)) = command(State(state.clone()), engineer.clone(), wake(10))
            .await
            .unwrap();
        assert_eq!(woken.workspace.unwrap().cap_credits, Some(10.0));
        let Json(listed) = list_credits(State(state), admin).await.unwrap();
        let listed = serde_json::to_value(&listed).unwrap();
        let row = listed["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["userId"] == serde_json::json!(engineer.user_id.0))
            .unwrap();
        assert_eq!((&row["reservedCredits"], &row["monthlyCapCredits"]), (&serde_json::json!(10.0), &serde_json::json!(10.0)));
        db.cleanup().await;
    }

    #[test]
    fn billing_requires_a_stable_matching_generation_and_receipt() {
        let vm = ComputeVm {
            id: Uuid::nil(),
            arch: "arm64".into(),
            state: "running".into(),
            generation: 4,
            manifest_rev: 42,
            lease_active: false,
        };
        let ready = ReadinessSnapshot {
            workspace_generation: 4,
            phase: ReadinessPhase::Ready,
            connected: true,
            billing_active: true,
            expected_manifest_rev: 42,
            confirmed_manifest_rev: 42,
            cursor_ready_secs: 0,
            tool_name: None,
        };
        let mut ledger = GenerationBillingSnapshot {
            tenant_id: TenantId(Uuid::nil()),
            vm_id: vm.id,
            generation: 4,
            billing_active: true,
            current_sponsor_tenant_id: None,
            current_sponsor_user_id: None,
            ready_seconds_total: 0,
            microcredits_charged_total: 0,
            credits_charged_hundredths: 0,
            free_idle_grace_sec: 0,
            free_outage_sec: 0,
            free_save_drain_sec: 0,
            latest_receipt_manifest_rev: Some(42),
            latest_receipt_tool: None,
            intervals: vec![],
        };
        assert_eq!(
            portal_phase(&vm, &ready, &ready, &ledger),
            ("ready", "charging")
        );

        let outage = ReadinessSnapshot {
            phase: ReadinessPhase::OutagePaused,
            connected: false,
            billing_active: false,
            ..ready.clone()
        };
        assert_eq!(
            portal_phase(&vm, &ready, &outage, &ledger),
            ("reconnecting", "updating")
        );
        ledger.billing_active = false;
        assert_eq!(
            portal_phase(&vm, &outage, &outage, &ledger),
            ("reconnecting", "free")
        );

        ledger.billing_active = true;
        ledger.latest_receipt_manifest_rev = Some(41);
        assert_eq!(
            portal_phase(&vm, &ready, &ready, &ledger),
            ("ready", "updating")
        );
    }
}
