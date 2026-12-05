//! User-scoped compute status. The portal only reports active billing when the
//! connected guest and the persistent ledger agree on the current generation.

use axum::{extract::State, http::header::CACHE_CONTROL, routing::get, Json, Router};
use bp_ent_core::{http::with_auth, Permission, Principal, Result};
use bp_ent_relay::{
    credit_ledger::{GenerationBillingSnapshot, WorkspaceCreditLedger},
    mtls_server::{ReadinessGate, ReadinessPhase, ReadinessSnapshot},
    RelayState,
};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

#[derive(Clone)]
struct ComputeState {
    relay: RelayState,
    readiness: ReadinessGate,
}

pub fn router(relay: RelayState, readiness: ReadinessGate) -> Router {
    let ctx = relay.ctx.clone();
    with_auth(
        Router::new()
            .route("/v1/cloud-compute", get(status))
            .with_state(ComputeState { relay, readiness }),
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
    can_handoff: bool,
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sponsor {
    id: Uuid,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    generation: i64,
    ready_seconds: i64,
    charges: f64,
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
        ReadinessPhase::Hydrating | ReadinessPhase::ResumeFallback => "restoring",
        ReadinessPhase::Ready => "ready",
        ReadinessPhase::OutagePaused => "reconnecting",
        ReadinessPhase::SaveDrain => "save_drain",
    };
    let agrees = before.workspace_generation == after.workspace_generation
        && before.phase == after.phase
        && before.billing_active == after.billing_active
        && after.workspace_generation == vm.generation
        && ledger.generation == vm.generation
        && ledger.billing_active == after.billing_active
        && (!ledger.billing_active
            || ledger.latest_receipt_manifest_rev == Some(after.expected_manifest_rev));
    let billing = match (agrees, ledger.billing_active) {
        (false, _) => "updating",
        (true, true) => "charging",
        (true, false) => "free",
    };
    (phase, billing)
}

async fn status(
    State(state): State<ComputeState>,
    principal: Principal,
) -> Result<(
    [(axum::http::HeaderName, &'static str); 1],
    Json<ComputeStatus>,
)> {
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
        let sponsor = if let Some(id) = summary.current_sponsor_user_id {
            sqlx::query_as::<_, (Uuid, String)>(
                "SELECT id, COALESCE(NULLIF(name, ''), email) FROM users
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant.0)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .map(|(id, name)| Sponsor { id, name })
        } else {
            None
        };
        tx.commit().await?;
        let after = state.readiness.snapshot(tenant, vm.id);
        let (phase, billing) = portal_phase(&vm, &before, &after, &summary);
        let receipt = if phase == "asleep" && billing == "free" && !summary.intervals.is_empty() {
            Some(Receipt {
                generation: vm.generation,
                ready_seconds: summary.ready_seconds_total,
                charges: summary.microcredits_charged_total as f64 / MICROCREDITS_PER_CREDIT,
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
        Some(WorkspaceStatus {
            revision: vm.generation.to_string(),
            phase,
            billing,
            viewer_balance_credits: account.available_microcredits as f64 / MICROCREDITS_PER_CREDIT,
            current_sponsor: if billing == "updating" { None } else { sponsor },
            eligible_sponsors: vec![],
            cap_credits: None,
            remaining_credits: None,
            free_until: None,
            manifest_rev: Some(vm.manifest_rev),
            save_reason: None,
            checkpoint_failed: false,
            can_wake: false,
            can_sleep: false,
            can_handoff: false,
            receipt,
        })
    } else {
        None
    };
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(ComputeStatus { home, workspace }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bp_ent_core::TenantId;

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
