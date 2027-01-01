//! Boat VM cost guardrails: billing gate on create / wake, hard monthly
//! minute cap, enforcement sweep and the reconciler.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Role, TenantId};
use bp_ent_relay::{
    enforce_once, migrator, reconcile_once, router_with_state, BoatCa, ComputeGate, ComputeVerdict,
    GuardConfig, GuardJob, InMemoryUsageMeterSink, LocalMockProvisioner, RelayState, VmProvisioner,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Default)]
struct FakeGate(Mutex<HashMap<TenantId, ComputeVerdict>>);

impl FakeGate {
    fn set(&self, t: TenantId, v: ComputeVerdict) {
        self.0.lock().unwrap().insert(t, v);
    }
}

#[async_trait]
impl ComputeGate for FakeGate {
    async fn verdict(&self, t: TenantId) -> bp_ent_core::Result<ComputeVerdict> {
        Ok(*self
            .0
            .lock()
            .unwrap()
            .get(&t)
            .unwrap_or(&ComputeVerdict::Deny))
    }
}

async fn call(
    app: &axum::Router,
    method: Method,
    path: &str,
    tok: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

async fn vm_state(tdb: &TestDb, vm: Uuid) -> String {
    sqlx::query_scalar("SELECT state FROM boat_vms WHERE id = $1")
        .bind(vm)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn billing_gate_minute_cap_enforcement_and_reconciler() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let paid = tdb.tenant("paid-co").await;
    let free = tdb.tenant("free-co").await;
    let admin_paid = tdb.user(paid, Role::OrgAdmin).await;
    let admin_free = tdb.user(free, Role::OrgAdmin).await;
    let tok_paid = tdb.token(&admin_paid, AuthKind::UserToken).await;
    let tok_free = tdb.token(&admin_free, AuthKind::UserToken).await;

    let gate = Arc::new(FakeGate::default());
    gate.set(paid, ComputeVerdict::Allow);
    let prov = Arc::new(LocalMockProvisioner::tracking());
    let sink = Arc::new(InMemoryUsageMeterSink::default());
    let ca = Arc::new(BoatCa::generate_ephemeral("Test Boat CA").unwrap());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca);
    state.provisioner = prov.clone();
    state.meter_sink = sink.clone();
    state.gate = gate.clone();
    state.guard = GuardConfig {
        monthly_minutes_per_seat: Some(60),
        stuck_after: std::time::Duration::from_secs(600),
        ..GuardConfig::default()
    };
    let app = router_with_state(state.clone());

    // 1. A tenant without a subscription cannot create a VM at all.
    let (s, _) = call(
        &app,
        Method::POST,
        "/v1/vms",
        &tok_free,
        serde_json::json!({ "name": "miner" }),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms")
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap();
    assert_eq!(n, 0, "a refused create must not leave a row");

    // 2. A paid tenant can create and wake.
    let (s, vm) = call(
        &app,
        Method::POST,
        "/v1/vms",
        &tok_paid,
        serde_json::json!({ "name": "boat" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let vm = Uuid::parse_str(vm["id"].as_str().unwrap()).unwrap();
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/v1/vms/{vm}/wake"),
        &tok_paid,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(vm_state(&tdb, vm).await, "running");

    // 3. Dunning (grace): the sweep stops running VMs and wakes are refused.
    gate.set(paid, ComputeVerdict::DenyAndStop);
    let job = GuardJob {
        db: tdb.app_ctx().db.clone(),
        provisioner: prov.clone(),
        sink: sink.clone(),
        gate: gate.clone(),
        cfg: state.guard.clone(),
        registry: Some(state.registry.clone()),
    };
    assert_eq!(enforce_once(&job).await.unwrap(), 1);
    assert_eq!(vm_state(&tdb, vm).await, "stopped");
    assert_eq!(
        sink.records.lock().await.len(),
        1,
        "the interval is billed once, up to the stop"
    );
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/v1/vms/{vm}/wake"),
        &tok_paid,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // 4. Paid again but over the monthly cap: wake refused; a VM running
    //    past the cap is stopped by the sweep.
    gate.set(paid, ComputeVerdict::Allow);
    let now = OffsetDateTime::now_utc();
    sqlx::query(
        "INSERT INTO boat_vm_usage_records (id, tenant_id, vm_id, started_at, stopped_at, duration_seconds, idempotency_key) \
         VALUES ($1, $2, $3, $4, $5, 3600, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(paid.0)
    .bind(vm)
    .bind(now - time::Duration::hours(1))
    .bind(now)
    .bind(format!("seed-{}", Uuid::new_v4()))
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    let (s, body) = call(
        &app,
        Method::POST,
        &format!("/v1/vms/{vm}/wake"),
        &tok_paid,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");

    // An operator raises the cap (the app role cannot).
    let denied = sqlx::query(
        "INSERT INTO boat_vm_quotas (tenant_id, monthly_minute_cap) VALUES ($1, 100000)",
    )
    .bind(paid.0)
    .execute(&mut *tdb.app_ctx().db.tenant_tx(paid).await.unwrap())
    .await;
    assert!(
        denied.is_err(),
        "bp_app must not be able to lift its own cap"
    );
    sqlx::query("INSERT INTO boat_vm_quotas (tenant_id, monthly_minute_cap) VALUES ($1, 120)")
        .bind(paid.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    let (s, _) = call(
        &app,
        Method::POST,
        &format!("/v1/vms/{vm}/wake"),
        &tok_paid,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Pretend it has been running for two hours: 60 + 120 > 120.
    sqlx::query("UPDATE boat_vms SET started_at = now() - interval '2 hours', last_active_at = now() WHERE id = $1")
        .bind(vm)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    assert_eq!(enforce_once(&job).await.unwrap(), 1);
    assert_eq!(vm_state(&tdb, vm).await, "stopped");

    // 5. Reconciler: a row stuck in `stopping` is settled; a VM the
    //    provider still runs though the row says stopped is stopped; a row
    //    marked running whose instance vanished is billed only to its last
    //    activity; an instance of an unknown tenant is stopped.
    let stuck = Uuid::new_v4();
    let vanished = Uuid::new_v4();
    let orphan = Uuid::new_v4();
    let deleted = Uuid::new_v4();
    for (id, st) in [
        (stuck, "stopping"),
        (vanished, "running"),
        (orphan, "stopped"),
        (deleted, "terminated"),
    ] {
        sqlx::query(
            "INSERT INTO boat_vms (id, tenant_id, name, state, started_at, last_active_at) \
             VALUES ($1, $2, 'x', $3, CASE WHEN $3 = 'stopped' THEN NULL ELSE now() - interval '1 hour' END, now() - interval '30 minutes')",
        )
        .bind(id)
        .bind(paid.0)
        .bind(st)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    }
    let ghost_tenant = TenantId::new();
    let ghost_vm = Uuid::new_v4();
    {
        let mut live = prov.live.lock().await;
        let live = live.as_mut().unwrap();
        live.insert((paid, orphan));
        live.insert((paid, stuck));
        // The machine of a hub that was deleted, still there (a terminate that never reached the provider).
        live.insert((paid, deleted));
        live.insert((ghost_tenant, ghost_vm));
    }
    let before = sink.records.lock().await.len();
    let report = reconcile_once(&job).await.unwrap();
    assert_eq!(report.stuck_settled, 1, "{report:?}");
    assert_eq!(report.vanished_settled, 1, "{report:?}");
    assert_eq!(report.orphans_stopped, 3, "{report:?}");
    {
        let actions = prov.actions.lock().await;
        assert!(actions.contains(&(paid, deleted, "terminate")), "a deleted hub's leftover machine is terminated, not kept stopped");
        assert!(!actions.contains(&(paid, deleted, "stop")));
        assert!(actions.contains(&(paid, orphan, "stop")) && !actions.contains(&(paid, orphan, "terminate")), "a stopped hub's machine keeps its disk");
    }
    assert_eq!(vm_state(&tdb, deleted).await, "terminated");
    assert_eq!(vm_state(&tdb, stuck).await, "stopped");
    assert_eq!(vm_state(&tdb, vanished).await, "stopped");
    assert!(prov.list_running_all().await.unwrap().unwrap().is_empty());
    let recs = sink.records.lock().await;
    assert_eq!(recs.len(), before + 2);
    let v = recs.iter().find(|r| r.vm_id == vanished).unwrap();
    assert!(
        (1700..=1900).contains(&v.duration_seconds),
        "vanished VM billed to its last activity, got {}",
        v.duration_seconds
    );
    drop(recs);

    // A second pass changes nothing.
    let again = reconcile_once(&job).await.unwrap();
    assert_eq!(again, Default::default());

    tdb.cleanup().await;
}

/// The tracking mock, with a start that can be made to fail and a machine it "holds" for every VM.
struct FlakyProv {
    inner: LocalMockProvisioner,
    missing: std::sync::atomic::AtomicBool,
    refuse_start: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl VmProvisioner for FlakyProv {
    async fn start_vm(&self, t: TenantId, vm: Uuid) -> bp_ent_core::Result<()> {
        if self.refuse_start.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(bp_ent_core::Error::conflict(
                "the cloud has no machine of this size free right now; wake it again in a few minutes",
            ));
        }
        self.inner.start_vm(t, vm).await
    }
    async fn resume_vm(&self, t: TenantId, vm: Uuid, instance: &str) -> bp_ent_core::Result<()> {
        assert_eq!(instance, format!("mock-{vm}"));
        self.start_vm(t, vm).await
    }
    async fn stop_vm(&self, t: TenantId, vm: Uuid) -> bp_ent_core::Result<()> {
        self.inner.stop_vm(t, vm).await
    }
    async fn terminate_vm(&self, t: TenantId, vm: Uuid) -> bp_ent_core::Result<()> {
        self.inner.terminate_vm(t, vm).await
    }
    async fn list_running_all(&self) -> bp_ent_core::Result<Option<Vec<(TenantId, Uuid)>>> {
        self.inner.list_running_all().await
    }
    async fn describe_vm(&self, _t: TenantId, vm: Uuid) -> bp_ent_core::Result<Option<bp_ent_relay::VmSeen>> {
        if self.missing.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(None);
        }
        Ok(Some(bp_ent_relay::VmSeen {
            instance_id: format!("mock-{vm}"),
            state: "stopped".into(),
        }))
    }
}

/// An always-on VM whose machine is found not running although nobody stopped it is started
/// again by the reconciler, when the server is told to; never otherwise, and within bounds.
#[tokio::test]
async fn an_always_on_vm_whose_machine_vanished_is_started_again_only_when_asked_and_within_bounds() {
    use std::sync::atomic::Ordering;
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let co = tdb.tenant("always-co").await;
    let gate = Arc::new(FakeGate::default());
    gate.set(co, ComputeVerdict::Allow);
    let prov = Arc::new(FlakyProv {
        inner: LocalMockProvisioner::tracking(),
        missing: Default::default(),
        refuse_start: Default::default(),
    });
    let sink = Arc::new(InMemoryUsageMeterSink::default());
    let job_with = |on: bool| GuardJob {
        db: tdb.app_ctx().db.clone(),
        provisioner: prov.clone(),
        sink: sink.clone(),
        gate: gate.clone(),
        cfg: GuardConfig {
            monthly_minutes_per_seat: None,
            always_on_restart: on,
            ..GuardConfig::default()
        },
        registry: None,
    };
    // A VM the database says has been running for an hour; the provider does not run it.
    let add = |state: &'static str, always_on: bool| {
        let pool = tdb.admin_pool().clone();
        async move {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO boat_vms (id, tenant_id, name, state, started_at, last_active_at, always_on) \
                 VALUES ($1, $2, 'x', $3, now() - interval '1 hour', now() - interval '30 minutes', $4)",
            )
            .bind(id)
            .bind(co.0)
            .bind(state)
            .bind(always_on)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    // The machine of a running VM goes away behind the product's back, an hour into its run.
    let vanish = |vm: Uuid| {
        let pool = tdb.admin_pool().clone();
        let prov = prov.clone();
        async move {
            prov.inner.live.lock().await.as_mut().unwrap().remove(&(co, vm));
            sqlx::query("UPDATE boat_vms SET started_at = now() - interval '1 hour', last_active_at = now() - interval '30 minutes' WHERE id = $1 AND state = 'running'")
                .bind(vm)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let audits = |vm: Uuid, action: &'static str| {
        let pool = tdb.admin_pool().clone();
        async move {
            let rows: Vec<String> = sqlx::query_scalar(
                "SELECT details FROM audit_log WHERE tenant_id = $1 AND target = $2 AND action = $3 ORDER BY seq",
            )
            .bind(co.0)
            .bind(format!("vm:{vm}"))
            .bind(action)
            .fetch_all(&pool)
            .await
            .unwrap();
            rows
        }
    };
    let starts = |vm: Uuid| {
        let prov = prov.clone();
        async move {
            prov.inner
                .actions
                .lock()
                .await
                .iter()
                .filter(|a| **a == (co, vm, "start"))
                .count()
        }
    };

    // 1. Not asked for (the default): exactly as before. The VM is settled to stopped and stays so.
    let quiet = add("running", true).await;
    let r = reconcile_once(&job_with(false)).await.unwrap();
    assert_eq!((r.vanished_settled, r.always_on_restarted), (1, 0), "{r:?}");
    assert_eq!(vm_state(&tdb, quiet).await, "stopped");
    assert_eq!(starts(quiet).await, 0);
    for a in [
        "boat_vm.always_on_restart_attempted",
        "boat_vm.always_on_restarted",
        "boat_vm.always_on_restart_failed",
        "boat_vm.always_on_restart_skipped",
    ] {
        assert!(audits(quiet, a).await.is_empty(), "{a} written with the setting off");
    }
    assert!(
        !GuardConfig::default().always_on_restart,
        "off unless the server is told to"
    );

    // 2. Asked for: an always-on VM is started again; an ordinary one, and one a person was
    //    stopping when it was settled, are left stopped.
    let job = job_with(true);
    // A fresh job sees a prior reconciler stop, but an explicit Stop wins
    // even if the row was already stopped when the person clicked it.
    let manual = add("running", true).await;
    assert_eq!(reconcile_once(&job_with(false)).await.unwrap().vanished_settled, 1);
    let admin = tdb.user(co, Role::OrgAdmin).await;
    let mut tx = job.db.tenant_tx(co).await.unwrap();
    bp_ent_core::audit::append(
        &mut tx,
        &admin,
        "boat_vm.relay_disconnected",
        &format!("vm:{quiet}"),
        serde_json::json!({}),
    )
    .await
    .unwrap();
    bp_ent_core::audit::append(
        &mut tx,
        &admin,
        "boat_vm.stopped",
        &format!("vm:{manual}"),
        serde_json::json!({}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    prov.missing.store(true, Ordering::SeqCst);
    assert_eq!(reconcile_once(&job).await.unwrap().always_on_restarted, 0);
    assert_eq!(starts(quiet).await, 0, "never launch a replacement disk");
    prov.missing.store(false, Ordering::SeqCst);
    let (first, second) = tokio::join!(reconcile_once(&job), reconcile_once(&job));
    assert_eq!(
        first.unwrap().always_on_restarted + second.unwrap().always_on_restarted,
        1
    );
    assert_eq!(starts(quiet).await, 1);
    assert_eq!(starts(manual).await, 0);
    assert_eq!(vm_state(&tdb, manual).await, "stopped");
    // A vanished credit session needs a fresh user-authorized reservation.
    let credit_vm = add("stopped", true).await;
    let ledger = bp_ent_relay::WorkspaceCreditLedger::new(job.db.clone());
    ledger.upsert_credit_account(co, admin.user_id.0, 3_000_000, None, 0).await.unwrap();
    let wake = ledger.wake_reserve_generation(co, credit_vm, 1, admin.user_id.0, 1_000_000).await.unwrap();
    vanish(credit_vm).await;
    let before = sink.records.lock().await.len();
    let report = reconcile_once(&job).await.unwrap();
    assert_eq!((report.vanished_settled, report.always_on_restarted), (1, 0));
    assert_eq!(starts(credit_vm).await, 0);
    assert_eq!(sink.records.lock().await.len(), before);
    assert_eq!(ledger.get_credit_account(co, admin.user_id.0).await.unwrap().reserved_microcredits, 0);

    // A later intentional sleep must win over the old vanished audit event.
    let next = ledger.wake_reserve_generation(co, credit_vm, wake.generation, admin.user_id.0, 1_000_000).await.unwrap();
    ledger.release_generation_reservation(co, credit_vm, next.generation).await.unwrap().unwrap();
    assert_eq!(reconcile_once(&job).await.unwrap().always_on_restarted, 0);
    assert_eq!(starts(credit_vm).await, 0);
    assert!(audits(credit_vm, "boat_vm.always_on_restart_attempted").await.is_empty());

    let uber = add("running", true).await;
    let plain = add("running", false).await;
    let stopping = add("stopping", true).await;
    let billed_before = sink.records.lock().await.len();
    let r = reconcile_once(&job).await.unwrap();
    assert_eq!(
        (r.vanished_settled, r.stuck_settled, r.always_on_restarted),
        (2, 1, 1),
        "{r:?}"
    );
    assert_eq!(vm_state(&tdb, uber).await, "running");
    assert_eq!(vm_state(&tdb, plain).await, "stopped");
    assert_eq!(
        vm_state(&tdb, stopping).await,
        "stopped",
        "a VM its person was stopping is theirs to decide"
    );
    assert_eq!(
        (starts(uber).await, starts(plain).await, starts(stopping).await),
        (1, 0, 0)
    );
    assert!(prov.inner.live.lock().await.as_ref().unwrap().contains(&(co, uber)));
    let fresh: bool = sqlx::query_scalar(
        "SELECT started_at > now() - interval '1 minute' AND stopped_at IS NULL FROM boat_vms WHERE id = $1",
    )
    .bind(uber)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert!(fresh, "the new run is billed from now");
    assert!(
        sink.records.lock().await.len() >= billed_before + 2,
        "the run that ended is billed to its last activity"
    );
    let rows = audits(uber, "boat_vm.always_on_restarted").await;
    assert_eq!(rows.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&rows[0]).unwrap();
    assert_eq!(
        d["seen"]["state"], "stopped",
        "the audit row says what the provider held: {d}"
    );
    assert_eq!(d["seen"]["instance_id"], format!("mock-{uber}"));
    // A pass with nothing new changes nothing.
    assert_eq!(reconcile_once(&job).await.unwrap(), Default::default());

    // 3. A workspace over its monthly cap is not started again, and that does not count as a try.
    sqlx::query("INSERT INTO boat_vm_quotas (tenant_id, monthly_minute_cap) VALUES ($1, 0)")
        .bind(co.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    vanish(uber).await;
    let r = reconcile_once(&job).await.unwrap();
    assert_eq!((r.vanished_settled, r.always_on_restarted), (1, 0), "{r:?}");
    assert_eq!(vm_state(&tdb, uber).await, "stopped");
    assert_eq!(starts(uber).await, 1);
    let skipped = audits(uber, "boat_vm.always_on_restart_skipped").await;
    assert_eq!(skipped.len(), 1);
    assert!(skipped[0].contains("may not start machines"), "{}", skipped[0]);
    assert_eq!(reconcile_once(&job).await.unwrap(), Default::default());
    assert_eq!(audits(uber, "boat_vm.always_on_restart_skipped").await.len(), 1);
    sqlx::query("DELETE FROM boat_vm_quotas WHERE tenant_id = $1")
        .bind(co.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    // Recovery resumes when the cap allows it, without a manual Wake.
    assert_eq!(reconcile_once(&job).await.unwrap().always_on_restarted, 1);
    assert_eq!(starts(uber).await, 2);

    // A fresh job still knows how many attempts the last process made.
    {
        let n = 3;
        vanish(uber).await;
        let r = reconcile_once(&job_with(true)).await.unwrap();
        assert_eq!(r.always_on_restarted, 1, "restart {n}: {r:?}");
        assert_eq!(vm_state(&tdb, uber).await, "running");
    }
    assert_eq!(starts(uber).await, 3);
    vanish(uber).await;
    let r = reconcile_once(&job_with(true)).await.unwrap();
    assert_eq!((r.vanished_settled, r.always_on_restarted), (1, 0), "{r:?}");
    assert_eq!(
        vm_state(&tdb, uber).await,
        "stopped",
        "recovery waits for the rolling limit"
    );
    assert_eq!(starts(uber).await, 3);
    let skipped = audits(uber, "boat_vm.always_on_restart_skipped").await;
    assert!(skipped.last().unwrap().contains("too often"), "{skipped:?}");
    // (That restarts older than the window are forgotten is not shown here: the audit log is
    //  append-only, so its rows cannot be aged in a test. The count is `at_us > now - 24 h`.)

    // 5. A start the provider refuses: left stopped, one audit row with the refusal, not tried
    //    again by the next sweep, and it counts toward the three.
    let refused = add("running", true).await;
    prov.refuse_start.store(true, Ordering::SeqCst);
    let r = reconcile_once(&job).await.unwrap();
    assert_eq!((r.vanished_settled, r.always_on_restarted), (1, 0), "{r:?}");
    assert_eq!(vm_state(&tdb, refused).await, "stopped");
    let failed = audits(refused, "boat_vm.always_on_restart_failed").await;
    assert_eq!(failed.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&failed[0]).unwrap();
    assert_eq!(d["error"], "conflict");
    assert!(
        d["message"].as_str().unwrap().contains("no machine of this size") && d["seen"]["instance_id"].is_string(),
        "{d}"
    );
    prov.refuse_start.store(false, Ordering::SeqCst);
    assert_eq!(
        reconcile_once(&job).await.unwrap(),
        Default::default(),
        "the next sweep does not try it again"
    );
    assert_eq!(
        (vm_state(&tdb, refused).await.as_str(), starts(refused).await),
        ("stopped", 0)
    );
    // Its person wakes it; it vanishes twice more and is restarted (tries 2 and 3); the next time it is left.
    for n in 2..=3 {
        sqlx::query("UPDATE boat_vms SET state = 'running' WHERE id = $1")
            .bind(refused)
            .execute(tdb.admin_pool())
            .await
            .unwrap();
        vanish(refused).await;
        assert_eq!(reconcile_once(&job).await.unwrap().always_on_restarted, 1, "try {n}");
    }
    vanish(refused).await;
    assert_eq!(
        reconcile_once(&job).await.unwrap().always_on_restarted,
        0,
        "the refused start counted toward the three"
    );
    assert_eq!(vm_state(&tdb, refused).await, "stopped");

    // 6. The provider starts the machine, then writing the outcome fails (a database fault, or
    //    this server killed between the two): the attempt was put on record first, so it counts.
    let torn = add("running", true).await;
    sqlx::query("CREATE FUNCTION e2e_refuse_running() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated database fault'; END $$")
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER e2e_refuse_running BEFORE UPDATE ON boat_vms FOR EACH ROW WHEN (OLD.id = '{torn}' AND NEW.state = 'running') EXECUTE FUNCTION e2e_refuse_running()"
    ))
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    let r = reconcile_once(&job).await.unwrap();
    assert_eq!((r.vanished_settled, r.always_on_restarted), (1, 0), "{r:?}");
    assert_eq!(vm_state(&tdb, torn).await, "stopped", "the row could not be written");
    assert_eq!(starts(torn).await, 1, "but the provider did start the machine");
    assert!(prov.inner.live.lock().await.as_ref().unwrap().contains(&(co, torn)));
    assert_eq!(
        audits(torn, "boat_vm.always_on_restart_attempted").await.len(),
        1,
        "the attempt is on record all the same"
    );
    assert!(
        audits(torn, "boat_vm.always_on_restarted").await.is_empty()
            && audits(torn, "boat_vm.always_on_restart_failed").await.is_empty()
    );
    // The next sweep finds a machine no row expects and stops it: nothing is left running unseen.
    let r = reconcile_once(&job).await.unwrap();
    assert_eq!((r.orphans_stopped, r.always_on_restarted), (1, 0), "{r:?}");
    assert!(!prov.inner.live.lock().await.as_ref().unwrap().contains(&(co, torn)));
    sqlx::query("DROP TRIGGER e2e_refuse_running ON boat_vms")
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION e2e_refuse_running()")
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    // Two more tries are allowed, not three.
    for n in 2..=3 {
        sqlx::query("UPDATE boat_vms SET state = 'running' WHERE id = $1")
            .bind(torn)
            .execute(tdb.admin_pool())
            .await
            .unwrap();
        vanish(torn).await;
        assert_eq!(reconcile_once(&job).await.unwrap().always_on_restarted, 1, "try {n}");
    }
    vanish(torn).await;
    assert_eq!(
        reconcile_once(&job).await.unwrap().always_on_restarted,
        0,
        "the torn attempt counted toward the three"
    );
    assert_eq!(vm_state(&tdb, torn).await, "stopped");
    assert_eq!(audits(torn, "boat_vm.always_on_restart_attempted").await.len(), 3);

    tdb.cleanup().await;
}
