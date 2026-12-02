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
