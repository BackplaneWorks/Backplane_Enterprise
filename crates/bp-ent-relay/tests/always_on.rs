//! Always-on Cloud Hubs: the idle sweep leaves them running; only someone who
//! manages VMs may turn it on or off; turning it off restarts the idle clock.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Role};
use bp_ent_relay::{
    migrator, reap_idle_vms, router_with_state, BoatCa, InMemoryUsageMeterSink,
    LocalMockProvisioner, RelayConfig, RelayState,
};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

async fn call(
    app: &axum::Router,
    method: Method,
    path: &str,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

#[tokio::test]
async fn always_on_vm_survives_the_idle_sweep_until_it_is_turned_off() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("acme-hw").await;
    let other = tdb.tenant("rival-hw").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let eng = tdb.user(tenant, Role::Engineer).await;
    let other_admin = tdb.user(other, Role::OrgAdmin).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_eng = tdb.token(&eng, AuthKind::UserToken).await;
    let tok_other = tdb.token(&other_admin, AuthKind::UserToken).await;

    let ca = Arc::new(BoatCa::generate_ephemeral("Test Boat CA").unwrap());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca);
    state.provisioner = Arc::new(LocalMockProvisioner::default());
    state.meter_sink = Arc::new(InMemoryUsageMeterSink::default());
    state.config = RelayConfig::default();
    let app = router_with_state(state.clone());

    // Two hubs for the engineer: one always-on from the start, one ordinary.
    let (st, kept) = call(&app, Method::POST, "/v1/vms", &tok_admin,
        serde_json::json!({ "name": "uberbot", "assignedUserId": eng.user_id.0, "alwaysOn": true })).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(kept["alwaysOn"], true);
    let (st, plain) = call(&app, Method::POST, "/v1/vms", &tok_admin,
        serde_json::json!({ "name": "bench", "assignedUserId": eng.user_id.0 })).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(plain["alwaysOn"], false);
    let kept_id = Uuid::parse_str(kept["id"].as_str().unwrap()).unwrap();
    let plain_id = Uuid::parse_str(plain["id"].as_str().unwrap()).unwrap();

    for id in [kept_id, plain_id] {
        let (st, _) = call(&app, Method::POST, &format!("/v1/vms/{id}/wake"), &tok_eng, serde_json::json!({})).await;
        assert_eq!(st, StatusCode::OK);
    }

    // The person it is assigned to may use it, not decide what it costs; another
    // organization does not see it at all; an unknown field is refused.
    let (st, _) = call(&app, Method::PATCH, &format!("/v1/vms/{plain_id}"), &tok_eng, serde_json::json!({ "alwaysOn": true })).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, Method::PATCH, &format!("/v1/vms/{plain_id}"), &tok_other, serde_json::json!({ "alwaysOn": true })).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, Method::PATCH, &format!("/v1/vms/{plain_id}"), &tok_admin, serde_json::json!({ "alwaysOn": true, "state": "running" })).await;
    assert!(st.is_client_error(), "unknown field accepted: {st}");

    // Both idle for an hour: only the ordinary one is stopped.
    let idle = |tdb: &TestDb| {
        let pool = tdb.admin_pool().clone();
        async move {
            sqlx::query("UPDATE boat_vms SET last_active_at = now() - interval '1 hour' WHERE tenant_id = $1")
                .bind(tenant.0)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    idle(&tdb).await;
    let reaped = reap_idle_vms(&state.ctx.db, &state.provisioner, &state.meter_sink, Duration::from_secs(900)).await.unwrap();
    assert_eq!(reaped, 1);
    let (_, v) = call(&app, Method::GET, &format!("/v1/vms/{kept_id}"), &tok_eng, serde_json::json!({})).await;
    assert_eq!(v["state"], "running");
    let (_, v) = call(&app, Method::GET, &format!("/v1/vms/{plain_id}"), &tok_eng, serde_json::json!({})).await;
    assert_eq!(v["state"], "stopped");

    // Turned off: the idle time starts now, so the next sweep leaves it; once
    // it has really been idle that long, it stops like any other.
    let (st, v) = call(&app, Method::PATCH, &format!("/v1/vms/{kept_id}"), &tok_admin, serde_json::json!({ "alwaysOn": false })).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["alwaysOn"], false);
    let reaped = reap_idle_vms(&state.ctx.db, &state.provisioner, &state.meter_sink, Duration::from_secs(900)).await.unwrap();
    assert_eq!(reaped, 0);
    idle(&tdb).await;
    let reaped = reap_idle_vms(&state.ctx.db, &state.provisioner, &state.meter_sink, Duration::from_secs(900)).await.unwrap();
    assert_eq!(reaped, 1);

    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'boat_vm.always_on_changed'",
    )
    .bind(tenant.0)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap_or(-1);
    assert_eq!(changes, 1);

    tdb.cleanup().await;
}
