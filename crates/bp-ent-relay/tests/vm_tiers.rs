//! Database-backed integration tests for VM compute tiers (`bot_home`,
//! `cloud_workspace`, `desktop`) on `POST /v1/vms`, `PATCH /v1/vms/{id}`,
//! and `POST /v1/machines/desktop/register`.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{AuthKind, Role};
use bp_ent_relay::lifecycle::VmTier;
use bp_ent_relay::{client_router_with_state, migrator, BoatCa, LocalMockProvisioner, RelayState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const COOKIE: &str = "__Host-bpe_session";

async fn call_session(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, format!("{COOKIE}={cookie}"))
        .header(header::ORIGIN, TEST_ORIGIN)
        .header("x-bp-csrf", "1");
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn create_vm_supports_bot_home_tier_rules_and_desktop_sets_desktop_tier() {
    let Some(db) = TestDb::new([migrator()]).await else {
        return;
    };
    let ca = BoatCa::generate_ephemeral("Test Tier CA").unwrap();
    let mut state = RelayState::with_ca(db.app_ctx(), std::sync::Arc::new(ca));
    state.desktop_autolink = true;
    state.provisioner = std::sync::Arc::new(LocalMockProvisioner::default());
    let app = client_router_with_state(state);

    let tenant = db.tenant("tier-org").await;
    let admin = db.user(tenant, Role::OrgAdmin).await;
    let eng = db.user(tenant, Role::Engineer).await;
    let admin_cookie = db.token(&admin, AuthKind::Session).await;

    // 1. Default tier is cloud_workspace.
    let (st, ws) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &admin_cookie,
        Some(json!({ "name": "lab-ws", "assignedUserId": eng.user_id.0 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ws}");
    assert_eq!(ws["vmTier"], "cloud_workspace");
    assert_eq!(ws["alwaysOn"], false);

    // 2. Reject invalid tier and desktop tier on /v1/vms.
    let (st, _) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &admin_cookie,
        Some(json!({ "name": "bad-tier", "vmTier": "desktop" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Reject unassigned bot_home.
    let (st, _) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &admin_cookie,
        Some(json!({ "name": "orphan-home", "tier": "bot_home" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Create bot_home (via alias `tier`): forces alwaysOn = true even when alwaysOn: false is passed.
    let (st, home) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &admin_cookie,
        Some(json!({
            "name": "eng-home",
            "assignedUserId": eng.user_id.0,
            "tier": "bot_home",
            "alwaysOn": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{home}");
    assert_eq!(home["vmTier"], "bot_home");
    assert_eq!(home["alwaysOn"], true);
    let home_id = home["id"].as_str().unwrap();

    // 5. Second active bot_home for the same user is rejected with 409 Conflict.
    let (st, dup) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &admin_cookie,
        Some(json!({
            "name": "eng-home-2",
            "assignedUserId": eng.user_id.0,
            "vmTier": "bot_home"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dup}");

    // 6. Turning alwaysOn off on a bot_home is rejected with 400 Bad Request.
    let (st, patch_err) = call_session(
        &app,
        Method::PATCH,
        &format!("/v1/vms/{home_id}"),
        &admin_cookie,
        Some(json!({ "alwaysOn": false })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{patch_err}");

    // 7. Desktop link sets vm_tier = 'desktop' (not 'cloud_workspace').
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = rcgen::CertificateParams::new(vec!["desktop-1".into()])
        .unwrap()
        .serialize_request(&key_pair)
        .unwrap()
        .pem()
        .unwrap();
    let eng_tok = db.token(&eng, AuthKind::UserToken).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/machines/desktop/link")
        .header(header::AUTHORIZATION, format!("Bearer {eng_tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "name": "eng-laptop",
                "deviceId": "desk-laptop-11111111111111111111",
                "csrPem": csr
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    let reg: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(st, StatusCode::OK, "{reg}");
    let desktop_id = reg["machine"]["id"].as_str().unwrap();
    assert_eq!(reg["machine"]["vmTier"], "desktop");

    let tier_in_db: String = sqlx::query_scalar("SELECT vm_tier FROM boat_vms WHERE id = $1::uuid")
        .bind(desktop_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    assert_eq!(tier_in_db, "desktop");

    db.cleanup().await;
}

/// With nothing configured to run Bot Homes, one can be neither created nor
/// woken. The refusal leaves no row, no state change and no audit entry, and
/// the mock behind cloud VMs is never asked to stand in.
#[tokio::test]
async fn a_bot_home_without_machines_behind_it_is_refused() {
    let Some(db) = TestDb::new([migrator()]).await else {
        return;
    };
    for name in ["BP_BOT_HOME_PROVISIONER", "BP_SCHEDULER_DATABASE_URL"] {
        assert!(std::env::var_os(name).is_none(), "{name} must be unset: this tests a server without Bot Home machines");
    }
    let ctx = db.app_ctx();
    // What the server itself builds from these settings refuses as well.
    let server = bp_ent_relay::ec2_provisioner::tier_provisioner_from_env(ctx.db.clone(), ctx.cipher.clone())
        .await
        .unwrap();
    assert!(server.refusal(VmTier::BotHome).is_some());

    let ca = BoatCa::generate_ephemeral("Test Tier CA").unwrap();
    let mut state = RelayState::with_ca(ctx.clone(), std::sync::Arc::new(ca));
    let mock = std::sync::Arc::new(LocalMockProvisioner::default());
    state.provisioner = bp_ent_relay::ec2_provisioner::tier_provisioner_over(ctx.db.clone(), mock.clone())
        .await
        .unwrap();
    let app = client_router_with_state(state);
    let tenant = db.tenant("no-machines").await;
    let admin = db.user(tenant, Role::OrgAdmin).await;
    let cookie = db.token(&admin, AuthKind::Session).await;

    let (st, body) = call_session(
        &app,
        Method::POST,
        "/v1/vms",
        &cookie,
        Some(json!({ "name": "home", "assignedUserId": admin.user_id.0, "vmTier": "bot_home" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("Bot Homes are not available on this server"), "{message}");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE tenant_id = $1")
        .bind(tenant.0)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    assert_eq!(rows, 0);

    // One that is already on record (from a server that had machines) stays as it is.
    let home = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, always_on, vm_tier) \
         VALUES ($1, $2, 'home', $3, 'stopped', true, 'bot_home')",
    )
    .bind(home)
    .bind(tenant.0)
    .bind(admin.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    for recorded in ["stopped", "running"] {
        sqlx::query("UPDATE boat_vms SET state = $2 WHERE id = $1")
            .bind(home)
            .bind(recorded)
            .execute(db.admin_pool())
            .await
            .unwrap();
        let (st, body) = call_session(&app, Method::POST, &format!("/v1/vms/{home}/wake"), &cookie, None).await;
        assert_eq!(st, StatusCode::CONFLICT, "{recorded}: {body}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains("Bot Homes are not available on this server"), "{message}");
        let (vm_state, audited): (String, i64) = sqlx::query_as(
            "SELECT state, (SELECT count(*) FROM audit_log WHERE tenant_id = $2 AND action LIKE 'boat_vm.%') \
             FROM boat_vms WHERE id = $1",
        )
        .bind(home)
        .bind(tenant.0)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
        assert_eq!((vm_state.as_str(), audited), (recorded, 0));
    }

    assert!(mock.actions.lock().await.is_empty(), "no Bot Home may reach the mock");

    // The control: a cloud VM on the same server does reach it.
    let (st, body) = call_session(&app, Method::POST, "/v1/vms", &cookie, Some(json!({ "name": "workspace" }))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let workspace: uuid::Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let (st, body) = call_session(&app, Method::POST, &format!("/v1/vms/{workspace}/wake"), &cookie, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(*mock.actions.lock().await, vec![(tenant, workspace, "start")]);

    db.cleanup().await;
}
