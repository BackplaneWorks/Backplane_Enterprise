//! DB + HTTP integration tests for `bp-ent-relay`:
//! - Cross-tenant isolation across `/v1/vms/*`
//! - Same-tenant VM assignment boundary (`assigned_user_id` vs `VmManage`)
//! - Postgres `<= 24h` device cert `CHECK` enforcement
//! - Billing integrity across start -> stop -> start -> stop (stopped time never billed)
//! - CSR one-time enrollment token + single-use replay rejection + mTLS CSR renewal
//! - Stopped VM self-resurrection blocked (`403`)

mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Role};
use bp_ent_relay::{
    migrator, router_with_state, BoatCa, InMemoryUsageMeterSink, LocalMockProvisioner,
    RelayConfig, RelayState,
};
use rcgen::{CertificateParams, KeyPair};
use sqlx::Row;
use std::sync::Arc;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

fn test_state(db: &TestDb) -> (RelayState, Arc<InMemoryUsageMeterSink>, Arc<BoatCa>) {
    let ca = Arc::new(BoatCa::generate_ephemeral("Test Boat CA").unwrap());
    let sink = Arc::new(InMemoryUsageMeterSink::default());
    let mut state = RelayState::with_ca(db.app_ctx(), ca.clone());
    state.provisioner = Arc::new(LocalMockProvisioner::default());
    state.meter_sink = sink.clone();
    state.config = RelayConfig::default();
    (state, sink, ca)
}

#[tokio::test]
async fn boat_vms_enforce_tenant_isolation_billing_and_csr_lifecycle() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant_a = tdb.tenant("acme-hw").await;
    let tenant_b = tdb.tenant("rival-hw").await;

    let admin_a = tdb.user(tenant_a, Role::OrgAdmin).await;
    let eng_a1 = tdb.user(tenant_a, Role::Engineer).await;
    let eng_a2 = tdb.user(tenant_a, Role::Engineer).await;
    let admin_b = tdb.user(tenant_b, Role::OrgAdmin).await;

    let tok_admin_a = tdb.token(&admin_a, AuthKind::UserToken).await;
    let tok_eng_a1 = tdb.token(&eng_a1, AuthKind::UserToken).await;
    let tok_eng_a2 = tdb.token(&eng_a2, AuthKind::UserToken).await;
    let tok_admin_b = tdb.token(&admin_b, AuthKind::UserToken).await;

    let (state, sink, _ca) = test_state(&tdb);
    let app = router_with_state(state);

    // 1. Admin A creates a Boat VM assigned to Engineer A1.
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/vms")
        .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "name": "boat-eng1",
                "assignedUserId": eng_a1.user_id.0,
                "region": "us-east-1"
            })
            .to_string(),
        ))
        .unwrap();

    let resp = app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    // 2. Tenant B admin gets 404 (not 403) when accessing Tenant A's VM.
    for (method, path) in [
        (Method::GET, format!("/v1/vms/{vm_id}")),
        (Method::POST, format!("/v1/vms/{vm_id}/wake")),
        (Method::POST, format!("/v1/vms/{vm_id}/stop")),
        (Method::POST, format!("/v1/vms/{vm_id}/cert")),
        (Method::POST, format!("/v1/vms/{vm_id}/cert/revoke")),
        (Method::POST, format!("/v1/vms/{vm_id}/enroll")),
        (Method::DELETE, format!("/v1/vms/{vm_id}")),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(&path)
            .header(header::AUTHORIZATION, format!("Bearer {tok_admin_b}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "tenant B leaked on {path}");
    }

    // 3. Engineer A2 (same tenant, not assigned) also gets 404; Engineer A1 succeeds.
    let r_a2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/vms/{vm_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a2}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_a2.status(), StatusCode::NOT_FOUND);

    // 3b. A machine's identity (certificate, or the enrollment token that buys one) goes only to
    //     the person the VM is assigned to. The org admin who made it is refused, and told whose
    //     it must be; a colleague is told it does not exist; nothing of an identity is in a refusal
    //     and none is made.
    let tok_device_a1 = tdb.token(&eng_a1, AuthKind::DeviceToken).await;
    for path in ["cert", "enroll"] {
        for (who, tok, want) in [
            ("the admin", &tok_admin_a, StatusCode::FORBIDDEN),
            ("a colleague", &tok_eng_a2, StatusCode::NOT_FOUND),
            ("the owner's device token", &tok_device_a1, StatusCode::FORBIDDEN),
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), want, "{who} on /{path}");
            let text = String::from_utf8(axum::body::to_bytes(r.into_body(), 65536).await.unwrap().to_vec()).unwrap();
            assert!(!text.contains("PRIVATE KEY") && !text.contains("bpe_enroll_"), "{who} on /{path}");
            if who == "the admin" {
                assert!(text.contains("\"code\":\"forbidden\"") && text.contains("the person it is assigned to"), "the admin is told why");
            }
        }
    }
    // A script may enroll via CSR, but cannot retrieve even its own VM's key.
    let uri = format!("/v1/vms/{vm_id}/cert");
    let session = tdb.token(&eng_a1, AuthKind::Session).await;
    let mut no_csrf = common::session_post(&uri, &session).body(Body::from("{}")).unwrap();
    no_csrf.headers_mut().remove(bp_ent_core::http::CSRF_HEADER);
    let bearer = Request::post(&uri)
        .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}")).unwrap();
    for request in [bearer, no_csrf] {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let (certs, tokens): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM boat_device_certs WHERE vm_id = $1), (SELECT count(*) FROM boat_enrollment_tokens WHERE vm_id = $1)",
    )
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!((certs, tokens), (0, 0), "a refused request makes no certificate and no token");
    // A name is one line: a line break or control character in it is refused.
    for bad in ["two\nlines", "tab\there", "bell\u{7}"] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/vms")
            .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::json!({ "name": bad }).to_string()))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
    }
    // The KiCad a machine someone brings is said to carry must read as a version.
    let make = |body: serde_json::Value| {
        let app = app.clone();
        let tok = tok_admin_a.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let r = app.oneshot(req).await.unwrap();
            let status = r.status();
            let v: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 65536).await.unwrap()).unwrap_or_default();
            (status, v)
        }
    };
    for bad in ["0.0.1-nope!", "latest", "10..1", "1.2.3.4.5", "10.0.1-", "10.0.1-a-b", "1234567.0", "10.0.1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ""] {
        let (st, v) = make(serde_json::json!({ "name": format!("kicad-{}", bad.len()), "kicadVersion": bad })).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}: {v}");
    }
    for (i, good) in ["10.0.1", "9", "10.99.0-bp.13.5", "9.0.0-rc2"].iter().enumerate() {
        let (st, v) = make(serde_json::json!({ "name": format!("kicad-ok-{i}"), "kicadVersion": good })).await;
        assert_eq!((st, v["kicadVersion"].as_str()), (StatusCode::OK, Some(*good)), "{good}: {v}");
    }

    // One name, one live VM, per person (and among those assigned to nobody), whatever the case
    // and the spaces around it. Another person may use the same name; a deleted VM frees its own.
    let (st, first) = make(serde_json::json!({ "name": "Bench", "assignedUserId": eng_a1.user_id.0 })).await;
    assert_eq!(st, StatusCode::OK, "{first}");
    let (st, v) = make(serde_json::json!({ "name": "  bench ", "assignedUserId": eng_a1.user_id.0 })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("already has a Cloud Hub called Bench"), "{v}");
    assert_eq!(make(serde_json::json!({ "name": "bench", "assignedUserId": eng_a2.user_id.0 })).await.0, StatusCode::OK, "another person's");
    assert_eq!(make(serde_json::json!({ "name": "bench" })).await.0, StatusCode::OK, "assigned to nobody");
    let (st, v) = make(serde_json::json!({ "name": "BENCH" })).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(v["error"]["message"].as_str().unwrap().contains("assigned to nobody"), "{v}");
    let (st, v) = make(serde_json::json!({ "name": "mine", "assignedUserId": admin_a.user_id.0 })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = make(serde_json::json!({ "name": "Mine", "assignedUserId": admin_a.user_id.0 })).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(v["error"]["message"].as_str().unwrap().contains("you already have a Cloud Hub called mine"), "{v}");
    // Two at once: one is made.
    let (a, b) = tokio::join!(
        make(serde_json::json!({ "name": "twin", "assignedUserId": eng_a1.user_id.0 })),
        make(serde_json::json!({ "name": "Twin", "assignedUserId": eng_a1.user_id.0 }))
    );
    let mut both = [a.0, b.0];
    both.sort();
    assert_eq!(both, [StatusCode::OK, StatusCode::CONFLICT], "two requests at once for one name");
    // Deleted, its name is free again.
    let del = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/v1/vms/{}", first["id"].as_str().unwrap()))
        .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(del).await.unwrap().status(), StatusCode::OK);
    assert_eq!(make(serde_json::json!({ "name": "bench", "assignedUserId": eng_a1.user_id.0 })).await.0, StatusCode::OK, "a deleted VM's name is free");

    // A VM assigned to nobody is enrolled by whoever may manage machines, and by nobody else.
    let unassigned = {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/vms")
            .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"name":"pool-machine"}"#))
            .unwrap();
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 65536).await.unwrap()).unwrap();
        assert!(v["assignedUserId"].is_null(), "{v}");
        v["id"].as_str().unwrap().to_string()
    };
    let admin_session = tdb.token(&admin_a, AuthKind::Session).await;
    for (who, tok, want) in [("an engineer", &tok_eng_a1, StatusCode::FORBIDDEN), ("the admin", &tok_admin_a, StatusCode::OK)] {
        for path in ["enroll", "cert"] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{unassigned}/{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let expected = if path == "cert" { StatusCode::FORBIDDEN } else { want };
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), expected, "{who} on an unassigned VM's /{path}");
        }
    }

    let req = common::session_post(&format!("/v1/vms/{unassigned}/cert"), &admin_session)
        .body(Body::from("{}")).unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");

    // 4. Enrollment token -> CSR enroll -> single-use replay rejection.
    let r_enroll_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/enroll"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_enroll_tok.status(), StatusCode::OK);
    assert_eq!(r_enroll_tok.headers()[header::CACHE_CONTROL], "no-store");
    let enroll_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r_enroll_tok.into_body(), 65536).await.unwrap())
            .unwrap();
    let enroll_token = enroll_json["enrollmentToken"].as_str().unwrap().to_string();

    let vm_key = KeyPair::generate().unwrap();
    let csr_pem = CertificateParams::default()
        .serialize_request(&vm_key)
        .unwrap()
        .pem()
        .unwrap();

    let r_enroll = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/relay/boat/enroll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "enrollmentToken": enroll_token,
                        "csrPem": csr_pem,
                        "ttlSecs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_enroll.status(), StatusCode::OK);
    let enrolled: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r_enroll.into_body(), 65536).await.unwrap())
            .unwrap();
    let serial_hex = enrolled["serialHex"].as_str().unwrap().to_string();

    // Replay of the same enrollment token MUST fail.
    let r_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/relay/boat/enroll")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "enrollmentToken": enroll_token,
                        "csrPem": csr_pem,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_replay.status(), StatusCode::UNAUTHORIZED);

    // 5. Stopped VM cannot self-renew or connect (403 Forbidden).
    let mut cert_cur = std::io::Cursor::new(enrolled["certPem"].as_str().unwrap().as_bytes());
    let cert_der = rustls_pemfile::certs(&mut cert_cur).next().unwrap().unwrap();
    let verified_id = bp_ent_relay::ca::verify_client_cert_der(&cert_der, OffsetDateTime::now_utc()).unwrap();
    assert_eq!(verified_id.serial_hex, serial_hex);

    let mut req_stopped_renew = Request::builder()
        .method(Method::POST)
        .uri("/v1/relay/boat/renew")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "csrPem": csr_pem, "ttlSecs": 3600 }).to_string(),
        ))
        .unwrap();
    req_stopped_renew.extensions_mut().insert(verified_id.clone());
    let r_stopped_renew = app.clone().oneshot(req_stopped_renew).await.unwrap();
    assert_eq!(r_stopped_renew.status(), StatusCode::FORBIDDEN);

    // 6. Start -> Stop -> Start -> Stop billing integrity check:
    // Simulate first start 2 hours ago, stop now -> ~7200s, then wait/backdate second start 5m ago,
    // stop now -> ~300s (NOT 7500s!).
    let r_a1_wake = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_a1_wake.status(), StatusCode::OK);

    // Now that VM is running, mTLS CSR renewal succeeds.
    let mut req_renew = Request::builder()
        .method(Method::POST)
        .uri("/v1/relay/boat/renew")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "csrPem": csr_pem, "ttlSecs": 3600 }).to_string(),
        ))
        .unwrap();
    req_renew.extensions_mut().insert(verified_id);
    let r_renew = app.clone().oneshot(req_renew).await.unwrap();
    assert_eq!(r_renew.status(), StatusCode::OK);

    // Backdate first started_at by 2 hours using admin pool.
    sqlx::query("UPDATE boat_vms SET started_at = now() - interval '2 hours' WHERE id = $1")
        .bind(vm_id)
        .execute(tdb.admin_pool())
        .await
        .unwrap();

    let r_stop1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/stop"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_stop1.status(), StatusCode::OK);

    // Verify started_at is NULL after stop!
    let started_after_stop: Option<OffsetDateTime> = sqlx::query("SELECT started_at FROM boat_vms WHERE id = $1")
        .bind(vm_id)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap()
        .get("started_at");
    assert!(started_after_stop.is_none(), "started_at must be NULL when stopped");

    // Second wake & stop.
    let r_wake2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_wake2.status(), StatusCode::OK);

    let r_stop2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/stop"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_stop2.status(), StatusCode::OK);

    let records = sink.records.lock().await;
    assert_eq!(records.len(), 2);
    assert!(records[0].duration_seconds >= 7190);
    assert!(records[1].duration_seconds < 60, "second interval must not bill stopped time: {}", records[1].duration_seconds);

    // 7. Reject >24h cert TTL.
    let r_cert_bad = app
        .clone()
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_id}/cert"), &tdb.token(&eng_a1, AuthKind::Session).await)
                .body(Body::from(r#"{"ttlSecs": 90000}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cert_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    drop(records);
    tdb.cleanup().await;
}

#[tokio::test]
async fn bidirectional_relay_bridge_forwards_allowlisted_paths_and_blocks_ssrf() {
    use bp_ent_relay::{bridge, MtlsRelayServer};
    use tokio::net::TcpListener;

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant = tdb.tenant("bridge-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;

    let (state, _sink, ca) = test_state(&tdb);
    let app = router_with_state(state.clone());

    // Start client HTTP listener + mTLS listener.
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let app_srv = app.clone();
    let client_task = tokio::spawn(async move {
        let _ = axum::serve(client_listener, app_srv).await;
    });

    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], app.clone()).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    // Create & wake VM, issue device cert files into temp dir.
    let created_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"bridge-boat"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::OK);
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created_resp.into_body(), 65536).await.unwrap(),
    )
    .unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let wake_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wake_resp.status(), StatusCode::OK);

    let cert_resp = app
        .clone()
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_id}/cert"), &tdb.token(&admin, AuthKind::Session).await)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cert_resp.into_body(), 65536).await.unwrap(),
    )
    .unwrap();

    let tmp_dir = std::env::temp_dir().join(format!("bp-bridge-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let crt_path = tmp_dir.join("device.crt");
    let key_path = tmp_dir.join("device.key");
    let tok_path = tmp_dir.join("user.token");
    std::fs::write(&ca_path, cert_json["caCertPem"].as_str().unwrap()).unwrap();
    std::fs::write(&crt_path, cert_json["certPem"].as_str().unwrap()).unwrap();
    std::fs::write(&key_path, cert_json["keyPem"].as_str().unwrap()).unwrap();
    std::fs::write(&tok_path, &tok_admin).unwrap();

    // Two mock local hubs (Boat & Desktop).
    let boat_hub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boat_hub_addr = boat_hub_l.local_addr().unwrap();
    let boat_hub_app = axum::Router::new()
        .route(
            "/hello",
            axum::routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
        )
        .route(
            "/far/rpc",
            axum::routing::post(|headers: axum::http::HeaderMap, body: String| async move {
                let peer = headers
                    .get("x-backplane-peer")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let had_auth = headers.contains_key(axum::http::header::AUTHORIZATION);
                axum::Json(serde_json::json!({ "from": "boat", "peer": peer, "hadAuth": had_auth, "echo": body }))
            }),
        );
    let boat_hub_task = tokio::spawn(async move {
        let _ = axum::serve(boat_hub_l, boat_hub_app).await;
    });

    let desk_hub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_hub_addr = desk_hub_l.local_addr().unwrap();
    let desk_hub_app = axum::Router::new().route(
        "/far/rpc",
        axum::routing::post(|body: String| async move {
            axum::Json(serde_json::json!({ "from": "desktop", "echo": body }))
        }),
    );
    let desk_hub_task = tokio::spawn(async move {
        let _ = axum::serve(desk_hub_l, desk_hub_app).await;
    });

    // Reserve peer listener ports by picking free ports via TcpListener then dropping, or spawning bridge directly.
    let boat_peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boat_peer_addr = boat_peer_l.local_addr().unwrap();
    drop(boat_peer_l);
    let desk_peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_peer_addr = desk_peer_l.local_addr().unwrap();
    drop(desk_peer_l);

    let boat_agent_task = tokio::spawn({
        let ca_path = ca_path.clone();
        let crt_path = crt_path.clone();
        let key_path = key_path.clone();
        async move {
            let _ = bridge::run_boat_agent(
                format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port()),
                ca_path,
                crt_path,
                key_path,
                format!("http://{boat_hub_addr}"),
                boat_peer_addr,
                None,
            )
            .await;
        }
    });

    let desk_bridge_task = tokio::spawn(async move {
        let _ = bridge::run_desktop_bridge(
            format!("http://127.0.0.1:{}", client_addr.port()),
            vm_id,
            tok_path,
            None,
            format!("http://{desk_hub_addr}"),
            desk_peer_addr,
        )
        .await;
    });

    let http = reqwest::Client::new();
    // Wait until end-to-end Desktop -> Boat works.
    let mut reached_boat = false;
    for _ in 0..40 {
        if let Ok(r) = http
            .post(format!("http://{desk_peer_addr}/far/rpc"))
            .header("x-backplane-peer", "p_desk")
            .header("authorization", "Bearer must-not-forward")
            .body(r#"{"m":"ping"}"#)
            .send()
            .await
        {
            if r.status() == 200 {
                let v: serde_json::Value = r.json().await.unwrap();
                assert_eq!(v["from"], "boat");
                assert_eq!(v["peer"], "p_desk");
                assert_eq!(v["hadAuth"], false, "Authorization header must be stripped");
                reached_boat = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(reached_boat, "desktop-bridge did not reach boat local hub");

    // GET /hello works over relay (used by hub peer discovery).
    let r_hello = http
        .get(format!("http://{desk_peer_addr}/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_hello.status(), 200);

    // Reverse direction: Boat -> Desktop works.
    let r_desk = http
        .post(format!("http://{boat_peer_addr}/far/rpc"))
        .body(r#"{"m":"launch"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_desk.status(), 200);
    let v_desk: serde_json::Value = r_desk.json().await.unwrap();
    assert_eq!(v_desk["from"], "desktop");

    // Non-allowlisted paths and query strings MUST be rejected with 403 Forbidden.
    let r_ssrf = http
        .get(format!("http://{desk_peer_addr}/v1/admin/users"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ssrf.status(), 403);
    let r_qs = http
        .post(format!("http://{desk_peer_addr}/far/rpc?extra=1"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r_qs.status(), 403);

    boat_agent_task.abort();
    desk_bridge_task.abort();
    boat_hub_task.abort();
    desk_hub_task.abort();
    mtls_task.abort();
    client_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    tdb.cleanup().await;
}

#[tokio::test]
async fn relay_enforces_per_user_isolation_surface_separation_and_far_ws_bridging() {
    use bp_ent_relay::{
        bridge, client_router_with_state, mtls_router_with_state, MtlsRelayServer,
    };
    use futures::{SinkExt, StreamExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    async fn connect_plain_ws(
        addr: std::net::SocketAddr,
        req: tokio_tungstenite::tungstenite::handshake::client::Request,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<TcpStream>,
        Box<tokio_tungstenite::tungstenite::Error>,
    > {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (ws, _) = tokio_tungstenite::client_async(req, tcp)
            .await
            .map_err(Box::new)?;
        Ok(ws)
    }

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant_a = tdb.tenant("iso-org-a").await;
    let tenant_b = tdb.tenant("iso-org-b").await;

    let admin_a = tdb.user(tenant_a, Role::OrgAdmin).await;
    let eng_a1 = tdb.user(tenant_a, Role::Engineer).await;
    let eng_a2 = tdb.user(tenant_a, Role::Engineer).await;
    let admin_b = tdb.user(tenant_b, Role::OrgAdmin).await;

    let tok_admin_a = tdb.token(&admin_a, AuthKind::UserToken).await;
    let tok_eng_a1 = tdb.token(&eng_a1, AuthKind::UserToken).await;
    let tok_eng_a2 = tdb.token(&eng_a2, AuthKind::UserToken).await;
    let tok_admin_b = tdb.token(&admin_b, AuthKind::UserToken).await;
    let tok_device_a1 = tdb.token(&eng_a1, AuthKind::DeviceToken).await;

    let (state, _sink, ca) = test_state(&tdb);
    let client_app = client_router_with_state(state.clone());
    let mtls_app = mtls_router_with_state(state.clone());

    // 1. Verify route surface separation: client router has no mTLS connect, mTLS router has no /v1/vms.
    let r_no_mtls_on_client = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/relay/boat/connect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_no_mtls_on_client.status(), StatusCode::NOT_FOUND);

    let r_no_vms_on_mtls = mtls_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_no_vms_on_mtls.status(), StatusCode::NOT_FOUND);

    // 2. Create & wake VM assigned strictly to eng_a1.
    let created_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "eng1-boat",
                        "assignedUserId": eng_a1.user_id.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::OK);
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let cert_resp = client_app
        .clone()
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_id}/cert"), &tdb.token(&eng_a1, AuthKind::Session).await)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cert_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();

    let wake_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wake_resp.status(), StatusCode::OK);

    // 3. Start listeners so real WebSocket upgrades can be tested.
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_srv = client_app.clone();
    let client_task = tokio::spawn(async move {
        let _ = axum::serve(client_listener, client_srv).await;
    });

    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_app.clone()).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    // Cross-tenant admin, same-tenant other engineer, same-tenant OrgAdmin, and DeviceToken MUST all be rejected!
    for (label, tok, expected) in [
        ("tenant_b_admin", tok_admin_b.as_str(), StatusCode::NOT_FOUND),
        ("same_tenant_eng_a2", tok_eng_a2.as_str(), StatusCode::NOT_FOUND),
        ("same_tenant_admin_a", tok_admin_a.as_str(), StatusCode::NOT_FOUND),
        ("device_token", tok_device_a1.as_str(), StatusCode::FORBIDDEN),
    ] {
        let mut req = format!("ws://127.0.0.1:{}/v1/relay/desktop/connect/{vm_id}", client_addr.port())
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
        );
        let err = connect_plain_ws(client_addr, req).await.unwrap_err();
        match *err {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), expected, "{label} got {}", resp.status());
            }
            other => panic!("{label} unexpected error: {other:?}"),
        }
    }

    // 4. Assigned owner connects desktop-bridge and Boat connects via mTLS; test /far/ws binary bridging.
    let tmp_dir = std::env::temp_dir().join(format!("bp-iso-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_path = tmp_dir.join("ca.pem");
    let crt_path = tmp_dir.join("device.crt");
    let key_path = tmp_dir.join("device.key");
    let tok_path = tmp_dir.join("eng1.token");
    std::fs::write(&ca_path, cert_json["caCertPem"].as_str().unwrap()).unwrap();
    std::fs::write(&crt_path, cert_json["certPem"].as_str().unwrap()).unwrap();
    std::fs::write(&key_path, cert_json["keyPem"].as_str().unwrap()).unwrap();
    std::fs::write(&tok_path, &tok_eng_a1).unwrap();

    // Mock desktop hub supporting /far/ws upgrade and checking stripped Authorization + preserved HMAC headers.
    let desk_hub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_hub_addr = desk_hub_l.local_addr().unwrap();
    let desk_hub_app = axum::Router::new()
        .route(
            "/far/rpc",
            axum::routing::post(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
        )
        .route(
            "/far/ws",
            axum::routing::get(
                |headers: axum::http::HeaderMap, ws: axum::extract::ws::WebSocketUpgrade| async move {
                    let peer = headers
                        .get("x-backplane-peer")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let ts = headers
                        .get("x-backplane-timestamp")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let sig = headers
                        .get("x-backplane-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let had_auth = headers.contains_key(header::AUTHORIZATION);
                    ws.on_upgrade(move |mut sock| async move {
                        let meta = serde_json::json!({
                            "peer": peer,
                            "ts": ts,
                            "sig": sig,
                            "hadAuth": had_auth,
                        })
                        .to_string();
                        let _ = sock
                            .send(axum::extract::ws::Message::Binary(meta.into_bytes().into()))
                            .await;
                        while let Some(Ok(msg)) = sock.next().await {
                            match msg {
                                axum::extract::ws::Message::Binary(b) => {
                                    if sock
                                        .send(axum::extract::ws::Message::Binary(b))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                axum::extract::ws::Message::Close(_) => break,
                                _ => {}
                            }
                        }
                    })
                },
            ),
        );
    let desk_hub_task = tokio::spawn(async move {
        let _ = axum::serve(desk_hub_l, desk_hub_app).await;
    });

    let boat_hub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boat_hub_addr = boat_hub_l.local_addr().unwrap();
    let boat_hub_app = axum::Router::new().route(
        "/hello",
        axum::routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
    );
    let boat_hub_task = tokio::spawn(async move {
        let _ = axum::serve(boat_hub_l, boat_hub_app).await;
    });

    let boat_peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boat_peer_addr = boat_peer_l.local_addr().unwrap();
    drop(boat_peer_l);
    let desk_peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desk_peer_addr = desk_peer_l.local_addr().unwrap();
    drop(desk_peer_l);

    let boat_agent_task = tokio::spawn(async move {
        let _ = bridge::run_boat_agent(
            format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port()),
            ca_path,
            crt_path,
            key_path,
            format!("http://{boat_hub_addr}"),
            boat_peer_addr,
            None,
        )
        .await;
    });

    let desk_bridge_task = tokio::spawn(async move {
        let _ = bridge::run_desktop_bridge(
            format!("http://127.0.0.1:{}", client_addr.port()),
            vm_id,
            tok_path,
            None,
            format!("http://{desk_hub_addr}"),
            desk_peer_addr,
        )
        .await;
    });

    let http = reqwest::Client::new();
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(r) = http
            .post(format!("http://{boat_peer_addr}/far/rpc"))
            .body("{}")
            .send()
            .await
        {
            if r.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ready, "eng_a1 desktop-bridge did not connect to boat");

    // End-to-end /far/ws upgrade from Boat -> Relay -> Desktop hub!
    let mut ws_req = format!("ws://{boat_peer_addr}/far/ws")
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("X-Backplane-Peer", "p_boat".parse().unwrap());
    ws_req
        .headers_mut()
        .insert("X-Backplane-Timestamp", "1700000000".parse().unwrap());
    ws_req
        .headers_mut()
        .insert("X-Backplane-Signature", "sha256=deadbeef".parse().unwrap());
    ws_req.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer must-not-cross-tunnel".parse().unwrap(),
    );

    let mut ws_stream = connect_plain_ws(boat_peer_addr, ws_req).await.unwrap();
    let first = ws_stream.next().await.unwrap().unwrap();
    let meta: serde_json::Value = match first {
        Message::Binary(b) => serde_json::from_slice(&b).unwrap(),
        other => panic!("expected binary metadata frame, got {other:?}"),
    };
    assert_eq!(meta["peer"], "p_boat");
    assert_eq!(meta["ts"], "1700000000");
    assert_eq!(meta["sig"], "sha256=deadbeef");
    assert_eq!(meta["hadAuth"], false);

    // Binary echo round-trip over /far/ws.
    let sample = vec![0x01, 0x02, 0x03, 0xfe, 0xff];
    ws_stream
        .send(Message::Binary(sample.clone().into()))
        .await
        .unwrap();
    let echoed = ws_stream.next().await.unwrap().unwrap();
    assert_eq!(echoed, Message::Binary(sample.into()));
    let _ = ws_stream.close(None).await;

    // Non-/far/ws upgrade must be rejected 403.
    let bad_ws_req = format!("ws://{boat_peer_addr}/v1/admin")
        .into_client_request()
        .unwrap();
    let bad_err = connect_plain_ws(boat_peer_addr, bad_ws_req)
        .await
        .unwrap_err();
    match *bad_err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => assert_eq!(resp.status(), 403),
        other => panic!("expected HTTP 403, got {other:?}"),
    }

    // Stop VM -> force disconnects desktop & boat sessions, closes boat_relay_sessions row, writes audit entries.
    let stop_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/stop"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng_a1}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stop_resp.status(), StatusCode::OK);

    let mut open_sessions = 1i64;
    for _ in 0..30 {
        open_sessions = sqlx::query_scalar(
            "SELECT count(*) FROM boat_relay_sessions WHERE vm_id = $1 AND disconnected_at IS NULL",
        )
        .bind(vm_id)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap();
        if open_sessions == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(open_sessions, 0, "relay sessions must close cleanly without orphans");

    let audit_actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE tenant_id = $1 AND target = $2 ORDER BY seq ASC",
    )
    .bind(tenant_a.0)
    .bind(format!("vm:{vm_id}"))
    .fetch_all(tdb.admin_pool())
    .await
    .unwrap();
    assert!(audit_actions.iter().any(|a| a == "boat_vm.relay_connected"));
    assert!(audit_actions.iter().any(|a| a == "boat_vm.relay_disconnected"));

    boat_agent_task.abort();
    desk_bridge_task.abort();
    boat_hub_task.abort();
    desk_hub_task.abort();
    mtls_task.abort();
    client_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    tdb.cleanup().await;
}

#[tokio::test]
async fn solidcraft_ipc_channel_round_trips_through_relay() {
    use bp_ent_relay::{
        client_router_with_state, mtls_router_with_state, MtlsRelayServer, RelayChannel, RelayFrame,
    };
    use futures::{SinkExt, StreamExt};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant = tdb.tenant("sc-relay-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let eng = tdb.user(tenant, Role::Engineer).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_eng = tdb.token(&eng, AuthKind::UserToken).await;

    let (state, _sink, ca) = test_state(&tdb);
    let client_app = client_router_with_state(state.clone());
    let mtls_app = mtls_router_with_state(state);

    let created_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "sc-boat",
                        "assignedUserId": eng.user_id.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::OK);
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let cert_resp = client_app
        .clone()
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_id}/cert"), &tdb.token(&eng, AuthKind::Session).await)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cert_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();

    let wake_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wake_resp.status(), StatusCode::OK);

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let _ = axum::serve(client_listener, client_app).await;
    });

    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_app).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    // Connect Boat WS over mTLS.
    let mut ca_reader = std::io::BufReader::new(cert_json["caCertPem"].as_str().unwrap().as_bytes());
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_reader) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut crt_reader = std::io::BufReader::new(cert_json["certPem"].as_str().unwrap().as_bytes());
    let cert_chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut crt_reader).map(|c| c.unwrap()).collect();
    let mut key_reader = std::io::BufReader::new(cert_json["keyPem"].as_str().unwrap().as_bytes());
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .unwrap()
        .expect("boat private key");
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, priv_key)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp_boat = TcpStream::connect(mtls_addr).await.unwrap();
    let tls_boat = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_boat)
        .await
        .unwrap();
    let boat_req = format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port())
        .into_client_request()
        .unwrap();
    let (mut boat_ws, _) = tokio_tungstenite::client_async(boat_req, tls_boat)
        .await
        .unwrap();

    // Connect Desktop WS with eng's Bearer token.
    let mut desk_req = format!("ws://127.0.0.1:{}/v1/relay/desktop/connect/{vm_id}", client_addr.port())
        .into_client_request()
        .unwrap();
    desk_req.headers_mut().insert(
        header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&format!("Bearer {tok_eng}")).unwrap(),
    );
    let tcp_desk = TcpStream::connect(client_addr).await.unwrap();
    let (mut desk_ws, _) = tokio_tungstenite::client_async(desk_req, tcp_desk)
        .await
        .unwrap();

    // 1. JSON SolidcraftIpc frame: Desktop -> Relay -> Boat.
    let req_frame = RelayFrame::new(
        RelayChannel::SolidcraftIpc,
        br#"{"jsonrpc":"2.0","id":1,"method":"solidcraft.execute","params":{"part":"housing.sc"}}"#.to_vec(),
    )
    .unwrap();
    desk_ws
        .send(Message::Text(req_frame.encode_json().unwrap().into()))
        .await
        .unwrap();

    let boat_got = loop {
        match boat_ws.next().await.unwrap().unwrap() {
            Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
            Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected ws msg on boat: {other:?}"),
        }
    };
    assert_eq!(boat_got, req_frame);

    // 2. Binary SolidcraftIpc frame: Boat -> Relay -> Desktop.
    let rep_frame = RelayFrame::new(
        RelayChannel::SolidcraftIpc,
        br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"bodies":1}}"#.to_vec(),
    )
    .unwrap();
    boat_ws
        .send(Message::Binary(rep_frame.encode_bin().unwrap().into()))
        .await
        .unwrap();

    let desk_got = loop {
        match desk_ws.next().await.unwrap().unwrap() {
            Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
            Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected ws msg on desktop: {other:?}"),
        }
    };
    assert_eq!(desk_got, rep_frame);

    // 3. Multiple concurrent desktop sessions per VM (up to MAX_CLIENTS_PER_VM).
    //    A second connect by someone allowed on the VM attaches alongside the live first session
    //    without evicting it; outbound traffic from the newcomer reaches the VM, and VM replies
    //    fan out to both live desktop sessions.
    use std::time::Duration;
    let connect_desktop = || async {
        let mut req = format!("ws://127.0.0.1:{}/v1/relay/desktop/connect/{vm_id}", client_addr.port())
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {tok_eng}")).unwrap(),
        );
        let tcp = TcpStream::connect(client_addr).await.unwrap();
        tokio_tungstenite::client_async(req, tcp).await.map(|(ws, _)| ws)
    };

    let mut newcomer = connect_desktop()
        .await
        .expect("a second concurrent desktop session attaches alongside a live session");

    // The newcomer carries traffic to the VM...
    let via_new = RelayFrame::new(RelayChannel::BackplaneChat, b"from second desktop".to_vec()).unwrap();
    newcomer
        .send(Message::Binary(via_new.encode_bin().unwrap().into()))
        .await
        .unwrap();
    let boat_got_new = loop {
        match tokio::time::timeout(Duration::from_secs(10), boat_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
            Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected ws msg on boat: {other:?}"),
        }
    };
    assert_eq!(boat_got_new, via_new);

    // ...and a VM frame fans out to both concurrent desktop sessions.
    let fanout = RelayFrame::new(RelayChannel::BackplaneChat, b"fanout to both desktops".to_vec()).unwrap();
    boat_ws
        .send(Message::Binary(fanout.encode_bin().unwrap().into()))
        .await
        .unwrap();
    for (label, ws) in [("first", &mut desk_ws), ("second", &mut newcomer)] {
        let got = loop {
            match tokio::time::timeout(Duration::from_secs(10), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
            {
                Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
                Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
                Message::Ping(_) | Message::Pong(_) => continue,
                other => panic!("unexpected ws msg on {label} desktop: {other:?}"),
            }
        };
        assert_eq!(got, fanout, "{label} desktop should receive VM fan-out frame");
    }

    let _ = desk_ws.close(None).await;
    let _ = newcomer.close(None).await;
    let _ = boat_ws.close(None).await;
    mtls_task.abort();
    client_task.abort();
    tdb.cleanup().await;
}
#[tokio::test]
async fn health_ping_does_not_prevent_idle_reaper_while_workload_traffic_updates_activity() {
    use bp_ent_relay::{
        client_router_with_state, mtls_router_with_state, reap_idle_vms, MtlsRelayServer,
        RelayChannel, RelayFrame,
    };
    use futures::{SinkExt, StreamExt};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant = tdb.tenant("reap-relay-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let eng = tdb.user(tenant, Role::Engineer).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_eng = tdb.token(&eng, AuthKind::UserToken).await;

    let (state, _sink, ca) = test_state(&tdb);
    let client_app = client_router_with_state(state.clone());
    let mtls_app = mtls_router_with_state(state.clone());

    let created_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "reap-boat",
                        "assignedUserId": eng.user_id.0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::OK);
    let created: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(created_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let cert_resp = client_app
        .clone()
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_id}/cert"), &tdb.token(&eng, AuthKind::Session).await)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cert_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();

    let wake_resp = client_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/vms/{vm_id}/wake"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_eng}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wake_resp.status(), StatusCode::OK);

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let client_task = tokio::spawn(async move {
        let _ = axum::serve(client_listener, client_app).await;
    });

    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_app).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    let mut ca_reader = std::io::BufReader::new(cert_json["caCertPem"].as_str().unwrap().as_bytes());
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_reader) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut crt_reader = std::io::BufReader::new(cert_json["certPem"].as_str().unwrap().as_bytes());
    let cert_chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut crt_reader).map(|c| c.unwrap()).collect();
    let mut key_reader = std::io::BufReader::new(cert_json["keyPem"].as_str().unwrap().as_bytes());
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .unwrap()
        .expect("boat private key");
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, priv_key)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp_boat = TcpStream::connect(mtls_addr).await.unwrap();
    let tls_boat = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_boat)
        .await
        .unwrap();
    let boat_req = format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port())
        .into_client_request()
        .unwrap();
    let (mut boat_ws, _) = tokio_tungstenite::client_async(boat_req, tls_boat)
        .await
        .unwrap();

    let mut desk_req = format!("ws://127.0.0.1:{}/v1/relay/desktop/connect/{vm_id}", client_addr.port())
        .into_client_request()
        .unwrap();
    desk_req.headers_mut().insert(
        header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&format!("Bearer {tok_eng}")).unwrap(),
    );
    let tcp_desk = TcpStream::connect(client_addr).await.unwrap();
    let (mut desk_ws, _) = tokio_tungstenite::client_async(desk_req, tcp_desk)
        .await
        .unwrap();

    // 1. Backdate activity by 30m and send HealthPing: must NOT bump `last_active_at`.
    sqlx::query(
        "UPDATE boat_vms SET last_active_at = now() - interval '30 minutes' WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .execute(tdb.admin_pool())
    .await
    .unwrap();

    let ping_frame = RelayFrame::new(RelayChannel::HealthPing, b"ping".to_vec()).unwrap();
    boat_ws
        .send(Message::Binary(ping_frame.encode_bin().unwrap().into()))
        .await
        .unwrap();
    let _ = loop {
        match desk_ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
            Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected msg on desktop: {other:?}"),
        }
    };
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let last_active_after_ping: OffsetDateTime = sqlx::query_scalar(
        "SELECT last_active_at FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert!(
        OffsetDateTime::now_utc() - last_active_after_ping > time::Duration::minutes(20),
        "HealthPing improperly refreshed last_active_at: {last_active_after_ping}"
    );

    // 2. Send real workload frame (`SolidcraftIpc`): MUST refresh `last_active_at` so VM is NOT reaped.
    let work_frame = RelayFrame::new(RelayChannel::SolidcraftIpc, br#"{"ping":1}"#.to_vec()).unwrap();
    desk_ws
        .send(Message::Binary(work_frame.encode_bin().unwrap().into()))
        .await
        .unwrap();
    let _ = loop {
        match boat_ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => break RelayFrame::decode_bin(&b).unwrap(),
            Message::Text(t) => break RelayFrame::decode_json(&t).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected msg on boat: {other:?}"),
        }
    };
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let last_active_after_work: OffsetDateTime = sqlx::query_scalar(
        "SELECT last_active_at FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert!(
        OffsetDateTime::now_utc() - last_active_after_work < time::Duration::seconds(30),
        "workload frame did not refresh last_active_at: {last_active_after_work}"
    );
    let reaped_active = reap_idle_vms(
        &state.ctx.db,
        &state.provisioner,
        &state.meter_sink,
        std::time::Duration::from_secs(900),
    )
    .await
    .unwrap();
    assert_eq!(reaped_active, 0);

    // 3. Backdate activity again and send HealthPing -> reaper must still stop the idle VM.
    sqlx::query(
        "UPDATE boat_vms SET last_active_at = now() - interval '30 minutes' WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    boat_ws
        .send(Message::Binary(ping_frame.encode_bin().unwrap().into()))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let reaped_idle = reap_idle_vms(
        &state.ctx.db,
        &state.provisioner,
        &state.meter_sink,
        std::time::Duration::from_secs(900),
    )
    .await
    .unwrap();
    assert_eq!(reaped_idle, 1);
    let final_state: String = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(final_state, "stopped");

    let _ = desk_ws.close(None).await;
    let _ = boat_ws.close(None).await;
    mtls_task.abort();
    client_task.abort();
    tdb.cleanup().await;
}

#[tokio::test]
async fn idle_reaper_isolates_tenant_failures_and_disconnects_reaped_mtls_tunnel() {
    use bp_ent_core::TenantId;
    use bp_ent_relay::{
        client_router_with_state, mtls_router_with_state, reap_idle_vms_with_registry,
        MtlsRelayServer, VmProvisioner,
    };
    use futures::SinkExt;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

    struct FailOneTenantProvisioner {
        fail_tenant: TenantId,
    }

    #[async_trait::async_trait]
    impl VmProvisioner for FailOneTenantProvisioner {
        async fn start_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> bp_ent_core::Result<()> {
            Ok(())
        }

        async fn stop_vm(&self, tenant_id: TenantId, _vm_id: Uuid) -> bp_ent_core::Result<()> {
            if tenant_id == self.fail_tenant {
                return Err(bp_ent_core::Error::internal(anyhow::anyhow!(
                    "simulated provider error for tenant"
                )));
            }
            Ok(())
        }

        async fn terminate_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> bp_ent_core::Result<()> {
            Ok(())
        }
    }

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant_fail = tdb.tenant("reap-fail-org").await;
    let admin_fail = tdb.user(tenant_fail, Role::OrgAdmin).await;
    let eng_fail = tdb.user(tenant_fail, Role::Engineer).await;
    let tok_admin_fail = tdb.token(&admin_fail, AuthKind::UserToken).await;
    let tok_eng_fail = tdb.token(&eng_fail, AuthKind::UserToken).await;

    let tenant_ok = tdb.tenant("reap-ok-org").await;
    let admin_ok = tdb.user(tenant_ok, Role::OrgAdmin).await;
    let eng_ok = tdb.user(tenant_ok, Role::Engineer).await;
    let tok_admin_ok = tdb.token(&admin_ok, AuthKind::UserToken).await;
    let tok_eng_ok = tdb.token(&eng_ok, AuthKind::UserToken).await;

    let (state, _sink, ca) = test_state(&tdb);
    let client_app = client_router_with_state(state.clone());
    let mtls_app = mtls_router_with_state(state.clone());

    let create_and_wake = |name: &str, eng_id: Uuid, tok_adm: String, tok_e: String| {
        let app = client_app.clone();
        let name = name.to_string();
        async move {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/vms")
                        .header(header::AUTHORIZATION, format!("Bearer {tok_adm}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({ "name": name, "assignedUserId": eng_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            let vm_id = Uuid::parse_str(json["id"].as_str().unwrap()).unwrap();

            let wake = app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/v1/vms/{vm_id}/wake"))
                        .header(header::AUTHORIZATION, format!("Bearer {tok_e}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(wake.status(), StatusCode::OK);
            vm_id
        }
    };

    let vm_fail = create_and_wake("fail-boat", eng_fail.user_id.0, tok_admin_fail, tok_eng_fail).await;
    let vm_ok = create_and_wake("ok-boat", eng_ok.user_id.0, tok_admin_ok.clone(), tok_eng_ok.clone()).await;

    let cert_resp = client_app
        .oneshot(
            common::session_post(&format!("/v1/vms/{vm_ok}/cert"), &tdb.token(&eng_ok, AuthKind::Session).await)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cert_resp.into_body(), 65536).await.unwrap(),
    )
    .unwrap();

    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_app).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    let mut ca_reader = std::io::BufReader::new(cert_json["caCertPem"].as_str().unwrap().as_bytes());
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_reader) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut crt_reader = std::io::BufReader::new(cert_json["certPem"].as_str().unwrap().as_bytes());
    let cert_chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut crt_reader).map(|c| c.unwrap()).collect();
    let mut key_reader = std::io::BufReader::new(cert_json["keyPem"].as_str().unwrap().as_bytes());
    let priv_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .unwrap()
        .expect("boat private key");
    let cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, priv_key)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp_boat = TcpStream::connect(mtls_addr).await.unwrap();
    let tls_boat = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_boat)
        .await
        .unwrap();
    let boat_req = format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port())
        .into_client_request()
        .unwrap();
    let (mut boat_ws, _) = tokio_tungstenite::client_async(boat_req, tls_boat)
        .await
        .unwrap();

    assert!(state.registry.is_connected(tenant_ok, vm_ok).await);

    for (t, v) in [(tenant_fail, vm_fail), (tenant_ok, vm_ok)] {
        sqlx::query(
            "UPDATE boat_vms SET last_active_at = now() - interval '30 minutes' WHERE tenant_id = $1 AND id = $2",
        )
        .bind(t.0)
        .bind(v)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    }

    let failing_prov: Arc<dyn VmProvisioner> = Arc::new(FailOneTenantProvisioner {
        fail_tenant: tenant_fail,
    });
    let reaped = reap_idle_vms_with_registry(
        &state.ctx.db,
        &failing_prov,
        &state.meter_sink,
        std::time::Duration::from_secs(900),
        Some(&state.registry),
    )
    .await
    .unwrap();
    assert_eq!(reaped, 1, "healthy tenant VM must reap despite sibling tenant failure");

    let fail_state: String = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_fail.0)
    .bind(vm_fail)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    let ok_state: String = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_ok.0)
    .bind(vm_ok)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(fail_state, "running");
    assert_eq!(ok_state, "stopped");
    assert!(
        !state.registry.is_connected(tenant_ok, vm_ok).await,
        "reaped VM must be disconnected from TunnelRegistry immediately"
    );

    let _ = boat_ws.send(Message::Ping(vec![].into())).await;
    let _ = boat_ws.close(None).await;
    mtls_task.abort();
    tdb.cleanup().await;
}

#[tokio::test]
async fn desktop_ws_connect_with_wake_zero_refuses_stopped_vm_and_reconnects_after_wake() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let (state, _sink, _ca) = test_state(&tdb);
    let tenant = tdb.tenant("wake-zero").await;
    let owner = tdb.user(tenant, Role::Engineer).await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let tok_owner = tdb.token(&owner, AuthKind::UserToken).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;

    let app = router_with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Create a stopped Cloud Hub assigned to owner.
    let http = reqwest::Client::new();
    let created: serde_json::Value = http
        .post(format!("http://{addr}/v1/vms"))
        .bearer_auth(&tok_admin)
        .json(&serde_json::json!({ "name": "desk-wake-zero", "assignedUserId": owner.user_id.0 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let ws_status = |qs: &'static str| {
        let tok = tok_owner.clone();
        async move {
            let mut req = format!("ws://{addr}/v1/relay/desktop/connect/{vm_id}{qs}")
                .into_client_request()
                .unwrap();
            req.headers_mut()
                .insert("Authorization", format!("Bearer {tok}").parse().unwrap());
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            match tokio_tungstenite::client_async(req, tcp).await {
                Ok((mut ws, resp)) => {
                    let _ = ws.close(None).await;
                    resp.status().as_u16()
                }
                Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
                Err(e) => panic!("unexpected ws error: {e}"),
            }
        }
    };

    // 1. Reconnect (?wake=0) against a stopped VM must return 409 and keep it stopped.
    assert_eq!(ws_status("?wake=0").await, 409);
    let st: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(vm_id)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap();
    assert_eq!(st, "stopped", "?wake=0 must never wake a stopped Cloud Hub");

    // 2. Explicit Wake transitions to running; ?wake=0 now reconnects cleanly (101).
    let woke = http
        .post(format!("http://{addr}/v1/vms/{vm_id}/wake"))
        .bearer_auth(&tok_owner)
        .send()
        .await
        .unwrap();
    assert_eq!(woke.status(), 200);
    assert_eq!(ws_status("?wake=0").await, 101);

    // 3. Stop returns it to stopped; ?wake=0 again refuses (409), while default (no wake=0) still auto-wakes (101).
    let stopped = http
        .post(format!("http://{addr}/v1/vms/{vm_id}/stop"))
        .bearer_auth(&tok_owner)
        .send()
        .await
        .unwrap();
    assert_eq!(stopped.status(), 200);
    assert_eq!(ws_status("?wake=0").await, 409);
    // Older relay versions wrote this free outage for every tunnel disconnect,
    // even after a normal hub stop with no credit reservation.
    sqlx::query(
        "INSERT INTO workspace_meter_intervals
           (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id, kind, rate_microcredits_per_sec)
         VALUES ($1, $2, 1, $3, $1, 'outage', 0)",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .bind(Uuid::new_v4())
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    let action = |verb: &'static str| {
        let req = http.post(format!("http://{addr}/v1/vms/{vm_id}/{verb}")).bearer_auth(&tok_owner);
        async move { req.send().await.unwrap().status().as_u16() }
    };
    assert_eq!(action("wake").await, 200, "free disconnect history must allow restart");
    assert_eq!(action("stop").await, 200);
    assert_eq!(ws_status("").await, 101, "first connect without wake=0 still auto-wakes");

    sqlx::query("UPDATE boat_vms SET last_active_at = now() - interval '2 hours' WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(vm_id)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    let reaped = bp_ent_relay::reap_idle_vms(
        &state.ctx.db, &state.provisioner, &state.meter_sink, std::time::Duration::from_secs(3600),
    ).await.unwrap();
    assert_eq!(reaped, 1, "free outage history must not exempt a hub from idle stop");

    // Even a released reservation must keep legacy start paths closed.
    sqlx::query(
        "INSERT INTO workspace_generation_reservations
           (id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id, reserved_microcredits, status)
         VALUES ($1, $2, $3, 1, $2, $4, 1000, 'released')",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(vm_id)
    .bind(owner.user_id.0)
    .execute(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(action("wake").await, 409);
    assert_eq!(action("stop").await, 409);
    assert_eq!(ws_status("").await, 409);

    srv.abort();
    tdb.cleanup().await;
}

#[tokio::test]
async fn cloud_hub_delete_enforces_rbac_isolation_desktop_rejection_idempotency_and_metering_cleanup() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };

    let tenant_a = tdb.tenant("del-acme").await;
    let tenant_b = tdb.tenant("del-globex").await;

    let admin_a = tdb.user(tenant_a, Role::OrgAdmin).await;
    let owner_a = tdb.user(tenant_a, Role::Engineer).await;
    let other_a = tdb.user(tenant_a, Role::Engineer).await;
    let viewer_a = tdb.user(tenant_a, Role::ExternalReviewer).await;
    let admin_b = tdb.user(tenant_b, Role::OrgAdmin).await;

    let tok_admin_a = tdb.token(&admin_a, AuthKind::UserToken).await;
    let tok_owner_a = tdb.token(&owner_a, AuthKind::UserToken).await;
    let tok_owner_device = tdb.token(&owner_a, AuthKind::DeviceToken).await;
    let tok_other_a = tdb.token(&other_a, AuthKind::UserToken).await;
    let tok_viewer_a = tdb.token(&viewer_a, AuthKind::UserToken).await;
    let tok_admin_b = tdb.token(&admin_b, AuthKind::UserToken).await;

    let ca = Arc::new(BoatCa::generate_ephemeral("del-test-ca").unwrap());
    let prov = Arc::new(LocalMockProvisioner::default());
    let sink = Arc::new(InMemoryUsageMeterSink::default());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca);
    state.provisioner = prov.clone();
    state.meter_sink = sink.clone();
    state.desktop_autolink = true;
    let app = router_with_state(state.clone());

    // Helper: create a Cloud Hub as admin_a
    let create_hub = |name: &str, assigned: Option<Uuid>| {
        let app = app.clone();
        let tok = tok_admin_a.clone();
        let body = serde_json::json!({ "name": name, "assignedUserId": assigned, "region": "us-east-1" });
        async move {
            let r = app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/vms")
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let v: serde_json::Value =
                serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 65536).await.unwrap()).unwrap();
            Uuid::parse_str(v["id"].as_str().unwrap()).unwrap()
        }
    };

    let del_status = |vm_id: Uuid, tok: String| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/vms/{vm_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };

    // 1. Cross-tenant isolation (404), non-owner (403), viewer (403), device token (403).
    let hub_owned = create_hub("owner-hub", Some(owner_a.user_id.0)).await;
    assert_eq!(del_status(hub_owned, tok_admin_b.clone()).await, StatusCode::NOT_FOUND);
    assert_eq!(del_status(hub_owned, tok_other_a.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(del_status(hub_owned, tok_viewer_a.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(del_status(hub_owned, tok_owner_device.clone()).await, StatusCode::FORBIDDEN);

    // 2. Desktop hub cannot be deleted (409 when autolink is on).
    let desk_id = Uuid::new_v4();
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant_a).await.unwrap();
        sqlx::query(
            "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, region, state, kind, device_id) \
             VALUES ($1, $2, 'my-mac', $3, '', 'running', 'desktop', 'desk-test-device-0001')",
        )
        .bind(desk_id)
        .bind(tenant_a.0)
        .bind(owner_a.user_id.0)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(del_status(desk_id, tok_owner_a.clone()).await, StatusCode::CONFLICT);
    assert_eq!(del_status(desk_id, tok_admin_a.clone()).await, StatusCode::CONFLICT);

    // 3. Seed open credit-metering interval + active reservation on `hub_owned`, then delete as owner.
    {
        let mut tx = tdb.app_ctx().db.tenant_tx(tenant_a).await.unwrap();
        sqlx::query(
            "INSERT INTO workspace_credit_accounts (tenant_id, user_id, balance_microcredits, reserved_microcredits) \
             VALUES ($1, $2, 10000000, 5000000)",
        )
        .bind(tenant_a.0)
        .bind(owner_a.user_id.0)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workspace_generation_reservations \
               (id, tenant_id, vm_id, generation, sponsor_tenant_id, sponsor_user_id, reserved_microcredits, status) \
             VALUES ($1, $2, $3, 1, $2, $4, 5000000, 'active')",
        )
        .bind(Uuid::new_v4())
        .bind(tenant_a.0)
        .bind(hub_owned)
        .bind(owner_a.user_id.0)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO workspace_meter_intervals \
               (tenant_id, vm_id, generation, transition_id, sponsor_tenant_id, sponsor_user_id, \
                kind, rate_microcredits_per_sec, cursor_start_sec, cursor_end_sec) \
             VALUES ($1, $2, 1, $3, $1, $4, 'paid', 1000, 0, NULL)",
        )
        .bind(tenant_a.0)
        .bind(hub_owned)
        .bind(Uuid::new_v4())
        .bind(owner_a.user_id.0)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    assert_eq!(del_status(hub_owned, tok_owner_a.clone()).await, StatusCode::OK);

    // Verify: terminated in DB, hidden from list, provisioner called, reservation released, paid interval closed, audit emitted.
    let vm_state: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_a.0)
        .bind(hub_owned)
        .fetch_one(tdb.admin_pool())
        .await
        .unwrap();
    assert_eq!(vm_state, "terminated");

    let reserved_left: i64 = sqlx::query_scalar(
        "SELECT reserved_microcredits FROM workspace_credit_accounts WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_a.0)
    .bind(owner_a.user_id.0)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(reserved_left, 0, "active reservation must be released on delete");

    let open_intervals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_meter_intervals WHERE tenant_id = $1 AND vm_id = $2 AND cursor_end_sec IS NULL",
    )
    .bind(tenant_a.0)
    .bind(hub_owned)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(open_intervals, 0, "open paid intervals must be finalized on delete");

    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_settlement_outbox WHERE tenant_id = $1 AND vm_id = $2",
    )
    .bind(tenant_a.0)
    .bind(hub_owned)
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(outbox_count, 1, "closed paid interval must enqueue settlement outbox row");

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'cloud_hub.deleted' AND target = $2",
    )
    .bind(tenant_a.0)
    .bind(format!("vm:{hub_owned}"))
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(audit_count, 1, "cloud_hub.deleted audit event must be recorded");

    assert!(
        prov.actions.lock().await.iter().any(|(t, v, a)| *t == tenant_a && *v == hub_owned && *a == "terminate"),
        "provisioner.terminate_vm must be invoked"
    );

    // 4. Repeat DELETE on already-terminated hub is idempotent (200 OK) and does not emit duplicate audit.
    assert_eq!(del_status(hub_owned, tok_owner_a.clone()).await, StatusCode::OK);
    let audit_count_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'cloud_hub.deleted' AND target = $2",
    )
    .bind(tenant_a.0)
    .bind(format!("vm:{hub_owned}"))
    .fetch_one(tdb.admin_pool())
    .await
    .unwrap();
    assert_eq!(audit_count_after, 1);

    // 5. Org Admin can delete an unassigned / another user's stopped hub; it disappears from GET /v1/vms.
    let hub_other = create_hub("stopped-legacy", Some(other_a.user_id.0)).await;
    assert_eq!(del_status(hub_other, tok_admin_a.clone()).await, StatusCode::OK);
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/vms")
                .header(header::AUTHORIZATION, format!("Bearer {tok_admin_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(list_resp.into_body(), 65536).await.unwrap()).unwrap();
    let ids: Vec<&str> = list.as_array().unwrap().iter().filter_map(|v| v["id"].as_str()).collect();
    assert!(!ids.contains(&hub_owned.to_string().as_str()));
    assert!(!ids.contains(&hub_other.to_string().as_str()));

    tdb.cleanup().await;
}

#[tokio::test]
async fn readiness_follows_the_vm_tunnel_across_separate_http_connections() {
    use bp_ent_relay::{mtls_router_with_state, MtlsRelayServer};
    use rustls::pki_types::ServerName;
    use serde_json::{json, Value};
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};

    let Some(db) = TestDb::new([migrator()]).await else { return };
    assert!(std::env::var_os("BP_STAGING_ORIGIN").is_none());
    let tenant = db.tenant("tunnel-readiness").await;
    let sponsor = db.user(tenant, Role::Engineer).await;
    let vm = Uuid::new_v4();
    let (state, _, ca) = test_state(&db);
    let cert = ca.issue_device_cert(tenant, vm, Duration::from_secs(3600)).unwrap();
    sqlx::query("INSERT INTO boat_vms (id,tenant_id,name,state,vm_tier,s3_manifest_rev)
                 VALUES ($1,$2,'bench','stopped','cloud_workspace',41)")
        .bind(vm).bind(tenant.0).execute(db.admin_pool()).await.unwrap();
    sqlx::query("INSERT INTO boat_device_certs (tenant_id,vm_id,serial_hex,spiffe_uri,expires_at)
                 VALUES ($1,$2,$3,$4,$5)")
        .bind(tenant.0).bind(vm).bind(&cert.serial_hex).bind(&cert.spiffe_uri)
        .bind(cert.expires_at).execute(db.admin_pool()).await.unwrap();
    let ledger = bp_ent_relay::WorkspaceCreditLedger::new(state.ctx.db.clone());
    use bp_ent_relay::credit_ledger::CreditGrantKind::AdminGrant;
    use bp_ent_relay::lifecycle::{WorkspaceLifecycleController, WorkspaceMeterRuntime};
    ledger.grant_credits(tenant, sponsor.user_id.0, 2_000_000, AdminGrant, None, None, "grant-tunnel").await.unwrap();
    let wake = ledger.wake_reserve_generation(tenant, vm, 1, sponsor.user_id.0, 1_000_000).await.unwrap();
    let gate = state.readiness_gate.clone();
    let controller = WorkspaceLifecycleController::new(state.provisioner.clone(), gate.clone());
    let meter = WorkspaceMeterRuntime::new(state.ctx.db.clone(), gate.clone(), Arc::new(controller));
    meter.start_reserved_generation(tenant, vm, wake.generation, wake.s3_manifest_rev).await.unwrap();
    let server = MtlsRelayServer::with_readiness_gate(
        &ca, &["localhost"], mtls_router_with_state(state.clone()), gate.clone(),
    ).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { server.serve(listener).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(0)
        .add_root_certificate(reqwest::Certificate::from_pem(cert.ca_cert_pem.as_bytes()).unwrap())
        .identity(reqwest::Identity::from_pem(
            format!("{}\n{}", cert.cert_pem, cert.key_pem.expose()).as_bytes(),
        ).unwrap())
        .build().unwrap();
    let post = |path: &str| client.post(format!("https://localhost:{}/v1/relay/{path}", addr.port()));
    assert_eq!(post("readiness-attempt").send().await.unwrap().status(), StatusCode::FORBIDDEN);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.ca_cert_der()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            rustls_pemfile::certs(&mut cert.cert_pem.as_bytes()).collect::<Result<_, _>>().unwrap(),
            rustls_pemfile::private_key(&mut cert.key_pem.expose().as_bytes()).unwrap().unwrap(),
        ).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let connect = || async {
        let tls = connector.connect(ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap()).await.unwrap();
        tokio_tungstenite::client_async(
            format!("wss://localhost:{}/v1/relay/boat/connect", addr.port()), tls,
        ).await.unwrap().0
    };
    let mut socket = connect().await;
    let attempt = || async {
        let a = post("readiness-attempt").send().await.unwrap().error_for_status().unwrap()
            .json::<Value>().await.unwrap();
        assert_eq!(a["generation"], wake.generation);
        assert_eq!(a["expectedManifestRev"], 41);
        json!({"generation": a["generation"], "attemptNonce": a["attemptNonce"],
               "hydratedManifestRev": 41, "toolReadyOk": true, "toolName": "editor"})
    };
    let first = attempt().await;
    let submit = |body: &Value| post("readiness-receipt").json(body).send();
    assert_eq!(submit(&first).await.unwrap().status(), StatusCode::OK);
    assert!(gate.snapshot(tenant, vm).billing_active);
    gate.advance_ready_cursor(tenant, vm, 5).unwrap();

    // Register the replacement before the old socket finishes shutting down.
    let mut replacement = connect().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while gate.snapshot(tenant, vm).billing_active {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let second = attempt().await;
    assert_ne!(first["attemptNonce"], second["attemptNonce"]);
    assert_eq!(submit(&first).await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(submit(&second).await.unwrap().status(), StatusCode::OK);
    let _ = socket.close(None).await;
    assert_eq!(gate.advance_ready_cursor(tenant, vm, 2).unwrap(), 7);
    replacement.close(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while gate.snapshot(tenant, vm).billing_active {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    assert_eq!(post("readiness-attempt").send().await.unwrap().status(), StatusCode::FORBIDDEN);
    // A bounce before the next tick consumes zero seconds, even at a
    // nonzero cursor. No overlapping range or extra settlement is allowed.
    let mut bounced = connect().await;
    assert_eq!(submit(&attempt().await).await.unwrap().status(), StatusCode::OK);
    bounced.close(None).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while gate.snapshot(tenant, vm).billing_active {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    assert_eq!(post("readiness-attempt").send().await.unwrap().status(), StatusCode::FORBIDDEN);
    let intervals: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT cursor_start_sec,cursor_end_sec FROM workspace_meter_intervals
         WHERE vm_id=$1 AND kind='paid' ORDER BY cursor_start_sec",
    ).bind(vm).fetch_all(db.admin_pool()).await.unwrap();
    assert_eq!(intervals, [(0, 5), (5, 7)]);
    let settlements: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_settlement_outbox WHERE vm_id=$1",
    ).bind(vm).fetch_one(db.admin_pool()).await.unwrap();
    assert_eq!(settlements, 2);
    let sleep = meter.sleep_or_retry_drain(
        tenant, vm, wake.generation, Some(wake.reservation.id), Some(sponsor.user_id.0),
    ).await.unwrap();
    assert!(sleep.stopped);
    let stopped: bool = sqlx::query_scalar(
        "SELECT state='stopped' AND started_at IS NULL AND stopped_at IS NOT NULL
           FROM boat_vms WHERE id=$1",
    ).bind(vm).fetch_one(db.admin_pool()).await.unwrap();
    assert!(stopped);
    let account = ledger.get_credit_account(tenant, sponsor.user_id.0).await.unwrap();
    assert_eq!(account.reserved_microcredits, 0);
    assert_eq!(account.balance_microcredits, 2_000_000 - 7 * bp_ent_relay::STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC);
    let minutes: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vm_usage_records WHERE vm_id=$1")
        .bind(vm).fetch_one(db.admin_pool()).await.unwrap();
    assert_eq!(minutes, 0);
    let next = ledger.wake_reserve_generation(tenant, vm, wake.generation, sponsor.user_id.0, 1_000_000).await.unwrap();
    meter.start_reserved_generation(tenant, vm, next.generation, next.s3_manifest_rev).await.unwrap();
    let mut restarted = connect().await;
    restarted.close(None).await.unwrap();
    task.abort();
    db.cleanup().await;
}
