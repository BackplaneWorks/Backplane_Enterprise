//! Desktop hub auto-link (`BP_ENT_DESKTOP_AUTOLINK`):
//! - off: the routes are 404, desktop machines are invisible, `/v1/vms` has no `kind`
//! - on: a signed-in person links their own desktop hub with no admin and no
//!   enrollment token; the same device lands on the same machine
//! - a device id is never rebound to another person; only the owner reaches it
//! - desktop machines are never started, stopped, metered or idle-reaped
//! - the tunnel lives only while the sign-in that linked it does
//! - the real `desktop-link` client links, connects, and stops cleanly once
//!   its sign-in is revoked

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Role};
use bp_ent_relay::{
    migrator, reap_idle_vms, router_with_state, BoatCa, InMemoryUsageMeterSink, LocalMockProvisioner,
    RelayState,
};
use rcgen::{CertificateParams, KeyPair};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

fn test_state(db: &TestDb, autolink: bool) -> (RelayState, Arc<InMemoryUsageMeterSink>, Arc<BoatCa>) {
    let ca = Arc::new(BoatCa::generate_ephemeral("Test Device CA").unwrap());
    let sink = Arc::new(InMemoryUsageMeterSink::default());
    let mut state = RelayState::with_ca(db.app_ctx(), ca.clone());
    state.provisioner = Arc::new(LocalMockProvisioner::default());
    state.meter_sink = sink.clone();
    state.desktop_autolink = autolink;
    state.desktop_relay_url = None;
    (state, sink, ca)
}

fn csr() -> String {
    let key = KeyPair::generate().unwrap();
    CertificateParams::default().serialize_request(&key).unwrap().pem().unwrap()
}

async fn call(app: &axum::Router, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path).header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn link(app: &axum::Router, token: &str, device: &str, name: &str) -> (StatusCode, Value) {
    call(app, Method::POST, "/v1/machines/desktop/link", token, Some(json!({ "deviceId": device, "name": name, "csrPem": csr() }))).await
}

const DEV_A: &str = "desk-aaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
async fn off_by_default_nothing_exists_and_vm_listing_is_unchanged() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let tenant = tdb.tenant("off-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let eng = tdb.user(tenant, Role::Engineer).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_eng = tdb.token(&eng, AuthKind::UserToken).await;

    // A desktop machine linked while the flag was on...
    let (on, _, _) = test_state(&tdb, true);
    let app_on = router_with_state(on);
    let (st, linked) = link(&app_on, &tok_eng, DEV_A, "Eng desk").await;
    assert_eq!(st, StatusCode::OK, "{linked}");
    let desk_id = linked["machine"]["id"].as_str().unwrap().to_string();
    let (st, vm) = call(&app_on, Method::POST, "/v1/vms", &tok_admin, Some(json!({ "name": "cloud-1" }))).await;
    assert_eq!(st, StatusCode::OK);
    let cloud_id = vm["id"].as_str().unwrap().to_string();

    // ...does not exist for a server with the flag off.
    let (off, _, _) = test_state(&tdb, false);
    let app = router_with_state(off);
    assert_eq!(link(&app, &tok_eng, "desk-bbbbbbbbbbbbbbbbbbbbbbbb", "x").await.0, StatusCode::NOT_FOUND);
    assert_eq!(link(&app, &tok_admin, "desk-bbbbbbbbbbbbbbbbbbbbbbbb", "x").await.0, StatusCode::NOT_FOUND);
    for tok in [&tok_eng, &tok_admin] {
        assert_eq!(call(&app, Method::POST, &format!("/v1/machines/desktop/{desk_id}/unlink"), tok, None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, Method::GET, &format!("/v1/vms/{desk_id}"), tok, None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{desk_id}/wake"), tok, None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{desk_id}/stop"), tok, None).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(call(&app, Method::DELETE, &format!("/v1/vms/{desk_id}"), &tok_admin, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{desk_id}/cert/revoke"), &tok_admin, None).await.0, StatusCode::NOT_FOUND);

    let (st, list) = call(&app, Method::GET, "/v1/vms", &tok_admin, None).await;
    assert_eq!(st, StatusCode::OK);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "only the cloud VM is listed");
    assert_eq!(list[0]["id"], cloud_id.as_str());
    assert!(list[0].get("kind").is_none(), "no `kind` key while the flag is off: {}", list[0]);
    let (_, mine) = call(&app, Method::GET, "/v1/vms", &tok_eng, None).await;
    assert_eq!(mine.as_array().unwrap().len(), 0);

    // No new row came out of any of that.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE kind = 'desktop'").fetch_one(tdb.admin_pool()).await.unwrap();
    assert_eq!(n, 1);

    // With the flag on, the listing says which is which.
    let (_, list_on) = call(&app_on, Method::GET, "/v1/vms", &tok_admin, None).await;
    let kinds: Vec<&str> = list_on.as_array().unwrap().iter().map(|v| v["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"cloud") && kinds.contains(&"desktop"), "{kinds:?}");
    tdb.cleanup().await;
}

#[tokio::test]
async fn a_signed_in_person_links_their_own_desktop_hub_and_nobody_elses() {
    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let tenant = tdb.tenant("link-org").await;
    let other_tenant = tdb.tenant("rival-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let eng1 = tdb.user(tenant, Role::Engineer).await;
    let eng2 = tdb.user(tenant, Role::Engineer).await;
    let rival = tdb.user(other_tenant, Role::OrgAdmin).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok1 = tdb.token(&eng1, AuthKind::UserToken).await;
    let tok1_device = tdb.token(&eng1, AuthKind::DeviceToken).await;
    let tok2 = tdb.token(&eng2, AuthKind::UserToken).await;
    let tok_rival = tdb.token(&rival, AuthKind::UserToken).await;

    let (state, sink, _ca) = test_state(&tdb, true);
    let app = router_with_state(state.clone());
    let pool = tdb.admin_pool();

    // Refusals that create nothing.
    assert_eq!(link(&app, &tok1_device, DEV_A, "desk").await.0, StatusCode::FORBIDDEN, "a device token cannot link");
    assert_eq!(link(&app, "bpe_u_nope", DEV_A, "desk").await.0, StatusCode::UNAUTHORIZED);
    assert_ne!(link(&app, &tok1, "short", "desk").await.0, StatusCode::OK);
    assert_ne!(link(&app, &tok1, "has spaces and / slashes!", "desk").await.0, StatusCode::OK);
    assert_ne!(link(&app, &tok1, DEV_A, "  ").await.0, StatusCode::OK);
    // The caller cannot name an owner or a tenant: unknown fields are refused.
    for extra in ["assignedUserId", "tenantId", "userId"] {
        let mut body = json!({ "deviceId": DEV_A, "name": "desk", "csrPem": csr() });
        body[extra] = json!(eng2.user_id.0);
        let (st, _) = call(&app, Method::POST, "/v1/machines/desktop/link", &tok1, Some(body)).await;
        assert!(st.is_client_error(), "{extra} must be refused, got {st}");
    }
    let (st, _) = call(&app, Method::POST, "/v1/machines/desktop/link", &tok1, Some(json!({ "deviceId": DEV_A, "name": "desk", "csrPem": "not a csr" }))).await;
    assert!(st.is_client_error());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms").fetch_one(pool).await.unwrap();
    assert_eq!(n, 0, "refused links leave no row");

    // An engineer (no VmManage) links: assigned to them, running, never "started".
    let (st, first) = link(&app, &tok1, DEV_A, "Eng One desk").await;
    assert_eq!(st, StatusCode::OK, "{first}");
    let id = Uuid::parse_str(first["machine"]["id"].as_str().unwrap()).unwrap();
    assert_eq!(first["machine"]["kind"], "desktop");
    assert_eq!(first["machine"]["state"], "running");
    assert_eq!(first["machine"]["assignedUserId"], json!(eng1.user_id.0));
    assert_eq!(first["machine"]["name"], "Eng One desk");
    assert!(first["certPem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    assert!(first["caCertPem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    assert!(first.get("keyPem").is_none() && first.get("enrollmentToken").is_none(), "no key and no token ever comes back");
    let serial1 = first["serialHex"].as_str().unwrap().to_string();
    let row = sqlx::query("SELECT kind, started_at IS NULL AS never_started, assigned_user_id, device_id FROM boat_vms WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    use sqlx::Row;
    assert_eq!(row.get::<String, _>("kind"), "desktop");
    assert!(row.get::<bool, _>("never_started"));
    assert_eq!(row.get::<Option<Uuid>, _>("assigned_user_id"), Some(eng1.user_id.0));
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_enrollment_tokens").fetch_one(pool).await.unwrap();
    assert_eq!(tokens, 0, "no enrollment token is ever minted for a desktop hub");

    // The same device again: same machine, one live certificate.
    let (st, again) = link(&app, &tok1, DEV_A, "Eng One desk (renamed)").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again["machine"]["id"], first["machine"]["id"]);
    assert_eq!(again["machine"]["name"], "Eng One desk (renamed)");
    let live_certs: Vec<String> = sqlx::query_scalar("SELECT serial_hex FROM boat_device_certs WHERE vm_id = $1 AND revoked_at IS NULL")
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(live_certs, vec![again["serialHex"].as_str().unwrap().to_string()]);
    assert_ne!(live_certs[0], serial1);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE kind = 'desktop'").fetch_one(pool).await.unwrap();
    assert_eq!(rows, 1, "no duplicate machine");
    let audit: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log WHERE tenant_id = $1 AND action LIKE 'desktop_machine.%' ORDER BY seq")
        .bind(tenant.0)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(audit, vec!["desktop_machine.linked", "desktop_machine.relinked"]);

    // Another person in the same workspace cannot take that device id over.
    let (st, body) = link(&app, &tok2, DEV_A, "Eng Two").await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(link(&app, &tok_admin, DEV_A, "Admin").await.0, StatusCode::CONFLICT, "not even an admin");
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT assigned_user_id FROM boat_vms WHERE id = $1").bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(owner, Some(eng1.user_id.0));
    // Another workspace is another world: the same id there is its own machine.
    let (st, theirs) = link(&app, &tok_rival, DEV_A, "Rival desk").await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(theirs["machine"]["id"], first["machine"]["id"]);

    // Who sees it: the owner and admins; not a colleague, not another workspace.
    assert_eq!(call(&app, Method::GET, &format!("/v1/vms/{id}"), &tok1, None).await.0, StatusCode::OK);
    assert_eq!(call(&app, Method::GET, &format!("/v1/vms/{id}"), &tok_admin, None).await.0, StatusCode::OK);
    assert_eq!(call(&app, Method::GET, &format!("/v1/vms/{id}"), &tok2, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::GET, &format!("/v1/vms/{id}"), &tok_rival, None).await.0, StatusCode::NOT_FOUND);
    let (_, mine) = call(&app, Method::GET, "/v1/vms", &tok1, None).await;
    assert_eq!(mine.as_array().unwrap().len(), 1);
    assert_eq!(mine[0]["tunnelState"], "stopped", "linked but not dialled in yet");

    // It is nobody's to start, stop, enroll or hand a key to.
    for tok in [&tok1, &tok_admin] {
        assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{id}/wake"), tok, None).await.0, StatusCode::CONFLICT);
        assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{id}/stop"), tok, None).await.0, StatusCode::CONFLICT);
    }
    assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{id}/enroll"), &tok_admin, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::POST, &format!("/v1/vms/{id}/cert"), &tok_admin, Some(json!({}))).await.0, StatusCode::NOT_FOUND);
    let state_now: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE id = $1").bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(state_now, "running");

    // Never idle-reaped, never metered.
    sqlx::query("UPDATE boat_vms SET last_active_at = now() - interval '3 days' WHERE id = $1").bind(id).execute(pool).await.unwrap();
    let reaped = reap_idle_vms(&state.ctx.db, &state.provisioner, &state.meter_sink, Duration::from_secs(60)).await.unwrap();
    assert_eq!(reaped, 0);
    let state_now: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE id = $1").bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(state_now, "running");
    assert!(sink.records.lock().await.is_empty(), "a desktop hub is never billed as compute");
    let usage: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vm_usage_records").fetch_one(pool).await.unwrap();
    assert_eq!(usage, 0);

    // The certificate renews over mTLS only while the sign-in that linked it lives.
    let renew = |serial_cert_pem: String| {
        let mut cur = std::io::Cursor::new(serial_cert_pem.into_bytes());
        let der = rustls_pemfile::certs(&mut cur).next().unwrap().unwrap();
        let ident = bp_ent_relay::ca::verify_client_cert_der(&der, OffsetDateTime::now_utc()).unwrap();
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/v1/relay/boat/renew")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "csrPem": csr() }).to_string()))
            .unwrap();
        req.extensions_mut().insert(ident);
        req
    };
    let cert_now = again["certPem"].as_str().unwrap().to_string();
    assert_eq!(app.clone().oneshot(renew(cert_now.clone())).await.unwrap().status(), StatusCode::OK);
    sqlx::query("UPDATE auth_tokens SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2 AND kind = 'u'")
        .bind(tenant.0)
        .bind(eng1.user_id.0)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(app.clone().oneshot(renew(cert_now.clone())).await.unwrap().status(), StatusCode::FORBIDDEN, "signed out: no renewal");
    assert_eq!(link(&app, &tok1, DEV_A, "desk").await.0, StatusCode::UNAUTHORIZED, "signed out: no re-link");

    // Signing in again links the same machine again, and it renews again.
    let tok1b = tdb.token(&eng1, AuthKind::UserToken).await;
    let (st, back) = link(&app, &tok1b, DEV_A, "Eng One desk").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(back["machine"]["id"], first["machine"]["id"]);
    assert_eq!(app.clone().oneshot(renew(back["certPem"].as_str().unwrap().to_string())).await.unwrap().status(), StatusCode::OK);
    assert_eq!(app.clone().oneshot(renew(cert_now)).await.unwrap().status(), StatusCode::UNAUTHORIZED, "the replaced certificate is dead");

    // At most five desktop hubs per person.
    for i in 0..4 {
        assert_eq!(link(&app, &tok1b, &format!("desk-extra-{i}-xxxxxxxxxxxxxx"), "more").await.0, StatusCode::OK);
    }
    assert_eq!(link(&app, &tok1b, "desk-one-too-many-xxxxxxxx", "more").await.0, StatusCode::CONFLICT);
    assert_eq!(link(&app, &tok2, "desk-eng-two-own-xxxxxxxxx", "Eng Two").await.0, StatusCode::OK, "the cap is per person");

    // Unlink: not a colleague, not another workspace; the owner, twice over.
    let unlink = format!("/v1/machines/desktop/{id}/unlink");
    assert_eq!(call(&app, Method::POST, &unlink, &tok2, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::POST, &unlink, &tok_rival, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::POST, &unlink, &tok1_device, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::POST, &unlink, &tok1b, None).await.0, StatusCode::OK);
    assert_eq!(call(&app, Method::POST, &unlink, &tok1b, None).await.0, StatusCode::OK, "repeating is harmless");
    let state_now: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE id = $1").bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(state_now, "terminated");
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_device_certs WHERE vm_id = $1 AND revoked_at IS NULL").bind(id).fetch_one(pool).await.unwrap();
    assert_eq!(live, 0, "unlink revokes every certificate");
    assert_eq!(call(&app, Method::GET, "/v1/vms", &tok1b, None).await.1.as_array().unwrap().len(), 4);
    let unlinked: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'desktop_machine.unlinked'")
        .bind(tenant.0)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(unlinked, 1, "one audit row, not one per repeat");

    // After an unlink the desktop can be linked afresh, also by someone else signing in on it.
    let (st, fresh) = link(&app, &tok2, DEV_A, "Shared desk").await;
    assert_eq!(st, StatusCode::OK, "{fresh}");
    assert_ne!(fresh["machine"]["id"], first["machine"]["id"]);
    // An admin may unlink (but, as the relay test shows, not connect).
    let fresh_id = fresh["machine"]["id"].as_str().unwrap();
    // Signing a desktop out is the owner's alone to say.
    let (st, _) = call(&app, Method::POST, &format!("/v1/machines/desktop/{fresh_id}/unlink"), &tok_admin, Some(json!({ "signOut": true }))).await;
    assert!(st.is_client_error() && st != StatusCode::NOT_FOUND, "{st}");
    assert_eq!(call(&app, Method::POST, &format!("/v1/machines/desktop/{fresh_id}/unlink"), &tok_admin, None).await.0, StatusCode::OK);

    // --- Unlink sticks -----------------------------------------------------
    let link_with = |tok: String, device: &'static str, relink: bool| {
        let app = app.clone();
        async move {
            let mut body = json!({ "deviceId": device, "name": "desk", "csrPem": csr() });
            if relink {
                body["relink"] = json!(true);
            }
            call(&app, Method::POST, "/v1/machines/desktop/link", &tok, Some(body)).await
        }
    };
    // The owner unlinked DEV_A in the portal above: the desktop does not link itself back...
    let (st, body) = link_with(tok1b.clone(), DEV_A, false).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"]["reason"], "unlinked", "{body}");
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE kind = 'desktop' AND device_id = $1 AND tenant_id = $2 AND state <> 'terminated'")
        .bind(DEV_A)
        .bind(tenant.0)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(live, 0);
    // ...the owner's other desktops are not affected...
    assert_eq!(link_with(tok1b.clone(), "desk-extra-0-xxxxxxxxxxxxxx", false).await.0, StatusCode::OK);
    // ...and asking for it again on the desktop brings it back, for good.
    let (st, back) = link_with(tok1b.clone(), DEV_A, true).await;
    assert_eq!(st, StatusCode::OK, "{back}");
    assert_eq!(link_with(tok1b.clone(), DEV_A, false).await.0, StatusCode::OK, "the block is gone, not just skipped");
    // The desktop signing out leaves no block: signing in there links again.
    let back_id = back["machine"]["id"].as_str().unwrap().to_string();
    let sign_out = format!("/v1/machines/desktop/{back_id}/unlink");
    assert_eq!(call(&app, Method::POST, &sign_out, &tok1b, Some(json!({ "signOut": true }))).await.0, StatusCode::OK);
    assert_eq!(call(&app, Method::POST, &sign_out, &tok1b, None).await.0, StatusCode::OK, "a repeat on a retired machine blocks nothing");
    assert_eq!(link_with(tok1b.clone(), DEV_A, false).await.0, StatusCode::OK);

    // An admin unlinked Eng Two's desktop above: Eng Two links nothing, whatever the device, relink or not...
    for (device, relink) in [(DEV_A, false), (DEV_A, true), ("desk-brand-new-device-xxxx", false), ("desk-brand-new-device-xxxx", true)] {
        let (st, body) = link_with(tok2.clone(), device, relink).await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(body["error"]["reason"], "unlinked_by_admin", "{body}");
    }
    // ...their other desktop hub went with it...
    let live2: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE kind = 'desktop' AND assigned_user_id = $1 AND state <> 'terminated'")
        .bind(eng2.user_id.0)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(live2, 0);
    // ...a new sign-in does not get round it...
    let tok2b = tdb.token(&eng2, AuthKind::UserToken).await;
    assert_eq!(link_with(tok2b.clone(), "desk-brand-new-device-xxxx", true).await.1["error"]["reason"], "unlinked_by_admin");
    // ...and only an admin lifts it.
    let allow = json!({ "userId": eng2.user_id.0 });
    assert_eq!(call(&app, Method::POST, "/v1/machines/desktop/allow", &tok2b, Some(allow.clone())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::POST, "/v1/machines/desktop/allow", &tok_rival, Some(allow.clone())).await.0, StatusCode::OK, "another workspace's admin changes nothing here");
    assert_eq!(link_with(tok2b.clone(), "desk-brand-new-device-xxxx", false).await.0, StatusCode::CONFLICT);
    assert_eq!(call(&app, Method::POST, "/v1/machines/desktop/allow", &tok_admin, Some(allow)).await.0, StatusCode::OK);
    assert_eq!(link_with(tok2b.clone(), "desk-brand-new-device-xxxx", false).await.0, StatusCode::OK);
    let acts: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log WHERE tenant_id = $1 AND action IN ('desktop_machine.blocked', 'desktop_machine.allowed') ORDER BY seq")
        .bind(tenant.0)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(acts, vec!["desktop_machine.blocked", "desktop_machine.allowed"]);
    tdb.cleanup().await;
}

#[tokio::test]
async fn the_real_client_links_connects_is_reachable_by_its_owner_only_and_stops_when_signed_out() {
    use bp_ent_relay::desktop_link::{run_desktop_link, run_desktop_unlink, LinkOpts, UnlinkOpts, EXIT_AUTH};
    use bp_ent_relay::{client_router_with_state, mtls_router_with_state, MtlsRelayServer};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let Some(tdb) = TestDb::new([migrator()]).await else { return };
    let tenant = tdb.tenant("live-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let owner = tdb.user(tenant, Role::Engineer).await;
    let colleague = tdb.user(tenant, Role::Engineer).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_owner = tdb.token(&owner, AuthKind::UserToken).await;
    let tok_colleague = tdb.token(&colleague, AuthKind::UserToken).await;

    let (state, _sink, ca) = test_state(&tdb, true);
    let client_app = client_router_with_state(state.clone());
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let serve_app = client_app.clone();
    let client_task = tokio::spawn(async move {
        let _ = axum::serve(client_listener, serve_app).await;
    });
    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_router_with_state(state.clone())).unwrap();
    let mtls_task = tokio::spawn(async move {
        let _ = mtls_server.serve(mtls_listener).await;
    });

    let dir = std::env::temp_dir().join(format!("bp-desktop-link-it-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("enterprise.json");
    std::fs::write(&token_file, json!({ "url": format!("http://127.0.0.1:{}", client_addr.port()), "token": tok_owner }).to_string()).unwrap();
    let state_dir = dir.join("autolink");
    // A free port for each run of the client (in life, each run is a new process).
    let free_port = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let hub_token_file = dir.join("hub.token");
    std::fs::write(&hub_token_file, "local-desk-tok\n").unwrap();
    let mock_hub_app = axum::Router::new().route(
        "/hello",
        axum::routing::get(|headers: axum::http::HeaderMap| async move {
            let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
            if auth == "Bearer local-desk-tok" {
                (StatusCode::OK, "hello-from-desktop")
            } else {
                (StatusCode::UNAUTHORIZED, "bad hub token")
            }
        }),
    );
    let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub_listener.local_addr().unwrap();
    let _hub_srv = tokio::spawn(async move {
        let _ = axum::serve(hub_listener, mock_hub_app).await;
    });

    let opts = || LinkOpts {
        api_url: format!("http://127.0.0.1:{}", client_addr.port()),
        token_file: token_file.clone(),
        state_dir: state_dir.clone(),
        name: "Owner desk".into(),
        local_hub: format!("http://{hub_addr}"),
        peer_listen: free_port(),
        ca_cert: None,
        relay_url: Some(format!("wss://localhost:{}/v1/relay/boat/connect", mtls_addr.port())),
        relink: false,
        hub_token_file: Some(hub_token_file.clone()),
    };
    let mut client = tokio::spawn(run_desktop_link(opts()));

    // It appears, assigned to the owner, with its tunnel up: nobody clicked anything.
    let mut machine = Value::Null;
    for _ in 0..100 {
        let (_, list) = call(&client_app, Method::GET, "/v1/vms", &tok_owner, None).await;
        if let Some(m) = list.as_array().and_then(|a| a.first()) {
            if m["tunnelState"] == "connected_mtls" {
                machine = m.clone();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(machine["tunnelState"], "connected_mtls", "the desktop hub never connected");
    assert_eq!(machine["kind"], "desktop");
    assert_eq!(machine["assignedUserId"], json!(owner.user_id.0));
    let id = machine["id"].as_str().unwrap().to_string();

    // Key material is owner-only and the sign-in is not copied into the state folder.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777, 0o700);
        for f in ["device.key", "device.crt", "ca.crt", "link.json", "device-id"] {
            assert_eq!(std::fs::metadata(state_dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
        }
    }
    for entry in std::fs::read_dir(&state_dir).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains(&tok_owner), "the sign-in must not be written into the state folder");
    }

    // Only the owner may open the relay to it: an admin and a colleague get 404.
    let ws_status = |token: String| {
        let id = id.clone();
        async move {
            let mut req = format!("ws://127.0.0.1:{}/v1/relay/desktop/connect/{id}", client_addr.port()).into_client_request().unwrap();
            req.headers_mut().insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            let tcp = tokio::net::TcpStream::connect(client_addr).await.unwrap();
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
    assert_eq!(ws_status(tok_admin.clone()).await, 404, "an admin cannot reach someone's desktop");
    assert_eq!(ws_status(tok_colleague.clone()).await, 404);
    assert_eq!(ws_status(tok_owner.clone()).await, 101, "the owner can");

    // With --hub-token-file set, the owner's phone reaches the linked desktop hub via /v1/relay/hub/{id}.
    let http_client = reqwest::Client::new();
    let hub_url = format!("http://127.0.0.1:{}/v1/relay/hub/{id}", client_addr.port());
    let ok_resp = http_client.get(format!("{hub_url}/hello")).bearer_auth(&tok_owner).send().await.unwrap();
    assert_eq!(ok_resp.status(), 200, "owner phone reaches linked desktop hub");
    assert_eq!(ok_resp.headers().get("x-backplane-relay").and_then(|v| v.to_str().ok()), Some("hub"));
    assert_eq!(ok_resp.text().await.unwrap(), "hello-from-desktop");
    assert_eq!(http_client.get(format!("{hub_url}/hello")).bearer_auth(&tok_admin).send().await.unwrap().status(), 404);
    assert_eq!(http_client.get(format!("{hub_url}/hello")).bearer_auth(&tok_colleague).send().await.unwrap().status(), 404);
    assert_eq!(http_client.post(format!("{hub_url}/far/rpc")).bearer_auth(&tok_owner).send().await.unwrap().status(), 403);

    // A restart reuses the link: same machine, same certificate, no new link call.
    client.abort();
    let _ = (&mut client).await;
    let serials_before: Vec<String> = sqlx::query_scalar("SELECT serial_hex FROM boat_device_certs ORDER BY issued_at").fetch_all(tdb.admin_pool()).await.unwrap();
    state.registry.force_disconnect_vm(tenant, Uuid::parse_str(&id).unwrap()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut client = tokio::spawn(run_desktop_link(opts()));
    let mut up = false;
    for _ in 0..100 {
        let (_, m) = call(&client_app, Method::GET, &format!("/v1/vms/{id}"), &tok_owner, None).await;
        if m["tunnelState"] == "connected_mtls" {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "the desktop hub did not come back after a restart");
    let serials_after: Vec<String> = sqlx::query_scalar("SELECT serial_hex FROM boat_device_certs ORDER BY issued_at").fetch_all(tdb.admin_pool()).await.unwrap();
    assert_eq!(serials_before, serials_after, "a restart within the certificate's life does not link again");
    let machines: i64 = sqlx::query_scalar("SELECT count(*) FROM boat_vms WHERE kind = 'desktop'").fetch_one(tdb.admin_pool()).await.unwrap();
    assert_eq!(machines, 1);

    // The sign-in is revoked on the server (signed out elsewhere, or suspended):
    // the tunnel is refused from then on and the client ends cleanly, no retry storm.
    sqlx::query("UPDATE auth_tokens SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant.0)
        .bind(owner.user_id.0)
        .execute(tdb.admin_pool())
        .await
        .unwrap();
    state.registry.force_disconnect_vm(tenant, Uuid::parse_str(&id).unwrap()).await;
    let stop = tokio::time::timeout(Duration::from_secs(30), &mut client)
        .await
        .expect("the client must stop once its sign-in is dead")
        .unwrap()
        .unwrap();
    assert_eq!(stop.code, EXIT_AUTH);
    assert_eq!(stop.reason, "auth_expired");
    let (_, m) = call(&client_app, Method::GET, &format!("/v1/vms/{id}"), &tok_admin, None).await;
    assert_ne!(m["tunnelState"], "connected_mtls");

    // Signing in again and unlinking: the server retires the machine, the key material is gone.
    let tok_owner2 = tdb.token(&owner, AuthKind::UserToken).await;
    std::fs::write(&token_file, json!({ "url": format!("http://127.0.0.1:{}", client_addr.port()), "token": tok_owner2 }).to_string()).unwrap();
    run_desktop_unlink(UnlinkOpts {
        api_url: format!("http://127.0.0.1:{}", client_addr.port()),
        token_file: token_file.clone(),
        state_dir: state_dir.clone(),
        ca_cert: None,
    })
    .await
    .unwrap();
    let state_now: String = sqlx::query_scalar("SELECT state FROM boat_vms WHERE id = $1::uuid").bind(&id).fetch_one(tdb.admin_pool()).await.unwrap();
    assert_eq!(state_now, "terminated");
    for f in ["device.key", "device.crt", "ca.crt", "link.json"] {
        assert!(!state_dir.join(f).exists(), "{f} must be deleted on unlink");
    }
    assert!(state_dir.join("device-id").exists());

    client_task.abort();
    mtls_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
    tdb.cleanup().await;
}
