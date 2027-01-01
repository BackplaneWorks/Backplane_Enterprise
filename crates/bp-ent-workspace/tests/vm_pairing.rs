//! Pairing a desktop with a headless VM through the control plane: only the
//! VM's person drives it, the code is handed out once, the VM approves only
//! the request with the deposited check code, and a reassignment, a restart
//! or the clock ends the exchange.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::{Extension, Router};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Principal, Role, TenantId};
use bp_ent_relay::VerifiedBoatIdentity;
use bp_ent_workspace::vm_pairing::vm_mtls_router_with_rate;
use bp_ent_workspace::{migrator, router_with_limits};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

async fn user_call(app: &Router, method: Method, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let b = Request::builder().method(method).uri(path).header(header::AUTHORIZATION, format!("Bearer {token}"));
    let req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn vm_call(mtls: &Router, id: Option<&VerifiedBoatIdentity>, body: Value) -> (StatusCode, Value) {
    let app = match id {
        Some(id) => mtls.clone().layer(Extension(id.clone())),
        None => mtls.clone(),
    };
    let req = Request::builder().method(Method::POST).uri("/v1/relay/vm/pairing").header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn vm(db: &TestDb, tenant: TenantId, owner: Option<&Principal>) -> (Uuid, VerifiedBoatIdentity) {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) VALUES ($1, $2, 'hub', $3, 'running', now())")
        .bind(id)
        .bind(tenant.0)
        .bind(owner.map(|p| p.user_id.0))
        .execute(db.admin_pool())
        .await
        .unwrap();
    let serial = Uuid::new_v4().simple().to_string();
    let uri = format!("spiffe://backplane.enterprise/tenant/{}/vm/{id}", tenant.0);
    sqlx::query("INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) VALUES ($1, $2, $3, $4, now() + interval '12 hours')")
        .bind(&serial)
        .bind(tenant.0)
        .bind(id)
        .bind(&uri)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    (id, VerifiedBoatIdentity { tenant_id: tenant, vm_id: id, serial_hex: serial, spiffe_uri: uri, not_before: now, not_after: now + Duration::from_secs(3600) })
}

#[tokio::test]
async fn a_person_pairs_their_desktop_with_their_headless_vm() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let (ann, bob, admin) = (db.user(t, Role::Engineer).await, db.user(t, Role::Engineer).await, db.user(t, Role::OrgAdmin).await);
    let outsider = db.user(other, Role::OrgAdmin).await;
    let tok = |p: &Principal| { let (db, p) = (&db, p.clone()); async move { db.token(&p, AuthKind::UserToken).await } };
    let (ann_t, bob_t, admin_t, out_t) = (tok(&ann).await, tok(&bob).await, tok(&admin).await, tok(&outsider).await);
    let (vm_id, cert) = vm(&db, t, Some(&ann)).await;
    let (_bob_vm, bob_cert) = vm(&db, t, Some(&bob)).await;
    let path = format!("/v1/vms/{vm_id}/pairing");

    let get = |tok: String, id: String| { let (app, path) = (app.clone(), path.clone()); async move { user_call(&app, Method::GET, &format!("{path}?id={id}"), &tok, None).await } };
    let put_check = |tok: String, id: String, check: &'static str| { let (app, path) = (app.clone(), path.clone()); async move { user_call(&app, Method::PUT, &format!("{path}/check"), &tok, Some(json!({ "id": id, "check": check }))).await.0 } };
    let nil = Uuid::nil().to_string();

    // Nothing asked: the VM has nothing to do, the person sees none.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await, (StatusCode::OK, json!({})));
    assert_eq!(get(ann_t.clone(), nil.clone()).await.1["state"], "none");
    // A code nobody asked for is not kept.
    vm_call(&mtls, Some(&cert), json!({ "id": nil, "code": "STRAY123" })).await;
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vm_pairings").fetch_one(db.admin_pool()).await.unwrap(), 0);

    // Only the VM's person can ask.
    for (who, t) in [("another engineer", &bob_t), ("an admin", &admin_t), ("another tenant", &out_t)] {
        let (s, _) = user_call(&app, Method::POST, &path, t, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{who}");
    }

    // A first ask, then a second that replaces it: everything still arriving for the first is dead.
    let (s, r) = user_call(&app, Method::POST, &path, &ann_t, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let old = r["id"].as_str().unwrap().to_string();
    let (_, w) = vm_call(&mtls, Some(&cert), json!({})).await;
    assert_eq!((w["want"].as_str(), w["id"].as_str()), (Some("code"), Some(old.as_str())));
    let (s, r) = user_call(&app, Method::POST, &path, &ann_t, None).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let id = r["id"].as_str().unwrap().to_string();
    assert_ne!(id, old);
    // The VM's late answer to the first ask does not become the second's code.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": old, "code": "OLDCODE1" })).await.1, json!({ "id": id, "want": "code" }));
    assert_eq!(get(ann_t.clone(), id.clone()).await.1["state"], "wanted");
    assert_eq!(get(ann_t.clone(), old.clone()).await.1["state"], "none", "the first ask is gone for the person too");
    assert_eq!(put_check(ann_t.clone(), old.clone(), "616010").await, StatusCode::CONFLICT);
    // An answer naming no exchange is not taken either.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "code": "NOIDCODE" })).await.1, json!({ "id": id, "want": "code" }));

    // A check code before the code was taken is refused.
    assert_eq!(put_check(ann_t.clone(), id.clone(), "616010").await, StatusCode::CONFLICT);

    // The VM is asked for a code; another VM's certificate sees nothing of it.
    assert_eq!(vm_call(&mtls, Some(&bob_cert), json!({})).await.1, json!({}));
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": id, "code": "not a code" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": id, "code": "UPY33MC2" })).await, (StatusCode::OK, json!({})));
    // Stored sealed.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT code_enc FROM vm_pairings WHERE vm_id = $1").bind(vm_id).fetch_one(db.admin_pool()).await.unwrap();
    assert!(!enc.windows(8).any(|w| w == b"UPY33MC2"));

    // Nobody but the asker reads it (even knowing the id), it is handed out exactly once, and never cached.
    assert_eq!(get(bob_t.clone(), id.clone()).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(admin_t.clone(), id.clone()).await.0, StatusCode::NOT_FOUND);
    let resp = app.clone().oneshot(Request::builder().uri(format!("{path}?id={id}")).header(header::AUTHORIZATION, format!("Bearer {ann_t}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()), Some("no-store"));
    let r: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!((r["state"].as_str(), r["code"].as_str()), (Some("code"), Some("UPY33MC2")));
    let (_, r) = get(ann_t.clone(), id.clone()).await;
    assert_eq!(r["state"], "taken");
    assert!(r.get("code").is_none());
    let left: Option<Vec<u8>> = sqlx::query_scalar("SELECT code_enc FROM vm_pairings WHERE vm_id = $1").bind(vm_id).fetch_one(db.admin_pool()).await.unwrap();
    assert!(left.is_none(), "the code is erased once read");

    // The desktop's hub showed a check code; the VM is told to approve that one request.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1, json!({}), "nothing for the VM to do while the desktop pairs");
    assert_eq!(put_check(ann_t.clone(), id.clone(), "61601a").await, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(put_check(bob_t.clone(), id.clone(), "616010").await, StatusCode::NOT_FOUND);
    assert_eq!(put_check(ann_t.clone(), id.clone(), "616010").await, StatusCode::NO_CONTENT);
    assert_eq!(put_check(ann_t.clone(), id.clone(), "999999").await, StatusCode::CONFLICT, "one check code per exchange");
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1, json!({ "id": id, "want": "approve", "check": "616010" }));
    // Saying it approved some other request, or for another exchange, changes nothing.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": id, "approved": "000000" })).await.1, json!({ "id": id, "want": "approve", "check": "616010" }));
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": old, "approved": "616010" })).await.1, json!({ "id": id, "want": "approve", "check": "616010" }));
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": id, "approved": "616010" })).await, (StatusCode::OK, json!({})));
    assert_eq!(get(ann_t.clone(), id.clone()).await.1["state"], "done");
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1, json!({}));

    let log: Vec<(String, String, String)> = sqlx::query_as("SELECT action, actor_kind, details::text FROM audit_log WHERE tenant_id = $1 ORDER BY seq").bind(t.0).fetch_all(db.admin_pool()).await.unwrap();
    let acts: Vec<&str> = log.iter().map(|(a, _, _)| a.as_str()).filter(|a| a.starts_with("vm.")).collect();
    assert_eq!(acts, ["vm.pairing_requested", "vm.pairing_requested", "vm.pairing_approved"]);
    assert!(!log.iter().any(|(_, _, d)| d.contains("UPY33MC2") || d.contains("616010")), "neither code is in the audit log");

    // No certificate identity, a revoked certificate: nothing.
    assert_eq!(vm_call(&mtls, None, json!({})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(user_call(&app, Method::POST, "/v1/relay/vm/pairing", &ann_t, Some(json!({}))).await.0, StatusCode::NOT_FOUND, "not on the user listener");
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE serial_hex = $1").bind(&cert.serial_hex).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_pairing_exchange_ends_with_reassignment_restart_or_time() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 6);
    let t = db.tenant("acme").await;
    let (ann, bob) = (db.user(t, Role::Engineer).await, db.user(t, Role::Engineer).await);
    let (ann_t, bob_t) = (db.token(&ann, AuthKind::UserToken).await, db.token(&bob, AuthKind::UserToken).await);
    let (vm_id, cert) = vm(&db, t, Some(&ann)).await;
    let path = format!("/v1/vms/{vm_id}/pairing");
    let ask = |t: String| { let (app, path) = (app.clone(), path.clone()); async move { user_call(&app, Method::POST, &path, &t, None).await } };
    let state = |t: String, id: String| { let (app, path) = (app.clone(), path.clone()); async move { let (s, r) = user_call(&app, Method::GET, &format!("{path}?id={id}"), &t, None).await; (s, r["state"].as_str().unwrap_or("").to_string()) } };
    let id_of = |r: &Value| r["id"].as_str().unwrap().to_string();
    let rows = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vm_pairings").fetch_one(db.admin_pool()).await.unwrap() };

    // Given to bob mid-exchange: ann's exchange is over for the VM and for ann; bob starts his own.
    let (s, r) = ask(ann_t.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let ann_id = id_of(&r);
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(vm_id).bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&cert), json!({ "id": ann_id, "code": "UPY33MC2" })).await.1, json!({}), "the VM is not asked for a code any more");
    assert_eq!(rows().await, 0, "and the leftover is cleared");
    assert_eq!(state(ann_t.clone(), ann_id.clone()).await.0, StatusCode::NOT_FOUND);
    assert_eq!(ask(ann_t.clone()).await.0, StatusCode::NOT_FOUND);
    let (s, r) = ask(bob_t.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let bob_id = id_of(&r);
    // Clearing leftovers never takes a live ask with it.
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1["want"], "code");
    assert_eq!(rows().await, 1);
    // Back to ann before bob's exchange finished: it does not carry over to her, even with its id.
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(vm_id).bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(state(ann_t.clone(), bob_id.clone()).await.1, "none");

    // Stopped and woken mid-exchange: over.
    let (_, r) = ask(ann_t.clone()).await;
    let id = id_of(&r);
    sqlx::query("UPDATE boat_vms SET started_at = now() + interval '1 second' WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();
    assert_eq!(state(ann_t.clone(), id).await.1, "none");
    // A stopped VM cannot be asked at all.
    sqlx::query("UPDATE boat_vms SET state = 'stopped', started_at = NULL WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();
    assert_eq!(ask(ann_t.clone()).await.0, StatusCode::CONFLICT);
    sqlx::query("UPDATE boat_vms SET state = 'running', started_at = now() WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();

    // Out of time: over. (Three minutes; simulated by ageing the row.)
    let (_, r) = ask(ann_t.clone()).await;
    let id = id_of(&r);
    sqlx::query("UPDATE vm_pairings SET expires_at = now() - interval '1 second'").execute(db.admin_pool()).await.unwrap();
    assert_eq!(state(ann_t.clone(), id).await.1, "none");

    // The VM's polling is rate limited (6 a minute here; two were used above).
    let mut codes = Vec::new();
    for _ in 0..5 {
        codes.push(vm_call(&mtls, Some(&cert), json!({})).await.0);
    }
    assert!(codes.contains(&StatusCode::TOO_MANY_REQUESTS) && codes[0] == StatusCode::OK, "{codes:?}");
}

#[tokio::test]
async fn unassigned_vm_pairs_only_with_the_requesting_manager() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let tenant = db.tenant("acme").await;
    let admin = db.user(tenant, Role::OrgAdmin).await;
    let other = db.user(tenant, Role::OrgAdmin).await;
    let engineer = db.user(tenant, Role::Engineer).await;
    let token = db.token(&admin, AuthKind::UserToken).await;
    let other_token = db.token(&other, AuthKind::UserToken).await;
    let engineer_token = db.token(&engineer, AuthKind::UserToken).await;
    let (vm_id, cert) = vm(&db, tenant, None).await;
    let path = format!("/v1/vms/{vm_id}/pairing");
    let check_path = format!("{path}/check");

    assert_eq!(user_call(&app, Method::POST, &path, &engineer_token, None).await.0, StatusCode::FORBIDDEN);
    let (status, ask) = user_call(&app, Method::POST, &path, &token, None).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = ask["id"].as_str().unwrap();
    let get = format!("{path}?id={id}");
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1, json!({"id":id, "want":"code"}));
    assert_eq!(vm_call(&mtls, Some(&cert), json!({"id":id, "code":"ABCD1234"})).await.0, StatusCode::OK);
    assert_eq!(user_call(&app, Method::GET, &get, &other_token, None).await.1["state"], "none");
    assert_eq!(user_call(&app, Method::GET, &get, &token, None).await.1["code"], "ABCD1234");
    let check = json!({"id":id, "check":"000123"});
    assert_eq!(user_call(&app, Method::PUT, &check_path, &other_token, Some(check.clone())).await.0, StatusCode::CONFLICT);
    assert_eq!(user_call(&app, Method::PUT, &check_path, &token, Some(check)).await.0, StatusCode::NO_CONTENT);
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await.1, json!({"id":id, "want":"approve", "check":"000123"}));
    assert_eq!(vm_call(&mtls, Some(&cert), json!({"id":id, "approved":"000123"})).await.0, StatusCode::OK);
    assert_eq!(user_call(&app, Method::GET, &get, &token, None).await.1["state"], "done");

    // Assignment and release back to the pool must end the old exchange.
    for owner in [Some(engineer.user_id.0), None] {
        sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1")
            .bind(vm_id).bind(owner).execute(db.admin_pool()).await.unwrap();
    }
    assert_eq!(user_call(&app, Method::GET, &get, &token, None).await.1["state"], "none");

    // The VM must recheck manager permissions even when no desktop is polling.
    assert_eq!(user_call(&app, Method::POST, &path, &token, None).await.0, StatusCode::ACCEPTED);
    sqlx::query("UPDATE users SET role = 'engineer' WHERE id = $1")
        .bind(admin.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await, (StatusCode::OK, json!({})));
}

#[tokio::test]
async fn vm_poll_rechecks_the_requesters_effective_access_before_approval() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let tenant = db.tenant("access").await;
    for change in ["deny", "seat", "suspend"] {
        // A bot-only seat excludes VmManage, but the base policy permits VmUse.
        let manager = change == "seat";
        let owner = db.user(tenant, if manager { Role::OrgAdmin } else { Role::Engineer }).await;
        let token = db.token(&owner, AuthKind::UserToken).await;
        let (vm_id, cert) = vm(&db, tenant, (!manager).then_some(&owner)).await;
        let path = format!("/v1/vms/{vm_id}/pairing");
        let (status, ask) = user_call(&app, Method::POST, &path, &token, None).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id = ask["id"].as_str().unwrap();
        assert_eq!(vm_call(&mtls, Some(&cert), json!({"id":id,"code":"POLL1234"})).await.0, StatusCode::OK);
        assert_eq!(user_call(&app, Method::GET, &format!("{path}?id={id}"), &token, None).await.1["code"], "POLL1234");
        let check = json!({"id":id,"check":"123456"});
        assert_eq!(user_call(&app, Method::PUT, &format!("{path}/check"), &token, Some(check)).await.0, StatusCode::NO_CONTENT);

        match change {
            "deny" => sqlx::query("INSERT INTO user_permission_overrides (tenant_id, user_id, overrides) VALUES ($1, $2, $3)")
                .bind(tenant.0).bind(owner.user_id.0).bind(json!({"capabilities":{"compute.vm.use":"deny"}})),
            "seat" => sqlx::query("UPDATE users SET seat_tier = 'bot_only' WHERE id = $1").bind(owner.user_id.0),
            _ => sqlx::query("UPDATE tenants SET status = 'suspended' WHERE id = $1").bind(tenant.0),
        }.execute(db.admin_pool()).await.unwrap();

        assert_eq!(vm_call(&mtls, Some(&cert), json!({})).await, (StatusCode::OK, json!({})), "{change}");
        sqlx::query("DELETE FROM user_permission_overrides WHERE user_id = $1").bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        sqlx::query("UPDATE users SET seat_tier = 'enterprise_full' WHERE id = $1").bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        sqlx::query("UPDATE tenants SET status = 'active' WHERE id = $1").bind(tenant.0).execute(db.admin_pool()).await.unwrap();
        assert_eq!(user_call(&app, Method::GET, &format!("{path}?id={id}"), &token, None).await.1["state"], "none", "{change} must end the exchange");
    }
}
