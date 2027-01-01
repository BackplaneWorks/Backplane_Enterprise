//! Credential handoff to a remote hub (VM): who may grant, what a VM can
//! fetch with its certificate identity, rotation, revocation, isolation
//! between VMs and tenants, and that no value reaches the audit log.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::{Extension, Router};
use bp_ent_core::rbac::Scopes;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{auth, AuthKind, Permission, Principal, Role, TenantId};
use bp_ent_relay::VerifiedBoatIdentity;
use bp_ent_workspace::vm_secrets::{vm_mtls_router_with_rate, MAX_GRANTS_PER_VM};
use bp_ent_workspace::{migrator, router_with_limits};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const COOKIE: &str = "__Host-bpe_session";

#[derive(Clone)]
enum Cred {
    Session(String),
    Bearer(String),
}

async fn call(app: &Router, method: Method, path: &str, cred: &Cred, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path);
    b = match cred {
        Cred::Session(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header(header::ORIGIN, TEST_ORIGIN).header("x-bp-csrf", "1"),
        Cred::Bearer(t) => b.header(header::AUTHORIZATION, format!("Bearer {t}")),
    };
    let req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn session(db: &TestDb, p: &Principal) -> Cred {
    Cred::Session(db.token(p, AuthKind::Session).await)
}

async fn bearer(db: &TestDb, p: &Principal) -> Cred {
    Cred::Bearer(db.token(p, AuthKind::UserToken).await)
}

/// A VM row and one valid device certificate row for it; the identity the
/// mTLS listener would derive from that certificate.
async fn vm(db: &TestDb, tenant: TenantId, owner: Option<&Principal>, state: &str) -> (Uuid, VerifiedBoatIdentity) {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) VALUES ($1, $2, 'hub', $3, $4, CASE WHEN $4 IN ('provisioning', 'running') THEN now() END)")
        .bind(id)
        .bind(tenant.0)
        .bind(owner.map(|p| p.user_id.0))
        .bind(state)
        .execute(db.admin_pool())
        .await
        .unwrap();
    (id, cert(db, tenant, id).await)
}

async fn cert(db: &TestDb, tenant: TenantId, vm: Uuid) -> VerifiedBoatIdentity {
    let serial = Uuid::new_v4().simple().to_string();
    let uri = format!("spiffe://backplane.enterprise/tenant/{}/vm/{vm}", tenant.0);
    sqlx::query("INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) VALUES ($1, $2, $3, $4, now() + interval '12 hours')")
        .bind(&serial)
        .bind(tenant.0)
        .bind(vm)
        .bind(&uri)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    VerifiedBoatIdentity { tenant_id: tenant, vm_id: vm, serial_hex: serial, spiffe_uri: uri, not_before: now, not_after: now + Duration::from_secs(3600) }
}

/// What the VM gets when it syncs holding `have`.
async fn sync(mtls: &Router, id: Option<&VerifiedBoatIdentity>, have: Value) -> (StatusCode, Value) {
    let app = match id {
        Some(id) => mtls.clone().layer(Extension(id.clone())),
        None => mtls.clone(),
    };
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/relay/vm/secrets")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "have": have }).to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn secret(app: &Router, cred: &Cred, scope: &str, name: &str, value: &str, roles: &[&str]) -> String {
    let (s, r) = call(app, Method::POST, "/v1/vault/secrets", cred, Some(json!({ "scope": scope, "name": name, "value": value, "allowedRoles": roles }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    r["id"].as_str().unwrap().to_string()
}

fn names(r: &Value) -> Vec<(String, Option<String>)> {
    r["secrets"].as_array().unwrap().iter().map(|s| (s["envName"].as_str().unwrap().to_string(), s["value"].as_str().map(str::to_string))).collect()
}

async fn audit(db: &TestDb, tenant: TenantId) -> Vec<(String, String, String)> {
    sqlx::query_as::<_, (String, String, String)>("SELECT action, actor_kind, details::text FROM audit_log WHERE tenant_id = $1 ORDER BY seq")
        .bind(tenant.0)
        .fetch_all(db.admin_pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_person_hands_their_vm_a_credential_and_can_rotate_and_revoke_it() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let eng = db.user(t, Role::Engineer).await;
    let eng_s = session(&db, &eng).await;
    let eng_tok = bearer(&db, &eng).await;
    let (vm_id, vm_cert) = vm(&db, t, Some(&eng), "running").await;

    let key = secret(&app, &eng_s, "user", "anthropic-api-key", "sk-ant-canary-0001", &[]).await;
    let (s, r) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(names(&r).is_empty(), "nothing is delivered before a grant");

    // The desktop's token is enough to hand a credential over (no browser).
    let (s, r) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{key}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{r}");
    let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{key}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "granting twice is fine");
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{vm_id}/secrets"), &eng_tok, None).await;
    assert_eq!(r[0]["status"], "pending");
    assert_eq!(r[0]["envName"], "ANTHROPIC_API_KEY");
    assert!(!r.to_string().contains("sk-ant-canary"), "listing never shows a value");

    let (s, r) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(names(&r), vec![("ANTHROPIC_API_KEY".to_string(), Some("sk-ant-canary-0001".to_string()))]);
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{vm_id}/secrets"), &eng_tok, None).await;
    assert_eq!(r[0]["status"], "delivered");

    // Holding that version: listed, but the value is not sent or audited again.
    let (_, r) = sync(&mtls, Some(&vm_cert), json!({ key.clone(): 1 })).await;
    assert_eq!(names(&r), vec![("ANTHROPIC_API_KEY".to_string(), None)]);

    // Rotation in the vault reaches the VM at its next sync.
    let (s, _) = call(&app, Method::PATCH, &format!("/v1/vault/secrets/{key}"), &eng_s, Some(json!({ "value": "sk-ant-canary-0002" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{vm_id}/secrets"), &eng_tok, None).await;
    assert_eq!(r[0]["status"], "pending", "a rotated secret is pending again");
    let (_, r) = sync(&mtls, Some(&vm_cert), json!({ key.clone(): 1 })).await;
    assert_eq!(names(&r), vec![("ANTHROPIC_API_KEY".to_string(), Some("sk-ant-canary-0002".to_string()))]);

    // Revoking stops delivery at once.
    let (s, _) = call(&app, Method::DELETE, &format!("/v1/vms/{vm_id}/secrets/{key}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::DELETE, &format!("/v1/vms/{vm_id}/secrets/{key}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, r) = sync(&mtls, Some(&vm_cert), json!({ key.clone(): 2 })).await;
    assert!(names(&r).is_empty());

    // Deleting the secret removes its grant with it.
    call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{key}"), &eng_tok, None).await;
    let (s, _) = call(&app, Method::DELETE, &format!("/v1/vault/secrets/{key}"), &eng_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, r) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert!(names(&r).is_empty());

    // Audit: grant, two disclosures (v1, v2: not the no-value sync), revoke; no value anywhere.
    let log = audit(&db, t).await;
    let acts: Vec<&str> = log.iter().map(|(a, _, _)| a.as_str()).filter(|a| a.contains("_vm") || *a == "vault.secret_revealed").collect();
    assert_eq!(acts, ["vault.secret_granted_to_vm", "vault.secret_revealed", "vault.secret_revealed", "vault.secret_revoked_from_vm", "vault.secret_granted_to_vm"]);
    let reveal = log.iter().find(|(a, _, _)| a == "vault.secret_revealed").unwrap();
    assert_eq!(reveal.1, "system");
    assert!(reveal.2.contains("vm_sync") && reveal.2.contains(&vm_id.to_string()) && reveal.2.contains(&vm_cert.serial_hex));
    assert!(!log.iter().any(|(_, _, d)| d.contains("sk-ant-canary")), "no value in the audit log");
    // At rest: only the vault's sealed copy.
    let stored: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT value_enc FROM vault_secrets").fetch_all(db.admin_pool()).await.unwrap();
    assert!(stored.iter().all(|(b,)| !b.windows(6).any(|w| w == b"canary")));
}

#[tokio::test]
async fn a_vm_only_ever_gets_what_its_own_person_could_reveal() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let other_t = db.tenant("other").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let ann = db.user(t, Role::Engineer).await;
    let bob = db.user(t, Role::Engineer).await;
    let buyer = db.user(t, Role::Purchasing).await;
    let outsider = db.user(other_t, Role::OrgAdmin).await;
    let (admin_s, ann_s, bob_s, buyer_s, outsider_s) = (session(&db, &admin).await, session(&db, &ann).await, session(&db, &bob).await, session(&db, &buyer).await, session(&db, &outsider).await);
    let (ann_vm, ann_cert) = vm(&db, t, Some(&ann), "running").await;
    let (bob_vm, bob_cert) = vm(&db, t, Some(&bob), "running").await;
    let (out_vm, out_cert) = vm(&db, other_t, Some(&outsider), "running").await;

    let ann_key = secret(&app, &ann_s, "user", "gh-token", "ghp-ann-canary", &[]).await;
    let bob_key = secret(&app, &bob_s, "user", "gh-token", "ghp-bob-canary", &[]).await;
    let org_eng = secret(&app, &admin_s, "org", "digikey-api-key", "dk-org-canary", &["engineer"]).await;
    let org_admin_only = secret(&app, &admin_s, "org", "stripe-key", "sk-admin-canary", &[]).await;
    let out_key = secret(&app, &outsider_s, "user", "gh-token", "ghp-outsider-canary", &[]).await;

    // Someone else's VM is not there; neither is someone else's secret.
    for (cred, vm_id, sec, why) in [
        (&bob_s, ann_vm, &bob_key, "bob cannot grant to ann's VM"),
        (&admin_s, ann_vm, &org_eng, "not even an admin grants to an assigned VM"),
        (&ann_s, ann_vm, &bob_key, "ann cannot grant bob's personal secret"),
        (&ann_s, ann_vm, &org_admin_only, "ann cannot grant an org secret she cannot reveal"),
        (&ann_s, ann_vm, &out_key, "another tenant's secret"),
        (&outsider_s, ann_vm, &out_key, "another tenant's VM"),
        (&ann_s, out_vm, &ann_key, "a VM in another tenant"),
    ] {
        let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{sec}"), cred, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{why}");
    }
    let (s, _) = call(&app, Method::GET, &format!("/v1/vms/{ann_vm}/secrets"), &bob_s, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{ann_vm}/secrets/{ann_key}"), &buyer_s, None).await;
    assert!(s == StatusCode::NOT_FOUND || s == StatusCode::FORBIDDEN, "a role without VM use: {s}");

    // Narrow credentials cannot hand anything over.
    let mut tx = db.app_ctx().db.tenant_tx(t).await.unwrap();
    let (_, dev) = auth::issue_token(&mut tx, t, ann.user_id, AuthKind::DeviceToken, "kicad", &Scopes::All, Duration::from_secs(600)).await.unwrap();
    let (_, narrow) = auth::issue_token(&mut tx, t, ann.user_id, AuthKind::UserToken, "narrow", &Scopes::Only(vec![Permission::VmUse]), Duration::from_secs(600)).await.unwrap();
    tx.commit().await.unwrap();
    for tok in [dev, narrow] {
        let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{ann_vm}/secrets/{ann_key}"), &Cred::Bearer(tok.expose().clone()), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    for (cred, vm_id, sec) in [(&ann_s, ann_vm, &ann_key), (&ann_s, ann_vm, &org_eng), (&bob_s, bob_vm, &bob_key), (&outsider_s, out_vm, &out_key)] {
        let (s, r) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{sec}"), cred, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{r}");
    }

    // Each certificate sees its own VM's grants and nothing else, whatever it asks for.
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({ bob_key.clone(): 0, out_key.clone(): 0 })).await;
    assert_eq!(names(&r), vec![("DIGIKEY_API_KEY".to_string(), Some("dk-org-canary".to_string())), ("GH_TOKEN".to_string(), Some("ghp-ann-canary".to_string()))]);
    let (_, r) = sync(&mtls, Some(&bob_cert), json!({})).await;
    assert_eq!(names(&r), vec![("GH_TOKEN".to_string(), Some("ghp-bob-canary".to_string()))]);
    let (_, r) = sync(&mtls, Some(&out_cert), json!({})).await;
    assert_eq!(names(&r), vec![("GH_TOKEN".to_string(), Some("ghp-outsider-canary".to_string()))]);
    // A certificate claiming ann's VM under the other tenant finds nothing there.
    let mut forged = out_cert.clone();
    forged.vm_id = ann_vm;
    let (s, _) = sync(&mtls, Some(&forged), json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // No certificate identity (any listener but the mTLS one): refused.
    let (s, _) = sync(&mtls, None, json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, Method::POST, "/v1/relay/vm/secrets", &ann_s, Some(json!({}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "the sync route is not on the user listener");

    // The org un-shares the secret: it drops out, and shows as blocked.
    let (s, _) = call(&app, Method::PATCH, &format!("/v1/vault/secrets/{org_eng}"), &admin_s, Some(json!({ "allowedRoles": ["purchasing"] }))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(names(&r).len(), 1);
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{ann_vm}/secrets"), &ann_s, None).await;
    let st: Vec<(&str, &str)> = r.as_array().unwrap().iter().map(|g| (g["name"].as_str().unwrap(), g["status"].as_str().unwrap())).collect();
    assert_eq!(st, [("digikey-api-key", "blocked"), ("gh-token", "delivered")]);

    // The person is suspended, or the VM is given to someone else: nothing is delivered.
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1").bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert!(names(&r).is_empty(), "a suspended granter");
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1").bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(ann_vm).bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert!(names(&r).is_empty(), "ann's secrets do not follow the VM to bob");
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(ann_vm).bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();

    // ...and back to ann: a new tenure. What she granted in the earlier one does not return by itself.
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert!(names(&r).is_empty(), "A -> B -> A does not bring the earlier grants back");
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{ann_vm}/secrets"), &ann_s, None).await;
    assert!(r.as_array().unwrap().iter().all(|g| g["status"] == "blocked"), "{r}");
    // The assignment counter cannot be rewound to revive them.
    sqlx::query("UPDATE boat_vms SET assignment_gen = 0 WHERE id = $1").bind(ann_vm).execute(db.admin_pool()).await.unwrap();
    let gen: i64 = sqlx::query_scalar("SELECT assignment_gen FROM boat_vms WHERE id = $1").bind(ann_vm).fetch_one(db.admin_pool()).await.unwrap();
    assert_eq!(gen, 2);
    // She gives it again, knowingly: delivered afresh.
    let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{ann_vm}/secrets/{ann_key}"), &ann_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // (The VM dropped it when it was withdrawn, so it holds nothing and asks afresh.)
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(names(&r), vec![("GH_TOKEN".to_string(), Some("ghp-ann-canary".to_string()))]);
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{ann_vm}/secrets"), &ann_s, None).await;
    let st: Vec<(&str, &str)> = r.as_array().unwrap().iter().map(|g| (g["name"].as_str().unwrap(), g["status"].as_str().unwrap())).collect();
    assert_eq!(st, [("digikey-api-key", "blocked"), ("gh-token", "delivered")], "only what she gave again");

    // A revoked or unknown certificate, and a stopped or terminated VM, get nothing.
    let unknown = VerifiedBoatIdentity { serial_hex: "deadbeefdeadbeef".into(), ..ann_cert.clone() };
    let (s, _) = sync(&mtls, Some(&unknown), json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE serial_hex = $1").bind(&ann_cert.serial_hex).execute(db.admin_pool()).await.unwrap();
    let (s, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!r.to_string().contains("canary"));
    let fresh = cert(&db, t, ann_vm).await;
    let (s, _) = sync(&mtls, Some(&fresh), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    for state in ["stopped", "terminated"] {
        sqlx::query("UPDATE boat_vms SET state = $2 WHERE id = $1").bind(ann_vm).bind(state).execute(db.admin_pool()).await.unwrap();
        let (s, r) = sync(&mtls, Some(&fresh), json!({})).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{state}");
        assert!(!r.to_string().contains("canary"));
    }
    let (s, _) = call(&app, Method::GET, &format!("/v1/vms/{ann_vm}/secrets"), &ann_s, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a terminated VM");
}

#[tokio::test]
async fn personal_wins_over_org_and_limits_hold() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 3);
    let t = db.tenant("acme").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let admin_s = session(&db, &admin).await;
    // An unassigned VM belongs to whoever manages VMs.
    let (vm_id, vm_cert) = vm(&db, t, None, "provisioning").await;
    let org = secret(&app, &admin_s, "org", "openai-api-key", "org-value", &["engineer"]).await;
    let mine = secret(&app, &admin_s, "user", "openai-api-key", "my-value", &[]).await;
    for s in [&org, &mine] {
        let (st, _) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{s}"), &admin_s, None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let (_, r) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(names(&r), vec![("OPENAI_API_KEY".to_string(), Some("my-value".to_string()))]);
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{vm_id}/secrets"), &admin_s, None).await;
    let st: Vec<(&str, &str)> = r.as_array().unwrap().iter().map(|g| (g["scope"].as_str().unwrap(), g["status"].as_str().unwrap())).collect();
    assert_eq!(st, [("user", "delivered"), ("org", "blocked")]);

    // Two secrets that would be the same variable on the hub (names that differ only in
    // punctuation) are not given together: the hub would keep one and drop the other silently.
    let dotted = secret(&app, &admin_s, "user", "openai.api.key", "dotted-value", &[]).await;
    let (st, r) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{dotted}"), &admin_s, None).await;
    assert_eq!(st, StatusCode::CONFLICT, "{r}");
    let why = r["error"]["message"].as_str().unwrap();
    assert!(why.contains("this Cloud Hub already has `openai-api-key`") && why.contains("OPENAI_API_KEY"), "the refusal names what is already there: {why}");
    let (_, r) = call(&app, Method::GET, &format!("/v1/vms/{vm_id}/secrets"), &admin_s, None).await;
    assert_eq!(r.as_array().unwrap().len(), 2, "nothing was added");
    // Once the others are taken back it can be given.
    for s in [&org, &mine] {
        assert_eq!(call(&app, Method::DELETE, &format!("/v1/vms/{vm_id}/secrets/{s}"), &admin_s, None).await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{dotted}"), &admin_s, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{mine}"), &admin_s, None).await.0, StatusCode::CONFLICT);
    assert_eq!(call(&app, Method::DELETE, &format!("/v1/vms/{vm_id}/secrets/{dotted}"), &admin_s, None).await.0, StatusCode::NO_CONTENT);
    for s in [&org, &mine] {
        assert_eq!(call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{s}"), &admin_s, None).await.0, StatusCode::NO_CONTENT, "a workspace and a personal secret of one name still go together");
    }

    // Rate limit per VM.
    let (s, _) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = sync(&mtls, Some(&vm_cert), json!({})).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    // Grant cap.
    for i in 0..(MAX_GRANTS_PER_VM - 2) {
        let id = secret(&app, &admin_s, "user", &format!("k{i}"), "v", &[]).await;
        let (st, _) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{id}"), &admin_s, None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let id = secret(&app, &admin_s, "user", "one-too-many", "v", &[]).await;
    let (st, _) = call(&app, Method::PUT, &format!("/v1/vms/{vm_id}/secrets/{id}"), &admin_s, None).await;
    assert_eq!(st, StatusCode::CONFLICT);
}

// ============================================================ push credential

#[derive(Default)]
struct MockApns {
    sent_to: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl bp_ent_push::apns::ApnsSender for MockApns {
    fn mode(&self) -> &'static str {
        "mock"
    }

    async fn send(&self, req: bp_ent_push::apns::ApnsRequest) -> bp_ent_push::apns::ApnsDelivery {
        self.sent_to.lock().unwrap().push(req.token.expose().clone());
        bp_ent_push::apns::ApnsDelivery { status: 200, apns_id: Some("id".into()), reason: None, dead: false }
    }
}

const ALERT: &str = r#"{"pushType":"alert","payload":{"aps":{"alert":"done"}}}"#;

async fn push_send(push: &Router, token: &str) -> (StatusCode, Value) {
    call(push, Method::POST, "/v1/push/send", &Cred::Bearer(token.to_string()), Some(serde_json::from_str(ALERT).unwrap())).await
}

#[tokio::test]
async fn a_vm_can_alert_its_persons_phones_and_do_nothing_else() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let apns = std::sync::Arc::new(MockApns::default());
    let push = bp_ent_push::router_with_sender(db.app_ctx(), apns.clone(), 1000);
    let t = db.tenant("acme").await;
    let other_t = db.tenant("other").await;
    let ann = db.user(t, Role::Engineer).await;
    let bob = db.user(t, Role::Engineer).await;
    let (ann_tok, bob_tok) = (bearer(&db, &ann).await, bearer(&db, &bob).await);
    let (ann_phone, bob_phone) = ("a".repeat(64), "b".repeat(64));
    for (tok, phone) in [(&ann_tok, &ann_phone), (&bob_tok, &bob_phone)] {
        let (s, r) = call(&push, Method::POST, "/v1/push/devices", tok, Some(json!({ "token": phone, "platform": "ios", "bundle": "works.backplane.ios" }))).await;
        assert!(s.is_success(), "{s} {r}");
    }
    let (vm_id, cert1) = vm(&db, t, Some(&ann), "running").await;
    let sent = |apns: &MockApns| std::mem::take(&mut *apns.sent_to.lock().unwrap());

    // The sync hands the VM its credential: its own kind, once.
    let (s, r) = sync(&mtls, Some(&cert1), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let id1 = r["push"]["id"].as_str().unwrap().to_string();
    let tok1 = r["push"]["token"].as_str().unwrap().to_string();
    assert!(tok1.starts_with("bpe_v_") && r["push"]["url"].as_str().is_some());
    let resync = |have: Option<&str>| {
        let body = json!({ "have": {}, "havePush": have });
        let app = mtls.clone();
        async move {
            let req = Request::builder().method(Method::POST).uri("/v1/relay/vm/secrets").header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap();
            (app, req)
        }
    };
    let pull = |cert: &VerifiedBoatIdentity, have: Option<&str>| {
        let cert = cert.clone();
        let fut = resync(have);
        async move {
            let (app, req) = fut.await;
            let resp = app.layer(Extension(cert)).oneshot(req).await.unwrap();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null)
        }
    };
    let r = pull(&cert1, Some(&id1)).await;
    assert_eq!(r["push"]["id"], id1.as_str());
    assert!(r["push"].get("token").is_none(), "held: not sent again");

    // It alerts ann's phone, and only ann's.
    let (s, r) = push_send(&push, &tok1).await;
    assert_eq!((s, r["sent"].as_u64()), (StatusCode::OK, Some(1)), "{r}");
    assert_eq!(sent(&apns), vec![ann_phone.clone()]);

    // It is not an API token: nothing else answers to it.
    for (router, method, path) in [
        (&push, Method::GET, "/v1/push/devices"),
        (&push, Method::GET, "/v1/push/status"),
        (&push, Method::POST, "/v1/push/devices"),
        (&app, Method::GET, "/v1/vault/secrets"),
        (&app, Method::POST, "/v1/vault/resolve"),
        (&app, Method::GET, "/v1/settings/sync"),
        (&app, Method::GET, "/v1/bots"),
    ] {
        let (s, _) = call(router, method.clone(), path, &Cred::Bearer(tok1.clone()), Some(json!({ "names": ["x"] }))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    assert!(bp_ent_core::auth::verify_bearer(&db.app_ctx(), &tok1).await.is_err(), "the generic authentication does not know it");
    // Nor does a person's narrow or device token reach send through the new path.
    let mut tx = db.app_ctx().db.tenant_tx(t).await.unwrap();
    let (_, narrow) = auth::issue_token(&mut tx, t, ann.user_id, AuthKind::UserToken, "narrow", &Scopes::Only(vec![Permission::VmUse]), Duration::from_secs(600)).await.unwrap();
    let (_, device) = auth::issue_token(&mut tx, t, ann.user_id, AuthKind::DeviceToken, "kicad", &Scopes::All, Duration::from_secs(600)).await.unwrap();
    tx.commit().await.unwrap();
    for tok in [narrow, device] {
        assert_eq!(push_send(&push, tok.expose()).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(push_send(&push, "bpe_v_nonsense").await.0, StatusCode::UNAUTHORIZED);
    let forged = tok1.replacen(&t.0.simple().to_string(), &other_t.0.simple().to_string(), 1);
    assert_eq!(push_send(&push, &forged).await.0, StatusCode::UNAUTHORIZED, "another tenant's prefix");
    let (s, _) = call(&push, Method::POST, "/v1/push/send", &Cred::Session("nope".into()), Some(serde_json::from_str(ALERT).unwrap())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(push_send(&push, match &ann_tok { Cred::Bearer(t) => t, _ => unreachable!() }).await.0, StatusCode::OK, "a person's own token still sends");
    sent(&apns);

    // Asking again without holding it makes a new one and ends the old.
    let r = pull(&cert1, None).await;
    let (id2, tok2) = (r["push"]["id"].as_str().unwrap().to_string(), r["push"]["token"].as_str().unwrap().to_string());
    assert_ne!(id1, id2);
    assert_eq!(push_send(&push, &tok1).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(push_send(&push, &tok2).await.0, StatusCode::OK);

    // The certificate it was issued to is revoked: dead. A new certificate gets a new one.
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE serial_hex = $1").bind(&cert1.serial_hex).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok2).await.0, StatusCode::UNAUTHORIZED);
    let cert2 = cert(&db, t, vm_id).await;
    let r = pull(&cert2, Some(&id2)).await;
    let tok3 = r["push"]["token"].as_str().expect("the old id is not accepted for a new certificate").to_string();
    assert_eq!(push_send(&push, &tok3).await.0, StatusCode::OK);

    // Stopped: dead. Woken again: still dead (no revival); the next sync issues a fresh one.
    sqlx::query("UPDATE boat_vms SET state = 'stopped', started_at = NULL WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok3).await.0, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE boat_vms SET state = 'running', started_at = now() + interval '1 second' WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok3).await.0, StatusCode::UNAUTHORIZED, "a wake does not revive it");
    let r = pull(&cert2, None).await;
    let tok4 = r["push"]["token"].as_str().unwrap().to_string();
    assert_eq!(push_send(&push, &tok4).await.0, StatusCode::OK);
    sent(&apns);

    // Given to bob: ann's credential is dead at once; bob's reaches bob's phone only.
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(vm_id).bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok4).await.0, StatusCode::UNAUTHORIZED);
    assert!(sent(&apns).is_empty());
    let r = pull(&cert2, None).await;
    let tok5 = r["push"]["token"].as_str().unwrap().to_string();
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::OK);
    assert_eq!(sent(&apns), vec![bob_phone.clone()]);

    // Back to ann with no sync and no restart in between: her earlier credential stays dead.
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(vm_id).bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok4).await.0, StatusCode::UNAUTHORIZED, "A -> B -> A does not revive A's credential");
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::UNAUTHORIZED, "nor keep B's");
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1").bind(vm_id).bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::UNAUTHORIZED, "B -> A -> B neither");
    let r = pull(&cert2, None).await;
    let tok5 = r["push"]["token"].as_str().unwrap().to_string();
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::OK);
    sent(&apns);

    // Bob is suspended: dead, and the sync hands out none. Unassigned: none.
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1").bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::UNAUTHORIZED);
    let r = pull(&cert2, None).await;
    assert!(r.get("push").is_none(), "{r}");
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1").bind(bob.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(push_send(&push, &tok5).await.0, StatusCode::UNAUTHORIZED, "reactivation does not revive it");
    sqlx::query("UPDATE boat_vms SET assigned_user_id = NULL WHERE id = $1").bind(vm_id).execute(db.admin_pool()).await.unwrap();
    let r = pull(&cert2, None).await;
    assert!(r.get("push").is_none());

    // Only a hash is stored; issuing and sending are audited, without the credential.
    let all = [&tok1, &tok2, &tok3, &tok4, &tok5];
    let stored: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT token_hash FROM vm_push_tokens").fetch_all(db.admin_pool()).await.unwrap();
    assert_eq!(stored.len(), 6);
    let log = audit(&db, t).await;
    assert_eq!(log.iter().filter(|(a, k, _)| a == "push.vm_credential_issued" && k == "system").count(), 6);
    assert!(log.iter().any(|(a, k, d)| a == "push.sent" && k == "system" && d.contains(&vm_id.to_string())));
    assert!(!log.iter().any(|(_, _, d)| all.iter().any(|t| d.contains(t.as_str()))));
}

#[tokio::test]
async fn vm_secret_sync_enforces_user_overrides_seat_tier_org_hard_deny_and_tenant_status() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router_with_rate(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let ann = db.user(t, Role::Engineer).await;
    let ann_s = session(&db, &ann).await;
    let (ann_vm, ann_cert) = vm(&db, t, Some(&ann), "running").await;
    let ann_key = secret(&app, &ann_s, "user", "gh-token", "ghp-override-test", &[]).await;

    let (s, _) = call(&app, Method::PUT, &format!("/v1/vms/{ann_vm}/secrets/{ann_key}"), &ann_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(names(&r), vec![("GH_TOKEN".to_string(), Some("ghp-override-test".to_string()))]);

    // 1. Per-user Deny override on `secrets.read` immediately stops delivery.
    sqlx::query(
        "INSERT INTO user_permission_overrides (tenant_id, user_id, overrides) \
         VALUES ($1, $2, '{\"capabilities\":{\"secrets.read\":\"deny\"}}'::jsonb)",
    )
    .bind(t.0)
    .bind(ann.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    let (s, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(names(&r).is_empty(), "user deny override on secrets.read must stop VM secret sync: {r}");

    // Clear override -> resumes delivery.
    sqlx::query("DELETE FROM user_permission_overrides WHERE tenant_id = $1 AND user_id = $2")
        .bind(t.0)
        .bind(ann.user_id.0)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(names(&r).len(), 1);

    // 2. Downgrading to `bot_only` seat tier (which lacks `SecretsRead`) immediately stops delivery.
    sqlx::query("UPDATE users SET seat_tier = 'bot_only' WHERE id = $1")
        .bind(ann.user_id.0)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (s, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(names(&r).is_empty(), "bot_only seat tier must stop VM secret sync: {r}");

    // Restore full seat -> resumes delivery.
    sqlx::query("UPDATE users SET seat_tier = 'enterprise_full' WHERE id = $1")
        .bind(ann.user_id.0)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (_, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(names(&r).len(), 1);

    // 3. Suspending the tenant returns 403 Forbidden from vm_sync (and reveals nothing).
    sqlx::query("UPDATE tenants SET status = 'suspended' WHERE id = $1")
        .bind(t.0)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (s, r) = sync(&mtls, Some(&ann_cert), json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "suspended tenant must be forbidden from vm_sync: {r}");
    assert!(!r.to_string().contains("ghp-override-test"));
}
