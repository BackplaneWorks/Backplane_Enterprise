//! Boundaries of the credential handoff to a remote hub (VM):
//! - the browser routes that give and take back a credential, and the push
//!   route (which authenticates in its own handler since it also takes the
//!   VM's push credential), still enforce the cookie rules: no CSRF header or
//!   a foreign Origin is refused, and a session token is not an API key;
//! - the two new tables are invisible and unwritable across tenants for the
//!   runtime role, with or without a tenant set.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{AuthKind, Role};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

const COOKIE: &str = "__Host-bpe_session";

enum As<'a> {
    /// The portal: cookie + Origin + CSRF header.
    Portal(&'a str),
    /// A cookie sent by a page on another site: no custom header can be set.
    CookieNoCsrf(&'a str),
    /// The CSRF header present, but from another origin.
    CookieOtherOrigin(&'a str),
    /// A cookie with no Origin at all on a state-changing request.
    CookieNoOrigin(&'a str),
    Bearer(&'a str),
}

async fn call(app: &Router, method: Method, path: &str, who: As<'_>, body: Option<Value>) -> StatusCode {
    let mut b = Request::builder().method(method).uri(path);
    b = match who {
        As::Portal(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header(header::ORIGIN, TEST_ORIGIN).header("x-bp-csrf", "1"),
        As::CookieNoCsrf(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header(header::ORIGIN, TEST_ORIGIN),
        As::CookieOtherOrigin(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header(header::ORIGIN, "https://evil.example").header("x-bp-csrf", "1"),
        As::CookieNoOrigin(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header("x-bp-csrf", "1"),
        As::Bearer(t) => b.header(header::AUTHORIZATION, format!("Bearer {t}")),
    };
    let req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    status
}

struct NoApns;

#[async_trait::async_trait]
impl bp_ent_push::apns::ApnsSender for NoApns {
    fn mode(&self) -> &'static str {
        "mock"
    }

    async fn send(&self, _req: bp_ent_push::apns::ApnsRequest) -> bp_ent_push::apns::ApnsDelivery {
        bp_ent_push::apns::ApnsDelivery { status: 200, apns_id: None, reason: None, dead: false }
    }
}

async fn db() -> Option<TestDb> {
    TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), bp_ent_workspace::migrator()]).await
}

async fn running_vm(db: &TestDb, tenant: bp_ent_core::TenantId, owner: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) VALUES ($1, $2, 'hub', $3, 'running', now())")
        .bind(id)
        .bind(tenant.0)
        .bind(owner)
        .execute(db.admin_pool())
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn handing_a_credential_to_a_vm_keeps_the_cookie_rules() {
    let Some(db) = db().await else { return };
    let app = bp_ent_workspace::router_with_limits(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let ann = db.user(t, Role::Engineer).await;
    let session = db.token(&ann, AuthKind::Session).await;
    let vm = running_vm(&db, t, ann.user_id.0).await;
    let s = call(&app, Method::POST, "/v1/vault/secrets", As::Portal(&session), Some(json!({ "scope": "user", "name": "gh-token", "value": "v" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let secret: Uuid = sqlx::query_scalar("SELECT id FROM vault_secrets").fetch_one(db.admin_pool()).await.unwrap();
    let path = format!("/v1/vms/{vm}/secrets/{secret}");
    let granted = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vm_secret_grants").fetch_one(db.admin_pool()).await.unwrap() };

    // Giving: a cross-site request carrying the cookie changes nothing.
    assert_eq!(call(&app, Method::PUT, &path, As::CookieNoCsrf(&session), None).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::PUT, &path, As::CookieOtherOrigin(&session), None).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::PUT, &path, As::CookieNoOrigin(&session), None).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::PUT, &path, As::Bearer(&session), None).await, StatusCode::UNAUTHORIZED, "a session token is not an API key");
    assert_eq!(granted().await, 0);
    assert_eq!(call(&app, Method::PUT, &path, As::Portal(&session), None).await, StatusCode::NO_CONTENT);
    assert_eq!(granted().await, 1);

    // Taking back: the same.
    assert_eq!(call(&app, Method::DELETE, &path, As::CookieNoCsrf(&session), None).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::DELETE, &path, As::CookieOtherOrigin(&session), None).await, StatusCode::FORBIDDEN);
    assert_eq!(granted().await, 1);
    assert_eq!(call(&app, Method::DELETE, &path, As::Portal(&session), None).await, StatusCode::NO_CONTENT);
    assert_eq!(granted().await, 0);
}

/// `/v1/push/send` left the shared authentication layer (it also takes a
/// VM's push credential). It must not have left the cookie rules behind.
#[tokio::test]
async fn push_send_outside_the_shared_layer_still_checks_csrf_and_origin() {
    let Some(db) = db().await else { return };
    let push = bp_ent_push::router_with_sender(db.app_ctx(), std::sync::Arc::new(NoApns), 1000);
    let t = db.tenant("acme").await;
    let ann = db.user(t, Role::Engineer).await;
    let session = db.token(&ann, AuthKind::Session).await;
    let token = db.token(&ann, AuthKind::UserToken).await;
    let alert = || Some(json!({ "pushType": "alert", "payload": { "aps": { "alert": "x" } } }));
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::CookieNoCsrf(&session), alert()).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::CookieOtherOrigin(&session), alert()).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::CookieNoOrigin(&session), alert()).await, StatusCode::FORBIDDEN);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::Bearer(&session), alert()).await, StatusCode::UNAUTHORIZED, "a session token is not an API key");
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::Bearer("bpe_v_"), alert()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::Bearer(""), alert()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::Portal(&session), alert()).await, StatusCode::OK);
    assert_eq!(call(&push, Method::POST, "/v1/push/send", As::Bearer(&token), alert()).await, StatusCode::OK);
    // The other push routes are still behind the shared layer.
    assert_eq!(call(&push, Method::POST, "/v1/push/devices", As::CookieNoCsrf(&session), Some(json!({}))).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn vm_grants_and_push_credentials_do_not_cross_tenants_in_the_database() {
    let Some(db) = db().await else { return };
    let (a, b) = (db.tenant("acme").await, db.tenant("beta").await);
    let (ann, bea) = (db.user(a, Role::Engineer).await, db.user(b, Role::Engineer).await);
    let (vm_a, vm_b) = (running_vm(&db, a, ann.user_id.0).await, running_vm(&db, b, bea.user_id.0).await);
    // Fixtures as the owner (RLS bypassed): one grant and one push credential in tenant B.
    let secret_b = Uuid::new_v4();
    sqlx::query("INSERT INTO vault_secrets (id, tenant_id, scope, owner_user_id, name, value_enc, value_len, created_by, updated_by) VALUES ($1, $2, 'user', $3, 'k', '\\x00', 1, $3, $3)")
        .bind(secret_b)
        .bind(b.0)
        .bind(bea.user_id.0)
        .execute(db.admin_pool())
        .await
        .unwrap();
    sqlx::query("INSERT INTO vm_secret_grants (tenant_id, vm_id, secret_id, granted_by) VALUES ($1, $2, $3, $4)").bind(b.0).bind(vm_b).bind(secret_b).bind(bea.user_id.0).execute(db.admin_pool()).await.unwrap();
    sqlx::query("INSERT INTO vm_push_tokens (id, tenant_id, vm_id, user_id, cert_serial, vm_started_at, assignment_gen, token_hash, expires_at) VALUES ($1, $2, $3, $4, 'aabbccdd00112233', now(), 0, sha256('x'), now() + interval '1 hour')")
        .bind(Uuid::new_v4())
        .bind(b.0)
        .bind(vm_b)
        .bind(bea.user_id.0)
        .execute(db.admin_pool())
        .await
        .unwrap();

    // As the runtime role inside tenant A: tenant B's rows do not exist.
    let mut tx = db.app_ctx().db.tenant_tx(a).await.unwrap();
    for table in ["vm_secret_grants", "vm_push_tokens"] {
        let seen: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}")).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(seen, 0, "{table} leaks across tenants");
        let touched = sqlx::query(&format!("DELETE FROM {table}")).execute(&mut *tx).await.unwrap().rows_affected();
        assert_eq!(touched, 0, "{table} can be deleted across tenants");
    }
    let revoked = sqlx::query("UPDATE vm_push_tokens SET revoked_at = NULL, expires_at = now() + interval '1 day'").execute(&mut *tx).await.unwrap().rows_affected();
    assert_eq!(revoked, 0);
    tx.rollback().await.unwrap();

    // Nor can tenant A write a row that belongs to (or points into) tenant B.
    for (what, sql) in [
        ("a grant filed under tenant B", "INSERT INTO vm_secret_grants (tenant_id, vm_id, secret_id, granted_by) VALUES ($2, $3, $4, $5)"),
        ("a grant in tenant A pointing at tenant B's secret", "INSERT INTO vm_secret_grants (tenant_id, vm_id, secret_id, granted_by) VALUES ($1, $3, $4, $6)"),
    ] {
        let mut tx = db.app_ctx().db.tenant_tx(a).await.unwrap();
        let r = sqlx::query(sql).bind(a.0).bind(b.0).bind(if what.starts_with("a grant in") { vm_a } else { vm_b }).bind(secret_b).bind(bea.user_id.0).bind(ann.user_id.0).execute(&mut *tx).await;
        assert!(r.is_err(), "{what} was accepted");
    }
    let mut tx = db.app_ctx().db.tenant_tx(a).await.unwrap();
    let r = sqlx::query("INSERT INTO vm_push_tokens (id, tenant_id, vm_id, user_id, cert_serial, vm_started_at, assignment_gen, token_hash, expires_at) VALUES ($1, $2, $3, $4, 'aabbccdd00112233', now(), 0, sha256('y'), now() + interval '1 hour')")
        .bind(Uuid::new_v4())
        .bind(b.0)
        .bind(vm_b)
        .bind(bea.user_id.0)
        .execute(&mut *tx)
        .await;
    assert!(r.is_err(), "a push credential filed under tenant B was accepted");

    // Still there, untouched.
    for table in ["vm_secret_grants", "vm_push_tokens"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE tenant_id = $1")).bind(b.0).fetch_one(db.admin_pool()).await.unwrap();
        assert_eq!(n, 1, "{table}");
    }
}
