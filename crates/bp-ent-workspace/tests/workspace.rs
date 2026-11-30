//! Database-backed tests for settings sync, the vault and shared org bots:
//! per-user and cross-tenant isolation, encryption at rest, RBAC, audit,
//! rate limiting, the LLM policy and the external-MCP approval gate.

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use bp_ent_core::rbac::Scopes;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{auth, policy, AuthKind, Permission, Principal, Role};
use bp_ent_workspace::{migrator, router_with_limits};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

const COOKIE: &str = "__Host-bpe_session";

#[derive(Clone)]
enum Cred {
    /// Browser session: cookie + Origin + CSRF header.
    Session(String),
    Bearer(String),
}

struct Reply {
    status: StatusCode,
    json: Value,
    headers: HeaderMap,
}

async fn send(app: &Router, method: Method, path: &str, cred: &Cred, body: Option<Value>, extra: &[(&str, &str)]) -> Reply {
    let mut b = Request::builder().method(method).uri(path);
    b = match cred {
        Cred::Session(t) => b.header(header::COOKIE, format!("{COOKIE}={t}")).header(header::ORIGIN, TEST_ORIGIN).header("x-bp-csrf", "1"),
        Cred::Bearer(t) => b.header(header::AUTHORIZATION, format!("Bearer {t}")),
    };
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let req = match body {
        Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    Reply { status, json: serde_json::from_slice(&bytes).unwrap_or(Value::Null), headers }
}

async fn call(app: &Router, method: Method, path: &str, cred: &Cred, body: Option<Value>) -> (StatusCode, Value) {
    let r = send(app, method, path, cred, body, &[]).await;
    (r.status, r.json)
}

async fn session(db: &TestDb, p: &Principal) -> Cred {
    Cred::Session(db.token(p, AuthKind::Session).await)
}

async fn bearer(db: &TestDb, p: &Principal) -> Cred {
    Cred::Bearer(db.token(p, AuthKind::UserToken).await)
}

async fn scoped(db: &TestDb, p: &Principal, kind: AuthKind, scopes: Vec<Permission>) -> Cred {
    let mut tx = db.app_ctx().db.tenant_tx(p.tenant_id).await.unwrap();
    let (_, tok) = auth::issue_token(&mut tx, p.tenant_id, p.user_id, kind, "scoped", &Scopes::Only(scopes), Duration::from_secs(600)).await.unwrap();
    tx.commit().await.unwrap();
    Cred::Bearer(tok.expose().clone())
}

async fn audit_actions(db: &TestDb, tenant: bp_ent_core::TenantId) -> Vec<(String, String)> {
    sqlx::query_as::<_, (String, String)>("SELECT action, details::text FROM audit_log WHERE tenant_id = $1 ORDER BY seq")
        .bind(tenant.0)
        .fetch_all(db.admin_pool())
        .await
        .unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ================================================================ settings

#[tokio::test]
async fn settings_backup_restore_and_multi_device_sync() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 60);
    let t = db.tenant("acme").await;
    let alice = db.user(t, Role::Engineer).await;
    let laptop = bearer(&db, &alice).await;

    // Nothing yet.
    let (s, st) = call(&app, Method::GET, "/v1/settings/sync", &laptop, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(st["latest"], Value::Null);
    assert_eq!(st["snapshotCount"], 0);
    let (s, _) = call(&app, Method::GET, "/v1/settings/snapshots/latest", &laptop, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // First backup.
    let v1 = json!({ "theme": "dark", "editor": { "font": 13, "marker-canary": "zebra-quartz-1" }, "maxTokens": 4096 });
    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &laptop, Some(json!({ "settings": v1, "deviceLabel": "laptop", "clientVersion": "1.4.0" }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["created"], true);
    let sha1 = r["snapshot"]["sha256"].as_str().unwrap().to_string();
    let id1 = r["snapshot"]["id"].as_str().unwrap().to_string();
    assert_eq!(r["snapshot"]["deviceLabel"], "laptop");
    assert_eq!(r["snapshot"]["keyCount"], 3);

    // Same content again (keys in another order): nothing new is stored.
    let v1_reordered = json!({ "maxTokens": 4096, "editor": { "marker-canary": "zebra-quartz-1", "font": 13 }, "theme": "dark" });
    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &laptop, Some(json!({ "settings": v1_reordered }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["created"], false);
    assert_eq!(r["snapshot"]["id"], id1.as_str());

    // Stored encrypted: the row holds no plaintext.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT payload_enc FROM settings_snapshots WHERE id = $1::uuid").bind(&id1).fetch_one(db.admin_pool()).await.unwrap();
    assert!(!contains(&enc, b"zebra-quartz-1"), "settings must be encrypted at rest");

    // Pull, with ETag.
    let r = send(&app, Method::GET, "/v1/settings/snapshots/latest", &laptop, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["settings"], v1);
    let etag = r.headers.get(header::ETAG).unwrap().to_str().unwrap().to_string();
    assert_eq!(etag, format!("\"{sha1}\""));
    let r = send(&app, Method::GET, "/v1/settings/snapshots/latest", &laptop, None, &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);

    // A second device (same person) moves the head.
    let desktop = bearer(&db, &alice).await;
    let v2 = json!({ "theme": "light", "editor": { "font": 14 } });
    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &desktop, Some(json!({ "settings": v2, "deviceLabel": "desktop", "baseSha": sha1 }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let sha2 = r["snapshot"]["sha256"].as_str().unwrap().to_string();

    // The laptop, still on v1, is told to pull first.
    let v3 = json!({ "theme": "dark", "editor": { "font": 15 } });
    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &laptop, Some(json!({ "settings": v3, "baseSha": sha1 }))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{r}");
    let (s, _) = call(&app, Method::POST, "/v1/settings/snapshots", &laptop, Some(json!({ "settings": v3, "baseSha": "nope" }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(&app, Method::POST, "/v1/settings/snapshots", &laptop, Some(json!({ "settings": v3, "baseSha": sha2 }))).await;
    assert_eq!(s, StatusCode::CREATED);

    // Restore the first snapshot: it becomes the head again, as a new row.
    let (s, r) = call(&app, Method::POST, &format!("/v1/settings/snapshots/{id1}/restore"), &laptop, None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["settings"], v1);
    assert_eq!(r["origin"], "restore");
    assert_eq!(r["restoredFrom"], id1.as_str());
    assert_ne!(r["id"], id1.as_str());
    let (_, latest) = call(&app, Method::GET, "/v1/settings/snapshots/latest", &desktop, None).await;
    assert_eq!(latest["settings"], v1);
    // Restoring what is already the head adds nothing.
    let (_, list_before) = call(&app, Method::GET, "/v1/settings/snapshots", &laptop, None).await;
    let (s, _) = call(&app, Method::POST, &format!("/v1/settings/snapshots/{id1}/restore"), &laptop, None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, list) = call(&app, Method::GET, "/v1/settings/snapshots", &laptop, None).await;
    assert_eq!(list.as_array().unwrap().len(), list_before.as_array().unwrap().len());
    assert_eq!(list.as_array().unwrap().len(), 4);
    assert!(list[0]["seq"].as_i64() > list[1]["seq"].as_i64(), "newest first");
    assert!(list[0].get("settings").is_none(), "lists carry metadata only");

    // Pin, annotate, delete.
    let (s, r) = call(&app, Method::PATCH, &format!("/v1/settings/snapshots/{id1}"), &laptop, Some(json!({ "pinned": true, "note": "known good" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["pinned"], true);
    assert_eq!(r["note"], "known good");
    let (s, _) = call(&app, Method::DELETE, &format!("/v1/settings/snapshots/{id1}"), &laptop, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::GET, &format!("/v1/settings/snapshots/{id1}"), &laptop, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let actions: Vec<String> = audit_actions(&db, t).await.into_iter().map(|a| a.0).collect();
    for want in ["settings.backed_up", "settings.restored", "settings.snapshot_deleted"] {
        assert!(actions.iter().any(|a| a == want), "missing audit action {want}: {actions:?}");
    }
    let all_details: String = audit_actions(&db, t).await.into_iter().map(|a| a.1).collect();
    assert!(!all_details.contains("zebra-quartz-1"), "audit must not carry settings content");
    db.cleanup().await;
}

#[tokio::test]
async fn settings_are_private_to_their_owner_and_refuse_credentials() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 60);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let alice = db.user(t, Role::Engineer).await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let mallory = db.user(other, Role::OrgAdmin).await;
    let (a, ad, m) = (bearer(&db, &alice).await, bearer(&db, &admin).await, bearer(&db, &mallory).await);

    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": { "theme": "dark" } }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let id = r["snapshot"]["id"].as_str().unwrap().to_string();

    // Neither the org admin nor another tenant can see, read, change or delete it.
    for cred in [&ad, &m] {
        let (_, list) = call(&app, Method::GET, "/v1/settings/snapshots", cred, None).await;
        assert_eq!(list, json!([]));
        for (method, path, body) in [
            (Method::GET, format!("/v1/settings/snapshots/{id}"), None),
            (Method::PATCH, format!("/v1/settings/snapshots/{id}"), Some(json!({ "pinned": true }))),
            (Method::DELETE, format!("/v1/settings/snapshots/{id}"), None),
            (Method::POST, format!("/v1/settings/snapshots/{id}/restore"), None),
        ] {
            let (s, _) = call(&app, method.clone(), &path, cred, body).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{method} {path}");
        }
        let (s, _) = call(&app, Method::GET, "/v1/settings/snapshots/latest", cred, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    // Device tokens and scope-limited tokens never reach settings.
    let device = scoped(&db, &alice, AuthKind::DeviceToken, vec![Permission::PartsRead]).await;
    let narrow = scoped(&db, &alice, AuthKind::UserToken, vec![Permission::PartsRead]).await;
    for cred in [&device, &narrow] {
        let (s, _) = call(&app, Method::GET, "/v1/settings/snapshots", cred, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // No credentials at all.
    let resp = app.clone().oneshot(Request::builder().uri("/v1/settings/sync").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Credentials do not belong in settings.
    let (s, r) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": { "llm": { "apiKey": "sk-live-123" } } }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(r["error"]["message"].as_str().unwrap().contains("llm.apiKey"), "{r}");
    assert!(!r.to_string().contains("sk-live-123"), "the refused value is not echoed");
    for bad in [json!([1]), json!("x"), Value::Null] {
        let (s, _) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": bad }))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }
    db.cleanup().await;
}

#[tokio::test]
async fn settings_history_is_capped_but_pinned_snapshots_survive() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 60);
    let t = db.tenant("acme").await;
    let alice = db.user(t, Role::Engineer).await;
    let a = bearer(&db, &alice).await;

    let (_, r) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": { "n": -1 }, "pinned": true }))).await;
    let pinned_id = r["snapshot"]["id"].as_str().unwrap().to_string();
    let n = bp_ent_workspace::settings::USER_HISTORY + 5;
    for i in 0..n {
        let (s, _) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": { "n": i } }))).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (_, list) = call(&app, Method::GET, "/v1/settings/snapshots", &a, None).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len() as i64, bp_ent_workspace::settings::USER_HISTORY + 1);
    assert!(list.iter().any(|s| s["id"] == pinned_id.as_str()), "pinned snapshot kept");
    let (_, latest) = call(&app, Method::GET, "/v1/settings/snapshots/latest", &a, None).await;
    assert_eq!(latest["settings"]["n"], n - 1);
    db.cleanup().await;
}

#[tokio::test]
async fn org_baseline_is_admin_published_and_locks_keys() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 60);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let alice = db.user(t, Role::Engineer).await;
    let outsider = db.user(other, Role::OrgAdmin).await;
    let admin_s = session(&db, &admin).await;
    let admin_tok = bearer(&db, &admin).await;
    let alice_s = session(&db, &alice).await;
    let a = bearer(&db, &alice).await;
    let o = bearer(&db, &outsider).await;

    let (s, _) = call(&app, Method::GET, "/v1/settings/baseline", &a, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let baseline = json!({ "settings": { "llm": { "provider": "anthropic", "zdr": true }, "theme": "dark", "telemetry": false }, "lockedKeys": ["llm.provider", "telemetry"], "note": "2026 defaults" });
    // An engineer cannot publish; an admin's API token cannot either (a person must).
    let (s, _) = call(&app, Method::PUT, "/v1/settings/baseline", &alice_s, Some(baseline.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::PUT, "/v1/settings/baseline", &admin_tok, Some(baseline.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Locked keys must exist and be well-formed.
    let (s, _) = call(&app, Method::PUT, "/v1/settings/baseline", &admin_s, Some(json!({ "settings": { "a": 1 }, "lockedKeys": ["b"] }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(&app, Method::PUT, "/v1/settings/baseline", &admin_s, Some(json!({ "settings": { "a": 1 }, "lockedKeys": ["a..b"] }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, r) = call(&app, Method::PUT, "/v1/settings/baseline", &admin_s, Some(baseline)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["scope"], "org");
    assert_eq!(r["lockedKeys"], json!(["llm.provider", "telemetry"]));
    assert_eq!(r["publishedBy"], admin.email.as_str());

    // Everyone in the org reads it; another org does not.
    let (s, r) = call(&app, Method::GET, "/v1/settings/baseline", &a, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["settings"]["theme"], "dark");
    assert_eq!(r["publishedBy"], admin.email.as_str());
    let (s, _) = call(&app, Method::GET, "/v1/settings/baseline", &o, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The baseline is not one of the admin's personal snapshots.
    let (_, list) = call(&app, Method::GET, "/v1/settings/snapshots", &admin_tok, None).await;
    assert_eq!(list, json!([]));

    // Effective settings: the person's choices win, except the locked keys.
    let (s, _) = call(&app, Method::POST, "/v1/settings/snapshots", &a, Some(json!({ "settings": { "theme": "light", "llm": { "provider": "openai", "model": "m" }, "telemetry": true } }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, eff) = call(&app, Method::GET, "/v1/settings/effective", &a, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(eff["settings"], json!({ "theme": "light", "llm": { "provider": "anthropic", "zdr": true, "model": "m" }, "telemetry": false }));
    assert_eq!(eff["lockedKeys"], json!(["llm.provider", "telemetry"]));
    let (_, st) = call(&app, Method::GET, "/v1/settings/sync", &a, None).await;
    assert_eq!(st["baseline"]["note"], "2026 defaults");

    // Removing it.
    let (s, _) = call(&app, Method::DELETE, "/v1/settings/baseline", &alice_s, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::DELETE, "/v1/settings/baseline", &admin_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, eff) = call(&app, Method::GET, "/v1/settings/effective", &a, None).await;
    assert_eq!(eff["settings"]["telemetry"], true);
    db.cleanup().await;
}

// =================================================================== vault

#[tokio::test]
async fn vault_shares_org_secrets_by_role_and_keeps_personal_ones_private() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let eng = db.user(t, Role::Engineer).await;
    let buyer = db.user(t, Role::Purchasing).await;
    let guest = db.user(t, Role::ExternalReviewer).await;
    let outsider = db.user(other, Role::OrgAdmin).await;
    let admin_s = session(&db, &admin).await;
    let admin_tok = bearer(&db, &admin).await;
    let eng_s = session(&db, &eng).await;
    let eng_tok = bearer(&db, &eng).await;
    let buyer_tok = bearer(&db, &buyer).await;
    let guest_s = session(&db, &guest).await;
    let outsider_s = session(&db, &outsider).await;

    // Org secrets: created by an admin, in the browser.
    let body = json!({ "scope": "org", "name": "digikey-api-key", "value": "dk-s3cret-canary-771", "description": "Distributor API", "allowedRoles": ["engineer"] });
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &eng_s, Some(body.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "engineers cannot create org secrets");
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &admin_tok, Some(body.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "an admin's token cannot create org secrets");
    let (s, r) = call(&app, Method::POST, "/v1/vault/secrets", &admin_s, Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert!(!r.to_string().contains("dk-s3cret-canary-771"), "create does not echo the value");
    assert_eq!(r["version"], 1);
    assert_eq!(r["valueLength"], 20);
    assert_eq!(r["canManage"], true);
    let org_id = r["id"].as_str().unwrap().to_string();
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &admin_s, Some(body)).await;
    assert_eq!(s, StatusCode::CONFLICT, "names are unique per scope");
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &admin_s, Some(json!({ "scope": "org", "name": "x", "value": "v", "allowedRoles": ["external_reviewer"] }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "guests cannot be given secrets");
    for bad in ["Bad Name", "", "-x"] {
        let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &admin_s, Some(json!({ "scope": "org", "name": bad, "value": "v" }))).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad:?}");
    }

    // Encrypted at rest.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT value_enc FROM vault_secrets WHERE id = $1::uuid").bind(&org_id).fetch_one(db.admin_pool()).await.unwrap();
    assert!(!contains(&enc, b"dk-s3cret-canary-771"));

    // Listing never carries values and shows only what the caller could reveal.
    let (s, list) = call(&app, Method::GET, "/v1/vault/secrets", &eng_tok, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(list[0].get("value").is_none());
    assert_eq!(list[0]["canManage"], false);
    let (_, list) = call(&app, Method::GET, "/v1/vault/secrets", &buyer_tok, None).await;
    assert_eq!(list, json!([]), "purchasing is not in allowedRoles: the name does not leak");
    let (s, _) = call(&app, Method::GET, "/v1/vault/secrets", &guest_s, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "guests have no vault");
    let (_, list) = call(&app, Method::GET, "/v1/vault/secrets", &outsider_s, None).await;
    assert_eq!(list, json!([]), "another tenant sees nothing");

    // Reveal: the shared role and admins, nobody else.
    let reveal = format!("/v1/vault/secrets/{org_id}/reveal");
    let (s, r) = call(&app, Method::POST, &reveal, &eng_tok, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["value"], "dk-s3cret-canary-771");
    let (s, r) = call(&app, Method::POST, &reveal, &admin_tok, None).await;
    assert_eq!((s, r["value"].as_str()), (StatusCode::OK, Some("dk-s3cret-canary-771")));
    for cred in [&buyer_tok, &outsider_s] {
        let (s, _) = call(&app, Method::POST, &reveal, cred, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(&app, Method::GET, &format!("/v1/vault/secrets/{org_id}"), cred, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }
    let (s, _) = call(&app, Method::POST, &reveal, &guest_s, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Token scopes: `secrets:read` is needed; a device token never works.
    let narrow = scoped(&db, &eng, AuthKind::UserToken, vec![Permission::PartsRead]).await;
    let (s, _) = call(&app, Method::POST, &reveal, &narrow, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let reader = scoped(&db, &eng, AuthKind::UserToken, vec![Permission::SecretsRead]).await;
    let (s, _) = call(&app, Method::POST, &reveal, &reader, None).await;
    assert_eq!(s, StatusCode::OK);
    let device = scoped(&db, &eng, AuthKind::DeviceToken, vec![Permission::SecretsRead]).await;
    let (s, _) = call(&app, Method::POST, &reveal, &device, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Only managers change an org secret; the shared role cannot widen or rotate it.
    let patch = format!("/v1/vault/secrets/{org_id}");
    let (s, _) = call(&app, Method::PATCH, &patch, &eng_s, Some(json!({ "allowedRoles": ["engineer", "purchasing"] }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::DELETE, &patch, &eng_s, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::PATCH, &patch, &outsider_s, Some(json!({ "value": "pwned" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "value": "dk-rotated-canary-772", "allowedRoles": ["engineer", "purchasing"] }))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["version"], 2);
    assert!(!r.to_string().contains("dk-rotated-canary-772"));
    let (s, r) = call(&app, Method::POST, &reveal, &buyer_tok, None).await;
    assert_eq!((s, r["value"].as_str(), r["version"].as_i64()), (StatusCode::OK, Some("dk-rotated-canary-772"), Some(2)));

    // Personal secrets: any member, any credential of theirs; nobody else, not even the admin.
    let (s, r) = call(&app, Method::POST, "/v1/vault/secrets", &eng_tok, Some(json!({ "scope": "user", "name": "digikey-api-key", "value": "mine-canary-900" }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let mine = r["id"].as_str().unwrap().to_string();
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &eng_tok, Some(json!({ "scope": "user", "name": "x", "value": "v", "allowedRoles": ["engineer"] }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, list) = call(&app, Method::GET, "/v1/vault/secrets", &admin_s, None).await;
    assert!(list.as_array().unwrap().iter().all(|x| x["id"] != mine.as_str()), "admins do not see personal secrets");
    for (method, path, body) in [
        (Method::POST, format!("/v1/vault/secrets/{mine}/reveal"), None),
        (Method::GET, format!("/v1/vault/secrets/{mine}"), None),
        (Method::PATCH, format!("/v1/vault/secrets/{mine}"), Some(json!({ "value": "x" }))),
        (Method::DELETE, format!("/v1/vault/secrets/{mine}"), None),
    ] {
        let (s, _) = call(&app, method.clone(), &path, &admin_s, body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method} {path}");
    }

    // Resolve by name: personal wins over org; unknown and forbidden look alike.
    let (s, r) = call(&app, Method::POST, "/v1/vault/resolve", &eng_tok, Some(json!({ "names": ["digikey-api-key", "nope"] }))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["secrets"][0]["value"], "mine-canary-900");
    assert_eq!(r["secrets"][0]["scope"], "user");
    assert_eq!(r["missing"], json!(["nope"]));
    let (_, r) = call(&app, Method::POST, "/v1/vault/resolve", &buyer_tok, Some(json!({ "names": ["digikey-api-key"] }))).await;
    assert_eq!(r["secrets"][0]["value"], "dk-rotated-canary-772");
    let (_, r) = call(&app, Method::POST, "/v1/vault/resolve", &outsider_s, Some(json!({ "names": ["digikey-api-key"] }))).await;
    assert_eq!(r["secrets"], json!([]));
    assert_eq!(r["missing"], json!(["digikey-api-key"]));
    let (s, _) = call(&app, Method::POST, "/v1/vault/resolve", &eng_tok, Some(json!({ "names": [] }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // The owner rotates and deletes their own.
    let (s, r) = call(&app, Method::PATCH, &format!("/v1/vault/secrets/{mine}"), &eng_tok, Some(json!({ "value": "mine-2" }))).await;
    assert_eq!((s, r["version"].as_i64()), (StatusCode::OK, Some(2)));
    let (s, _) = call(&app, Method::DELETE, &format!("/v1/vault/secrets/{mine}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::DELETE, &patch, &admin_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Audit: every reveal is recorded, and no entry holds a value.
    let log = audit_actions(&db, t).await;
    let count = |a: &str| log.iter().filter(|(x, _)| x == a).count();
    assert_eq!(count("vault.secret_created"), 2);
    assert_eq!(count("vault.secret_rotated"), 2);
    assert_eq!(count("vault.secret_deleted"), 2);
    assert_eq!(count("vault.secret_revealed"), 6, "{log:?}");
    let all: String = log.iter().map(|(_, d)| d.as_str()).collect();
    for canary in ["dk-s3cret-canary-771", "dk-rotated-canary-772", "mine-canary-900", "mine-2"] {
        assert!(!all.contains(canary), "audit log leaked a secret value");
    }
    assert!(audit_actions(&db, other).await.iter().all(|(a, _)| !a.starts_with("vault.")), "failed cross-tenant attempts leave no trace in the other org");
    db.cleanup().await;
}

#[tokio::test]
async fn vault_reveals_are_rate_limited_per_person() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let app = router_with_limits(db.app_ctx(), 3);
    let t = db.tenant("acme").await;
    let eng = db.user(t, Role::Engineer).await;
    let other = db.user(t, Role::Engineer).await;
    let (e, o) = (bearer(&db, &eng).await, bearer(&db, &other).await);
    let (_, r) = call(&app, Method::POST, "/v1/vault/secrets", &e, Some(json!({ "scope": "user", "name": "k", "value": "v" }))).await;
    let reveal = format!("/v1/vault/secrets/{}/reveal", r["id"].as_str().unwrap());
    for _ in 0..3 {
        let (s, _) = call(&app, Method::POST, &reveal, &e, None).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, _) = call(&app, Method::POST, &reveal, &e, None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // A batch counts once per name.
    let (s, _) = call(&app, Method::POST, "/v1/vault/resolve", &o, Some(json!({ "names": ["a", "b", "c", "d"] }))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    db.cleanup().await;
}

#[tokio::test]
async fn vault_values_survive_a_key_rotation() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);
    let t = db.tenant("acme").await;
    let eng = db.user(t, Role::Engineer).await;
    let e = bearer(&db, &eng).await;
    let (_, r) = call(&app, Method::POST, "/v1/vault/secrets", &e, Some(json!({ "scope": "user", "name": "old", "value": "before-rotation" }))).await;
    let old = r["id"].as_str().unwrap().to_string();
    let v_before = r["keyVersion"].as_u64().unwrap();
    ctx.cipher.rotate_dek(t).await.unwrap();
    let (_, r) = call(&app, Method::POST, "/v1/vault/secrets", &e, Some(json!({ "scope": "user", "name": "new", "value": "after-rotation" }))).await;
    assert!(r["keyVersion"].as_u64().unwrap() > v_before);
    let (s, r) = call(&app, Method::POST, &format!("/v1/vault/secrets/{old}/reveal"), &e, None).await;
    assert_eq!((s, r["value"].as_str()), (StatusCode::OK, Some("before-rotation")));
    db.cleanup().await;
}

// ==================================================================== bots

#[tokio::test]
async fn bots_follow_llm_policy_roles_and_the_external_mcp_gate() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    let admin2 = db.user(t, Role::OrgAdmin).await;
    let eng = db.user(t, Role::Engineer).await;
    let lib = db.user(t, Role::Librarian).await;
    let buyer = db.user(t, Role::Purchasing).await;
    let outsider = db.user(other, Role::OrgAdmin).await;
    let admin_s = session(&db, &admin).await;
    let admin_tok = bearer(&db, &admin).await;
    let eng_s = session(&db, &eng).await;
    let eng_tok = bearer(&db, &eng).await;
    let lib_tok = bearer(&db, &lib).await;
    let buyer_tok = bearer(&db, &buyer).await;
    let outsider_s = session(&db, &outsider).await;

    let base = json!({
        "handle": "dfm-review", "name": "DFM Review", "description": "Checks boards against fab rules",
        "provider": "anthropic", "model": "claude-fable-5-2", "instructions": "You review PCB layouts. marker-canary-bot-55",
        "tools": ["kicad", "codev"], "allowedRoles": ["engineer"],
    });

    // Who may publish.
    let (s, _) = call(&app, Method::POST, "/v1/bots", &eng_s, Some(base.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::POST, "/v1/bots", &admin_tok, Some(base.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "publishing needs a person, not a token");

    // Validation.
    let with = |k: &str, v: Value| {
        let mut b = base.clone();
        b[k] = v;
        b
    };
    for bad in [
        with("handle", json!("Bad Handle")),
        with("provider", json!("Anthropic")),
        with("provider", json!("aws_bedrock")),
        with("tools", json!(["sudo"])),
        with("mcpServers", json!(["http://insecure.example"])),
        with("secretNames", json!(["not-in-vault"])),
        with("allowedRoles", json!(["external_reviewer"])),
        with("name", json!("")),
    ] {
        let (s, r) = call(&app, Method::POST, "/v1/bots", &admin_s, Some(bad.clone())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad} -> {r}");
    }

    let (s, bot) = call(&app, Method::POST, "/v1/bots", &admin_s, Some(base.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{bot}");
    assert_eq!(bot["status"], "active");
    assert_eq!(bot["tools"], json!(["codev", "kicad"]));
    let id = bot["id"].as_str().unwrap().to_string();
    let (s, _) = call(&app, Method::POST, "/v1/bots", &admin_s, Some(base.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Instructions are encrypted at rest and only on single-bot reads.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT instructions_enc FROM org_bots WHERE id = $1::uuid").bind(&id).fetch_one(db.admin_pool()).await.unwrap();
    assert!(!contains(&enc, b"marker-canary-bot-55"));
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(list[0].get("instructions").is_none());
    assert!(list[0].get("updatedBy").is_none());
    assert_eq!(list[0]["canManage"], false);
    let (s, one) = call(&app, Method::GET, &format!("/v1/bots/{id}"), &eng_tok, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(one["instructions"].as_str().unwrap().contains("marker-canary-bot-55"));

    // Shared with engineers only; purchasing has no LLM access at all; other orgs see nothing.
    let (_, list) = call(&app, Method::GET, "/v1/bots", &lib_tok, None).await;
    assert_eq!(list, json!([]));
    let (s, _) = call(&app, Method::GET, &format!("/v1/bots/{id}"), &lib_tok, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::GET, "/v1/bots", &buyer_tok, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, list) = call(&app, Method::GET, "/v1/bots", &outsider_s, None).await;
    assert_eq!(list, json!([]));
    for (method, path) in [(Method::GET, format!("/v1/bots/{id}")), (Method::DELETE, format!("/v1/bots/{id}")), (Method::POST, format!("/v1/bots/{id}/disable"))] {
        let (s, _) = call(&app, method, &path, &outsider_s, None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    // Disable / activate.
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/disable"), &admin_s, None).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("disabled")));
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list, json!([]), "a disabled bot is hidden from members");
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/activate"), &admin_s, None).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("active")));

    // External MCP servers need a second person's approval.
    let patch = format!("/v1/bots/{id}");
    let (s, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "mcpServers": ["https://mcp.vendor.example/v1"] }))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "pending_approval");
    assert_eq!(r["revision"], 2);
    let approval: uuid::Uuid = r["approvalId"].as_str().unwrap().parse().unwrap();
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list, json!([]), "a bot awaiting approval is hidden from members");
    // Still pending: activating does not get around the gate.
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/activate"), &admin_s, None).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("pending_approval")));
    // Four eyes: the requester cannot approve their own request.
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    assert!(policy::decide(&mut tx, &admin, approval, true, None).await.is_err());
    drop(tx);
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    policy::decide(&mut tx, &admin2, approval, true, None).await.unwrap();
    tx.commit().await.unwrap();
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/activate"), &admin_s, None).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("active")), "{r}");
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list[0]["mcpServers"], json!(["https://mcp.vendor.example/v1"]));
    // Activating again is a no-op (the approval is single-use and already used).
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/activate"), &admin_s, None).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("active")));
    // A different server list is a different thing to approve.
    let (_, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "mcpServers": ["https://mcp.vendor.example/v1", "https://second.example/"] }))).await;
    assert_eq!(r["status"], "pending_approval");
    assert_ne!(r["approvalId"].as_str().unwrap().parse::<uuid::Uuid>().unwrap(), approval);
    // A rejection is final for that list.
    let second: uuid::Uuid = r["approvalId"].as_str().unwrap().parse().unwrap();
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    policy::decide(&mut tx, &admin2, second, false, Some("vendor not vetted")).await.unwrap();
    tx.commit().await.unwrap();
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{id}/activate"), &admin_s, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(r["error"]["message"].as_str().unwrap().contains("vendor not vetted"), "{r}");
    // Dropping the servers needs no approval.
    let (_, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "mcpServers": [] }))).await;
    assert_eq!(r["status"], "active");

    // Vault references must exist as org secrets.
    let (s, _) = call(&app, Method::POST, "/v1/vault/secrets", &admin_s, Some(json!({ "scope": "org", "name": "fab-api-key", "value": "v", "allowedRoles": ["engineer"] }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "secretNames": ["fab-api-key"] }))).await;
    assert_eq!((s, &r["secretNames"]), (StatusCode::OK, &json!(["fab-api-key"])));

    // The org tightens its LLM policy: the bot is blocked for members until its model is allowed.
    let mut pol = policy::LlmPolicy::default();
    pol.providers[0].models = vec!["claude-opus-*".into()];
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    policy::save_llm_policy(&mut tx, &admin, &pol).await.unwrap();
    tx.commit().await.unwrap();
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list, json!([]), "a bot outside the LLM policy is hidden from members");
    let (_, list) = call(&app, Method::GET, "/v1/bots", &admin_s, None).await;
    assert!(list[0]["policyBlocked"].as_str().unwrap().contains("model"));
    let (s, _) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "description": "x" }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "edits must bring the bot back inside the policy");
    let (s, r) = call(&app, Method::PATCH, &patch, &admin_s, Some(json!({ "model": "claude-opus-5-5" }))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(r.get("policyBlocked").is_none());
    let (_, list) = call(&app, Method::GET, "/v1/bots", &eng_tok, None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Delete.
    let (s, _) = call(&app, Method::DELETE, &patch, &eng_s, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::DELETE, &patch, &admin_s, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let log = audit_actions(&db, t).await;
    for want in ["bot.created", "bot.updated", "bot.status_changed", "bot.deleted", "approval.requested", "approval.consumed"] {
        assert!(log.iter().any(|(a, _)| a == want), "missing audit action {want}");
    }
    assert!(!log.iter().any(|(_, d)| d.contains("marker-canary-bot-55")), "audit must not carry bot instructions");
    db.cleanup().await;
}
