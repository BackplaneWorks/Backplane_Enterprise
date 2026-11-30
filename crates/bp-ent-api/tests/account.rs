//! Account export and deletion (GDPR / CCPA / App Store 5.1.1(v)) against a
//! real Postgres as `bp_app`. Needs BP_TEST_ADMIN_DATABASE_URL.

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use bp_ent_api::state::{ApiConfig, ApiState};
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{AuthKind, Principal, Role, TenantId};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::Row;
use std::net::SocketAddr;
use tower::ServiceExt;

const COOKIE: &str = "__Host-bpe_session";

struct Harness {
    db: TestDb,
    app: Router,
}

async fn harness() -> Option<Harness> {
    let db = TestDb::new(bp_ent_api::migrators().into_iter().skip(1)).await?;
    let st = ApiState::new(db.app_ctx(), ApiConfig::for_tests());
    let app = bp_ent_api::app(st, bp_ent_api::Mounts::default()).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
    Some(Harness { db, app })
}

macro_rules! harness {
    () => {
        match harness().await {
            Some(h) => h,
            None => return,
        }
    };
}

enum Cred<'a> {
    Cookie(&'a str),
    Bearer(&'a str),
}

impl Harness {
    async fn call(&self, method: Method, path: &str, cred: Cred<'_>, body: Option<Value>) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut req = Request::builder().method(method.clone()).uri(path);
        match cred {
            Cred::Cookie(t) => {
                req = req.header(header::COOKIE, format!("{COOKIE}={t}"));
                if method != Method::GET {
                    req = req.header(header::ORIGIN, TEST_ORIGIN).header("x-bp-csrf", "1");
                }
            }
            Cred::Bearer(t) => req = req.header(header::AUTHORIZATION, format!("Bearer {t}")),
        }
        let req = match body {
            Some(b) => req.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())).unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), parts.headers)
    }

    async fn session(&self, tenant: TenantId, role: Role) -> (Principal, String) {
        let p = self.db.user(tenant, role).await;
        let t = self.db.token(&p, AuthKind::Session).await;
        (p, t)
    }

    async fn delete_me(&self, p: &Principal, cookie: &str) -> (StatusCode, Value) {
        let (s, b, _) = self.call(Method::DELETE, "/v1/me", Cred::Cookie(cookie), Some(json!({"confirm": p.email.to_uppercase()}))).await;
        (s, b)
    }

    /// Run as the schema owner, inside the tenant (tables are FORCE RLS even for the owner).
    async fn admin_scalar<T>(&self, tenant: TenantId, sql: &str) -> T
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        let mut tx = self.db.admin_pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(tenant.0.to_string()).execute(&mut *tx).await.unwrap();
        let v: T = sqlx::query_scalar(sql).bind(tenant.0).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        v
    }
}

#[tokio::test]
async fn export_bundles_profile_membership_settings_and_audit_without_secrets() {
    let h = harness!();
    let t = h.db.tenant("export-co").await;
    let (p, cookie) = h.session(t, Role::Engineer).await;
    let (s, _, _) = h.call(Method::PUT, "/v1/me/settings-backup", Cred::Cookie(&cookie), Some(json!({"v":1,"entries":{"ui.theme":{"value":"dark","at":3}}}))).await;
    assert_eq!(s, StatusCode::OK);

    let (s, doc, headers) = h.call(Method::GET, "/v1/me/export", Cred::Cookie(&cookie), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(headers["content-disposition"].to_str().unwrap().starts_with("attachment"));
    assert_eq!(doc["v"], 1);
    assert_eq!(doc["profile"]["email"], p.email);
    assert_eq!(doc["memberships"][0]["orgSlug"], "export-co");
    assert_eq!(doc["memberships"][0]["role"], "engineer");
    assert_eq!(doc["settingsBackup"]["entries"]["ui.theme"]["value"], "dark");
    assert!(doc["credentials"].as_array().unwrap().iter().any(|c| c["current"] == true));
    assert!(doc["audit"]["byAction"]["settings_backup.saved"].as_i64().unwrap() >= 1);
    let text = doc.to_string();
    assert!(!text.contains("token_hash") && !text.contains("tokenHash") && !text.contains(&cookie), "no secrets in an export");

    // a device token is not the person
    let dev = h.db.user_with(t, Role::Engineer, AuthKind::DeviceToken).await;
    let dt = h.db.token(&dev, AuthKind::DeviceToken).await;
    let (s, _, _) = h.call(Method::GET, "/v1/me/export", Cred::Bearer(&dt), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = h.call(Method::DELETE, "/v1/me", Cred::Bearer(&dt), Some(json!({"confirm": dev.email}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn delete_needs_the_email_and_the_last_admin_must_hand_over_first() {
    let h = harness!();
    let t = h.db.tenant("team-co").await;
    let (admin, admin_cookie) = h.session(t, Role::OrgAdmin).await;
    let (member, member_cookie) = h.session(t, Role::Engineer).await;

    let (s, _, _) = h.call(Method::DELETE, "/v1/me", Cred::Cookie(&member_cookie), Some(json!({"confirm": "someone@else.test"}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, body) = h.delete_me(&admin, &admin_cookie).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]["message"].as_str().unwrap().contains("only org admin"));

    // a member leaves: their row and credentials are gone, the org stays
    let (s, body) = h.delete_me(&member, &member_cookie).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["workspaceClosed"], false);
    assert_eq!(body["tombstone"], false);
    let (s, _, _) = h.call(Method::GET, "/v1/me", Cred::Cookie(&member_cookie), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the session died with the account");
    let gone: i64 = h.admin_scalar(t, &format!("SELECT count(*) FROM users WHERE tenant_id = $1 AND id = '{}'", member.user_id)).await;
    assert_eq!(gone, 0);
    let tokens: i64 = h.admin_scalar(t, &format!("SELECT count(*) FROM auth_tokens WHERE tenant_id = $1 AND user_id = '{}'", member.user_id)).await;
    assert_eq!(tokens, 0);

    // now alone, the admin may go, and closes the workspace
    let (s, body) = h.delete_me(&admin, &admin_cookie).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["workspaceClosed"], true);
}

#[tokio::test]
async fn an_author_of_org_records_becomes_an_anonymous_tombstone_for_good() {
    let h = harness!();
    let t = h.db.tenant("orders-co").await;
    let (_admin, _) = h.session(t, Role::OrgAdmin).await;
    let (buyer, cookie) = h.session(t, Role::Purchasing).await;
    // an order the org keeps, authored by the buyer (FK without cascade)
    {
        let mut tx = h.db.admin_pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO orders (id, tenant_id, order_ref, sealed, created_by) VALUES ($1, $2, 'BP-0123456789', '\\x00', $3)")
            .bind(uuid::Uuid::new_v4())
            .bind(t.0)
            .bind(buyer.user_id.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let (s, body) = h.delete_me(&buyer, &cookie).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["tombstone"], true);

    let mut tx = h.db.admin_pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
    let r = sqlx::query("SELECT email, name, status, idp_subject FROM users WHERE tenant_id = $1 AND id = $2").bind(t.0).bind(buyer.user_id.0).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(r.get::<String, _>("status"), "deleted");
    assert!(r.get::<String, _>("email").ends_with("@deleted.invalid"));
    assert_eq!(r.get::<String, _>("name"), "");
    assert!(!r.get::<String, _>("email").contains(&buyer.email));
    // a tombstone can never be re-activated (by an admin, or a sign-in)
    let err = sqlx::query("UPDATE users SET status = 'active' WHERE tenant_id = $1 AND id = $2").bind(t.0).bind(buyer.user_id.0).execute(&mut *tx).await;
    assert!(err.is_err());
}

#[tokio::test]
async fn the_last_member_closes_the_workspace_and_the_purge_removes_it() {
    let h = harness!();
    let t = h.db.tenant("solo-home").await;
    let (me, cookie) = h.session(t, Role::OrgAdmin).await;

    // still paying: refused until the subscription is cancelled
    {
        let mut tx = h.db.admin_pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO billing_accounts (tenant_id, subscription_status) VALUES ($1, 'active')").bind(t.0).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let (s, body) = h.delete_me(&me, &cookie).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert!(body["error"]["message"].as_str().unwrap().contains("subscription"));
    {
        let mut tx = h.db.admin_pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE billing_accounts SET subscription_status = 'canceled' WHERE tenant_id = $1").bind(t.0).execute(&mut *tx).await.unwrap();
        // a library part they authored (ON DELETE RESTRICT): tombstoned now, purged with the tenant later
        let cat = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO library_categories (id, tenant_id, name) VALUES ($1, $2, 'R')").bind(cat).bind(t.0).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO library_parts (id, tenant_id, category_id, part_number, mpn, manufacturer, created_by, updated_by) VALUES ($1, $2, $3, 'R-1', 'RC0402', 'Yageo', $4, $4)")
            .bind(uuid::Uuid::new_v4())
            .bind(t.0)
            .bind(cat)
            .bind(me.user_id.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let (s, body) = h.delete_me(&me, &cookie).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["workspaceClosed"], true);
    assert_eq!(body["tombstone"], true);
    let status: String = h.admin_scalar(t, "SELECT status FROM tenants WHERE id = $1").await;
    assert_eq!(status, "deleted");
    let ctx = h.db.app_ctx();
    assert_eq!(ctx.db.tenant_by_slug("solo-home").await.unwrap(), None, "the slug is released");
    assert!(!ctx.db.all_tenants().await.unwrap().contains(&t), "background jobs stop seeing it");

    // bp_app can neither purge nor erase the audit chain
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    assert!(sqlx::query("SELECT bp_purge_deleted_tenants(0)").execute(&mut *tx).await.is_err());
    drop(tx);
    let mut tx = ctx.db.tenant_tx(t).await.unwrap();
    sqlx::query("SELECT set_config('bp.purge_tenant', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
    assert!(sqlx::query("DELETE FROM audit_log WHERE tenant_id = $1").bind(t.0).execute(&mut *tx).await.is_err());
    drop(tx);

    // within the retention window nothing goes; after it, everything does
    let n: i32 = sqlx::query_scalar("SELECT bp_purge_deleted_tenants(30)").fetch_one(h.db.admin_pool()).await.unwrap();
    assert_eq!(n, 0);
    let n: i32 = sqlx::query_scalar("SELECT bp_purge_deleted_tenants(0)").fetch_one(h.db.admin_pool()).await.unwrap();
    assert_eq!(n, 1);
    let left: i64 = h.admin_scalar(t, "SELECT count(*) FROM tenants WHERE id = $1").await;
    assert_eq!(left, 0);
    let audit: i64 = h.admin_scalar(t, "SELECT count(*) FROM audit_log WHERE tenant_id = $1").await;
    assert_eq!(audit, 0);
    let parts: i64 = h.admin_scalar(t, "SELECT count(*) FROM library_parts WHERE tenant_id = $1").await;
    assert_eq!(parts, 0);
}

#[tokio::test]
async fn export_includes_linked_sign_ins_and_invitations_and_a_pending_invite_does_not_block_closing() {
    let h = harness!();
    let t = h.db.tenant("pending-home").await;
    let (me, cookie) = h.session(t, Role::OrgAdmin).await;
    let invite_mine = uuid::Uuid::new_v4();
    let invite_other = uuid::Uuid::new_v4();
    {
        let mut tx = h.db.admin_pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t.0.to_string()).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO social_identities (provider, subject, tenant_id, user_id) VALUES ('github', '4242', $1, $2)")
            .bind(t.0)
            .bind(me.user_id.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        // One invitation that was sent to me (accepted), one pending for someone else.
        for (id, email, accepted) in [(invite_mine, me.email.to_lowercase(), true), (invite_other, "friend@example.test".to_string(), false)] {
            sqlx::query(
                "INSERT INTO invitations (id, tenant_id, email, role, token_hash, expires_at, accepted_at, accepted_by) \
                 VALUES ($1, $2, $3, 'engineer', $4, now() + interval '7 days', CASE WHEN $5 THEN now() END, CASE WHEN $5 THEN $6 END)",
            )
            .bind(id)
            .bind(t.0)
            .bind(&email)
            .bind(uuid::Uuid::new_v4().as_bytes().repeat(2))
            .bind(accepted)
            .bind(me.user_id.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO users (id, tenant_id, email, name, role, status) VALUES ($1, $2, 'friend@example.test', '', 'engineer', 'invited')")
            .bind(uuid::Uuid::new_v4())
            .bind(t.0)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let (s, doc, _) = h.call(Method::GET, "/v1/me/export", Cred::Cookie(&cookie), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(doc["linkedAccounts"][0]["provider"], "github");
    assert_eq!(doc["linkedAccounts"][0]["subject"], "4242");
    let invites = doc["invitations"].as_array().unwrap();
    assert_eq!(invites.len(), 1, "only invitations addressed to me: {invites:?}");
    assert_eq!(invites[0]["id"], invite_mine.to_string());
    assert!(!doc.to_string().contains("friend@example.test"));

    // The only person who ever joined may close the workspace; the pending
    // invitation dies with it.
    let (s, body) = h.delete_me(&me, &cookie).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["workspaceClosed"], true);
    let open: i64 = h.admin_scalar(t, "SELECT count(*) FROM invitations WHERE tenant_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL").await;
    assert_eq!(open, 0);
    let linked: i64 = h.admin_scalar(t, "SELECT count(*) FROM social_identities WHERE tenant_id = $1").await;
    assert_eq!(linked, 0, "sign-in links go with the account");
}
