//! A remote hub (VM) acting for an org bot over mTLS acts only for the person
//! the VM is assigned to, and only while its certificate and VM are live.
//! `onBehalfOf` named by the VM is never trusted on its own.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::{Extension, Router};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{Principal, Role, TenantId};
use bp_ent_relay::VerifiedBoatIdentity;
use bp_ent_workspace::bot_runtime::vm_mtls_router;
use bp_ent_workspace::migrator;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

async fn vm(db: &TestDb, tenant: TenantId, owner: Option<&Principal>) -> VerifiedBoatIdentity {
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
    VerifiedBoatIdentity { tenant_id: tenant, vm_id: id, serial_hex: serial, spiffe_uri: uri, not_before: now, not_after: now + Duration::from_secs(3600) }
}

async fn bot(db: &TestDb, tenant: TenantId, admin: &Principal) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO org_bots (id, tenant_id, handle, name, provider, model, instructions_enc, created_by, updated_by) \
         VALUES ($1, $2, 'release-bot', 'Release Bot', 'anthropic', 'claude-sonnet', $3, $4, $4)",
    )
    .bind(id)
    .bind(tenant.0)
    .bind(&[1u8; 16][..])
    .bind(admin.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    // The bot itself may place orders for this project without asking.
    sqlx::query(
        "INSERT INTO bot_grants (id, tenant_id, bot_id, capability, resource_kind, resource, effect, granted_by) \
         VALUES ($1, $2, $3, 'order.place', 'project', 'acme/psu', 'allow', $4)",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(id)
    .bind(admin.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    id
}

async fn post(mtls: &Router, id: &VerifiedBoatIdentity, path: &str, bearer: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = mtls.clone().layer(Extension(id.clone())).oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn claim(mtls: &Router, id: &VerifiedBoatIdentity, bot_id: Uuid) -> (StatusCode, Value) {
    post(mtls, id, "/v1/relay/vm/bots/lease", None, json!({ "botId": bot_id, "op": "claim", "expectTerm": 0 })).await
}

async fn order(mtls: &Router, id: &VerifiedBoatIdentity, tok: &str, action: &str, on_behalf_of: Option<Uuid>) -> (StatusCode, Value) {
    let mut body = json!({
        "actionId": action,
        "inputDigestHex": "09".repeat(32),
        "capability": "order.place",
        "resourceKind": "project",
        "resource": "acme/psu",
    });
    if let Some(u) = on_behalf_of {
        body["onBehalfOf"] = json!(u);
    }
    post(mtls, id, "/v1/relay/vm/bots/act", Some(tok), body).await
}

#[tokio::test]
async fn a_vm_acts_only_for_its_own_person_and_only_while_live() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else { return };
    let mtls = vm_mtls_router(db.app_ctx());
    let t = db.tenant("acme").await;
    let admin = db.user(t, Role::OrgAdmin).await;
    // A reviewer has no OrdersWrite: their VM must not place orders through the bot.
    let reviewer = db.user(t, Role::ExternalReviewer).await;
    let bot_id = bot(&db, t, &admin).await;

    let rev_vm = vm(&db, t, Some(&reviewer)).await;
    let (s, lease) = claim(&mtls, &rev_vm, bot_id).await;
    assert_eq!(s, StatusCode::OK, "{lease}");
    let tok = lease["token"].as_str().unwrap().to_string();

    // Naming the admin is refused outright; it never reaches the grant check.
    let (s, _) = order(&mtls, &rev_vm, &tok, "a1", Some(admin.user_id.0)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Naming no one means the VM's person: the human leg still applies and denies.
    let (s, r) = order(&mtls, &rev_vm, &tok, "a2", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{r}");
    assert_eq!(r["reasonCode"], "bot.deny.human_lacks_permission", "{r}");
    // Naming themselves is the same.
    let (s, r) = order(&mtls, &rev_vm, &tok, "a3", Some(reviewer.user_id.0)).await;
    assert_eq!(r["reasonCode"], "bot.deny.human_lacks_permission", "{s} {r}");

    // An unassigned (org-managed) VM may not name any human.
    let org_vm = vm(&db, t, None).await;
    let (s, lease) = post(&mtls, &org_vm, "/v1/relay/vm/bots/lease", None, json!({ "botId": bot_id, "op": "claim", "expectTerm": 1 })).await;
    if s == StatusCode::OK {
        let tok = lease["token"].as_str().unwrap().to_string();
        let (s, _) = order(&mtls, &org_vm, &tok, "o1", Some(admin.user_id.0)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    // A revoked certificate can neither claim nor act.
    let admin_vm = vm(&db, t, Some(&admin)).await;
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE serial_hex = $1")
        .bind(&admin_vm.serial_hex)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (s, _) = claim(&mtls, &admin_vm, bot_id).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A VM that is no longer running can neither claim nor act on a lease it held.
    sqlx::query("UPDATE boat_vms SET state = 'stopped', started_at = NULL WHERE id = $1")
        .bind(rev_vm.vm_id)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (s, _) = order(&mtls, &rev_vm, &tok, "a4", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = claim(&mtls, &rev_vm, bot_id).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
