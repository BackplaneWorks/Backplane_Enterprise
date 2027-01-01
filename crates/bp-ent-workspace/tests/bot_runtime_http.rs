//! The remote bot runtime over its real HTTP surface: a person grants a bot a
//! capability in the portal, a Cloud Hub claims the bot's lease over mTLS,
//! has actions admitted, reports what became of them, and loses all of it
//! when another hub takes the lease over.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::{Extension, Router};
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{AuthKind, Principal, Role, TenantId};
use bp_ent_relay::VerifiedBoatIdentity;
use bp_ent_workspace::bot_runtime::{
    sponsor_snapshot_from_microcredits, validate_grant_shape, vm_mtls_router,
};
use bp_ent_workspace::{migrator, router_with_limits};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const COOKIE: &str = "__Host-bpe_session";
const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";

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

/// A request as the mTLS listener would deliver it: the verified certificate
/// identity as an extension, the bot's lease credential as the bearer.
async fn vm_call(mtls: &Router, id: Option<&VerifiedBoatIdentity>, path: &str, bot_token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let app = match id {
        Some(id) => mtls.clone().layer(Extension(id.clone())),
        None => mtls.clone(),
    };
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = bot_token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = app.oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn session(db: &TestDb, p: &Principal) -> Cred {
    Cred::Session(db.token(p, AuthKind::Session).await)
}

async fn vm(db: &TestDb, tenant: TenantId) -> VerifiedBoatIdentity {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state, started_at) VALUES ($1, $2, 'hub', 'running', now())")
        .bind(id)
        .bind(tenant.0)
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

/// Who the VM belongs to: the one person it may act for.
async fn assign(db: &TestDb, hub: &VerifiedBoatIdentity, to: Option<&Principal>) {
    sqlx::query("UPDATE boat_vms SET assigned_user_id = $2 WHERE id = $1")
        .bind(hub.vm_id)
        .bind(to.map(|p| p.user_id.0))
        .execute(db.admin_pool())
        .await
        .unwrap();
}

async fn bot(db: &TestDb, tenant: TenantId, by: &Principal, handle: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO org_bots (id, tenant_id, handle, name, provider, model, instructions_enc, created_by, updated_by) \
         VALUES ($1, $2, $3, 'Release Bot', 'anthropic', 'claude-sonnet', $4, $5, $5)",
    )
    .bind(id)
    .bind(tenant.0)
    .bind(handle)
    .bind(&[1u8; 16][..])
    .bind(by.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    id
}

async fn admission_status(db: &TestDb, bot: Uuid, action: &str) -> String {
    sqlx::query_scalar("SELECT status FROM bot_action_admissions WHERE bot_id = $1 AND action_id = $2")
        .bind(bot)
        .bind(action)
        .fetch_one(db.admin_pool())
        .await
        .unwrap()
}

async fn audit_count(db: &TestDb, tenant: TenantId, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = $2")
        .bind(tenant.0)
        .bind(action)
        .fetch_one(db.admin_pool())
        .await
        .unwrap()
}

fn act(action: &str, cap: &str, resource: &str, digest: &str) -> Value {
    json!({ "actionId": action, "inputDigestHex": digest, "capability": cap, "resourceKind": "project", "resource": resource })
}

async fn db() -> Option<TestDb> {
    TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await
}

const LEASE: &str = "/v1/relay/vm/bots/lease";
const ACT: &str = "/v1/relay/vm/bots/act";
const OUTCOME: &str = "/v1/relay/vm/bots/act/outcome";

#[test]
fn grant_shapes_and_credit_rounding() {
    assert!(validate_grant_shape("design.write", "project", "acme/psu", "allow").is_ok());
    assert!(validate_grant_shape("design.write", "*", "acme/*", "approve").is_ok());
    assert!(validate_grant_shape("*", "*", "*", "deny").is_ok());
    // A wildcard capability can narrow a bot, never widen it.
    assert!(validate_grant_shape("*", "project", "acme/psu", "allow").is_err());
    assert!(validate_grant_shape("*", "project", "acme/psu", "approve").is_err());
    assert!(validate_grant_shape("Design.Write", "project", "x", "allow").is_err());
    assert!(validate_grant_shape("design.write", "project", "a*b", "allow").is_err());
    assert!(validate_grant_shape("design.write", "project", "a b", "allow").is_err());
    assert!(validate_grant_shape("design.write", "project", "", "allow").is_err());
    assert!(validate_grant_shape("design.write", "project", "x", "maybe").is_err());

    // Spendable rounds down; committed spend (including reservations) rounds up.
    let s = sponsor_snapshot_from_microcredits(100_999_999, Some(50_999_999), 10_000_001, 20_000_000);
    assert_eq!((s.available_credits, s.spend_cap_credits, s.spent_this_period_credits), (80, Some(50), 31));
    let s = sponsor_snapshot_from_microcredits(5, None, 0, 10);
    assert_eq!((s.available_credits, s.spend_cap_credits, s.spent_this_period_credits), (0, None, 1));
}

#[tokio::test]
async fn a_person_grants_a_bot_a_capability() {
    let Some(db) = db().await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let (admin, eng) = (db.user(t, Role::OrgAdmin).await, db.user(t, Role::Engineer).await);
    let outsider = db.user(other, Role::OrgAdmin).await;
    let bot_id = bot(&db, t, &admin, "release-bot").await;
    let path = format!("/v1/bots/{bot_id}/grants");
    let admin_s = session(&db, &admin).await;
    let grant = json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "allow" });

    // Granting is an admin's decision, made in the browser, inside their own org.
    assert_eq!(call(&app, Method::POST, &path, &session(&db, &eng).await, Some(grant.clone())).await.0, StatusCode::FORBIDDEN);
    let admin_token = Cred::Bearer(db.token(&admin, AuthKind::UserToken).await);
    assert_eq!(call(&app, Method::POST, &path, &admin_token, Some(grant.clone())).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::POST, &path, &session(&db, &outsider).await, Some(grant.clone())).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::POST, &format!("/v1/bots/{}/grants", Uuid::new_v4()), &admin_s, Some(grant.clone())).await.0, StatusCode::NOT_FOUND);

    let (s, r) = call(&app, Method::POST, &path, &admin_s, Some(grant.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!((r["capability"].as_str(), r["effect"].as_str(), r["untilRevoked"].as_bool()), (Some("design.write"), Some("allow"), Some(true)));
    assert_eq!(r["grantedBy"]["id"], json!(admin.user_id.0));
    let grant_id = r["id"].as_str().unwrap().to_string();
    assert_eq!(audit_count(&db, t, "bot.grant_created").await, 1);

    // The same standing grant twice is refused; bad shapes and expiries never land.
    assert_eq!(call(&app, Method::POST, &path, &admin_s, Some(grant.clone())).await.0, StatusCode::CONFLICT);
    for bad in [
        json!({ "capability": "*", "resourceKind": "project", "resource": "acme/psu", "effect": "allow" }),
        json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "sometimes" }),
        json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "allow", "expiresAt": "2001-01-01T00:00:00Z" }),
        json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "allow", "expiresAt": "2999-01-01T00:00:00Z" }),
        json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "allow", "expiresAt": "tomorrow" }),
        json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/psu", "effect": "allow", "grantedBy": Uuid::new_v4() }),
    ] {
        let (s, r) = call(&app, Method::POST, &path, &admin_s, Some(bad.clone())).await;
        assert!(s == StatusCode::UNPROCESSABLE_ENTITY || s == StatusCode::BAD_REQUEST, "{bad} -> {s} {r}");
    }
    let soon = (OffsetDateTime::now_utc() + time::Duration::days(7)).format(&time::format_description::well_known::Rfc3339).unwrap();
    let (s, r) = call(&app, Method::POST, &path, &admin_s, Some(json!({ "capability": "order.place", "resourceKind": "project", "resource": "acme/*", "effect": "approve", "expiresAt": soon }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["untilRevoked"], json!(false));

    // Listed, revocable, and once revoked the same grant can be given again.
    let (_, list) = call(&app, Method::GET, &path, &admin_s, None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(call(&app, Method::DELETE, &format!("{path}/{grant_id}"), &admin_s, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::POST, &path, &admin_s, Some(grant)).await.0, StatusCode::CREATED);
    // Nothing of this is visible from the other org.
    let (_, theirs) = call(&app, Method::GET, &path, &session(&db, &outsider).await, None).await;
    assert_eq!(theirs, json!([]));
    db.cleanup().await;
}

#[tokio::test]
async fn a_hub_leases_a_bot_acts_and_reports_the_outcome() {
    let Some(db) = db().await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router(db.app_ctx());
    let t = db.tenant("acme").await;
    let other = db.tenant("other").await;
    let (admin, eng, reviewer) = (db.user(t, Role::OrgAdmin).await, db.user(t, Role::Engineer).await, db.user(t, Role::ExternalReviewer).await);
    let outsider = db.user(other, Role::OrgAdmin).await;
    let bot_id = bot(&db, t, &admin, "release-bot").await;
    let (hub_a, hub_b, foreign) = (vm(&db, t).await, vm(&db, t).await, vm(&db, other).await);
    let admin_s = session(&db, &admin).await;
    let lease = |op: &str, term: i64| json!({ "botId": bot_id, "op": op, "expectTerm": term, "machineName": "Cloud Hub A" });

    // No certificate, no lease. Another org's hub cannot see the bot at all.
    assert_eq!(vm_call(&mtls, None, LEASE, None, lease("claim", 0)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&foreign), LEASE, None, lease("claim", 0)).await.0, StatusCode::NOT_FOUND);

    let (s, r) = vm_call(&mtls, Some(&hub_a), LEASE, None, lease("claim", 0)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["term"].as_i64(), r["state"].as_str()), (Some(1), Some("held")));
    let tok_a = r["token"].as_str().unwrap().to_string();
    assert!(tok_a.starts_with("bpe_b_"));
    // A second hub cannot claim a held lease, at the old term or the new one.
    assert_eq!(vm_call(&mtls, Some(&hub_b), LEASE, None, lease("claim", 0)).await.0, StatusCode::CONFLICT);
    assert_eq!(vm_call(&mtls, Some(&hub_b), LEASE, None, lease("claim", 1)).await.0, StatusCode::CONFLICT);
    assert_eq!(vm_call(&mtls, Some(&hub_a), LEASE, None, lease("renew", 1)).await.0, StatusCode::OK);
    assert_eq!(vm_call(&mtls, Some(&hub_b), LEASE, None, lease("renew", 1)).await.0, StatusCode::CONFLICT);

    // The lease credential is bound to the certificate it was issued to.
    let write = act("a1", "design.write", "acme/psu", DIGEST);
    assert_eq!(vm_call(&mtls, None, ACT, Some(&tok_a), write.clone()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, None, write.clone()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&hub_b), ACT, Some(&tok_a), write.clone()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&foreign), ACT, Some(&tok_a), write.clone()).await.0, StatusCode::UNAUTHORIZED);
    let user_token = db.token(&admin, AuthKind::UserToken).await;
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&user_token), write.clone()).await.0, StatusCode::UNAUTHORIZED);

    // With no grant the bot can do nothing.
    let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), write.clone()).await;
    assert_eq!((s, r["reasonCode"].as_str()), (StatusCode::FORBIDDEN, Some("bot.deny.bot_lacks_grant")), "{r}");

    // An admin grants it through the portal API; now the same action is admitted.
    let grants = format!("/v1/bots/{bot_id}/grants");
    let (s, r) = call(&app, Method::POST, &grants, &admin_s, Some(json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/*", "effect": "allow" }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), write.clone()).await;
    assert_eq!((s, r["decision"].as_str(), r["term"].as_i64()), (StatusCode::OK, Some("admitted"), Some(1)), "{r}");
    let adm = r["admissionId"].as_str().unwrap().to_string();
    assert_eq!(admission_status(&db, bot_id, "a1").await, "reserved");
    // Asking again is the same admission; the same id with other input is refused.
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), write.clone()).await.1["admissionId"].as_str(), Some(adm.as_str()));
    let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("a1", "design.write", "acme/psu", OTHER_DIGEST)).await;
    assert_eq!((s, r["reasonCode"].as_str()), (StatusCode::FORBIDDEN, Some("bot.deny.digest_mismatch")));
    // Outside the granted resource, and a more specific deny, both refuse.
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("a2", "design.write", "other/psu", DIGEST)).await.1["reasonCode"], "bot.deny.bot_lacks_grant");
    let (s, _) = call(&app, Method::POST, &grants, &admin_s, Some(json!({ "capability": "design.write", "resourceKind": "project", "resource": "acme/secret", "effect": "deny" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("a3", "design.write", "acme/secret", DIGEST)).await.1["reasonCode"], "bot.deny.grant_explicitly_denied");

    // A hub assigned to nobody acts for nobody, whoever it names.
    let mut for_reviewer = act("a4", "design.write", "acme/psu", DIGEST);
    for_reviewer["onBehalfOf"] = json!(reviewer.user_id.0);
    let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await;
    assert_eq!((s, r["decision"].as_str()), (StatusCode::FORBIDDEN, None), "{r}");
    // Acting for the person it is assigned to takes that person's permission too.
    assign(&db, &hub_a, Some(&reviewer)).await;
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await.1["reasonCode"], "bot.deny.human_lacks_permission");
    // Naming nobody means the assigned person, never "no person to check".
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("a4", "design.write", "acme/psu", DIGEST)).await.1["reasonCode"], "bot.deny.human_lacks_permission");
    assign(&db, &hub_a, Some(&eng)).await;
    for someone_else in [&reviewer, &outsider] {
        for_reviewer["onBehalfOf"] = json!(someone_else.user_id.0);
        let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await;
        assert_eq!((s, r["decision"].as_str()), (StatusCode::FORBIDDEN, None), "{r}");
    }
    for_reviewer["onBehalfOf"] = json!(eng.user_id.0);
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1").bind(eng.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await.1["reasonCode"], "bot.deny.human_inactive");
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1").bind(eng.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await.0, StatusCode::OK);
    // The engineer's effective permissions count, not the role's defaults: an
    // explicit deny on their account also stops the bot acting in their name.
    sqlx::query("INSERT INTO user_permission_overrides (tenant_id, user_id, overrides) VALUES ($1, $2, '{\"capabilities\":{\"boards.write\":\"deny\"}}'::jsonb)")
        .bind(t.0).bind(eng.user_id.0).execute(db.admin_pool()).await.unwrap();
    for_reviewer["actionId"] = json!("a5");
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer.clone()).await.1["reasonCode"], "bot.deny.human_lacks_permission");
    sqlx::query("DELETE FROM user_permission_overrides WHERE user_id = $1").bind(eng.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), for_reviewer).await.0, StatusCode::OK);
    assign(&db, &hub_a, None).await;

    // A revoked certificate, a stopped hub or a suspended org ends it mid-lease.
    // The stopped hub still proves who it is, so it is forbidden, not unauthorized.
    for (what, refused, off, on) in [
        ("revoked certificate", StatusCode::UNAUTHORIZED, "UPDATE boat_device_certs SET revoked_at = now() WHERE vm_id = $1", "UPDATE boat_device_certs SET revoked_at = NULL WHERE vm_id = $1"),
        ("stopped hub", StatusCode::FORBIDDEN, "UPDATE boat_vms SET state = 'stopped' WHERE id = $1", "UPDATE boat_vms SET state = 'running' WHERE id = $1"),
        ("suspended org", StatusCode::UNAUTHORIZED, "UPDATE tenants SET status = 'suspended' WHERE id = (SELECT tenant_id FROM boat_vms WHERE id = $1)", "UPDATE tenants SET status = 'active' WHERE id = (SELECT tenant_id FROM boat_vms WHERE id = $1)"),
    ] {
        sqlx::query(off).bind(hub_a.vm_id).execute(db.admin_pool()).await.unwrap();
        assert_eq!(vm_call(&mtls, Some(&hub_a), LEASE, None, lease("renew", 1)).await.0, refused, "{what}: renew");
        assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("x1", "design.write", "acme/psu", DIGEST)).await.0, refused, "{what}: act");
        assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), json!({ "actionId": "a1", "admissionId": adm, "status": "running" })).await.0, refused, "{what}: outcome");
        sqlx::query(on).bind(hub_a.vm_id).execute(db.admin_pool()).await.unwrap();
        assert_eq!(vm_call(&mtls, Some(&hub_a), LEASE, None, lease("renew", 1)).await.0, StatusCode::OK, "{what}: restored");
    }

    // The outcome is reported by the hub that was admitted, and only by it.
    let outcome = |action: &str, adm: &str, status: &str| json!({ "actionId": action, "admissionId": adm, "status": status });
    assert_eq!(vm_call(&mtls, Some(&hub_b), OUTCOME, Some(&tok_a), outcome("a1", &adm, "running")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, None, outcome("a1", &adm, "running")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &Uuid::new_v4().to_string(), "running")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("nope", &adm, "running")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "outcome_unknown")).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, r) = vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "running")).await;
    assert_eq!((s, r["status"].as_str()), (StatusCode::OK, Some("running")), "{r}");
    // Still running: asking again returns the same admission.
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), write.clone()).await.1["admissionId"].as_str(), Some(adm.as_str()));
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "succeeded")).await.0, StatusCode::OK);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "succeeded")).await.0, StatusCode::OK, "repeating the outcome is harmless");
    assert_eq!(admission_status(&db, bot_id, "a1").await, "succeeded");
    assert_eq!(audit_count(&db, t, "bot.act_succeeded").await, 1, "recorded once");
    // A finished action cannot change its story, nor be handed out again.
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "failed")).await.0, StatusCode::CONFLICT);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("a1", &adm, "running")).await.0, StatusCode::CONFLICT);
    let (s, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), write.clone()).await;
    assert_eq!((s, r["reasonCode"].as_str(), r["rule"].as_str()), (StatusCode::FORBIDDEN, Some("bot.deny.already_completed"), Some("admission.succeeded")));

    // An admission that was never started in time cannot be started late, but
    // what truly happened can still be reported.
    let (_, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("late", "design.write", "acme/psu", DIGEST)).await;
    let late = r["admissionId"].as_str().unwrap().to_string();
    sqlx::query("UPDATE bot_action_admissions SET expires_at = now() - interval '1 second' WHERE bot_id = $1 AND action_id = 'late'").bind(bot_id).execute(db.admin_pool()).await.unwrap();
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("late", &late, "running")).await.0, StatusCode::CONFLICT);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("late", &late, "cancelled")).await.0, StatusCode::OK);

    // Two actions are in flight when the lease moves to hub B.
    let (_, r) = vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("b1", "design.write", "acme/psu", DIGEST)).await;
    let b1 = r["admissionId"].as_str().unwrap().to_string();
    vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("b2", "design.write", "acme/psu", DIGEST)).await;
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("b1", &b1, "running")).await.0, StatusCode::OK);
    let mut offer = lease("offer", 1);
    offer["to"] = json!(hub_b.vm_id);
    let (s, r) = vm_call(&mtls, Some(&hub_a), LEASE, None, offer).await;
    assert_eq!((s, r["term"].as_i64(), r["state"].as_str()), (StatusCode::OK, Some(2), Some("offered")), "{r}");
    // Hub A's credential died with the offer: it can neither act nor report.
    assert_eq!(vm_call(&mtls, Some(&hub_a), ACT, Some(&tok_a), act("b3", "design.write", "acme/psu", DIGEST)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(vm_call(&mtls, Some(&hub_a), OUTCOME, Some(&tok_a), outcome("b1", &b1, "succeeded")).await.0, StatusCode::UNAUTHORIZED);
    // Only the hub it was offered to can take it.
    assert_eq!(vm_call(&mtls, Some(&hub_a), LEASE, None, lease("claim", 2)).await.0, StatusCode::CONFLICT);
    let (s, r) = vm_call(&mtls, Some(&hub_b), LEASE, None, lease("claim", 2)).await;
    assert_eq!((s, r["term"].as_i64()), (StatusCode::OK, Some(3)), "{r}");
    let tok_b = r["token"].as_str().unwrap().to_string();

    // Nobody knows whether hub A finished b1 and b2: they are not re-run.
    assert_eq!(admission_status(&db, bot_id, "b1").await, "outcome_unknown");
    assert_eq!(admission_status(&db, bot_id, "b2").await, "outcome_unknown");
    assert_eq!(admission_status(&db, bot_id, "a1").await, "succeeded", "finished work stays finished");
    let (s, r) = vm_call(&mtls, Some(&hub_b), ACT, Some(&tok_b), act("b1", "design.write", "acme/psu", DIGEST)).await;
    assert_eq!((s, r["reasonCode"].as_str()), (StatusCode::FORBIDDEN, Some("bot.deny.outcome_unknown")), "{r}");
    assert_eq!(vm_call(&mtls, Some(&hub_b), OUTCOME, Some(&tok_b), outcome("b1", &b1, "succeeded")).await.0, StatusCode::CONFLICT, "the new holder cannot vouch for the old one");
    // New work under the new term goes through.
    let (s, r) = vm_call(&mtls, Some(&hub_b), ACT, Some(&tok_b), act("c1", "design.write", "acme/psu", DIGEST)).await;
    assert_eq!((s, r["term"].as_i64()), (StatusCode::OK, Some(3)), "{r}");

    // Disabling the bot stops it at once, lease or no lease.
    sqlx::query("UPDATE org_bots SET status = 'disabled' WHERE id = $1").bind(bot_id).execute(db.admin_pool()).await.unwrap();
    let (s, _) = vm_call(&mtls, Some(&hub_b), ACT, Some(&tok_b), act("c2", "design.write", "acme/psu", DIGEST)).await;
    assert!(s == StatusCode::UNAUTHORIZED || s == StatusCode::FORBIDDEN, "{s}");
    assert_eq!(vm_call(&mtls, Some(&hub_b), LEASE, None, lease("renew", 3)).await.0, StatusCode::FORBIDDEN);
    db.cleanup().await;
}

#[tokio::test]
async fn a_bot_wakes_a_workspace_only_on_the_acting_persons_credits() {
    let Some(db) = db().await else { return };
    let app = router_with_limits(db.app_ctx(), 1000);
    let mtls = vm_mtls_router(db.app_ctx());
    let t = db.tenant("acme").await;
    let (admin, ann, bob) = (db.user(t, Role::OrgAdmin).await, db.user(t, Role::Engineer).await, db.user(t, Role::Engineer).await);
    let bot_id = bot(&db, t, &admin, "home-bot").await;
    let hub = vm(&db, t).await;
    let workspace = vm(&db, t).await.vm_id;
    let (s, r) = call(&app, Method::POST, &format!("/v1/bots/{bot_id}/grants"), &session(&db, &admin).await, Some(json!({ "capability": "workspace.wake", "resourceKind": "workspace", "resource": "*", "effect": "allow" }))).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (_, r) = vm_call(&mtls, Some(&hub), LEASE, None, json!({ "botId": bot_id, "op": "claim", "expectTerm": 0 })).await;
    let tok = r["token"].as_str().unwrap().to_string();

    let account = |user: &Principal, balance: i64, cap: Option<i64>, spent: i64, reserved: i64| {
        let (db, user) = (&db, user.user_id.0);
        async move {
            sqlx::query(
                "INSERT INTO workspace_credit_accounts (tenant_id, user_id, balance_microcredits, monthly_cap_microcredits, spent_this_period_microcredits, reserved_microcredits) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (tenant_id, user_id) DO UPDATE SET balance_microcredits = $3, monthly_cap_microcredits = $4, spent_this_period_microcredits = $5, reserved_microcredits = $6",
            )
            .bind(t.0).bind(user).bind(balance * 1_000_000).bind(cap.map(|c| c * 1_000_000)).bind(spent * 1_000_000).bind(reserved * 1_000_000)
            .execute(db.admin_pool()).await.unwrap();
        }
    };
    let n = std::sync::atomic::AtomicU32::new(0);
    let wake = |sponsor: Option<&Principal>, human: Option<&Principal>, reserve: i64| {
        let mut body = json!({ "actionId": format!("wake-{}", n.fetch_add(1, std::sync::atomic::Ordering::SeqCst)), "inputDigestHex": DIGEST, "capability": "workspace.wake", "resourceKind": "workspace", "resource": workspace.to_string(),
            "workspaceWake": { "workspaceVmId": workspace, "reserveCredits": reserve, "sponsorUserId": sponsor.map(|p| p.user_id.0) } });
        if let Some(h) = human {
            body["onBehalfOf"] = json!(h.user_id.0);
        }
        let (mtls, hub, tok) = (&mtls, &hub, &tok);
        async move {
            let (s, r) = vm_call(mtls, Some(hub), ACT, Some(tok), body).await;
            (s, r["rule"].as_str().unwrap_or(r["decision"].as_str().unwrap_or("")).to_string())
        }
    };
    let denied = |rule: &str| (StatusCode::FORBIDDEN, rule.to_string());

    // Ann has credits. Only a hub of hers can spend them: not one that belongs
    // to nobody, and not Bob's, whichever of the two it names.
    account(&ann, 100, Some(60), 10, 0).await;
    assert_eq!(wake(Some(&ann), Some(&ann), 20).await, denied(""));
    assert_eq!(wake(None, None, 20).await, denied("credits.sponsor_must_be_acting_human"));
    assign(&db, &hub, Some(&bob)).await;
    assert_eq!(wake(Some(&ann), Some(&ann), 20).await, denied(""));
    assert_eq!(wake(Some(&ann), None, 20).await, denied(""));
    assert_eq!(wake(Some(&ann), Some(&bob), 20).await, denied(""));
    assert_eq!(wake(None, Some(&ann), 20).await, denied(""));
    assign(&db, &hub, Some(&ann)).await;
    // A wake with no reservation attached never falls through to a plain admit.
    let (s, r) = vm_call(&mtls, Some(&hub), ACT, Some(&tok), json!({ "actionId": "bare", "inputDigestHex": DIGEST, "capability": "workspace.wake", "resourceKind": "workspace", "resource": workspace.to_string(), "onBehalfOf": ann.user_id.0 })).await;
    assert_eq!((s, r["rule"].as_str()), (StatusCode::FORBIDDEN, Some("credits.reservation_required")));
    // A balance claimed on the wire is ignored: only the account row counts.
    assign(&db, &hub, Some(&bob)).await;
    let (s, r) = vm_call(&mtls, Some(&hub), ACT, Some(&tok), json!({ "actionId": "forged", "inputDigestHex": DIGEST, "capability": "workspace.wake", "resourceKind": "workspace", "resource": workspace.to_string(), "onBehalfOf": bob.user_id.0,
        "workspaceWake": { "workspaceVmId": workspace, "reserveCredits": 20, "sponsorUserId": bob.user_id.0, "availableCredits": 9999, "spendCapCredits": 9999 } })).await;
    assert_eq!((s, r["rule"].as_str()), (StatusCode::FORBIDDEN, Some("credits.insufficient_balance")), "Bob has no account: {r}");
    assign(&db, &hub, Some(&ann)).await;

    assert_eq!(wake(Some(&ann), Some(&ann), 20).await, (StatusCode::OK, "admitted".to_string()));
    assert_eq!(wake(Some(&ann), Some(&ann), 0).await, denied("credits.reservation_must_be_positive"));
    assert_eq!(wake(Some(&ann), Some(&ann), 101).await, denied("credits.insufficient_balance"));
    // 10 spent of a 60 cap: 50 fits, 51 does not.
    assert_eq!(wake(Some(&ann), Some(&ann), 50).await, (StatusCode::OK, "admitted".to_string()));
    assert_eq!(wake(Some(&ann), Some(&ann), 51).await, denied("credits.spend_cap_exceeded"));
    // Credits already reserved for another wake are not spendable twice.
    account(&ann, 100, None, 0, 90).await;
    assert_eq!(wake(Some(&ann), Some(&ann), 10).await, (StatusCode::OK, "admitted".to_string()));
    assert_eq!(wake(Some(&ann), Some(&ann), 11).await, denied("credits.insufficient_balance"));
    // A person who has left the org sponsors nothing.
    account(&ann, 100, None, 0, 0).await;
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1").bind(ann.user_id.0).execute(db.admin_pool()).await.unwrap();
    assert_eq!(wake(Some(&ann), Some(&ann), 10).await, denied("credits.balance_lookup_unavailable"));
    db.cleanup().await;
}
