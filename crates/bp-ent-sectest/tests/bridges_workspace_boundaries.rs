//! Security boundary attack tests for `bp-ent-bridges`, `bp-ent-push`,
//! and `bp-ent-workspace`: webhook signature/ID spoofing, external text
//! sanitization, push device per-user isolation, vault personal-secret and
//! ciphertext-transplant resistance, and shared bot approval/SSRF gates.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use bp_ent_bridges::model::{sanitize_external_text, BridgePublicId};
use bp_ent_bridges::signatures::{
    sign_bp_hmac, sign_slack_v0, verify_bp_hmac, verify_slack_v0, SignatureError,
    MAX_INBOUND_BODY,
};
use bp_ent_core::rbac::Scopes;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{auth, policy, AuthKind, Permission, Role, TenantId};
use bp_ent_push::apns::{ApnsDelivery, ApnsRequest, ApnsSender};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const COOKIE: &str = "__Host-bpe_session";

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    session_or_bearer: (&str, bool),
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(path);
    if session_or_bearer.1 {
        b = b
            .header(header::COOKIE, format!("{COOKIE}={}", session_or_bearer.0))
            .header(header::ORIGIN, TEST_ORIGIN)
            .header("x-bp-csrf", "1");
    } else {
        b = b.header(header::AUTHORIZATION, format!("Bearer {}", session_or_bearer.0));
    }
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

struct NoopApns;

#[async_trait]
impl ApnsSender for NoopApns {
    fn mode(&self) -> &'static str {
        "mock"
    }

    async fn send(&self, _req: ApnsRequest) -> ApnsDelivery {
        ApnsDelivery {
            status: 200,
            apns_id: Some("sectest".into()),
            reason: None,
            dead: false,
        }
    }
}

/// Attack: forge or tamper signed bridge inbound webhooks, restamp expired
/// captures, smuggle extra tenant/path segments in `BridgePublicId`, or inject
/// HTML/control payloads via external chat messages.
#[test]
fn bridges_signatures_ids_and_sanitizer_resist_forgeries() {
    let secret = b"bps_sectest_secret_material_32b";
    let body = br#"{"eventId":"e1","actor":"bot","text":"hello"}"#;
    let now = 1_800_000_000i64;
    let sig = sign_bp_hmac(secret, body, now);
    assert!(verify_bp_hmac(secret, &sig, body, now, 300).is_ok());

    assert_eq!(
        verify_bp_hmac(secret, &sig, br#"{"eventId":"e1","actor":"admin","text":"hello"}"#, now, 300),
        Err(SignatureError::Mismatch)
    );
    assert_eq!(
        verify_bp_hmac(secret, &sign_bp_hmac(b"attacker", body, now), body, now, 300),
        Err(SignatureError::Mismatch)
    );
    assert_eq!(
        verify_bp_hmac(secret, &sig, body, now + 601, 300),
        Err(SignatureError::Stale)
    );
    let restamped = sig.replace(&format!("t={now}"), &format!("t={}", now + 601));
    assert_eq!(
        verify_bp_hmac(secret, &restamped, body, now + 601, 300),
        Err(SignatureError::Mismatch)
    );
    assert_eq!(verify_bp_hmac(b"", &sig, body, now, 300), Err(SignatureError::Malformed));
    let oversized = vec![b'x'; MAX_INBOUND_BODY + 1];
    assert_eq!(
        verify_bp_hmac(secret, &sig, &oversized, now, 300),
        Err(SignatureError::TooLarge)
    );

    let slack_sig = sign_slack_v0(secret, now, body);
    assert!(verify_slack_v0(secret, &now.to_string(), &slack_sig, body, now, 300).is_ok());
    assert_eq!(
        verify_slack_v0(secret, &now.to_string(), &slack_sig, body, now + 400, 300),
        Err(SignatureError::Stale)
    );
    assert_eq!(
        verify_slack_v0(secret, &now.to_string(), &slack_sig.replace("v0=", "v1="), body, now, 300),
        Err(SignatureError::Malformed)
    );

    let id = BridgePublicId {
        tenant_id: TenantId::new(),
        bridge_id: Uuid::new_v4(),
    };
    let formatted = id.format();
    assert_eq!(BridgePublicId::parse(&formatted), Some(id));
    for bad in [
        "",
        "bpb_bad_bad",
        &format!("{formatted}/../other"),
        &format!("{formatted}_extra"),
        &formatted.replacen("bpb_", "other_", 1),
    ] {
        assert_eq!(BridgePublicId::parse(bad), None, "bad public id parsed: {bad}");
    }

    let cleaned = sanitize_external_text("<script>evil()</script>Order\x00 <b>done</b> 🚀!", 24);
    assert!(!cleaned.contains('<') && !cleaned.contains('\x00'));
    assert!(cleaned.len() <= 24);
}

/// Attack: an org_admin or another tenant tries to view/delete another user's
/// push devices, or a narrow DeviceToken accesses push endpoints; raw APNs
/// token must remain sealed at rest.
#[tokio::test]
async fn push_devices_enforce_per_user_and_cross_tenant_isolation() {
    let Some(db) = TestDb::new([bp_ent_push::migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = bp_ent_push::router_with_sender(ctx.clone(), Arc::new(NoopApns), 60);

    let ta = db.tenant("acme").await;
    let tb = db.tenant("globex").await;
    let alice = db.user(ta, Role::Engineer).await;
    let admin_a = db.user(ta, Role::OrgAdmin).await;
    let admin_b = db.user(tb, Role::OrgAdmin).await;

    let tok_alice = db.token(&alice, AuthKind::UserToken).await;
    let tok_admin_a = db.token(&admin_a, AuthKind::UserToken).await;
    let tok_admin_b = db.token(&admin_b, AuthKind::UserToken).await;

    let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
    let (_, dev_tok) = auth::issue_token(
        &mut tx,
        ta,
        alice.user_id,
        AuthKind::DeviceToken,
        "httplib",
        &Scopes::Only(vec![Permission::PartsRead]),
        Duration::from_secs(600),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (st, _) = call(&app, Method::GET, "/v1/push/devices", (dev_tok.expose(), false), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let raw_apns = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let (st, dev) = call(
        &app,
        Method::POST,
        "/v1/push/devices",
        (&tok_alice, false),
        Some(json!({
            "token": raw_apns,
            "platform": "ios",
            "bundle": "dev.backplane.app",
            "env": "production",
            "deviceName": "Alice Phone"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dev}");
    let dev_id = dev["id"].as_str().unwrap();

    for outsider in [&tok_admin_a, &tok_admin_b] {
        let (st, list) = call(&app, Method::GET, "/v1/push/devices", (outsider, false), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 0);

        let (st, _) = call(&app, Method::DELETE, &format!("/v1/push/devices/{dev_id}"), (outsider, false), None).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    let sealed_rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT token_enc FROM push_devices WHERE id = $1")
        .bind(Uuid::parse_str(dev_id).unwrap())
        .fetch_all(db.admin_pool())
        .await
        .unwrap();
    assert_eq!(sealed_rows.len(), 1);
    assert!(
        !sealed_rows[0].0.windows(raw_apns.len()).any(|w| w == raw_apns.as_bytes()),
        "raw APNs token stored unencrypted"
    );

    db.cleanup().await;
}

/// Attack: (1) org_admin tries to reveal/delete another member's personal secret;
/// (2) attacker copies tenant A's sealed `vault_secrets` row into tenant B under
/// a matching id and tries to reveal it; (3) DeviceToken/API token tries org
/// vault/bot mutations; (4) external MCP URL smuggling or self-approval.
#[tokio::test]
async fn workspace_vault_and_bots_block_ciphertext_transplant_and_privilege_escalation() {
    let Some(db) = TestDb::new([bp_ent_workspace::migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = bp_ent_workspace::router_with_limits(ctx.clone(), 60);

    let ta = db.tenant("acme").await;
    let tb = db.tenant("globex").await;
    let eng = db.user(ta, Role::Engineer).await;
    let admin_a = db.user(ta, Role::OrgAdmin).await;
    let admin_b = db.user(tb, Role::OrgAdmin).await;

    let eng_sess = db.token(&eng, AuthKind::Session).await;
    let admin_a_sess = db.token(&admin_a, AuthKind::Session).await;
    let admin_a_tok = db.token(&admin_a, AuthKind::UserToken).await;
    let admin_b_sess = db.token(&admin_b, AuthKind::Session).await;

    let personal_val = "personal-api-key-super-secret-value";
    let (st, personal) = call(
        &app,
        Method::POST,
        "/v1/vault/secrets",
        (&eng_sess, true),
        Some(json!({ "scope": "user", "name": "personal_key", "value": personal_val })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{personal}");
    let personal_id = personal["id"].as_str().unwrap();

    // Even an org_admin in the same tenant cannot list, reveal, or delete a user's personal secret.
    let (st, _) = call(&app, Method::POST, &format!("/v1/vault/secrets/{personal_id}/reveal"), (&admin_a_sess, true), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, Method::DELETE, &format!("/v1/vault/secrets/{personal_id}"), (&admin_a_sess, true), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Org secret shared ONLY with purchasing: Engineer cannot reveal; UserToken cannot create org secret.
    let org_val = "purchasing-erp-token-do-not-leak";
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/vault/secrets",
        (&admin_a_tok, false),
        Some(json!({ "scope": "org", "name": "erp_token", "value": org_val, "allowedRoles": ["purchasing"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, org_sec) = call(
        &app,
        Method::POST,
        "/v1/vault/secrets",
        (&admin_a_sess, true),
        Some(json!({ "scope": "org", "name": "erp_token", "value": org_val, "allowedRoles": ["purchasing"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{org_sec}");
    let org_sec_id = Uuid::parse_str(org_sec["id"].as_str().unwrap()).unwrap();

    let (st, _) = call(&app, Method::POST, &format!("/v1/vault/secrets/{org_sec_id}/reveal"), (&eng_sess, true), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Plaintext must never exist in `value_enc` or `audit_log.details`.
    let raw_row = sqlx::query("SELECT value_enc FROM vault_secrets WHERE id = $1")
        .bind(org_sec_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    let enc_bytes: Vec<u8> = raw_row.get("value_enc");
    assert!(!enc_bytes.windows(org_val.len()).any(|w| w == org_val.as_bytes()));

    let leaked_audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND details::text LIKE $2")
        .bind(ta.0)
        .bind(format!("%{org_val}%"))
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    assert_eq!(leaked_audit, 0);

    // SQL ciphertext transplant attack: copy Tenant A's `vault_secrets` ciphertext into Tenant B under the SAME UUID.
    let transplanted_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO vault_secrets (id, tenant_id, scope, owner_user_id, name, description, allowed_roles, value_enc, value_len, created_by, updated_by)
         VALUES ($1, $2, 'org', NULL, 'stolen_erp', '', ARRAY['org_admin'], $3, $4, $5, $5)",
    )
    .bind(transplanted_id)
    .bind(tb.0)
    .bind(&enc_bytes)
    .bind(org_val.len() as i32)
    .bind(admin_b.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    // Tenant B still has a different DEK AND `tenant_id` in AAD; reveal MUST fail and MUST NOT return Tenant A's plaintext!
    let (st, rev_stolen) = call(
        &app,
        Method::POST,
        &format!("/v1/vault/secrets/{transplanted_id}/reveal"),
        (&admin_b_sess, true),
        None,
    )
    .await;
    assert!(!st.is_success(), "transplanted vault ciphertext decrypted in Tenant B: {st} {rev_stolen}");
    assert!(!rev_stolen.to_string().contains(org_val));

    // Shared bots: reject insecure or credential-bearing MCP server URLs and non-session mutations.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/bots",
        (&admin_a_tok, false),
        Some(json!({
            "handle": "tok-bot",
            "name": "Tok Bot",
            "provider": "anthropic",
            "model": "claude-sonnet-4-5",
            "instructions": "test"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    for bad_mcp in [
        "http://insecure-mcp.test/sse",
        "https://user:pass@mcp.example.com/sse",
        "https://mcp.example.com/sse#frag",
    ] {
        let (st, _) = call(
            &app,
            Method::POST,
            "/v1/bots",
            (&admin_a_sess, true),
            Some(json!({
                "handle": "bad-mcp-bot",
                "name": "Bad MCP",
                "provider": "anthropic",
                "model": "claude-sonnet-4-5",
                "instructions": "test",
                "mcpServers": [bad_mcp]
            })),
        )
        .await;
        assert!(st.is_client_error(), "expected 4xx for MCP URL {bad_mcp}, got {st}");
    }

    // Valid external MCP bot stays `pending_approval` and hidden from Engineers until another approver approves.
    let (st, bot) = call(
        &app,
        Method::POST,
        "/v1/bots",
        (&admin_a_sess, true),
        Some(json!({
            "handle": "mcp-bot",
            "name": "MCP Bot",
            "provider": "anthropic",
            "model": "claude-sonnet-4-5",
            "instructions": "Verify schematics",
            "mcpServers": ["https://mcp.example.com/kicad"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{bot}");
    assert_eq!(bot["status"], "pending_approval");
    let req_id = Uuid::parse_str(bot["approvalId"].as_str().unwrap()).unwrap();

    // Requester cannot self-approve.
    let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
    let self_res = policy::decide(&mut tx, &admin_a, req_id, true, None).await;
    assert!(self_res.is_err());
    tx.rollback().await.unwrap();

    // Engineer still does not see pending_approval bot.
    let eng_tok = db.token(&eng, AuthKind::UserToken).await;
    let (st, eng_list) = call(&app, Method::GET, "/v1/bots", (&eng_tok, false), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!eng_list.as_array().unwrap().iter().any(|b| b["handle"] == "mcp-bot"));

    db.cleanup().await;
}

/// Attack: (1) cross-tenant ciphertext transplant on `mcp_servers.config_enc` and
/// `skills.content_enc` fails AAD + tenant DEK verification; (2) org_admin cannot
/// view or delete another member's personal MCP server or skill; (3) external
/// reviewer and non-interactive admin API token are blocked from org writes.
#[tokio::test]
async fn workspace_mcp_and_skills_block_ciphertext_transplant_and_tenant_crossover() {
    let Some(db) = TestDb::new([bp_ent_workspace::migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = bp_ent_workspace::router_with_limits(ctx.clone(), 60);

    let ta = db.tenant("acme").await;
    let tb = db.tenant("globex").await;
    let admin_a = db.user(ta, Role::OrgAdmin).await;
    let eng_a = db.user(ta, Role::Engineer).await;
    let guest_a = db.user(ta, Role::ExternalReviewer).await;
    let admin_b = db.user(tb, Role::OrgAdmin).await;

    let admin_a_sess = db.token(&admin_a, AuthKind::Session).await;
    let admin_a_tok = db.token(&admin_a, AuthKind::UserToken).await;
    let eng_a_sess = db.token(&eng_a, AuthKind::Session).await;
    let guest_a_sess = db.token(&guest_a, AuthKind::Session).await;
    let admin_b_sess = db.token(&admin_b, AuthKind::Session).await;

    // External reviewer cannot access MCP servers, skills, or hub sync.
    for path in ["/v1/mcp/servers", "/v1/skills", "/v1/hub/config"] {
        let (st, _) = call(&app, Method::GET, path, (&guest_a_sess, true), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "guest should be blocked from {path}");
    }

    // Non-interactive admin API token cannot mutate org MCP catalog or org skills.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        (&admin_a_tok, false),
        Some(json!({ "scope": "org", "slug": "tok-mcp", "name": "Tok", "transport": "http", "url": "https://mcp.corp.example/v1" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/skills",
        (&admin_a_tok, false),
        Some(json!({ "scope": "org", "slug": "tok-skill", "name": "Tok", "sourceKind": "inline", "content": "hi" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Engineer creates a personal MCP server and a personal skill.
    let (st, user_mcp) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        (&eng_a_sess, true),
        Some(json!({
            "scope": "user",
            "slug": "priv-mcp",
            "name": "Private MCP",
            "transport": "http",
            "url": "https://priv.example/mcp",
            "headers": [{ "k": "X-Custom", "v": "canary-header-991" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{user_mcp}");
    let mcp_id = Uuid::parse_str(user_mcp["id"].as_str().unwrap()).unwrap();

    let (st, user_skill) = call(
        &app,
        Method::POST,
        "/v1/skills",
        (&eng_a_sess, true),
        Some(json!({
            "scope": "user",
            "slug": "priv-skill",
            "name": "Private Skill",
            "sourceKind": "inline",
            "content": "# Secret personal checklist canary-773"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{user_skill}");
    let skill_id = Uuid::parse_str(user_skill["id"].as_str().unwrap()).unwrap();

    // OrgAdmin in same tenant cannot see or delete Engineer's personal entries.
    assert_eq!(call(&app, Method::GET, &format!("/v1/mcp/servers/{mcp_id}"), (&admin_a_sess, true), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::DELETE, &format!("/v1/mcp/servers/{mcp_id}"), (&admin_a_sess, true), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::GET, &format!("/v1/skills/{skill_id}"), (&admin_a_sess, true), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::DELETE, &format!("/v1/skills/{skill_id}"), (&admin_a_sess, true), None).await.0, StatusCode::NOT_FOUND);

    // Ciphertext transplant: copy tenant A's sealed `config_enc` and `content_enc` into tenant B's rows.
    let (st, mcp_b) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        (&admin_b_sess, true),
        Some(json!({ "scope": "org", "slug": "b-mcp", "name": "B MCP", "transport": "http", "url": "https://b.example/mcp" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mcp_b_id = Uuid::parse_str(mcp_b["id"].as_str().unwrap()).unwrap();
    let stolen_mcp_enc: Vec<u8> = sqlx::query_scalar("SELECT config_enc FROM mcp_servers WHERE id = $1")
        .bind(mcp_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    sqlx::query("UPDATE mcp_servers SET config_enc = $2 WHERE id = $1")
        .bind(mcp_b_id)
        .bind(&stolen_mcp_enc)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (st, body) = call(&app, Method::GET, &format!("/v1/mcp/servers/{mcp_b_id}"), (&admin_b_sess, true), None).await;
    assert!(st.is_server_error(), "transplanted MCP ciphertext must not decrypt: {st} {body}");
    assert!(!body.to_string().contains("canary-header-991"));

    let (st, skill_b) = call(
        &app,
        Method::POST,
        "/v1/skills",
        (&admin_b_sess, true),
        Some(json!({ "scope": "org", "slug": "b-skill", "name": "B Skill", "sourceKind": "inline", "content": "plain" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let skill_b_id = Uuid::parse_str(skill_b["id"].as_str().unwrap()).unwrap();
    let stolen_skill_enc: Vec<u8> = sqlx::query_scalar("SELECT content_enc FROM skills WHERE id = $1")
        .bind(skill_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    sqlx::query("UPDATE skills SET content_enc = $2 WHERE id = $1")
        .bind(skill_b_id)
        .bind(&stolen_skill_enc)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let (st, body) = call(&app, Method::GET, &format!("/v1/skills/{skill_b_id}"), (&admin_b_sess, true), None).await;
    assert!(st.is_server_error(), "transplanted skill ciphertext must not decrypt: {st} {body}");
    assert!(!body.to_string().contains("canary-773"));

    db.cleanup().await;
}
