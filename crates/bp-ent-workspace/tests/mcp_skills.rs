//! Database-backed integration tests for MCP server registry, custom skill
//! registry, org governance policy, approval gates, tenant/user isolation,
//! encryption at rest, and hub/VM mTLS config sync.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use bp_ent_core::policy::{self, McpSkillPolicy};
use bp_ent_core::rbac::Scopes;
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use bp_ent_core::{auth, AuthKind, Permission, Principal, Role};
use bp_ent_relay::vm_config::{sync_once, ConfigSyncConfig};
use bp_ent_relay::{BoatCa, MtlsRelayServer, VerifiedBoatIdentity};
use bp_ent_workspace::hub_sync::vm_mtls_router_with_rate;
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
        Cred::Session(t) => b
            .header(header::COOKIE, format!("{COOKIE}={t}"))
            .header(header::ORIGIN, TEST_ORIGIN)
            .header("x-bp-csrf", "1"),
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

async fn device_token(db: &TestDb, p: &Principal) -> Cred {
    let mut tx = db.app_ctx().db.tenant_tx(p.tenant_id).await.unwrap();
    let (_, tok) = auth::issue_token(
        &mut tx,
        p.tenant_id,
        p.user_id,
        AuthKind::DeviceToken,
        "kicad-dev",
        &Scopes::Only(vec![Permission::PartsRead]),
        Duration::from_secs(600),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    Cred::Bearer(tok.expose().clone())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn mcp_servers_org_catalog_user_approval_policy_and_isolation() {
    let Some(db) = TestDb::new([migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);

    let ta = db.tenant("acme").await;
    let tb = db.tenant("globex").await;
    let admin = db.user(ta, Role::OrgAdmin).await;
    let eng = db.user(ta, Role::Engineer).await;
    let buyer = db.user(ta, Role::Purchasing).await;
    let guest = db.user(ta, Role::ExternalReviewer).await;
    let admin_b = db.user(tb, Role::OrgAdmin).await;

    let admin_s = session(&db, &admin).await;
    let admin_tok = bearer(&db, &admin).await;
    let eng_s = session(&db, &eng).await;
    let buyer_s = session(&db, &buyer).await;
    let guest_s = session(&db, &guest).await;
    let admin_b_s = session(&db, &admin_b).await;
    let dev_tok = device_token(&db, &eng).await;

    // Guests and device tokens are forbidden.
    assert_eq!(call(&app, Method::GET, "/v1/mcp/servers", &guest_s, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, "/v1/mcp/servers", &dev_tok, None).await.0, StatusCode::FORBIDDEN);

    // Non-interactive admin token cannot publish org MCP servers.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        &admin_tok,
        Some(json!({
            "scope": "org",
            "slug": "catalog-a",
            "name": "Catalog A",
            "transport": "http",
            "url": "https://mcp.corp.example/v1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Plaintext credential in header is rejected.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "bad-secret",
            "name": "Bad Secret",
            "transport": "http",
            "url": "https://mcp.corp.example/v1",
            "headers": [{ "k": "Authorization", "v": "Bearer sk-real-live-key", "secret": false }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Org admin registers an org-approved HTTP MCP server restricted to engineers.
    let (st, org_mcp) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "dist-mcp",
            "name": "Distributor MCP",
            "description": "Live parts lookup",
            "transport": "http",
            "url": "https://mcp.corp.example/v1",
            "headers": [{ "k": "Authorization", "v": "dist-api-key", "secret": true, "pre": "Bearer " }],
            "providers": ["claude", "codex"],
            "bots": ["bom-buyer"],
            "disabledTools": ["place_live_order"],
            "allowedRoles": ["engineer"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{org_mcp}");
    assert_eq!(org_mcp["status"], "active");
    assert_eq!(org_mcp["secretNames"], json!(["dist-api-key"]));
    let org_id = org_mcp["id"].as_str().unwrap().to_string();

    // Verify config_enc is encrypted at rest.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT config_enc FROM mcp_servers WHERE id = $1::uuid")
        .bind(&org_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    assert!(!contains(&enc, b"dist-api-key"), "vault reference metadata should be envelope-encrypted");

    // Engineer sees the org server; Purchasing (not in allowedRoles, lacks LlmUse) is forbidden; Tenant B sees nothing.
    let (st, eng_list) = call(&app, Method::GET, "/v1/mcp/servers", &eng_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(eng_list.as_array().unwrap().len(), 1);
    assert_eq!(eng_list[0]["canManage"], false);

    assert_eq!(call(&app, Method::GET, "/v1/mcp/servers", &buyer_s, None).await.0, StatusCode::FORBIDDEN);
    let (st, tb_list) = call(&app, Method::GET, "/v1/mcp/servers", &admin_b_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tb_list.as_array().unwrap().len(), 0);
    assert_eq!(call(&app, Method::GET, &format!("/v1/mcp/servers/{org_id}"), &admin_b_s, None).await.0, StatusCode::NOT_FOUND);

    // Engineer adds a personal stdio MCP server -> enters pending_approval via enable_external_mcp gate.
    let (st, user_mcp) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        &eng_s,
        Some(json!({
            "scope": "user",
            "slug": "bench-scope",
            "name": "Bench Scope",
            "transport": "stdio",
            "command": "npx",
            "args": ["-y", "@acme/scope-mcp"],
            "env": [{ "k": "LOG_LEVEL", "v": "info" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{user_mcp}");
    assert_eq!(user_mcp["status"], "pending_approval");
    let user_mcp_id = user_mcp["id"].as_str().unwrap().to_string();
    let approval_id = Uuid::parse_str(user_mcp["approvalId"].as_str().unwrap()).unwrap();

    // Pending server is NOT in GET /v1/hub/config yet.
    let (st, sync1) = call(&app, Method::GET, "/v1/hub/config", &eng_s, None).await;
    assert_eq!(st, StatusCode::OK, "{sync1}");
    assert_eq!(sync1["mcpServers"].as_array().unwrap().len(), 1);
    assert_eq!(sync1["mcpServers"][0]["id"], "dist-mcp");

    // Even OrgAdmin cannot view or delete Engineer's personal MCP server!
    let (st, admin_list) = call(&app, Method::GET, "/v1/mcp/servers", &admin_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(admin_list.as_array().unwrap().len(), 1, "admin must not see engineer personal MCP server");
    assert_eq!(call(&app, Method::GET, &format!("/v1/mcp/servers/{user_mcp_id}"), &admin_s, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, Method::DELETE, &format!("/v1/mcp/servers/{user_mcp_id}"), &admin_s, None).await.0, StatusCode::NOT_FOUND);

    // OrgAdmin approves the request, then Engineer activates their personal server.
    {
        let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
        let mut admin_interactive = admin.clone();
        admin_interactive.auth = AuthKind::Session;
        policy::decide(&mut tx, &admin_interactive, approval_id, true, Some("approved for lab")).await.unwrap();
        tx.commit().await.unwrap();
    }
    let (st, activated) = call(&app, Method::POST, &format!("/v1/mcp/servers/{user_mcp_id}/activate"), &eng_s, None).await;
    assert_eq!(st, StatusCode::OK, "{activated}");
    assert_eq!(activated["status"], "active");

    // Now both org and personal servers appear in /v1/hub/config.
    let (st, sync2) = call(&app, Method::GET, "/v1/hub/config", &eng_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sync2["mcpServers"].as_array().unwrap().len(), 2);

    // OrgAdmin tightens policy: only `http` transport and `*.corp.example` hosts; personal MCP servers disabled.
    {
        let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
        let mut admin_interactive = admin.clone();
        admin_interactive.auth = AuthKind::Session;
        let strict = McpSkillPolicy {
            allow_user_mcp_servers: false,
            allowed_transports: vec!["http".into()],
            allowed_remote_hosts: vec!["*.corp.example".into()],
            ..Default::default()
        };
        policy::save_mcp_skill_policy(&mut tx, &admin_interactive, &strict).await.unwrap();
        tx.commit().await.unwrap();
    }
    // Personal stdio server immediately drops out of /v1/hub/config and reports policyBlocked!
    let (st, sync3) = call(&app, Method::GET, "/v1/hub/config", &eng_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sync3["mcpServers"].as_array().unwrap().len(), 1);
    assert_eq!(sync3["mcpServers"][0]["id"], "dist-mcp");

    let (st, got_user) = call(&app, Method::GET, &format!("/v1/mcp/servers/{user_mcp_id}"), &eng_s, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(got_user["policyBlocked"].is_string());

    db.cleanup().await;
}

#[tokio::test]
async fn skills_inline_scripts_approval_git_and_vm_mtls_sync() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), migrator()]).await else { return };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);
    let mtls_app = vm_mtls_router_with_rate(ctx.clone(), 60);

    let ta = db.tenant("acme").await;
    let admin = db.user(ta, Role::OrgAdmin).await;
    let eng = db.user(ta, Role::Engineer).await;

    let admin_s = session(&db, &admin).await;
    let eng_s = session(&db, &eng).await;

    // Markdown-only org skill activates immediately with auto frontmatter.
    let (st, md_skill) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "dfm-check",
            "name": "DFM Check",
            "description": "Verify clearances and annular rings.",
            "sourceKind": "inline",
            "content": "# Steps\nInspect trace-to-pad clearances."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{md_skill}");
    assert_eq!(md_skill["status"], "active");
    assert!(md_skill["content"].as_str().unwrap().starts_with("---\nname: dfm-check\n"));
    let md_skill_id = md_skill["id"].as_str().unwrap().to_string();

    // Content is encrypted at rest.
    let enc: Vec<u8> = sqlx::query_scalar("SELECT content_enc FROM skills WHERE id = $1::uuid")
        .bind(&md_skill_id)
        .fetch_one(db.admin_pool())
        .await
        .unwrap();
    assert!(!contains(&enc, b"Inspect trace-to-pad"));

    // Path traversal in extra files is rejected.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &eng_s,
        Some(json!({
            "scope": "user",
            "slug": "bad-path",
            "name": "Bad Path",
            "sourceKind": "inline",
            "content": "hello",
            "files": { "../escape.sh": "echo bad" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Personal skill with executable Python script triggers approve_skill_scripts gate.
    let (st, script_skill) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &eng_s,
        Some(json!({
            "scope": "user",
            "slug": "bom-helper",
            "name": "BOM Helper",
            "description": "Runs BOM cost check.",
            "sourceKind": "inline",
            "content": "Run scripts/check.py",
            "files": { "scripts/check.py": "#!/usr/bin/env python3\nprint('ok')\n" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{script_skill}");
    assert_eq!(script_skill["status"], "pending_approval");
    assert_eq!(script_skill["scripts"], json!(["scripts/check.py"]));
    let script_id = script_skill["id"].as_str().unwrap().to_string();
    let appr_id = Uuid::parse_str(script_skill["approvalId"].as_str().unwrap()).unwrap();

    // Approve script skill and activate it.
    {
        let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
        let mut admin_interactive = admin.clone();
        admin_interactive.auth = AuthKind::Session;
        policy::decide(&mut tx, &admin_interactive, appr_id, true, None).await.unwrap();
        tx.commit().await.unwrap();
    }
    let (st, act) = call(&app, Method::POST, &format!("/v1/skills/{script_id}/activate"), &eng_s, None).await;
    assert_eq!(st, StatusCode::OK, "{act}");
    assert_eq!(act["status"], "active");

    // Seed a running VM assigned to Engineer with a valid device cert to test mTLS POST /v1/relay/vm/config.
    let vm_id = Uuid::new_v4();
    let serial = Uuid::new_v4().simple().to_string();
    let spiffe_uri = format!("spiffe://backplane.enterprise/tenant/{}/vm/{vm_id}", ta.0);
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) \
         VALUES ($1, $2, 'lab-vm', $3, 'running', now())",
    )
    .bind(vm_id)
    .bind(ta.0)
    .bind(eng.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '12 hours')",
    )
    .bind(&serial)
    .bind(ta.0)
    .bind(vm_id)
    .bind(&spiffe_uri)
    .execute(db.admin_pool())
    .await
    .unwrap();

    // Missing mTLS identity -> 401.
    let req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid mTLS identity -> gets both org skill and Engineer's approved personal skill + fingerprint.
    let now = OffsetDateTime::now_utc();
    let ident = VerifiedBoatIdentity {
        tenant_id: ta,
        vm_id,
        serial_hex: serial,
        spiffe_uri,
        not_before: now,
        not_after: now + Duration::from_secs(3600),
    };
    let mut req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ident.clone());
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["unchanged"], false);
    assert_eq!(body["skills"].as_array().unwrap().len(), 2);
    let fp = body["fingerprint"].as_str().unwrap().to_string();

    // Second sync with matching haveFingerprint returns unchanged: true.
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/v1/relay/vm/config")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "haveFingerprint": fp }).to_string()))
        .unwrap();
    req.extensions_mut().insert(ident.clone());
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body2: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body2["unchanged"], true);
    assert!(body2.get("skills").is_none());

    // GET /v1/hub/config?haveFingerprint=<fp> also returns unchanged: true.
    let (st, user_same) = call(&app, Method::GET, &format!("/v1/hub/config?haveFingerprint={fp}"), &eng_s, None).await;
    assert_eq!(st, StatusCode::OK, "{user_same}");
    assert_eq!(user_same["unchanged"], true);
    assert!(user_same.get("skills").is_none());

    // Revoking the device cert immediately blocks mTLS sync (401).
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE tenant_id = $1 AND vm_id = $2")
        .bind(ta.0)
        .bind(vm_id)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let mut req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ident);
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    db.cleanup().await;
}

#[tokio::test]
async fn vm_config_sync_end_to_end_over_mtls() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else {
        return;
    };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);
    let mtls_app = vm_mtls_router_with_rate(ctx.clone(), 60);

    let ta = db.tenant("acme-mtls-sync").await;
    let admin = db.user(ta, Role::OrgAdmin).await;
    let eng = db.user(ta, Role::Engineer).await;
    let admin_s = session(&db, &admin).await;

    // Seed one org MCP server and one org inline skill with a supporting file.
    let (st, mcp_out) = call(
        &app,
        Method::POST,
        "/v1/mcp/servers",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "parts-mcp",
            "name": "Parts MCP",
            "transport": "http",
            "url": "https://parts.acme.test/mcp"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{mcp_out}");

    let (st, skill_out) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "drc-check",
            "name": "DRC Check",
            "description": "Run DRC checks",
            "sourceKind": "inline",
            "content": "---\nname: drc-check\ndescription: Run DRC checks\n---\nAlways run DRC.",
            "files": { "references/rules.md": "# Rules\nClearance >= 0.15mm" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{skill_out}");
    let skill_id = skill_out["id"].as_str().unwrap().to_string();

    // Stand up a real TLS 1.3 + mTLS server with a BoatCa-issued VM device cert.
    let ca = BoatCa::generate_ephemeral("Test Boat CA").unwrap();
    let vm_id = Uuid::new_v4();
    let issued = ca.issue_device_cert(ta, vm_id, Duration::from_secs(3600)).unwrap();

    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) \
         VALUES ($1, $2, 'cloud-hub-1', $3, 'running', now())",
    )
    .bind(vm_id)
    .bind(ta.0)
    .bind(eng.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '12 hours')",
    )
    .bind(&issued.serial_hex)
    .bind(ta.0)
    .bind(vm_id)
    .bind(&issued.spiffe_uri)
    .execute(db.admin_pool())
    .await
    .unwrap();

    let server = MtlsRelayServer::new(&ca, &["127.0.0.1", "localhost"], mtls_app).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    let tmp = std::env::temp_dir().join(format!("bpe-vmcfg-e2e-{}", Uuid::new_v4().simple()));
    let home = tmp.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let ca_path = tmp.join("ca.pem");
    let cert_path = tmp.join("device.crt");
    let key_path = tmp.join("device.key");
    std::fs::write(&ca_path, ca.ca_cert_pem()).unwrap();
    std::fs::write(&cert_path, &issued.cert_pem).unwrap();
    std::fs::write(&key_path, issued.key_pem.expose()).unwrap();

    // Plant a hand-added skill on the VM that must survive sync and cleanup.
    let hand_dir = home.join("skills/local-only");
    std::fs::create_dir_all(&hand_dir).unwrap();
    std::fs::write(hand_dir.join("SKILL.md"), "# Hand-added skill\n").unwrap();

    let cfg = ConfigSyncConfig {
        api_url: format!("https://127.0.0.1:{}", addr.port()),
        ca_cert: ca_path,
        client_cert: cert_path,
        client_key: key_path,
        home: home.clone(),
    };

    // 1. Initial sync materializes MCP config and org inline skill + extra file.
    let r1 = sync_once(&cfg).await.unwrap();
    assert!(!r1.unchanged);
    assert_eq!(r1.mcp_servers, 1);
    assert_eq!(r1.skills_synced, 1);
    assert_eq!(r1.skills_removed, 0);
    assert!(home.join("skills/drc-check/SKILL.md").exists());
    assert_eq!(
        std::fs::read_to_string(home.join("skills/drc-check/references/rules.md")).unwrap(),
        "# Rules\nClearance >= 0.15mm"
    );
    let mcp_json: Value = serde_json::from_str(&std::fs::read_to_string(home.join("mcp.enterprise.json")).unwrap()).unwrap();
    assert_eq!(mcp_json["servers"][0]["id"], "parts-mcp");

    // 2. Second sync sends haveFingerprint and returns unchanged: true.
    let r2 = sync_once(&cfg).await.unwrap();
    assert!(r2.unchanged);
    assert_eq!(r2.fingerprint, r1.fingerprint);

    // 3. Disabling the skill removes it from the VM without touching hand-added skills.
    let (st, dis) = call(&app, Method::POST, &format!("/v1/skills/{skill_id}/disable"), &admin_s, None).await;
    assert_eq!(st, StatusCode::OK, "{dis}");
    let r3 = sync_once(&cfg).await.unwrap();
    assert!(!r3.unchanged);
    assert_eq!(r3.skills_synced, 0);
    assert_eq!(r3.skills_removed, 1);
    assert!(!home.join("skills/drc-check").exists());
    assert_eq!(std::fs::read_to_string(hand_dir.join("SKILL.md")).unwrap(), "# Hand-added skill\n");

    // 4. Revoking the device cert rejects subsequent syncs.
    sqlx::query("UPDATE boat_device_certs SET revoked_at = now() WHERE tenant_id = $1 AND vm_id = $2")
        .bind(ta.0)
        .bind(vm_id)
        .execute(db.admin_pool())
        .await
        .unwrap();
    let err = sync_once(&cfg).await.unwrap_err();
    assert!(err.to_string().contains("expired or revoked"), "{err:#}");

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
    db.cleanup().await;
}

#[tokio::test]
async fn vm_hub_config_enforces_effective_user_policy_and_tenant_status() {
    let Some(db) = TestDb::new([bp_ent_relay::migrator(), bp_ent_push::migrator(), migrator()]).await else {
        return;
    };
    let ctx = db.app_ctx();
    let app = router_with_limits(ctx.clone(), 60);
    let mtls_app = vm_mtls_router_with_rate(ctx.clone(), 60);

    let ta = db.tenant("acme-policy-sync").await;
    let admin = db.user(ta, Role::OrgAdmin).await;
    let eng = db.user(ta, Role::Engineer).await;
    let admin_s = session(&db, &admin).await;
    let eng_s = session(&db, &eng).await;

    // Role-scoped org skill (engineer only) + personal engineer skill.
    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &admin_s,
        Some(json!({
            "scope": "org",
            "slug": "eng-only-skill",
            "name": "Eng Only",
            "description": "Engineer org skill",
            "sourceKind": "inline",
            "content": "# Eng Only",
            "allowedRoles": ["engineer"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = call(
        &app,
        Method::POST,
        "/v1/skills",
        &eng_s,
        Some(json!({
            "scope": "user",
            "slug": "eng-personal",
            "name": "Eng Personal",
            "description": "Personal skill",
            "sourceKind": "inline",
            "content": "# Personal"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let vm_id = Uuid::new_v4();
    let serial = Uuid::new_v4().simple().to_string();
    let spiffe_uri = format!("spiffe://backplane.enterprise/tenant/{}/vm/{vm_id}", ta.0);
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, state, started_at) \
         VALUES ($1, $2, 'policy-vm', $3, 'running', now())",
    )
    .bind(vm_id)
    .bind(ta.0)
    .bind(eng.user_id.0)
    .execute(db.admin_pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '12 hours')",
    )
    .bind(&serial)
    .bind(ta.0)
    .bind(vm_id)
    .bind(&spiffe_uri)
    .execute(db.admin_pool())
    .await
    .unwrap();

    let now = OffsetDateTime::now_utc();
    let ident = VerifiedBoatIdentity {
        tenant_id: ta,
        vm_id,
        serial_hex: serial,
        spiffe_uri,
        not_before: now,
        not_after: now + Duration::from_secs(3600),
    };

    // Baseline: Engineer with full seat gets both role-scoped org skill and personal skill.
    let mut req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ident.clone());
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["skills"].as_array().unwrap().len(), 2);

    // Deny `AiLlmUse` via per-user override: Engineer's personal & role-scoped org skills drop out.
    {
        let mut overrides = bp_ent_core::user_policy::UserPermissionOverrides::default();
        overrides.capabilities.insert(
            bp_ent_core::user_policy::Capability::AiLlmUse,
            bp_ent_core::user_policy::OverrideDecision::Deny,
        );
        let mut tx = ctx.db.tenant_tx(ta).await.unwrap();
        bp_ent_core::user_policy::save_user_overrides(&mut tx, ta, eng.user_id, admin.user_id, &overrides)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let mut req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ident.clone());
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["skills"].as_array().unwrap().len(), 0, "policy-denied user must not receive personal or role-scoped skills: {body}");

    // Suspending the tenant immediately blocks mTLS hub config sync (403).
    sqlx::query("UPDATE tenants SET status = 'suspended' WHERE id = $1")
        .bind(ta.0)
        .execute(db.admin_pool())
        .await
        .unwrap();

    let mut req = Request::builder().method(Method::POST).uri("/v1/relay/vm/config").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ident);
    let resp = mtls_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    db.cleanup().await;
}
