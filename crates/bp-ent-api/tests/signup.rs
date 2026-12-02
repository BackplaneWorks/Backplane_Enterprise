//! Self-serve signup, social login, desktop loopback and team invitations,
//! over HTTP against a real Postgres, with a fake social provider.

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use bp_ent_api::mailer::MemoryMailer;
use bp_ent_api::social::{SocialIdentity, SocialProvider, SocialProviders};
use bp_ent_api::state::{ApiConfig, ApiState};
use bp_ent_core::testkit::{TestDb, TEST_ORIGIN};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

/// Codes are `subject|email|name`; anything else is refused.
struct FakeGitHub;

#[async_trait]
impl SocialProvider for FakeGitHub {
    fn id(&self) -> &'static str {
        "github"
    }
    async fn authorize_url(&self, redirect_uri: &str, state: &str, _nonce: &str, _v: &str) -> bp_ent_core::Result<String> {
        let mut u = url::Url::parse("https://idp.test/authorize").unwrap();
        u.query_pairs_mut().append_pair("state", state).append_pair("redirect_uri", redirect_uri);
        Ok(u.into())
    }
    async fn exchange(&self, _r: &str, code: &str, _v: &str, _n: &str) -> bp_ent_core::Result<SocialIdentity> {
        let mut it = code.split('|');
        match (it.next(), it.next(), it.next()) {
            (Some(s), Some(e), Some(n)) => Ok(SocialIdentity { provider: "github", subject: s.into(), email: e.into(), name: n.into() }),
            _ => Err(bp_ent_core::Error::Unauthorized),
        }
    }
}

struct H {
    db: TestDb,
    app: Router,
    mail: Arc<MemoryMailer>,
}

async fn harness() -> Option<H> {
    let db = TestDb::new(bp_ent_api::migrators().into_iter().skip(1)).await?;
    let mut st = ApiState::new(db.app_ctx(), ApiConfig::for_tests());
    st.social = SocialProviders::default().with(Arc::new(FakeGitHub));
    let mail = Arc::new(MemoryMailer::default());
    st.mailer = mail.clone();
    let app = bp_ent_api::app(st, bp_ent_api::Mounts::default()).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
    Some(H { db, app, mail })
}

const SESSION: &str = "__Host-bpe_session";
const FLOW: &str = "__Host-bpe_signup";

fn cookie_value(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix(&format!("{name}=")).map(|r| r.split(';').next().unwrap_or("").to_string()))
        .filter(|v| !v.is_empty())
}

impl H {
    async fn call(&self, method: Method, path: &str, cookies: &[(&str, &str)], body: Option<Value>) -> (StatusCode, Value, HeaderMap) {
        let mut req = Request::builder().method(method.clone()).uri(path);
        if !cookies.is_empty() {
            let c: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header(header::COOKIE, c.join("; "));
        }
        if method != Method::GET {
            req = req.header(header::ORIGIN, TEST_ORIGIN).header("x-bp-csrf", "1");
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

    /// Start a flow; answers (state, flow cookie).
    async fn start(&self, body: Value) -> (String, String) {
        let (s, v, h) = self.call(Method::POST, "/v1/signup/start", &[], Some(body.clone())).await;
        assert_eq!(s, StatusCode::OK, "{body} -> {v}");
        let url = url::Url::parse(v["authorizeUrl"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1.to_string();
        (state, cookie_value(&h, FLOW).expect("flow cookie"))
    }

    /// Finish a flow; answers the redirect target and the session cookie.
    async fn finish(&self, state: &str, flow: &str, code: &str) -> (String, Option<String>) {
        let path = format!(
            "/v1/signup/callback/github?{}",
            url::form_urlencoded::Serializer::new(String::new()).append_pair("state", state).append_pair("code", code).finish()
        );
        let (s, _, h) = self.call(Method::GET, &path, &[(FLOW, flow)], None).await;
        assert!(s.is_redirection(), "{s}");
        (h.get(header::LOCATION).unwrap().to_str().unwrap().to_string(), cookie_value(&h, SESSION))
    }

    async fn signup(&self, body: Value, code: &str) -> (String, Option<String>) {
        let (state, flow) = self.start(body).await;
        self.finish(&state, &flow, code).await
    }

    async fn scalar<T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin>(&self, q: &str, arg: &str) -> T {
        sqlx::query_scalar(q).bind(arg).fetch_one(self.db.admin_pool()).await.unwrap()
    }
}

#[tokio::test]
async fn signup_login_desktop_and_invitations() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let Some(h) = harness().await else { return };

    // Config lists the provider.
    let (_, cfg, _) = h.call(Method::GET, "/v1/signup/config", &[], None).await;
    assert_eq!(cfg, json!({ "enabled": true, "providers": ["github"] }));

    // 1. Personal Cloud Home signup -> org_admin, session, lands on billing.
    let (to, session) = h.signup(json!({ "provider": "github", "kind": "personal" }), "101|ada@example.com|Ada").await;
    assert_eq!(to, format!("{TEST_ORIGIN}/admin/billing?welcome=1"));
    let ada_session = session.expect("session cookie");
    let edition: String = h.scalar("SELECT t.edition FROM tenants t JOIN users u ON u.tenant_id = t.id WHERE u.email = $1", "ada@example.com").await;
    assert_eq!(edition, "cloud_home");
    let role: String = h.scalar("SELECT role FROM users WHERE email = $1", "ada@example.com").await;
    assert_eq!(role, "org_admin");
    let (s, me, _) = h.call(Method::GET, "/v1/me", &[(SESSION, &ada_session)], None).await;
    assert_eq!(s, StatusCode::OK, "{me}");

    // The state is single use, and must come back with its own cookie.
    let (state, flow) = h.start(json!({ "provider": "github" })).await;
    let (to, sess) = h.finish(&state, "wrong-cookie-value-wrong-cookie-value-xx", "102|eve@example.com|Eve").await;
    assert!(to.ends_with("/signup?error=failed") && sess.is_none(), "{to}");
    let (to, _) = h.finish(&state, &flow, "103|bob2@example.com|B").await;
    assert!(!to.contains("error"), "{to}");
    let (to, _) = h.finish(&state, &flow, "103|bob2@example.com|B").await;
    assert!(to.ends_with("error=failed"), "replayed state must fail: {to}");

    // 2. Team signup: slug checks, then an Enterprise org.
    let (_, chk, _) = h.call(Method::GET, "/v1/signup/slug-check?slug=admin", &[], None).await;
    assert_eq!(chk["reason"], "reserved");
    let (s, _, _) = h.call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "kind": "team", "orgName": "Acme", "orgSlug": "Not Valid" }))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (to, acme_session) = h.signup(json!({ "provider": "github", "kind": "team", "orgName": "Acme Hardware", "orgSlug": "acme-hw" }), "201|alice@acme.io|Alice").await;
    assert!(to.ends_with("/admin/billing?welcome=1"), "{to}");
    let acme_session = acme_session.unwrap();
    let edition: String = h.scalar("SELECT edition FROM tenants WHERE slug = $1", "acme-hw").await;
    assert_eq!(edition, "enterprise");
    let (_, chk, _) = h.call(Method::GET, "/v1/signup/slug-check?slug=acme-hw", &[], None).await;
    assert_eq!(chk, json!({ "slug": "acme-hw", "available": false, "reason": "taken" }));
    let (s, _, _) = h.call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "kind": "team", "orgName": "X", "orgSlug": "acme-hw" }))).await;
    assert_eq!(s, StatusCode::CONFLICT);

    // 3. Returning social login finds the workspace; unknown accounts don't get one.
    let (to, sess) = h.signup(json!({ "provider": "github", "intent": "login" }), "201|alice@acme.io|Alice").await;
    assert_eq!(to, format!("{TEST_ORIGIN}/"));
    assert!(sess.is_some());
    let (to, sess) = h.signup(json!({ "provider": "github", "intent": "login" }), "999|nobody@example.com|N").await;
    assert!(to.ends_with("/login?error=no_account") && sess.is_none(), "{to}");

    // 4. Desktop loopback: code to 127.0.0.1, traded with the PKCE verifier.
    let verifier = "v".repeat(64);
    let challenge = bp_ent_api::oidc::pkce_challenge(&verifier);
    let (to, sess) = h
        .signup(
            json!({ "provider": "github", "intent": "login", "desktopRedirect": "http://127.0.0.1:53682/callback", "desktopChallenge": challenge }),
            "201|alice@acme.io|Alice",
        )
        .await;
    assert!(sess.is_none(), "desktop flows get no browser session");
    let u = url::Url::parse(&to).unwrap();
    assert_eq!(u.host_str(), Some("127.0.0.1"));
    let code = u.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let (s, tok, _) = h.call(Method::POST, "/v1/auth/desktop/token", &[], Some(json!({ "code": code, "codeVerifier": verifier }))).await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    assert!(tok["token"].as_str().is_some());
    let (s, _, _) = h
        .call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "desktopRedirect": "http://evil.example/cb", "desktopChallenge": challenge })))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "non-loopback desktop redirects are refused");

    // 4b. A phone app: the code comes back on its own URL scheme, and is worth nothing without the verifier.
    let phone_verifier = "p".repeat(64);
    let phone_challenge = bp_ent_api::oidc::pkce_challenge(&phone_verifier);
    let phone = json!({ "provider": "github", "intent": "login", "desktopRedirect": "backplane://enterprise/callback", "desktopChallenge": phone_challenge });
    let (to, sess) = h.signup(phone.clone(), "201|alice@acme.io|Alice").await;
    assert!(sess.is_none(), "a phone flow gets no browser session");
    let code = to.strip_prefix("backplane://enterprise/callback?code=").unwrap_or_else(|| panic!("the phone's redirect, exactly: {to}")).to_string();
    assert!(!code.contains('&') && !code.is_empty());
    let (s, _, _) = h.call(Method::POST, "/v1/auth/desktop/token", &[], Some(json!({ "code": code, "codeVerifier": "x".repeat(64) }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a code another app intercepted on the scheme is useless without the verifier");
    let (s, _, _) = h.call(Method::POST, "/v1/auth/desktop/token", &[], Some(json!({ "code": code, "codeVerifier": phone_verifier }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "and that attempt burned it");
    let (to, _) = h.signup(phone, "201|alice@acme.io|Alice").await;
    let code = to.strip_prefix("backplane://enterprise/callback?code=").unwrap().to_string();
    let (s, tok, _) = h.call(Method::POST, "/v1/auth/desktop/token", &[], Some(json!({ "code": code, "codeVerifier": phone_verifier, "deviceName": "Alice's phone" }))).await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    let phone_token = tok["token"].as_str().unwrap().to_string();
    assert!(phone_token.starts_with("bpe_u_"), "an account token, the kind the phone already stores");
    let me = h.app.clone().oneshot(Request::builder().uri("/v1/me").header(header::AUTHORIZATION, format!("Bearer {phone_token}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(me.status(), StatusCode::OK, "the phone's token is the person's API token");
    for near in ["backplane://enterprise/callback/", "backplane://enterprise/callback?next=x", "backplane://other/callback", "bpgpui://enterprise/callback"] {
        let (s, _, _) = h
            .call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "desktopRedirect": near, "desktopChallenge": phone_challenge })))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{near}");
    }

    // 5. Invitations: admin invites, mail carries the link, preview hides the address.
    let (s, inv, _) = h.call(Method::POST, "/v1/admin/invitations", &[(SESSION, &acme_session)], Some(json!({ "email": "Bob@Acme.io", "role": "engineer" }))).await;
    assert_eq!(s, StatusCode::CREATED, "{inv}");
    assert_eq!(inv["status"], "pending");
    assert_eq!(inv["emailSent"], true);
    assert!(inv["userId"].as_str().is_some());
    let accept = inv["acceptUrl"].as_str().unwrap().to_string();
    {
        let sent = h.mail.0.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, "bob@acme.io");
        assert!(sent[0].text.contains(&accept));
    }
    let token = url::Url::parse(&accept).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.to_string();
    let (s, pv, _) = h.call(Method::GET, &format!("/v1/invites/preview?token={}", urlencode(&token)), &[], None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(pv["orgName"], "Acme Hardware");
    assert_eq!(pv["emailHint"], "b***@acme.io");
    // Invitations are admin-only and tenant-scoped.
    let (s, _, _) = h.call(Method::GET, "/v1/admin/invitations", &[(SESSION, &ada_session)], None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, ada_list, _) = h.call(Method::GET, "/v1/admin/invitations", &[(SESSION, &ada_session)], None).await;
    assert_eq!(ada_list, json!([]));

    // A different account cannot use Bob's link.
    let (to, sess) = h.signup(json!({ "provider": "github", "invite": token }), "301|mallory@evil.io|M").await;
    assert!(to.ends_with("/invite?error=not_allowed") && sess.is_none(), "{to}");
    // Bob can, once.
    let (to, sess) = h.signup(json!({ "provider": "github", "invite": token }), "302|bob@acme.io|Bob").await;
    assert_eq!(to, format!("{TEST_ORIGIN}/"));
    assert!(sess.is_some());
    let bob: (String, String) = sqlx::query_as("SELECT u.role, u.status FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE t.slug = 'acme-hw' AND u.email = 'bob@acme.io'")
        .fetch_one(h.db.admin_pool())
        .await
        .unwrap();
    assert_eq!(bob, ("engineer".into(), "active".into()));
    let (s, _, _) = h.call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "invite": token }))).await;
    assert_eq!(s, StatusCode::CONFLICT, "a used invitation is dead");
    let audited: i64 = h.scalar("SELECT count(*) FROM audit_log WHERE action = $1", "invitation.accepted").await;
    assert_eq!(audited, 1);

    // Revoke: the link stops working.
    let (_, inv2, _) = h.call(Method::POST, "/v1/admin/invitations", &[(SESSION, &acme_session)], Some(json!({ "email": "carol@acme.io", "role": "purchasing" }))).await;
    let id = inv2["id"].as_str().unwrap();
    let (s, _, _) = h.call(Method::DELETE, &format!("/v1/admin/invitations/{id}"), &[(SESSION, &acme_session)], None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let t2 = url::Url::parse(inv2["acceptUrl"].as_str().unwrap()).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.to_string();
    let (s, _, _) = h.call(Method::GET, &format!("/v1/invites/preview?token={}", urlencode(&t2)), &[], None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // 5b. Once the org turns on its own SSO, Google / GitHub is no longer a
    //     way in: neither for linked members nor through new invitations.
    let (_, inv3, _) = h.call(Method::POST, "/v1/admin/invitations", &[(SESSION, &acme_session)], Some(json!({ "email": "dave@acme.io", "role": "engineer" }))).await;
    let t3 = url::Url::parse(inv3["acceptUrl"].as_str().unwrap()).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.to_string();
    // Started before SSO was enabled...
    let (st3, flow3) = h.start(json!({ "provider": "github", "invite": t3 })).await;
    sqlx::query(
        "INSERT INTO identity_providers (id, tenant_id, kind, display_name, issuer, client_id, enabled) \
         SELECT gen_random_uuid(), id, 'google', 'Google Workspace', 'https://accounts.google.com', 'cid', true FROM tenants WHERE slug = 'acme-hw'",
    )
    .execute(h.db.admin_pool())
    .await
    .unwrap();
    // ...and finished after: refused under the lock.
    let (to, sess) = h.finish(&st3, &flow3, "401|dave@acme.io|Dave").await;
    assert!(to.ends_with("/invite?error=sso_required") && sess.is_none(), "{to}");
    let (to, sess) = h.signup(json!({ "provider": "github", "intent": "login" }), "201|alice@acme.io|Alice").await;
    assert!(to.ends_with("/login?error=sso_required") && sess.is_none(), "{to}");
    let (s, _, _) = h.call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "invite": t3 }))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, pv3, _) = h.call(Method::GET, &format!("/v1/invites/preview?token={}", urlencode(&t3)), &[], None).await;
    assert_eq!(pv3["ssoRequired"], true);
    assert_eq!(pv3["orgSlug"], "acme-hw");
    let dave: String = h.scalar("SELECT status FROM users WHERE email = $1", "dave@acme.io").await;
    assert_eq!(dave, "invited", "dave can still join through the org SSO");

    // 5c. A workspace that is closed or suspended takes no one in, and its
    //     members cannot sign in with Google / GitHub.
    let (_, gone_session) = h.signup(json!({ "provider": "github", "kind": "team", "orgName": "Gone", "orgSlug": "gone-co" }), "501|gina@gone.io|Gina").await;
    let gone_session = gone_session.unwrap();
    let (_, inv5, _) = h.call(Method::POST, "/v1/admin/invitations", &[(SESSION, &gone_session)], Some(json!({ "email": "hal@gone.io", "role": "engineer" }))).await;
    let t5 = url::Url::parse(inv5["acceptUrl"].as_str().unwrap()).unwrap().query_pairs().find(|(k, _)| k == "token").unwrap().1.to_string();
    let (st5, flow5) = h.start(json!({ "provider": "github", "invite": t5 })).await;
    sqlx::query("UPDATE tenants SET status = 'suspended' WHERE slug = 'gone-co'").execute(h.db.admin_pool()).await.unwrap();
    let (to, sess) = h.finish(&st5, &flow5, "502|hal@gone.io|Hal").await;
    assert!(to.ends_with("/invite?error=invite_invalid") && sess.is_none(), "{to}");
    let (s, _, _) = h.call(Method::GET, &format!("/v1/invites/preview?token={}", urlencode(&t5)), &[], None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = h.call(Method::POST, "/v1/signup/start", &[], Some(json!({ "provider": "github", "invite": t5 }))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (to, sess) = h.signup(json!({ "provider": "github", "intent": "login" }), "501|gina@gone.io|Gina").await;
    assert!(to.ends_with("/login?error=no_account") && sess.is_none(), "{to}");

    // 6. One account owns at most MAX_OWNED_WORKSPACES workspaces.
    for _ in 1..bp_ent_api::routes::signup::MAX_OWNED_WORKSPACES {
        let (to, _) = h.signup(json!({ "provider": "github" }), "101|ada@example.com|Ada").await;
        assert!(!to.contains("error"), "{to}");
    }
    let (to, _) = h.signup(json!({ "provider": "github" }), "101|ada@example.com|Ada").await;
    assert!(to.ends_with("/signup?error=too_many_workspaces"), "{to}");

    h.db.cleanup().await;
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
