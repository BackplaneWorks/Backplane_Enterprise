//! A phone reaching the hub on its person's VM through the control plane
//! (`/v1/relay/hub/{vm}/…`, `bp_ent_relay::hub_client`), end to end over the
//! real mTLS tunnel and the real VM agent, next to a live desktop session:
//! - the Enterprise token (header or `?token=`) authorizes; the hub sees its
//!   own credential and never the Enterprise one
//! - only the VM's own person gets through; other users, other tenants, a
//!   browser session token and no token are refused
//! - the hub-to-hub peer surface is not reachable this way
//! - bodies and socket messages larger than one relay frame cross intact
//! - a stopped VM answers `vm_not_running` and its open sockets end
//! - an agent started without the hub's token file serves nobody

mod common;

use axum::body::Body;
use axum::extract::ws::{Message as HubMsg, WebSocketUpgrade};
use axum::http::{header, HeaderMap, Method, Request, StatusCode, Uri};
use bp_ent_core::testkit::TestDb;
use bp_ent_core::{AuthKind, Role};
use bp_ent_relay::{bridge, client_router_with_state, migrator, mtls_router_with_state, BoatCa, LocalMockProvisioner, MtlsRelayServer, RelayState};
use futures::{SinkExt, StreamExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;
use uuid::Uuid;

const HUB_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// What the hub saw of a request: its credential, its query, and whether anything of the caller's Enterprise token arrived.
fn seen(headers: &HeaderMap, uri: &Uri) -> serde_json::Value {
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let all = format!("{uri} {headers:?}");
    serde_json::json!({
        "hubCredential": auth == format!("Bearer {HUB_TOKEN}"),
        "query": uri.query().unwrap_or(""),
        "leak": all.contains("bpe_"),
        "client": headers.get("x-backplane-client").and_then(|v| v.to_str().ok()).unwrap_or(""),
        "peer": headers.get("x-backplane-peer").and_then(|v| v.to_str().ok()).unwrap_or(""),
        "cookie": headers.contains_key(header::COOKIE),
    })
}

fn mock_hub() -> axum::Router {
    axum::Router::new()
        .route("/hello", axum::routing::get(|headers: HeaderMap, uri: Uri| async move { axum::Json(seen(&headers, &uri)) }))
        .route(
            "/big",
            axum::routing::get(|| async {
                ([(header::CONTENT_TYPE, "application/octet-stream"), (header::SET_COOKIE, "bp_token=leak"), (header::ETAG, "\"v1\"")], pattern(3 * 1024 * 1024 + 17))
            }),
        )
        .route(
            "/attach",
            axum::routing::post(|headers: HeaderMap, uri: Uri, body: axum::body::Bytes| async move {
                let mut v = seen(&headers, &uri);
                v["len"] = body.len().into();
                v["intact"] = (body.as_ref() == pattern(body.len()).as_slice()).into();
                v["contentType"] = headers.get(header::CONTENT_TYPE).and_then(|x| x.to_str().ok()).unwrap_or("").into();
                axum::Json(v)
            }),
        )
        .route("/far/rpc", axum::routing::post(|| async { "peer surface reached" }))
        .route(
            "/ws",
            axum::routing::get(|headers: HeaderMap, uri: Uri, ws: WebSocketUpgrade| async move {
                let q = uri.query().unwrap_or("").to_string();
                if !q.split('&').any(|kv| kv == format!("token={HUB_TOKEN}")) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let hello = seen(&headers, &uri).to_string();
                ws.max_message_size(16 * 1024 * 1024).max_frame_size(16 * 1024 * 1024).on_upgrade(move |mut s| async move {
                    let _ = s.send(HubMsg::Text(hello.into())).await;
                    while let Some(Ok(m)) = s.next().await {
                        match m {
                            HubMsg::Text(t) if t.as_str() == "big" => {
                                let _ = s.send(HubMsg::Binary(pattern(1024 * 1024 + 5).into())).await;
                            }
                            HubMsg::Text(t) => {
                                let _ = s.send(HubMsg::Text(format!("echo:{t}").into())).await;
                            }
                            HubMsg::Binary(b) => {
                                let ok = b.as_ref() == pattern(b.len()).as_slice();
                                let _ = s.send(HubMsg::Text(format!("bin:{}:{ok}", b.len()).into())).await;
                            }
                            HubMsg::Close(_) => break,
                            _ => {}
                        }
                    }
                })
            }),
        )
}

use axum::response::IntoResponse;

async fn serve(app: axum::Router) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    (addr, tokio::spawn(async move { let _ = axum::serve(l, app).await; }))
}

async fn free_addr() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

async fn api(app: &axum::Router, method: Method, uri: &str, token: &str, body: &str) -> (StatusCode, serde_json::Value) {
    let r = app
        .clone()
        .oneshot(Request::builder().method(method).uri(uri).header(header::AUTHORIZATION, format!("Bearer {token}")).header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = r.status();
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

/// A VM for `owner`, running, with its agent connected (serving phones when `token_file` is given).
#[allow(clippy::too_many_arguments)]
async fn vm_with_agent(app: &axum::Router, admin_tok: &str, owner_session: &str, owner: Uuid, name: &str, mtls_port: u16, hub: std::net::SocketAddr, dir: &std::path::Path, token_file: Option<PathBuf>) -> (Uuid, tokio::task::JoinHandle<()>) {
    let (s, created) = api(app, Method::POST, "/v1/vms", admin_tok, &serde_json::json!({ "name": name, "assignedUserId": owner }).to_string()).await;
    assert_eq!(s, StatusCode::OK, "{created}");
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    assert_eq!(api(app, Method::POST, &format!("/v1/vms/{vm_id}/wake"), admin_tok, "").await.0, StatusCode::OK);
    // A machine's identity goes to the person the hub is assigned to, not to the admin who made it.
    let (s, refused) = api(app, Method::POST, &format!("/v1/vms/{vm_id}/cert"), admin_tok, "{}").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(refused["error"]["message"].as_str().unwrap().contains("assigned to") && refused.get("keyPem").is_none());
    assert_eq!(api(app, Method::POST, &format!("/v1/vms/{vm_id}/enroll"), admin_tok, "").await.0, StatusCode::FORBIDDEN);
    let request = common::session_post(&format!("/v1/vms/{vm_id}/cert"), owner_session)
        .body(Body::from("{}")).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cert: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536).await.unwrap(),
    ).unwrap();
    let d = dir.join(name);
    std::fs::create_dir_all(&d).unwrap();
    for (f, k) in [("ca.pem", "caCertPem"), ("device.crt", "certPem"), ("device.key", "keyPem")] {
        std::fs::write(d.join(f), cert[k].as_str().unwrap()).unwrap();
    }
    let peer = free_addr().await;
    let task = tokio::spawn(async move {
        let _ = bridge::run_boat_agent(format!("wss://localhost:{mtls_port}/v1/relay/boat/connect"), d.join("ca.pem"), d.join("device.crt"), d.join("device.key"), format!("http://{hub}"), peer, token_file).await;
    });
    (vm_id, task)
}

type Ws = tokio_tungstenite::WebSocketStream<TcpStream>;

async fn ws_open(addr: std::net::SocketAddr, path: &str, bearer: Option<&str>) -> Result<Ws, u16> {
    let mut req = format!("ws://{addr}{path}").into_client_request().unwrap();
    if let Some(b) = bearer {
        req.headers_mut().insert(header::AUTHORIZATION, format!("Bearer {b}").parse().unwrap());
    }
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    cfg.max_message_size = Some(16 * 1024 * 1024);
    cfg.max_frame_size = Some(16 * 1024 * 1024);
    match tokio_tungstenite::client_async_with_config(req, tcp, Some(cfg)).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("socket: {e}"),
    }
}

async fn next_data(ws: &mut Ws) -> Option<Message> {
    loop {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await.expect("socket answer in time") {
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return None,
            Some(Ok(m)) => return Some(m),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_reaches_its_vm_hub_through_the_control_plane() {
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("phone-org").await;
    let other_tenant = tdb.tenant("rival-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let owner = tdb.user(tenant, Role::Engineer).await;
    let colleague = tdb.user(tenant, Role::Engineer).await;
    let outsider = tdb.user(other_tenant, Role::OrgAdmin).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_owner = tdb.token(&owner, AuthKind::UserToken).await;
    let tok_colleague = tdb.token(&colleague, AuthKind::UserToken).await;
    let tok_outsider = tdb.token(&outsider, AuthKind::UserToken).await;
    let tok_session = tdb.token(&owner, AuthKind::Session).await;
    assert!(tok_owner.starts_with("bpe_"), "the leak checks below look for this prefix");

    let ca = Arc::new(BoatCa::generate_ephemeral("Test VM CA").unwrap());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca.clone());
    state.provisioner = Arc::new(LocalMockProvisioner::default());
    // The two surfaces as deployed: clients on one listener, VMs (mTLS) on the other.
    let app = client_router_with_state(state.clone());
    let (client_addr, client_task) = serve(app.clone()).await;
    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_port = mtls_listener.local_addr().unwrap().port();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_router_with_state(state.clone())).unwrap();
    let mtls_task = tokio::spawn(async move { let _ = mtls_server.serve(mtls_listener).await; });

    let dir = std::env::temp_dir().join(format!("bp-hub-client-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("token");
    std::fs::write(&token_file, format!("{HUB_TOKEN}\n")).unwrap();

    let (hub_addr, hub_task) = serve(mock_hub()).await;
    let (vm, agent_task) = vm_with_agent(&app, &tok_admin, &tok_session, owner.user_id.0, "phone-vm", mtls_port, hub_addr, &dir, Some(token_file.clone())).await;
    // A second VM of the same person whose agent was not given the hub's token file.
    let (vm_off, agent_off_task) = vm_with_agent(&app, &tok_admin, &tok_session, owner.user_id.0, "old-agent-vm", mtls_port, hub_addr, &dir, None).await;

    let http = reqwest::Client::new();
    let base = format!("http://{client_addr}/v1/relay/hub/{vm}");

    // The tunnel comes up; until then the phone is told so (503 tunnel_down), then 200.
    let mut up = false;
    for _ in 0..100 {
        let r = http.get(format!("{base}/hello")).bearer_auth(&tok_owner).send().await.unwrap();
        if r.status() == 200 {
            up = true;
            break;
        }
        assert_eq!(r.status(), 503, "only 'not connected yet' before the agent is up");
        assert_eq!(r.headers().get("x-backplane-relay").unwrap(), "relay");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["error"]["code"], "tunnel_down");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "the VM agent never connected");

    // A desktop session on the same VM, to prove the phone neither needs nor disturbs its slot.
    let desk_tok = dir.join("desk.token");
    std::fs::write(&desk_tok, &tok_owner).unwrap();
    let (desk_hub_addr, desk_hub_task) = serve(axum::Router::new()).await;
    let desk_peer = free_addr().await;
    let desk_task = tokio::spawn(async move {
        let _ = bridge::run_desktop_bridge(format!("http://127.0.0.1:{}", client_addr.port()), vm, desk_tok, None, format!("http://{desk_hub_addr}"), desk_peer).await;
    });
    let mut desk_up = false;
    for _ in 0..100 {
        if matches!(http.get(format!("http://{desk_peer}/hello")).send().await, Ok(r) if r.status() == 200) {
            desk_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(desk_up, "the desktop bridge never reached the VM hub");

    // 1. Bearer: the hub sees its own credential, the query as written, the client header; never the Enterprise token.
    let r = http
        .get(format!("{base}/hello?a=1&b=two"))
        .bearer_auth(&tok_owner)
        .header("x-backplane-client", "native")
        .header("x-backplane-peer", "p_forged")
        .header(header::COOKIE, "bp_token=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(r.headers().get("x-backplane-relay").unwrap(), "hub");
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["hubCredential"], true, "{v}");
    assert_eq!(v["query"], "a=1&b=two");
    assert_eq!(v["leak"], false);
    assert_eq!(v["client"], "native");
    assert_eq!(v["peer"], "", "a peer identity header never crosses");
    assert_eq!(v["cookie"], false);

    // 2. `?token=`: accepted as the credential and removed before the hub.
    let r = http.get(format!("{base}/hello?token={tok_owner}&view=1")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!((v["hubCredential"].clone(), v["query"].clone(), v["leak"].clone()), (true.into(), "view=1".into(), false.into()), "{v}");

    // 3. Who is refused.
    for (who, tok, want) in [("no token", None, 401), ("a browser session token", Some(&tok_session), 401), ("garbage", Some(&"bpe_u_nope".to_string()), 401), ("a colleague", Some(&tok_colleague), 404), ("another tenant", Some(&tok_outsider), 404)] {
        let mut rb = http.get(format!("{base}/hello"));
        if let Some(t) = tok {
            rb = rb.bearer_auth(t);
        }
        assert_eq!(rb.send().await.unwrap().status().as_u16(), want, "{who}");
        if let Some(t) = tok {
            assert_eq!(ws_open(client_addr, &format!("/v1/relay/hub/{vm}/ws"), Some(t)).await.err(), Some(want), "{who} (socket)");
        }
    }
    // A session cookie is not a credential here either.
    let r = http.get(format!("{base}/hello")).header(header::COOKIE, format!("bpe_session={tok_session}; __Host-bpe_session={tok_session}")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // An unknown VM looks like someone else's.
    assert_eq!(http.get(format!("http://{client_addr}/v1/relay/hub/{}/hello", Uuid::new_v4())).bearer_auth(&tok_owner).send().await.unwrap().status(), 404);
    // An org admin may manage the VM but it is the owner's hub: same rule as the desktop connect.
    assert_eq!(http.get(format!("{base}/hello")).bearer_auth(&tok_admin).send().await.unwrap().status(), 404);

    // 4. The hub-to-hub peer surface stays out of reach.
    for p in ["/far/rpc", "/bots/link", "/bots/pair/request", "/x/../far/rpc", "/x/%2e%2e/far/rpc"] {
        let r = http.post(format!("{base}{p}")).bearer_auth(&tok_owner).body("{}").send().await.unwrap();
        assert!(matches!(r.status().as_u16(), 403 | 404), "{p}: {}", r.status());
        assert_ne!(r.text().await.unwrap(), "peer surface reached", "{p}");
    }
    assert_eq!(ws_open(client_addr, &format!("/v1/relay/hub/{vm}/far/ws"), Some(&tok_owner)).await.err(), Some(403));

    // 5. A reply larger than several relay frames arrives whole, with only allowlisted headers.
    let r = http.get(format!("{base}/big")).bearer_auth(&tok_owner).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get(header::ETAG).unwrap(), "\"v1\"");
    assert!(r.headers().get(header::SET_COOKIE).is_none(), "the hub cannot set cookies on the control plane's origin");
    assert_eq!(r.headers().get(header::CONTENT_LENGTH).unwrap(), &(3 * 1024 * 1024 + 17).to_string());
    assert!(r.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap().contains("sandbox"));
    let got = r.bytes().await.unwrap();
    assert!(got.as_ref() == pattern(3 * 1024 * 1024 + 17).as_slice(), "the body crossed intact ({} bytes)", got.len());

    // An upload larger than one frame too.
    let r = http.post(format!("{base}/attach?name=a.png")).bearer_auth(&tok_owner).header(header::CONTENT_TYPE, "image/png").body(pattern(1024 * 1024 + 300 * 1024 + 3)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!((v["len"].as_u64(), v["intact"].as_bool(), v["contentType"].as_str(), v["hubCredential"].as_bool()), (Some(1024 * 1024 + 300 * 1024 + 3), Some(true), Some("image/png"), Some(true)), "{v}");

    // 6. The socket: the hub gets its own token, the phone's query, and none of the Enterprise token.
    let mut ws = ws_open(client_addr, &format!("/v1/relay/hub/{vm}/ws?token={tok_owner}&since=0&view=1&mobile=1&enc=cbor"), None).await.expect("socket opens with ?token=");
    let Some(Message::Text(first)) = next_data(&mut ws).await else { panic!("the hub's greeting") };
    let v: serde_json::Value = serde_json::from_str(first.as_str()).unwrap();
    assert_eq!(v["query"], format!("since=0&view=1&mobile=1&enc=cbor&token={HUB_TOKEN}"));
    assert_eq!(v["leak"], false);
    ws.send(Message::Text("hi".into())).await.unwrap();
    assert!(matches!(next_data(&mut ws).await, Some(Message::Text(t)) if t.as_str() == "echo:hi"));
    // Messages larger than one relay frame, both ways.
    ws.send(Message::Text("big".into())).await.unwrap();
    let Some(Message::Binary(b)) = next_data(&mut ws).await else { panic!("the large message") };
    assert!(b.as_ref() == pattern(1024 * 1024 + 5).as_slice());
    ws.send(Message::Binary(pattern(700 * 1024 + 9).into())).await.unwrap();
    assert!(matches!(next_data(&mut ws).await, Some(Message::Text(t)) if t.as_str() == format!("bin:{}:true", 700 * 1024 + 9)));
    // A second phone socket, with the header credential, at the same time.
    let mut ws2 = ws_open(client_addr, &format!("/v1/relay/hub/{vm}/ws"), Some(&tok_owner)).await.expect("socket opens with the header");
    assert!(next_data(&mut ws2).await.is_some());
    ws2.send(Message::Text("two".into())).await.unwrap();
    assert!(matches!(next_data(&mut ws2).await, Some(Message::Text(t)) if t.as_str() == "echo:two"));
    ws2.close(None).await.ok();

    // The desktop session is still there and still working after all of that.
    assert_eq!(http.get(format!("http://{desk_peer}/hello")).send().await.unwrap().status(), 200, "the desktop session kept its slot");

    // 7. An agent without the hub's token file serves no phone.
    let off = format!("http://{client_addr}/v1/relay/hub/{vm_off}");
    let mut off_status = 0;
    for _ in 0..100 {
        off_status = http.get(format!("{off}/hello")).bearer_auth(&tok_owner).send().await.unwrap().status().as_u16();
        if off_status != 503 || http.get(format!("{off}/hello")).bearer_auth(&tok_owner).send().await.unwrap().json::<serde_json::Value>().await.unwrap()["error"]["code"] != "tunnel_down" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(off_status, 503, "an agent without the token file refuses");
    assert_eq!(ws_open(client_addr, &format!("/v1/relay/hub/{vm_off}/ws"), Some(&tok_owner)).await.err(), Some(503));

    // 8. Revoking the token ends its open socket at the next re-check... a stop ends it at once.
    let (stop_status, stopped) = api(&app, Method::POST, &format!("/v1/vms/{vm}/stop"), &tok_admin, "").await;
    assert_eq!(stop_status, StatusCode::OK);
    assert_eq!((stopped["state"].as_str(), stopped["tunnelState"].as_str()), (Some("stopped"), Some("stopped")), "a Stop's answer does not show the tunnel it just cut as connected");
    assert!(next_data(&mut ws).await.is_none(), "the socket ends when the VM stops");
    let r = http.get(format!("{base}/hello")).bearer_auth(&tok_owner).send().await.unwrap();
    assert_eq!(r.status(), 409);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["error"]["code"], "vm_not_running");
    assert_eq!(ws_open(client_addr, &format!("/v1/relay/hub/{vm}/ws"), Some(&tok_owner)).await.err(), Some(409));

    for t in [agent_task, agent_off_task, desk_task, desk_hub_task, hub_task, mtls_task, client_task] {
        t.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
    tdb.cleanup().await;
}

/// A hub's `/hello` as the real one sends it (CBOR), with `busy` turns running.
fn hello_cbor(busy: u8) -> Vec<u8> {
    let mut b = vec![0xa3, 0x69];
    b.extend_from_slice(b"backplane");
    b.push(0x66);
    b.extend_from_slice(b"0.16.4");
    b.push(0x64);
    b.extend_from_slice(b"busy");
    b.push(busy); // an unsigned integer below 24 is its own byte
    b.push(0x66);
    b.extend_from_slice(b"commit");
    b.push(0x6a);
    b.extend_from_slice(b"b9c8c1b58a");
    b
}

#[test]
fn busy_is_read_from_a_hubs_hello() {
    use bp_ent_relay::hub_client::busy_of;
    assert_eq!(busy_of(&hello_cbor(0)), 0);
    assert_eq!(busy_of(&hello_cbor(2)), 2);
    assert_eq!(busy_of(b"\xa1\x64busy\x18\xc8"), 200);
    assert_eq!(busy_of(b"\xa1\x64busy\x19\x01\x00"), 256);
    assert_eq!(busy_of(br#"{"backplane":"0.16.4","busy":3}"#), 3);
    // Not a count: never "busy".
    assert_eq!(busy_of(b"\xa1\x64busy\xf5"), 0, "true");
    assert_eq!(busy_of(b"\xa1\x64busy\x61\x32"), 0, "the text 2");
    assert_eq!(busy_of(b"\xa1\x64busy\x19\x01"), 0, "cut short");
    assert_eq!(busy_of(br#"{"busy":"2"}"#), 0);
    assert_eq!(busy_of(br#"{"busy":-1}"#), 0);
    assert_eq!(busy_of(b"\xa1\x69backplane\x66\x30.16.4"), 0, "no such key");
    assert_eq!(busy_of(b""), 0);
}

/// The idle reaper asks the hub on a VM it is about to stop whether its agents are
/// working: a busy hub is spared (its idle clock moved), an idle one, one that does
/// not answer, and one busy past the ceiling are stopped as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_idle_reaper_spares_a_hub_that_is_working() {
    use bp_ent_relay::{reap_idle_vms_with_busy_ceiling, reap_idle_vms_with_registry};
    use std::sync::atomic::{AtomicU64, Ordering};
    let Some(tdb) = TestDb::new([migrator()]).await else {
        return;
    };
    let tenant = tdb.tenant("busy-org").await;
    let admin = tdb.user(tenant, Role::OrgAdmin).await;
    let owner = tdb.user(tenant, Role::Engineer).await;
    let tok_admin = tdb.token(&admin, AuthKind::UserToken).await;
    let tok_session = tdb.token(&owner, AuthKind::Session).await;
    let tok_owner = tdb.token(&owner, AuthKind::UserToken).await;

    let ca = Arc::new(BoatCa::generate_ephemeral("Test VM CA").unwrap());
    let mut state = RelayState::with_ca(tdb.app_ctx(), ca.clone());
    state.provisioner = Arc::new(LocalMockProvisioner::default());
    let app = client_router_with_state(state.clone());
    let (client_addr, client_task) = serve(app.clone()).await;
    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_port = mtls_listener.local_addr().unwrap().port();
    let mtls_server = MtlsRelayServer::new(&ca, &["localhost"], mtls_router_with_state(state.clone())).unwrap();
    let mtls_task = tokio::spawn(async move { let _ = mtls_server.serve(mtls_listener).await; });

    let dir = std::env::temp_dir().join(format!("bp-busy-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("token");
    std::fs::write(&token_file, format!("{HUB_TOKEN}\n")).unwrap();

    // A hub that says how busy it is, and can be made too slow to answer.
    let busy = Arc::new(AtomicU64::new(0));
    let slow = Arc::new(AtomicU64::new(0));
    let asked = Arc::new(AtomicU64::new(0));
    let (b, s, a) = (busy.clone(), slow.clone(), asked.clone());
    let hub = axum::Router::new().route(
        "/hello",
        axum::routing::get(move || {
            let (b, s, a) = (b.clone(), s.clone(), a.clone());
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(s.load(Ordering::SeqCst))).await;
                ([(header::CONTENT_TYPE, "application/cbor")], hello_cbor(b.load(Ordering::SeqCst) as u8))
            }
        }),
    );
    let (hub_addr, hub_task) = serve(hub).await;
    let (vm, agent_task) = vm_with_agent(&app, &tok_admin, &tok_session, owner.user_id.0, "busy-vm", mtls_port, hub_addr, &dir, Some(token_file.clone())).await;
    // A second VM whose agent does not serve this channel at all (no hub token file).
    let (vm_mute, agent_mute_task) = vm_with_agent(&app, &tok_admin, &tok_session, owner.user_id.0, "mute-vm", mtls_port, hub_addr, &dir, None).await;

    // Both agents are connected, and the first serves the hub.
    let http = reqwest::Client::new();
    let mut up = false;
    for _ in 0..100 {
        let ok = http.get(format!("http://{client_addr}/v1/relay/hub/{vm}/hello")).bearer_auth(&tok_owner).send().await.unwrap().status() == 200;
        if ok && state.registry.is_connected(tenant, vm_mute).await {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "the VMs' agents connect");

    let idle = Duration::from_secs(900);
    let age = |vm: Uuid| {
        let pool = tdb.admin_pool().clone();
        async move {
            sqlx::query("UPDATE boat_vms SET last_active_at = now() - interval '1 hour' WHERE id = $1").bind(vm).execute(&pool).await.unwrap();
        }
    };
    let row = |vm: Uuid| {
        let pool = tdb.admin_pool().clone();
        async move {
            let (st, fresh): (String, bool) = sqlx::query_as("SELECT state, last_active_at > now() - interval '1 minute' FROM boat_vms WHERE id = $1").bind(vm).fetch_one(&pool).await.unwrap();
            (st, fresh)
        }
    };
    let audits = || {
        let pool = tdb.admin_pool().clone();
        async move {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'boat_vm.idle_stopped'").bind(tenant.0).fetch_one(&pool).await.unwrap();
            n
        }
    };
    let sweep = || reap_idle_vms_with_registry(&state.ctx.db, &state.provisioner, &state.meter_sink, idle, Some(&state.registry));

    // 1. Not idle yet: the hub is not even asked.
    busy.store(2, Ordering::SeqCst);
    let before = asked.load(Ordering::SeqCst);
    assert_eq!(sweep().await.unwrap(), 0);
    assert_eq!(asked.load(Ordering::SeqCst), before, "only a VM about to be stopped is asked");

    // 2. Idle, and the hub says two turns are running: kept, its idle clock moved, no audit row.
    age(vm).await;
    assert_eq!(sweep().await.unwrap(), 0, "a working hub is not stopped");
    assert_eq!(row(vm).await, ("running".to_string(), true), "and its idle clock starts again");
    assert_eq!(asked.load(Ordering::SeqCst), before + 1);
    assert_eq!(audits().await, 0);
    assert!(state.registry.is_connected(tenant, vm).await);
    // The hub's own answer is not the person's activity: left alone, the clock stays where the reaper put it.
    age(vm).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!row(vm).await.1, "an answer to the reaper does not move the idle clock by itself");

    // 3. Busy past the ceiling: stopped all the same.
    assert_eq!(
        reap_idle_vms_with_busy_ceiling(&state.ctx.db, &state.provisioner, &state.meter_sink, idle, Some(&state.registry), Duration::ZERO).await.unwrap(),
        1,
        "a hub busy past the ceiling is stopped"
    );
    assert_eq!(row(vm).await.0, "stopped");
    assert_eq!(audits().await, 1);

    // 4. Awake again and idle with nothing running: stopped.
    assert_eq!(api(&app, Method::POST, &format!("/v1/vms/{vm}/wake"), &tok_admin, "").await.0, StatusCode::OK);
    let mut back = false;
    for _ in 0..150 {
        if http.get(format!("http://{client_addr}/v1/relay/hub/{vm}/hello")).bearer_auth(&tok_owner).send().await.unwrap().status() == 200 {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back, "the agent dials in again after the wake");
    busy.store(0, Ordering::SeqCst);
    age(vm).await;
    assert_eq!(sweep().await.unwrap(), 1, "an idle hub with nothing running is stopped");
    assert_eq!(row(vm).await.0, "stopped");

    // 5. A hub too slow to answer, and an agent that does not serve the question: stopped, and soon.
    assert_eq!(api(&app, Method::POST, &format!("/v1/vms/{vm}/wake"), &tok_admin, "").await.0, StatusCode::OK);
    let mut back = false;
    for _ in 0..150 {
        if http.get(format!("http://{client_addr}/v1/relay/hub/{vm}/hello")).bearer_auth(&tok_owner).send().await.unwrap().status() == 200 {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back);
    busy.store(2, Ordering::SeqCst);
    slow.store(20_000, Ordering::SeqCst);
    age(vm).await;
    age(vm_mute).await;
    let t = std::time::Instant::now();
    assert_eq!(sweep().await.unwrap(), 2, "a hub that does not answer is never kept alive");
    assert!(t.elapsed() < Duration::from_secs(8), "and the reaper does not wait long for it: {:?}", t.elapsed());
    assert_eq!((row(vm).await.0, row(vm_mute).await.0), ("stopped".to_string(), "stopped".to_string()));

    for t in [agent_task, agent_mute_task, hub_task, mtls_task, client_task] {
        t.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
    tdb.cleanup().await;
}
