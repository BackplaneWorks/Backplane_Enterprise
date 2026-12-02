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
async fn vm_with_agent(app: &axum::Router, admin_tok: &str, owner: Uuid, name: &str, mtls_port: u16, hub: std::net::SocketAddr, dir: &std::path::Path, token_file: Option<PathBuf>) -> (Uuid, tokio::task::JoinHandle<()>) {
    let (s, created) = api(app, Method::POST, "/v1/vms", admin_tok, &serde_json::json!({ "name": name, "assignedUserId": owner }).to_string()).await;
    assert_eq!(s, StatusCode::OK, "{created}");
    let vm_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    assert_eq!(api(app, Method::POST, &format!("/v1/vms/{vm_id}/wake"), admin_tok, "").await.0, StatusCode::OK);
    let (s, cert) = api(app, Method::POST, &format!("/v1/vms/{vm_id}/cert"), admin_tok, "{}").await;
    assert_eq!(s, StatusCode::OK);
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
    let (vm, agent_task) = vm_with_agent(&app, &tok_admin, owner.user_id.0, "phone-vm", mtls_port, hub_addr, &dir, Some(token_file.clone())).await;
    // A second VM of the same person whose agent was not given the hub's token file.
    let (vm_off, agent_off_task) = vm_with_agent(&app, &tok_admin, owner.user_id.0, "old-agent-vm", mtls_port, hub_addr, &dir, None).await;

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
