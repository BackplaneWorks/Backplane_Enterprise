//! A person's phone (or any plain HTTP/WebSocket client) reaching the hub on
//! their VM through the control plane.
//!
//! The desktop reaches a VM hub as a peer hub (`bridge`): signed hub-to-hub
//! requests, one desktop session per VM. A phone is a view client instead: it
//! speaks the hub's own client surface (`/ws` and its HTTP paths) and has no
//! relay binary. This module carries that surface:
//!
//! - `GET|POST|… /v1/relay/hub/{vm}/{path}` and `GET /v1/relay/hub/{vm}/ws`
//!   on the control plane, authorized by the person's Enterprise token (the
//!   `Authorization: Bearer` header, or `?token=` because phones name images
//!   by URL), under the same rule as a desktop connecting to that VM;
//! - a relay channel of its own ([`RelayChannel::HubClient`]) to the VM's
//!   agent, multiplexed next to the desktop session's traffic so a phone
//!   never takes or contends for the desktop's slot;
//! - on the VM, the agent forwards to the hub on loopback, with the hub's own
//!   credential (`<home>/token`) in place of the Enterprise one.
//!
//! Security:
//! - The Enterprise token never reaches the VM: it is dropped from the header
//!   and the query before a request is framed.
//! - The VM agent serves this channel only when it was started with the hub's
//!   token file, forwards to a loopback hub only, and refuses the hub-to-hub
//!   peer surface (`/far/*`, `/bots/link`, `/bots/pair/*`), which stays signed
//!   and desktop-only.
//! - Only allowlisted request and response headers cross; nothing the client
//!   sends can name another host.
//! - A desktop session cannot use this channel: the control plane drops its
//!   frames from desktop sockets and only ever originates them itself, after
//!   authorizing the caller for that VM.
//! - An open socket is re-checked against the token and the VM assignment
//!   every [`RECHECK_INTERVAL`].

#[cfg(target_os = "linux")]
pub(crate) mod checkpoint;

use crate::protocol::{RelayChannel, RelayFrame};
use crate::registry::TunnelPacket;
use crate::routes::{check_vm_connect_access, desktop_session_still_valid, touch_vm_activity, RelayState};
use axum::body::{Body, Bytes};
use axum::extract::ws::{CloseFrame, Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use bp_ent_core::{auth, AuthKind, Error, Principal};
use futures::{SinkExt, StreamExt};
use sqlx::Row;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

/// The largest piece of a body or socket message in one relay frame.
pub const CHUNK_BYTES: usize = 256 * 1024;
/// The largest request body a client may send to the hub.
pub const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// The largest single WebSocket message, either way.
pub const MAX_WS_MESSAGE: usize = 16 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 16;
const MAX_HEADER_VALUE: usize = 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const WS_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the VM's reader waits on one slow phone before dropping that phone's stream.
const DELIVER_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const ACTIVITY_TOUCH_SECS: u64 = 60;
/// What one VM's agent sends for view clients, sustained and in a burst. The control plane
/// closes a VM tunnel that exceeds 64 MiB a minute in all; a phone fetching a large file must
/// never cost the desktop session (or the phone itself) that tunnel.
const PACE_BYTES_PER_SEC: f64 = 400.0 * 1024.0;
const PACE_BURST_BYTES: f64 = 8.0 * 1024.0 * 1024.0;
const MAX_HTTP_PER_VM: usize = 32;
const MAX_WS_PER_VM: usize = 16;
/// A phone that sent nothing for this long (not even the answer to a ping) is gone.
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Who answered: `hub` (the reply is the hub's own, whatever its status) or
/// `relay` (the request never reached the hub: see the JSON error code).
pub const ANSWERED_BY: HeaderName = HeaderName::from_static("x-backplane-relay");

// ------------------------------------------------------------------ codec

const K_HTTP_REQ: u8 = 1;
const K_HTTP_BODY: u8 = 2;
const K_HTTP_REP: u8 = 3;
const K_HTTP_REP_BODY: u8 = 4;
const K_WS_OPEN: u8 = 5;
const K_WS_OPENED: u8 = 6;
const K_WS_DATA: u8 = 7;
const K_WS_CLOSE: u8 = 8;
const K_HTTP_CANCEL: u8 = 9;

const F_LAST: u8 = 1;
const F_TEXT: u8 = 2;
/// A reply body that ended early (the hub went away mid-stream).
const F_ABORT: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Msg {
    HttpReq { id: Uuid, method: String, path: String, headers: Vec<(String, String)>, last: bool, body: Vec<u8> },
    HttpBody { id: Uuid, last: bool, data: Vec<u8> },
    HttpRep { id: Uuid, status: u16, headers: Vec<(String, String)>, last: bool, body: Vec<u8> },
    HttpRepBody { id: Uuid, last: bool, abort: bool, data: Vec<u8> },
    WsOpen { id: Uuid, path: String },
    WsOpened { id: Uuid, status: u16, message: String },
    WsData { id: Uuid, text: bool, last: bool, data: Vec<u8> },
    WsClose { id: Uuid },
    HttpCancel { id: Uuid },
}

fn put_s8(out: &mut Vec<u8>, s: &str) -> Option<()> {
    out.push(u8::try_from(s.len()).ok()?);
    out.extend_from_slice(s.as_bytes());
    Some(())
}
fn put_s16(out: &mut Vec<u8>, s: &str) -> Option<()> {
    out.extend_from_slice(&u16::try_from(s.len()).ok()?.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Some(())
}
fn put_headers(out: &mut Vec<u8>, hs: &[(String, String)]) -> Option<()> {
    out.push(u8::try_from(hs.len()).ok()?);
    for (k, v) in hs {
        put_s8(out, k)?;
        put_s16(out, v)?;
    }
    Some(())
}
fn take<'a>(cur: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if cur.len() < n {
        return None;
    }
    let (a, b) = cur.split_at(n);
    *cur = b;
    Some(a)
}
fn take_u8(cur: &mut &[u8]) -> Option<u8> {
    Some(take(cur, 1)?[0])
}
fn take_u16(cur: &mut &[u8]) -> Option<u16> {
    let b = take(cur, 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}
fn take_id(cur: &mut &[u8]) -> Option<Uuid> {
    Uuid::from_slice(take(cur, 16)?).ok()
}
fn take_s8(cur: &mut &[u8]) -> Option<String> {
    let n = take_u8(cur)? as usize;
    String::from_utf8(take(cur, n)?.to_vec()).ok()
}
fn take_s16(cur: &mut &[u8]) -> Option<String> {
    let n = take_u16(cur)? as usize;
    String::from_utf8(take(cur, n)?.to_vec()).ok()
}
fn take_headers(cur: &mut &[u8]) -> Option<Vec<(String, String)>> {
    let n = take_u8(cur)? as usize;
    if n > MAX_HEADERS {
        return None;
    }
    (0..n).map(|_| Some((take_s8(cur)?, take_s16(cur)?))).collect()
}

impl Msg {
    fn encode(&self) -> Option<Vec<u8>> {
        let mut o = Vec::with_capacity(64);
        match self {
            Msg::HttpReq { id, method, path, headers, last, body } => {
                o.push(K_HTTP_REQ);
                o.extend_from_slice(id.as_bytes());
                put_s8(&mut o, method)?;
                put_s16(&mut o, path)?;
                put_headers(&mut o, headers)?;
                o.push(if *last { F_LAST } else { 0 });
                o.extend_from_slice(body);
            }
            Msg::HttpBody { id, last, data } => {
                o.push(K_HTTP_BODY);
                o.extend_from_slice(id.as_bytes());
                o.push(if *last { F_LAST } else { 0 });
                o.extend_from_slice(data);
            }
            Msg::HttpRep { id, status, headers, last, body } => {
                o.push(K_HTTP_REP);
                o.extend_from_slice(id.as_bytes());
                o.extend_from_slice(&status.to_be_bytes());
                put_headers(&mut o, headers)?;
                o.push(if *last { F_LAST } else { 0 });
                o.extend_from_slice(body);
            }
            Msg::HttpRepBody { id, last, abort, data } => {
                o.push(K_HTTP_REP_BODY);
                o.extend_from_slice(id.as_bytes());
                o.push(if *last { F_LAST } else { 0 } | if *abort { F_ABORT } else { 0 });
                o.extend_from_slice(data);
            }
            Msg::WsOpen { id, path } => {
                o.push(K_WS_OPEN);
                o.extend_from_slice(id.as_bytes());
                put_s16(&mut o, path)?;
            }
            Msg::WsOpened { id, status, message } => {
                o.push(K_WS_OPENED);
                o.extend_from_slice(id.as_bytes());
                o.extend_from_slice(&status.to_be_bytes());
                put_s8(&mut o, message)?;
            }
            Msg::WsData { id, text, last, data } => {
                o.push(K_WS_DATA);
                o.extend_from_slice(id.as_bytes());
                o.push(if *last { F_LAST } else { 0 } | if *text { F_TEXT } else { 0 });
                o.extend_from_slice(data);
            }
            Msg::WsClose { id } => {
                o.push(K_WS_CLOSE);
                o.extend_from_slice(id.as_bytes());
            }
            Msg::HttpCancel { id } => {
                o.push(K_HTTP_CANCEL);
                o.extend_from_slice(id.as_bytes());
            }
        }
        Some(o)
    }

    fn decode(raw: &[u8]) -> Option<Msg> {
        let mut c = raw;
        let kind = take_u8(&mut c)?;
        let id = take_id(&mut c)?;
        Some(match kind {
            K_HTTP_REQ => {
                let method = take_s8(&mut c)?;
                let path = take_s16(&mut c)?;
                let headers = take_headers(&mut c)?;
                let f = take_u8(&mut c)?;
                Msg::HttpReq { id, method, path, headers, last: f & F_LAST != 0, body: c.to_vec() }
            }
            K_HTTP_BODY => {
                let f = take_u8(&mut c)?;
                Msg::HttpBody { id, last: f & F_LAST != 0, data: c.to_vec() }
            }
            K_HTTP_REP => {
                let status = take_u16(&mut c)?;
                let headers = take_headers(&mut c)?;
                let f = take_u8(&mut c)?;
                Msg::HttpRep { id, status, headers, last: f & F_LAST != 0, body: c.to_vec() }
            }
            K_HTTP_REP_BODY => {
                let f = take_u8(&mut c)?;
                Msg::HttpRepBody { id, last: f & F_LAST != 0, abort: f & F_ABORT != 0, data: c.to_vec() }
            }
            K_WS_OPEN => Msg::WsOpen { id, path: take_s16(&mut c)? },
            K_WS_OPENED => {
                let status = take_u16(&mut c)?;
                Msg::WsOpened { id, status, message: take_s8(&mut c)? }
            }
            K_WS_DATA => {
                let f = take_u8(&mut c)?;
                Msg::WsData { id, text: f & F_TEXT != 0, last: f & F_LAST != 0, data: c.to_vec() }
            }
            K_WS_CLOSE => Msg::WsClose { id },
            K_HTTP_CANCEL => Msg::HttpCancel { id },
            _ => return None,
        })
    }

    fn frame(&self) -> Option<RelayFrame> {
        RelayFrame::new(RelayChannel::HubClient, self.encode()?).ok()
    }

    fn packet(&self) -> Option<TunnelPacket> {
        Some(TunnelPacket::Bin(self.frame()?.encode_bin().ok()?))
    }
}

// ------------------------------------------------------- shared rules

/// Request headers a client may pass to the hub. Never a credential, never a
/// peer signature, never anything that names a host.
pub fn request_header_allowed(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "content-range"
            | "range"
            | "accept"
            | "etag"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "x-backplane-client"
            | "x-backplane-name"
            | "x-backplane-device"
            | "x-backplane-scheme"
    )
}

/// Reply headers the hub may pass to a client.
pub fn reply_header_allowed(name: &str) -> bool {
    matches!(
        name,
        "content-type" | "content-length" | "content-range" | "accept-ranges" | "cache-control" | "etag" | "last-modified" | "content-disposition"
    )
}

fn value_safe(v: &str) -> bool {
    v.len() <= MAX_HEADER_VALUE && !v.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// The hub paths that are another hub's to call (signed, over the desktop bridge), never a view client's.
fn peer_surface(path_only: &str) -> bool {
    path_only == "/far" || path_only.starts_with("/far/") || path_only == "/bots/link" || path_only == "/bots/pair" || path_only.starts_with("/bots/pair/")
}

/// A hub path and query a client may ask for: absolute, plain, and not the peer surface.
pub fn client_path_allowed(path_and_query: &str) -> bool {
    if !path_and_query.starts_with('/') || path_and_query.starts_with("//") || path_and_query.len() > MAX_PATH_BYTES {
        return false;
    }
    if path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'#') {
        return false;
    }
    let path_only = path_and_query.split('?').next().unwrap_or("");
    // No dot segments, encoded or not: the path names what it says.
    let lower = path_only.to_ascii_lowercase();
    if lower.split('/').any(|seg| matches!(seg, "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e.")) || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    !peer_surface(&lower)
}

fn method_allowed(m: &str) -> bool {
    matches!(m, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
}

/// The query without any `token` parameter (the caller's credential never travels on).
pub fn strip_token(query: &str) -> String {
    query.split('&').filter(|kv| !kv.is_empty() && kv.split('=').next() != Some("token")).collect::<Vec<_>>().join("&")
}

fn token_param(query: &str) -> Option<&str> {
    query.split('&').find_map(|kv| kv.strip_prefix("token="))
}

// ------------------------------------------------ control plane: the mux

enum HttpEvent {
    Head { status: u16, headers: Vec<(String, String)>, body: Vec<u8>, last: bool },
    Body { data: Vec<u8>, last: bool, abort: bool },
}

enum WsEvent {
    Opened { status: u16, message: String },
    Data { text: bool, last: bool, data: Vec<u8> },
    Close,
}

#[derive(Default)]
struct MuxMaps {
    http: HashMap<Uuid, mpsc::Sender<HttpEvent>>,
    ws: HashMap<Uuid, mpsc::Sender<WsEvent>>,
}

/// The control plane's own client of one VM tunnel: the requests and sockets
/// it has open on the hub there on behalf of signed-in phones.
#[derive(Clone)]
pub struct HubMux {
    maps: Arc<Mutex<MuxMaps>>,
    http_sem: Arc<Semaphore>,
    ws_sem: Arc<Semaphore>,
    last_touch: Arc<AtomicU64>,
    ready_generation: Arc<AtomicU64>,
}

impl Default for HubMux {
    fn default() -> Self {
        Self {
            maps: Arc::new(Mutex::new(MuxMaps::default())),
            http_sem: Arc::new(Semaphore::new(MAX_HTTP_PER_VM)),
            ws_sem: Arc::new(Semaphore::new(MAX_WS_PER_VM)),
            last_touch: Arc::new(AtomicU64::new(0)),
            ready_generation: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl HubMux {
    // Scope the right to checkpoint to the socket that actually restored this
    // generation. A replacement tunnel starts without that right.
    pub(crate) fn mark_ready(&self, generation: i64) {
        self.ready_generation.store(generation as u64, Ordering::Release);
    }

    fn can_checkpoint(&self, generation: i64) -> bool {
        generation > 0 && self.ready_generation.load(Ordering::Acquire) == generation as u64
    }

    /// A frame payload that arrived from the VM on the hub-client channel.
    pub async fn deliver(&self, payload: &[u8]) {
        let Some(msg) = Msg::decode(payload) else { return };
        match msg {
            Msg::HttpRep { id, status, headers, last, body } => self.to_http(id, HttpEvent::Head { status, headers, body, last }).await,
            Msg::HttpRepBody { id, last, abort, data } => self.to_http(id, HttpEvent::Body { data, last, abort }).await,
            Msg::WsOpened { id, status, message } => self.to_ws(id, WsEvent::Opened { status, message }).await,
            Msg::WsData { id, text, last, data } => self.to_ws(id, WsEvent::Data { text, last, data }).await,
            Msg::WsClose { id } => {
                // Dropping the sender ends the socket task once it has drained what came before.
                let tx = self.maps.lock().unwrap().ws.remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.try_send(WsEvent::Close);
                }
            }
            // Requests travel to the VM only.
            _ => {}
        }
    }

    async fn to_http(&self, id: Uuid, ev: HttpEvent) {
        let tx = self.maps.lock().unwrap().http.get(&id).cloned();
        if let Some(tx) = tx {
            if !matches!(tokio::time::timeout(DELIVER_TIMEOUT, tx.send(ev)).await, Ok(Ok(()))) {
                // The phone is not reading: end its reply rather than hold the VM's other traffic.
                self.maps.lock().unwrap().http.remove(&id);
            }
        }
    }

    async fn to_ws(&self, id: Uuid, ev: WsEvent) {
        let tx = self.maps.lock().unwrap().ws.get(&id).cloned();
        if let Some(tx) = tx {
            if !matches!(tokio::time::timeout(DELIVER_TIMEOUT, tx.send(ev)).await, Ok(Ok(()))) {
                self.maps.lock().unwrap().ws.remove(&id);
            }
        }
    }

    /// The tunnel is gone: every open reply and socket ends.
    pub fn close_all(&self) {
        let mut g = self.maps.lock().unwrap();
        g.http.clear();
        g.ws.clear();
    }

    pub fn open_count(&self) -> (usize, usize) {
        let g = self.maps.lock().unwrap();
        (g.http.len(), g.ws.len())
    }
}

/// Removes a request or socket from the mux when its handler ends, and tells the VM.
struct Open {
    mux: HubMux,
    to_vm: mpsc::Sender<TunnelPacket>,
    id: Uuid,
    ws: bool,
    /// The VM already knows it is over (it sent the last piece or the close).
    finished: bool,
}

impl Drop for Open {
    fn drop(&mut self) {
        {
            let mut g = self.mux.maps.lock().unwrap();
            if self.ws {
                g.ws.remove(&self.id);
            } else {
                g.http.remove(&self.id);
            }
        }
        if !self.finished {
            let msg = if self.ws { Msg::WsClose { id: self.id } } else { Msg::HttpCancel { id: self.id } };
            if let Some(p) = msg.packet() {
                let _ = self.to_vm.try_send(p);
            }
        }
    }
}

async fn send_vm(to_vm: &mpsc::Sender<TunnelPacket>, msg: Msg) -> bool {
    let Some(p) = msg.packet() else { return false };
    matches!(tokio::time::timeout(SEND_TIMEOUT, to_vm.send(p)).await, Ok(Ok(())))
}

// ---------------------------------------------- control plane: the routes

/// `/v1/relay/hub/{vm}/…`. Not behind the shared auth layer: the credential
/// may come in the query, and a cookie session is never accepted here.
pub fn router(state: RelayState) -> Router {
    Router::new()
        .route("/v1/relay/hub/{vm_id}", any(entry))
        .route("/v1/relay/hub/{vm_id}/", any(entry))
        .route("/v1/relay/hub/{vm_id}/{*rest}", any(entry))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state)
}

fn fail(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    let mut r = (status, Json(serde_json::json!({ "error": { "code": code, "message": message } }))).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(ANSWERED_BY, HeaderValue::from_static("relay"));
    r
}

/// The person's API token, from the header or (because phones load images by
/// URL) the query. Never a browser session: this surface takes no cookies.
async fn caller(state: &RelayState, headers: &HeaderMap, query: &str) -> Result<Principal, Error> {
    let token = match bp_ent_core::http::bearer_token(headers) {
        Some(t) => t,
        None => token_param(query).ok_or(Error::Unauthorized)?,
    };
    let p = auth::verify_bearer(&state.ctx, token).await?;
    if p.auth == AuthKind::Session {
        return Err(Error::Unauthorized);
    }
    Ok(p)
}

enum Refusal {
    Core(Error),
    NotRunning,
}

/// The same rule as a desktop connecting to this VM, without starting it: a
/// phone wakes a VM explicitly (`POST /v1/vms/{id}/wake`).
async fn authorize(state: &RelayState, p: &Principal, vm_id: Uuid) -> Result<(), Refusal> {
    let run = async {
        let mut tx = state.ctx.db.tenant_tx(p.tenant_id).await?;
        let row = sqlx::query("SELECT assigned_user_id, state FROM boat_vms WHERE tenant_id = $1 AND id = $2")
            .bind(p.tenant_id.0)
            .bind(vm_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error::NotFound)?;
        tx.commit().await?;
        check_vm_connect_access(p, row.get("assigned_user_id"))?;
        Ok::<String, Error>(row.get("state"))
    };
    match run.await {
        Err(e) => Err(Refusal::Core(e)),
        Ok(s) if s == "terminated" => Err(Refusal::Core(Error::NotFound)),
        Ok(s) if s != "running" => Err(Refusal::NotRunning),
        Ok(_) => Ok(()),
    }
}

async fn entry(State(state): State<RelayState>, Path(params): Path<Vec<String>>, req: Request<Body>) -> Response {
    let (mut parts, body) = req.into_parts();
    let Some(Ok(vm_id)) = params.first().map(|s| Uuid::try_parse(s)) else {
        return Error::NotFound.into_response();
    };
    // The hub path as the client wrote it (still encoded), after the VM id.
    let raw_path = parts.uri.path();
    let prefix_len = "/v1/relay/hub/".len() + params[0].len();
    let hub_path = match raw_path.get(prefix_len..) {
        Some("") | None => "/".to_string(),
        Some(p) => p.to_string(),
    };
    let raw_query = parts.uri.query().unwrap_or("").to_string();

    let principal = match caller(&state, &parts.headers, &raw_query).await {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    match authorize(&state, &principal, vm_id).await {
        Ok(()) => {}
        Err(Refusal::Core(e)) => return e.into_response(),
        Err(Refusal::NotRunning) => return fail(StatusCode::CONFLICT, "vm_not_running", "this VM is not running: wake it first"),
    }

    let query = strip_token(&raw_query);
    let target = if query.is_empty() { hub_path.clone() } else { format!("{hub_path}?{query}") };
    if !client_path_allowed(&target) {
        return fail(StatusCode::FORBIDDEN, "path_not_allowed", "this hub path is not available through the relay");
    }
    let Some((to_vm, mux)) = state.registry.hub_client(principal.tenant_id, vm_id).await else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "tunnel_down", "this VM's hub is not connected yet");
    };

    // Keeps the VM from idling out under a phone that is using it.
    let now = Instant::now().duration_since(*EPOCH).as_secs() + ACTIVITY_TOUCH_SECS;
    let last = mux.last_touch.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= ACTIVITY_TOUCH_SECS && mux.last_touch.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        touch_vm_activity(&state.ctx, principal.tenant_id, vm_id).await;
    }

    let wants_ws = parts.headers.get(header::UPGRADE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if wants_ws {
        if parts.method != Method::GET {
            return fail(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "a socket is opened with GET");
        }
        let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(ws) => ws,
            Err(e) => return e.into_response(),
        };
        return open_socket(state, principal, vm_id, to_vm, mux, target, ws).await;
    }

    if !method_allowed(parts.method.as_str()) {
        return fail(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "method not allowed");
    }
    // Taken before the body is read: what one VM's phones may hold in memory here is bounded.
    let Ok(permit) = mux.http_sem.clone().try_acquire_owned() else {
        return fail(StatusCode::TOO_MANY_REQUESTS, "busy", "too many requests to this hub at once");
    };
    let body = match axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(_) => return fail(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "request body too large"),
    };
    forward_http(to_vm, mux, permit, parts.method, target, &parts.headers, body).await
}

static EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

fn forwardable_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in headers {
        let name = k.as_str();
        if !request_header_allowed(name) || out.iter().any(|(n, _)| n == name) || out.len() >= MAX_HEADERS {
            continue;
        }
        if let Ok(v) = v.to_str() {
            if value_safe(v) {
                out.push((name.to_string(), v.to_string()));
            }
        }
    }
    out
}

/// How long the reaper waits for a hub to say whether it is busy.
const BUSY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// The `busy` count in a hub's `/hello` answer (CBOR from a hub, JSON from older
/// ones and tests): how many turns its agents are running. Anything else (no such
/// key, not a whole number, not an answer at all) is 0.
pub fn busy_of(body: &[u8]) -> u64 {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        return v.get("busy").and_then(|b| b.as_u64()).unwrap_or(0);
    }
    // CBOR: the text key `busy` (0x64 then its 4 bytes), then an unsigned integer.
    const KEY: &[u8] = b"\x64busy";
    let Some(at) = body.windows(KEY.len()).position(|w| w == KEY) else {
        return 0;
    };
    let rest = &body[at + KEY.len()..];
    let be = |n: usize| rest.get(1..1 + n).map(|b| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)));
    match rest.first() {
        Some(&b) if b <= 0x17 => u64::from(b),
        Some(0x18) => be(1).unwrap_or(0),
        Some(0x19) => be(2).unwrap_or(0),
        Some(0x1a) => be(4).unwrap_or(0),
        Some(0x1b) => be(8).unwrap_or(0),
        _ => 0,
    }
}

/// Asks the hub on a connected VM how many turns it is running (`GET /hello`,
/// the same way a phone's request reaches it). 0 whenever that cannot be learnt
/// within [`BUSY_PROBE_TIMEOUT`]: no tunnel, an agent that does not serve this
/// channel, a slow or failing hub. A hub that does not answer is never "busy".
pub async fn hub_busy(registry: &crate::registry::TunnelRegistry, tenant_id: bp_ent_core::TenantId, vm_id: Uuid) -> u64 {
    let Some((to_vm, mux)) = registry.hub_client(tenant_id, vm_id).await else {
        return 0;
    };
    let Ok(permit) = mux.http_sem.clone().try_acquire_owned() else {
        return 0;
    };
    let ask = async {
        let resp = forward_http(to_vm, mux, permit, Method::GET, "/hello".to_string(), &HeaderMap::new(), Bytes::new()).await;
        if resp.status() != StatusCode::OK {
            return 0;
        }
        match axum::body::to_bytes(resp.into_body(), 4096).await {
            Ok(b) => busy_of(&b),
            Err(_) => 0,
        }
    };
    tokio::time::timeout(BUSY_PROBE_TIMEOUT, ask).await.unwrap_or(0)
}

/// Request a guest-driven S3 autosave + manifest commit over the authenticated
/// mTLS `HubClient` tunnel (`POST /workspace/checkpoint`) within `budget_secs`
/// (capped at 60s for the platform-funded save-and-drain window).
pub async fn request_guest_checkpoint(
    registry: &crate::registry::TunnelRegistry,
    tenant_id: bp_ent_core::TenantId,
    vm_id: Uuid,
    generation: i64,
    last_confirmed_manifest_rev: i64,
    budget_secs: i64,
) -> crate::lifecycle::CheckpointOutcome {
    let Some((to_vm, mux)) = registry.hub_client(tenant_id, vm_id).await else {
        return crate::lifecycle::CheckpointOutcome::Failed {
            last_confirmed_manifest_rev,
            reason: "workspace tunnel is disconnected".into(),
            workspace_reachable: false,
        };
    };
    let Ok(permit) = mux.http_sem.clone().try_acquire_owned() else {
        return crate::lifecycle::CheckpointOutcome::Failed {
            last_confirmed_manifest_rev,
            reason: "workspace tunnel is saturated; retry checkpoint".into(),
            workspace_reachable: true,
        };
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let started = Instant::now();
    let timeout = Duration::from_secs(budget_secs.clamp(1, 60) as u64);
    // Reserve an internal method that cannot enter through a phone request.
    // A legacy hub serving POST remains usable when S3 is not configured.
    let rev = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000) as i64;
    let rev = rev.max(last_confirmed_manifest_rev.saturating_add(1));
    let upload = match tokio::time::timeout(timeout, crate::ec2_provisioner::workspace_snapshot_url(
        tenant_id, vm_id, rev, crate::ec2_provisioner::S3SyncMethod::PutObject,
    )).await {
        Ok(Ok(url)) => url,
        _ => return crate::lifecycle::CheckpointOutcome::Failed {
            last_confirmed_manifest_rev,
            reason: "workspace storage unavailable".into(),
            workspace_reachable: true,
        },
    };
    let internal = upload.is_some();
    let (method, payload) = if let Some(url) = upload {
        if !mux.can_checkpoint(generation) {
            return crate::lifecycle::CheckpointOutcome::Failed {
                last_confirmed_manifest_rev,
                reason: "workspace has not completed restore on this tunnel".into(),
                workspace_reachable: true,
            };
        }
        (Method::from_bytes(b"CHECKPOINT").unwrap(), serde_json::json!({
            "generation": generation, "url": url, "manifestRev": rev,
        }))
    } else {
        (Method::POST, serde_json::json!({
            "generation": generation, "budgetSecs": budget_secs.clamp(1, 60),
        }))
    };
    let body = Bytes::from(payload.to_string());
    let timeout = timeout.saturating_sub(started.elapsed());

    let call = async {
        let resp = forward_http(
            to_vm,
            mux,
            permit,
            method,
            "/workspace/checkpoint".to_string(),
            &headers,
            body,
        )
        .await;
        let status = resp.status();
        let raw = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .unwrap_or_default();
        (status, raw)
    };

    match tokio::time::timeout(timeout, call).await {
        Ok((StatusCode::OK, raw)) => {
            let parsed: serde_json::Value =
                serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
            if let Some(manifest_rev) = parsed.get("manifestRev").and_then(|v| v.as_i64())
                .filter(|v| !internal || (*v > last_confirmed_manifest_rev && *v == rev))
            {
                let duration_secs = parsed
                    .get("durationSecs")
                    .and_then(|v| v.as_i64())
                    .unwrap_or_else(|| started.elapsed().as_secs() as i64);
                crate::lifecycle::CheckpointOutcome::Committed {
                    manifest_rev,
                    duration_secs: duration_secs.max(0),
                }
            } else {
                crate::lifecycle::CheckpointOutcome::Failed {
                    last_confirmed_manifest_rev,
                    reason: "guest checkpoint response missing manifestRev".into(),
                    workspace_reachable: registry.hub_client(tenant_id, vm_id).await.is_some(),
                }
            }
        }
        Ok((status, raw)) => {
            let detail = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("guest checkpoint failed with HTTP {status}"));
            crate::lifecycle::CheckpointOutcome::Failed {
                last_confirmed_manifest_rev,
                reason: detail,
                workspace_reachable: registry.hub_client(tenant_id, vm_id).await.is_some(),
            }
        }
        Err(_) => crate::lifecycle::CheckpointOutcome::Failed {
            last_confirmed_manifest_rev,
            reason: "guest checkpoint timed out before committing S3 manifest".into(),
            workspace_reachable: registry.hub_client(tenant_id, vm_id).await.is_some(),
        },
    }
}

/// Request a manual export archive of unsaved workspace files from a reachable
/// Cloud Workspace over the authenticated mTLS `HubClient` tunnel
/// (`POST /workspace/export`) during failed-save recovery while billing is paused.
pub async fn request_guest_export(
    registry: &crate::registry::TunnelRegistry,
    tenant_id: bp_ent_core::TenantId,
    vm_id: Uuid,
    generation: i64,
) -> bp_ent_core::Result<crate::lifecycle::WorkspaceExportBundle> {
    let Some((to_vm, mux)) = registry.hub_client(tenant_id, vm_id).await else {
        return Err(Error::conflict(
            "workspace is unreachable for manual export; retry once connected",
        ));
    };
    let Ok(permit) = mux.http_sem.clone().try_acquire_owned() else {
        return Err(Error::conflict(
            "workspace tunnel is busy; retry manual export shortly",
        ));
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let body = Bytes::from(serde_json::json!({ "generation": generation }).to_string());

    let call = async {
        let resp = forward_http(
            to_vm,
            mux,
            permit,
            Method::POST,
            "/workspace/export".to_string(),
            &headers,
            body,
        )
        .await;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/gzip")
            .to_string();
        let raw = axum::body::to_bytes(resp.into_body(), MAX_REQUEST_BYTES)
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("export stream read failed: {e}")))?;
        Ok::<_, Error>((status, content_type, raw))
    };

    let (status, content_type, raw) = tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .map_err(|_| Error::upstream(anyhow::anyhow!("guest workspace export timed out")))??;

    if status != StatusCode::OK {
        let detail = serde_json::from_slice::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_string))
            .unwrap_or_else(|| format!("guest workspace export failed with HTTP {status}"));
        return Err(Error::upstream(anyhow::anyhow!(detail)));
    }

    Ok(crate::lifecycle::WorkspaceExportBundle {
        filename: format!("workspace-{vm_id}-gen-{generation}-unsaved.tar.gz"),
        content_type,
        data: raw.to_vec(),
        generation,
    })
}

async fn forward_http(to_vm: mpsc::Sender<TunnelPacket>, mux: HubMux, permit: tokio::sync::OwnedSemaphorePermit, method: Method, target: String, headers: &HeaderMap, body: Bytes) -> Response {
    let id = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<HttpEvent>(32);
    mux.maps.lock().unwrap().http.insert(id, tx);
    let mut open = Open { mux: mux.clone(), to_vm: to_vm.clone(), id, ws: false, finished: false };

    let mut pieces = body.chunks(CHUNK_BYTES);
    let first = pieces.next().unwrap_or(&[]);
    let single = body.len() <= CHUNK_BYTES;
    if !send_vm(&to_vm, Msg::HttpReq { id, method: method.as_str().to_string(), path: target, headers: forwardable_headers(headers), last: single, body: first.to_vec() }).await {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "tunnel_down", "this VM's hub is not connected");
    }
    let mut left = body.len().saturating_sub(first.len());
    for piece in pieces {
        left -= piece.len();
        if !send_vm(&to_vm, Msg::HttpBody { id, last: left == 0, data: piece.to_vec() }).await {
            return fail(StatusCode::SERVICE_UNAVAILABLE, "tunnel_down", "this VM's hub is not connected");
        }
    }

    let head = match tokio::time::timeout(HEAD_TIMEOUT, rx.recv()).await {
        Ok(Some(HttpEvent::Head { status, headers, body, last })) => (status, headers, body, last),
        Ok(_) => return fail(StatusCode::BAD_GATEWAY, "tunnel_down", "this VM's hub went away"),
        // An agent that predates this channel drops its frames: it never answers.
        Err(_) => return fail(StatusCode::GATEWAY_TIMEOUT, "hub_timeout", "this VM's hub did not answer (its agent may need an update)"),
    };
    let (status, rep_headers, first_body, last) = head;
    let mut resp = Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY));
    for (k, v) in &rep_headers {
        if reply_header_allowed(k) && value_safe(v) {
            if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                resp = resp.header(n, v);
            }
        }
    }
    // What the hub serves is the person's own data, shown in their own app: never a page of this origin.
    resp = resp
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "sandbox; default-src 'none'")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(ANSWERED_BY, "hub");
    if !rep_headers.iter().any(|(k, _)| k == "cache-control") {
        resp = resp.header(header::CACHE_CONTROL, "private, no-store");
    }
    let body = if last {
        open.finished = true;
        drop(open);
        drop(permit);
        Body::from(first_body)
    } else {
        let stream = futures::stream::unfold((rx, Some(first_body), open, permit, false), |(mut rx, first, mut open, permit, done)| async move {
            if done {
                return None;
            }
            if let Some(b) = first {
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(b)), (rx, None, open, permit, false)));
            }
            match tokio::time::timeout(BODY_IDLE_TIMEOUT, rx.recv()).await {
                Ok(Some(HttpEvent::Body { data, last, abort })) if !abort => {
                    if last {
                        open.finished = true;
                    }
                    Some((Ok(Bytes::from(data)), (rx, None, open, permit, last)))
                }
                // Cut short: the connection ends without the promised length, never as a clean end.
                _ => Some((Err(std::io::Error::other("hub reply ended early")), (rx, None, open, permit, true))),
            }
        });
        Body::from_stream(stream)
    };
    resp.body(body).unwrap_or_else(|_| fail(StatusCode::BAD_GATEWAY, "bad_reply", "the hub's reply could not be passed on"))
}

async fn open_socket(state: RelayState, principal: Principal, vm_id: Uuid, to_vm: mpsc::Sender<TunnelPacket>, mux: HubMux, target: String, ws: WebSocketUpgrade) -> Response {
    let Ok(permit) = mux.ws_sem.clone().try_acquire_owned() else {
        return fail(StatusCode::TOO_MANY_REQUESTS, "busy", "too many sockets to this hub at once");
    };
    let id = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel::<WsEvent>(64);
    mux.maps.lock().unwrap().ws.insert(id, tx);
    let mut open = Open { mux: mux.clone(), to_vm: to_vm.clone(), id, ws: true, finished: false };

    // The hub is asked first, so a refusal is an HTTP status the phone can read.
    if !send_vm(&to_vm, Msg::WsOpen { id, path: target }).await {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "tunnel_down", "this VM's hub is not connected");
    }
    match tokio::time::timeout(WS_OPEN_TIMEOUT, rx.recv()).await {
        Ok(Some(WsEvent::Opened { status: 101, .. })) => {}
        Ok(Some(WsEvent::Opened { status, message })) => {
            open.finished = true;
            tracing::info!(%vm_id, status, message, "the VM refused a hub client socket");
            return match status {
                401 | 403 => fail(StatusCode::BAD_GATEWAY, "hub_refused", "the hub on this VM refused the connection"),
                429 => fail(StatusCode::TOO_MANY_REQUESTS, "busy", "too many sockets to this hub at once"),
                503 => fail(StatusCode::SERVICE_UNAVAILABLE, "hub_client_off", "phone access is not enabled on this VM"),
                _ => fail(StatusCode::BAD_GATEWAY, "hub_unreachable", "the hub on this VM could not be reached"),
            };
        }
        Ok(_) => return fail(StatusCode::BAD_GATEWAY, "tunnel_down", "this VM's hub went away"),
        Err(_) => return fail(StatusCode::GATEWAY_TIMEOUT, "hub_timeout", "this VM's hub did not answer (its agent may need an update)"),
    }
    ws.max_message_size(MAX_WS_MESSAGE).max_frame_size(MAX_WS_MESSAGE).on_upgrade(move |socket| async move {
        let _permit = permit;
        pump_socket(state, principal, vm_id, to_vm, id, rx, &mut open, socket).await;
    })
}

#[allow(clippy::too_many_arguments)]
async fn pump_socket(state: RelayState, principal: Principal, vm_id: Uuid, to_vm: mpsc::Sender<TunnelPacket>, id: Uuid, mut rx: mpsc::Receiver<WsEvent>, open: &mut Open, socket: WebSocket) {
    let (mut out, mut inp) = socket.split();
    let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
    recheck.tick().await;
    let mut ping = tokio::time::interval(WS_PING_INTERVAL);
    ping.tick().await;
    let mut partial: Vec<u8> = Vec::new();
    let mut last_touch = Instant::now();
    let mut last_rx = Instant::now();
    let reason: &'static str = loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(WsEvent::Data { text, last, data }) => {
                    if partial.len() + data.len() > MAX_WS_MESSAGE {
                        break "message too large";
                    }
                    let whole = if partial.is_empty() && last { data } else {
                        partial.extend_from_slice(&data);
                        if !last { continue; }
                        std::mem::take(&mut partial)
                    };
                    let msg = if text {
                        match String::from_utf8(whole) { Ok(s) => AxumMsg::Text(s.into()), Err(_) => break "bad text" }
                    } else {
                        AxumMsg::Binary(whole.into())
                    };
                    if !matches!(tokio::time::timeout(SEND_TIMEOUT, out.send(msg)).await, Ok(Ok(()))) {
                        break "client gone";
                    }
                }
                Some(WsEvent::Opened { .. }) => {}
                Some(WsEvent::Close) | None => {
                    open.finished = true;
                    break "hub closed";
                }
            },
            m = inp.next() => match m {
                Some(Ok(_)) if { last_rx = Instant::now(); false } => {}
                Some(Ok(AxumMsg::Binary(b))) => {
                    if !send_ws_message(&to_vm, id, false, &b).await { break "tunnel down"; }
                }
                Some(Ok(AxumMsg::Text(t))) => {
                    if !send_ws_message(&to_vm, id, true, t.as_bytes()).await { break "tunnel down"; }
                }
                Some(Ok(AxumMsg::Ping(_))) | Some(Ok(AxumMsg::Pong(_))) => {}
                Some(Ok(AxumMsg::Close(_))) | Some(Err(_)) | None => break "client closed",
            },
            _ = ping.tick() => {
                if last_rx.elapsed() > WS_IDLE_TIMEOUT {
                    break "client silent";
                }
                if !matches!(tokio::time::timeout(SEND_TIMEOUT, out.send(AxumMsg::Ping(Vec::new().into()))).await, Ok(Ok(()))) {
                    break "client gone";
                }
            }
            _ = recheck.tick() => {
                if !desktop_session_still_valid(&state, &principal, vm_id).await {
                    break "no longer allowed";
                }
                if last_touch.elapsed() >= Duration::from_secs(ACTIVITY_TOUCH_SECS) {
                    last_touch = Instant::now();
                    touch_vm_activity(&state.ctx, principal.tenant_id, vm_id).await;
                }
            }
        }
    };
    let code = if reason == "no longer allowed" { 1008 } else { 1001 };
    let _ = tokio::time::timeout(Duration::from_secs(2), out.send(AxumMsg::Close(Some(CloseFrame { code, reason: reason.into() })))).await;
    tracing::debug!(%vm_id, stream = %id, reason, "hub client socket closed");
}

async fn send_ws_message(to_vm: &mpsc::Sender<TunnelPacket>, id: Uuid, text: bool, data: &[u8]) -> bool {
    if data.is_empty() {
        return send_vm(to_vm, Msg::WsData { id, text, last: true, data: Vec::new() }).await;
    }
    let n = data.len().div_ceil(CHUNK_BYTES);
    for (i, piece) in data.chunks(CHUNK_BYTES).enumerate() {
        if !send_vm(to_vm, Msg::WsData { id, text, last: i + 1 == n, data: piece.to_vec() }).await {
            return false;
        }
    }
    true
}

// ------------------------------------------------------ the VM's agent

/// What the VM's agent needs to serve view clients: where the hub keeps its
/// own credential (`<home>/token`). Without it the channel is refused.
#[derive(Clone, Debug)]
pub struct HubAgentConfig {
    pub token_file: PathBuf,
}

struct PartialReq {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum WsIn {
    Data { text: bool, last: bool, data: Vec<u8> },
    Close,
}

#[derive(Default)]
struct AgentMaps {
    partial: HashMap<Uuid, PartialReq>,
    running: HashMap<Uuid, tokio::task::AbortHandle>,
    ws: HashMap<Uuid, mpsc::Sender<WsIn>>,
}

/// One relay session's hub-client side on the VM.
#[derive(Clone)]
pub struct HubAgent {
    #[cfg(target_os = "linux")]
    workspace: std::path::PathBuf,
    cfg: Option<Arc<HubAgentConfig>>,
    /// `host:port` of the hub, loopback only (None: this agent's hub address cannot serve clients).
    hub: Option<String>,
    http: reqwest::Client,
    frame_tx: mpsc::Sender<RelayFrame>,
    maps: Arc<Mutex<AgentMaps>>,
    http_sem: Arc<Semaphore>,
    ws_sem: Arc<Semaphore>,
    pace: Arc<tokio::sync::Mutex<Pace>>,
}

/// A token bucket over the bytes this agent sends for view clients.
struct Pace {
    at: Instant,
    budget: f64,
}

impl Pace {
    /// How long to wait before `n` more bytes may go (the bucket may run a piece into debt).
    fn take(&mut self, n: usize, now: Instant) -> Duration {
        self.budget = (self.budget + now.duration_since(self.at).as_secs_f64() * PACE_BYTES_PER_SEC).min(PACE_BURST_BYTES);
        self.at = now;
        self.budget -= n as f64;
        if self.budget >= 0.0 { Duration::ZERO } else { Duration::from_secs_f64(-self.budget / PACE_BYTES_PER_SEC) }
    }
}

/// `host:port` when `local_hub` is a plain `http://` loopback address.
fn loopback_authority(local_hub: &str) -> Option<String> {
    let u = url::Url::parse(local_hub).ok()?;
    if u.scheme() != "http" || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let loopback = match u.host()? {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(d) => d == "localhost",
    };
    loopback.then(|| format!("{}:{}", u.host_str().unwrap_or("127.0.0.1"), u.port_or_known_default().unwrap_or(80)))
}

impl HubAgent {
    pub fn new(cfg: Option<Arc<HubAgentConfig>>, local_hub: &str, frame_tx: mpsc::Sender<RelayFrame>) -> Self {
        Self {
            cfg,
            #[cfg(target_os = "linux")]
            workspace: checkpoint::ROOT.into(),
            hub: loopback_authority(local_hub),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .tcp_nodelay(true)
                .build()
                .expect("reqwest client"),
            frame_tx,
            maps: Arc::new(Mutex::new(AgentMaps::default())),
            http_sem: Arc::new(Semaphore::new(MAX_HTTP_PER_VM)),
            ws_sem: Arc::new(Semaphore::new(MAX_WS_PER_VM)),
            pace: Arc::new(tokio::sync::Mutex::new(Pace { at: Instant::now(), budget: PACE_BURST_BYTES })),
        }
    }

    /// The relay session ended: nothing it carried goes on.
    pub fn shutdown(&self) {
        let mut g = self.maps.lock().unwrap();
        g.partial.clear();
        for (_, h) in g.running.drain() {
            h.abort();
        }
        g.ws.clear();
    }

    async fn send(&self, msg: Msg) -> bool {
        let Some(f) = msg.frame() else { return false };
        let wait = self.pace.lock().await.take(f.payload.len(), Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        self.frame_tx.send(f).await.is_ok()
    }

    /// The hub's own credential, read each time so a rotated token is picked up.
    fn credential(&self) -> Option<String> {
        let t = std::fs::read_to_string(&self.cfg.as_ref()?.token_file).ok()?.trim().to_string();
        (!t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic())).then_some(t)
    }

    async fn refuse_http(&self, id: Uuid, status: u16, msg: &str) {
        let body = serde_json::json!({ "error": { "code": "relay", "message": msg } }).to_string().into_bytes();
        let _ = self.send(Msg::HttpRep { id, status, headers: vec![("content-type".into(), "application/json".into())], last: true, body }).await;
    }

    /// A frame payload that arrived from the control plane on the hub-client channel.
    pub async fn on_frame(&self, payload: &[u8]) {
        let Some(msg) = Msg::decode(payload) else { return };
        match msg {
            Msg::HttpReq { id, method, path, headers, last, body } => {
                if self.cfg.is_none() || self.hub.is_none() {
                    return self.refuse_http(id, 503, "phone access is not enabled on this VM").await;
                }
                #[cfg(target_os = "linux")]
                if method == "CHECKPOINT" && path == "/workspace/checkpoint" && last {
                    return self.start_http(id, PartialReq { method, path, headers, body }).await;
                }
                if !method_allowed(&method) || !client_path_allowed(&path) {
                    return self.refuse_http(id, 403, "not available through the relay").await;
                }
                let req = PartialReq { method, path, headers, body };
                if last {
                    self.start_http(id, req).await;
                } else {
                    let mut g = self.maps.lock().unwrap();
                    if g.partial.len() < MAX_HTTP_PER_VM {
                        g.partial.insert(id, req);
                    }
                }
            }
            Msg::HttpBody { id, last, data } => {
                let ready = {
                    let mut g = self.maps.lock().unwrap();
                    let Some(p) = g.partial.get_mut(&id) else { return };
                    if p.body.len() + data.len() > MAX_REQUEST_BYTES {
                        g.partial.remove(&id);
                        None
                    } else {
                        p.body.extend_from_slice(&data);
                        if last { g.partial.remove(&id).map(Ok) } else { Some(Err(())) }
                    }
                };
                match ready {
                    None => self.refuse_http(id, 413, "request body too large").await,
                    Some(Ok(req)) => self.start_http(id, req).await,
                    Some(Err(())) => {}
                }
            }
            Msg::HttpCancel { id } => {
                let mut g = self.maps.lock().unwrap();
                g.partial.remove(&id);
                if let Some(h) = g.running.remove(&id) {
                    h.abort();
                }
            }
            Msg::WsOpen { id, path } => {
                if self.cfg.is_none() || self.hub.is_none() {
                    let _ = self.send(Msg::WsOpened { id, status: 503, message: "phone access is not enabled on this VM".into() }).await;
                    return;
                }
                if !client_path_allowed(&path) {
                    let _ = self.send(Msg::WsOpened { id, status: 403, message: "not available through the relay".into() }).await;
                    return;
                }
                let Ok(permit) = self.ws_sem.clone().try_acquire_owned() else {
                    let _ = self.send(Msg::WsOpened { id, status: 429, message: "too many sockets".into() }).await;
                    return;
                };
                let me = self.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    me.run_ws(id, path).await;
                    me.maps.lock().unwrap().ws.remove(&id);
                });
            }
            Msg::WsData { id, text, last, data } => {
                let tx = self.maps.lock().unwrap().ws.get(&id).cloned();
                if let Some(tx) = tx {
                    if !matches!(tokio::time::timeout(DELIVER_TIMEOUT, tx.send(WsIn::Data { text, last, data })).await, Ok(Ok(()))) {
                        self.maps.lock().unwrap().ws.remove(&id);
                    }
                }
            }
            Msg::WsClose { id } => {
                let tx = self.maps.lock().unwrap().ws.remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.try_send(WsIn::Close);
                }
            }
            // Replies travel to the control plane only.
            _ => {}
        }
    }

    async fn start_http(&self, id: Uuid, req: PartialReq) {
        let Ok(permit) = self.http_sem.clone().try_acquire_owned() else {
            return self.refuse_http(id, 429, "too many requests at once").await;
        };
        let me = self.clone();
        let task = tokio::spawn(async move {
            let _permit = permit;
            me.run_http(id, req).await;
            me.maps.lock().unwrap().running.remove(&id);
        });
        let mut g = self.maps.lock().unwrap();
        if !task.is_finished() {
            g.running.insert(id, task.abort_handle());
        }
    }

    /// `path?query` for the hub: the caller's `token` never, the rest as written.
    fn hub_target(path: &str) -> (String, String) {
        match path.split_once('?') {
            Some((p, q)) => (p.to_string(), strip_token(q)),
            None => (path.to_string(), String::new()),
        }
    }

    async fn run_http(&self, id: Uuid, req: PartialReq) {
        #[cfg(target_os = "linux")]
        if req.method == "CHECKPOINT" {
            let Ok(upload) = serde_json::from_slice::<checkpoint::Upload>(&req.body) else {
                return self.refuse_http(id, 400, "invalid checkpoint request").await;
            };
            let Ok(rev) = checkpoint::save(&self.workspace, upload).await else {
                return self.refuse_http(id, 503, "workspace checkpoint failed").await;
            };
            let body = serde_json::json!({"manifestRev": rev}).to_string().into_bytes();
            self.send(Msg::HttpRep { id, status: 200, headers: vec![], last: true, body }).await;
            return;
        }
        let (Some(hub), Some(token)) = (self.hub.as_deref(), self.credential()) else {
            return self.refuse_http(id, 503, "the hub's credential is not available on this VM").await;
        };
        let (path, query) = Self::hub_target(&req.path);
        let url = if query.is_empty() { format!("http://{hub}{path}") } else { format!("http://{hub}{path}?{query}") };
        // What was built must still name the hub and nothing else.
        if url::Url::parse(&url).ok().and_then(|u| loopback_authority(u.as_str())).as_deref() != Some(hub) {
            return self.refuse_http(id, 403, "not available through the relay").await;
        }
        let Ok(method) = reqwest::Method::from_bytes(req.method.as_bytes()) else {
            return self.refuse_http(id, 405, "method not allowed").await;
        };
        let mut rb = self.http.request(method, &url).header("authorization", format!("Bearer {token}"));
        for (k, v) in &req.headers {
            if request_header_allowed(k) && value_safe(v) {
                rb = rb.header(k.as_str(), v.as_str());
            }
        }
        if !req.body.is_empty() || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
            rb = rb.body(req.body);
        }
        let mut resp = match tokio::time::timeout(HEAD_TIMEOUT - Duration::from_secs(3), rb.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return self.refuse_http(id, 502, "the hub on this VM could not be reached").await,
            Err(_) => return self.refuse_http(id, 504, "the hub on this VM did not answer in time").await,
        };
        let status = resp.status().as_u16();
        let mut headers: Vec<(String, String)> = Vec::new();
        for (k, v) in resp.headers() {
            if reply_header_allowed(k.as_str()) && headers.len() < MAX_HEADERS && !headers.iter().any(|(n, _)| n == k.as_str()) {
                if let Ok(v) = v.to_str() {
                    if value_safe(v) {
                        headers.push((k.as_str().to_string(), v.to_string()));
                    }
                }
            }
        }
        // The head goes with the first piece; pieces are gathered up to CHUNK_BYTES.
        let mut head = Some((status, headers));
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let next = match tokio::time::timeout(BODY_IDLE_TIMEOUT, resp.chunk()).await {
                Ok(Ok(c)) => c,
                _ => {
                    if head.is_some() {
                        // Nothing was sent yet: say it plainly instead of a truncated reply.
                        return self.refuse_http(id, 502, "the hub's reply ended early").await;
                    }
                    let _ = self.send(Msg::HttpRepBody { id, last: true, abort: true, data: Vec::new() }).await;
                    return;
                }
            };
            let done = next.is_none();
            if let Some(c) = next {
                buf.extend_from_slice(&c);
            }
            while buf.len() >= CHUNK_BYTES || done {
                let n = buf.len().min(CHUNK_BYTES);
                let piece: Vec<u8> = buf.drain(..n).collect();
                let fin = done && buf.is_empty();
                let msg = match head.take() {
                    Some((status, headers)) => Msg::HttpRep { id, status, headers, last: fin, body: piece },
                    None => Msg::HttpRepBody { id, last: fin, abort: false, data: piece },
                };
                if !self.send(msg).await || fin {
                    return;
                }
            }
        }
    }

    async fn run_ws(&self, id: Uuid, path: String) {
        let (Some(hub), Some(token)) = (self.hub.as_deref(), self.credential()) else {
            let _ = self.send(Msg::WsOpened { id, status: 503, message: "the hub's credential is not available on this VM".into() }).await;
            return;
        };
        let (p, q) = Self::hub_target(&path);
        let url = if q.is_empty() { format!("ws://{hub}{p}?token={token}") } else { format!("ws://{hub}{p}?{q}&token={token}") };
        let refuse = |status: u16, m: &'static str| self.send(Msg::WsOpened { id, status, message: m.into() });
        let Ok(req) = url.into_client_request() else {
            refuse(400, "bad socket address").await;
            return;
        };
        let Ok(Ok(tcp)) = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(hub)).await else {
            refuse(502, "the hub on this VM could not be reached").await;
            return;
        };
        let _ = tcp.set_nodelay(true);
        let mut cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
        cfg.max_message_size = Some(MAX_WS_MESSAGE);
        cfg.max_frame_size = Some(MAX_WS_MESSAGE);
        let up = match tokio::time::timeout(Duration::from_secs(8), tokio_tungstenite::client_async_with_config(req, tcp, Some(cfg))).await {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(tokio_tungstenite::tungstenite::Error::Http(r))) => {
                refuse(r.status().as_u16(), "the hub refused the socket").await;
                return;
            }
            Ok(Err(_)) => {
                refuse(502, "the hub's socket handshake failed").await;
                return;
            }
            Err(_) => {
                refuse(504, "the hub's socket handshake timed out").await;
                return;
            }
        };
        let (tx, mut rx) = mpsc::channel::<WsIn>(64);
        self.maps.lock().unwrap().ws.insert(id, tx);
        if !self.send(Msg::WsOpened { id, status: 101, message: String::new() }).await {
            return;
        }
        let (mut up_tx, mut up_rx) = up.split();
        let mut partial: Vec<u8> = Vec::new();
        loop {
            tokio::select! {
                inbound = rx.recv() => match inbound {
                    Some(WsIn::Data { text, last, data }) => {
                        if partial.len() + data.len() > MAX_WS_MESSAGE {
                            break;
                        }
                        let whole = if partial.is_empty() && last { data } else {
                            partial.extend_from_slice(&data);
                            if !last { continue; }
                            std::mem::take(&mut partial)
                        };
                        let msg = if text {
                            match String::from_utf8(whole) { Ok(s) => TungMsg::Text(s.into()), Err(_) => break }
                        } else {
                            TungMsg::Binary(whole.into())
                        };
                        if up_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    Some(WsIn::Close) | None => {
                        let _ = up_tx.send(TungMsg::Close(None)).await;
                        return;
                    }
                },
                outbound = up_rx.next() => match outbound {
                    Some(Ok(TungMsg::Binary(d))) => {
                        if !self.send_ws(id, false, &d).await { return; }
                    }
                    Some(Ok(TungMsg::Text(t))) => {
                        if !self.send_ws(id, true, t.as_bytes()).await { return; }
                    }
                    Some(Ok(TungMsg::Ping(_))) | Some(Ok(TungMsg::Pong(_))) | Some(Ok(TungMsg::Frame(_))) => {}
                    Some(Ok(TungMsg::Close(_))) | Some(Err(_)) | None => break,
                },
            }
        }
        let _ = self.send(Msg::WsClose { id }).await;
    }

    async fn send_ws(&self, id: Uuid, text: bool, data: &[u8]) -> bool {
        if data.is_empty() {
            return self.send(Msg::WsData { id, text, last: true, data: Vec::new() }).await;
        }
        let n = data.len().div_ceil(CHUNK_BYTES);
        for (i, piece) in data.chunks(CHUNK_BYTES).enumerate() {
            if !self.send(Msg::WsData { id, text, last: i + 1 == n, data: piece.to_vec() }).await {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checkpoint_permission_is_scoped_to_one_ready_generation_and_tunnel() {
        let registry = crate::registry::TunnelRegistry::new();
        let tenant = bp_ent_core::TenantId::new();
        let vm = Uuid::new_v4();
        let _first = registry.register_vm(tenant, vm).await;
        let (_, mux) = registry.hub_client(tenant, vm).await.unwrap();
        assert!(!mux.can_checkpoint(1));
        mux.mark_ready(1);
        assert!(mux.can_checkpoint(1));
        assert!(!mux.can_checkpoint(2));
        let _next = registry.register_vm(tenant, vm).await;
        let (_, next) = registry.hub_client(tenant, vm).await.unwrap();
        assert!(!next.can_checkpoint(1));
    }

    #[test]
    fn every_message_round_trips() {
        let id = Uuid::new_v4();
        let hs = vec![("content-type".to_string(), "image/png".to_string())];
        for m in [
            Msg::HttpReq { id, method: "POST".into(), path: "/attach?x=1".into(), headers: hs.clone(), last: false, body: b"abc".to_vec() },
            Msg::HttpBody { id, last: true, data: vec![0, 1, 2] },
            Msg::HttpRep { id, status: 206, headers: hs.clone(), last: false, body: vec![9; 10] },
            Msg::HttpRepBody { id, last: true, abort: true, data: vec![] },
            Msg::WsOpen { id, path: "/ws?view=1".into() },
            Msg::WsOpened { id, status: 101, message: String::new() },
            Msg::WsData { id, text: true, last: false, data: b"{}".to_vec() },
            Msg::WsClose { id },
            Msg::HttpCancel { id },
        ] {
            assert_eq!(Msg::decode(&m.encode().unwrap()).as_ref(), Some(&m));
        }
        assert!(Msg::decode(&[]).is_none());
        assert!(Msg::decode(&[K_WS_CLOSE, 1, 2]).is_none(), "a short id is refused");
        assert!(Msg::decode(&[200; 40]).is_none(), "an unknown kind is refused");
    }

    #[test]
    fn a_full_chunk_fits_one_relay_frame() {
        let m = Msg::HttpRepBody { id: Uuid::new_v4(), last: false, abort: false, data: vec![7; CHUNK_BYTES] };
        assert!(m.packet().is_some());
    }

    #[test]
    fn the_callers_token_never_travels() {
        assert_eq!(strip_token("token=bpe_u_x&view=1&mobile=1"), "view=1&mobile=1");
        assert_eq!(strip_token("view=1&token=bpe_u_x"), "view=1");
        assert_eq!(strip_token("token=a&token=b"), "");
        assert_eq!(strip_token("tokens=1&xtoken=2"), "tokens=1&xtoken=2");
        assert_eq!(token_param("view=1&token=bpe_u_x"), Some("bpe_u_x"));
        assert_eq!(token_param("xtoken=1"), None);
        assert_eq!(HubAgent::hub_target("/img?path=a.png&token=t"), ("/img".to_string(), "path=a.png".to_string()));
    }

    #[test]
    fn only_the_client_surface_is_reachable() {
        for ok in ["/", "/ws?since=0&view=1&mobile=1&enc=cbor", "/img?path=%2Fhome%2Fa.png", "/hello", "/healthz", "/attach", "/client/capabilities", "/solidcraft-web/index.html", "/farm"] {
            assert!(client_path_allowed(ok), "{ok}");
        }
        for bad in [
            "",
            "ws",
            "//evil.example/x",
            "/far/rpc",
            "/far",
            "/FAR/ws",
            "/bots/link",
            "/bots/pair/request",
            "/a/../far/rpc",
            "/a/%2e%2e/far/rpc",
            "/a/%2E%2e/x",
            "/a%2f..%2ffar/rpc",
            "/a\\b",
            "/a b",
            "/a\r\nHost: x",
            "/x#frag",
            "http://evil.example/",
        ] {
            assert!(!client_path_allowed(bad), "{bad:?}");
        }
        assert!(!client_path_allowed(&format!("/{}", "a".repeat(MAX_PATH_BYTES))));
    }

    #[test]
    fn no_credential_or_signature_header_crosses() {
        for ok in ["content-type", "range", "x-backplane-client", "x-backplane-name"] {
            assert!(request_header_allowed(ok), "{ok}");
        }
        for bad in ["authorization", "cookie", "host", "origin", "x-backplane-peer", "x-backplane-signature", "x-backplane-timestamp", "x-forwarded-for", "tailscale-user-login", "x-backplane-invitation"] {
            assert!(!request_header_allowed(bad), "{bad}");
        }
        for bad in ["set-cookie", "location", "www-authenticate", "access-control-allow-origin"] {
            assert!(!reply_header_allowed(bad), "{bad}");
        }
        assert!(!value_safe("a\r\nb"));
    }

    #[test]
    fn the_agent_forwards_to_loopback_only() {
        assert_eq!(loopback_authority("http://127.0.0.1:3797").as_deref(), Some("127.0.0.1:3797"));
        assert_eq!(loopback_authority("http://localhost:3797/").as_deref(), Some("localhost:3797"));
        assert_eq!(loopback_authority("http://[::1]:3797").as_deref(), Some("[::1]:3797"));
        for bad in ["https://127.0.0.1:3797", "http://10.0.0.5:3797", "http://example.com", "http://user@127.0.0.1:1", "ftp://127.0.0.1", "nope"] {
            assert!(loopback_authority(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_large_fetch_is_paced_under_the_tunnels_limit() {
        let t0 = Instant::now();
        let mut p = Pace { at: t0, budget: PACE_BURST_BYTES };
        // The burst goes at once.
        let burst = (PACE_BURST_BYTES as usize) / CHUNK_BYTES;
        for _ in 0..burst {
            assert_eq!(p.take(CHUNK_BYTES, t0), Duration::ZERO);
        }
        // After it, each piece waits its share: a minute's worth stays well under 64 MiB.
        let w = p.take(CHUNK_BYTES, t0);
        assert!(w > Duration::from_millis(500) && w < Duration::from_millis(800), "{w:?}");
        const { assert!(PACE_BURST_BYTES + 60.0 * PACE_BYTES_PER_SEC < 40.0 * 1024.0 * 1024.0) };
        // Idle time refills, never past the burst.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!(p.take(CHUNK_BYTES, later), Duration::ZERO);
        assert!(p.budget <= PACE_BURST_BYTES);
    }

    #[tokio::test]
    async fn an_agent_without_the_hubs_token_refuses() {
        let (tx, mut rx) = mpsc::channel(8);
        let agent = HubAgent::new(None, "http://127.0.0.1:1", tx);
        let id = Uuid::new_v4();
        agent.on_frame(&Msg::HttpReq { id, method: "GET".into(), path: "/hello".into(), headers: vec![], last: true, body: vec![] }.encode().unwrap()).await;
        let f = rx.recv().await.unwrap();
        assert_eq!(f.channel, RelayChannel::HubClient);
        assert!(matches!(Msg::decode(&f.payload), Some(Msg::HttpRep { status: 503, last: true, .. })));
        agent.on_frame(&Msg::WsOpen { id, path: "/ws".into() }.encode().unwrap()).await;
        assert!(matches!(Msg::decode(&rx.recv().await.unwrap().payload), Some(Msg::WsOpened { status: 503, .. })));
    }

    #[tokio::test]
    async fn the_mux_routes_replies_and_forgets_closed_streams() {
        let mux = HubMux::default();
        let id = Uuid::new_v4();
        let (tx, mut rx) = mpsc::channel(4);
        mux.maps.lock().unwrap().http.insert(id, tx);
        mux.deliver(&Msg::HttpRep { id, status: 200, headers: vec![], last: true, body: b"ok".to_vec() }.encode().unwrap()).await;
        assert!(matches!(rx.recv().await, Some(HttpEvent::Head { status: 200, last: true, .. })));
        // A reply for a request nobody holds is dropped.
        mux.deliver(&Msg::HttpRep { id: Uuid::new_v4(), status: 200, headers: vec![], last: true, body: vec![] }.encode().unwrap()).await;
        // A request kind arriving from the VM is ignored: the VM never originates.
        mux.deliver(&Msg::HttpReq { id, method: "GET".into(), path: "/".into(), headers: vec![], last: true, body: vec![] }.encode().unwrap()).await;
        assert!(rx.try_recv().is_err());
        let (to_vm, mut vm_rx) = mpsc::channel(4);
        drop(Open { mux: mux.clone(), to_vm, id, ws: false, finished: false });
        assert_eq!(mux.open_count(), (0, 0));
        let TunnelPacket::Bin(b) = vm_rx.recv().await.unwrap() else { panic!() };
        let f = RelayFrame::decode_bin(&b).unwrap();
        assert_eq!(Msg::decode(&f.payload), Some(Msg::HttpCancel { id }));
    }

    #[test]
    fn busy_of_parses_json_and_cbor_hello_payloads() {
        // JSON payloads (tests and legacy hubs).
        assert_eq!(busy_of(br#"{"backplane":"0.14.0","busy":0,"commit":"abc"}"#), 0);
        assert_eq!(busy_of(br#"{"backplane":"0.14.0","busy":3,"commit":"abc"}"#), 3);
        assert_eq!(busy_of(br#"{"backplane":"0.14.0","commit":"abc"}"#), 0);
        assert_eq!(busy_of(br#"{"busy":-1}"#), 0);
        assert_eq!(busy_of(b""), 0);

        // CBOR map {"busy": N} across 1-byte inline (0..=23), u8 (0x18), u16 (0x19).
        let mut cbor_small = vec![0xa1, 0x64];
        cbor_small.extend_from_slice(b"busy");
        cbor_small.push(0x02);
        assert_eq!(busy_of(&cbor_small), 2);

        let mut cbor_u8 = vec![0xa1, 0x64];
        cbor_u8.extend_from_slice(b"busy");
        cbor_u8.extend_from_slice(&[0x18, 25]);
        assert_eq!(busy_of(&cbor_u8), 25);

        let mut cbor_u16 = vec![0xa1, 0x64];
        cbor_u16.extend_from_slice(b"busy");
        cbor_u16.extend_from_slice(&[0x19, 0x01, 0x04]);
        assert_eq!(busy_of(&cbor_u16), 260);

        // Malformed / truncated CBOR after key returns 0 safely.
        let mut cbor_trunc = vec![0xa1, 0x64];
        cbor_trunc.extend_from_slice(b"busy");
        cbor_trunc.push(0x18);
        assert_eq!(busy_of(&cbor_trunc), 0);
    }
}
