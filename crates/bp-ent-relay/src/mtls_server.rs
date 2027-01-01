//! Pure-Rust TLS 1.3 + mandatory mTLS listener for Boat VM outbound tunnels.
//!
//! Security properties:
//! - TLS 1.3 ONLY (`with_protocol_versions(&[&rustls::version::TLS13])`).
//! - Mandatory `WebPkiClientVerifier` rooted strictly at `BoatCa`.
//! - Extracts the verified peer leaf DER certificate directly from the TLS
//!   session (`peer_certificates()`), runs `verify_client_cert_der` (`<= 24h`
//!   lifetime + SPIFFE SAN URI), and injects `Extension<VerifiedBoatIdentity>`.
//! - Never trusts any HTTP header (`X-Tenant-Id`, `X-Vm-Id`, etc.) for Boat identity.
//! - Auto-rotates the 7-day server certificate before expiry (`RotatingServerCertResolver`).
//! - Enforces a 10s TLS handshake timeout and bounded connection semaphore.

use crate::ca::{verify_client_cert_der, BoatCa, VerifiedBoatIdentity};
use axum::body::Body;
use axum::extract::Request;
use axum::Router;
use bp_ent_core::{Error, Result, TenantId};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpBuilder;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use uuid::Uuid;

pub const DEFAULT_MAX_MTLS_CONNECTIONS: usize = 1024;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_CERT_ROTATE_INTERVAL: Duration = Duration::from_secs(5 * 24 * 60 * 60);

/// Lifecycle phase of a Cloud Workspace connection inside [`ReadinessGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessPhase {
    Asleep,
    Hydrating,
    Ready,
    OutagePaused,
    SaveDrain,
    ResumeFallback,
}

/// Server-confirmed readiness snapshot exposed to the API/Portal.
/// Intentionally omits the internal `attempt_nonce` so secrets/nonces stay
/// strictly inside the mTLS readiness gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessSnapshot {
    pub workspace_generation: i64,
    pub phase: ReadinessPhase,
    pub connected: bool,
    /// `true` ONLY when `phase == Ready` AND the current mTLS connection holds
    /// a verified readiness receipt for `workspace_generation`.
    pub billing_active: bool,
    pub expected_manifest_rev: i64,
    pub confirmed_manifest_rev: i64,
    pub cursor_ready_secs: i64,
    pub tool_name: Option<String>,
}

/// Request Extension injected on each verified mTLS connection carrying the
/// server-minted `attempt_nonce` for the current connect/reconnect attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionAttemptNonce {
    pub attempt_nonce: Uuid,
}

/// Receipt presented by a guest over the authenticated mTLS tunnel after
/// S3 manifest hydration and tool IPC initialization succeed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadinessReceiptSubmission {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub generation: i64,
    pub attempt_nonce: Uuid,
    pub hydrated_manifest_rev: i64,
    pub tool_name: String,
    pub tool_ready_ok: bool,
    pub cert_serial: String,
}

/// Rejection reasons for readiness receipts (billing stays paused at 0 credits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadinessRejectReason {
    NoActiveSession,
    StaleOrInvalidatedNonce,
    GenerationMismatch { expected: i64, got: i64 },
    CertSerialMismatch,
    ManifestNotHydrated { expected: i64, got: i64 },
    ToolNotReady,
}

impl fmt::Display for ReadinessRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveSession => write!(f, "no active mTLS session for workspace"),
            Self::StaleOrInvalidatedNonce => write!(f, "stale or invalidated attempt_nonce"),
            Self::GenerationMismatch { expected, got } => {
                write!(f, "workspace generation mismatch (expected {expected}, got {got})")
            }
            Self::CertSerialMismatch => write!(f, "certificate serial mismatch"),
            Self::ManifestNotHydrated { expected, got } => write!(
                f,
                "S3 manifest not yet hydrated (expected rev {expected}, got {got})"
            ),
            Self::ToolNotReady => write!(f, "workspace tool failed readiness check"),
        }
    }
}

#[derive(Clone, Debug)]
struct WorkspaceGateState {
    generation: i64,
    expected_manifest_rev: i64,
    confirmed_manifest_rev: i64,
    phase: ReadinessPhase,
    active_attempt_nonce: Option<Uuid>,
    active_cert_serial: Option<String>,
    invalidated_nonces: HashSet<Uuid>,
    receipt_accepted: bool,
    tool_name: Option<String>,
    cursor_ready_secs: i64,
    outage_started_at: Option<OffsetDateTime>,
    outage_wall_secs_total: i64,
}

impl Default for WorkspaceGateState {
    fn default() -> Self {
        Self {
            generation: 1,
            expected_manifest_rev: 0,
            confirmed_manifest_rev: 0,
            phase: ReadinessPhase::Asleep,
            active_attempt_nonce: None,
            active_cert_serial: None,
            invalidated_nonces: HashSet::new(),
            receipt_accepted: false,
            tool_name: None,
            cursor_ready_secs: 0,
            outage_started_at: None,
            outage_wall_secs_total: 0,
        }
    }
}

/// Generation-scoped readiness gate enforcing:
/// 1. Fresh `attempt_nonce` minted on every launch or mTLS reconnect.
/// 2. Immediate `attempt_nonce` invalidation and paid-cursor pause on disconnect.
/// 3. Paid ready-second cursor advances strictly after accepting a matching
///    `(generation, attempt_nonce, expected_manifest_rev, tool_ready_ok, cert_serial)` receipt.
#[derive(Clone, Default)]
pub struct ReadinessGate {
    inner: Arc<Mutex<HashMap<(TenantId, Uuid), WorkspaceGateState>>>,
}

impl ReadinessGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize or advance a workspace generation before launch/wake.
    pub fn begin_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        expected_manifest_rev: i64,
    ) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.entry((tenant_id, vm_id)).or_default();
        if let Some(old) = st.active_attempt_nonce.take() {
            st.invalidated_nonces.insert(old);
        }
        st.generation = generation.max(1);
        st.expected_manifest_rev = expected_manifest_rev.max(0);
        st.phase = ReadinessPhase::Hydrating;
        st.receipt_accepted = false;
        st.tool_name = None;
        st.cursor_ready_secs = 0;
        st.outage_started_at = None;
    }

    /// Called when an authenticated mTLS peer connects or reconnects.
    /// Mints a fresh `attempt_nonce`, invalidates any prior nonce, and keeps
    /// billing paused (`receipt_accepted = false`) until a valid receipt arrives.
    pub fn on_connect(&self, tenant_id: TenantId, vm_id: Uuid, cert_serial: &str) -> Uuid {
        self.connect(tenant_id, vm_id, cert_serial, true)
    }

    // A TLS handshake alone cannot supersede an authenticated tunnel. In
    // particular, a receipt may arrive over a different HTTP connection.
    fn connect(&self, tenant_id: TenantId, vm_id: Uuid, cert_serial: &str, replace: bool) -> Uuid {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.entry((tenant_id, vm_id)).or_default();
        if !replace && st.active_attempt_nonce.is_some() {
            // This connection gets its own transport nonce. Its disconnect
            // guard cannot invalidate the active tunnel's readiness.
            return Uuid::new_v4();
        }
        if let Some(prev) = st.active_attempt_nonce.take() {
            st.invalidated_nonces.insert(prev);
        }
        if let Some(outage_start) = st.outage_started_at.take() {
            let wall = (OffsetDateTime::now_utc() - outage_start)
                .whole_seconds()
                .max(0);
            st.outage_wall_secs_total += wall;
        }
        let nonce = Uuid::new_v4();
        st.active_attempt_nonce = Some(nonce);
        st.active_cert_serial = Some(cert_serial.to_string());
        st.receipt_accepted = false;
        if st.phase != ReadinessPhase::ResumeFallback {
            st.phase = ReadinessPhase::Hydrating;
        }
        nonce
    }

    /// Called when an mTLS connection closes. Immediately invalidates `attempt_nonce`
    /// and pauses paid cursor advancement without charging outage wall time.
    pub fn on_disconnect(&self, tenant_id: TenantId, vm_id: Uuid, attempt_nonce: Uuid) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = map.get_mut(&(tenant_id, vm_id)) else {
            return;
        };
        if st.active_attempt_nonce == Some(attempt_nonce) {
            st.invalidated_nonces.insert(attempt_nonce);
            st.active_attempt_nonce = None;
            st.active_cert_serial = None;
            st.receipt_accepted = false;
            if st.phase == ReadinessPhase::Ready || st.phase == ReadinessPhase::Hydrating {
                st.phase = ReadinessPhase::OutagePaused;
                st.outage_started_at = Some(OffsetDateTime::now_utc());
            }
        }
    }

    /// Trigger a free hibernate-resume failure fallback: invalidates the stuck
    /// attempt, bumps `generation`, pins `expected_manifest_rev` to the last
    /// confirmed S3 manifest, and keeps paid cursor paused until a fresh valid
    /// receipt for the new generation is accepted.
    pub fn trigger_hibernate_resume_fallback(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        confirmed_manifest_rev: i64,
    ) -> i64 {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.entry((tenant_id, vm_id)).or_default();
        if let Some(old) = st.active_attempt_nonce.take() {
            st.invalidated_nonces.insert(old);
        }
        st.active_cert_serial = None;
        st.generation += 1;
        st.expected_manifest_rev = confirmed_manifest_rev.max(0);
        st.confirmed_manifest_rev = confirmed_manifest_rev.max(0);
        st.receipt_accepted = false;
        st.tool_name = None;
        st.phase = ReadinessPhase::ResumeFallback;
        st.generation
    }

    /// Enter free 60s save-and-drain window (stops paid cursor immediately).
    pub fn begin_save_and_drain(&self, tenant_id: TenantId, vm_id: Uuid) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get_mut(&(tenant_id, vm_id)) {
            st.receipt_accepted = false;
            st.phase = ReadinessPhase::SaveDrain;
        }
    }

    /// Mark a workspace cleanly asleep after save-and-drain checkpoint + stop
    /// succeed so subsequent status reads show `Asleep` (and final receipt)
    /// rather than staying in `SaveDrain`.
    pub fn mark_asleep(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        confirmed_manifest_rev: Option<i64>,
    ) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get_mut(&(tenant_id, vm_id)) {
            if let Some(prev) = st.active_attempt_nonce.take() {
                st.invalidated_nonces.insert(prev);
            }
            st.active_cert_serial = None;
            st.receipt_accepted = false;
            st.phase = ReadinessPhase::Asleep;
            if let Some(rev) = confirmed_manifest_rev {
                st.confirmed_manifest_rev = st.confirmed_manifest_rev.max(rev);
                st.expected_manifest_rev = st.expected_manifest_rev.max(rev);
            }
        }
    }

    /// Verify and accept a guest readiness receipt. Returns `Ok(ReadinessSnapshot)`
    /// iff `(generation, attempt_nonce, expected_manifest_rev, tool_ready_ok, cert_serial)`
    /// all match the live session. Otherwise rejects and keeps billing paused.
    pub fn accept_receipt(
        &self,
        receipt: &ReadinessReceiptSubmission,
    ) -> std::result::Result<ReadinessSnapshot, ReadinessRejectReason> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = map.get_mut(&(receipt.tenant_id, receipt.vm_id)) else {
            return Err(ReadinessRejectReason::NoActiveSession);
        };
        Self::validate(st, receipt)?;
        st.receipt_accepted = true;
        st.confirmed_manifest_rev = receipt.hydrated_manifest_rev;
        st.tool_name = Some(receipt.tool_name.clone());
        st.phase = ReadinessPhase::Ready;
        Ok(Self::build_snapshot(st))
    }

    pub(crate) fn validate_receipt(
        &self,
        receipt: &ReadinessReceiptSubmission,
    ) -> std::result::Result<(), ReadinessRejectReason> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.get(&(receipt.tenant_id, receipt.vm_id))
            .ok_or(ReadinessRejectReason::NoActiveSession)?;
        Self::validate(st, receipt)
    }

    fn validate(
        st: &WorkspaceGateState,
        receipt: &ReadinessReceiptSubmission,
    ) -> std::result::Result<(), ReadinessRejectReason> {
        let Some(active_nonce) = st.active_attempt_nonce else {
            return Err(ReadinessRejectReason::NoActiveSession);
        };
        if st.invalidated_nonces.contains(&receipt.attempt_nonce)
            || receipt.attempt_nonce != active_nonce
        {
            return Err(ReadinessRejectReason::StaleOrInvalidatedNonce);
        }
        if receipt.generation != st.generation {
            return Err(ReadinessRejectReason::GenerationMismatch {
                expected: st.generation,
                got: receipt.generation,
            });
        }
        if st.active_cert_serial.as_deref() != Some(receipt.cert_serial.as_str()) {
            return Err(ReadinessRejectReason::CertSerialMismatch);
        }
        if receipt.hydrated_manifest_rev != st.expected_manifest_rev {
            return Err(ReadinessRejectReason::ManifestNotHydrated {
                expected: st.expected_manifest_rev,
                got: receipt.hydrated_manifest_rev,
            });
        }
        if !receipt.tool_ready_ok || receipt.tool_name.trim().is_empty() {
            return Err(ReadinessRejectReason::ToolNotReady);
        }

        Ok(())
    }

    /// Advance the paid ready-second cursor by `delta_secs` ONLY if the workspace
    /// currently holds an accepted readiness receipt on an active mTLS session.
    /// Returns the new cursor position, or an error if billing is gated/paused.
    pub fn advance_ready_cursor(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        delta_secs: i64,
    ) -> Result<i64> {
        if delta_secs <= 0 {
            return Err(Error::invalid("ready cursor delta must be positive"));
        }
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(st) = map.get_mut(&(tenant_id, vm_id)) else {
            return Err(Error::conflict("workspace is not ready for paid metering"));
        };
        if !st.receipt_accepted || st.active_attempt_nonce.is_none() || st.phase != ReadinessPhase::Ready {
            return Err(Error::conflict(
                "paid cursor is paused until a valid generation-scoped readiness receipt is accepted",
            ));
        }
        st.cursor_ready_secs += delta_secs;
        Ok(st.cursor_ready_secs)
    }

    /// Synchronize a DB-minted `attempt_nonce` into the live readiness gate so
    /// in-memory validation and `WorkspaceCreditLedger` use the exact same nonce.
    pub fn register_minted_attempt_nonce(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        expected_manifest_rev: i64,
        cert_serial: &str,
        attempt_nonce: Uuid,
    ) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.entry((tenant_id, vm_id)).or_default();
        if let Some(prev) = st.active_attempt_nonce.take() {
            st.invalidated_nonces.insert(prev);
        }
        st.generation = generation.max(1);
        st.expected_manifest_rev = expected_manifest_rev.max(0);
        st.active_attempt_nonce = Some(attempt_nonce);
        st.active_cert_serial = Some(cert_serial.to_string());
        st.receipt_accepted = false;
        if st.phase != ReadinessPhase::ResumeFallback {
            st.phase = ReadinessPhase::Hydrating;
        }
    }

    /// Invalidate the active session on disconnect regardless of which nonce was
    /// active, pausing paid metering immediately. Returns `(generation, cursor_ready_secs)`.
    pub fn invalidate_session(&self, tenant_id: TenantId, vm_id: Uuid) -> Option<(i64, i64)> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.get_mut(&(tenant_id, vm_id))?;
        if let Some(prev) = st.active_attempt_nonce.take() {
            st.invalidated_nonces.insert(prev);
        }
        st.active_cert_serial = None;
        st.receipt_accepted = false;
        if st.phase == ReadinessPhase::Ready || st.phase == ReadinessPhase::Hydrating {
            st.phase = ReadinessPhase::OutagePaused;
            st.outage_started_at = Some(OffsetDateTime::now_utc());
        }
        Some((st.generation, st.cursor_ready_secs))
    }

    /// Return all workspaces currently in `Ready` phase with `billing_active == true`
    /// so the periodic metering runtime can advance their ready-second cursors.
    pub fn active_ready_workspaces(&self) -> Vec<(TenantId, Uuid, ReadinessSnapshot)> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter_map(|(&(tenant_id, vm_id), st)| {
                let snap = Self::build_snapshot(st);
                snap.billing_active.then_some((tenant_id, vm_id, snap))
            })
            .collect()
    }

    /// Return the server-confirmed readiness snapshot (never exposes `attempt_nonce`).
    pub fn snapshot(&self, tenant_id: TenantId, vm_id: Uuid) -> ReadinessSnapshot {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(tenant_id, vm_id))
            .map(Self::build_snapshot)
            .unwrap_or(ReadinessSnapshot {
                workspace_generation: 1,
                phase: ReadinessPhase::Asleep,
                connected: false,
                billing_active: false,
                expected_manifest_rev: 0,
                confirmed_manifest_rev: 0,
                cursor_ready_secs: 0,
                tool_name: None,
            })
    }

    fn build_snapshot(st: &WorkspaceGateState) -> ReadinessSnapshot {
        let connected = st.active_attempt_nonce.is_some();
        let billing_active =
            connected && st.receipt_accepted && st.phase == ReadinessPhase::Ready;
        ReadinessSnapshot {
            workspace_generation: st.generation,
            phase: st.phase,
            connected,
            billing_active,
            expected_manifest_rev: st.expected_manifest_rev,
            confirmed_manifest_rev: st.confirmed_manifest_rev,
            cursor_ready_secs: st.cursor_ready_secs,
            tool_name: st.tool_name.clone(),
        }
    }
}

/// RAII guard that invalidates `attempt_nonce` and pauses paid billing the
/// moment an mTLS connection drops.
struct DisconnectGuard {
    gate: ReadinessGate,
    tenant_id: TenantId,
    vm_id: Uuid,
    attempt_nonce: Uuid,
}

impl Drop for DisconnectGuard {
    fn drop(&mut self) {
        self.gate
            .on_disconnect(self.tenant_id, self.vm_id, self.attempt_nonce);
    }
}

struct CachedServerCert {
    certified_key: Arc<CertifiedKey>,
    rotate_after: Instant,
}

/// Automatically reissues the 7-day server certificate from `BoatCa` every 5 days.
struct RotatingServerCertResolver {
    ca: BoatCa,
    dns_names: Vec<String>,
    cached: RwLock<CachedServerCert>,
}

impl fmt::Debug for RotatingServerCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatingServerCertResolver")
            .field("dns_names", &self.dns_names)
            .finish_non_exhaustive()
    }
}

impl RotatingServerCertResolver {
    fn new(ca: BoatCa, dns_names: Vec<String>) -> bp_ent_core::Result<Self> {
        let initial = Self::mint(&ca, &dns_names)?;
        Ok(Self {
            ca,
            dns_names,
            cached: RwLock::new(initial),
        })
    }

    fn mint(ca: &BoatCa, dns_names: &[String]) -> bp_ent_core::Result<CachedServerCert> {
        let refs: Vec<&str> = dns_names.iter().map(String::as_str).collect();
        let (cert_chain, key_der) = ca.issue_server_cert(&refs)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| bp_ent_core::Error::internal(anyhow::anyhow!("signing key: {e}")))?;
        Ok(CachedServerCert {
            certified_key: Arc::new(CertifiedKey::new(cert_chain, signing_key)),
            rotate_after: Instant::now() + SERVER_CERT_ROTATE_INTERVAL,
        })
    }
}

impl ResolvesServerCert for RotatingServerCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        {
            let guard = self.cached.read().unwrap_or_else(|e| e.into_inner());
            if Instant::now() < guard.rotate_after {
                return Some(guard.certified_key.clone());
            }
        }
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        if Instant::now() >= guard.rotate_after {
            if let Ok(fresh) = Self::mint(&self.ca, &self.dns_names) {
                *guard = fresh;
            }
        }
        Some(guard.certified_key.clone())
    }
}

pub struct MtlsRelayServer {
    acceptor: TlsAcceptor,
    app: Router,
    conn_limit: Arc<Semaphore>,
    readiness_gate: ReadinessGate,
}

impl MtlsRelayServer {
    pub fn new(ca: &BoatCa, dns_names: &[&str], app: Router) -> bp_ent_core::Result<Self> {
        Self::with_readiness_gate(ca, dns_names, app, ReadinessGate::new())
    }

    pub fn with_readiness_gate(
        ca: &BoatCa,
        dns_names: &[&str],
        app: Router,
        readiness_gate: ReadinessGate,
    ) -> bp_ent_core::Result<Self> {
        let server_config = build_mtls_server_config(ca, dns_names)?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_config)),
            app,
            conn_limit: Arc::new(Semaphore::new(DEFAULT_MAX_MTLS_CONNECTIONS)),
            readiness_gate,
        })
    }

    pub fn readiness_gate(&self) -> &ReadinessGate {
        &self.readiness_gate
    }

    pub async fn serve(&self, listener: TcpListener) -> anyhow::Result<()> {
        loop {
            let (tcp, peer_addr) = listener.accept().await?;
            let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                tracing::warn!(%peer_addr, "mTLS connection cap reached; dropping socket");
                drop(tcp);
                continue;
            };
            let acceptor = self.acceptor.clone();
            let app = self.app.clone();
            let readiness_gate = self.readiness_gate.clone();

            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) =
                    handle_connection(acceptor, app, readiness_gate, tcp, peer_addr).await
                {
                    tracing::debug!(%peer_addr, error = %err, "mTLS cloud VM connection closed");
                }
            });
        }
    }
}

pub fn build_mtls_server_config(
    ca: &BoatCa,
    dns_names: &[&str],
) -> bp_ent_core::Result<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.ca_cert_der())
        .map_err(|e| bp_ent_core::Error::internal(anyhow::anyhow!("add Boat CA root: {e}")))?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| bp_ent_core::Error::internal(anyhow::anyhow!("client verifier: {e}")))?;

    let resolver = Arc::new(RotatingServerCertResolver::new(
        ca.clone(),
        dns_names.iter().map(|s| (*s).to_string()).collect(),
    )?);

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| bp_ent_core::Error::internal(anyhow::anyhow!("tls 1.3 versions: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

async fn handle_connection(
    acceptor: TlsAcceptor,
    app: Router,
    readiness_gate: ReadinessGate,
    tcp: tokio::net::TcpStream,
    peer_addr: SocketAddr,
) -> anyhow::Result<()> {
    let _ = tcp.set_nodelay(true);
    let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| anyhow::anyhow!("mTLS handshake timeout from {peer_addr}"))??;

    let leaf_der = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| anyhow::anyhow!("missing mTLS peer leaf certificate from {peer_addr}"))?
        .as_ref()
        .to_vec();

    let identity: VerifiedBoatIdentity =
        verify_client_cert_der(&leaf_der, OffsetDateTime::now_utc())
            .map_err(|_| anyhow::anyhow!("peer certificate rejected by SPIFFE/TTL policy"))?;

    // Mint a fresh per-connection attempt_nonce and automatically invalidate it
    // on disconnect so replayed receipts can never advance the paid cursor.
    let attempt_nonce = readiness_gate.connect(
        identity.tenant_id,
        identity.vm_id,
        &identity.serial_hex,
        false,
    );
    let _disconnect_guard = DisconnectGuard {
        gate: readiness_gate,
        tenant_id: identity.tenant_id,
        vm_id: identity.vm_id,
        attempt_nonce,
    };

    let io = TokioIo::new(tls_stream);
    let svc = service_fn(move |req: hyper::Request<Incoming>| {
        let app = app.clone();
        let identity = identity.clone();
        async move {
            let (mut parts, body) = req.into_parts();
            // Always overwrite any extension and ignore any untrusted headers.
            parts.extensions.insert(identity);
            parts
                .extensions
                .insert(ConnectionAttemptNonce { attempt_nonce });
            let axum_req = Request::from_parts(parts, Body::new(body));
            let resp = app.oneshot(axum_req).await?;
            Ok::<_, std::convert::Infallible>(resp)
        }
    });

    HttpBuilder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("hyper mTLS serve error: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Extension, Json};
    use rustls::ClientConfig;
    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;
    use uuid::Uuid;

    #[tokio::test]
    async fn mtls_server_enforces_tls13_extracts_cert_identity_and_ignores_forged_headers() {
        let ca = BoatCa::generate_ephemeral("Test Boat CA").unwrap();
        let tenant = bp_ent_core::TenantId::new();
        let vm_id = Uuid::new_v4();
        let issued = ca
            .issue_device_cert(tenant, vm_id, Duration::from_secs(3600))
            .unwrap();

        let app = Router::new().route(
            "/whoami",
            get(|Extension(id): Extension<VerifiedBoatIdentity>| async move {
                Json(serde_json::json!({
                    "tenant_id": id.tenant_id,
                    "vm_id": id.vm_id,
                }))
            }),
        );

        let server = Arc::new(MtlsRelayServer::new(&ca, &["localhost"], app).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn({
            let server = server.clone();
            async move {
                let _ = server.serve(listener).await;
            }
        });

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).unwrap();

        let client_certs: Vec<_> = rustls_pemfile::certs(&mut issued.cert_pem.as_bytes())
            .map(|r| r.unwrap())
            .collect();
        let client_key =
            rustls_pemfile::private_key(&mut issued.key_pem.expose().as_bytes())
                .unwrap()
                .unwrap();

        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap();

        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        let forged_tenant = Uuid::new_v4();
        let req = format!(
            "GET /whoami HTTP/1.1\r\nHost: localhost\r\nX-Tenant-Id: {forged_tenant}\r\nX-Vm-Id: {forged_tenant}\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).await.unwrap();

        assert!(resp.contains("200 OK"), "resp was: {resp}");
        assert!(resp.contains(&tenant.to_string()));
        assert!(resp.contains(&vm_id.to_string()));
        assert!(!resp.contains(&forged_tenant.to_string()));

        // A client without a client cert must fail handshake.
        let tcp_noauth = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut roots2 = RootCertStore::empty();
        roots2.add(ca.ca_cert_der()).unwrap();
        let unauth_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots2)
        .with_no_client_auth();
        let unauth_conn = TlsConnector::from(Arc::new(unauth_cfg));
        let mut tls_noauth = unauth_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp_noauth)
            .await
            .unwrap();
        let _ = tls_noauth
            .write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let res = tls_noauth.read_to_end(&mut buf).await;
        assert!(res.is_err() || buf.is_empty(), "unauthenticated mTLS should fail");

        server_task.abort();
    }

    #[test]
    fn readiness_gate_enforces_all_four_mandatory_billing_fixtures() {
        let gate = ReadinessGate::new();
        let t = TenantId::new();
        let vm = Uuid::new_v4();
        let cert_serial = "01aabbccdd";

        // Generation 1 expects S3 manifest_rev = 41.
        gate.begin_generation(t, vm, 1, 41);
        let nonce1 = gate.on_connect(t, vm, cert_serial);

        // Bare mTLS connect MUST NOT allow paid cursor advancement.
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());
        assert!(!gate.snapshot(t, vm).billing_active);

        // Fixture B: healthy mTLS relay with blocked S3 hydration (rev 40 != 41).
        let err_b = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 1,
                attempt_nonce: nonce1,
                hydrated_manifest_rev: 40,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: cert_serial.into(),
            })
            .unwrap_err();
        assert_eq!(
            err_b,
            ReadinessRejectReason::ManifestNotHydrated {
                expected: 41,
                got: 40
            }
        );
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        // Fixture C: tool-open failure after hydration (`tool_ready_ok = false`).
        let err_c = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 1,
                attempt_nonce: nonce1,
                hydrated_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: false,
                cert_serial: cert_serial.into(),
            })
            .unwrap_err();
        assert_eq!(err_c, ReadinessRejectReason::ToolNotReady);
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        // Valid receipt unlocks paid cursor.
        let snap = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 1,
                attempt_nonce: nonce1,
                hydrated_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: cert_serial.into(),
            })
            .unwrap();
        assert!(snap.billing_active);
        assert_eq!(gate.advance_ready_cursor(t, vm, 480).unwrap(), 480);

        // Fixture A: disconnect invalidates nonce1 and pauses billing; replaying
        // nonce1 after reconnect is rejected and cursor stays paused at 480s.
        gate.on_disconnect(t, vm, nonce1);
        assert!(!gate.snapshot(t, vm).billing_active);
        assert_eq!(gate.snapshot(t, vm).phase, ReadinessPhase::OutagePaused);
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        let nonce2 = gate.on_connect(t, vm, cert_serial);
        assert_ne!(nonce1, nonce2);
        let err_a = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 1,
                attempt_nonce: nonce1,
                hydrated_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: cert_serial.into(),
            })
            .unwrap_err();
        assert_eq!(err_a, ReadinessRejectReason::StaleOrInvalidatedNonce);
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        // Fresh receipt with nonce2 resumes cursor from 480s.
        gate.accept_receipt(&ReadinessReceiptSubmission {
            tenant_id: t,
            vm_id: vm,
            generation: 1,
            attempt_nonce: nonce2,
            hydrated_manifest_rev: 41,
            tool_name: "kicad".into(),
            tool_ready_ok: true,
            cert_serial: cert_serial.into(),
        })
        .unwrap();
        assert_eq!(gate.advance_ready_cursor(t, vm, 240).unwrap(), 720);

        // Fixture D: hibernate resume failure followed by durable S3 restore.
        let gen2 = gate.trigger_hibernate_resume_fallback(t, vm, 41);
        assert_eq!(gen2, 2);
        assert_eq!(gate.snapshot(t, vm).phase, ReadinessPhase::ResumeFallback);
        assert!(!gate.snapshot(t, vm).billing_active);
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        // Fresh launch connects with nonce3; old generation 1 receipt is rejected.
        let nonce3 = gate.on_connect(t, vm, cert_serial);
        let err_d = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 1,
                attempt_nonce: nonce3,
                hydrated_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: cert_serial.into(),
            })
            .unwrap_err();
        assert_eq!(
            err_d,
            ReadinessRejectReason::GenerationMismatch {
                expected: 2,
                got: 1
            }
        );
        assert!(gate.advance_ready_cursor(t, vm, 60).is_err());

        // Valid generation 2 receipt after durable S3 restore resumes billing.
        let snap2 = gate
            .accept_receipt(&ReadinessReceiptSubmission {
                tenant_id: t,
                vm_id: vm,
                generation: 2,
                attempt_nonce: nonce3,
                hydrated_manifest_rev: 41,
                tool_name: "kicad".into(),
                tool_ready_ok: true,
                cert_serial: cert_serial.into(),
            })
            .unwrap();
        assert!(snap2.billing_active);
        assert_eq!(snap2.workspace_generation, 2);
    }

    #[tokio::test]
    async fn mtls_server_mints_nonce_on_connect_and_invalidates_on_disconnect() {
        let ca = BoatCa::generate_ephemeral("Test Cloud Hub CA").unwrap();
        let tenant = TenantId::new();
        let vm_id = Uuid::new_v4();
        let issued = ca
            .issue_device_cert(tenant, vm_id, Duration::from_secs(3600))
            .unwrap();

        let gate = ReadinessGate::new();
        gate.begin_generation(tenant, vm_id, 1, 7);

        let app = Router::new().route(
            "/nonce",
            get(|Extension(n): Extension<ConnectionAttemptNonce>| async move {
                Json(serde_json::json!({ "attemptNonce": n.attempt_nonce }))
            }),
        );

        let server = Arc::new(
            MtlsRelayServer::with_readiness_gate(&ca, &["localhost"], app, gate.clone()).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move {
                let _ = server.serve(listener).await;
            }
        });

        let make_connector = || {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = RootCertStore::empty();
            roots.add(ca.ca_cert_der()).unwrap();
            let client_certs: Vec<_> = rustls_pemfile::certs(&mut issued.cert_pem.as_bytes())
                .map(|r| r.unwrap())
                .collect();
            let client_key =
                rustls_pemfile::private_key(&mut issued.key_pem.expose().as_bytes())
                    .unwrap()
                    .unwrap();
            let client_cfg = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(client_certs, client_key)
                .unwrap();
            TlsConnector::from(Arc::new(client_cfg))
        };

        let fetch_nonce = |connector: TlsConnector| async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"GET /nonce HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            tls.read_to_string(&mut resp).await.unwrap();
            let body = resp.split("\r\n\r\n").nth(1).unwrap();
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            Uuid::parse_str(v["attemptNonce"].as_str().unwrap()).unwrap()
        };

        let nonce1 = fetch_nonce(make_connector()).await;
        // Wait briefly for server connection task to drop DisconnectGuard.
        for _ in 0..20 {
            if !gate.snapshot(tenant, vm_id).connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!gate.snapshot(tenant, vm_id).connected);
        assert_eq!(gate.snapshot(tenant, vm_id).phase, ReadinessPhase::OutagePaused);

        let nonce2 = fetch_nonce(make_connector()).await;
        assert_ne!(nonce1, nonce2);

        server_task.abort();
    }
}
