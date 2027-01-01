//! Axum HTTP & WebSocket routes for Boat VM management and the Zero-Tailscale
//! mTLS/WSS relay.

use crate::guard::{ensure_may_start, AllowAll, ComputeGate, GuardConfig};
use crate::ca::{BoatCa, VerifiedBoatIdentity, MAX_DEVICE_CERT_TTL_SECS};
use crate::lifecycle::{
    record_usage_in_tx, NoopUsageMeterSink, UsageMeterSink, UsageRecord,
    VmProvisioner, VmState,
};
use crate::protocol::{RelayChannel, RelayFrame, MAX_WS_MESSAGE_BYTES};
use crate::registry::{ClientProbe, TunnelPacket, TunnelRegistry};
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use bp_ent_core::crypto::{ct_eq, random_token, sha256};
use bp_ent_core::{audit, AppCtx, AuthKind, Error, Permission, Principal, Result, TenantId};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

const RECHECK_INTERVAL: Duration = Duration::from_secs(60);
const ACTIVITY_TOUCH_THROTTLE: Duration = Duration::from_secs(60);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a VM's attached desktop session has to answer a ping when another connect arrives
/// for the same VM. A session that answers keeps its slot; one that does not is a dead socket
/// (the desktop changed network, slept, or lost power) and gives way at once instead of after
/// `WS_IDLE_TIMEOUT`.
const CLIENT_PROBE_WAIT: Duration = Duration::from_secs(3);
const MAX_FRAMES_PER_MIN: u32 = 12_000;
const MAX_BYTES_PER_MIN: u64 = 64 * 1024 * 1024;
const ENROLL_TOKEN_TTL_SECS: i64 = 15 * 60;
const KIND_DESKTOP: &str = "desktop";
/// How many desktop hubs one person may have linked at a time.
const MAX_DESKTOP_MACHINES_PER_USER: i64 = 5;
const MAX_CSR_PEM_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct RelayConfig {
    pub idle_timeout: Duration,
    pub wake_timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(900),
            wake_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Clone)]
pub struct RelayState {
    pub ctx: AppCtx,
    pub ca: Arc<BoatCa>,
    pub registry: TunnelRegistry,
    pub provisioner: Arc<dyn VmProvisioner>,
    pub meter_sink: Arc<dyn UsageMeterSink>,
    pub config: RelayConfig,
    /// Billing entitlement for compute (AllowAll without billing).
    pub gate: Arc<dyn ComputeGate>,
    pub guard: GuardConfig,
    /// Desktop auto-link (`BP_ENT_DESKTOP_AUTOLINK=1`). Off: the link and
    /// unlink routes answer 404, desktop machines are not listed and their
    /// tunnels are refused, and no response carries a `kind` field.
    pub desktop_autolink: bool,
    /// The public `wss://…/v1/relay/boat/connect` URL a linked desktop hub
    /// dials (`BP_RELAY_MTLS_PUBLIC_URL`, else `BP_VM_RELAY_MTLS_URL`).
    pub desktop_relay_url: Option<String>,
    /// Shared generation-scoped readiness gate for mTLS Cloud Workspaces.
    pub readiness_gate: crate::mtls_server::ReadinessGate,
}

impl RelayState {
    /// Load `BoatCa` strictly from environment (`BP_BOAT_CA_CERT_FILE`/`KEY_FILE`,
    /// or `BP_BOAT_CA_CERT_PEM`/`KEY_PEM`, or `BP_BOAT_CA_EPHEMERAL=1` for dev).
    pub fn from_ctx(ctx: AppCtx) -> anyhow::Result<Self> {
        let ca = Arc::new(BoatCa::from_env()?);
        Ok(Self::with_ca(ctx, ca))
    }

    pub fn with_ca(ctx: AppCtx, ca: Arc<BoatCa>) -> Self {
        Self {
            ctx,
            ca,
            registry: TunnelRegistry::new(),
            // Refuses until the server (or a test) says what backs its VMs.
            provisioner: Arc::new(crate::lifecycle::UnavailableProvisioner::cloud_workspace()),
            meter_sink: Arc::new(NoopUsageMeterSink),
            config: RelayConfig::default(),
            gate: Arc::new(AllowAll),
            guard: GuardConfig::default(),
            desktop_autolink: bp_ent_core::config::env_flag("BP_ENT_DESKTOP_AUTOLINK"),
            desktop_relay_url: ["BP_RELAY_MTLS_PUBLIC_URL", "BP_VM_RELAY_MTLS_URL", "BP_BOAT_RELAY_MTLS_URL"]
                .iter()
                .find_map(|k| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())),
            readiness_gate: crate::mtls_server::ReadinessGate::new(),
        }
    }
}

/// Migrations owned by `bp-ent-relay` (`0200-0299`).
pub fn migrator() -> sqlx::migrate::Migrator {
    sqlx::migrate!("./migrations")
}

/// Mountable router for `bp-ent-api` (`ctx` state applied internally).
pub fn router(ctx: AppCtx) -> Router {
    let state = RelayState::from_ctx(ctx)
        .expect("Boat CA configuration missing (set BP_BOAT_CA_CERT_FILE/KEY_FILE or BP_BOAT_CA_EPHEMERAL=1)");
    router_with_state(state)
}

/// Mountable router with explicit `RelayState` (merges both client and mTLS surfaces; useful for tests).
pub fn router_with_state(state: RelayState) -> Router {
    client_router_with_state(state.clone()).merge(mtls_routes_without_health(state))
}

fn mtls_routes_without_health(state: RelayState) -> Router {
    Router::new()
        .route("/v1/relay/boat/connect", get(boat_ws_connect))
        .route("/v1/relay/boat/renew", post(boat_csr_renew))
        .route("/v1/relay/readiness-attempt", post(workspace_readiness_attempt))
        .route("/v1/relay/readiness-receipt", post(workspace_readiness_receipt))
        .with_state(state)
}

/// Client/API HTTP listener surface (user-authed VM management + desktop WSS + token-gated Boat enrollment).
pub fn client_router_with_state(state: RelayState) -> Router {
    let user_authed = bp_ent_core::http::with_auth(
        Router::new()
            .route("/v1/vms", get(list_vms).post(create_vm))
            .route("/v1/vms/usage", get(list_usage))
            .route("/v1/vms/{id}", get(get_vm).patch(update_vm).delete(delete_vm))
            .route("/v1/vms/{id}/wake", post(wake_vm))
            .route("/v1/vms/{id}/start", post(wake_vm))
            .route("/v1/vms/{id}/stop", post(stop_vm))
            .route("/v1/vms/{id}/cert", post(issue_vm_cert))
            .route("/v1/vms/{id}/cert/revoke", post(revoke_vm_certs))
            .route("/v1/vms/{id}/enroll", post(mint_enrollment_token))
            .route("/v1/machines/desktop/link", post(desktop_link))
            .route("/v1/machines/desktop/{id}/unlink", post(desktop_unlink))
            .route("/v1/machines/desktop/allow", post(desktop_allow))
            .route("/v1/relay/desktop/connect/{vm_id}", get(desktop_ws_connect))
            .with_state(state.clone()),
        &state.ctx,
    );

    let hub_state = state.clone();
    let public_enroll = Router::new()
        .route("/v1/relay/boat/enroll", post(boat_csr_enroll))
        .route("/v1/relay/health", get(health))
        .with_state(state);

    Router::new().merge(user_authed).merge(public_enroll).merge(crate::hub_client::router(hub_state))
}

/// Boat mTLS listener surface ONLY (TLS 1.3 + mandatory Boat CA client cert).
pub fn mtls_router_with_state(state: RelayState) -> Router {
    mtls_routes_without_health(state).route("/v1/relay/health", get(health))
}

// ------------------------------------------------------------------- DTOs

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoatVmDto {
    pub id: Uuid,
    pub name: String,
    pub assigned_user_id: Option<Uuid>,
    pub assigned_user_email: String,
    pub region: String,
    pub kicad_version: String,
    pub state: VmState,
    pub tunnel_state: &'static str,
    pub cert_expires_at: String,
    pub idle_minutes: i64,
    pub metered_hours_month: f64,
    /// Kept running with nobody connected (the idle sweep skips it).
    pub always_on: bool,
    /// Waking it launches its machine, which enrolls itself (no token to carry).
    pub managed: bool,
    /// `"cloud"` or `"desktop"`. Present only while desktop auto-link is on,
    /// so the response is unchanged for every deployment that has it off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Compute tier: `"bot_home"`, `"cloud_workspace"`, or `"desktop"`.
    pub vm_tier: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVmRequest {
    pub name: String,
    pub assigned_user_id: Option<Uuid>,
    pub region: Option<String>,
    pub kicad_version: Option<String>,
    pub always_on: Option<bool>,
    /// Compute tier: `"cloud_workspace"` (default) or `"bot_home"`.
    #[serde(default, alias = "tier")]
    pub vm_tier: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateVmRequest {
    pub always_on: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCertRequest {
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCertResponse {
    pub serial_hex: String,
    pub spiffe_uri: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsrRenewRequest {
    pub csr_pem: String,
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsrEnrollRequest {
    pub enrollment_token: String,
    pub csr_pem: String,
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedCertResponse {
    pub serial_hex: String,
    pub spiffe_uri: String,
    pub cert_pem: String,
    pub ca_cert_pem: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentTokenResponse {
    pub enrollment_token: String,
    pub expires_at: String,
}

// ---------------------------------------------------------------- Helpers

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "bp-ent-relay" }))
}

fn fmt_rfc3339(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339).unwrap_or_default()
}

async fn load_vm_dto(
    tx: &mut bp_ent_core::Tx,
    state: &RelayState,
    tenant_id: TenantId,
    vm_id: Uuid,
) -> Result<BoatVmDto> {
    let row = sqlx::query(
        "SELECT v.id, v.name, v.assigned_user_id, COALESCE(u.email, '') AS assigned_email, \
                v.region, v.kicad_version, v.state, v.last_active_at, v.kind, v.vm_tier, v.always_on, \
                (SELECT max(c.expires_at) FROM boat_device_certs c \
                  WHERE c.tenant_id = v.tenant_id AND c.vm_id = v.id AND c.revoked_at IS NULL) AS cert_exp, \
                COALESCE((SELECT sum(r.duration_seconds) FROM boat_vm_usage_records r \
                  WHERE r.tenant_id = v.tenant_id AND r.vm_id = v.id \
                    AND r.created_at >= date_trunc('month', now())), 0)::bigint AS sec_month \
         FROM boat_vms v \
         LEFT JOIN users u ON u.tenant_id = v.tenant_id AND u.id = v.assigned_user_id \
         WHERE v.tenant_id = $1 AND v.id = $2",
    )
    .bind(tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;

    row_to_dto(state, tenant_id, &row).await
}

async fn row_to_dto(
    state: &RelayState,
    tenant_id: TenantId,
    row: &sqlx::postgres::PgRow,
) -> Result<BoatVmDto> {
    let registry = &state.registry;
    let autolink = state.desktop_autolink;
    let launches = state.provisioner.launches_machines();
    let kind: String = row.get("kind");
    // A desktop machine does not exist for callers while auto-link is off.
    if kind == KIND_DESKTOP && !state.desktop_autolink {
        return Err(Error::NotFound);
    }
    let id: Uuid = row.get("id");
    let state_str: String = row.get("state");
    let state = VmState::parse(&state_str)?;
    let connected = registry.is_connected(tenant_id, id).await;
    let tunnel_state = if connected {
        "connected_mtls"
    } else if kind == KIND_DESKTOP {
        // Nothing wakes a desktop hub: it is either linked and up, or away.
        "stopped"
    } else if matches!(state, VmState::Provisioning | VmState::Running) {
        "waking"
    } else {
        "stopped"
    };
    let last_active: OffsetDateTime = row.get("last_active_at");
    let idle_minutes = ((OffsetDateTime::now_utc() - last_active).whole_minutes()).max(0);
    let cert_exp: Option<OffsetDateTime> = row.get("cert_exp");
    let sec_month: i64 = row.get("sec_month");

    Ok(BoatVmDto {
        id,
        name: row.get("name"),
        assigned_user_id: row.get("assigned_user_id"),
        assigned_user_email: row.get("assigned_email"),
        region: row.get("region"),
        kicad_version: row.get("kicad_version"),
        state,
        tunnel_state,
        cert_expires_at: cert_exp.map(fmt_rfc3339).unwrap_or_default(),
        idle_minutes,
        metered_hours_month: (sec_month as f64) / 3600.0,
        always_on: row.get("always_on"),
        managed: kind != KIND_DESKTOP && launches,
        kind: autolink.then_some(kind),
        vm_tier: row.get("vm_tier"),
    })
}

fn check_vm_access(principal: &Principal, assigned_user_id: Option<Uuid>) -> Result<()> {
    if principal.can(Permission::VmManage) {
        return Ok(());
    }
    principal.require(Permission::VmUse)?;
    if assigned_user_id == Some(principal.user_id.0) {
        Ok(())
    } else {
        Err(Error::NotFound)
    }
}

/// Strict tunnel-connection authorization:
/// - `DeviceToken` credentials may never open a desktop relay tunnel (`403`).
/// - An assigned VM may ONLY be connected to by its `assigned_user_id` (not even
///   another `OrgAdmin` in the same tenant, preventing cross-user desktop hijack).
/// - An unassigned VM (`assigned_user_id IS NULL`) requires `Permission::VmManage`.
pub fn check_vm_connect_access(principal: &Principal, assigned_user_id: Option<Uuid>) -> Result<()> {
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    match assigned_user_id {
        Some(owner) => {
            principal.require(Permission::VmUse)?;
            if owner == principal.user_id.0 {
                Ok(())
            } else {
                Err(Error::NotFound)
            }
        }
        None => principal.require(Permission::VmManage),
    }
}

struct FrameRateLimiter {
    window_start: Instant,
    count: u32,
    bytes: u64,
    max_per_min: u32,
    max_bytes_per_min: u64,
}

impl FrameRateLimiter {
    fn new(max_per_min: u32, max_bytes_per_min: u64) -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
            bytes: 0,
            max_per_min,
            max_bytes_per_min,
        }
    }

    fn allow(&mut self, frame_bytes: usize) -> bool {
        if self.window_start.elapsed() >= Duration::from_secs(60) {
            self.window_start = Instant::now();
            self.count = 0;
            self.bytes = 0;
        }
        self.count = self.count.saturating_add(1);
        self.bytes = self.bytes.saturating_add(frame_bytes as u64);
        self.count <= self.max_per_min && self.bytes <= self.max_bytes_per_min
    }
}

async fn send_ws_timed(ws_tx: &mut futures::stream::SplitSink<WebSocket, Message>, msg: Message) -> bool {
    matches!(tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(msg)).await, Ok(Ok(())))
}

fn parse_enrollment_token(token: &str) -> Option<TenantId> {
    let mut parts = token.split('_');
    if parts.next()? != "bpe" || parts.next()? != "enroll" {
        return None;
    }
    let tenant_hex = parts.next()?;
    let secret = parts.next()?;
    let rest_ok = secret.len() + parts.map(|p| p.len() + 1).sum::<usize>() >= 32;
    if tenant_hex.len() != 32 || !rest_ok || token.len() > 200 {
        return None;
    }
    Some(TenantId(Uuid::try_parse(tenant_hex).ok()?))
}

/// Background `HealthPing` keepalives prove tunnel liveness (`touch_heartbeat`)
/// without resetting `boat_vms.last_active_at`, so idle VMs still reap cleanly.
///
/// `HubClient` frames do not count either: they are answers to what the control
/// plane itself asked the hub (a phone's request, which its own handler already
/// counts when it arrives, or the reaper asking whether the hub is busy). Counting
/// them would let the reaper's own question keep every hub awake.
fn should_touch_vm_activity(channel: RelayChannel) -> bool {
    !matches!(channel, RelayChannel::HealthPing | RelayChannel::HubClient)
}

pub(crate) async fn touch_vm_activity(ctx: &AppCtx, tenant_id: TenantId, vm_id: Uuid) {
    if let Ok(mut tx) = ctx.db.tenant_tx(tenant_id).await {
        let _ = sqlx::query(
            "UPDATE boat_vms SET last_active_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }
}

// ------------------------------------------------------------ VM Handlers

async fn list_vms(
    State(state): State<RelayState>,
    principal: Principal,
) -> Result<Json<Vec<BoatVmDto>>> {
    let is_mgr = principal.can(Permission::VmManage);
    if !is_mgr {
        principal.require(Permission::VmUse)?;
    }
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let rows = if is_mgr {
        sqlx::query(
            "SELECT v.id, v.name, v.assigned_user_id, COALESCE(u.email, '') AS assigned_email, \
                    v.region, v.kicad_version, v.state, v.last_active_at, v.kind, v.vm_tier, v.always_on, \
                    (SELECT max(c.expires_at) FROM boat_device_certs c \
                      WHERE c.tenant_id = v.tenant_id AND c.vm_id = v.id AND c.revoked_at IS NULL) AS cert_exp, \
                    COALESCE((SELECT sum(r.duration_seconds) FROM boat_vm_usage_records r \
                      WHERE r.tenant_id = v.tenant_id AND r.vm_id = v.id \
                        AND r.created_at >= date_trunc('month', now())), 0)::bigint AS sec_month \
             FROM boat_vms v \
             LEFT JOIN users u ON u.tenant_id = v.tenant_id AND u.id = v.assigned_user_id \
             WHERE v.tenant_id = $1 AND v.state <> 'terminated' \
               AND (v.kind = 'cloud' OR $2) \
             ORDER BY v.created_at DESC",
        )
        .bind(principal.tenant_id.0)
        .bind(state.desktop_autolink)
        .fetch_all(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "SELECT v.id, v.name, v.assigned_user_id, COALESCE(u.email, '') AS assigned_email, \
                    v.region, v.kicad_version, v.state, v.last_active_at, v.kind, v.vm_tier, v.always_on, \
                    (SELECT max(c.expires_at) FROM boat_device_certs c \
                      WHERE c.tenant_id = v.tenant_id AND c.vm_id = v.id AND c.revoked_at IS NULL) AS cert_exp, \
                    COALESCE((SELECT sum(r.duration_seconds) FROM boat_vm_usage_records r \
                      WHERE r.tenant_id = v.tenant_id AND r.vm_id = v.id \
                        AND r.created_at >= date_trunc('month', now())), 0)::bigint AS sec_month \
             FROM boat_vms v \
             LEFT JOIN users u ON u.tenant_id = v.tenant_id AND u.id = v.assigned_user_id \
             WHERE v.tenant_id = $1 AND v.assigned_user_id = $2 AND v.state <> 'terminated' \
               AND (v.kind = 'cloud' OR $3) \
             ORDER BY v.created_at DESC",
        )
        .bind(principal.tenant_id.0)
        .bind(principal.user_id.0)
        .bind(state.desktop_autolink)
        .fetch_all(&mut *tx)
        .await?
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(row_to_dto(&state, principal.tenant_id, row).await?);
    }
    tx.commit().await?;
    Ok(Json(out))
}

async fn create_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Json(req): Json<CreateVmRequest>,
) -> Result<Json<BoatVmDto>> {
    principal.require(Permission::VmManage)?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(Error::invalid("vm name must be 1..=120 chars"));
    }
    // A name is one line of text: it is shown in lists, logs and the audit trail.
    if name.chars().any(char::is_control) {
        return Err(Error::invalid("vm name must not contain line breaks or control characters"));
    }

    let vm_id = Uuid::new_v4();
    // A machine this server launches runs where the server launches them, whatever the caller names.
    let region = state
        .provisioner
        .region()
        .or(req.region)
        .unwrap_or_else(|| "us-east-2".into());
    // Likewise its KiCad is the image's. For a machine someone brings, it is what they say it carries.
    let kicad_version = match state.provisioner.kicad_version() {
        Some(of_image) => of_image,
        None => {
            let v = req.kicad_version.unwrap_or_else(|| crate::ec2_provisioner::DEFAULT_VM_KICAD_VERSION.into());
            if !kicad_version_shaped(&v) {
                return Err(Error::invalid("kicadVersion must look like 10.0.1 or 10.99.0-bp.13.5 (at most 32 characters)"));
            }
            v
        }
    };
    let vm_tier = match req.vm_tier.as_deref().map(str::trim) {
        None | Some("") | Some("cloud_workspace") => "cloud_workspace",
        Some("bot_home") => "bot_home",
        Some(_) => {
            return Err(Error::invalid(
                "vmTier must be 'cloud_workspace' or 'bot_home'",
            ));
        }
    };
    if vm_tier == "bot_home" && req.assigned_user_id.is_none() {
        return Err(Error::invalid("a Bot Home must be assigned to a user"));
    }
    if let Some(why) = state.provisioner.refusal(crate::lifecycle::VmTier::parse(vm_tier)?) {
        return Err(Error::conflict(why));
    }
    let always_on = if vm_tier == "bot_home" {
        true
    } else {
        req.always_on.unwrap_or(false)
    };

    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    // No VMs at all without entitlement and minutes left (anti-abuse gate).
    ensure_may_start(&mut tx, state.gate.as_ref(), &state.guard, principal.tenant_id).await?;
    // One active Bot Home per seat holder.
    if vm_tier == "bot_home" {
        if let Some(uid) = req.assigned_user_id {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(format!("boat_vm_bot_home|{}|{uid}", principal.tenant_id.0))
                .execute(&mut *tx)
                .await?;
            let existing_home: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM boat_vms WHERE tenant_id = $1 AND assigned_user_id = $2 \
                 AND vm_tier = 'bot_home' AND state <> 'terminated' LIMIT 1",
            )
            .bind(principal.tenant_id.0)
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await?;
            if existing_home.is_some() {
                return Err(Error::conflict(
                    "that person already has an active Bot Home",
                ));
            }
        }
    }
    // One name, one Cloud Hub, per person (and among those assigned to nobody):
    // two of a person's machines under one name cannot be told apart in any list.
    // The lock makes two requests at once take turns; it ends with the transaction.
    let whose = req.assigned_user_id.map(|u| u.to_string()).unwrap_or_default();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("boat_vm_name|{}|{whose}|{}", principal.tenant_id.0, name.to_lowercase()))
        .execute(&mut *tx)
        .await?;
    let taken: Option<String> = sqlx::query_scalar(
        "SELECT name FROM boat_vms WHERE tenant_id = $1 AND kind = 'cloud' AND state <> 'terminated' \
         AND assigned_user_id IS NOT DISTINCT FROM $2 AND lower(btrim(name)) = lower($3) LIMIT 1",
    )
    .bind(principal.tenant_id.0)
    .bind(req.assigned_user_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    // (named as the one that is there is spelled, not as this request typed it)
    if let Some(name) = taken.as_deref() {
        return Err(Error::conflict(match req.assigned_user_id {
            Some(u) if u == principal.user_id.0 => format!("you already have a Cloud Hub called {name}"),
            Some(_) => format!("that person already has a Cloud Hub called {name}"),
            None => format!("there is already a Cloud Hub called {name} that is assigned to nobody"),
        }));
    }
    sqlx::query(
        "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, region, kicad_version, state, always_on, vm_tier) \
         VALUES ($1, $2, $3, $4, $5, $6, 'stopped', $7, $8)",
    )
    .bind(vm_id)
    .bind(principal.tenant_id.0)
    .bind(name)
    .bind(req.assigned_user_id)
    .bind(&region)
    .bind(&kicad_version)
    .bind(always_on)
    .bind(vm_tier)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &principal,
        "boat_vm.created",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "region": region, "kicad_version": kicad_version, "always_on": always_on, "vm_tier": vm_tier }),
    )
    .await?;

    let dto = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    tx.commit().await?;
    Ok(Json(dto))
}

async fn get_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<BoatVmDto>> {
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let dto = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    check_vm_access(&principal, dto.assigned_user_id)?;
    tx.commit().await?;
    Ok(Json(dto))
}

/// Turn always-on for a Cloud Hub on or off. It is a spending decision (the
/// VM then runs around the clock), so it takes `VmManage`, like creating one.
///
/// Who a hub is assigned to cannot be changed here or anywhere: it is set once,
/// when the hub is made. If reassignment is ever added, it must, in the same
/// transaction, revoke the hub's live device certificates and unspent
/// enrollment tokens and then cut its tunnel: they were handed to the previous
/// person ([`check_vm_identity_access`]), and whoever holds them can dial in as
/// the hub and is sent the vault secrets of whoever it is assigned to next.
async fn update_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
    Json(req): Json<UpdateVmRequest>,
) -> Result<Json<BoatVmDto>> {
    principal.require(Permission::VmManage)?;
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let row = sqlx::query(
        "SELECT state, kind, vm_tier, always_on FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;
    refuse_desktop(&state, &row, "a desktop hub starts and stops on its own computer")?;
    if VmState::parse(&row.get::<String, _>("state"))? == VmState::Terminated {
        return Err(Error::conflict("this VM has been terminated"));
    }
    if row.get::<String, _>("vm_tier") == "bot_home" && !req.always_on {
        return Err(Error::invalid(
            "a Bot Home is always on and cannot be set to idle-stop",
        ));
    }
    if row.get::<bool, _>("always_on") != req.always_on {
        // Turning it off starts the idle clock now, not at the last connection.
        sqlx::query(
            "UPDATE boat_vms SET always_on = $3, last_active_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(principal.tenant_id.0)
        .bind(vm_id)
        .bind(req.always_on)
        .execute(&mut *tx)
        .await?;
        audit::append(
            &mut tx,
            &principal,
            "boat_vm.always_on_changed",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "always_on": req.always_on }),
        )
        .await?;
    }
    let dto = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    tx.commit().await?;
    Ok(Json(dto))
}

/// Every hub used to record an unsponsored free outage on disconnect. That
/// alone does not enroll a hub in credit billing. Keep both reaper queries in
/// lifecycle.rs in sync, including released reservations and paid history.
pub(crate) async fn is_credit_metered(
    tx: &mut bp_ent_core::Tx,
    tenant_id: TenantId,
    vm_id: Uuid,
) -> Result<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS ( \
           SELECT 1 FROM workspace_generation_reservations \
            WHERE tenant_id = $1 AND vm_id = $2 \
         ) OR EXISTS ( \
           SELECT 1 FROM workspace_meter_intervals \
            WHERE tenant_id = $1 AND vm_id = $2 \
              AND (kind <> 'outage' OR sponsor_user_id IS NOT NULL) \
         )",
    )
    .bind(tenant_id.0)
    .bind(vm_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(Into::into)
}

/// Prevent legacy `/v1/vms/{id}/wake|stop` endpoints from bypassing ready-second
/// metering or spend-cap preflight on any Cloud Workspace enrolled in credit
/// metering (including while asleep after a prior reservation was released).
async fn refuse_if_credit_metered(
    tx: &mut bp_ent_core::Tx,
    tenant_id: TenantId,
    vm_id: Uuid,
) -> Result<()> {
    if is_credit_metered(tx, tenant_id, vm_id).await? {
        return Err(Error::conflict(
            "credit-metered Cloud Workspaces must be managed through Cloud Compute wake and sleep controls",
        ));
    }
    Ok(())
}

async fn wake_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<BoatVmDto>> {
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let row = sqlx::query(
        "SELECT assigned_user_id, state, kind, vm_tier FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;

    let assigned: Option<Uuid> = row.get("assigned_user_id");
    check_vm_access(&principal, assigned)?;
    refuse_desktop(&state, &row, "a desktop hub starts and stops on its own computer")?;
    refuse_if_credit_metered(&mut tx, principal.tenant_id, vm_id).await?;
    let cur = VmState::parse(&row.get::<String, _>("state"))?;
    if cur == VmState::Terminated {
        return Err(Error::conflict("this VM has been terminated"));
    }
    // Also for a row that says `running`: with nothing behind it, "awake" would be untrue.
    let tier = crate::lifecycle::VmTier::parse(&row.get::<String, _>("vm_tier"))?;
    if let Some(why) = state.provisioner.refusal(tier) {
        return Err(Error::conflict(why));
    }

    let now = OffsetDateTime::now_utc();
    if cur != VmState::Running {
        ensure_may_start(&mut tx, state.gate.as_ref(), &state.guard, principal.tenant_id).await?;
        state.provisioner.start_vm(principal.tenant_id, vm_id).await?;
        // Always set started_at = $3 on start (never COALESCE), so stopped time is never billed.
        sqlx::query(
            "UPDATE boat_vms SET state = 'running', started_at = $3, stopped_at = NULL, last_active_at = $3 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(principal.tenant_id.0)
        .bind(vm_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        audit::append(
            &mut tx,
            &principal,
            "boat_vm.started",
            &format!("vm:{vm_id}"),
            serde_json::json!({}),
        )
        .await?;
    }

    let dto = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    tx.commit().await?;
    Ok(Json(dto))
}

async fn stop_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<BoatVmDto>> {
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let row = sqlx::query(
        "SELECT assigned_user_id, state, started_at, kind FROM boat_vms \
         WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;

    let assigned: Option<Uuid> = row.get("assigned_user_id");
    check_vm_access(&principal, assigned)?;
    refuse_desktop(&state, &row, "a desktop hub starts and stops on its own computer")?;
    refuse_if_credit_metered(&mut tx, principal.tenant_id, vm_id).await?;
    let started_at: Option<OffsetDateTime> = row.get("started_at");
    let now = OffsetDateTime::now_utc();

    state.provisioner.stop_vm(principal.tenant_id, vm_id).await?;
    // Clear started_at = NULL on stop so the next start begins a fresh billing interval.
    sqlx::query(
        "UPDATE boat_vms SET state = 'stopped', started_at = NULL, stopped_at = $3 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    if let Some(start) = started_at {
        let usage = UsageRecord::new(principal.tenant_id, vm_id, start, now)?;
        record_usage_in_tx(&mut tx, state.meter_sink.as_ref(), &usage).await?;
    }

    audit::append(
        &mut tx,
        &principal,
        "boat_vm.stopped",
        &format!("vm:{vm_id}"),
        serde_json::json!({}),
    )
    .await?;

    let mut dto = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    tx.commit().await?;

    state
        .registry
        .force_disconnect_vm(principal.tenant_id, vm_id)
        .await;
    // The answer was read while the tunnel was still up; it has just been cut.
    dto.tunnel_state = "stopped";
    Ok(Json(dto))
}

fn check_vm_delete_access(principal: &Principal, assigned_user_id: Option<Uuid>) -> Result<()> {
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    if principal.can(Permission::VmManage) {
        return Ok(());
    }
    principal.require(Permission::VmUse)?;
    if assigned_user_id == Some(principal.user_id.0) {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

async fn delete_vm(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    if !principal.can(Permission::VmManage) {
        principal.require(Permission::VmUse)?;
    }

    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;

    let row = sqlx::query(
        "SELECT assigned_user_id, name, region, state, started_at, kind \
         FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;

    let is_desktop = row.get::<String, _>("kind") == KIND_DESKTOP;
    if is_desktop && !state.desktop_autolink {
        return Err(Error::NotFound);
    }

    let assigned: Option<Uuid> = row.get("assigned_user_id");
    check_vm_delete_access(&principal, assigned)?;

    if is_desktop {
        return Err(Error::conflict(
            "desktop hubs must be unlinked via /v1/machines/desktop/{id}/unlink, not deleted",
        ));
    }

    let vm_name: String = row.get("name");
    let vm_region: String = row.get("region");
    let cur_state = VmState::parse(&row.get::<String, _>("state"))?;
    let already_terminated = cur_state == VmState::Terminated;
    let started_at: Option<OffsetDateTime> = row.get("started_at");
    let now = OffsetDateTime::now_utc();

    if let Some(start) = started_at {
        let usage = UsageRecord::new(principal.tenant_id, vm_id, start, now)?;
        record_usage_in_tx(&mut tx, state.meter_sink.as_ref(), &usage).await?;
    }

    // Finalize any open credit-metering intervals, release active reservations,
    // and invalidate unconsumed readiness attempts atomically inside this tx.
    crate::credit_ledger::WorkspaceCreditLedger::close_open_metering_for_vm_tx(
        &mut tx,
        principal.tenant_id,
        vm_id,
    )
    .await?;

    if !already_terminated {
        state.provisioner.terminate_vm(principal.tenant_id, vm_id).await?;
        sqlx::query(
            "UPDATE boat_vms SET state = 'terminated', started_at = NULL, stopped_at = COALESCE(stopped_at, $3) \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(principal.tenant_id.0)
        .bind(vm_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "UPDATE boat_device_certs SET revoked_at = now() \
         WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE boat_enrollment_tokens SET used_at = now() \
         WHERE tenant_id = $1 AND vm_id = $2 AND used_at IS NULL",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .execute(&mut *tx)
    .await?;

    if !already_terminated {
        audit::append(
            &mut tx,
            &principal,
            "cloud_hub.deleted",
            &format!("vm:{vm_id}"),
            serde_json::json!({
                "name": vm_name,
                "region": vm_region,
            }),
        )
        .await?;
    }

    tx.commit().await?;
    state
        .readiness_gate
        .mark_asleep(principal.tenant_id, vm_id, None);
    state
        .registry
        .force_disconnect_vm(principal.tenant_id, vm_id)
        .await;

    Ok(Json(serde_json::json!({ "deleted": true, "id": vm_id })))
}

async fn issue_vm_cert(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
    Json(req): Json<IssueCertRequest>,
) -> Result<axum::response::Response> {
    if state.provisioner.launches_machines() {
        principal.require(Permission::VmManage)?;
        refuse_on_launched_machines(&state)?;
    }
    let ttl_secs = req.ttl_secs.unwrap_or(MAX_DEVICE_CERT_TTL_SECS);

    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    // Server-made keys are for cloud VMs only: a desktop hub's key never leaves it.
    let assigned: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT assigned_user_id FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud'")
            .bind(principal.tenant_id.0)
            .bind(vm_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(assigned) = assigned else {
        // (a caller who may not manage machines learns nothing more than this)
        principal.require(Permission::VmUse)?;
        return Err(Error::NotFound);
    };
    if let Err(refusal) = check_vm_identity_access(&principal, assigned) {
        return refusal;
    }

    // Only this legacy BYO path returns a private key. Preserve the ownership
    // checks above and require a CSRF-checked session even for the owner.
    principal.require_interactive()?;
    let issued = state
        .ca
        .issue_device_cert(principal.tenant_id, vm_id, Duration::from_secs(ttl_secs))?;

    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, issued_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&issued.serial_hex)
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(&issued.spiffe_uri)
    .bind(issued.issued_at)
    .bind(issued.expires_at)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &principal,
        "boat_vm.cert_issued",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "serial_hex": issued.serial_hex }),
    )
    .await?;

    tx.commit().await?;

    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(IssueCertResponse {
        serial_hex: issued.serial_hex,
        spiffe_uri: issued.spiffe_uri,
        cert_pem: issued.cert_pem,
        key_pem: issued.key_pem.expose().clone(),
        ca_cert_pem: issued.ca_cert_pem,
        expires_at: fmt_rfc3339(issued.expires_at),
    }))
    .into_response())
}

async fn revoke_vm_certs(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>> {
    principal.require(Permission::VmManage)?;
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND (kind = 'cloud' OR $3)",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(state.desktop_autolink)
    .fetch_optional(&mut *tx)
    .await?;
    if exists.is_none() {
        return Err(Error::NotFound);
    }

    let res = sqlx::query(
        "UPDATE boat_device_certs SET revoked_at = now() \
         WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &principal,
        "boat_vm.certs_revoked",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "revoked_count": res.rows_affected() }),
    )
    .await?;
    tx.commit().await?;

    state
        .registry
        .force_disconnect_vm(principal.tenant_id, vm_id)
        .await;

    Ok(Json(serde_json::json!({ "revoked": res.rows_affected() })))
}

async fn mint_enrollment_token(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
) -> Result<axum::response::Response> {
    if state.provisioner.launches_machines() {
        principal.require(Permission::VmManage)?;
        refuse_on_launched_machines(&state)?;
    }
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    // Enrollment tokens are for cloud VMs only: a desktop hub links with its
    // owner's sign-in and never sees a token.
    let row: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT state, assigned_user_id FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud'",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((_, assigned)) = row.filter(|(st, _)| st != "terminated") else {
        principal.require(Permission::VmUse)?;
        return Err(Error::NotFound);
    };
    if let Err(refusal) = check_vm_identity_access(&principal, assigned) {
        return refusal;
    }

    let token = format!(
        "bpe_enroll_{}_{}",
        principal.tenant_id.0.simple(),
        random_token(32)
    );
    let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(ENROLL_TOKEN_TTL_SECS);
    sqlx::query(
        "INSERT INTO boat_enrollment_tokens (token_hash, tenant_id, vm_id, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(sha256(token.as_bytes()).as_slice())
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &principal,
        "boat_vm.enrollment_token_minted",
        &format!("vm:{vm_id}"),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;

    Ok(([(axum::http::header::CACHE_CONTROL, "no-store")], Json(EnrollmentTokenResponse {
        enrollment_token: token,
        expires_at: fmt_rfc3339(expires_at),
    }))
    .into_response())
}

async fn list_usage(
    State(state): State<RelayState>,
    principal: Principal,
) -> Result<Json<Vec<UsageRecord>>> {
    if !principal.can(Permission::VmManage) {
        principal.require(Permission::BillingManage)?;
    }
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let rows = sqlx::query(
        "SELECT id, vm_id, started_at, stopped_at, duration_seconds, idempotency_key \
         FROM boat_vm_usage_records WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200",
    )
    .bind(principal.tenant_id.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let records = rows
        .into_iter()
        .map(|r| UsageRecord {
            id: r.get("id"),
            tenant_id: principal.tenant_id,
            vm_id: r.get("vm_id"),
            started_at: r.get("started_at"),
            stopped_at: r.get("stopped_at"),
            duration_seconds: r.get("duration_seconds"),
            idempotency_key: r.get("idempotency_key"),
        })
        .collect();
    Ok(Json(records))
}

// -------------------------------------------- Boat CSR Enroll & Self-Renew

/// First-boot enrollment: VM generates its keypair locally and exchanges a
/// single-use enrollment token + CSR for its initial `<= 24h` device cert.
async fn boat_csr_enroll(
    State(state): State<RelayState>,
    Json(req): Json<CsrEnrollRequest>,
) -> Result<Json<SignedCertResponse>> {
    let tenant_id =
        parse_enrollment_token(&req.enrollment_token).ok_or(Error::Unauthorized)?;
    let hash = sha256(req.enrollment_token.as_bytes());
    let ttl_secs = req.ttl_secs.unwrap_or(MAX_DEVICE_CERT_TTL_SECS);

    let mut tx = state.ctx.db.tenant_tx(tenant_id).await?;
    let row = sqlx::query(
        "SELECT token_hash, vm_id FROM boat_enrollment_tokens \
         WHERE tenant_id = $1 AND token_hash = $2 AND used_at IS NULL AND expires_at > now() \
         FOR UPDATE",
    )
    .bind(tenant_id.0)
    .bind(hash.as_slice())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::Unauthorized)?;

    let stored_hash: Vec<u8> = row.get("token_hash");
    if !ct_eq(&stored_hash, &hash) {
        return Err(Error::Unauthorized);
    }
    let vm_id: Uuid = row.get("vm_id");

    let vm_state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud'",
    )
    .bind(tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    if vm_state.is_none() || vm_state.as_deref() == Some("terminated") {
        return Err(Error::Unauthorized);
    }

    sqlx::query(
        "UPDATE boat_enrollment_tokens SET used_at = now() WHERE tenant_id = $1 AND token_hash = $2",
    )
    .bind(tenant_id.0)
    .bind(hash.as_slice())
    .execute(&mut *tx)
    .await?;

    let signed = state.ca.sign_device_csr(
        &req.csr_pem,
        tenant_id,
        vm_id,
        Duration::from_secs(ttl_secs),
    )?;

    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, issued_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&signed.serial_hex)
    .bind(tenant_id.0)
    .bind(vm_id)
    .bind(&signed.spiffe_uri)
    .bind(signed.issued_at)
    .bind(signed.expires_at)
    .execute(&mut *tx)
    .await?;

    audit::append_system(
        &mut tx,
        tenant_id,
        "boat-relay",
        "boat_vm.cert_enrolled",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "serial_hex": signed.serial_hex }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(SignedCertResponse {
        serial_hex: signed.serial_hex,
        spiffe_uri: signed.spiffe_uri,
        cert_pem: signed.cert_pem,
        ca_cert_pem: signed.ca_cert_pem,
        expires_at: fmt_rfc3339(signed.expires_at),
    }))
}

/// mTLS self-renewal: Boat VM presents its current valid mTLS cert + a newly
/// generated CSR. Private key never leaves the VM.
async fn boat_csr_renew(
    State(state): State<RelayState>,
    identity: Option<Extension<VerifiedBoatIdentity>>,
    Json(req): Json<CsrRenewRequest>,
) -> Result<Json<SignedCertResponse>> {
    let Extension(identity) = identity.ok_or(Error::Unauthorized)?;
    let ttl_secs = req.ttl_secs.unwrap_or(MAX_DEVICE_CERT_TTL_SECS);

    let mut tx = state.ctx.db.tenant_tx(identity.tenant_id).await?;
    let vm_state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !matches!(vm_state.as_deref(), Some("provisioning" | "running")) {
        return Err(Error::Forbidden);
    }
    if !desktop_link_alive(&state, &mut tx, identity.tenant_id, identity.vm_id).await? {
        return Err(Error::Forbidden);
    }

    let valid_cert: Option<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() \
         FROM boat_device_certs WHERE tenant_id = $1 AND vm_id = $2 AND serial_hex = $3",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .bind(&identity.serial_hex)
    .fetch_optional(&mut *tx)
    .await?;
    if valid_cert != Some(true) {
        return Err(Error::Unauthorized);
    }

    let signed = state.ca.sign_device_csr(
        &req.csr_pem,
        identity.tenant_id,
        identity.vm_id,
        Duration::from_secs(ttl_secs),
    )?;

    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, issued_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&signed.serial_hex)
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .bind(&signed.spiffe_uri)
    .bind(signed.issued_at)
    .bind(signed.expires_at)
    .execute(&mut *tx)
    .await?;

    audit::append_system(
        &mut tx,
        identity.tenant_id,
        "boat-relay",
        "boat_vm.cert_renewed",
        &format!("vm:{}", identity.vm_id),
        serde_json::json!({ "serial_hex": signed.serial_hex }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(SignedCertResponse {
        serial_hex: signed.serial_hex,
        spiffe_uri: signed.spiffe_uri,
        cert_pem: signed.cert_pem,
        ca_cert_pem: signed.ca_cert_pem,
        expires_at: fmt_rfc3339(signed.expires_at),
    }))
}

// --------------------------------------------------- Desktop hub auto-link

/// Whose request may be handed a machine's identity (its device certificate,
/// or the enrollment token that buys one) on a server where people bring their
/// own machines. The identity is what the machine dials in with and what the
/// vault sends its person's secrets to, so it goes only to that person: for a
/// hub assigned to someone, to them and nobody else, an org admin included (the
/// rule [`check_vm_connect_access`] sets for reaching the hub); for a hub not
/// assigned to anyone, to whoever may manage machines.
///
/// `Err(Ok(response))` is the refusal for an admin who can see the hub: a 403
/// that says whose it must be. Anyone else is told it does not exist.
#[allow(clippy::result_large_err)]
fn check_vm_identity_access(principal: &Principal, assigned_user_id: Option<Uuid>) -> std::result::Result<(), Result<axum::response::Response>> {
    if principal.auth == AuthKind::DeviceToken {
        return Err(Err(Error::Forbidden));
    }
    match assigned_user_id {
        None => principal.require(Permission::VmManage).map_err(Err),
        Some(owner) if owner == principal.user_id.0 => principal.require(Permission::VmUse).map_err(Err),
        Some(_) if principal.can(Permission::VmManage) => Err(Ok((
            axum::http::StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": {
                "code": "forbidden",
                "message": "forbidden: a machine is enrolled by the person it is assigned to; ask them to enroll it, or make the Cloud Hub without assigning it",
            } })),
        )
            .into_response())),
        Some(_) => Err(Err(Error::NotFound)),
    }
}

/// Whether `v` reads as a KiCad version: numbers joined by dots, then at most
/// one short suffix (`10.0.1`, `10.99.0-bp.13.5`, `9.0.0-rc2`); 32 characters at most.
pub fn kicad_version_shaped(v: &str) -> bool {
    let (numbers, suffix) = match v.split_once('-') {
        Some((n, s)) => (n, Some(s)),
        None => (v, None),
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    v.len() <= 32
        && (1..=4).contains(&parts.len())
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|s| !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'))
}

/// A device certificate or an enrollment token handed to a person is how a
/// machine they bring themselves joins. Where this server launches the machines
/// and enrolls them itself, nobody needs one, and one is the machine's identity:
/// with it the holder dials in as that Cloud Hub and is sent the vault secrets
/// its person gave it. So there the two requests are refused outright, for
/// everyone, whatever their role.
fn refuse_on_launched_machines(state: &RelayState) -> Result<()> {
    if state.provisioner.launches_machines() {
        return Err(Error::conflict(
            "this server starts and enrolls its Cloud Hubs itself; a certificate or enrollment token is not handed out",
        ));
    }
    Ok(())
}

fn refuse_desktop(state: &RelayState, row: &sqlx::postgres::PgRow, why: &'static str) -> Result<()> {
    if row.get::<String, _>("kind") != KIND_DESKTOP {
        return Ok(());
    }
    if !state.desktop_autolink {
        return Err(Error::NotFound);
    }
    Err(Error::conflict(why))
}

/// Whether a machine's tunnel may live. A cloud VM: always (its own state and
/// certificate are checked by the caller). A desktop hub: only while
/// auto-link is on, it is still assigned to the person who linked it, that
/// person is active, and the sign-in that linked it is neither revoked nor
/// expired. Signing out therefore drops the tunnel even if the desktop never
/// got to say goodbye.
async fn desktop_link_alive(
    state: &RelayState,
    tx: &mut bp_ent_core::Tx,
    tenant_id: TenantId,
    vm_id: Uuid,
) -> Result<bool> {
    let row = sqlx::query(
        "SELECT v.kind, \
                COALESCE(t.revoked_at IS NULL AND t.expires_at > now() AND u.status = 'active', false) AS ok \
         FROM boat_vms v \
         LEFT JOIN users u ON u.tenant_id = v.tenant_id AND u.id = v.assigned_user_id \
         LEFT JOIN auth_tokens t ON t.tenant_id = v.tenant_id AND t.id = v.link_token_id \
                                AND t.user_id = v.assigned_user_id \
         WHERE v.tenant_id = $1 AND v.id = $2",
    )
    .bind(tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else { return Ok(false) };
    if row.get::<String, _>("kind") != KIND_DESKTOP {
        return Ok(true);
    }
    Ok(state.desktop_autolink && row.get::<bool, _>("ok"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DesktopLinkRequest {
    pub device_id: String,
    pub name: String,
    pub csr_pem: String,
    /// The owner asks, on that desktop, for a hub they unlinked in the portal
    /// to be linked again. Never lifts an admin's unlink.
    #[serde(default)]
    pub relink: bool,
}

/// 409 with a `reason` the desktop can act on (`unlinked`, `unlinked_by_admin`).
fn link_blocked(reason: &'static str, message: &'static str) -> axum::response::Response {
    (
        axum::http::StatusCode::CONFLICT,
        Json(serde_json::json!({ "error": { "code": "conflict", "reason": reason, "message": message } })),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopLinkResponse {
    pub machine: BoatVmDto,
    pub serial_hex: String,
    pub spiffe_uri: String,
    pub cert_pem: String,
    pub ca_cert_pem: String,
    pub expires_at: String,
    /// Where the desktop hub dials its tunnel; empty when the server has no
    /// public relay URL configured.
    pub relay_url: String,
}

fn valid_device_id(s: &str) -> bool {
    (16..=64).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A signed-in person links their own desktop hub: no admin, no enrollment
/// token. The caller's sign-in is the authority, the machine is always
/// assigned to the caller, and the hub's private key never leaves it (the
/// request carries a CSR). The same `deviceId` lands on the same machine.
async fn desktop_link(
    State(state): State<RelayState>,
    principal: Principal,
    Json(req): Json<DesktopLinkRequest>,
) -> Result<axum::response::Response> {
    if !state.desktop_autolink {
        return Err(Error::NotFound);
    }
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    principal.require(Permission::VmUse)?;

    if !valid_device_id(&req.device_id) {
        return Err(Error::invalid("deviceId must be 16..=64 characters of A-Z a-z 0-9 _ -"));
    }
    let name = req.name.trim();
    if name.is_empty() || name.len() > 120 || name.chars().any(char::is_control) {
        return Err(Error::invalid("name must be 1..=120 printable characters"));
    }
    if req.csr_pem.len() > MAX_CSR_PEM_BYTES {
        return Err(Error::invalid("csrPem is too large"));
    }

    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    // Two links of one device (or of one person's devices) take turns.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("desktop-link|{}|{}", principal.tenant_id.0, principal.user_id.0))
        .execute(&mut *tx)
        .await?;

    // An Unlink from the portal sticks until it is taken back.
    let blocks: Vec<String> = sqlx::query_scalar(
        "SELECT blocked_by FROM desktop_link_blocks \
         WHERE tenant_id = $1 AND user_id = $2 AND device_id IN ('', $3)",
    )
    .bind(principal.tenant_id.0)
    .bind(principal.user_id.0)
    .bind(&req.device_id)
    .fetch_all(&mut *tx)
    .await?;
    if blocks.iter().any(|b| b == "admin") {
        return Ok(link_blocked(
            "unlinked_by_admin",
            "an admin unlinked this account's desktop hub; ask an admin to allow it again",
        ));
    }
    if !blocks.is_empty() {
        if !req.relink {
            return Ok(link_blocked(
                "unlinked",
                "this desktop hub was unlinked; link it again from the desktop",
            ));
        }
        sqlx::query("DELETE FROM desktop_link_blocks WHERE tenant_id = $1 AND user_id = $2 AND device_id = $3")
            .bind(principal.tenant_id.0)
            .bind(principal.user_id.0)
            .bind(&req.device_id)
            .execute(&mut *tx)
            .await?;
    }

    let existing = sqlx::query(
        "SELECT id, assigned_user_id FROM boat_vms \
         WHERE tenant_id = $1 AND kind = 'desktop' AND device_id = $2 AND state <> 'terminated' \
         FOR UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(&req.device_id)
    .fetch_optional(&mut *tx)
    .await?;

    let mut reuse: Option<Uuid> = None;
    if let Some(row) = &existing {
        let id: Uuid = row.get("id");
        match row.get::<Option<Uuid>, _>("assigned_user_id") {
            Some(owner) if owner == principal.user_id.0 => reuse = Some(id),
            // Another person's device id is never rebound.
            Some(_) => return Err(Error::conflict("this desktop hub is linked to another account")),
            // Its owner is gone: retire the orphan and start over.
            None => {
                sqlx::query(
                    "UPDATE boat_vms SET state = 'terminated', stopped_at = now() WHERE tenant_id = $1 AND id = $2",
                )
                .bind(principal.tenant_id.0)
                .bind(id)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "UPDATE boat_device_certs SET revoked_at = now() \
                     WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL",
                )
                .bind(principal.tenant_id.0)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    let (vm_id, action) = match reuse {
        Some(id) => {
            sqlx::query(
                "UPDATE boat_vms SET name = $3, link_token_id = $4, state = 'running', vm_tier = 'desktop', last_active_at = now() \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(principal.tenant_id.0)
            .bind(id)
            .bind(name)
            .bind(principal.token_id)
            .execute(&mut *tx)
            .await?;
            // One certificate at a time: the old one stops working now.
            sqlx::query(
                "UPDATE boat_device_certs SET revoked_at = now() \
                 WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL",
            )
            .bind(principal.tenant_id.0)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            (id, "desktop_machine.relinked")
        }
        None => {
            let live: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM boat_vms \
                 WHERE tenant_id = $1 AND kind = 'desktop' AND assigned_user_id = $2 AND state <> 'terminated'",
            )
            .bind(principal.tenant_id.0)
            .bind(principal.user_id.0)
            .fetch_one(&mut *tx)
            .await?;
            if live >= MAX_DESKTOP_MACHINES_PER_USER {
                return Err(Error::conflict(
                    "too many desktop hubs are linked to this account; unlink one first",
                ));
            }
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO boat_vms (id, tenant_id, name, assigned_user_id, region, state, kind, vm_tier, device_id, link_token_id) \
                 VALUES ($1, $2, $3, $4, '', 'running', 'desktop', 'desktop', $5, $6)",
            )
            .bind(id)
            .bind(principal.tenant_id.0)
            .bind(name)
            .bind(principal.user_id.0)
            .bind(&req.device_id)
            .bind(principal.token_id)
            .execute(&mut *tx)
            .await?;
            (id, "desktop_machine.linked")
        }
    };

    let signed = state.ca.sign_device_csr(
        &req.csr_pem,
        principal.tenant_id,
        vm_id,
        Duration::from_secs(MAX_DEVICE_CERT_TTL_SECS),
    )?;
    sqlx::query(
        "INSERT INTO boat_device_certs (serial_hex, tenant_id, vm_id, spiffe_uri, issued_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&signed.serial_hex)
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(&signed.spiffe_uri)
    .bind(signed.issued_at)
    .bind(signed.expires_at)
    .execute(&mut *tx)
    .await?;

    audit::append(
        &mut tx,
        &principal,
        action,
        &format!("vm:{vm_id}"),
        serde_json::json!({ "serial_hex": signed.serial_hex }),
    )
    .await?;

    let machine = load_vm_dto(&mut tx, &state, principal.tenant_id, vm_id).await?;
    tx.commit().await?;

    if reuse.is_some() {
        // A tunnel still up on the replaced certificate goes now.
        state.registry.force_disconnect_vm(principal.tenant_id, vm_id).await;
    }

    Ok(Json(DesktopLinkResponse {
        machine,
        serial_hex: signed.serial_hex,
        spiffe_uri: signed.spiffe_uri,
        cert_pem: signed.cert_pem,
        ca_cert_pem: signed.ca_cert_pem,
        expires_at: fmt_rfc3339(signed.expires_at),
        relay_url: state.desktop_relay_url.clone().unwrap_or_default(),
    })
    .into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DesktopUnlinkRequest {
    /// The desktop itself is signing out: unlink and leave no block, so the
    /// next sign-in there links again. Only the owner may say so.
    #[serde(default)]
    pub sign_out: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DesktopAllowRequest {
    pub user_id: Uuid,
}

async fn retire_desktop_machine(tx: &mut bp_ent_core::Tx, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE boat_vms SET state = 'terminated', stopped_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE boat_device_certs SET revoked_at = now() \
         WHERE tenant_id = $1 AND vm_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant_id.0)
    .bind(vm_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Unlink a desktop hub. Revokes its certificates, drops its tunnel and
/// retires the machine. Safe to repeat.
///
/// - The desktop signing out (`signOut`, owner only): nothing else; the next
///   sign-in there links again.
/// - The owner, from the portal: that desktop stays unlinked until the owner
///   links it again on the desktop itself.
/// - An admin, on someone else's desktop hub: every desktop hub of that person
///   is retired and they link none until an admin allows it again.
async fn desktop_unlink(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
    body: Option<Json<DesktopUnlinkRequest>>,
) -> Result<Json<serde_json::Value>> {
    if !state.desktop_autolink {
        return Err(Error::NotFound);
    }
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    let sign_out = body.map(|Json(b)| b.sign_out).unwrap_or(false);
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let row = sqlx::query(
        "SELECT assigned_user_id, state, device_id FROM boat_vms \
         WHERE tenant_id = $1 AND id = $2 AND kind = 'desktop' FOR UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;

    let owner: Option<Uuid> = row.get("assigned_user_id");
    let device_id: Option<String> = row.get("device_id");
    let is_owner = owner == Some(principal.user_id.0) && principal.can(Permission::VmUse);
    if !is_owner && !principal.can(Permission::VmManage) {
        return Err(Error::NotFound);
    }
    if sign_out && !is_owner {
        return Err(Error::invalid("only the desktop's own account can sign it out"));
    }

    let was_live = row.get::<String, _>("state") != "terminated";
    let mut dropped: Vec<Uuid> = Vec::new();
    if was_live {
        retire_desktop_machine(&mut tx, principal.tenant_id, vm_id).await?;
        dropped.push(vm_id);
        audit::append(
            &mut tx,
            &principal,
            "desktop_machine.unlinked",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "by_owner": is_owner, "sign_out": sign_out }),
        )
        .await?;

        if is_owner && !sign_out {
            if let Some(device) = device_id.as_deref() {
                sqlx::query(
                    "INSERT INTO desktop_link_blocks (tenant_id, user_id, device_id, blocked_by, created_by) \
                     VALUES ($1, $2, $3, 'owner', $2) ON CONFLICT DO NOTHING",
                )
                .bind(principal.tenant_id.0)
                .bind(principal.user_id.0)
                .bind(device)
                .execute(&mut *tx)
                .await?;
            }
        } else if !is_owner {
            if let Some(member) = owner {
                sqlx::query(
                    "INSERT INTO desktop_link_blocks (tenant_id, user_id, device_id, blocked_by, created_by) \
                     VALUES ($1, $2, '', 'admin', $3) ON CONFLICT DO NOTHING",
                )
                .bind(principal.tenant_id.0)
                .bind(member)
                .bind(principal.user_id.0)
                .execute(&mut *tx)
                .await?;
                // The person's other desktop hubs go with it.
                let others: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM boat_vms WHERE tenant_id = $1 AND kind = 'desktop' \
                     AND assigned_user_id = $2 AND state <> 'terminated' FOR UPDATE",
                )
                .bind(principal.tenant_id.0)
                .bind(member)
                .fetch_all(&mut *tx)
                .await?;
                for other in others {
                    retire_desktop_machine(&mut tx, principal.tenant_id, other).await?;
                    dropped.push(other);
                }
                audit::append(
                    &mut tx,
                    &principal,
                    "desktop_machine.blocked",
                    &format!("user:{member}"),
                    serde_json::json!({ "machines": dropped.len() }),
                )
                .await?;
            }
        }
    }
    tx.commit().await?;

    for id in dropped {
        state.registry.force_disconnect_vm(principal.tenant_id, id).await;
    }
    Ok(Json(serde_json::json!({ "unlinked": true, "id": vm_id })))
}

/// An admin lets a person link desktop hubs again after an admin unlink.
async fn desktop_allow(
    State(state): State<RelayState>,
    principal: Principal,
    Json(req): Json<DesktopAllowRequest>,
) -> Result<Json<serde_json::Value>> {
    if !state.desktop_autolink {
        return Err(Error::NotFound);
    }
    if principal.auth == AuthKind::DeviceToken {
        return Err(Error::Forbidden);
    }
    principal.require(Permission::VmManage)?;
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let res = sqlx::query(
        "DELETE FROM desktop_link_blocks WHERE tenant_id = $1 AND user_id = $2 AND device_id = ''",
    )
    .bind(principal.tenant_id.0)
    .bind(req.user_id)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() > 0 {
        audit::append(
            &mut tx,
            &principal,
            "desktop_machine.allowed",
            &format!("user:{}", req.user_id),
            serde_json::json!({}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(serde_json::json!({ "allowed": true, "userId": req.user_id })))
}

// ------------------------------------------------------ WebSocket Bridges

#[derive(Debug, Default, Deserialize)]
struct DesktopConnectQuery {
    /// Pass `wake=0` (or `wake=false`) on automatic reconnects so a stopped or
    /// idle-reaped Cloud Hub stays stopped until explicitly woken again.
    #[serde(default)]
    wake: Option<String>,
}

impl DesktopConnectQuery {
    fn allow_wake(&self) -> bool {
        !matches!(self.wake.as_deref(), Some("0" | "false"))
    }
}

async fn desktop_ws_connect(
    State(state): State<RelayState>,
    principal: Principal,
    Path(vm_id): Path<Uuid>,
    Query(query): Query<DesktopConnectQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse> {
    let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
    let row = sqlx::query(
        "SELECT assigned_user_id, state, kind FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
    )
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::NotFound)?;

    let assigned: Option<Uuid> = row.get("assigned_user_id");
    check_vm_connect_access(&principal, assigned)?;
    let vm_state = VmState::parse(&row.get::<String, _>("state"))?;
    if vm_state == VmState::Terminated {
        return Err(Error::NotFound);
    }
    if row.get::<String, _>("kind") == KIND_DESKTOP {
        // A desktop hub is reachable by its owner alone (an unassigned one by
        // nobody), only while auto-link is on, and is never woken from here.
        if !state.desktop_autolink || assigned != Some(principal.user_id.0) || vm_state != VmState::Running {
            return Err(Error::NotFound);
        }
    }

    let at_cap = state.registry.is_at_client_cap(principal.tenant_id, vm_id).await;

    let now = OffsetDateTime::now_utc();
    if vm_state != VmState::Running {
        if !query.allow_wake() {
            return Err(Error::conflict("this VM is stopped; wake it to reconnect"));
        }
        refuse_if_credit_metered(&mut tx, principal.tenant_id, vm_id).await?;
        ensure_may_start(&mut tx, state.gate.as_ref(), &state.guard, principal.tenant_id).await?;
        state.provisioner.start_vm(principal.tenant_id, vm_id).await?;
        sqlx::query(
            "UPDATE boat_vms SET state = 'running', started_at = $3, stopped_at = NULL, last_active_at = $3 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(principal.tenant_id.0)
        .bind(vm_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("UPDATE boat_vms SET last_active_at = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(principal.tenant_id.0)
            .bind(vm_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    // Multiple desktop sessions may observe a VM concurrently up to `MAX_CLIENTS_PER_VM`.
    // Only when the cap is reached do we probe the quietest incumbent and evict it if silent.
    if at_cap {
        match state
            .registry
            .probe_active_client(principal.tenant_id, vm_id, CLIENT_PROBE_WAIT)
            .await
        {
            ClientProbe::Alive => {
                return Err(Error::conflict("this VM has reached the maximum number of concurrent desktop sessions"));
            }
            ClientProbe::Silent(stale) => {
                if state.registry.evict_client(principal.tenant_id, vm_id, stale).await {
                    tracing::info!(tenant_id = %principal.tenant_id, %vm_id, "replaced a desktop session whose peer no longer answers");
                }
            }
            ClientProbe::Free => {}
        }
    }

    let session_id = Uuid::new_v4();
    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            handle_desktop_socket(state, principal, vm_id, session_id, socket)
        }))
}

pub(crate) async fn desktop_session_still_valid(state: &RelayState, principal: &Principal, vm_id: Uuid) -> bool {
    // Both desktop and phone sockets outlive their handshake principal.
    // Re-resolve governance and permissions just as a fresh sign-in would.
    let check = async {
        let mut tx = state.ctx.db.tenant_tx(principal.tenant_id).await?;
        let kind = match principal.auth {
            AuthKind::Session => "s",
            AuthKind::UserToken => "u",
            AuthKind::DeviceToken => return Err(Error::Forbidden),
        };
        let row = sqlx::query(
            "SELECT u.role, u.seat_tier, t.scopes, v.assigned_user_id \
             FROM auth_tokens t \
             JOIN tenants o ON o.id = t.tenant_id \
             JOIN users u ON u.tenant_id = t.tenant_id AND u.id = t.user_id \
             JOIN boat_vms v ON v.tenant_id = t.tenant_id AND v.id = $5 \
             WHERE t.tenant_id = $1 AND t.id = $2 AND t.user_id = $3 AND t.kind = $4 \
               AND t.revoked_at IS NULL AND t.expires_at > now() \
               AND u.status = 'active' AND o.status = 'active' AND v.state = 'running' \
               AND (v.kind = 'cloud' OR ($6 AND v.assigned_user_id = t.user_id))",
        )
        .bind(principal.tenant_id.0)
        .bind(principal.token_id)
        .bind(principal.user_id.0)
        .bind(kind)
        .bind(vm_id)
        .bind(state.desktop_autolink)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::Forbidden)?;

        let mut refreshed = principal.clone();
        refreshed.role = bp_ent_core::Role::parse(row.get("role"))?;
        refreshed.seat_tier = bp_ent_core::SeatTier::parse(row.get("seat_tier"))?;
        refreshed.scopes = bp_ent_core::rbac::Scopes::parse(&row.get::<Vec<String>, _>("scopes"));
        let (permissions, capabilities) = bp_ent_core::user_policy::resolve_principal_policy(
            &mut tx,
            refreshed.tenant_id,
            refreshed.user_id,
            refreshed.role,
            refreshed.seat_tier,
        ).await?;
        refreshed.effective_permissions = Some(permissions);
        refreshed.effective_capabilities = Some(capabilities);
        tx.commit().await?;
        check_vm_connect_access(&refreshed, row.get("assigned_user_id"))
    };
    check.await.is_ok()
}

async fn open_desktop_session_record(
    state: &RelayState,
    principal: &Principal,
    vm_id: Uuid,
    session_id: Uuid,
) -> std::result::Result<(), ()> {
    let client_kind = match principal.auth {
        bp_ent_core::AuthKind::Session => "web",
        _ => "desktop",
    };
    let Ok(mut tx) = state.ctx.db.tenant_tx(principal.tenant_id).await else {
        return Err(());
    };
    if sqlx::query(
        "INSERT INTO boat_relay_sessions (id, tenant_id, vm_id, user_id, client_kind) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(session_id)
    .bind(principal.tenant_id.0)
    .bind(vm_id)
    .bind(principal.user_id.0)
    .bind(client_kind)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return Err(());
    }
    if audit::append(
        &mut tx,
        principal,
        "boat_vm.relay_connected",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "session_id": session_id, "client_kind": client_kind }),
    )
    .await
    .is_err()
    {
        return Err(());
    }
    tx.commit().await.map_err(|_| ())
}

async fn close_desktop_session_record(
    state: &RelayState,
    principal: &Principal,
    vm_id: Uuid,
    session_id: Uuid,
    reason: &str,
) {
    let tenant_id = principal.tenant_id;
    if let Ok(mut tx) = state.ctx.db.tenant_tx(tenant_id).await {
        let _ = sqlx::query(
            "UPDATE boat_relay_sessions SET disconnected_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(session_id)
        .execute(&mut *tx)
        .await;
        let _ = sqlx::query(
            "UPDATE boat_vms SET last_active_at = now() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut *tx)
        .await;
        let _ = audit::append(
            &mut tx,
            principal,
            "boat_vm.relay_disconnected",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "session_id": session_id, "reason": reason }),
        )
        .await;
        let _ = tx.commit().await;
    }
}

async fn handle_desktop_socket(
    state: RelayState,
    principal: Principal,
    vm_id: Uuid,
    session_id: Uuid,
    mut socket: WebSocket,
) {
    let tenant_id = principal.tenant_id;
    // Wait for the VM's tunnel when it is not up yet. The wait is armed BEFORE looking, so a VM
    // that dials in between the look and the wait is not missed (it would cost the whole
    // `wake_timeout` with the tunnel already there).
    {
        let notify = state.registry.wake_notifier(tenant_id, vm_id).await;
        let dialed_in = notify.notified();
        tokio::pin!(dialed_in);
        dialed_in.as_mut().enable();
        if !state.registry.is_connected(tenant_id, vm_id).await {
            let _ = tokio::time::timeout(state.config.wake_timeout, dialed_in).await;
        }
    }

    let (to_vm_tx, mut from_vm_rx, mut shutdown_rx, mut control) = match state
        .registry
        .attach_client_with_control(tenant_id, vm_id, session_id)
        .await
    {
        Ok(tuple) => tuple,
        Err(_) => {
            let _ = socket.close().await;
            return;
        }
    };

    if open_desktop_session_record(&state, &principal, vm_id, session_id)
        .await
        .is_err()
    {
        state.registry.detach_client(tenant_id, vm_id, session_id).await;
        let _ = socket.close().await;
        close_desktop_session_record(&state, &principal, vm_id, session_id, "record_failed").await;
        return;
    }

    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
    recheck.tick().await;
    let mut ping = tokio::time::interval(WS_PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut last_activity_touch: Option<Instant> = None;
    let mut last_rx = Instant::now();
    let mut rate = FrameRateLimiter::new(MAX_FRAMES_PER_MIN, MAX_BYTES_PER_MIN);
    // A newcomer's liveness probe waiting for this peer's next frame (see `CLIENT_PROBE_WAIT`).
    let mut probe_ack: Option<tokio::sync::oneshot::Sender<()>> = None;
    let mut close_reason = "closed";

    loop {
        tokio::select! {
            maybe_pkt = from_vm_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                let ok = match pkt {
                    TunnelPacket::Bin(bytes) => send_ws_timed(&mut ws_tx, Message::Binary(bytes.into())).await,
                    TunnelPacket::Json(frame) => {
                        let Ok(json) = frame.encode_json() else { break; };
                        send_ws_timed(&mut ws_tx, Message::Text(json.into())).await
                    }
                };
                if !ok {
                    break;
                }
            }
            Some(ack) = control.probe_rx.recv() => {
                // Any frame this peer sends from now on (the pong, or traffic) answers the probe.
                probe_ack = Some(ack);
                if !send_ws_timed(&mut ws_tx, Message::Ping(b"probe".to_vec().into())).await {
                    break;
                }
            }
            _ = control.kick.notified() => {
                close_reason = "replaced";
                let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                break;
            }
            maybe_msg = ws_rx.next() => {
                if matches!(maybe_msg, Some(Ok(_))) {
                    control.heard();
                    if let Some(ack) = probe_ack.take() {
                        let _ = ack.send(());
                    }
                }
                match maybe_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        last_rx = Instant::now();
                        if !rate.allow(bytes.len()) {
                            tracing::warn!(%tenant_id, %vm_id, "desktop tunnel rate limit exceeded");
                            let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                            break;
                        }
                        if let Ok(ch) = RelayFrame::validate_bin_header(&bytes) {
                            if matches!(ch, RelayChannel::HealthPing) {
                                state.registry.touch_heartbeat(tenant_id, vm_id).await;
                            } else if should_touch_vm_activity(ch)
                                && last_activity_touch.is_none_or(|t| t.elapsed() >= ACTIVITY_TOUCH_THROTTLE)
                            {
                                last_activity_touch = Some(Instant::now());
                                touch_vm_activity(&state.ctx, tenant_id, vm_id).await;
                            }
                            if matches!(ch, RelayChannel::HubClient) {
                                // Only the control plane originates this channel (after authorizing a view client).
                                continue;
                            }
                            if !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(5),
                                    to_vm_tx.send(TunnelPacket::Bin(bytes.to_vec())),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Text(txt))) => {
                        last_rx = Instant::now();
                        if !rate.allow(txt.len()) {
                            tracing::warn!(%tenant_id, %vm_id, "desktop tunnel rate limit exceeded");
                            let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                            break;
                        }
                        if let Ok(frame) = RelayFrame::decode_json(&txt) {
                            if matches!(frame.channel, RelayChannel::HealthPing) {
                                state.registry.touch_heartbeat(tenant_id, vm_id).await;
                            } else if should_touch_vm_activity(frame.channel)
                                && last_activity_touch.is_none_or(|t| t.elapsed() >= ACTIVITY_TOUCH_THROTTLE)
                            {
                                last_activity_touch = Some(Instant::now());
                                touch_vm_activity(&state.ctx, tenant_id, vm_id).await;
                            }
                            if matches!(frame.channel, RelayChannel::HubClient) {
                                continue;
                            }
                            if !matches!(
                                tokio::time::timeout(
                                    Duration::from_secs(5),
                                    to_vm_tx.send(TunnelPacket::Json(frame)),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {
                        last_rx = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > WS_IDLE_TIMEOUT {
                    tracing::warn!(%tenant_id, %vm_id, "desktop websocket idle timeout");
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
                if !send_ws_timed(&mut ws_tx, Message::Ping(Vec::new().into())).await {
                    break;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
            }
            _ = recheck.tick() => {
                if !desktop_session_still_valid(&state, &principal, vm_id).await {
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
            }
        }
    }

    state
        .registry
        .detach_client(tenant_id, vm_id, session_id)
        .await;

    close_desktop_session_record(&state, &principal, vm_id, session_id, close_reason).await;
}

/// Boat VM outbound mTLS tunnel endpoint.
/// - Identity MUST come strictly from `Extension<VerifiedBoatIdentity>`.
/// - Rejects stopped/stopping/terminated VMs (never resurrects a stopped VM).
async fn boat_ws_connect(
    State(state): State<RelayState>,
    identity: Option<Extension<VerifiedBoatIdentity>>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse> {
    let Extension(identity) = identity.ok_or(Error::Unauthorized)?;

    let mut tx = state.ctx.db.tenant_tx(identity.tenant_id).await?;
    let vm_state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .fetch_optional(&mut *tx)
    .await?;

    // Only accept tunnels when the VM is explicitly provisioning or running.
    match vm_state.as_deref() {
        Some("provisioning") | Some("running") => {}
        Some(_) => return Err(Error::Forbidden),
        None => return Err(Error::Unauthorized),
    }
    if !desktop_link_alive(&state, &mut tx, identity.tenant_id, identity.vm_id).await? {
        return Err(Error::Forbidden);
    }

    let valid_cert: Option<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() \
         FROM boat_device_certs WHERE tenant_id = $1 AND vm_id = $2 AND serial_hex = $3",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .bind(&identity.serial_hex)
    .fetch_optional(&mut *tx)
    .await?;
    if valid_cert != Some(true) {
        return Err(Error::Unauthorized);
    }

    let now = OffsetDateTime::now_utc();
    if vm_state.as_deref() == Some("provisioning") {
        sqlx::query(
            "UPDATE boat_vms SET state = 'running', started_at = $3, stopped_at = NULL, last_active_at = $3 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(identity.tenant_id.0)
        .bind(identity.vm_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query("UPDATE boat_vms SET last_active_at = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(identity.tenant_id.0)
            .bind(identity.vm_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    Ok(ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_boat_socket(state, identity, socket)))
}

async fn boat_cert_and_vm_still_valid(state: &RelayState, id: &VerifiedBoatIdentity) -> bool {
    if OffsetDateTime::now_utc() >= id.not_after {
        return false;
    }
    let Ok(mut tx) = state.ctx.db.tenant_tx(id.tenant_id).await else {
        return false;
    };
    let cert_ok: Option<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > now() \
         FROM boat_device_certs WHERE tenant_id = $1 AND vm_id = $2 AND serial_hex = $3",
    )
    .bind(id.tenant_id.0)
    .bind(id.vm_id)
    .bind(&id.serial_hex)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();

    let vm_state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2",
    )
    .bind(id.tenant_id.0)
    .bind(id.vm_id)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();

    let link_ok = desktop_link_alive(state, &mut tx, id.tenant_id, id.vm_id)
        .await
        .unwrap_or(false);
    let _ = tx.commit().await;
    cert_ok == Some(true) && link_ok && matches!(vm_state.as_deref(), Some("provisioning" | "running"))
}

async fn handle_boat_socket(
    state: RelayState,
    identity: VerifiedBoatIdentity,
    socket: WebSocket,
) {
    let session = state.registry.vm_session(identity.tenant_id, identity.vm_id).await;
    let (session_id, mut from_clients_rx, mut shutdown_rx) = {
        let mut owner = session.lock().await;
        // Complete the previous tunnel's metering transition before exposing
        // its successor. The retiring socket may still be draining frames.
        if owner.is_some() {
            handle_workspace_tunnel_disconnect(&state, identity.tenant_id, identity.vm_id).await;
        }
        let registered = state.registry.register_vm(identity.tenant_id, identity.vm_id).await;
        state.readiness_gate.on_connect(identity.tenant_id, identity.vm_id, &identity.serial_hex);
        *owner = Some((registered.0, identity.serial_hex.clone()));
        registered
    };

    let (mut ws_tx, mut ws_rx) = socket.split();
    let secs_left = (identity.not_after - OffsetDateTime::now_utc())
        .whole_seconds()
        .max(0) as u64;
    let cert_expiry_sleep = tokio::time::sleep(Duration::from_secs(secs_left));
    tokio::pin!(cert_expiry_sleep);

    let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
    recheck.tick().await;
    let mut ping = tokio::time::interval(WS_PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut last_activity_touch: Option<Instant> = None;
    let mut last_rx = Instant::now();
    let mut rate = FrameRateLimiter::new(MAX_FRAMES_PER_MIN, MAX_BYTES_PER_MIN);

    loop {
        tokio::select! {
            maybe_pkt = from_clients_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                let ok = match pkt {
                    TunnelPacket::Bin(bytes) => send_ws_timed(&mut ws_tx, Message::Binary(bytes.into())).await,
                    TunnelPacket::Json(frame) => {
                        let Ok(json) = frame.encode_json() else { break; };
                        send_ws_timed(&mut ws_tx, Message::Text(json.into())).await
                    }
                };
                if !ok {
                    break;
                }
            }
            maybe_msg = ws_rx.next() => {
                match maybe_msg {
                    Some(Ok(Message::Binary(bytes))) => {
                        last_rx = Instant::now();
                        if !rate.allow(bytes.len()) {
                            tracing::warn!(tenant_id = %identity.tenant_id, vm_id = %identity.vm_id, "boat tunnel rate limit exceeded");
                            let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                            break;
                        }
                        if let Ok(ch) = RelayFrame::validate_bin_header(&bytes) {
                            if should_touch_vm_activity(ch)
                                && last_activity_touch.is_none_or(|t| t.elapsed() >= ACTIVITY_TOUCH_THROTTLE)
                            {
                                last_activity_touch = Some(Instant::now());
                                touch_vm_activity(&state.ctx, identity.tenant_id, identity.vm_id).await;
                            }
                            if matches!(ch, RelayChannel::HubClient) {
                                // The control plane's own client (phones), never the desktop session.
                                if let Ok(frame) = RelayFrame::decode_bin(&bytes) {
                                    state.registry.hub_client_from_vm(identity.tenant_id, identity.vm_id, session_id, &frame.payload).await;
                                }
                                continue;
                            }
                            let _ = state
                                .registry
                                .forward_from_vm(identity.tenant_id, identity.vm_id, session_id, TunnelPacket::Bin(bytes.to_vec()))
                                .await;
                        }
                    }
                    Some(Ok(Message::Text(txt))) => {
                        last_rx = Instant::now();
                        if !rate.allow(txt.len()) {
                            tracing::warn!(tenant_id = %identity.tenant_id, vm_id = %identity.vm_id, "boat tunnel rate limit exceeded");
                            let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                            break;
                        }
                        if let Ok(frame) = RelayFrame::decode_json(&txt) {
                            if should_touch_vm_activity(frame.channel)
                                && last_activity_touch.is_none_or(|t| t.elapsed() >= ACTIVITY_TOUCH_THROTTLE)
                            {
                                last_activity_touch = Some(Instant::now());
                                touch_vm_activity(&state.ctx, identity.tenant_id, identity.vm_id).await;
                            }
                            if matches!(frame.channel, RelayChannel::HubClient) {
                                state.registry.hub_client_from_vm(identity.tenant_id, identity.vm_id, session_id, &frame.payload).await;
                                continue;
                            }
                            let _ = state
                                .registry
                                .forward_from_vm(identity.tenant_id, identity.vm_id, session_id, TunnelPacket::Json(frame))
                                .await;
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {
                        last_rx = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > WS_IDLE_TIMEOUT {
                    tracing::warn!(tenant_id = %identity.tenant_id, vm_id = %identity.vm_id, "boat websocket idle timeout");
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
                if !send_ws_timed(&mut ws_tx, Message::Ping(Vec::new().into())).await {
                    break;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
            }
            _ = &mut cert_expiry_sleep => {
                let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                break;
            }
            _ = recheck.tick() => {
                if !boat_cert_and_vm_still_valid(&state, &identity).await {
                    let _ = send_ws_timed(&mut ws_tx, Message::Close(None)).await;
                    break;
                }
            }
        }
    }

    let mut owner = session.lock().await;
    if owner.as_ref().map(|(id, _)| *id) != Some(session_id) {
        return;
    }
    *owner = None;
    state
        .registry
        .unregister_vm(identity.tenant_id, identity.vm_id, session_id)
        .await;

    handle_workspace_tunnel_disconnect(&state, identity.tenant_id, identity.vm_id).await;
}

// Bind both HTTP operations to the live WebSocket and its certificate.
// Keep the per-VM guard through the DB writes and the gate transition.
async fn readiness_session(
    state: &RelayState,
    identity: &VerifiedBoatIdentity,
) -> Result<tokio::sync::OwnedMutexGuard<Option<(Uuid, String)>>> {
    let session = state.registry.vm_session(identity.tenant_id, identity.vm_id).await;
    let owner = session.lock_owned().await;
    if owner.as_ref().map(|(_, serial)| serial) != Some(&identity.serial_hex)
        || !state.registry.is_connected(identity.tenant_id, identity.vm_id).await
        || !boat_cert_and_vm_still_valid(state, identity).await
    {
        return Err(Error::Forbidden);
    }
    Ok(owner)
}

/// Mint a server-issued readiness `attempt_nonce` over authenticated mTLS.
/// Reads authoritative `(workspace_generation, s3_manifest_rev)` strictly from
/// `boat_vms` (never trusting guest-supplied generation or manifest revision).
async fn workspace_readiness_attempt(
    State(state): State<RelayState>,
    Extension(identity): Extension<VerifiedBoatIdentity>,
) -> Result<Json<serde_json::Value>> {
    let _session = readiness_session(&state, &identity).await?;
    if state.readiness_gate.snapshot(identity.tenant_id, identity.vm_id).billing_active {
        return Err(Error::conflict("workspace is already ready"));
    }
    let (generation, expected_manifest_rev): (i64, i64) = {
        let mut tx = state.ctx.db.tenant_tx(identity.tenant_id).await?;
        let row = sqlx::query(
            "SELECT workspace_generation, s3_manifest_rev \
             FROM boat_vms WHERE tenant_id = $1 AND id = $2 \
               AND vm_tier = 'cloud_workspace' AND kind <> 'desktop'",
        )
        .bind(identity.tenant_id.0)
        .bind(identity.vm_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
        tx.commit().await?;
        (
            row.get::<i64, _>("workspace_generation"),
            row.get::<i64, _>("s3_manifest_rev"),
        )
    };

    let restore_url = if expected_manifest_rev > 0 {
        crate::ec2_provisioner::workspace_snapshot_url(
            identity.tenant_id, identity.vm_id, expected_manifest_rev,
            crate::ec2_provisioner::S3SyncMethod::GetObject,
        ).await?
    } else {
        None
    };
    let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(state.ctx.db.clone());
    let attempt = ledger
        .mint_attempt_nonce(
            identity.tenant_id,
            identity.vm_id,
            generation,
            expected_manifest_rev,
        )
        .await?;
    state.readiness_gate.register_minted_attempt_nonce(
        identity.tenant_id,
        identity.vm_id,
        attempt.generation,
        attempt.expected_manifest_rev,
        &identity.serial_hex,
        attempt.attempt_nonce,
    );
    Ok(Json(serde_json::json!({
        "attemptNonce": attempt.attempt_nonce,
        "restoreUrl": restore_url,
        "generation": attempt.generation,
        "expectedManifestRev": attempt.expected_manifest_rev,
    })))
}

/// Guest readiness receipt payload submitted over authenticated mTLS.
/// `tenant_id`, `vm_id`, and `cert_serial` are NEVER read from the request body;
/// they are taken strictly from `Extension<VerifiedBoatIdentity>`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GuestReadinessReceiptReq {
    generation: i64,
    attempt_nonce: Uuid,
    hydrated_manifest_rev: i64,
    tool_name: String,
    tool_ready_ok: bool,
}

async fn workspace_readiness_receipt(
    State(state): State<RelayState>,
    Extension(identity): Extension<VerifiedBoatIdentity>,
    Json(req): Json<GuestReadinessReceiptReq>,
) -> Result<Json<serde_json::Value>> {
    let _session = readiness_session(&state, &identity).await?;
    let receipt = crate::mtls_server::ReadinessReceiptSubmission {
        tenant_id: identity.tenant_id,
        vm_id: identity.vm_id,
        generation: req.generation,
        attempt_nonce: req.attempt_nonce,
        hydrated_manifest_rev: req.hydrated_manifest_rev,
        tool_name: req.tool_name.clone(),
        tool_ready_ok: req.tool_ready_ok,
        cert_serial: identity.serial_hex.clone(),
    };
    state.readiness_gate.validate_receipt(&receipt)
        .map_err(|reason| Error::conflict(format!("readiness receipt rejected: {reason}")))?;

    // 1. Require an active credit reservation for (tenant_id, vm_id, generation)
    //    before accepting a receipt or opening any paid interval.
    let sponsor_user_id: Uuid = {
        let mut tx = state.ctx.db.tenant_tx(identity.tenant_id).await?;
        let uid: Option<Uuid> = sqlx::query_scalar(
            "SELECT sponsor_user_id FROM workspace_generation_reservations \
             WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND status = 'active'",
        )
        .bind(identity.tenant_id.0)
        .bind(identity.vm_id)
        .bind(req.generation)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        uid.ok_or_else(|| {
            Error::conflict(
                "cannot open paid metering without an active credit reservation for this generation",
            )
        })?
    };

    let current_cursor = state
        .readiness_gate
        .snapshot(identity.tenant_id, identity.vm_id)
        .cursor_ready_secs;

    // 2. DB-first ordering: persist readiness receipt AND open paid interval in
    //    Postgres FIRST so the in-memory gate never drifts to billing_active = true
    //    if any DB write fails.
    let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(state.ctx.db.clone());
    let accepted = ledger
        .accept_readiness_receipt(&crate::credit_ledger::ReadinessReceiptSubmission {
            tenant_id: identity.tenant_id,
            vm_id: identity.vm_id,
            generation: req.generation,
            attempt_nonce: req.attempt_nonce,
            expected_manifest_rev: req.hydrated_manifest_rev,
            tool_name: req.tool_name.clone(),
            tool_ready_ok: req.tool_ready_ok,
            cert_serial: identity.serial_hex.clone(),
        })
        .await?;

    let interval = ledger
        .open_paid_interval(
            identity.tenant_id,
            identity.vm_id,
            req.generation,
            identity.tenant_id,
            Some(sponsor_user_id),
            current_cursor,
            crate::credit_ledger::STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
        )
        .await?;

    // Only a verified receipt ends the free outage. An authenticated
    // connection alone may still be restoring the workspace.
    let mut tx = state.ctx.db.tenant_tx(identity.tenant_id).await?;
    sqlx::query(
        "UPDATE workspace_meter_intervals SET wall_ended_at = now(), \
         wall_duration_sec = GREATEST(0, EXTRACT(EPOCH FROM (now() - wall_started_at))::bigint) \
         WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 \
           AND kind = 'outage' AND wall_ended_at IS NULL",
    )
    .bind(identity.tenant_id.0)
    .bind(identity.vm_id)
    .bind(req.generation)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // 3. Commit to the in-memory ReadinessGate only after Postgres succeeded.
    let gate_snap = state
        .readiness_gate
        .accept_receipt(&receipt)
        .map_err(|reason| Error::conflict(format!("readiness receipt rejected: {reason}")))?;

    if let Some((_, mux)) = state.registry.hub_client(identity.tenant_id, identity.vm_id).await {
        mux.mark_ready(req.generation);
    }

    Ok(Json(serde_json::json!({
        "accepted": true,
        "receiptId": accepted.receipt_id,
        "transitionId": interval.transition_id,
        "snapshot": gate_snap,
    })))
}

/// Disconnect hook invoked when an mTLS VM tunnel closes:
/// 1. Invalidates nonces in `ReadinessGate` and `WorkspaceCreditLedger`.
/// 2. Closes any open paid interval at the current ready-second cursor.
/// 3. Records a free `outage` interval so disconnected wall time is never billed.
async fn handle_workspace_tunnel_disconnect(
    state: &RelayState,
    tenant_id: TenantId,
    vm_id: Uuid,
) {
    let Some((generation, cursor_sec)) = state.readiness_gate.invalidate_session(tenant_id, vm_id)
    else {
        return;
    };
    let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(state.ctx.db.clone());
    if let Err(error) = ledger.invalidate_attempt_nonces(tenant_id, vm_id, generation).await {
        tracing::error!(%tenant_id, %vm_id, %error, "failed to invalidate workspace attempts");
    }

    // The schema forbids empty paid ranges. A reconnect before the next
    // metering tick must neither invent a billable second nor leave an open
    // range that overlaps the next receipt. Keep its transition as free time.
    let result: Result<Option<Uuid>> = async {
        let mut tx = state.ctx.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "SELECT transition_id, sponsor_user_id, cursor_start_sec FROM workspace_meter_intervals \
             WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 \
               AND kind = 'paid' AND cursor_end_sec IS NULL FOR UPDATE",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            // Unmetered hubs must stay eligible for the idle reaper, which
            // excludes any VM with a workspace meter history.
            let sponsor = sqlx::query_scalar(
                "SELECT sponsor_user_id FROM workspace_generation_reservations \
                 WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND status = 'active' \
                   AND NOT EXISTS (SELECT 1 FROM workspace_meter_intervals \
                     WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 \
                       AND kind = 'outage' AND wall_ended_at IS NULL)",
            )
            .bind(tenant_id.0)
            .bind(vm_id)
            .bind(generation)
            .fetch_optional(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(sponsor);
        };
        let tid: Uuid = row.get("transition_id");
        if row.get::<i64, _>("cursor_start_sec") == cursor_sec {
            sqlx::query(
                "UPDATE workspace_meter_intervals SET kind = 'outage', rate_microcredits_per_sec = 0, \
                 cursor_start_sec = NULL, wall_ended_at = now(), wall_duration_sec = 0 \
                 WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND transition_id = $4",
            )
            .bind(tenant_id.0)
            .bind(vm_id)
            .bind(generation)
            .bind(tid)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        } else {
            tx.commit().await?;
            ledger.close_paid_interval(tenant_id, vm_id, generation, tid, cursor_sec).await?;
        }
        Ok(row.get("sponsor_user_id"))
    }.await;
    let sponsor_user_id = match result {
        Ok(Some(sponsor)) => Some(sponsor),
        Ok(None) => return,
        Err(error) => {
            tracing::error!(%tenant_id, %vm_id, %error, "failed to close workspace meter on disconnect");
            return;
        }
    };

    let now = OffsetDateTime::now_utc();
    if let Err(error) = ledger
        .record_free_interval(
            tenant_id,
            vm_id,
            generation,
            tenant_id,
            sponsor_user_id,
            crate::credit_ledger::IntervalKind::Outage,
            now,
            None,
        )
        .await
    {
        tracing::error!(%tenant_id, %vm_id, %error, "failed to record workspace outage");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bp_ent_core::rbac::Scopes;
    use bp_ent_core::{Role, UserId};

    fn make_principal(tenant_id: TenantId, user_id: UserId, role: Role, auth: AuthKind) -> Principal {
        Principal {
            tenant_id,
            user_id,
            role,
            seat_tier: bp_ent_core::SeatTier::EnterpriseFull,
            email: "u@example.test".into(),
            auth,
            scopes: Scopes::All,
            effective_permissions: None,
            effective_capabilities: None,
            token_id: Uuid::new_v4(),
        }
    }

    #[tokio::test]
    async fn live_session_rechecks_policy_seat_scope_and_tenant() {
        let Some(db) = bp_ent_core::testkit::TestDb::new([crate::migrator()]).await else { return };
        let tenant = db.tenant("live-access").await;
        let owner = db.user(tenant, Role::OrgAdmin).await;
        let token = db.token(&owner, AuthKind::UserToken).await;
        let state = RelayState::with_ca(db.app_ctx(), Arc::new(BoatCa::generate_ephemeral("test").unwrap()));
        // Retain the original handshake principal across every policy change.
        let principal = bp_ent_core::auth::verify_token(&state.ctx.db, &token).await.unwrap();
        let vm = Uuid::new_v4();
        sqlx::query("INSERT INTO boat_vms (id, tenant_id, name, state, assigned_user_id)
                     VALUES ($1, $2, 'live', 'running', $3)")
            .bind(vm).bind(tenant.0).bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        let valid = || desktop_session_still_valid(&state, &principal, vm);
        assert!(valid().await);
        sqlx::query("INSERT INTO user_permission_overrides (tenant_id, user_id, overrides) VALUES ($1, $2, $3)")
            .bind(tenant.0).bind(owner.user_id.0)
            .bind(serde_json::json!({"capabilities":{"compute.vm.use":"deny"}}))
            .execute(db.admin_pool()).await.unwrap();
        assert!(!valid().await, "new deny must override the cached grant");
        sqlx::query("DELETE FROM user_permission_overrides WHERE user_id = $1")
            .bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        assert!(valid().await);
        sqlx::query("UPDATE auth_tokens SET scopes = '{parts:read}' WHERE id = $1")
            .bind(principal.token_id).execute(db.admin_pool()).await.unwrap();
        assert!(!valid().await, "narrowed token");
        sqlx::query("UPDATE auth_tokens SET scopes = '{*}' WHERE id = $1")
            .bind(principal.token_id).execute(db.admin_pool()).await.unwrap();
        sqlx::query("UPDATE boat_vms SET assigned_user_id = NULL WHERE id = $1")
            .bind(vm).execute(db.admin_pool()).await.unwrap();
        assert!(valid().await);
        sqlx::query("UPDATE users SET seat_tier = 'bot_only' WHERE id = $1")
            .bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        assert!(!valid().await, "an unassigned VM requires VmManage");
        sqlx::query("UPDATE users SET seat_tier = 'enterprise_full' WHERE id = $1")
            .bind(owner.user_id.0).execute(db.admin_pool()).await.unwrap();
        assert!(valid().await);
        sqlx::query("UPDATE tenants SET status = 'suspended' WHERE id = $1")
            .bind(tenant.0).execute(db.admin_pool()).await.unwrap();
        assert!(!valid().await, "suspended tenant");
        db.cleanup().await;
    }

    #[test]
    fn check_vm_connect_access_enforces_strict_per_user_and_token_isolation() {
        let tenant = TenantId::new();
        let owner = UserId::new();
        let other_eng = UserId::new();
        let admin = UserId::new();

        let p_owner = make_principal(tenant, owner, Role::Engineer, AuthKind::UserToken);
        let p_other = make_principal(tenant, other_eng, Role::Engineer, AuthKind::UserToken);
        let p_admin = make_principal(tenant, admin, Role::OrgAdmin, AuthKind::UserToken);
        let p_device = make_principal(tenant, owner, Role::OrgAdmin, AuthKind::DeviceToken);

        // Assigned VM: ONLY the assigned owner may connect (not even OrgAdmin).
        assert!(check_vm_connect_access(&p_owner, Some(owner.0)).is_ok());
        assert_eq!(
            check_vm_connect_access(&p_other, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::NOT_FOUND
        );
        assert_eq!(
            check_vm_connect_access(&p_admin, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::NOT_FOUND
        );
        assert_eq!(
            check_vm_connect_access(&p_device, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );

        // Unassigned VM: requires VmManage (admin ok, engineer forbidden).
        assert!(check_vm_connect_access(&p_admin, None).is_ok());
        assert_eq!(
            check_vm_connect_access(&p_owner, None).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn check_vm_delete_access_allows_owner_or_admin_and_rejects_others() {
        let tenant = TenantId::new();
        let owner = UserId::new();
        let other_eng = UserId::new();
        let admin = UserId::new();
        let viewer = UserId::new();

        let p_owner = make_principal(tenant, owner, Role::Engineer, AuthKind::UserToken);
        let p_other = make_principal(tenant, other_eng, Role::Engineer, AuthKind::UserToken);
        let p_admin = make_principal(tenant, admin, Role::OrgAdmin, AuthKind::UserToken);
        let p_viewer = make_principal(tenant, viewer, Role::ExternalReviewer, AuthKind::UserToken);
        let p_device = make_principal(tenant, owner, Role::OrgAdmin, AuthKind::DeviceToken);

        // Assigned Cloud Hub: owner and OrgAdmin allowed; other engineer, viewer, and device token get 403.
        assert!(check_vm_delete_access(&p_owner, Some(owner.0)).is_ok());
        assert!(check_vm_delete_access(&p_admin, Some(owner.0)).is_ok());
        assert_eq!(
            check_vm_delete_access(&p_other, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            check_vm_delete_access(&p_viewer, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            check_vm_delete_access(&p_device, Some(owner.0)).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );

        // Unassigned Cloud Hub: OrgAdmin allowed; engineer gets 403.
        assert!(check_vm_delete_access(&p_admin, None).is_ok());
        assert_eq!(
            check_vm_delete_access(&p_owner, None).unwrap_err().status(),
            axum::http::StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn frame_rate_limiter_blocks_excess_frames() {
        let mut r = FrameRateLimiter::new(3, 100);
        assert!(r.allow(10));
        assert!(r.allow(10));
        assert!(r.allow(10));
        assert!(!r.allow(10));

        let mut b = FrameRateLimiter::new(100, 50);
        assert!(b.allow(30));
        assert!(!b.allow(21));
    }

    #[test]
    fn health_ping_does_not_count_as_billable_vm_activity() {
        assert!(!should_touch_vm_activity(RelayChannel::HealthPing));
        assert!(!should_touch_vm_activity(RelayChannel::HubClient), "the control plane's own questions are not the person's activity");
        for ch in [
            RelayChannel::BackplaneChat,
            RelayChannel::FileSync,
            RelayChannel::KicadIpc,
            RelayChannel::BuildLogs,
            RelayChannel::SolidcraftIpc,
        ] {
            assert!(should_touch_vm_activity(ch), "{ch:?} should record activity");
        }
    }
}
