//! Cloud VM lifecycle management, tier-routed provisioning, idle auto-stop,
//! wake-on-connect, and compute-hour metering (`UsageRecord` for Stripe billing).

#[path = "firecracker_provisioner.rs"]
pub mod firecracker_provisioner;

use crate::registry::TunnelRegistry;
use async_trait::async_trait;
use bp_ent_core::{audit, Db, Error, Result, TenantId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

pub use firecracker_provisioner::{
    DbVmPlacementStore, FirecrackerHostAgent, FirecrackerHostProvisioner, FirecrackerVmSpec,
    HttpsMtlsHostAgent, InMemoryHostInventory, InMemoryVmPlacementStore, MicroVmHost,
    MicroVmHostInventory, MockFirecrackerHostAgent, PgSchedulerHostInventory, VmPlacementStore,
    BOT_HOME_GUEST_RAM_MIB, BOT_HOME_HOST_RESERVATION_MIB,
};

/// Two-tier Cloud Hub / Workspace VM classification (`boat_vms.vm_tier`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmTier {
    BotHome,
    CloudWorkspace,
    Desktop,
}

impl VmTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BotHome => "bot_home",
            Self::CloudWorkspace => "cloud_workspace",
            Self::Desktop => "desktop",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "bot_home" => Ok(Self::BotHome),
            "cloud_workspace" => Ok(Self::CloudWorkspace),
            "desktop" => Ok(Self::Desktop),
            _ => Err(Error::invalid("unknown VM tier")),
        }
    }
}

/// CPU architecture for Bot Home and Cloud Workspace VMs (`boat_vms.arch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmArch {
    X86_64,
    Arm64,
}

impl VmArch {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "x86_64" => Ok(Self::X86_64),
            "arm64" => Ok(Self::Arm64),
            _ => Err(Error::invalid("unknown VM architecture")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Provisioning,
    Running,
    Stopping,
    Stopped,
    Terminated,
}

impl VmState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Terminated => "terminated",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "provisioning" => Ok(Self::Provisioning),
            "running" => Ok(Self::Running),
            "stopping" => Ok(Self::Stopping),
            "stopped" => Ok(Self::Stopped),
            "terminated" => Ok(Self::Terminated),
            _ => Err(Error::invalid("unknown VM state")),
        }
    }
}

/// Usage interval emitted when a Boat VM stops (or is reaped for inactivity).
/// Matches the contract coordinated with `bp-ent-orders` for Stripe metering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub stopped_at: OffsetDateTime,
    pub duration_seconds: i64,
    pub idempotency_key: String,
}

impl UsageRecord {
    /// Build a deterministic idempotency key from `(tenant_id, vm_id, started_at, stopped_at)`
    /// so retries never double-bill Stripe.
    pub fn new(
        tenant_id: TenantId,
        vm_id: Uuid,
        started_at: OffsetDateTime,
        stopped_at: OffsetDateTime,
    ) -> Result<Self> {
        let duration_seconds = (stopped_at - started_at).whole_seconds().max(0);
        let mut h = Sha256::new();
        h.update(b"bpe-vm-usage-v1:");
        h.update(tenant_id.0.as_bytes());
        h.update(vm_id.as_bytes());
        h.update(started_at.unix_timestamp_nanos().to_be_bytes());
        h.update(stopped_at.unix_timestamp_nanos().to_be_bytes());
        let idempotency_key = format!("vm_usage_{}", hex::encode(h.finalize()));
        Ok(Self {
            id: Uuid::new_v4(),
            tenant_id,
            vm_id,
            started_at,
            stopped_at,
            duration_seconds,
            idempotency_key,
        })
    }
}

#[async_trait]
pub trait UsageMeterSink: Send + Sync {
    async fn record_usage(&self, usage: &UsageRecord) -> Result<()>;
}

#[derive(Default)]
pub struct NoopUsageMeterSink;

#[async_trait]
impl UsageMeterSink for NoopUsageMeterSink {
    async fn record_usage(&self, _usage: &UsageRecord) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryUsageMeterSink {
    pub records: Mutex<Vec<UsageRecord>>,
}

#[async_trait]
impl UsageMeterSink for InMemoryUsageMeterSink {
    async fn record_usage(&self, usage: &UsageRecord) -> Result<()> {
        let mut guard = self.records.lock().await;
        if !guard
            .iter()
            .any(|r| r.idempotency_key == usage.idempotency_key)
        {
            guard.push(usage.clone());
        }
        Ok(())
    }
}

#[async_trait]
pub trait VmProvisioner: Send + Sync {
    async fn start_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()>;
    async fn stop_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()>;
    async fn terminate_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()>;
    /// Every instance the provider is running (or starting) right now, for
    /// the reconciler. `None` when the provider cannot list its instances;
    /// the reconciler then only heals stuck rows.
    async fn list_running_all(&self) -> Result<Option<Vec<(TenantId, Uuid)>>> {
        Ok(None)
    }
    /// Resume only this machine, without falling back to a new launch.
    async fn resume_vm(&self, _tenant: TenantId, _vm: Uuid, _instance: &str) -> Result<()> {
        Err(Error::conflict("provider cannot resume an existing machine"))
    }
    /// What the provider holds for this VM right now, if it can tell: the
    /// reconciler records it when a machine it expected to be running is not.
    async fn describe_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<Option<VmSeen>> {
        Ok(None)
    }
    /// Whether starting a VM here launches its machine (and that machine
    /// enrolls itself). `false`: someone brings the machine and enrolls it
    /// with a token.
    fn launches_machines(&self) -> bool {
        false
    }
    /// Where the machines it launches run, when it launches them itself.
    fn region(&self) -> Option<String> {
        None
    }
    /// The KiCad its machines carry, when it launches them from an image of its own.
    fn kicad_version(&self) -> Option<String> {
        None
    }
    /// Why a VM of this tier cannot be had here, in words for the caller.
    /// `None` when this provisioner can back it. Asked before a VM is created,
    /// so that no row ever stands for a machine nobody can bring up.
    fn refusal(&self, _tier: VmTier) -> Option<&'static str> {
        None
    }
}

/// Stands in for a tier this server has no machines for: every call is refused
/// with the same message. Stop and terminate are refused as well, because
/// "stopped" would be a guess about a machine this server cannot reach.
pub struct UnavailableProvisioner {
    message: &'static str,
}

impl UnavailableProvisioner {
    pub fn bot_home() -> Self {
        Self { message: "Bot Homes are not available on this server: no machines are set up to run them" }
    }

    pub fn cloud_workspace() -> Self {
        Self { message: "cloud VMs are not available on this server: no machines are set up to run them" }
    }

    fn refuse(&self) -> Result<()> {
        Err(Error::conflict(self.message))
    }
}

#[async_trait]
impl VmProvisioner for UnavailableProvisioner {
    async fn start_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        self.refuse()
    }

    async fn stop_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        self.refuse()
    }

    async fn terminate_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        self.refuse()
    }

    fn refusal(&self, _tier: VmTier) -> Option<&'static str> {
        Some(self.message)
    }
}

/// For a server whose people bring their own machines and enroll them with a
/// token (`BP_VM_PROVISIONER=manual`): there is nothing to launch or stop here.
/// It cannot back a Bot Home, which the server itself has to keep running.
#[derive(Default)]
pub struct ManualProvisioner;

#[async_trait]
impl VmProvisioner for ManualProvisioner {
    async fn start_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        Ok(())
    }

    async fn stop_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        Ok(())
    }

    async fn terminate_vm(&self, _tenant_id: TenantId, _vm_id: Uuid) -> Result<()> {
        Ok(())
    }

    fn refusal(&self, tier: VmTier) -> Option<&'static str> {
        (tier == VmTier::BotHome).then(|| UnavailableProvisioner::bot_home().message)
    }
}

/// A provider's machine for a VM, as seen at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VmSeen {
    pub instance_id: String,
    /// The provider's own word for its state (EC2: `stopped`, `terminated`, ...).
    pub state: String,
}

#[derive(Default)]
pub struct LocalMockProvisioner {
    pub actions: Mutex<Vec<(TenantId, Uuid, &'static str)>>,
    /// When `Some`, the mock tracks what it runs and reports it from
    /// [`VmProvisioner::list_running_all`] (tests may seed drift into it).
    pub live: Mutex<Option<std::collections::HashSet<(TenantId, Uuid)>>>,
}

impl LocalMockProvisioner {
    /// A mock that tracks and lists the instances it runs.
    pub fn tracking() -> Self {
        Self { live: Mutex::new(Some(Default::default())), ..Default::default() }
    }
}

#[async_trait]
impl VmProvisioner for LocalMockProvisioner {
    async fn start_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.actions.lock().await.push((tenant_id, vm_id, "start"));
        if let Some(live) = self.live.lock().await.as_mut() {
            live.insert((tenant_id, vm_id));
        }
        Ok(())
    }

    async fn stop_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.actions.lock().await.push((tenant_id, vm_id, "stop"));
        if let Some(live) = self.live.lock().await.as_mut() {
            live.remove(&(tenant_id, vm_id));
        }
        Ok(())
    }

    async fn terminate_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.actions
            .lock()
            .await
            .push((tenant_id, vm_id, "terminate"));
        if let Some(live) = self.live.lock().await.as_mut() {
            live.remove(&(tenant_id, vm_id));
        }
        Ok(())
    }

    async fn list_running_all(&self) -> Result<Option<Vec<(TenantId, Uuid)>>> {
        Ok(self.live.lock().await.as_ref().map(|l| l.iter().copied().collect()))
    }
}

/// Resolves a VM's [`VmTier`] so [`TierRouterProvisioner`] can dispatch
/// `bot_home` to Firecracker and `cloud_workspace` to dedicated EC2.
#[async_trait]
pub trait VmTierResolver: Send + Sync {
    async fn resolve_tier(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<VmTier>;
}

/// Tenant-RLS-backed [`VmTierResolver`] reading `boat_vms.vm_tier`.
pub struct DbVmTierResolver {
    db: Db,
}

impl DbVmTierResolver {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl VmTierResolver for DbVmTierResolver {
    async fn resolve_tier(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<VmTier> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let tier: String = sqlx::query_scalar(
            "SELECT vm_tier FROM boat_vms WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
        tx.commit().await?;
        VmTier::parse(&tier)
    }
}

/// In-memory [`VmTierResolver`] for unit tests.
#[derive(Default)]
pub struct InMemoryVmTierResolver {
    pub tiers: Mutex<HashMap<(TenantId, Uuid), VmTier>>,
}

#[async_trait]
impl VmTierResolver for InMemoryVmTierResolver {
    async fn resolve_tier(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<VmTier> {
        self.tiers
            .lock()
            .await
            .get(&(tenant_id, vm_id))
            .copied()
            .ok_or(Error::NotFound)
    }
}

/// Dispatches [`VmProvisioner`] lifecycle calls based on `boat_vms.vm_tier`:
/// - `bot_home` → [`FirecrackerHostProvisioner`] (Tier 1 Always-On Bot Home)
/// - `cloud_workspace` → [`Ec2VmProvisioner`] (Tier 2 Credit-Metered Cloud Workspace)
/// - `desktop` → rejected (user-managed local machine)
pub struct TierRouterProvisioner {
    resolver: Arc<dyn VmTierResolver>,
    bot_home: Arc<dyn VmProvisioner>,
    cloud_workspace: Arc<dyn VmProvisioner>,
}

impl TierRouterProvisioner {
    pub fn new(
        resolver: Arc<dyn VmTierResolver>,
        bot_home: Arc<dyn VmProvisioner>,
        cloud_workspace: Arc<dyn VmProvisioner>,
    ) -> Self {
        Self {
            resolver,
            bot_home,
            cloud_workspace,
        }
    }

    async fn target(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<&Arc<dyn VmProvisioner>> {
        match self.resolver.resolve_tier(tenant_id, vm_id).await? {
            VmTier::BotHome => Ok(&self.bot_home),
            VmTier::CloudWorkspace => Ok(&self.cloud_workspace),
            VmTier::Desktop => Err(Error::invalid(
                "desktop machines are user-managed and cannot be cloud-provisioned",
            )),
        }
    }
}

#[async_trait]
impl VmProvisioner for TierRouterProvisioner {
    async fn start_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.target(tenant_id, vm_id)
            .await?
            .start_vm(tenant_id, vm_id)
            .await
    }

    async fn describe_vm(&self, tenant: TenantId, vm: Uuid) -> Result<Option<VmSeen>> {
        self.target(tenant, vm).await?.describe_vm(tenant, vm).await
    }

    async fn resume_vm(&self, tenant: TenantId, vm: Uuid, instance: &str) -> Result<()> {
        self.target(tenant, vm).await?.resume_vm(tenant, vm, instance).await
    }

    async fn stop_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.target(tenant_id, vm_id)
            .await?
            .stop_vm(tenant_id, vm_id)
            .await
    }

    async fn terminate_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        self.target(tenant_id, vm_id)
            .await?
            .terminate_vm(tenant_id, vm_id)
            .await
    }

    async fn list_running_all(&self) -> Result<Option<Vec<(TenantId, Uuid)>>> {
        let mut seen = HashSet::new();
        let mut merged = Vec::new();
        let mut any_supported = false;
        for prov in [&self.bot_home, &self.cloud_workspace] {
            if let Some(list) = prov.list_running_all().await? {
                any_supported = true;
                for pair in list {
                    if seen.insert(pair) {
                        merged.push(pair);
                    }
                }
            }
        }
        Ok(any_supported.then_some(merged))
    }

    fn launches_machines(&self) -> bool {
        self.bot_home.launches_machines() || self.cloud_workspace.launches_machines()
    }

    fn region(&self) -> Option<String> {
        self.cloud_workspace
            .region()
            .or_else(|| self.bot_home.region())
    }

    fn kicad_version(&self) -> Option<String> {
        self.cloud_workspace.kicad_version()
    }

    fn refusal(&self, tier: VmTier) -> Option<&'static str> {
        match tier {
            VmTier::BotHome => self.bot_home.refusal(tier),
            VmTier::CloudWorkspace => self.cloud_workspace.refusal(tier),
            VmTier::Desktop => None,
        }
    }
}

/// Persisted generation & manifest revision store backed by `boat_vms`.
#[async_trait]
pub trait WorkspaceGenerationStore: Send + Sync {
    /// Atomically advance `workspace_generation` from `expected_generation` to
    /// `expected_generation + 1`, returning `(new_generation, s3_manifest_rev)`.
    async fn advance_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<(i64, i64)>;

    /// Persist a newly committed `s3_manifest_rev` after save-and-drain.
    async fn record_confirmed_manifest(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        manifest_rev: i64,
    ) -> Result<()>;
}

/// Tenant-RLS-backed [`WorkspaceGenerationStore`] operating on `boat_vms`.
pub struct DbWorkspaceGenerationStore {
    db: Db,
}

impl DbWorkspaceGenerationStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl WorkspaceGenerationStore for DbWorkspaceGenerationStore {
    async fn advance_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<(i64, i64)> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "UPDATE boat_vms \
             SET workspace_generation = workspace_generation + 1 \
             WHERE tenant_id = $1 AND id = $2 AND workspace_generation = $3 \
             RETURNING workspace_generation, s3_manifest_rev",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(expected_generation)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {expected_generation})"
            )));
        };
        let next_gen: i64 = row.get("workspace_generation");
        let manifest_rev: i64 = row.get("s3_manifest_rev");
        tx.commit().await?;
        Ok((next_gen, manifest_rev))
    }

    async fn record_confirmed_manifest(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        manifest_rev: i64,
    ) -> Result<()> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        sqlx::query(
            "UPDATE boat_vms \
             SET s3_manifest_rev = GREATEST(s3_manifest_rev, $3) \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(manifest_rev)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// In-memory [`WorkspaceGenerationStore`] for unit tests.
#[derive(Default)]
pub struct InMemoryWorkspaceGenerationStore {
    pub state: Mutex<HashMap<(TenantId, Uuid), (i64, i64)>>,
}

#[async_trait]
impl WorkspaceGenerationStore for InMemoryWorkspaceGenerationStore {
    async fn advance_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<(i64, i64)> {
        let mut map = self.state.lock().await;
        let entry = map.entry((tenant_id, vm_id)).or_insert((1, 0));
        if entry.0 != expected_generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                expected_generation, entry.0
            )));
        }
        entry.0 += 1;
        Ok(*entry)
    }

    async fn record_confirmed_manifest(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        manifest_rev: i64,
    ) -> Result<()> {
        let mut map = self.state.lock().await;
        let entry = map.entry((tenant_id, vm_id)).or_insert((1, 0));
        if manifest_rev > entry.1 {
            entry.1 = manifest_rev;
        }
        Ok(())
    }
}

/// Result of a platform-funded 60-second guest save-and-drain checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CheckpointOutcome {
    Committed {
        manifest_rev: i64,
        duration_secs: i64,
    },
    Failed {
        last_confirmed_manifest_rev: i64,
        reason: String,
        /// `true` when the workspace remains reachable for manual retry/export
        /// while paid billing stays paused (`0 credits`).
        workspace_reachable: bool,
    },
}

/// Archive of unsaved workspace files exported from a reachable guest during
/// failed-save recovery while paid billing is paused (`0 credits`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceExportBundle {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub generation: i64,
}

/// Initiates a guest-driven S3 autosave + manifest commit during the free 60s
/// save-and-drain window before stopping the VM, and optionally exports unsaved
/// files while reachable after a failed save.
#[async_trait]
pub trait GuestCheckpointCoordinator: Send + Sync {
    async fn initiate_checkpoint(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        budget_secs: i64,
    ) -> Result<CheckpointOutcome>;

    async fn export_unsaved_files(
        &self,
        _tenant_id: TenantId,
        _vm_id: Uuid,
        _generation: i64,
    ) -> Result<WorkspaceExportBundle> {
        Err(Error::conflict(
            "manual workspace export is not supported by this checkpoint coordinator",
        ))
    }
}

/// Production [`GuestCheckpointCoordinator`] that sends `POST /workspace/checkpoint`
/// directly to the running Cloud Workspace guest over the authenticated mTLS
/// [`TunnelRegistry`] (`HubClient` channel) within the 60s free save-and-drain budget.
pub struct RelayTunnelCheckpointCoordinator {
    registry: TunnelRegistry,
    readiness_gate: crate::mtls_server::ReadinessGate,
}

impl RelayTunnelCheckpointCoordinator {
    pub fn new(
        registry: TunnelRegistry,
        readiness_gate: crate::mtls_server::ReadinessGate,
    ) -> Self {
        Self {
            registry,
            readiness_gate,
        }
    }
}

#[async_trait]
impl GuestCheckpointCoordinator for RelayTunnelCheckpointCoordinator {
    async fn initiate_checkpoint(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        budget_secs: i64,
    ) -> Result<CheckpointOutcome> {
        let last_confirmed = self
            .readiness_gate
            .snapshot(tenant_id, vm_id)
            .confirmed_manifest_rev;
        Ok(crate::hub_client::request_guest_checkpoint(
            &self.registry,
            tenant_id,
            vm_id,
            generation,
            last_confirmed,
            budget_secs,
        )
        .await)
    }

    async fn export_unsaved_files(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Result<WorkspaceExportBundle> {
        crate::hub_client::request_guest_export(&self.registry, tenant_id, vm_id, generation).await
    }
}

/// Default no-op checkpoint coordinator for tests/mocks that immediately
/// commits the next manifest revision.
pub struct ImmediateCheckpointCoordinator;

#[async_trait]
impl GuestCheckpointCoordinator for ImmediateCheckpointCoordinator {
    async fn initiate_checkpoint(
        &self,
        _tenant_id: TenantId,
        _vm_id: Uuid,
        _generation: i64,
        _budget_secs: i64,
    ) -> Result<CheckpointOutcome> {
        Ok(CheckpointOutcome::Committed {
            manifest_rev: 1,
            duration_secs: 1,
        })
    }
}

/// Result returned by [`WorkspaceLifecycleController::sleep_cloud_workspace_free_drain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SleepDrainResult {
    pub snapshot: crate::mtls_server::ReadinessSnapshot,
    pub checkpoint: CheckpointOutcome,
    /// `true` if the underlying VM was stopped; `false` when checkpoint failed
    /// and the workspace was kept reachable (with `billing_active = false`) for
    /// manual retry/export.
    pub stopped: bool,
}

/// Coordinates user-initiated Cloud Workspace wake and free-drain sleep commands
/// through a shared [`crate::mtls_server::ReadinessGate`], [`VmProvisioner`],
/// persisted [`WorkspaceGenerationStore`], and [`GuestCheckpointCoordinator`].
pub struct WorkspaceLifecycleController {
    provisioner: Arc<dyn VmProvisioner>,
    readiness_gate: crate::mtls_server::ReadinessGate,
    generation_store: Arc<dyn WorkspaceGenerationStore>,
    checkpoint: Arc<dyn GuestCheckpointCoordinator>,
    latest_drain: std::sync::Mutex<HashMap<(TenantId, Uuid, i64), SleepDrainResult>>,
}

impl WorkspaceLifecycleController {
    /// Default constructor using in-memory generation store + immediate checkpoint (tests).
    pub fn new(
        provisioner: Arc<dyn VmProvisioner>,
        readiness_gate: crate::mtls_server::ReadinessGate,
    ) -> Self {
        Self::with_store_and_checkpoint(
            provisioner,
            readiness_gate,
            Arc::new(InMemoryWorkspaceGenerationStore::default()),
            Arc::new(ImmediateCheckpointCoordinator),
        )
    }

    /// Production constructor wiring persisted `boat_vms` generation store and
    /// [`RelayTunnelCheckpointCoordinator`] over the live mTLS [`TunnelRegistry`].
    pub fn production(
        db: Db,
        provisioner: Arc<dyn VmProvisioner>,
        readiness_gate: crate::mtls_server::ReadinessGate,
        registry: TunnelRegistry,
    ) -> Self {
        let checkpoint = Arc::new(RelayTunnelCheckpointCoordinator::new(
            registry,
            readiness_gate.clone(),
        ));
        Self::with_store_and_checkpoint(
            provisioner,
            readiness_gate,
            Arc::new(DbWorkspaceGenerationStore::new(db)),
            checkpoint,
        )
    }

    /// Production constructor wiring persisted `boat_vms` generation store and
    /// real guest checkpoint coordinator.
    pub fn with_store_and_checkpoint(
        provisioner: Arc<dyn VmProvisioner>,
        readiness_gate: crate::mtls_server::ReadinessGate,
        generation_store: Arc<dyn WorkspaceGenerationStore>,
        checkpoint: Arc<dyn GuestCheckpointCoordinator>,
    ) -> Self {
        Self {
            provisioner,
            readiness_gate,
            generation_store,
            checkpoint,
            latest_drain: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Return the server-confirmed readiness snapshot (never exposes `attempt_nonce`).
    pub fn status(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> crate::mtls_server::ReadinessSnapshot {
        self.readiness_gate.snapshot(tenant_id, vm_id)
    }

    /// Return the latest save-and-drain checkpoint outcome & confirmed stop state
    /// for `(tenant_id, vm_id, generation)` so Portal `GET` requests can render
    /// Retry after refresh or final receipt after confirmed stop.
    pub fn latest_drain_outcome(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Option<SleepDrainResult> {
        self.latest_drain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(tenant_id, vm_id, generation))
            .cloned()
    }

    /// Launch a Cloud Workspace whose new `generation` and credit reservation were
    /// already persisted atomically by `WorkspaceCreditLedger::wake_reserve_generation`.
    pub async fn start_reserved_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        persisted_generation: i64,
        expected_manifest_rev: i64,
    ) -> Result<crate::mtls_server::ReadinessSnapshot> {
        self.readiness_gate.begin_generation(
            tenant_id,
            vm_id,
            persisted_generation,
            expected_manifest_rev,
        );
        if let Err(err) = self.provisioner.start_vm(tenant_id, vm_id).await {
            self.readiness_gate.begin_save_and_drain(tenant_id, vm_id);
            return Err(err);
        }
        Ok(self.readiness_gate.snapshot(tenant_id, vm_id))
    }

    /// Atomically persist `workspace_generation + 1` in `WorkspaceGenerationStore`
    /// (guarding on `expected_generation`), advance the readiness gate to `Hydrating`
    /// (`billing_active = false`), and start the VM via the provisioner.
    pub async fn wake_cloud_workspace(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
        expected_manifest_rev: i64,
    ) -> Result<crate::mtls_server::ReadinessSnapshot> {
        let cur = self.readiness_gate.snapshot(tenant_id, vm_id);
        if cur.workspace_generation != expected_generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                expected_generation, cur.workspace_generation
            )));
        }
        let (next_gen, persisted_rev) = self
            .generation_store
            .advance_generation(tenant_id, vm_id, expected_generation)
            .await?;
        let manifest_rev = expected_manifest_rev.max(persisted_rev);
        self.start_reserved_generation(tenant_id, vm_id, next_gen, manifest_rev)
            .await
    }

    /// Put a Cloud Workspace to sleep via the platform-funded 60s save-and-drain
    /// window (`0 credits`):
    /// 1. Immediately stops paid billing in [`crate::mtls_server::ReadinessGate`]
    ///    (`billing_active = false`, `phase = SaveDrain`).
    /// 2. Initiates a guest checkpoint (`budget_secs = 60`) BEFORE stopping the VM.
    /// 3. If checkpoint succeeds, persists `manifest_rev` and stops the VM.
    /// 4. If checkpoint fails while reachable, does NOT stop the VM so the user
    ///    can manually retry/export while paid billing stays paused.
    pub async fn sleep_cloud_workspace_free_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<SleepDrainResult> {
        let cur = self.readiness_gate.snapshot(tenant_id, vm_id);
        if cur.workspace_generation != expected_generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                expected_generation, cur.workspace_generation
            )));
        }
        self.readiness_gate.begin_save_and_drain(tenant_id, vm_id);
        let outcome = self
            .checkpoint
            .initiate_checkpoint(tenant_id, vm_id, expected_generation, 60)
            .await?;

        let stopped = match &outcome {
            CheckpointOutcome::Committed { manifest_rev, .. } => {
                self.generation_store
                    .record_confirmed_manifest(tenant_id, vm_id, *manifest_rev)
                    .await?;
                self.provisioner.stop_vm(tenant_id, vm_id).await?;
                self.readiness_gate
                    .mark_asleep(tenant_id, vm_id, Some(*manifest_rev));
                true
            }
            CheckpointOutcome::Failed {
                workspace_reachable: true,
                ..
            } => {
                // Keep workspace reachable for manual retry/export; billing remains paused.
                false
            }
            CheckpointOutcome::Failed {
                workspace_reachable: false,
                ..
            } => {
                self.provisioner.stop_vm(tenant_id, vm_id).await?;
                self.readiness_gate.mark_asleep(tenant_id, vm_id, None);
                true
            }
        };

        let result = SleepDrainResult {
            snapshot: self.readiness_gate.snapshot(tenant_id, vm_id),
            checkpoint: outcome,
            stopped,
        };
        self.latest_drain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((tenant_id, vm_id, expected_generation), result.clone());
        Ok(result)
    }

    /// Export unsaved workspace files from a reachable guest while paid billing
    /// is paused (`SaveDrain` after a failed checkpoint).
    pub async fn export_unsaved_files(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<WorkspaceExportBundle> {
        let cur = self.readiness_gate.snapshot(tenant_id, vm_id);
        if cur.workspace_generation != expected_generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                expected_generation, cur.workspace_generation
            )));
        }
        if cur.billing_active {
            return Err(Error::conflict(
                "pause billing via Sleep before exporting unsaved recovery files",
            ));
        }
        self.checkpoint
            .export_unsaved_files(tenant_id, vm_id, expected_generation)
            .await
    }
}

/// Compute the exact ready-second cursor at which the current active reservation
/// exhausts its `reserved_microcredits`, accounting for both:
/// - `prior_billed_secs_in_reservation`: closed paid intervals already billed
///   against the SAME active reservation across reconnects, and
/// - `open_interval_start_sec`: the start cursor of the currently open paid interval
///   (so prior sponsors' pre-handoff seconds are excluded).
pub fn compute_reservation_cap_cursor(
    reserved_microcredits: i64,
    rate_microcredits_per_sec: i64,
    open_interval_start_sec: i64,
    prior_billed_secs_in_reservation: i64,
) -> i64 {
    if rate_microcredits_per_sec <= 0 || reserved_microcredits <= 0 {
        return open_interval_start_sec;
    }
    let total_budget_secs = reserved_microcredits / rate_microcredits_per_sec;
    let remaining_for_open = (total_budget_secs - prior_billed_secs_in_reservation.max(0)).max(0);
    open_interval_start_sec.saturating_add(remaining_for_open)
}

/// Summary of one periodic metering tick executed by [`WorkspaceMeterRuntime`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeterTickReport {
    pub advanced_workspaces: usize,
    pub cap_drained_workspaces: usize,
}

type WorkspaceLockMap = HashMap<(TenantId, Uuid), Arc<Mutex<()>>>;

/// Periodic live metering runtime that advances `ReadinessGate::advance_ready_cursor`
/// for all active ready workspaces and automatically triggers free 60s save-and-drain
/// (`WorkspaceCreditLedger::trigger_save_and_drain` +
/// `WorkspaceLifecycleController::sleep_cloud_workspace_free_drain`) on cap exhaustion,
/// plus records free 10-minute `idle_grace` windows.
pub struct WorkspaceMeterRuntime {
    db: Db,
    readiness_gate: crate::mtls_server::ReadinessGate,
    controller: Arc<WorkspaceLifecycleController>,
    workspace_locks: Mutex<WorkspaceLockMap>,
}

impl WorkspaceMeterRuntime {
    pub fn new(
        db: Db,
        readiness_gate: crate::mtls_server::ReadinessGate,
        controller: Arc<WorkspaceLifecycleController>,
    ) -> Self {
        Self {
            db,
            readiness_gate,
            controller,
            workspace_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Expose the latest save-and-drain checkpoint outcome & confirmed stop state
    /// keyed by `(tenant_id, vm_id, generation)` for Portal `GET` projections.
    pub fn latest_drain_outcome(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
    ) -> Option<SleepDrainResult> {
        self.controller
            .latest_drain_outcome(tenant_id, vm_id, generation)
    }

    async fn workspace_lock(&self, tenant_id: TenantId, vm_id: Uuid) -> Arc<Mutex<()>> {
        let mut guard = self.workspace_locks.lock().await;
        guard
            .entry((tenant_id, vm_id))
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Serialized command entry point for launching a workspace whose generation
    /// and credit reservation were atomically persisted via `wake_reserve_generation`.
    pub async fn start_reserved_generation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        persisted_generation: i64,
        expected_manifest_rev: i64,
    ) -> Result<crate::mtls_server::ReadinessSnapshot> {
        let lock = self.workspace_lock(tenant_id, vm_id).await;
        let _guard = lock.lock().await;
        self.controller
            .start_reserved_generation(tenant_id, vm_id, persisted_generation, expected_manifest_rev)
            .await
    }

    /// Verify that the currently active reservation for `(tenant_id, vm_id, generation)`
    /// matches `expected_reservation_id` (when supplied), returning `Error::conflict`
    /// if a concurrent handoff or drain changed it before the lock was acquired.
    async fn verify_expected_reservation(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        expected_reservation_id: Option<Uuid>,
    ) -> Result<()> {
        let Some(expected) = expected_reservation_id else {
            return Ok(());
        };
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let active_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM workspace_generation_reservations \
             WHERE tenant_id = $1 AND vm_id = $2 AND generation = $3 AND status = 'active'",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        if active_id != Some(expected) {
            return Err(Error::conflict(
                "workspace reservation changed; refresh billing status and retry",
            ));
        }
        Ok(())
    }

    /// Serialized command entry point for user-initiated Sleep or Retry Save-and-Drain:
    /// validates `expected_generation` and optional `expected_reservation_id` under the
    /// workspace lock, reads the authoritative cursor without manufacturing a paid second
    /// on immediate sleep, initiates the 60s free guest checkpoint, and releases the
    /// generation reservation on stop.
    pub async fn sleep_or_retry_drain(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
        expected_reservation_id: Option<Uuid>,
        sponsor_user_id: Option<Uuid>,
    ) -> Result<SleepDrainResult> {
        let lock = self.workspace_lock(tenant_id, vm_id).await;
        let _guard = lock.lock().await;
        let snap = self.readiness_gate.snapshot(tenant_id, vm_id);
        if snap.workspace_generation != expected_generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                expected_generation, snap.workspace_generation
            )));
        }
        self.verify_expected_reservation(
            tenant_id,
            vm_id,
            expected_generation,
            expected_reservation_id,
        )
        .await?;

        let drain_started = std::time::Instant::now();
        let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(self.db.clone());
        let drain_transition_id: Option<Uuid> = if snap.cursor_ready_secs > 0 {
            ledger
                .trigger_save_and_drain(
                    tenant_id,
                    vm_id,
                    expected_generation,
                    tenant_id,
                    sponsor_user_id,
                    snap.cursor_ready_secs,
                )
                .await
                .ok()
                .map(|o| o.save_drain_interval.transition_id)
        } else {
            // Immediate sleep before any paid ready second elapsed: record free
            // save_drain without manufacturing a billed second.
            ledger
                .record_free_interval(
                    tenant_id,
                    vm_id,
                    expected_generation,
                    tenant_id,
                    sponsor_user_id,
                    crate::credit_ledger::IntervalKind::SaveDrain,
                    OffsetDateTime::now_utc(),
                    None,
                )
                .await
                .ok()
                .map(|i| i.transition_id)
        };
        let result = self
            .controller
            .sleep_cloud_workspace_free_drain(tenant_id, vm_id, expected_generation)
            .await?;
        if let Some(tid) = drain_transition_id {
            let wall_secs = match &result.checkpoint {
                CheckpointOutcome::Committed { duration_secs, .. } => (*duration_secs).max(0),
                CheckpointOutcome::Failed { .. } => drain_started.elapsed().as_secs() as i64,
            };
            let _ = ledger
                .complete_save_and_drain(
                    tenant_id,
                    vm_id,
                    expected_generation,
                    tid,
                    wall_secs,
                )
                .await;
        }
        if result.stopped {
            ledger
                .release_generation_reservation(tenant_id, vm_id, expected_generation)
                .await?;
        }
        Ok(result)
    }

    /// Serialized command entry point for exporting unsaved workspace files
    /// from a reachable guest after a failed save-and-drain checkpoint.
    pub async fn export_unsaved_files(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        expected_generation: i64,
    ) -> Result<WorkspaceExportBundle> {
        let lock = self.workspace_lock(tenant_id, vm_id).await;
        let _guard = lock.lock().await;
        self.controller
            .export_unsaved_files(tenant_id, vm_id, expected_generation)
            .await
    }

    /// Serialized command entry point for atomic sponsor handoff (self-takeover)
    /// synchronized against periodic ticks and disconnects for the same workspace.
    /// Reads the authoritative `cursor_ready_secs` and validates `expected_reservation_id`
    /// under the workspace lock instead of trusting a caller-supplied cursor.
    pub async fn handoff_sponsor_with_reservation(
        &self,
        req: &crate::credit_ledger::SponsorHandoffWithReservationRequest,
        expected_reservation_id: Option<Uuid>,
    ) -> Result<crate::credit_ledger::SponsorHandoffWithReservationOutcome> {
        let lock = self.workspace_lock(req.tenant_id, req.vm_id).await;
        let _guard = lock.lock().await;
        let snap = self.readiness_gate.snapshot(req.tenant_id, req.vm_id);
        if snap.workspace_generation != req.generation {
            return Err(Error::conflict(format!(
                "workspace generation changed (expected {}, current {})",
                req.generation, snap.workspace_generation
            )));
        }
        self.verify_expected_reservation(
            req.tenant_id,
            req.vm_id,
            req.generation,
            expected_reservation_id,
        )
        .await?;
        let mut authoritative_req = req.clone();
        authoritative_req.cursor_handoff_sec = snap.cursor_ready_secs;
        let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(self.db.clone());
        ledger
            .handoff_sponsor_with_reservation(&authoritative_req)
            .await
    }

    /// Execute one periodic metering tick (`delta_secs` > 0) across all active
    /// ready Cloud Workspaces.
    pub async fn tick_once(&self, delta_secs: i64) -> Result<MeterTickReport> {
        let active = self.readiness_gate.active_ready_workspaces();
        let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(self.db.clone());
        let mut report = MeterTickReport::default();

        for (tenant_id, vm_id, snap) in active {
            let lock = self.workspace_lock(tenant_id, vm_id).await;
            let _guard = lock.lock().await;

            // Load the active reservation, the open paid interval's cursor_start_sec,
            // AND any closed paid seconds already billed under this SAME active
            // reservation (across reconnects, excluding prior sponsors before handoff).
            let budget: Option<(i64, Option<Uuid>, i64, i64)> =
                match self.db.tenant_tx(tenant_id).await {
                    Ok(mut tx) => {
                        let row = sqlx::query(
                            "SELECT r.reserved_microcredits, \
                                    r.sponsor_user_id, \
                                    i.cursor_start_sec, \
                                    COALESCE(( \
                                      SELECT SUM(c.cursor_end_sec - c.cursor_start_sec) \
                                        FROM workspace_meter_intervals c \
                                       WHERE c.tenant_id = r.tenant_id \
                                         AND c.vm_id = r.vm_id \
                                         AND c.generation = r.generation \
                                         AND c.kind = 'paid' \
                                         AND c.cursor_end_sec IS NOT NULL \
                                         AND c.sponsor_user_id IS NOT DISTINCT FROM r.sponsor_user_id \
                                         AND c.wall_started_at >= r.created_at \
                                    ), 0)::bigint AS prior_billed_secs \
                             FROM workspace_generation_reservations r \
                             JOIN workspace_meter_intervals i \
                               ON i.tenant_id = r.tenant_id \
                              AND i.vm_id = r.vm_id \
                              AND i.generation = r.generation \
                              AND i.kind = 'paid' \
                              AND i.cursor_end_sec IS NULL \
                             WHERE r.tenant_id = $1 AND r.vm_id = $2 AND r.generation = $3 \
                               AND r.status = 'active'",
                        )
                        .bind(tenant_id.0)
                        .bind(vm_id)
                        .bind(snap.workspace_generation)
                        .fetch_optional(&mut *tx)
                        .await
                        .ok()
                        .flatten();
                        let _ = tx.commit().await;
                        row.map(|r| {
                            (
                                r.get::<i64, _>("reserved_microcredits"),
                                r.get::<Option<Uuid>, _>("sponsor_user_id"),
                                r.get::<i64, _>("cursor_start_sec"),
                                r.get::<i64, _>("prior_billed_secs"),
                            )
                        })
                    }
                    Err(_) => None,
                };

            let Some((
                reserved_microcredits,
                sponsor_user_id,
                interval_start_sec,
                prior_billed_secs,
            )) = budget
            else {
                // No active reservation + open paid interval: do not advance paid cursor.
                continue;
            };

            let cur_cursor = self
                .readiness_gate
                .snapshot(tenant_id, vm_id)
                .cursor_ready_secs;
            let cap_cursor = compute_reservation_cap_cursor(
                reserved_microcredits,
                crate::credit_ledger::STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC,
                interval_start_sec,
                prior_billed_secs,
            );
            let remaining_secs = (cap_cursor - cur_cursor).max(0);
            let clamped_delta = delta_secs.min(remaining_secs);

            let new_cursor = if clamped_delta > 0 {
                match self
                    .readiness_gate
                    .advance_ready_cursor(tenant_id, vm_id, clamped_delta)
                {
                    Ok(c) => {
                        report.advanced_workspaces += 1;
                        c
                    }
                    Err(_) => continue,
                }
            } else {
                cur_cursor
            };

            if new_cursor >= cap_cursor {
                let drain_started = std::time::Instant::now();
                let drain_tid = ledger
                    .trigger_save_and_drain(
                        tenant_id,
                        vm_id,
                        snap.workspace_generation,
                        tenant_id,
                        sponsor_user_id,
                        cap_cursor,
                    )
                    .await
                    .ok()
                    .map(|o| o.save_drain_interval.transition_id);
                let drain = self
                    .controller
                    .sleep_cloud_workspace_free_drain(
                        tenant_id,
                        vm_id,
                        snap.workspace_generation,
                    )
                    .await;
                if let (Some(tid), Ok(ref d)) = (drain_tid, &drain) {
                    let wall_secs = match &d.checkpoint {
                        CheckpointOutcome::Committed { duration_secs, .. } => {
                            (*duration_secs).max(0)
                        }
                        CheckpointOutcome::Failed { .. } => {
                            drain_started.elapsed().as_secs() as i64
                        }
                    };
                    let _ = ledger
                        .complete_save_and_drain(
                            tenant_id,
                            vm_id,
                            snap.workspace_generation,
                            tid,
                            wall_secs,
                        )
                        .await;
                }
                if matches!(drain, Ok(ref d) if d.stopped) {
                    ledger
                        .release_generation_reservation(
                            tenant_id,
                            vm_id,
                            snap.workspace_generation,
                        )
                        .await?;
                }
                report.cap_drained_workspaces += 1;
            }
        }
        Ok(report)
    }

    /// Record a free 10-minute `idle_grace` window in the ledger (`0 credits`).
    pub async fn record_idle_grace(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        generation: i64,
        sponsor_user_id: Option<Uuid>,
        wall_started_at: OffsetDateTime,
        wall_ended_at: Option<OffsetDateTime>,
    ) -> Result<crate::credit_ledger::MeterInterval> {
        let ledger = crate::credit_ledger::WorkspaceCreditLedger::new(self.db.clone());
        ledger
            .record_free_interval(
                tenant_id,
                vm_id,
                generation,
                tenant_id,
                sponsor_user_id,
                crate::credit_ledger::IntervalKind::IdleGrace,
                wall_started_at,
                wall_ended_at,
            )
            .await
    }

    /// Spawn the background periodic ready-second metering loop.
    pub fn spawn(
        self: Arc<Self>,
        tick_interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let delta_secs = tick_interval.as_secs().max(1) as i64;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Err(err) = self.tick_once(delta_secs).await {
                    tracing::warn!(error = %err, "workspace meter tick failed");
                }
            }
        })
    }
}

/// Persist a usage record inside the caller's tenant-scoped transaction and
/// emit it to the configured `UsageMeterSink`.
pub async fn record_usage_in_tx(
    tx: &mut bp_ent_core::Tx,
    sink: &dyn UsageMeterSink,
    usage: &UsageRecord,
) -> Result<()> {
    // Guard stops, reconciliation and deletion also pass through here.
    // A credit-backed boot uses its readiness ledger exclusively.
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM workspace_generation_reservations
          WHERE tenant_id=$1 AND vm_id=$2 AND status='active')",
    )
    .bind(usage.tenant_id.0)
    .bind(usage.vm_id)
    .fetch_one(&mut **tx)
    .await?
    {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO boat_vm_usage_records \
         (id, tenant_id, vm_id, started_at, stopped_at, duration_seconds, idempotency_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
    )
    .bind(usage.id)
    .bind(usage.tenant_id.0)
    .bind(usage.vm_id)
    .bind(usage.started_at)
    .bind(usage.stopped_at)
    .bind(usage.duration_seconds)
    .bind(&usage.idempotency_key)
    .execute(&mut **tx)
    .await?;

    sink.record_usage(usage).await?;
    Ok(())
}

/// Background reaper sweep: stops running Boat VMs whose `last_active_at` is
/// older than `idle_timeout`, emits `UsageRecord`s, and appends audit events.
async fn reap_single_idle_vm(
    db: &Db,
    tenant: TenantId,
    vm_id: Uuid,
    cutoff: OffsetDateTime,
    provisioner: &Arc<dyn VmProvisioner>,
    sink: &Arc<dyn UsageMeterSink>,
    idle_timeout: std::time::Duration,
) -> Result<bool> {
    let mut tx = db.tenant_tx(tenant).await?;
    let row = sqlx::query(
        "SELECT started_at FROM boat_vms \
         WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud' AND state = 'running' \
           AND NOT always_on AND vm_tier <> 'bot_home' AND last_active_at < $3 \
           AND NOT EXISTS ( \
             SELECT 1 FROM workspace_generation_reservations r \
              WHERE r.tenant_id = boat_vms.tenant_id AND r.vm_id = boat_vms.id \
           ) \
           AND NOT EXISTS ( \
             SELECT 1 FROM workspace_meter_intervals i \
              WHERE i.tenant_id = boat_vms.tenant_id AND i.vm_id = boat_vms.id \
                AND (i.kind <> 'outage' OR i.sponsor_user_id IS NOT NULL) \
           ) \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .bind(cutoff)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };

    let started_at: Option<OffsetDateTime> = row.get("started_at");
    let now = OffsetDateTime::now_utc();

    provisioner.stop_vm(tenant, vm_id).await?;
    sqlx::query(
        "UPDATE boat_vms SET state = 'stopped', started_at = NULL, stopped_at = $3 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(vm_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    if let Some(start) = started_at {
        let usage = UsageRecord::new(tenant, vm_id, start, now)?;
        record_usage_in_tx(&mut tx, sink.as_ref(), &usage).await?;
    }

    audit::append_system(
        &mut tx,
        tenant,
        "relay-reaper",
        "boat_vm.idle_stopped",
        &format!("vm:{vm_id}"),
        serde_json::json!({ "idle_timeout_secs": idle_timeout.as_secs() }),
    )
    .await?;

    tx.commit().await?;
    Ok(true)
}

/// How long a hub that keeps saying it is busy is kept running with nobody
/// attached, counted from the first time the reaper spared it (that is, from one
/// idle timeout after the last client traffic). Past it the hub is stopped like
/// any idle one: a stuck turn, or a hub that always claims work, must not run a
/// machine for ever. Kept in memory, so a restart of this server starts it anew.
pub const BUSY_CEILING: std::time::Duration = std::time::Duration::from_secs(12 * 60 * 60);

/// Two spared sweeps further apart than the idle timeout plus this belong to
/// different stretches of work: client traffic moved the idle clock in between.
const BUSY_STREAK_SLACK: std::time::Duration = std::time::Duration::from_secs(5 * 60);

type BusySparedMap = std::collections::HashMap<(Uuid, Uuid), (std::time::Instant, std::time::Instant)>;

/// (tenant, vm) → when the reaper first, and last, spared it for being busy.
static BUSY_SPARED: std::sync::LazyLock<std::sync::Mutex<BusySparedMap>> =
    std::sync::LazyLock::new(Default::default);

/// Whether an idle VM is spared this sweep because the hub on it says its agents
/// are working. Asked only of a VM about to be stopped. When spared, its idle
/// clock is moved so the question is put again one idle timeout later.
async fn spared_as_busy(
    db: &Db,
    registry: &TunnelRegistry,
    tenant: TenantId,
    vm_id: Uuid,
    idle_timeout: std::time::Duration,
    ceiling: std::time::Duration,
) -> bool {
    let key = (tenant.0, vm_id);
    let busy = crate::hub_client::hub_busy(registry, tenant, vm_id).await;
    if busy == 0 {
        BUSY_SPARED.lock().unwrap().remove(&key);
        return false;
    }
    let now = std::time::Instant::now();
    let first = {
        let mut spared = BUSY_SPARED.lock().unwrap();
        let e = spared.entry(key).or_insert((now, now));
        if now.duration_since(e.1) > idle_timeout + BUSY_STREAK_SLACK {
            e.0 = now;
        }
        e.1 = now;
        e.0
    };
    if now.duration_since(first) >= ceiling {
        BUSY_SPARED.lock().unwrap().remove(&key);
        tracing::info!(%tenant, %vm_id, busy, ceiling_secs = ceiling.as_secs(), "idle VM still says it is busy past the ceiling: stopping it");
        return false;
    }
    let touched = async {
        let mut tx = db.tenant_tx(tenant).await?;
        sqlx::query("UPDATE boat_vms SET last_active_at = now() WHERE tenant_id = $1 AND id = $2 AND state = 'running'")
            .bind(tenant.0)
            .bind(vm_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok::<(), Error>(())
    }
    .await;
    if let Err(err) = touched {
        // The clock could not be moved: stop as usual rather than ask every sweep.
        tracing::warn!(%tenant, %vm_id, error = %err, "could not spare a busy idle VM");
        return false;
    }
    tracing::info!(%tenant, %vm_id, busy, "idle VM not stopped: the hub on it is working");
    true
}

/// Stop every `running` VM whose `last_active_at` exceeds `idle_timeout`,
/// isolating errors per tenant and per VM and immediately severing any active
/// tunnel in `registry`. With a registry, a VM whose hub says its agents are
/// working is spared, up to [`BUSY_CEILING`].
pub async fn reap_idle_vms_with_registry(
    db: &Db,
    provisioner: &Arc<dyn VmProvisioner>,
    sink: &Arc<dyn UsageMeterSink>,
    idle_timeout: std::time::Duration,
    registry: Option<&TunnelRegistry>,
) -> Result<u64> {
    reap_idle_vms_with_busy_ceiling(db, provisioner, sink, idle_timeout, registry, BUSY_CEILING).await
}

/// [`reap_idle_vms_with_registry`] with the busy ceiling given (tests).
#[doc(hidden)]
pub async fn reap_idle_vms_with_busy_ceiling(
    db: &Db,
    provisioner: &Arc<dyn VmProvisioner>,
    sink: &Arc<dyn UsageMeterSink>,
    idle_timeout: std::time::Duration,
    registry: Option<&TunnelRegistry>,
    busy_ceiling: std::time::Duration,
) -> Result<u64> {
    let tenants = db.all_tenants().await?;
    let cutoff =
        OffsetDateTime::now_utc() - time::Duration::seconds(idle_timeout.as_secs() as i64);
    let mut stopped_count = 0u64;

    for tenant in tenants {
        let candidate_ids: Vec<Uuid> = {
            let mut tx = match db.tenant_tx(tenant).await {
                Ok(tx) => tx,
                Err(err) => {
                    tracing::warn!(%tenant, error = %err, "idle VM scan failed for tenant");
                    continue;
                }
            };
            match sqlx::query_scalar(
                "SELECT id FROM boat_vms \
                 WHERE tenant_id = $1 AND kind = 'cloud' AND state = 'running' \
                   AND NOT always_on AND vm_tier <> 'bot_home' AND last_active_at < $2 \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM workspace_generation_reservations r \
                      WHERE r.tenant_id = boat_vms.tenant_id AND r.vm_id = boat_vms.id \
                   ) \
                   AND NOT EXISTS ( \
                     SELECT 1 FROM workspace_meter_intervals i \
                      WHERE i.tenant_id = boat_vms.tenant_id AND i.vm_id = boat_vms.id \
                        AND (i.kind <> 'outage' OR i.sponsor_user_id IS NOT NULL) \
                   )",
            )
            .bind(tenant.0)
            .bind(cutoff)
            .fetch_all(&mut *tx)
            .await
            {
                Ok(ids) => {
                    if let Err(err) = tx.commit().await {
                        tracing::warn!(%tenant, error = %err, "idle VM scan commit failed for tenant");
                        continue;
                    }
                    ids
                }
                Err(err) => {
                    tracing::warn!(%tenant, error = %err, "idle VM scan query failed for tenant");
                    continue;
                }
            }
        };

        for vm_id in candidate_ids {
            if let Some(reg) = registry {
                if spared_as_busy(db, reg, tenant, vm_id, idle_timeout, busy_ceiling).await {
                    continue;
                }
            }
            match reap_single_idle_vm(
                db,
                tenant,
                vm_id,
                cutoff,
                provisioner,
                sink,
                idle_timeout,
            )
            .await
            {
                Ok(true) => {
                    BUSY_SPARED.lock().unwrap().remove(&(tenant.0, vm_id));
                    if let Some(reg) = registry {
                        reg.force_disconnect_vm(tenant, vm_id).await;
                    }
                    stopped_count += 1;
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(%tenant, %vm_id, error = %err, "idle VM reap failed");
                }
            }
        }
    }

    Ok(stopped_count)
}

/// Stop every `running` VM whose `last_active_at` exceeds `idle_timeout`
/// without requiring a [`TunnelRegistry`] handle.
pub async fn reap_idle_vms(
    db: &Db,
    provisioner: &Arc<dyn VmProvisioner>,
    sink: &Arc<dyn UsageMeterSink>,
    idle_timeout: std::time::Duration,
) -> Result<u64> {
    reap_idle_vms_with_registry(db, provisioner, sink, idle_timeout, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn usage_record_idempotency_is_deterministic() {
        let t = TenantId::new();
        let vm = Uuid::new_v4();
        let s = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let e = s + time::Duration::minutes(45);
        let u1 = UsageRecord::new(t, vm, s, e).unwrap();
        let u2 = UsageRecord::new(t, vm, s, e).unwrap();
        assert_eq!(u1.duration_seconds, 2700);
        assert_eq!(u1.idempotency_key, u2.idempotency_key);

        let sink = InMemoryUsageMeterSink::default();
        sink.record_usage(&u1).await.unwrap();
        sink.record_usage(&u2).await.unwrap();
        assert_eq!(sink.records.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn tier_router_dispatches_bot_home_and_cloud_workspace_and_rejects_desktop() {
        let resolver = Arc::new(InMemoryVmTierResolver::default());
        let bot_home = Arc::new(LocalMockProvisioner::tracking());
        let cloud_ws = Arc::new(LocalMockProvisioner::tracking());

        let t = TenantId::new();
        let home_id = Uuid::new_v4();
        let ws_id = Uuid::new_v4();
        let desktop_id = Uuid::new_v4();
        {
            let mut map = resolver.tiers.lock().await;
            map.insert((t, home_id), VmTier::BotHome);
            map.insert((t, ws_id), VmTier::CloudWorkspace);
            map.insert((t, desktop_id), VmTier::Desktop);
        }

        let router = TierRouterProvisioner::new(resolver, bot_home.clone(), cloud_ws.clone());
        router.start_vm(t, home_id).await.unwrap();
        router.start_vm(t, ws_id).await.unwrap();
        assert!(router.start_vm(t, desktop_id).await.is_err());

        assert_eq!(bot_home.actions.lock().await.as_slice(), &[(t, home_id, "start")]);
        assert_eq!(cloud_ws.actions.lock().await.as_slice(), &[(t, ws_id, "start")]);

        let running = router.list_running_all().await.unwrap().unwrap();
        assert_eq!(running.len(), 2);
        assert!(running.contains(&(t, home_id)));
        assert!(running.contains(&(t, ws_id)));

        router.stop_vm(t, ws_id).await.unwrap();
        router.terminate_vm(t, home_id).await.unwrap();
        assert_eq!(router.list_running_all().await.unwrap().unwrap().len(), 0);
    }

    struct FailingReachableCheckpoint;

    #[async_trait]
    impl GuestCheckpointCoordinator for FailingReachableCheckpoint {
        async fn initiate_checkpoint(
            &self,
            _tenant_id: TenantId,
            _vm_id: Uuid,
            _generation: i64,
            _budget_secs: i64,
        ) -> Result<CheckpointOutcome> {
            Ok(CheckpointOutcome::Failed {
                last_confirmed_manifest_rev: 42,
                reason: "S3 manifest upload timed out".into(),
                workspace_reachable: true,
            })
        }
    }

    #[tokio::test]
    async fn workspace_lifecycle_controller_enforces_generation_guard_and_free_drain() {
        let prov = Arc::new(LocalMockProvisioner::tracking());
        let gate = crate::mtls_server::ReadinessGate::new();
        let store = Arc::new(InMemoryWorkspaceGenerationStore::default());
        let ctrl = WorkspaceLifecycleController::with_store_and_checkpoint(
            prov.clone(),
            gate.clone(),
            store.clone(),
            Arc::new(ImmediateCheckpointCoordinator),
        );
        let t = TenantId::new();
        let vm = Uuid::new_v4();

        // Stale generation guard must be rejected.
        assert!(ctrl.wake_cloud_workspace(t, vm, 99, 41).await.is_err());

        // Wake persists generation 2 in store + sets Hydrating with billing_active = false.
        let snap = ctrl.wake_cloud_workspace(t, vm, 1, 41).await.unwrap();
        assert_eq!(snap.workspace_generation, 2);
        assert_eq!(snap.phase, crate::mtls_server::ReadinessPhase::Hydrating);
        assert!(!snap.billing_active);
        assert_eq!(store.state.lock().await.get(&(t, vm)).unwrap().0, 2);

        // Sleep with stale generation 1 is rejected; generation 2 checkpoints then stops
        // and transitions ReadinessGate to Asleep while recording latest_drain_outcome.
        assert!(ctrl.sleep_cloud_workspace_free_drain(t, vm, 1).await.is_err());
        let drained = ctrl.sleep_cloud_workspace_free_drain(t, vm, 2).await.unwrap();
        assert_eq!(
            drained.snapshot.phase,
            crate::mtls_server::ReadinessPhase::Asleep
        );
        assert!(!drained.snapshot.billing_active);
        assert!(drained.stopped);
        assert_eq!(ctrl.latest_drain_outcome(t, vm, 2), Some(drained));

        // Failed checkpoint while reachable keeps VM running (not stopped) with billing paused
        // and records latest_drain_outcome so refresh can show Retry.
        let prov2 = Arc::new(LocalMockProvisioner::tracking());
        let gate2 = crate::mtls_server::ReadinessGate::new();
        let ctrl2 = WorkspaceLifecycleController::with_store_and_checkpoint(
            prov2.clone(),
            gate2.clone(),
            Arc::new(InMemoryWorkspaceGenerationStore::default()),
            Arc::new(FailingReachableCheckpoint),
        );
        ctrl2.start_reserved_generation(t, vm, 3, 42).await.unwrap();
        let failed = ctrl2.sleep_cloud_workspace_free_drain(t, vm, 3).await.unwrap();
        assert!(!failed.stopped);
        assert!(!failed.snapshot.billing_active);
        assert_eq!(
            failed.snapshot.phase,
            crate::mtls_server::ReadinessPhase::SaveDrain
        );
        assert_eq!(
            failed.checkpoint,
            CheckpointOutcome::Failed {
                last_confirmed_manifest_rev: 42,
                reason: "S3 manifest upload timed out".into(),
                workspace_reachable: true,
            }
        );
        assert_eq!(ctrl2.latest_drain_outcome(t, vm, 3), Some(failed));
        // Only "start" was called, never "stop" while workspace is reachable after failed save.
        assert_eq!(prov2.actions.lock().await.as_slice(), &[(t, vm, "start")]);

        // RelayTunnelCheckpointCoordinator reports disconnected workspace cleanly.
        let reg = TunnelRegistry::new();
        let coord = RelayTunnelCheckpointCoordinator::new(reg, gate2.clone());
        let outcome = coord.initiate_checkpoint(t, vm, 3, 60).await.unwrap();
        assert!(matches!(
            outcome,
            CheckpointOutcome::Failed {
                workspace_reachable: false,
                ..
            }
        ));
    }

    #[test]
    fn compute_reservation_cap_cursor_handles_reconnect_and_handoff() {
        let rate = crate::credit_ledger::STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC; // 11,111 µcr/s (~40 cr/hr)
        let reserve_20_cr = 1800 * rate; // 30 ready minutes

        // Reconnect regression: reserve 20 cr (1800s), use 10 ready min [0, 600),
        // disconnect + reconnect opens [600, NULL) under the SAME reservation.
        // Remaining must be 20 ready min (1200s) -> cap_cursor = 1800s.
        let cap_after_reconnect = compute_reservation_cap_cursor(reserve_20_cr, rate, 600, 600);
        assert_eq!(cap_after_reconnect, 1800);

        // Post-handoff: new sponsor reserves 20 cr (1800s) starting at handoff cursor 600s
        // with 0 prior billed seconds under the new reservation -> cap_cursor = 2400s.
        let cap_after_handoff = compute_reservation_cap_cursor(reserve_20_cr, rate, 600, 0);
        assert_eq!(cap_after_handoff, 2400);
    }
}
