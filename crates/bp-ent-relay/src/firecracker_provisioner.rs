//! Tier 1 Always-On Bot Home Firecracker microVM host provisioner.
//!
//! Security & tenancy properties:
//! - Host inventory (`microvm_hosts`) is queried exclusively via the operator
//!   `bp_scheduler` pool (zero `bp_app` privileges).
//! - Each Bot Home runs in a dedicated Firecracker KVM microVM (`1 vCPU`,
//!   `256 MiB` guest RAM, `293 MiB` host reservation incl. VMM overhead)
//!   inside `jailer` with per-VM `chroot`, unique unprivileged UID/GID,
//!   strict `seccomp-bpf` allowlist, `cgroup v2` limits, and ephemeral RAM-key
//!   LUKS2 overlay.
//! - Architecture pinning: `x86_64` bots are placed strictly on `x86_64` hosts
//!   (`r8i` with `NestedVirtualization=enabled`); `arm64` bots are placed on
//!   `arm64` hosts (`r8g.metal-24xl`). Snapshots are never restored across
//!   architectures.
//! - Zero AWS IAM credentials are passed into any guest microVM.

use crate::lifecycle::{VmArch, VmProvisioner};
use async_trait::async_trait;
use bp_ent_core::crypto::{random_token, sha256};
use bp_ent_core::{audit, Db, Error, Result, Secret, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Default Bot Home guest RAM (MiB).
pub const BOT_HOME_GUEST_RAM_MIB: u32 = 256;
/// Host RAM reservation per Bot Home microVM including Firecracker VMM overhead.
pub const BOT_HOME_HOST_RESERVATION_MIB: u32 = 293;
/// Default Bot Home enrollment token TTL (15 minutes).
const ENROLL_TOKEN_TTL_SECS: i64 = 15 * 60;

/// Operator-only Firecracker host inventory record (`microvm_hosts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmHost {
    pub id: Uuid,
    pub aws_instance_id: String,
    pub az: String,
    pub instance_type: String,
    pub arch: VmArch,
    pub nested_virt: bool,
    pub total_ram_mib: i32,
    pub allocated_ram_mib: i32,
    pub max_vms: i32,
    pub active_vms: i32,
    pub state: String,
    /// Host mTLS agent base URL (e.g. `https://10.42.10.15:9443`).
    pub agent_mtls_url: String,
}

/// Hardened Firecracker microVM launch specification sent over mTLS to the host agent.
#[derive(Clone, Serialize)]
pub struct FirecrackerVmSpec {
    pub tenant_id: TenantId,
    pub vm_id: Uuid,
    pub arch: VmArch,
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub cgroup_cpu_quota_us: u32,
    pub cgroup_cpu_period_us: u32,
    pub cgroup_memory_max_mib: u32,
    pub cgroup_pids_max: u32,
    pub blk_iops_limit: u32,
    pub blk_bw_mbps: u32,
    pub net_rate_mbps: u32,
    pub net_burst_mbps: u32,
    pub luks2_ephemeral_overlay: bool,
    #[serde(skip_serializing)]
    pub enrollment_token: Secret<String>,
    pub s3_sync_presigned_url: Option<String>,
}

impl FirecrackerVmSpec {
    /// Build a default hardened Bot Home microVM spec matching the architecture blueprint.
    pub fn bot_home_default(
        tenant_id: TenantId,
        vm_id: Uuid,
        arch: VmArch,
        enrollment_token: Secret<String>,
        s3_sync_presigned_url: Option<String>,
    ) -> Self {
        Self {
            tenant_id,
            vm_id,
            arch,
            vcpu_count: 1,
            mem_size_mib: BOT_HOME_GUEST_RAM_MIB,
            cgroup_cpu_quota_us: 25_000,
            cgroup_cpu_period_us: 100_000,
            cgroup_memory_max_mib: 296,
            cgroup_pids_max: 128,
            blk_iops_limit: 100,
            blk_bw_mbps: 10,
            net_rate_mbps: 25,
            net_burst_mbps: 50,
            luks2_ephemeral_overlay: true,
            enrollment_token,
            s3_sync_presigned_url,
        }
    }
}

/// Operator-only host inventory interface backed by `microvm_hosts` (`bp_scheduler` pool).
#[async_trait]
pub trait MicroVmHostInventory: Send + Sync {
    async fn reserve_host(&self, arch: VmArch, mem_mib: i32) -> Result<MicroVmHost>;
    async fn release_host(&self, host_id: Uuid, mem_mib: i32) -> Result<()>;
    async fn get_host(&self, host_id: Uuid) -> Result<Option<MicroVmHost>>;
    async fn list_active_hosts(&self) -> Result<Vec<MicroVmHost>>;
}

/// Real PostgreSQL host inventory using the dedicated `bp_scheduler` pool.
/// Never uses `bp_app` (which has zero privileges on `microvm_hosts`).
pub struct PgSchedulerHostInventory {
    scheduler_pool: PgPool,
    agent_port: u16,
}

impl PgSchedulerHostInventory {
    /// Wrap an existing `PgPool` after verifying it is NOT `bp_app` and NOT a superuser.
    pub async fn new(scheduler_pool: PgPool, agent_port: u16) -> anyhow::Result<Self> {
        let row = sqlx::query(
            "SELECT current_user::text AS name, rolsuper, rolbypassrls \
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&scheduler_pool)
        .await?;
        let name: String = row.get("name");
        let sup: bool = row.get("rolsuper");
        let bypass: bool = row.get("rolbypassrls");
        if name == "bp_app" {
            anyhow::bail!(
                "PgSchedulerHostInventory must connect as bp_scheduler, never bp_app"
            );
        }
        if sup || bypass {
            anyhow::bail!(
                "scheduler role {name:?} must not be superuser or bypass RLS"
            );
        }
        Ok(Self {
            scheduler_pool,
            agent_port,
        })
    }

    fn row_to_host(&self, r: &sqlx::postgres::PgRow) -> Result<MicroVmHost> {
        let id: Uuid = r.get("id");
        let aws_instance_id: String = r.get("aws_instance_id");
        let arch_str: String = r.get("arch");
        Ok(MicroVmHost {
            id,
            agent_mtls_url: format!("https://{aws_instance_id}.microvm.internal:{}", self.agent_port),
            aws_instance_id,
            az: r.get("az"),
            instance_type: r.get("instance_type"),
            arch: VmArch::parse(&arch_str)?,
            nested_virt: r.get("nested_virt"),
            total_ram_mib: r.get("total_ram_mib"),
            allocated_ram_mib: r.get("allocated_ram_mib"),
            max_vms: r.get("max_vms"),
            active_vms: r.get("active_vms"),
            state: r.get("state"),
        })
    }
}

#[async_trait]
impl MicroVmHostInventory for PgSchedulerHostInventory {
    async fn reserve_host(&self, arch: VmArch, mem_mib: i32) -> Result<MicroVmHost> {
        let mut tx = self.scheduler_pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, aws_instance_id, az, instance_type, arch, nested_virt, \
                    total_ram_mib, allocated_ram_mib, max_vms, active_vms, state \
             FROM microvm_hosts \
             WHERE state = 'active' \
               AND arch = $1 \
               AND active_vms < max_vms \
               AND allocated_ram_mib + $2 <= total_ram_mib \
             ORDER BY active_vms ASC, id ASC \
             LIMIT 1 \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(arch.as_str())
        .bind(mem_mib)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Err(Error::conflict(format!(
                "no active {} microVM host has capacity right now; try again shortly",
                arch.as_str()
            )));
        };

        let mut host = self.row_to_host(&row)?;
        sqlx::query(
            "UPDATE microvm_hosts \
             SET active_vms = active_vms + 1, allocated_ram_mib = allocated_ram_mib + $2 \
             WHERE id = $1",
        )
        .bind(host.id)
        .bind(mem_mib)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        host.active_vms += 1;
        host.allocated_ram_mib += mem_mib;
        Ok(host)
    }

    async fn release_host(&self, host_id: Uuid, mem_mib: i32) -> Result<()> {
        sqlx::query(
            "UPDATE microvm_hosts \
             SET active_vms = GREATEST(0, active_vms - 1), \
                 allocated_ram_mib = GREATEST(0, allocated_ram_mib - $2) \
             WHERE id = $1",
        )
        .bind(host_id)
        .bind(mem_mib)
        .execute(&self.scheduler_pool)
        .await?;
        Ok(())
    }

    async fn get_host(&self, host_id: Uuid) -> Result<Option<MicroVmHost>> {
        let row = sqlx::query(
            "SELECT id, aws_instance_id, az, instance_type, arch, nested_virt, \
                    total_ram_mib, allocated_ram_mib, max_vms, active_vms, state \
             FROM microvm_hosts WHERE id = $1",
        )
        .bind(host_id)
        .fetch_optional(&self.scheduler_pool)
        .await?;
        row.as_ref().map(|r| self.row_to_host(r)).transpose()
    }

    async fn list_active_hosts(&self) -> Result<Vec<MicroVmHost>> {
        let rows = sqlx::query(
            "SELECT id, aws_instance_id, az, instance_type, arch, nested_virt, \
                    total_ram_mib, allocated_ram_mib, max_vms, active_vms, state \
             FROM microvm_hosts WHERE state IN ('active', 'draining') ORDER BY id ASC",
        )
        .fetch_all(&self.scheduler_pool)
        .await?;
        rows.iter().map(|r| self.row_to_host(r)).collect()
    }
}

/// In-memory host inventory for deterministic unit tests.
#[derive(Default)]
pub struct InMemoryHostInventory {
    pub hosts: Mutex<Vec<MicroVmHost>>,
}

impl InMemoryHostInventory {
    pub fn with_hosts(hosts: Vec<MicroVmHost>) -> Self {
        Self {
            hosts: Mutex::new(hosts),
        }
    }
}

#[async_trait]
impl MicroVmHostInventory for InMemoryHostInventory {
    async fn reserve_host(&self, arch: VmArch, mem_mib: i32) -> Result<MicroVmHost> {
        let mut hosts = self.hosts.lock().await;
        let idx = hosts
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                h.state == "active"
                    && h.arch == arch
                    && h.active_vms < h.max_vms
                    && h.allocated_ram_mib + mem_mib <= h.total_ram_mib
            })
            .min_by_key(|(_, h)| (h.active_vms, h.id))
            .map(|(i, _)| i);

        let Some(i) = idx else {
            return Err(Error::conflict(format!(
                "no active {} microVM host has capacity right now; try again shortly",
                arch.as_str()
            )));
        };
        hosts[i].active_vms += 1;
        hosts[i].allocated_ram_mib += mem_mib;
        Ok(hosts[i].clone())
    }

    async fn release_host(&self, host_id: Uuid, mem_mib: i32) -> Result<()> {
        let mut hosts = self.hosts.lock().await;
        if let Some(h) = hosts.iter_mut().find(|h| h.id == host_id) {
            h.active_vms = (h.active_vms - 1).max(0);
            h.allocated_ram_mib = (h.allocated_ram_mib - mem_mib).max(0);
        }
        Ok(())
    }

    async fn get_host(&self, host_id: Uuid) -> Result<Option<MicroVmHost>> {
        Ok(self
            .hosts
            .lock()
            .await
            .iter()
            .find(|h| h.id == host_id)
            .cloned())
    }

    async fn list_active_hosts(&self) -> Result<Vec<MicroVmHost>> {
        Ok(self
            .hosts
            .lock()
            .await
            .iter()
            .filter(|h| h.state == "active" || h.state == "draining")
            .cloned()
            .collect())
    }
}

/// Host mTLS agent RPC protocol for launching/stopping jailed Firecracker microVMs.
#[async_trait]
pub trait FirecrackerHostAgent: Send + Sync {
    async fn launch_microvm(&self, host: &MicroVmHost, spec: &FirecrackerVmSpec) -> Result<()>;
    async fn stop_microvm(&self, host: &MicroVmHost, tenant_id: TenantId, vm_id: Uuid) -> Result<()>;
    async fn terminate_microvm(
        &self,
        host: &MicroVmHost,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> Result<()>;
    async fn list_running_microvms(&self, host: &MicroVmHost) -> Result<Vec<(TenantId, Uuid)>>;
}

/// Real HTTPS/mTLS host agent client (TLS 1.3, no redirects, strict HTTPS).
pub struct HttpsMtlsHostAgent {
    client: reqwest::Client,
}

impl HttpsMtlsHostAgent {
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }

    pub fn build_default() -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { client })
    }

    fn host_endpoint(host: &MicroVmHost, path: &str) -> Result<String> {
        let base = host.agent_mtls_url.trim_end_matches('/');
        if !base.starts_with("https://") {
            return Err(Error::invalid("microVM host agent URL must use https://"));
        }
        Ok(format!("{base}{path}"))
    }
}

#[derive(Serialize)]
struct LaunchPayload<'a> {
    #[serde(flatten)]
    spec: &'a FirecrackerVmSpec,
    enrollment_token: &'a str,
}

#[derive(Deserialize)]
struct RunningVmEntry {
    tenant_id: Uuid,
    vm_id: Uuid,
}

#[async_trait]
impl FirecrackerHostAgent for HttpsMtlsHostAgent {
    async fn launch_microvm(&self, host: &MicroVmHost, spec: &FirecrackerVmSpec) -> Result<()> {
        let url = Self::host_endpoint(host, "/v1/microvms/launch")?;
        let payload = LaunchPayload {
            spec,
            enrollment_token: spec.enrollment_token.expose(),
        };
        let resp = self
            .client
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("microVM host launch failed: {}", e.without_url())))?;
        if !resp.status().is_success() {
            return Err(Error::upstream(anyhow::anyhow!(
                "microVM host rejected launch with HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn stop_microvm(&self, host: &MicroVmHost, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let url = Self::host_endpoint(host, &format!("/v1/microvms/{tenant_id}/{vm_id}/stop"))?;
        let resp = self
            .client
            .post(&url)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("microVM host stop failed: {}", e.without_url())))?;
        if !resp.status().is_success() {
            return Err(Error::upstream(anyhow::anyhow!(
                "microVM host rejected stop with HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn terminate_microvm(
        &self,
        host: &MicroVmHost,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> Result<()> {
        let url = Self::host_endpoint(host, &format!("/v1/microvms/{tenant_id}/{vm_id}"))?;
        let resp = self
            .client
            .delete(&url)
            .send()
            .await
            .map_err(|e| {
                Error::upstream(anyhow::anyhow!(
                    "microVM host terminate failed: {}",
                    e.without_url()
                ))
            })?;
        if !resp.status().is_success() {
            return Err(Error::upstream(anyhow::anyhow!(
                "microVM host rejected terminate with HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn list_running_microvms(&self, host: &MicroVmHost) -> Result<Vec<(TenantId, Uuid)>> {
        let url = Self::host_endpoint(host, "/v1/microvms")?;
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("microVM host list failed: {}", e.without_url())))?;
        if !resp.status().is_success() {
            return Err(Error::upstream(anyhow::anyhow!(
                "microVM host list failed with HTTP {}",
                resp.status()
            )));
        }
        let entries: Vec<RunningVmEntry> = resp
            .json()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("microVM host list decode failed: {e}")))?;
        Ok(entries
            .into_iter()
            .map(|e| (TenantId(e.tenant_id), e.vm_id))
            .collect())
    }
}

/// Recorded launch/stop/terminate calls for unit tests.
#[derive(Default)]
pub struct MockFirecrackerHostAgent {
    pub launched: Mutex<Vec<(Uuid, TenantId, Uuid, VmArch)>>,
    pub running: Mutex<HashMap<Uuid, HashSet<(TenantId, Uuid)>>>,
    pub fail_next_launch: Mutex<bool>,
}

#[async_trait]
impl FirecrackerHostAgent for MockFirecrackerHostAgent {
    async fn launch_microvm(&self, host: &MicroVmHost, spec: &FirecrackerVmSpec) -> Result<()> {
        let mut fail = self.fail_next_launch.lock().await;
        if *fail {
            *fail = false;
            return Err(Error::upstream(anyhow::anyhow!("simulated host agent launch failure")));
        }
        self.launched
            .lock()
            .await
            .push((host.id, spec.tenant_id, spec.vm_id, spec.arch));
        self.running
            .lock()
            .await
            .entry(host.id)
            .or_default()
            .insert((spec.tenant_id, spec.vm_id));
        Ok(())
    }

    async fn stop_microvm(&self, host: &MicroVmHost, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        if let Some(set) = self.running.lock().await.get_mut(&host.id) {
            set.remove(&(tenant_id, vm_id));
        }
        Ok(())
    }

    async fn terminate_microvm(
        &self,
        host: &MicroVmHost,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> Result<()> {
        if let Some(set) = self.running.lock().await.get_mut(&host.id) {
            set.remove(&(tenant_id, vm_id));
        }
        Ok(())
    }

    async fn list_running_microvms(&self, host: &MicroVmHost) -> Result<Vec<(TenantId, Uuid)>> {
        Ok(self
            .running
            .lock()
            .await
            .get(&host.id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default())
    }
}

/// Tenant-scoped VM metadata and enrollment token store used by [`FirecrackerHostProvisioner`].
#[async_trait]
pub trait VmPlacementStore: Send + Sync {
    async fn get_vm_placement(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<(VmArch, Option<Uuid>)>;
    async fn set_vm_host(&self, tenant_id: TenantId, vm_id: Uuid, host_id: Option<Uuid>) -> Result<()>;
    async fn mint_enrollment_token(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<Secret<String>>;
}

/// Tenant-RLS-backed [`VmPlacementStore`] using `Db::tenant_tx`.
pub struct DbVmPlacementStore {
    db: Db,
}

impl DbVmPlacementStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl VmPlacementStore for DbVmPlacementStore {
    async fn get_vm_placement(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<(VmArch, Option<Uuid>)> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = sqlx::query(
            "SELECT arch, host_id FROM boat_vms WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Error::NotFound)?;
        tx.commit().await?;
        let arch = VmArch::parse(&row.get::<String, _>("arch"))?;
        let host_id: Option<Uuid> = row.get("host_id");
        Ok((arch, host_id))
    }

    async fn set_vm_host(&self, tenant_id: TenantId, vm_id: Uuid, host_id: Option<Uuid>) -> Result<()> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        sqlx::query(
            "UPDATE boat_vms SET host_id = $3 WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(host_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn mint_enrollment_token(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<Secret<String>> {
        let token = format!("bpe_enroll_{}_{}", tenant_id.0.simple(), random_token(32));
        let token_hash = sha256(token.as_bytes());
        let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(ENROLL_TOKEN_TTL_SECS);
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        sqlx::query(
            "INSERT INTO boat_enrollment_tokens (token_hash, tenant_id, vm_id, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(token_hash.as_slice())
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        audit::append_system(
            &mut tx,
            tenant_id,
            "firecracker-provisioner",
            "bot_home.enrollment_token_minted",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "via": "firecracker_host_agent" }),
        )
        .await?;
        tx.commit().await?;
        Ok(Secret::new(token))
    }
}

/// In-memory placement map keyed by `(tenant_id, vm_id)`.
pub type VmPlacementMap = HashMap<(TenantId, Uuid), (VmArch, Option<Uuid>)>;

/// In-memory [`VmPlacementStore`] for unit tests.
#[derive(Default)]
pub struct InMemoryVmPlacementStore {
    pub vms: Mutex<VmPlacementMap>,
}

#[async_trait]
impl VmPlacementStore for InMemoryVmPlacementStore {
    async fn get_vm_placement(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<(VmArch, Option<Uuid>)> {
        self.vms
            .lock()
            .await
            .get(&(tenant_id, vm_id))
            .copied()
            .ok_or(Error::NotFound)
    }

    async fn set_vm_host(&self, tenant_id: TenantId, vm_id: Uuid, host_id: Option<Uuid>) -> Result<()> {
        let mut guard = self.vms.lock().await;
        let entry = guard.get_mut(&(tenant_id, vm_id)).ok_or(Error::NotFound)?;
        entry.1 = host_id;
        Ok(())
    }

    async fn mint_enrollment_token(&self, tenant_id: TenantId, _vm_id: Uuid) -> Result<Secret<String>> {
        Ok(Secret::new(format!(
            "bpe_enroll_{}_{}",
            tenant_id.0.simple(),
            random_token(32)
        )))
    }
}

/// Tier 1 Always-On Bot Home provisioner: packs jailed Firecracker microVMs
/// onto `r8i` (`NestedVirtualization=enabled`) and `r8g.metal-24xl` hosts via
/// the operator-only `bp_scheduler` pool and host mTLS agent protocol.
pub struct FirecrackerHostProvisioner {
    inventory: Arc<dyn MicroVmHostInventory>,
    agent: Arc<dyn FirecrackerHostAgent>,
    placement: Arc<dyn VmPlacementStore>,
    region: String,
}

impl FirecrackerHostProvisioner {
    pub fn new(
        inventory: Arc<dyn MicroVmHostInventory>,
        agent: Arc<dyn FirecrackerHostAgent>,
        placement: Arc<dyn VmPlacementStore>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            inventory,
            agent,
            placement,
            region: region.into(),
        }
    }
}

#[async_trait]
impl VmProvisioner for FirecrackerHostProvisioner {
    async fn start_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let (arch, existing_host_id) = self.placement.get_vm_placement(tenant_id, vm_id).await?;
        let (host, newly_reserved) = if let Some(hid) = existing_host_id {
            match self.inventory.get_host(hid).await? {
                Some(h) if h.state == "active" && h.arch == arch => (h, false),
                _ => (
                    self.inventory
                        .reserve_host(arch, BOT_HOME_HOST_RESERVATION_MIB as i32)
                        .await?,
                    true,
                ),
            }
        } else {
            (
                self.inventory
                    .reserve_host(arch, BOT_HOME_HOST_RESERVATION_MIB as i32)
                    .await?,
                true,
            )
        };

        let token = match self.placement.mint_enrollment_token(tenant_id, vm_id).await {
            Ok(t) => t,
            Err(e) => {
                if newly_reserved {
                    let _ = self
                        .inventory
                        .release_host(host.id, BOT_HOME_HOST_RESERVATION_MIB as i32)
                        .await;
                }
                return Err(e);
            }
        };

        let spec = FirecrackerVmSpec::bot_home_default(tenant_id, vm_id, arch, token, None);
        if let Err(e) = self.agent.launch_microvm(&host, &spec).await {
            if newly_reserved {
                let _ = self
                    .inventory
                    .release_host(host.id, BOT_HOME_HOST_RESERVATION_MIB as i32)
                    .await;
            }
            return Err(e);
        }

        self.placement
            .set_vm_host(tenant_id, vm_id, Some(host.id))
            .await?;
        tracing::info!(
            %tenant_id,
            %vm_id,
            host_id = %host.id,
            arch = %arch.as_str(),
            "launched jailed Firecracker Bot Home microVM"
        );
        Ok(())
    }

    async fn stop_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let (_, host_id) = self.placement.get_vm_placement(tenant_id, vm_id).await?;
        if let Some(hid) = host_id {
            if let Some(host) = self.inventory.get_host(hid).await? {
                self.agent.stop_microvm(&host, tenant_id, vm_id).await?;
            }
            self.inventory
                .release_host(hid, BOT_HOME_HOST_RESERVATION_MIB as i32)
                .await?;
            self.placement.set_vm_host(tenant_id, vm_id, None).await?;
        }
        Ok(())
    }

    async fn terminate_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let (_, host_id) = self.placement.get_vm_placement(tenant_id, vm_id).await?;
        if let Some(hid) = host_id {
            if let Some(host) = self.inventory.get_host(hid).await? {
                self.agent.terminate_microvm(&host, tenant_id, vm_id).await?;
            }
            self.inventory
                .release_host(hid, BOT_HOME_HOST_RESERVATION_MIB as i32)
                .await?;
            self.placement.set_vm_host(tenant_id, vm_id, None).await?;
        }
        Ok(())
    }

    async fn list_running_all(&self) -> Result<Option<Vec<(TenantId, Uuid)>>> {
        let hosts = self.inventory.list_active_hosts().await?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for host in hosts {
            for pair in self.agent.list_running_microvms(&host).await? {
                if seen.insert(pair) {
                    out.push(pair);
                }
            }
        }
        Ok(Some(out))
    }

    fn launches_machines(&self) -> bool {
        true
    }

    fn region(&self) -> Option<String> {
        Some(self.region.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host(arch: VmArch, instance_type: &str, max_vms: i32, state: &str) -> MicroVmHost {
        MicroVmHost {
            id: Uuid::new_v4(),
            aws_instance_id: format!("i-{}", &Uuid::new_v4().simple().to_string()[..12]),
            az: "us-east-2a".into(),
            instance_type: instance_type.into(),
            arch,
            nested_virt: arch == VmArch::X86_64,
            total_ram_mib: max_vms * BOT_HOME_HOST_RESERVATION_MIB as i32 + 1024,
            allocated_ram_mib: 0,
            max_vms,
            active_vms: 0,
            state: state.into(),
            agent_mtls_url: "https://10.42.10.15:9443".into(),
        }
    }

    #[tokio::test]
    async fn firecracker_provisioner_enforces_arch_pinning_draining_and_rollback_on_failure() {
        let x86_host = sample_host(VmArch::X86_64, "r8i.large", 50, "active");
        let arm_draining = sample_host(VmArch::Arm64, "r8g.metal-24xl", 2400, "draining");
        let arm_active = sample_host(VmArch::Arm64, "r8g.metal-24xl", 2400, "active");

        let inv = Arc::new(InMemoryHostInventory::with_hosts(vec![
            x86_host.clone(),
            arm_draining.clone(),
            arm_active.clone(),
        ]));
        let agent = Arc::new(MockFirecrackerHostAgent::default());
        let placement = Arc::new(InMemoryVmPlacementStore::default());

        let t = TenantId::new();
        let vm_x86 = Uuid::new_v4();
        let vm_arm = Uuid::new_v4();
        {
            let mut vms = placement.vms.lock().await;
            vms.insert((t, vm_x86), (VmArch::X86_64, None));
            vms.insert((t, vm_arm), (VmArch::Arm64, None));
        }

        let prov = FirecrackerHostProvisioner::new(inv.clone(), agent.clone(), placement.clone(), "us-east-2");

        // Launch x86 Bot Home -> lands on x86_host
        prov.start_vm(t, vm_x86).await.unwrap();
        assert_eq!(placement.get_vm_placement(t, vm_x86).await.unwrap().1, Some(x86_host.id));

        // Launch arm64 Bot Home -> skips draining host, lands on arm_active
        prov.start_vm(t, vm_arm).await.unwrap();
        assert_eq!(placement.get_vm_placement(t, vm_arm).await.unwrap().1, Some(arm_active.id));
        assert_eq!(inv.get_host(arm_draining.id).await.unwrap().unwrap().active_vms, 0);
        assert_eq!(inv.get_host(arm_active.id).await.unwrap().unwrap().active_vms, 1);

        // Simulated launch failure must roll back host reservation cleanly
        let vm_fail = Uuid::new_v4();
        placement.vms.lock().await.insert((t, vm_fail), (VmArch::X86_64, None));
        *agent.fail_next_launch.lock().await = true;
        assert!(prov.start_vm(t, vm_fail).await.is_err());
        assert_eq!(inv.get_host(x86_host.id).await.unwrap().unwrap().active_vms, 1);
        assert_eq!(placement.get_vm_placement(t, vm_fail).await.unwrap().1, None);

        // Stop releases host capacity
        prov.stop_vm(t, vm_x86).await.unwrap();
        assert_eq!(inv.get_host(x86_host.id).await.unwrap().unwrap().active_vms, 0);
        assert_eq!(placement.get_vm_placement(t, vm_x86).await.unwrap().1, None);
    }
}
