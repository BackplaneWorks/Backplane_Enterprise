//! Backups of Cloud Hub disks, as far as the server takes part in them.
//!
//! The server neither takes nor deletes a snapshot and has no permission to:
//! a schedule in the cloud account does, for every disk tagged
//! `backplane:backup`. What only the server knows is that a hub was deleted or
//! a workspace closed. It then puts one tag, `backplane:retired`, on that hub's
//! snapshots; a separate role deletes them after a waiting period
//! (`infra/ops/hub-snapshots`, `docs/HUB_DISK_BACKUP.md`).

use crate::ec2_provisioner::{child_text, parse_describe_instances, parse_ec2_error, Ec2Transport, HttpsEc2Transport, TAG_MANAGED, TAG_TENANT, TAG_VM};
use crate::lifecycle::VmProvisioner;
use bp_ent_core::{audit, Db, Error, Result, TenantId};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// On a snapshot: the hub it belongs to is gone for good.
pub const TAG_RETIRED: &str = "backplane:retired";
/// Resources one `CreateTags` call may name.
const TAG_BATCH: usize = 200;

/// `BP_VM_DISK_BACKUPS=1`. Off by default: the cloud role must first allow
/// tagging a disk at launch, or every launch would be refused.
pub fn enabled_from_env() -> bool {
    matches!(std::env::var("BP_VM_DISK_BACKUPS").ok().as_deref().map(str::trim), Some("1" | "true"))
}

/// One `<item>` of an EC2 list with its id and tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedItem {
    pub id: String,
    pub tags: HashMap<String, String>,
}

/// The items of `set` in an EC2 reply, each with `id_field` and its tags.
pub fn parse_tagged_items(xml: &str, set: &str, id_field: &str) -> Result<Vec<TaggedItem>> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| Error::upstream(anyhow::anyhow!("invalid EC2 XML response: {e}")))?;
    let root = doc.root_element();
    if root.tag_name().name() == "Response" {
        if let Some(detail) = parse_ec2_error(xml) {
            return Err(Error::upstream(anyhow::anyhow!("EC2 API error: {detail}")));
        }
    }
    let named = |n: &roxmltree::Node<'_, '_>, name: &str| n.is_element() && n.tag_name().name() == name;
    let mut out = Vec::new();
    for list in root.children().filter(|n| named(n, set)) {
        for item in list.children().filter(|n| named(n, "item")) {
            let Some(id) = child_text(item, id_field).filter(|s| !s.is_empty()) else {
                continue;
            };
            let tags = item
                .children()
                .filter(|n| named(n, "tagSet"))
                .flat_map(|t| t.children().filter(|n| named(n, "item")))
                .filter_map(|t| Some((child_text(t, "key")?.to_string(), child_text(t, "value").unwrap_or("").to_string())))
                .collect();
            out.push(TaggedItem { id: id.to_string(), tags });
        }
    }
    Ok(out)
}

/// What the database says about the hub a snapshot or a machine belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Kept,
    HubDeleted,
    WorkspaceClosed,
}

/// Clears up after hubs that are gone for good: terminates a machine that is
/// left, and marks the snapshots.
pub struct RetireSweep {
    db: Db,
    provisioner: Arc<dyn VmProvisioner>,
    transport: Arc<dyn Ec2Transport>,
}

impl RetireSweep {
    pub fn new(db: Db, provisioner: Arc<dyn VmProvisioner>, transport: Arc<dyn Ec2Transport>) -> Self {
        Self { db, provisioner, transport }
    }

    /// None unless disk backups are on and machines are launched in a region.
    pub fn from_env(db: Db, provisioner: Arc<dyn VmProvisioner>) -> anyhow::Result<Option<Self>> {
        if !enabled_from_env() || !provisioner.launches_machines() {
            return Ok(None);
        }
        let Some(region) = provisioner.region() else {
            return Ok(None);
        };
        let transport = Arc::new(HttpsEc2Transport::new(region)?);
        Ok(Some(Self::new(db, provisioner, transport)))
    }

    async fn snapshots(&self) -> Result<Vec<TaggedItem>> {
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut params: Vec<(String, String)> = vec![
                ("Action".into(), "DescribeSnapshots".into()),
                ("Owner.1".into(), "self".into()),
                ("Filter.1.Name".into(), format!("tag:{TAG_MANAGED}")),
                ("Filter.1.Value.1".into(), "true".into()),
                ("MaxResults".into(), "1000".into()),
            ];
            if let Some(t) = next.take() {
                params.push(("NextToken".into(), t));
            }
            let xml = self.transport.call(params).await?;
            out.extend(parse_tagged_items(&xml, "snapshotSet", "snapshotId")?);
            next = roxmltree::Document::parse(&xml)
                .ok()
                .and_then(|d| child_text(d.root_element(), "nextToken").map(str::to_string))
                .filter(|t| !t.is_empty());
            if next.is_none() {
                return Ok(out);
            }
        }
    }

    /// Only a row that says so retires a backup. A missing row proves nothing:
    /// after the database itself was lost or rolled back, every hub made since
    /// would be missing, which is exactly when its backup is needed.
    /// (`kind = 'cloud'`: nothing else has a machine or a backup of ours.)
    async fn fate(&self, tenant: TenantId, vm: Uuid) -> Result<Fate> {
        let mut tx = self.db.tenant_tx(tenant).await?;
        let closed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND status = 'deleted')")
            .bind(tenant.0)
            .fetch_one(&mut *tx)
            .await?;
        let state: Option<String> = sqlx::query_scalar("SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2 AND kind = 'cloud'")
            .bind(tenant.0)
            .bind(vm)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(match state.as_deref() {
            None => Fate::Kept,
            Some(_) if closed => Fate::WorkspaceClosed,
            Some("terminated") => Fate::HubDeleted,
            _ => Fate::Kept,
        })
    }

    /// Hubs the provider still holds a machine for, stopped ones included. Asked
    /// of the provider because a closed workspace is in no list of tenants, and
    /// its disk may have no snapshot yet.
    async fn machines(&self) -> Result<BTreeSet<(Uuid, Uuid)>> {
        let mut out = BTreeSet::new();
        let mut next: Option<String> = None;
        loop {
            let mut params: Vec<(String, String)> = vec![
                ("Action".into(), "DescribeInstances".into()),
                ("Filter.1.Name".into(), format!("tag:{TAG_MANAGED}")),
                ("Filter.1.Value.1".into(), "true".into()),
                ("Filter.2.Name".into(), "instance-state-name".into()),
            ];
            for (i, s) in ["pending", "running", "stopping", "stopped"].into_iter().enumerate() {
                params.push((format!("Filter.2.Value.{}", i + 1), s.into()));
            }
            if let Some(t) = next.take() {
                params.push(("NextToken".into(), t));
            }
            let (page, token) = parse_describe_instances(&self.transport.call(params).await?)?;
            out.extend(page.into_iter().filter_map(|i| Some((i.tenant_id?.0, i.vm_id?))));
            next = token;
            if next.is_none() {
                return Ok(out);
            }
        }
    }

    /// A workspace closes with its hubs merely stopped, and a machine of a deleted
    /// hub may be left behind. Its disk holds the same home as the backups.
    async fn clear_machine(&self, tenant: TenantId, vm: Uuid) -> Result<()> {
        let fate = self.fate(tenant, vm).await?;
        if fate == Fate::Kept {
            return Ok(());
        }
        self.provisioner.terminate_vm(tenant, vm).await?;
        let mut tx = self.db.tenant_tx(tenant).await?;
        sqlx::query("UPDATE boat_vms SET state = 'terminated', started_at = NULL, stopped_at = COALESCE(stopped_at, now()) WHERE tenant_id = $1 AND id = $2 AND state <> 'terminated'")
            .bind(tenant.0)
            .bind(vm)
            .execute(&mut *tx)
            .await?;
        audit::append_system(
            &mut tx,
            tenant,
            "hub-backups",
            "cloud_hub.machine_removed",
            &format!("vm:{vm}"),
            serde_json::json!({ "workspace_closed": fate == Fate::WorkspaceClosed }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn retire(&self, tenant: TenantId, vm: Uuid, ids: &[String]) -> Result<()> {
        let now = OffsetDateTime::now_utc().unix_timestamp().to_string();
        for batch in ids.chunks(TAG_BATCH) {
            let mut params: Vec<(String, String)> = vec![("Action".into(), "CreateTags".into())];
            params.extend(batch.iter().enumerate().map(|(i, id)| (format!("ResourceId.{}", i + 1), id.clone())));
            params.push(("Tag.1.Key".into(), TAG_RETIRED.into()));
            params.push(("Tag.1.Value".into(), now.clone()));
            self.transport.call(params).await?;
        }
        let mut tx = self.db.tenant_tx(tenant).await?;
        audit::append_system(
            &mut tx,
            tenant,
            "hub-backups",
            "cloud_hub.backups_retired",
            &format!("vm:{vm}"),
            serde_json::json!({ "snapshots": ids.len() }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// One pass; how many snapshots it marked. A hub that fails is logged and
    /// tried again on the next pass.
    pub async fn run_once(&self) -> Result<usize> {
        for (t, vm) in self.machines().await? {
            let tenant = TenantId(t);
            if let Err(e) = self.clear_machine(tenant, vm).await {
                tracing::warn!(%tenant, vm_id = %vm, error = %e, "could not remove the machine of a deleted hub");
            }
        }
        let mut by_hub: BTreeMap<(Uuid, Uuid), Vec<String>> = BTreeMap::new();
        for s in self.snapshots().await? {
            if s.tags.contains_key(TAG_RETIRED) {
                continue;
            }
            let id = |k: &str| s.tags.get(k).and_then(|v| Uuid::parse_str(v).ok());
            if let (Some(t), Some(v)) = (id(TAG_TENANT), id(TAG_VM)) {
                by_hub.entry((t, v)).or_default().push(s.id);
            }
        }
        let mut marked = 0;
        for ((t, vm), ids) in by_hub {
            let tenant = TenantId(t);
            let done = async {
                if self.fate(tenant, vm).await? == Fate::Kept {
                    return Ok::<usize, Error>(0);
                }
                self.retire(tenant, vm, &ids).await?;
                Ok(ids.len())
            }
            .await;
            match done {
                Ok(n) => marked += n,
                Err(e) => tracing::warn!(%tenant, vm_id = %vm, error = %e, "could not mark the backups of a deleted hub"),
            }
        }
        Ok(marked)
    }
}
