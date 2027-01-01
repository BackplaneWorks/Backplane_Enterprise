//! Outbound event feed: what makes a subscribed bridge hear about real work.
//!
//! The feed follows each tenant's audit log. Every product change that a
//! bridge can subscribe to is already written there, in the same transaction
//! as the change itself, so the log is a transactional outbox that no
//! producer crate has to know about:
//!
//! | audit action                          | bridge event           |
//! |---------------------------------------|------------------------|
//! | `board.revision_released`             | `release.published`    |
//! | `order.status_changed`, `order.placed`| `order.status_changed` |
//!
//! Guarantees:
//! - **Order and completeness.** Audit appends are serialised per tenant
//!   (the chain's advisory lock), so the committed log is always a gap-free
//!   prefix and a cursor over `seq` never skips an entry.
//! - **At least once, with a stable id.** A delivery's id is a function of the
//!   audit entry (`bpf_<seq>`), and the cursor moves only after the entries
//!   before it are in the delivery ledger. A crash in between sends the same
//!   id again; the ledger and the receiver both drop it.
//! - **One replica at a time per tenant.** The cursor row is taken
//!   `FOR UPDATE SKIP LOCKED` for the length of a drain.
//! - **No historical replay at rollout.** Existing tenants start at their
//!   audit head at migration. Each bridge receives only subsequent entries
//!   written after it was created.
//! - **Only allowlisted fields leave.** Events carry what [`BridgeEvent`]
//!   declares and nothing else from the audit entry.

use crate::model::{BridgeEvent, BridgeEventKind};
use crate::outbound::{self, OutboundTransport, SafeHttpTransport};
use crate::store;
use bp_ent_core::{AppCtx, Result, TenantId, Tx};
use serde_json::Value;
use sqlx::Row;
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

/// Audit actions the feed turns into bridge events.
pub const FEED_ACTIONS: &[&str] = &["board.revision_released", "order.status_changed", "order.placed"];

/// Audit entries considered per tenant per drain.
const BATCH: i64 = 100;
/// Sends per delivery before it is recorded as failed. Kept low: the drain
/// holds its cursor transaction across the sends, and that transaction may
/// not sit idle for a minute.
const ATTEMPTS: u32 = 2;
/// How often the server looks at every tenant.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// What one drain of one tenant did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainStats {
    /// Audit entries that mapped to a bridge event.
    pub events: usize,
    /// Deliveries recorded as `delivered`.
    pub delivered: usize,
    /// Deliveries recorded as `failed`.
    pub failed: usize,
}

impl DrainStats {
    fn add(&mut self, other: DrainStats) {
        self.events += other.events;
        self.delivered += other.delivered;
        self.failed += other.failed;
    }
}

struct AuditRow {
    seq: i64,
    at: OffsetDateTime,
    actor_kind: String,
    actor: String,
    action: String,
    target: String,
    details: Value,
}

fn target_id(target: &str, prefix: &str) -> Option<Uuid> {
    target.strip_prefix(prefix).and_then(|s| Uuid::parse_str(s).ok())
}

async fn table_exists(tx: &mut Tx, name: &str) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(name).fetch_one(&mut **tx).await?)
}

/// The person behind an audit entry, by name (never an address): bridges get
/// a display name, as the other `*Display` fields of [`BridgeEvent`] do.
async fn actor_display(tx: &mut Tx, tenant: TenantId, row: &AuditRow) -> Result<String> {
    if row.actor_kind == "system" {
        return Ok("Backplane".into());
    }
    let Ok(user) = Uuid::parse_str(&row.actor) else {
        return Ok("Backplane".into());
    };
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM users WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "A team member".into()))
}

/// The bridge event an audit entry stands for, if any. Reads the board or
/// order it names for the public reference (slug, order ref); those tables
/// belong to optional crates, so a deployment without them falls back to the
/// id in the audit target.
async fn event_for(tx: &mut Tx, tenant: TenantId, row: &AuditRow) -> Result<Option<BridgeEvent>> {
    match row.action.as_str() {
        "board.revision_released" => {
            let Some(board) = target_id(&row.target, "board:") else { return Ok(None) };
            let mut slug = board.to_string();
            let mut name = String::new();
            if table_exists(tx, "boards").await? {
                let found = sqlx::query("SELECT slug, name FROM boards WHERE tenant_id = $1 AND id = $2")
                    .bind(tenant.0)
                    .bind(board)
                    .fetch_optional(&mut **tx)
                    .await?;
                if let Some(r) = found {
                    slug = r.get("slug");
                    name = r.get("name");
                }
            }
            let tag = row.details.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
            let subject = if name.is_empty() { slug.clone() } else { name };
            let summary = if tag.is_empty() {
                format!("A revision of {subject} was released.")
            } else {
                format!("Revision {tag} of {subject} was released.")
            };
            Ok(Some(BridgeEvent::ReleasePublished {
                board_slug: slug,
                revision_tag: tag,
                summary,
                published_by_display: actor_display(tx, tenant, row).await?,
            }))
        }
        "order.status_changed" | "order.placed" => {
            let Some(order) = target_id(&row.target, "order:") else { return Ok(None) };
            let (Some(from), Some(to)) = (
                row.details.get("from").and_then(Value::as_str),
                row.details.get("to").and_then(Value::as_str),
            ) else {
                return Ok(None);
            };
            let mut order_ref = order.to_string();
            if table_exists(tx, "orders").await? {
                let found: Option<String> =
                    sqlx::query_scalar("SELECT order_ref FROM orders WHERE tenant_id = $1 AND id = $2")
                        .bind(tenant.0)
                        .bind(order)
                        .fetch_optional(&mut **tx)
                        .await?;
                if let Some(r) = found {
                    order_ref = r;
                }
            }
            Ok(Some(BridgeEvent::OrderStatusChanged {
                order_ref,
                from_status: from.to_string(),
                to_status: to.to_string(),
                updated_at: row.at.format(&Rfc3339).unwrap_or_else(|_| row.at.unix_timestamp().to_string()),
            }))
        }
        _ => Ok(None),
    }
}

/// The delivery id of audit entry `seq` (unique per bridge in the ledger).
pub fn delivery_id(seq: i64) -> String {
    format!("bpf_{seq}")
}

/// Deliver one tenant's new audit entries to its subscribed bridges and move
/// the cursor past them. Returns without doing anything when another replica
/// is draining this tenant.
pub async fn drain_tenant<T: OutboundTransport>(ctx: &AppCtx, transport: &T, tenant: TenantId) -> Result<DrainStats> {
    let mut stats = DrainStats::default();
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    sqlx::query("INSERT INTO bridge_event_cursors (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING")
        .bind(tenant.0)
        .execute(&mut *tx)
        .await?;
    let Some(last_seq): Option<i64> =
        sqlx::query_scalar("SELECT last_seq FROM bridge_event_cursors WHERE tenant_id = $1 FOR UPDATE SKIP LOCKED")
            .bind(tenant.0)
            .fetch_optional(&mut *tx)
            .await?
    else {
        return Ok(stats);
    };

    let head: i64 = sqlx::query_scalar("SELECT COALESCE(max(seq), 0) FROM audit_log WHERE tenant_id = $1")
        .bind(tenant.0)
        .fetch_one(&mut *tx)
        .await?;
    if head <= last_seq {
        return Ok(stats);
    }
    let actions: Vec<String> = FEED_ACTIONS.iter().map(|s| s.to_string()).collect();
    let rows = sqlx::query(
        "SELECT seq, at_us, actor_kind, actor, action, target, details FROM audit_log \
         WHERE tenant_id = $1 AND seq > $2 AND seq <= $3 AND action = ANY($4) ORDER BY seq LIMIT $5",
    )
    .bind(tenant.0)
    .bind(last_seq)
    .bind(head)
    .bind(&actions)
    .bind(BATCH)
    .fetch_all(&mut *tx)
    .await?;
    // A full batch may have more behind it: stop at its last entry. Otherwise
    // everything up to the head has been considered.
    let new_seq = if rows.len() as i64 == BATCH { rows.last().map(|r| r.get::<i64, _>("seq")).unwrap_or(head) } else { head };

    for r in rows {
        let at_us: i64 = r.get("at_us");
        let row = AuditRow {
            seq: r.get("seq"),
            at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_us) * 1_000)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            actor_kind: r.get("actor_kind"),
            actor: r.get("actor"),
            action: r.get("action"),
            target: r.get("target"),
            details: serde_json::from_str(&r.get::<String, _>("details")).unwrap_or(Value::Null),
        };
        let kind = match row.action.as_str() {
            "board.revision_released" => BridgeEventKind::ReleasePublished,
            _ => BridgeEventKind::OrderStatusChanged,
        };
        let subscribers: Vec<_> = store::load_outbound_subscribers(ctx, &mut tx, tenant, kind)
            .await?
            .into_iter()
            .filter(|b| b.created_at <= row.at)
            .collect();
        if subscribers.is_empty() {
            continue;
        }
        let Some(event) = event_for(&mut tx, tenant, &row).await? else { continue };
        stats.events += 1;
        let id = delivery_id(row.seq);
        for bridge in &subscribers {
            match outbound::deliver_event_once(ctx, transport, bridge, &event, &id, ATTEMPTS).await? {
                Some(d) if d.status == "delivered" => stats.delivered += 1,
                Some(_) => stats.failed += 1,
                None => {}
            }
        }
    }

    sqlx::query("UPDATE bridge_event_cursors SET last_seq = $2, updated_at = now() WHERE tenant_id = $1")
        .bind(tenant.0)
        .bind(new_seq)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(stats)
}

/// One pass over every tenant. A tenant that fails is logged and does not
/// hold up the rest.
pub async fn drain_all<T: OutboundTransport>(ctx: &AppCtx, transport: &T) -> Result<DrainStats> {
    let mut total = DrainStats::default();
    for tenant in ctx.db.all_tenants().await? {
        match drain_tenant(ctx, transport, tenant).await {
            Ok(s) => total.add(s),
            Err(err) => tracing::warn!(%tenant, error = %err, "bridge event feed failed for a tenant"),
        }
    }
    Ok(total)
}

/// One pass over every tenant on the guarded HTTP client: what the server's
/// `bridge-event-feed` job runs every [`POLL_INTERVAL`].
pub async fn drain_all_live(ctx: &AppCtx) -> Result<DrainStats> {
    drain_all(ctx, &SafeHttpTransport { http: ctx.http.clone() }).await
}
