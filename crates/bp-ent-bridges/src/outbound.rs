//! Outbound event delivery via `SafeHttp` (HTTPS-only, DNS-rebind & SSRF guarded).

use crate::adapters::{adapter_for, OutboundHttpPayload};
use crate::model::{BridgeEvent, DeliveryView};
use crate::sealed;
use crate::store::{self, LoadedBridge};
use async_trait::async_trait;
use bp_ent_core::{audit, AppCtx, Error, Result, TenantId};
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

#[async_trait]
pub trait OutboundTransport: Send + Sync {
    async fn send(&self, url: &str, payload: &OutboundHttpPayload) -> Result<u16>;
}

/// Production transport backed strictly by `bp_ent_core::SafeHttp`.
pub struct SafeHttpTransport {
    pub http: bp_ent_core::SafeHttp,
}

#[async_trait]
impl OutboundTransport for SafeHttpTransport {
    async fn send(&self, url: &str, payload: &OutboundHttpPayload) -> Result<u16> {
        let mut req = self.http.post(url)?;
        for (k, v) in &payload.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req = req.body(payload.body.clone());
        let (status, _) = self.http.fetch(req, 64 * 1024).await?;
        Ok(status.as_u16())
    }
}

pub async fn dispatch_to_bridge_with<T: OutboundTransport>(
    ctx: &AppCtx,
    transport: &T,
    tenant: TenantId,
    bridge_id: Uuid,
    event: &BridgeEvent,
) -> Result<DeliveryView> {
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    let bridge = store::load_bridge(ctx, &mut tx, tenant, bridge_id)
        .await?
        .ok_or(Error::NotFound)?;
    tx.commit().await?;

    if !bridge.enabled || !bridge.direction.allows_outbound() {
        return Err(Error::invalid("bridge is disabled or does not allow outbound delivery"));
    }
    deliver_one(ctx, transport, &bridge, event, None, 1).await
}

pub async fn dispatch_event(
    ctx: &AppCtx,
    tenant: TenantId,
    event: &BridgeEvent,
) -> Result<Vec<DeliveryView>> {
    let transport = SafeHttpTransport {
        http: ctx.http.clone(),
    };
    dispatch_event_with(ctx, &transport, tenant, event).await
}

pub async fn dispatch_event_with<T: OutboundTransport>(
    ctx: &AppCtx,
    transport: &T,
    tenant: TenantId,
    event: &BridgeEvent,
) -> Result<Vec<DeliveryView>> {
    let mut tx = ctx.db.tenant_tx(tenant).await?;
    let subscribers = store::load_outbound_subscribers(ctx, &mut tx, tenant, event.kind()).await?;
    tx.commit().await?;

    // One subscriber's failure (a target that no longer passes the URL guard,
    // a secret that will not open) must not keep the event from the others.
    let mut results = Vec::with_capacity(subscribers.len());
    for bridge in &subscribers {
        match deliver_one(ctx, transport, bridge, event, None, 1).await {
            Ok(view) => results.push(view),
            Err(err) => {
                tracing::warn!(bridge_id = %bridge.id, error = %err, "outbound bridge delivery could not be made");
                results.push(record_undeliverable(ctx, bridge, event, None).await?);
            }
        }
    }
    Ok(results)
}

/// Deliver one event to one bridge under a caller-chosen delivery id (the
/// event feed's ids are a function of the audit entry, so a replay after a
/// crash carries the same id and the receiver can drop it). `None` when that
/// id is already in the ledger. A delivery that cannot be attempted at all is
/// recorded as `failed` rather than returned as an error.
pub async fn deliver_event_once<T: OutboundTransport>(
    ctx: &AppCtx,
    transport: &T,
    bridge: &LoadedBridge,
    event: &BridgeEvent,
    delivery_id: &str,
    attempts: u32,
) -> Result<Option<DeliveryView>> {
    let mut tx = ctx.db.tenant_tx(bridge.tenant_id).await?;
    let seen: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM bridge_deliveries \
         WHERE tenant_id = $1 AND bridge_id = $2 AND direction = 'outbound' AND delivery_id = $3",
    )
    .bind(bridge.tenant_id.0)
    .bind(bridge.id)
    .bind(delivery_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    if seen.is_some() {
        return Ok(None);
    }
    match deliver_one(ctx, transport, bridge, event, Some(delivery_id), attempts).await {
        Ok(view) => Ok(Some(view)),
        Err(err) => {
            tracing::warn!(bridge_id = %bridge.id, error = %err, "outbound bridge delivery could not be made");
            Ok(Some(record_undeliverable(ctx, bridge, event, Some(delivery_id)).await?))
        }
    }
}

/// Ledger row for a delivery that never reached the wire.
async fn record_undeliverable(
    ctx: &AppCtx,
    bridge: &LoadedBridge,
    event: &BridgeEvent,
    delivery_id: Option<&str>,
) -> Result<DeliveryView> {
    let row_id = Uuid::new_v4();
    let delivery_id = delivery_id.map(str::to_string).unwrap_or_else(|| format!("bpd_{}", row_id.simple()));
    record_delivery(ctx, bridge, event, row_id, &delivery_id, "failed", None).await
}

async fn deliver_one<T: OutboundTransport>(
    ctx: &AppCtx,
    transport: &T,
    bridge: &LoadedBridge,
    event: &BridgeEvent,
    fixed_delivery_id: Option<&str>,
    attempts: u32,
) -> Result<DeliveryView> {
    let url = bridge
        .target_url
        .as_deref()
        .ok_or_else(|| Error::invalid("bridge has no targetUrl configured"))?;
    // Re-check URL before dispatch as defense-in-depth.
    ctx.http.check_url(url)?;

    let delivery_row_id = Uuid::new_v4();
    let delivery_id =
        fixed_delivery_id.map(str::to_string).unwrap_or_else(|| format!("bpd_{}", delivery_row_id.simple()));
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let adapter = adapter_for(bridge.kind);
    let payload = adapter.format_outbound(
        event,
        &delivery_id,
        bridge.outbound_secret.as_deref(),
        &bridge.adapter_config,
        now,
    )?;

    // The same signed payload on every attempt: the receiver sees one
    // delivery id however many times it had to be sent.
    let attempts = attempts.clamp(1, 5);
    let mut outcome = ("failed", None);
    for attempt in 1..=attempts {
        outcome = match transport.send(url, &payload).await {
            Ok(code) if (200..300).contains(&code) => ("delivered", Some(code as i16)),
            Ok(code) => ("failed", Some(code as i16)),
            Err(_) => ("failed", None),
        };
        // Only what may pass on its own is worth sending again.
        let transient = matches!(outcome.1, None | Some(408 | 429 | 500..=599));
        if outcome.0 == "delivered" || !transient || attempt == attempts {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250 * u64::from(attempt))).await;
    }
    let (status_str, http_status) = outcome;
    record_delivery(ctx, bridge, event, delivery_row_id, &delivery_id, status_str, http_status).await
}

async fn record_delivery(
    ctx: &AppCtx,
    bridge: &LoadedBridge,
    event: &BridgeEvent,
    delivery_row_id: Uuid,
    delivery_id: &str,
    status_str: &str,
    http_status: Option<i16>,
) -> Result<DeliveryView> {
    let sealed_payload = sealed::seal_json(
        ctx,
        bridge.tenant_id,
        &sealed::aad("bridge_deliveries", delivery_row_id, "payload"),
        &json!({ "event": event, "deliveryId": delivery_id }),
    )
    .await?;

    let mut tx = ctx.db.tenant_tx(bridge.tenant_id).await?;
    let row = sqlx::query(
        "INSERT INTO bridge_deliveries (id, tenant_id, bridge_id, direction, delivery_id, event_type, status, http_status, payload_sealed) \
         VALUES ($1, $2, $3, 'outbound', $4, $5, $6, $7, $8) \
         RETURNING created_at",
    )
    .bind(delivery_row_id)
    .bind(bridge.tenant_id.0)
    .bind(bridge.id)
    .bind(delivery_id)
    .bind(event.kind().as_str())
    .bind(status_str)
    .bind(http_status)
    .bind(&sealed_payload)
    .execute(&mut *tx)
    .await;

    // Fetch created_at cleanly via query_one.
    let _ = row?;
    let created_at: OffsetDateTime = sqlx::query_scalar(
        "SELECT created_at FROM bridge_deliveries WHERE tenant_id = $1 AND id = $2",
    )
    .bind(bridge.tenant_id.0)
    .bind(delivery_row_id)
    .fetch_one(&mut *tx)
    .await?;

    audit::append_system(
        &mut tx,
        bridge.tenant_id,
        "bridge_outbound",
        if status_str == "delivered" {
            "bridge.outbound.delivered"
        } else {
            "bridge.outbound.failed"
        },
        &format!("bridge:{}", bridge.id),
        json!({
            "deliveryId": delivery_id,
            "eventType": event.kind().as_str(),
            "status": status_str,
            "httpStatus": http_status,
        }),
    )
    .await?;
    tx.commit().await?;

    Ok(DeliveryView {
        id: delivery_row_id,
        bridge_id: bridge.id,
        direction: "outbound".to_string(),
        delivery_id: delivery_id.to_string(),
        event_type: event.kind().as_str().to_string(),
        status: status_str.to_string(),
        http_status,
        created_at: created_at
            .format(&Rfc3339)
            .unwrap_or_else(|_| created_at.unix_timestamp().to_string()),
    })
}
