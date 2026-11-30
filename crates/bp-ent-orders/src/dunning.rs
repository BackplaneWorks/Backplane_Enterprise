//! Entitlement and dunning: what a tenant may do given its billing state.
//!
//! The state is derived on read from `billing_accounts` and the clock, so
//! there is no sweep that has to run for a grace period to end. Customer
//! data is never deleted here: an unpaid tenant becomes read only and its
//! Boat VMs stop, nothing more.
//!
//! - [`entitlement`] is the single answer for every gate (API writes, the
//!   relay's VM create / wake gate, the portal banner).
//! - [`write_guard`] is the HTTP middleware that refuses mutating requests
//!   of a read-only tenant with `402 billing_read_only`.

use crate::Svc;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use bp_ent_core::{Db, Principal, Result, TenantId};
use serde::Serialize;
use sqlx::Row;
use time::OffsetDateTime;

/// Default grace window after a failed payment or a cancelled subscription.
pub const DEFAULT_GRACE_DAYS: i64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Entitlement {
    /// Paid and current (`active` / `trialing`).
    Active,
    /// Operator-exempt (invoiced, comped, grandfathered).
    Exempt,
    /// Never subscribed (or checkout not finished): may use the portal,
    /// may not run Boat VMs.
    None,
    /// Payment failed or the subscription ended: read only, VMs paused,
    /// until `until`.
    Grace {
        #[serde(with = "time::serde::rfc3339")]
        until: OffsetDateTime,
    },
    /// The grace window passed without payment. Still read only; nothing
    /// is deleted. Paying restores everything at once.
    Lapsed,
}

impl Entitlement {
    /// May create, start or wake Boat VMs.
    pub fn can_run_compute(&self) -> bool {
        matches!(self, Entitlement::Active | Entitlement::Exempt)
    }

    /// Running Boat VMs must be stopped (not deleted).
    pub fn must_stop_compute(&self) -> bool {
        matches!(self, Entitlement::Grace { .. } | Entitlement::Lapsed)
    }

    /// May change tenant data.
    pub fn can_write(&self) -> bool {
        !self.must_stop_compute()
    }
}

/// Pure classification, unit-tested.
pub fn classify(status: &str, exempt: bool, grace_until: Option<OffsetDateTime>, now: OffsetDateTime) -> Entitlement {
    if exempt {
        return Entitlement::Exempt;
    }
    if let Some(until) = grace_until {
        return if now < until { Entitlement::Grace { until } } else { Entitlement::Lapsed };
    }
    match status {
        "active" | "trialing" => Entitlement::Active,
        "none" | "incomplete" => Entitlement::None,
        // past_due / unpaid / paused / canceled without a recorded grace
        // window: no grace left to give.
        _ => Entitlement::Lapsed,
    }
}

/// The tenant's entitlement now. A tenant without a billing row has never
/// subscribed: [`Entitlement::None`].
pub async fn entitlement(db: &Db, tenant: TenantId) -> Result<Entitlement> {
    let mut tx = db.tenant_tx(tenant).await?;
    let row = sqlx::query("SELECT subscription_status, billing_exempt, grace_until FROM billing_accounts WHERE tenant_id = $1")
        .bind(tenant.0)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let now = OffsetDateTime::now_utc();
    Ok(match row {
        None => Entitlement::None,
        Some(r) => classify(&r.try_get::<String, _>("subscription_status")?, r.try_get("billing_exempt")?, r.try_get("grace_until")?, now),
    })
}

// ------------------------------------------------------------ write guard

/// Mutating requests a read-only tenant may still make: paying, signing in
/// and out, leaving (GDPR / account deletion), revoking credentials and
/// shrinking the org, stopping VMs, and read-only POSTs.
pub fn allowed_while_read_only(method: &Method, path: &str) -> bool {
    const ANY_METHOD_PREFIXES: &[&str] = &["/v1/billing/", "/v1/webhooks/", "/v1/auth/", "/v1/relay/"];
    if ANY_METHOD_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return true;
    }
    let seg: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    match (method, seg.as_slice()) {
        (&Method::DELETE, ["", "v1", "me"]) => true,
        (&Method::DELETE, ["", "v1", "admin", "org"]) => true,
        (&Method::DELETE, ["", "v1", "me", "tokens", _]) => true,
        (&Method::DELETE, ["", "v1", "admin", "tokens", _]) => true,
        (&Method::DELETE, ["", "v1", "admin", "users", _]) => true,
        (&Method::PATCH, ["", "v1", "admin", "users", _, "status"]) => true,
        (&Method::DELETE, ["", "v1", "push", "devices", _]) => true,
        (&Method::POST, ["", "v1", "push", "devices", "unregister"]) => true,
        (&Method::POST, ["", "v1", "vms", _, "stop"]) => true,
        (&Method::DELETE, ["", "v1", "me", "settings-backup"]) => true,
        // Reads that are POSTs.
        (&Method::POST, ["", "v1", "vault", "resolve"]) => true,
        (&Method::POST, ["", "v1", "vault", "secrets", _, "reveal"]) => true,
        (&Method::POST, ["", "v1", "llm", "authorize"]) => true,
        _ => false,
    }
}

fn is_mutating(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The 402 a read-only tenant gets for a write.
pub fn read_only_response(e: &Entitlement) -> Response {
    let message = match e {
        Entitlement::Grace { .. } => "Payment is overdue: this workspace is read only until the payment method is updated.",
        _ => "This workspace's subscription has lapsed: it is read only until billing is renewed. No data has been deleted.",
    };
    (
        StatusCode::PAYMENT_REQUIRED,
        Json(serde_json::json!({ "error": { "code": "billing_read_only", "message": message } })),
    )
        .into_response()
}

/// Middleware over the whole API: a mutating request from a read-only
/// tenant is refused before it reaches a handler.
///
/// It authenticates the request itself (the same check the routers run)
/// and hands the [`Principal`] on, so the inner auth layer does not verify
/// the credentials a second time. A request that does not authenticate is
/// passed through untouched for the route to refuse or serve (public
/// routes). Only enforced when Stripe billing is configured.
pub async fn write_guard(State(svc): State<Svc>, mut req: Request, next: Next) -> Response {
    if !svc.billing_enforced()
        || !is_mutating(req.method())
        || !req.uri().path().starts_with("/v1/")
        || allowed_while_read_only(req.method(), req.uri().path())
        || req.extensions().get::<Principal>().is_some()
    {
        return next.run(req).await;
    }
    let who = match bp_ent_core::http::authenticate(&svc.ctx, req.method(), req.headers()).await {
        Ok(p) => p,
        Err(_) => return next.run(req).await,
    };
    match entitlement(&svc.ctx.db, who.tenant_id).await {
        Ok(e) if !e.can_write() => return read_only_response(&e),
        Ok(_) => {}
        // Fail open on a lookup error: a database problem must not lock
        // paying customers out; the handler hits the same database anyway.
        Err(err) => tracing::warn!(tenant = %who.tenant_id, code = err.code(), "entitlement lookup failed"),
    }
    req.extensions_mut().insert(who);
    next.run(req).await
}

// ------------------------------------------------------------ status API

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BillingStatus {
    /// False when this server does not bill (self-hosted): no banner.
    pub enforced: bool,
    pub entitlement: Entitlement,
    pub can_write: bool,
    pub can_run_compute: bool,
    /// The caller may open checkout / the billing portal.
    pub can_manage: bool,
    pub plan: Option<String>,
}

/// For every member: drives the "Update payment method" banner.
pub async fn status(svc: &Svc, who: &Principal) -> Result<BillingStatus> {
    let enforced = svc.billing_enforced();
    let ent = if enforced { entitlement(&svc.ctx.db, who.tenant_id).await? } else { Entitlement::Exempt };
    let mut tx = svc.ctx.db.tenant_tx(who.tenant_id).await?;
    let plan: Option<String> = sqlx::query_scalar("SELECT plan FROM billing_accounts WHERE tenant_id = $1")
        .bind(who.tenant_id.0)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
    tx.commit().await?;
    Ok(BillingStatus {
        enforced,
        entitlement: ent,
        can_write: ent.can_write(),
        can_run_compute: ent.can_run_compute(),
        can_manage: who.require(bp_ent_core::Permission::BillingManage).is_ok(),
        plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn classification() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(classify("active", false, None, now), Entitlement::Active);
        assert_eq!(classify("trialing", false, None, now), Entitlement::Active);
        assert_eq!(classify("none", false, None, now), Entitlement::None);
        assert_eq!(classify("incomplete", false, None, now), Entitlement::None);
        assert_eq!(classify("canceled", false, None, now), Entitlement::Lapsed);
        assert_eq!(classify("past_due", true, Some(now - Duration::days(30)), now), Entitlement::Exempt);
        let until = now + Duration::days(3);
        assert_eq!(classify("past_due", false, Some(until), now), Entitlement::Grace { until });
        // A grace window wins over a stale "active" (invoice failed, sub not yet updated).
        assert_eq!(classify("active", false, Some(until), now), Entitlement::Grace { until });
        assert_eq!(classify("past_due", false, Some(now - Duration::seconds(1)), now), Entitlement::Lapsed);
    }

    #[test]
    fn gates() {
        let g = Entitlement::Grace { until: OffsetDateTime::now_utc() };
        assert!(!g.can_write() && !g.can_run_compute() && g.must_stop_compute());
        assert!(!Entitlement::Lapsed.can_write() && Entitlement::Lapsed.must_stop_compute());
        assert!(Entitlement::None.can_write() && !Entitlement::None.can_run_compute() && !Entitlement::None.must_stop_compute());
        assert!(Entitlement::Active.can_run_compute() && Entitlement::Exempt.can_run_compute());
    }

    #[test]
    fn read_only_allowlist() {
        let ok = |m: Method, p: &str| allowed_while_read_only(&m, p);
        assert!(ok(Method::POST, "/v1/billing/portal"));
        assert!(ok(Method::POST, "/v1/billing/checkout"));
        assert!(ok(Method::POST, "/v1/webhooks/stripe"));
        assert!(ok(Method::POST, "/v1/auth/logout"));
        assert!(ok(Method::DELETE, "/v1/me"));
        assert!(ok(Method::DELETE, "/v1/me/tokens/abc"));
        assert!(ok(Method::POST, "/v1/vms/abc/stop"));
        assert!(ok(Method::PATCH, "/v1/admin/users/u1/status"));
        assert!(!ok(Method::POST, "/v1/vms"));
        assert!(!ok(Method::POST, "/v1/vms/abc/wake"));
        assert!(!ok(Method::POST, "/v1/orders"));
        assert!(!ok(Method::PUT, "/v1/me/settings-backup"));
        assert!(!ok(Method::POST, "/v1/me/tokens"));
        assert!(!ok(Method::PATCH, "/v1/admin/users/u1/role"));
        assert!(!ok(Method::DELETE, "/v1/me/extra"));
        // Prefix tricks do not match.
        assert!(!ok(Method::POST, "/v1/billingx/portal"));
        assert!(!ok(Method::POST, "/v2/billing/portal"));
    }
}
