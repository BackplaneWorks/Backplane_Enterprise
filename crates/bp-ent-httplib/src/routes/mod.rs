//! Axum routers and security response headers for `bp-ent-httplib`.

pub mod httplib;
pub mod librarian;

use crate::cache::TenantScopedCache;
use axum::body::Body;
use axum::http::{header, HeaderValue, Request};
use axum::middleware::Next;
use axum::response::Response;
use bp_ent_core::AppCtx;

#[derive(Clone)]
pub struct HttpLibState {
    pub ctx: AppCtx,
    pub cache: TenantScopedCache,
}

impl HttpLibState {
    pub fn new(ctx: AppCtx) -> Self {
        Self {
            ctx,
            cache: TenantScopedCache::default(),
        }
    }
}

/// Ensures private library payloads are never stored in shared proxy/CDN caches
/// and always vary at least on the `Authorization` credential (preserving
/// richer route-level `Vary` headers such as `Authorization, Cookie`).
pub async fn private_no_store_headers(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers
        .entry(header::VARY)
        .or_insert_with(|| HeaderValue::from_static("Authorization, Cookie"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{middleware, routing::get, Router};
    use tower::ServiceExt;

    #[tokio::test]
    async fn private_no_store_headers_preserves_existing_vary_and_defaults_to_authorization_and_cookie() {
        let app = Router::new()
            .route(
                "/artifact",
                get(|| async { ([(header::VARY, "Authorization, Cookie, Origin")], "svg") }),
            )
            .route("/plain", get(|| async { "ok" }))
            .layer(middleware::from_fn(private_no_store_headers));

        let res_art = app
            .clone()
            .oneshot(Request::builder().uri("/artifact").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res_art.headers()[header::VARY], "Authorization, Cookie, Origin");
        assert_eq!(res_art.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(res_art.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

        let res_plain = app
            .oneshot(Request::builder().uri("/plain").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res_plain.headers()[header::VARY], "Authorization, Cookie");
    }
}
