use axum::http::{header, request::Builder, Method, Request};
use bp_ent_core::{http::CSRF_HEADER, testkit::TEST_ORIGIN};

pub fn session_post(uri: &str, session: &str) -> Builder {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::COOKIE, format!("__Host-bpe_session={session}"))
        .header(header::ORIGIN, TEST_ORIGIN)
        .header(CSRF_HEADER, "1")
        .header(header::CONTENT_TYPE, "application/json")
}
