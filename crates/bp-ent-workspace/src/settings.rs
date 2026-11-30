//! Settings backup, restore and sync.
//!
//! A snapshot is one JSON document: a person's Backplane settings as their
//! desktop app (or Boat) exported them. The server keeps a short history per
//! person so a new machine can restore, and two machines can converge:
//!
//! - `POST /v1/settings/snapshots` backs up. Identical content is not stored
//!   twice; `baseSha` makes the upload conditional on the head the device
//!   last saw, so a stale device gets `409` and pulls first.
//! - `GET /v1/settings/snapshots/latest` pulls (`If-None-Match` -> `304`).
//! - `POST /v1/settings/snapshots/{id}/restore` makes an older snapshot the
//!   head again, so every device converges on it.
//! - `/v1/settings/baseline` is the org's document: defaults for everyone,
//!   with `lockedKeys` the org enforces. `/v1/settings/effective` is the
//!   merge a client applies.
//!
//! Security & tenancy properties:
//! - Personal snapshots are scoped to `(tenant_id, user_id)`: an org admin
//!   cannot list, read or delete another person's settings.
//! - Documents are stored only envelope-encrypted with the tenant DEK.
//! - Settings must not carry credentials: a key that names a secret and holds
//!   a non-empty string is refused, pointing the client at the vault.

use crate::common::{clean_text, require_user_auth, rfc3339};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bp_ent_core::crypto::sha256;
use bp_ent_core::{audit, AppCtx, Error, Permission, Principal, Result, Tx};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

/// Largest settings document, as canonical JSON.
pub const MAX_DOCUMENT_BYTES: usize = 512 * 1024;
/// Unpinned personal snapshots kept per person.
pub const USER_HISTORY: i64 = 30;
/// Pinned snapshots a person may hold.
pub const MAX_PINNED: i64 = 20;
/// Org baseline revisions kept.
pub const BASELINE_HISTORY: i64 = 20;
const MAX_DEPTH: usize = 32;
const MAX_LOCKED_KEYS: usize = 64;

pub(crate) fn router(ctx: AppCtx) -> Router {
    Router::new()
        .route("/v1/settings/sync", get(sync_status))
        .route("/v1/settings/snapshots", get(list_snapshots).post(create_snapshot))
        .route("/v1/settings/snapshots/latest", get(latest_snapshot))
        .route("/v1/settings/snapshots/{id}", get(get_snapshot).patch(update_snapshot).delete(delete_snapshot))
        .route("/v1/settings/snapshots/{id}/restore", post(restore_snapshot))
        .route("/v1/settings/baseline", get(get_baseline).put(put_baseline).delete(delete_baseline))
        .route("/v1/settings/effective", get(effective))
        .with_state(ctx)
}

// ------------------------------------------------------- document handling

/// Canonical JSON: object keys sorted, no insignificant whitespace. The
/// digest of this is the snapshot's identity.
pub fn canonical_json(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(k.clone()).to_string());
                    out.push(':');
                    write(&m[k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}

/// Does this key name a credential? Compared without case and separators.
fn names_a_secret(key: &str) -> bool {
    let k: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    // `apiKeyName`, `tokenFile`, `secretsBackend`: these point at a secret, they are not one.
    const POINTERS: [&str; 11] = ["name", "ref", "id", "path", "file", "env", "backend", "provider", "enabled", "mode", "url"];
    if POINTERS.iter().any(|s| k.ends_with(s)) {
        return false;
    }
    const NEEDLES: [&str; 9] =
        ["password", "passwd", "secret", "apikey", "accesskey", "privatekey", "authtoken", "bearertoken", "refreshtoken"];
    NEEDLES.iter().any(|n| k.contains(n)) || (k.ends_with("token") && !k.ends_with("maxtoken"))
}

/// Walk the document: bounded depth, and no credentials. Returns the dotted
/// path of the first offending key.
fn find_secret(v: &Value, path: &mut Vec<String>, depth: usize) -> Result<Option<String>> {
    if depth > MAX_DEPTH {
        return Err(Error::invalid("settings are nested too deeply"));
    }
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                path.push(k.clone());
                if names_a_secret(k) && matches!(child, Value::String(s) if !s.trim().is_empty()) {
                    return Ok(Some(path.join(".")));
                }
                if let Some(hit) = find_secret(child, path, depth + 1)? {
                    return Ok(Some(hit));
                }
                path.pop();
            }
            Ok(None)
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                path.push(i.to_string());
                if let Some(hit) = find_secret(child, path, depth + 1)? {
                    return Ok(Some(hit));
                }
                path.pop();
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

#[derive(Debug)]
struct Document {
    canonical: String,
    sha: [u8; 32],
    key_count: i32,
}

fn validate_document(settings: &Value) -> Result<Document> {
    let Value::Object(map) = settings else {
        return Err(Error::invalid("settings must be a JSON object"));
    };
    if let Some(path) = find_secret(settings, &mut Vec::new(), 0)? {
        return Err(Error::invalid(format!(
            "settings must not contain credentials (found at `{}`); store it in the vault and reference it by name",
            clean_text(&path, 120)
        )));
    }
    let canonical = canonical_json(settings);
    if canonical.len() > MAX_DOCUMENT_BYTES {
        return Err(Error::invalid(format!("settings exceed {} KiB", MAX_DOCUMENT_BYTES / 1024)));
    }
    let sha = sha256(canonical.as_bytes());
    Ok(Document { canonical, sha, key_count: map.len().min(i32::MAX as usize) as i32 })
}

fn valid_key_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && p.split('.').all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
}

fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, seg| cur.as_object()?.get(seg))
}

fn set_path(root: &mut Map<String, Value>, path: &str, value: Value) {
    let mut segs: Vec<&str> = path.split('.').collect();
    let last = segs.pop().expect("path has at least one segment");
    let mut cur = root;
    for seg in segs {
        let slot = cur.entry(seg.to_string()).or_insert_with(|| Value::Object(Map::new()));
        if !slot.is_object() {
            *slot = Value::Object(Map::new());
        }
        cur = slot.as_object_mut().expect("just made an object");
    }
    cur.insert(last.to_string(), value);
}

/// What a client applies: the baseline as defaults, the person's settings on
/// top (objects merge key by key), then the org's locked keys forced back.
pub fn merge_effective(baseline: Option<(&Value, &[String])>, user: Option<&Value>) -> Value {
    fn overlay(base: &mut Map<String, Value>, top: &Map<String, Value>) {
        for (k, v) in top {
            match (base.get_mut(k), v) {
                (Some(Value::Object(b)), Value::Object(t)) => overlay(b, t),
                _ => {
                    base.insert(k.clone(), v.clone());
                }
            }
        }
    }
    let mut out = baseline.and_then(|(b, _)| b.as_object().cloned()).unwrap_or_default();
    if let Some(Value::Object(u)) = user {
        overlay(&mut out, u);
    }
    if let Some((b, locked)) = baseline {
        for path in locked {
            if let Some(v) = lookup(b, path) {
                set_path(&mut out, path, v.clone());
            }
        }
    }
    Value::Object(out)
}

fn aad(id: Uuid) -> Vec<u8> {
    format!("settings_snapshots|{id}|payload").into_bytes()
}

fn etag(sha_hex: &str) -> String {
    format!("\"{sha_hex}\"")
}

// ------------------------------------------------------------------- DTOs

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotMeta {
    id: Uuid,
    scope: String,
    seq: i64,
    device_label: String,
    client_version: String,
    note: String,
    origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    restored_from: Option<Uuid>,
    pinned: bool,
    key_count: i32,
    size_bytes: i32,
    sha256: String,
    locked_keys: Vec<String>,
    created_at: String,
    /// Who published it. Present on org baselines only.
    #[serde(skip_serializing_if = "Option::is_none")]
    published_by: Option<String>,
}

const META_COLS: &str = "s.id, s.scope, s.seq, s.device_label, s.client_version, s.note, s.origin, s.restored_from, \
    s.pinned, s.key_count, s.size_bytes, s.content_sha256, s.locked_keys, s.created_at";

fn meta(r: &PgRow) -> SnapshotMeta {
    let sha: Vec<u8> = r.get("content_sha256");
    SnapshotMeta {
        id: r.get("id"),
        scope: r.get("scope"),
        seq: r.get("seq"),
        device_label: r.get("device_label"),
        client_version: r.get("client_version"),
        note: r.get("note"),
        origin: r.get("origin"),
        restored_from: r.get("restored_from"),
        pinned: r.get("pinned"),
        key_count: r.get("key_count"),
        size_bytes: r.get("size_bytes"),
        sha256: hex::encode(sha),
        locked_keys: r.get("locked_keys"),
        created_at: rfc3339(r.get("created_at")),
        published_by: r.try_get("published_by").ok(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotFull {
    #[serde(flatten)]
    meta: SnapshotMeta,
    settings: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    settings: Value,
    #[serde(default)]
    device_label: String,
    #[serde(default)]
    client_version: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    pinned: bool,
    /// The head digest this device last synced. When given and the head has
    /// moved on, the upload is refused with `409`.
    #[serde(default)]
    base_sha: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateResp {
    snapshot: SnapshotMeta,
    /// False when the content equals the current head (nothing was stored).
    created: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateReq {
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaselineReq {
    settings: Value,
    #[serde(default)]
    locked_keys: Vec<String>,
    #[serde(default)]
    note: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Limits {
    max_document_bytes: usize,
    history: i64,
    max_pinned: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncStatus {
    latest: Option<SnapshotMeta>,
    snapshot_count: i64,
    baseline: Option<SnapshotMeta>,
    limits: Limits,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EffectiveOut {
    settings: Value,
    locked_keys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_sha256: Option<String>,
    sha256: String,
}

// ------------------------------------------------------------ data access

async fn head_row(tx: &mut Tx, p: &Principal) -> Result<Option<PgRow>> {
    Ok(sqlx::query(&format!(
        "SELECT {META_COLS}, s.payload_enc FROM settings_snapshots s \
         WHERE s.tenant_id = $1 AND s.scope = 'user' AND s.user_id = $2 ORDER BY s.seq DESC LIMIT 1"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn baseline_row(tx: &mut Tx, p: &Principal) -> Result<Option<PgRow>> {
    Ok(sqlx::query(&format!(
        "SELECT {META_COLS}, s.payload_enc, coalesce(u.email, '') AS published_by FROM settings_snapshots s \
         LEFT JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id \
         WHERE s.tenant_id = $1 AND s.scope = 'org' ORDER BY s.seq DESC LIMIT 1"
    ))
    .bind(p.tenant_id.0)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn open_doc(ctx: &AppCtx, p: &Principal, row: &PgRow) -> Result<Value> {
    let id: Uuid = row.get("id");
    let enc: Vec<u8> = row.get("payload_enc");
    let raw = ctx.cipher.open(p.tenant_id, &aad(id), &enc).await?;
    serde_json::from_slice(&raw).map_err(Error::internal)
}

struct NewSnapshot<'a> {
    scope: &'a str,
    origin: &'a str,
    device_label: &'a str,
    client_version: &'a str,
    note: &'a str,
    pinned: bool,
    restored_from: Option<Uuid>,
    locked_keys: &'a [String],
}

async fn insert_snapshot(ctx: &AppCtx, tx: &mut Tx, p: &Principal, doc: &Document, n: NewSnapshot<'_>) -> Result<SnapshotMeta> {
    let id = Uuid::new_v4();
    let enc = ctx.cipher.seal(p.tenant_id, &aad(id), doc.canonical.as_bytes()).await?;
    let row = sqlx::query(&format!(
        "INSERT INTO settings_snapshots AS s (id, tenant_id, user_id, scope, device_label, client_version, note, origin, \
           restored_from, pinned, key_count, size_bytes, content_sha256, locked_keys, payload_enc) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING {META_COLS}"
    ))
    .bind(id)
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .bind(n.scope)
    .bind(n.device_label)
    .bind(n.client_version)
    .bind(n.note)
    .bind(n.origin)
    .bind(n.restored_from)
    .bind(n.pinned)
    .bind(doc.key_count)
    .bind(doc.canonical.len() as i32)
    .bind(doc.sha.as_slice())
    .bind(n.locked_keys)
    .bind(&enc)
    .fetch_one(&mut **tx)
    .await?;
    Ok(meta(&row))
}

/// Keep the newest unpinned personal snapshots; the head is never trimmed.
async fn trim_history(tx: &mut Tx, p: &Principal) -> Result<()> {
    sqlx::query(
        "DELETE FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'user' AND user_id = $2 AND NOT pinned AND id IN ( \
           SELECT id FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'user' AND user_id = $2 AND NOT pinned \
           ORDER BY seq DESC OFFSET $3)",
    )
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .bind(USER_HISTORY)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn pinned_count(tx: &mut Tx, p: &Principal) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'user' AND user_id = $2 AND pinned",
    )
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .fetch_one(&mut **tx)
    .await?)
}

/// Serialise one person's writers so "is the head still X" and the insert
/// are one step.
async fn lock_user(tx: &mut Tx, p: &Principal) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 7700))")
        .bind(format!("settings:{}:{}", p.tenant_id, p.user_id))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn full_response(meta: SnapshotMeta, settings: Value) -> Response {
    let tag = etag(&meta.sha256);
    let mut resp = Json(SnapshotFull { meta, settings }).into_response();
    if let Ok(v) = HeaderValue::from_str(&tag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    resp
}

// ---------------------------------------------------------------- handlers

async fn sync_status(State(ctx): State<AppCtx>, p: Principal) -> Result<Json<SyncStatus>> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let latest = head_row(&mut tx, &p).await?.as_ref().map(meta);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'user' AND user_id = $2")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .fetch_one(&mut *tx)
        .await?;
    let baseline = baseline_row(&mut tx, &p).await?.as_ref().map(meta);
    tx.commit().await?;
    Ok(Json(SyncStatus {
        latest,
        snapshot_count: count,
        baseline,
        limits: Limits { max_document_bytes: MAX_DOCUMENT_BYTES, history: USER_HISTORY, max_pinned: MAX_PINNED },
    }))
}

async fn list_snapshots(State(ctx): State<AppCtx>, p: Principal) -> Result<Json<Vec<SnapshotMeta>>> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let rows = sqlx::query(&format!(
        "SELECT {META_COLS} FROM settings_snapshots s WHERE s.tenant_id = $1 AND s.scope = 'user' AND s.user_id = $2 ORDER BY s.seq DESC LIMIT 200"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(rows.iter().map(meta).collect()))
}

async fn create_snapshot(State(ctx): State<AppCtx>, p: Principal, Json(req): Json<CreateReq>) -> Result<(StatusCode, Json<CreateResp>)> {
    require_user_auth(&p)?;
    let doc = validate_document(&req.settings)?;
    let device_label = clean_text(&req.device_label, 120);
    let client_version = clean_text(&req.client_version, 64);
    let note = clean_text(&req.note, 280);
    let base_sha = match req.base_sha.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) => Some(s.to_ascii_lowercase()),
        Some(_) => return Err(Error::invalid("baseSha must be a SHA-256 hex digest")),
        None => None,
    };

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    lock_user(&mut tx, &p).await?;
    let head = head_row(&mut tx, &p).await?.as_ref().map(meta);
    if let Some(head) = &head {
        if head.sha256 == hex::encode(doc.sha) {
            tx.commit().await?;
            return Ok((StatusCode::OK, Json(CreateResp { snapshot: head.clone(), created: false })));
        }
    }
    if let Some(base) = &base_sha {
        if head.as_ref().map(|h| &h.sha256) != Some(base) {
            return Err(Error::conflict("settings changed on another device; pull the latest snapshot first"));
        }
    }
    if req.pinned && pinned_count(&mut tx, &p).await? >= MAX_PINNED {
        return Err(Error::invalid(format!("at most {MAX_PINNED} snapshots can be pinned")));
    }
    let snapshot = insert_snapshot(
        &ctx,
        &mut tx,
        &p,
        &doc,
        NewSnapshot {
            scope: "user",
            origin: "backup",
            device_label: &device_label,
            client_version: &client_version,
            note: &note,
            pinned: req.pinned,
            restored_from: None,
            locked_keys: &[],
        },
    )
    .await?;
    trim_history(&mut tx, &p).await?;
    audit::append(
        &mut tx,
        &p,
        "settings.backed_up",
        &format!("settings_snapshot:{}", snapshot.id),
        serde_json::json!({ "device": device_label, "sizeBytes": snapshot.size_bytes, "sha256": snapshot.sha256 }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(CreateResp { snapshot, created: true })))
}

async fn latest_snapshot(State(ctx): State<AppCtx>, p: Principal, headers: HeaderMap) -> Result<Response> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let row = head_row(&mut tx, &p).await?;
    tx.commit().await?;
    let Some(row) = row else { return Err(Error::NotFound) };
    let m = meta(&row);
    let tag = etag(&m.sha256);
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').any(|t| t.trim().trim_start_matches("W/") == tag))
        .unwrap_or(false);
    if matches {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(v) = HeaderValue::from_str(&tag) {
            resp.headers_mut().insert(header::ETAG, v);
        }
        return Ok(resp);
    }
    let settings = open_doc(&ctx, &p, &row).await?;
    Ok(full_response(m, settings))
}

async fn own_row(tx: &mut Tx, p: &Principal, id: Uuid, for_update: bool) -> Result<PgRow> {
    let lock = if for_update { " FOR UPDATE OF s" } else { "" };
    sqlx::query(&format!(
        "SELECT {META_COLS}, s.payload_enc FROM settings_snapshots s \
         WHERE s.tenant_id = $1 AND s.scope = 'user' AND s.user_id = $2 AND s.id = $3{lock}"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)
}

async fn get_snapshot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Response> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let row = own_row(&mut tx, &p, id, false).await?;
    tx.commit().await?;
    let settings = open_doc(&ctx, &p, &row).await?;
    Ok(full_response(meta(&row), settings))
}

async fn update_snapshot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<UpdateReq>) -> Result<Json<SnapshotMeta>> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    lock_user(&mut tx, &p).await?;
    let current = meta(&own_row(&mut tx, &p, id, true).await?);
    let pinned = req.pinned.unwrap_or(current.pinned);
    if pinned && !current.pinned && pinned_count(&mut tx, &p).await? >= MAX_PINNED {
        return Err(Error::invalid(format!("at most {MAX_PINNED} snapshots can be pinned")));
    }
    let note = req.note.as_deref().map(|n| clean_text(n, 280)).unwrap_or(current.note);
    let row = sqlx::query(&format!(
        "UPDATE settings_snapshots s SET pinned = $4, note = $5 WHERE s.tenant_id = $1 AND s.user_id = $2 AND s.id = $3 AND s.scope = 'user' RETURNING {META_COLS}"
    ))
    .bind(p.tenant_id.0)
    .bind(p.user_id.0)
    .bind(id)
    .bind(pinned)
    .bind(&note)
    .fetch_one(&mut *tx)
    .await?;
    // Unpinning may put the history over its cap.
    trim_history(&mut tx, &p).await?;
    tx.commit().await?;
    Ok(Json(meta(&row)))
}

async fn delete_snapshot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<StatusCode> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let res = sqlx::query("DELETE FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'user' AND user_id = $2 AND id = $3")
        .bind(p.tenant_id.0)
        .bind(p.user_id.0)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    audit::append(&mut tx, &p, "settings.snapshot_deleted", &format!("settings_snapshot:{id}"), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Make an older snapshot the head again. The old row stays where it is; a
/// new head with the same content is appended, so devices that sync by
/// "latest" converge on it.
async fn restore_snapshot(State(ctx): State<AppCtx>, p: Principal, Path(id): Path<Uuid>) -> Result<Response> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    lock_user(&mut tx, &p).await?;
    let row = own_row(&mut tx, &p, id, false).await?;
    let source = meta(&row);
    let settings = open_doc(&ctx, &p, &row).await?;
    let head = head_row(&mut tx, &p).await?.as_ref().map(meta);
    if head.as_ref().map(|h| h.sha256 == source.sha256).unwrap_or(false) {
        // Already what every device has.
        tx.commit().await?;
        return Ok(full_response(head.expect("checked above"), settings));
    }
    let doc = validate_document(&settings)?;
    let note = clean_text(&format!("Restored from {}", source.created_at), 280);
    let restored = insert_snapshot(
        &ctx,
        &mut tx,
        &p,
        &doc,
        NewSnapshot {
            scope: "user",
            origin: "restore",
            device_label: &source.device_label,
            client_version: &source.client_version,
            note: &note,
            pinned: false,
            restored_from: Some(source.id),
            locked_keys: &[],
        },
    )
    .await?;
    trim_history(&mut tx, &p).await?;
    audit::append(
        &mut tx,
        &p,
        "settings.restored",
        &format!("settings_snapshot:{}", restored.id),
        serde_json::json!({ "from": source.id, "sha256": restored.sha256 }),
    )
    .await?;
    tx.commit().await?;
    Ok(full_response(restored, settings))
}

// ------------------------------------------------------------ org baseline

async fn get_baseline(State(ctx): State<AppCtx>, p: Principal) -> Result<Response> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let row = baseline_row(&mut tx, &p).await?;
    tx.commit().await?;
    let Some(row) = row else { return Err(Error::NotFound) };
    let settings = open_doc(&ctx, &p, &row).await?;
    Ok(full_response(meta(&row), settings))
}

async fn put_baseline(State(ctx): State<AppCtx>, p: Principal, Json(req): Json<BaselineReq>) -> Result<Json<SnapshotMeta>> {
    require_user_auth(&p)?;
    p.require(Permission::AdminManage)?;
    // Org-wide defaults are set by a person in the console, not by an agent.
    p.require_interactive()?;
    let doc = validate_document(&req.settings)?;
    if req.locked_keys.len() > MAX_LOCKED_KEYS {
        return Err(Error::invalid(format!("at most {MAX_LOCKED_KEYS} keys can be locked")));
    }
    let mut locked: Vec<String> = Vec::new();
    for k in &req.locked_keys {
        let k = k.trim();
        if !valid_key_path(k) {
            return Err(Error::invalid("lockedKeys are dotted paths of letters, digits, `_` and `-`"));
        }
        if lookup(&req.settings, k).is_none() {
            return Err(Error::invalid(format!("locked key `{k}` is not set in the baseline")));
        }
        if !locked.iter().any(|x| x == k) {
            locked.push(k.to_string());
        }
    }
    locked.sort();
    let note = clean_text(&req.note, 280);

    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 7701))")
        .bind(format!("settings-baseline:{}", p.tenant_id))
        .execute(&mut *tx)
        .await?;
    let mut snapshot = insert_snapshot(
        &ctx,
        &mut tx,
        &p,
        &doc,
        NewSnapshot {
            scope: "org",
            origin: "baseline",
            device_label: "",
            client_version: "",
            note: &note,
            pinned: false,
            restored_from: None,
            locked_keys: &locked,
        },
    )
    .await?;
    snapshot.published_by = Some(p.email.clone());
    sqlx::query(
        "DELETE FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'org' AND id IN ( \
           SELECT id FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'org' ORDER BY seq DESC OFFSET $2)",
    )
    .bind(p.tenant_id.0)
    .bind(BASELINE_HISTORY)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &p,
        "settings.baseline_published",
        &format!("settings_snapshot:{}", snapshot.id),
        serde_json::json!({ "lockedKeys": locked, "sha256": snapshot.sha256 }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(snapshot))
}

async fn delete_baseline(State(ctx): State<AppCtx>, p: Principal) -> Result<StatusCode> {
    require_user_auth(&p)?;
    p.require(Permission::AdminManage)?;
    p.require_interactive()?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let res = sqlx::query("DELETE FROM settings_snapshots WHERE tenant_id = $1 AND scope = 'org'").bind(p.tenant_id.0).execute(&mut *tx).await?;
    if res.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    audit::append(&mut tx, &p, "settings.baseline_removed", &format!("tenant:{}", p.tenant_id), serde_json::json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn effective(State(ctx): State<AppCtx>, p: Principal) -> Result<Json<EffectiveOut>> {
    require_user_auth(&p)?;
    let mut tx = ctx.db.tenant_tx(p.tenant_id).await?;
    let user_row = head_row(&mut tx, &p).await?;
    let base_row = baseline_row(&mut tx, &p).await?;
    tx.commit().await?;
    let user = match &user_row {
        Some(r) => Some((meta(r), open_doc(&ctx, &p, r).await?)),
        None => None,
    };
    let base = match &base_row {
        Some(r) => Some((meta(r), open_doc(&ctx, &p, r).await?)),
        None => None,
    };
    let settings = merge_effective(base.as_ref().map(|(m, v)| (v, m.locked_keys.as_slice())), user.as_ref().map(|(_, v)| v));
    let sha = hex::encode(sha256(canonical_json(&settings).as_bytes()));
    Ok(Json(EffectiveOut {
        settings,
        locked_keys: base.as_ref().map(|(m, _)| m.locked_keys.clone()).unwrap_or_default(),
        snapshot_sha256: user.map(|(m, _)| m.sha256),
        baseline_sha256: base.map(|(m, _)| m.sha256),
        sha256: sha,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let a = json!({ "b": 1, "a": { "y": [3, { "q": 1, "p": 2 }], "x": "s" } });
        assert_eq!(canonical_json(&a), r#"{"a":{"x":"s","y":[3,{"p":2,"q":1}]},"b":1}"#);
        let b: Value = serde_json::from_str(r#"{"a":{"x":"s","y":[3,{"p":2,"q":1}]},"b":1}"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&json!({ "k\"ey": "v\n" })), r#"{"k\"ey":"v\n"}"#);
    }

    #[test]
    fn secret_like_keys_are_detected() {
        for k in ["apiKey", "API_KEY", "openai-api-key", "password", "clientSecret", "token", "authToken", "access_token", "private_key"] {
            assert!(names_a_secret(k), "{k}");
        }
        for k in ["theme", "maxTokens", "max_tokens", "tokens", "keymap", "secretsBackend", "apiKeyName", "tokenFile", "passwordEnv", "model"] {
            assert!(!names_a_secret(k), "{k}");
        }
    }

    #[test]
    fn documents_with_credentials_are_refused_with_the_path() {
        let err = validate_document(&json!({ "providers": [{ "name": "x", "apiKey": "sk-123" }] })).unwrap_err();
        assert!(err.to_string().contains("providers.0.apiKey"), "{err}");
        // An empty value or a non-string (a reference object) is fine.
        assert!(validate_document(&json!({ "apiKey": "", "token": { "vault": "openai" }, "maxTokens": 4096 })).is_ok());
        assert!(validate_document(&json!([1, 2])).is_err());
    }

    #[test]
    fn depth_is_bounded() {
        let mut v = json!({});
        for _ in 0..40 {
            v = json!({ "n": v });
        }
        assert!(validate_document(&v).is_err());
    }

    #[test]
    fn effective_merges_defaults_user_and_locks() {
        let base = json!({ "theme": "dark", "llm": { "provider": "anthropic", "zdr": true }, "telemetry": false });
        let user = json!({ "theme": "light", "llm": { "provider": "openai", "model": "x" }, "font": 13 });
        let locked = vec!["llm.provider".to_string(), "telemetry".to_string()];
        let out = merge_effective(Some((&base, &locked)), Some(&user));
        assert_eq!(out, json!({ "theme": "light", "llm": { "provider": "anthropic", "zdr": true, "model": "x" }, "telemetry": false, "font": 13 }));
        assert_eq!(merge_effective(None, Some(&user)), user);
        assert_eq!(merge_effective(Some((&base, &[])), None), base);
        assert_eq!(merge_effective(None, None), json!({}));
    }

    #[test]
    fn key_paths() {
        assert!(valid_key_path("llm.provider"));
        assert!(valid_key_path("a-b_c.d"));
        for bad in ["", ".", "a..b", "a.b.", "a b", "a/b"] {
            assert!(!valid_key_path(bad), "{bad}");
        }
        assert_eq!(lookup(&json!({ "a": { "b": 1 } }), "a.b"), Some(&json!(1)));
        assert_eq!(lookup(&json!({ "a": 1 }), "a.b"), None);
    }
}
