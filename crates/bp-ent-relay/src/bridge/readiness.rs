//! One readiness exchange per connected Boat session. Only the relay knows
//! the generation and revision. Only the guest can open the local workspace.
use anyhow::{ensure, Context, Result};
use ciborium::Value;
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use rustls::ClientConfig;
use serde::Deserialize;
use serde_json::json;
use std::{path::Path, time::Duration};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    attempt_nonce: Uuid,
    generation: i64,
    expected_manifest_rev: i64,
    restore_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Hydration {
    generation: i64,
    manifest_rev: i64,
}

// Revision zero is a new workspace. For a restore the hydrator must publish
// this boot-local marker atomically after committing the files, never before.
async fn hydrated(attempt: &Attempt, marker: &Path) -> bool {
    if attempt.expected_manifest_rev == 0 {
        return true;
    }
    let Ok(bytes) = tokio::fs::read(marker).await else {
        return false;
    };
    matches!(serde_json::from_slice::<Hydration>(&bytes), Ok(h)
        if h.generation == attempt.generation && h.manifest_rev == attempt.expected_manifest_rev)
}

fn view_greeting(bytes: &[u8]) -> bool {
    // Backplane's append-only wire_dict.rs encodes key "t" as 1 and
    // word "view" as CBOR tag 6 around 16.
    let mut input = bytes;
    let Ok(Value::Map(fields)) = ciborium::from_reader(&mut input) else {
        return false;
    };
    input.is_empty()
        && fields.iter().any(|(key, val)| {
            (key == &Value::from(1) || key.as_text() == Some("t"))
                && (matches!(val, Value::Tag(6, v) if **v == Value::from(16))
                    || val.as_text() == Some("view"))
        })
}

async fn open_view(hub: &Url, token_file: &Path, http: &Client) -> Result<()> {
    ensure!(
        hub.scheme() == "http" && hub.host_str().is_some_and(super::is_loopback_host),
        "expected local hub"
    );
    let health = http
        .get(hub.join("/healthz")?)
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    ensure!(
        health["status"] == "ok"
            && health["safe"] != true
            && health["folding"] != true
            && health.get("migrating").is_none(),
        "hub still starting"
    );

    // A successful /healthz alone doesn't show that the workspace opens.
    // The hub sends its view greeting only after admitting the connection.
    let token = tokio::fs::read_to_string(token_file).await?;
    ensure!(!token.trim().is_empty(), "missing hub credential");
    let mut url = hub.join("/ws?view=1&mobile=1&enc=cbor")?;
    url.set_scheme("ws")
        .map_err(|_| anyhow::anyhow!("invalid hub URL"))?;
    url.query_pairs_mut().append_pair("token", token.trim());
    let addr = hub
        .socket_addrs(|| None)?
        .into_iter()
        .find(|a| a.ip().is_loopback())
        .context("expected local address")?;
    let tcp = TcpStream::connect(addr).await?;
    let (mut ws, _) = tokio_tungstenite::client_async_with_config(
        url.as_str(),
        tcp,
        Some(super::bridge_ws_config(524288)),
    )
    .await?;
    ensure!(
        matches!(ws.next().await, Some(Ok(Message::Binary(b))) if view_greeting(&b)),
        "no view greeting"
    );
    let _ = ws.close(None).await;
    Ok(())
}

fn client() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
}

async fn exchange(
    relay: &Client,
    base: &Url,
    local: &Client,
    hub: &Url,
    token_file: &Path,
    marker: &Path,
    #[cfg(target_os = "linux")] workspace: &Path,
) -> Result<()> {
    let response = relay
        .post(base.join("/v1/relay/readiness-attempt")?)
        .send()
        .await?;
    // Bot Homes and non-workspace endpoints have no paid readiness flow.
    if response.status() == StatusCode::NOT_FOUND {
        return Ok(());
    }
    let attempt: Attempt = response.error_for_status()?.json().await?;
    ensure!(
        attempt.generation > 0
            && attempt.expected_manifest_rev >= 0
            && !attempt.attempt_nonce.is_nil(),
        "invalid readiness attempt"
    );
    #[cfg(target_os = "linux")]
    if !hydrated(&attempt, marker).await {
        if let Some(url) = &attempt.restore_url {
            use crate::hub_client::checkpoint;
            checkpoint::restore(
                workspace,
                url,
                attempt.expected_manifest_rev,
                attempt.generation,
                marker,
            )
            .await?;
        }
    }
    loop {
        if hydrated(&attempt, marker).await
            && matches!(
                tokio::time::timeout(Duration::from_secs(6), open_view(hub, token_file, local))
                    .await,
                Ok(Ok(()))
            )
        {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let reply = relay
        .post(base.join("/v1/relay/readiness-receipt")?)
        .json(&json!({
            "generation": attempt.generation,
            "attemptNonce": attempt.attempt_nonce,
            "hydratedManifestRev": attempt.expected_manifest_rev,
            "toolName": "backplane-view",
            "toolReadyOk": true,
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    ensure!(reply["accepted"] == true, "readiness rejected");
    tracing::info!(generation = attempt.generation, "workspace view ready");
    Ok(())
}

pub(super) async fn report(
    relay_url: &str,
    cfg: ClientConfig,
    local_hub: &str,
    token_file: Option<&Path>,
) {
    let Some(token_file) = token_file else { return };
    let (Ok(mut base), Ok(hub)) = (Url::parse(relay_url), Url::parse(local_hub)) else {
        return;
    };
    if base.scheme() != "wss" || base.set_scheme("https").is_err() {
        return;
    }
    let (Ok(relay), Ok(local)) = (
        client().use_preconfigured_tls(cfg).build(),
        client().build(),
    ) else {
        tracing::warn!("failed to initialize workspace readiness clients");
        return;
    };
    let marker = Path::new("/run/backplane-boat/hydrated.json");
    let retry = async {
        loop {
            if exchange(
                &relay,
                &base,
                &local,
                &hub,
                token_file,
                marker,
                #[cfg(target_os = "linux")]
                Path::new(crate::hub_client::checkpoint::ROOT),
            )
            .await
            .is_ok()
            {
                return;
            }
            // The WebSocket upgrade may complete before session registration.
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(45), retry)
        .await
        .is_err()
    {
        tracing::warn!("workspace readiness not confirmed within 45s");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoatCa, MtlsRelayServer, VerifiedBoatIdentity};
    use axum::{
        extract::ws::{Message as Frame, WebSocketUpgrade},
        routing::{get, post},
        Extension, Json, Router,
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn restored_files_must_match_both_revision_and_generation() {
        let marker = std::env::temp_dir().join(format!("hydrated-{}", Uuid::new_v4()));
        let mut attempt = Attempt {
            generation: 8,
            expected_manifest_rev: 3,
            restore_url: None,
            attempt_nonce: Uuid::new_v4(),
        };
        assert!(!hydrated(&attempt, &marker).await);
        for (generation, rev, ok) in [(7, 3, false), (8, 2, false), (8, 3, true)] {
            std::fs::write(
                &marker,
                json!({"generation":generation,"manifestRev":rev}).to_string(),
            )
            .unwrap();
            assert_eq!(hydrated(&attempt, &marker).await, ok);
        }
        std::fs::remove_file(&marker).unwrap();
        attempt.expected_manifest_rev = 0;
        assert!(hydrated(&attempt, &marker).await);
    }

    #[tokio::test]
    async fn boat_session_reports_only_after_an_authenticated_view_opens() {
        let ca = BoatCa::generate_ephemeral("readiness").unwrap();
        let issued = ca
            .issue_device_cert(
                bp_ent_core::TenantId::new(),
                Uuid::new_v4(),
                Duration::from_secs(3600),
            )
            .unwrap();
        let dir = std::env::temp_dir().join(format!("boat-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        for (file, content) in [
            ("ca", ca.ca_cert_pem()),
            ("cert", issued.cert_pem.as_str()),
            ("key", issued.key_pem.expose().as_str()),
            ("token", "fixture"),
        ] {
            std::fs::write(dir.join(file), content).unwrap();
        }

        let views = Arc::new(AtomicUsize::new(0));
        let opened = views.clone();
        let hub = Router::new()
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/ws",
                get(
                    move |ws: WebSocketUpgrade, uri: axum::http::Uri| async move {
                        assert_eq!(uri.query(), Some("view=1&mobile=1&enc=cbor&token=fixture"));
                        ws.on_upgrade(move |mut ws| async move {
                            // First connection returns a log greeting instead of a view.
                            let kind = if opened.fetch_add(1, Ordering::SeqCst) == 0 {
                                14
                            } else {
                                16
                            };
                            ws.send(Frame::Binary(vec![0xa1, 1, 0xc6, kind].into()))
                                .await
                                .unwrap();
                        })
                    },
                ),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = format!("http://{}", listener.local_addr().unwrap());
        let hub_task = tokio::spawn(async move { axum::serve(listener, hub).await.unwrap() });

        let nonce = Uuid::new_v4();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let tunnel_tx = tx.clone();
        let attempt_tx = tx.clone();
        let app = Router::new()
            .route("/v1/relay/boat/connect", get(move |ws:WebSocketUpgrade, Extension(id):Extension<VerifiedBoatIdentity>| async move {
                tunnel_tx.send((id.serial_hex,json!("connected"))).await.unwrap();
                ws.on_upgrade(|mut socket| async move { while let Some(Ok(_)) = socket.recv().await {} })
            }))
            .route("/v1/relay/readiness-attempt", post(move |Extension(id):Extension<VerifiedBoatIdentity>| async move {
                attempt_tx.send((id.serial_hex,json!("attempt"))).await.unwrap();
                Json(json!({"generation":4,"expectedManifestRev":0,"attemptNonce":nonce}))
            }))
            .route("/v1/relay/readiness-receipt",post(move |Extension(id):Extension<VerifiedBoatIdentity>, Json(body):Json<serde_json::Value>| async move {
                tx.send((id.serial_hex,body)).await.unwrap();
                Json(json!({"accepted":true}))
            }));
        let relay = MtlsRelayServer::new(&ca, &["localhost"], app).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "wss://localhost:{}/v1/relay/boat/connect",
            listener.local_addr().unwrap().port()
        );
        let server = tokio::spawn(async move { relay.serve(listener).await.unwrap() });
        let agent = tokio::spawn(super::super::run_boat_agent(
            url,
            dir.join("ca"),
            dir.join("cert"),
            dir.join("key"),
            local,
            "127.0.0.1:0".parse().unwrap(),
            Some(dir.join("token")),
        ));
        for expected in [
            json!("connected"),
            json!("attempt"),
            json!({"generation":4,"hydratedManifestRev":0,"attemptNonce":nonce,"toolName":"backplane-view","toolReadyOk":true}),
        ] {
            let (serial, body) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(serial, issued.serial_hex);
            assert_eq!(body, expected);
        }
        assert_eq!(views.load(Ordering::SeqCst), 2);
        assert!(!agent.is_finished());
        agent.abort();
        server.abort();
        hub_task.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }
    // Exercise the actual DB, relay tunnel, attempt and receipt handlers.
    // Only storage and the hub view are loopback fixtures.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn restored_generation_bills_only_after_verified_files_and_view() -> Result<()> {
        use axum::{
            body::to_bytes,
            middleware::map_response,
            response::{IntoResponse, Response},
        };
        use bp_ent_core::{testkit::TestDb, Role};
        use sha2::{Digest, Sha256};
        use std::fs;
        let Some(db) = TestDb::new([crate::migrator()]).await else {
            return Ok(());
        };
        ensure!(
            std::env::var_os("BP_VM_WORKSPACE_S3_BUCKET").is_none(),
            "run without live storage configuration"
        );
        let tenant = db.tenant("restore").await;
        let owner = db.user(tenant, Role::Engineer).await;
        let vm = Uuid::new_v4();
        let ca = Arc::new(BoatCa::generate_ephemeral("restore test")?);
        let cert = ca.issue_device_cert(tenant, vm, Duration::from_secs(3600))?;
        let state = crate::RelayState::with_ca(db.app_ctx(), ca.clone());
        sqlx::query(
            "INSERT INTO boat_vms (id, tenant_id, name, state, vm_tier, s3_manifest_rev)
            VALUES ($1,$2,'restored','running','cloud_workspace',41)",
        )
        .bind(vm)
        .bind(tenant.0)
        .execute(db.admin_pool())
        .await?;
        sqlx::query(
            "INSERT INTO boat_device_certs (tenant_id,vm_id,serial_hex,spiffe_uri,expires_at)
            VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(tenant.0)
        .bind(vm)
        .bind(&cert.serial_hex)
        .bind(&cert.spiffe_uri)
        .bind(cert.expires_at)
        .execute(db.admin_pool())
        .await?;
        let ledger = crate::WorkspaceCreditLedger::new(state.ctx.db.clone());
        ledger
            .upsert_credit_account(tenant, owner.user_id.0, 2_000_000, None, 0)
            .await?;
        let wake = ledger
            .wake_reserve_generation(tenant, vm, 1, owner.user_id.0, 1_000_000)
            .await?;
        let gate = state.readiness_gate.clone();
        gate.begin_generation(tenant, vm, wake.generation, 41);

        let dir = std::env::temp_dir().join(format!("restore-{}", Uuid::new_v4()));
        let root = dir.join("workspace");
        fs::create_dir_all(&root)?;
        let token = dir.join("token");
        let marker = dir.join("hydrated.json");
        fs::write(&token, "fixture")?;
        // A BPWS1 snapshot with one file "a" containing "hi". First GET
        // has a corrupt checksum, second GET returns the original object.
        let mut object = b"BPWS1\0".to_vec();
        object.extend(41_i64.to_be_bytes());
        object.extend(b"\0\x01a\x01");
        object.extend(2_u64.to_be_bytes());
        object.extend(b"hi");
        object.extend_from_slice(&Sha256::digest(&object));
        let gets = Arc::new(AtomicUsize::new(0));
        let downloads = gets.clone();
        let restored_file = root.join("a");
        let hub = Router::new()
            .route(
                "/snapshot",
                get(move || async move {
                    let mut bytes = object;
                    if gets.fetch_add(1, Ordering::SeqCst) == 0 {
                        *bytes.last_mut().unwrap() ^= 1;
                    }
                    bytes
                }),
            )
            .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
            .route(
                "/ws",
                get(move |ws: WebSocketUpgrade| async move {
                    assert_eq!(fs::read(restored_file).unwrap(), b"hi");
                    ws.on_upgrade(|mut socket| async move {
                        socket
                            .send(Frame::Binary(vec![0xa1, 1, 0xc6, 16].into()))
                            .await
                            .unwrap();
                    })
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let hub_url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let hub_task = tokio::spawn(async move { axum::serve(listener, hub).await });
        let snapshot = hub_url.join("/snapshot")?;
        let app =
            crate::mtls_router_with_state(state).layer(map_response(move |response: Response| {
                let snapshot = snapshot.clone();
                async move {
                    if response.status() != StatusCode::OK {
                        return response;
                    }
                    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
                    let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if data.get("attemptNonce").is_some() {
                        assert_eq!(data["expectedManifestRev"], 41);
                        data["restoreUrl"] = json!(snapshot.as_str());
                    }
                    Json(data).into_response()
                }
            }));
        let server = MtlsRelayServer::with_readiness_gate(&ca, &["localhost"], app, gate.clone())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = Url::parse(&format!(
            "https://localhost:{}",
            listener.local_addr()?.port()
        ))?;
        let server_task = tokio::spawn(async move { server.serve(listener).await });
        for (name, contents) in [
            ("ca", ca.ca_cert_pem()),
            ("cert", cert.cert_pem.as_str()),
            ("key", cert.key_pem.expose().as_str()),
        ] {
            fs::write(dir.join(name), contents)?;
        }
        let cfg =
            super::super::boat_tls_config(&dir.join("ca"), &dir.join("cert"), &dir.join("key"))?;
        let mut url = base.join("/v1/relay/boat/connect")?;
        url.set_scheme("wss").unwrap();
        let mut socket = super::super::connect_boat_with_config(url.as_str(), cfg.clone()).await?;
        let relay = client().use_preconfigured_tls(cfg).build()?;
        let local = client().build()?;
        let run = || {
            tokio::time::timeout(
                Duration::from_secs(8),
                exchange(&relay, &base, &local, &hub_url, &token, &marker, &root),
            )
        };
        assert!(run().await?.is_err());
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        assert!(!marker.exists() && !root.join("a").exists());
        assert!(!gate.snapshot(tenant, vm).billing_active);
        let paid = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM workspace_meter_intervals WHERE vm_id=$1 AND kind='paid'",
            )
            .bind(vm)
            .fetch_one(db.admin_pool())
        };
        assert_eq!(paid().await?, 0);
        run().await??;
        assert_eq!(downloads.load(Ordering::SeqCst), 2);
        assert_eq!(paid().await?, 1);
        assert!(gate.snapshot(tenant, vm).billing_active);
        gate.advance_ready_cursor(tenant, vm, 3)?;
        socket.close(None).await?;
        // Closing the socket settles precisely the three ready seconds.
        // Wait for the DB commit, which follows the in-memory disconnect.
        let balance = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let account = ledger.get_credit_account(tenant, owner.user_id.0).await?;
                if account.balance_microcredits != 2_000_000 {
                    return Ok::<_, bp_ent_core::Error>(account.balance_microcredits);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await??;
        assert!(!gate.snapshot(tenant, vm).billing_active);
        assert_eq!(
            balance,
            2_000_000 - 3 * crate::STANDARD_WORKSPACE_RATE_MICROCREDITS_PER_SEC
        );
        hub_task.abort();
        server_task.abort();
        fs::remove_dir_all(dir)?;
        db.cleanup().await;
        Ok(())
    }
}
