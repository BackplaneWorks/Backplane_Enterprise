//! Standalone `bp-ent-relay` binary and bridge agents:
//! - Server mode (default): client WSS + Boat VM mTLS listener + idle-VM reaper
//! - `boat-agent`: outbound TLS 1.3 mTLS bridge running inside a Boat VM/container
//! - `desktop-bridge`: outbound authenticated WSS bridge running on the Desktop
//! - `login` / `status` / `logout`: sign a Backplane hub in to Enterprise (browser, no files to edit)
//! - `connect`: bridge this machine's hub to the person's remote hub with that sign-in
//! - `vm-secrets-sync`: on a remote hub, fetch the credentials its person granted it
//! - `vm-secrets-applied`: on a remote hub, record which sign-in the hub was started with

#![forbid(unsafe_code)]

use anyhow::{bail, Context};
use bp_ent_core::{config::env_parse, AppCtx};
use bp_ent_relay::{
    bridge, login, vm_secrets, client_router_with_state, mtls_router_with_state, reap_idle_vms_with_registry,
    MtlsRelayServer, RelayConfig, RelayState,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Without RUST_LOG the default filter is ERROR only, which makes a
    // failing bridge silent: default to info.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .json()
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("boat-agent") => {
            let f = parse_flags(&args[1..])?;
            let relay_url = one(&f, "relay-url")?.to_string();
            let ca_cert = PathBuf::from(one(&f, "ca-cert")?);
            let client_cert = PathBuf::from(one(&f, "client-cert")?);
            let client_key = PathBuf::from(one(&f, "client-key")?);
            let local_hub = one(&f, "local-hub")?.to_string();
            let peer_listen: SocketAddr = one(&f, "peer-listen")?.parse().context("invalid --peer-listen")?;
            return bridge::run_boat_agent(
                relay_url,
                ca_cert,
                client_cert,
                client_key,
                local_hub,
                peer_listen,
            )
            .await;
        }
        Some("desktop-bridge") => {
            let f = parse_flags(&args[1..])?;
            let api_url = one(&f, "api-url")?.to_string();
            let vm_id = Uuid::parse_str(one(&f, "vm-id")?).context("invalid --vm-id")?;
            let token_file = PathBuf::from(one(&f, "token-file")?);
            let ca_cert = f.get("ca-cert").filter(|v| !v.is_empty()).map(PathBuf::from);
            let local_hub = one(&f, "local-hub")?.to_string();
            let peer_listen: SocketAddr = one(&f, "peer-listen")?.parse().context("invalid --peer-listen")?;
            return bridge::run_desktop_bridge(
                api_url,
                vm_id,
                token_file,
                ca_cert,
                local_hub,
                peer_listen,
            )
            .await;
        }
        Some("login") => {
            let f = parse_flags(&args[1..])?;
            let msg = login::login(login::LoginOpts {
                url: f.get("url").cloned().unwrap_or_else(|| login::DEFAULT_URL.to_string()),
                home: login::resolve_home(f.get("home").map(String::as_str))?,
                org: f.get("org").cloned().filter(|s| !s.is_empty()),
                provider: f.get("provider").cloned().filter(|s| !s.is_empty()),
                device_name: f.get("device-name").cloned().filter(|s| !s.is_empty()),
                open_browser: !f.contains_key("no-browser"),
            })
            .await?;
            println!("{msg}");
            return Ok(());
        }
        Some("status") => {
            let f = parse_flags(&args[1..])?;
            println!("{}", login::status(&login::resolve_home(f.get("home").map(String::as_str))?).await?);
            return Ok(());
        }
        Some("logout") => {
            let f = parse_flags(&args[1..])?;
            println!("{}", login::logout(&login::resolve_home(f.get("home").map(String::as_str))?).await?);
            return Ok(());
        }
        Some("connect") => {
            let f = parse_flags(&args[1..])?;
            let home = login::resolve_home(f.get("home").map(String::as_str))?;
            let Some((base, token)) = login::read_sign_in(&home)? else { bail!("not signed in: run `bp-ent-relay login` first") };
            let (_, vms) = login::list_vms(&base, &token).await?;
            drop(token);
            let vm = login::pick_vm(&vms, f.get("vm").map(String::as_str))?;
            let local_hub = f.get("local-hub").cloned().unwrap_or_else(|| "http://127.0.0.1:3797".to_string());
            let peer_listen: SocketAddr = f.get("peer-listen").map(String::as_str).unwrap_or("127.0.0.1:3796").parse().context("invalid --peer-listen")?;
            eprintln!("Connecting to remote hub {} through {base}. It is reachable on this machine at http://{peer_listen} while this runs.", vm.name);
            return bridge::run_desktop_bridge(
                base,
                vm.id,
                login::secret_file(&home),
                f.get("ca-cert").filter(|v| !v.is_empty()).map(PathBuf::from),
                local_hub,
                peer_listen,
            )
            .await;
        }
        // The supervisor runs this right before it starts the hub: it records
        // which provider environment the hub is running with.
        Some("vm-secrets-applied") => {
            let f = parse_flags(&args[1..])?;
            vm_secrets::mark_applied(&PathBuf::from(one(&f, "provider-env")?), &PathBuf::from(one(&f, "applied-stamp")?))?;
            return Ok(());
        }
        Some("vm-secrets-sync") => {
            let f = parse_flags(&args[1..])?;
            let cfg = vm_secrets::SyncConfig {
                api_url: one(&f, "api-url")?.to_string(),
                ca_cert: PathBuf::from(one(&f, "ca-cert")?),
                client_cert: PathBuf::from(one(&f, "client-cert")?),
                client_key: PathBuf::from(one(&f, "client-key")?),
                home: PathBuf::from(one(&f, "home")?),
                provider_env: f.get("provider-env").filter(|v| !v.is_empty()).map(PathBuf::from),
                applied_stamp: f.get("applied-stamp").filter(|v| !v.is_empty()).map(PathBuf::from),
            };
            let every = match f.get("watch") {
                Some(s) => Some(Duration::from_secs(s.parse::<u64>().context("--watch takes seconds")?.max(5))),
                None => None,
            };
            let code = vm_secrets::run(cfg, every, f.contains_key("exit-on-provider-change")).await?;
            std::process::exit(code);
        }
        Some("serve") | None => {}
        Some(other) => bail!("unknown subcommand {other:?} (expected serve | login | status | connect | logout | boat-agent | desktop-bridge | vm-secrets-sync | vm-secrets-applied)"),
    }

    let ctx = AppCtx::from_env().await?;
    let mut state = RelayState::from_ctx(ctx)?;
    let idle_secs: u64 = env_parse("BP_RELAY_IDLE_TIMEOUT_SECS", 900)?;
    state.config = RelayConfig {
        idle_timeout: Duration::from_secs(idle_secs),
        ..RelayConfig::default()
    };

    let client_addr: SocketAddr = std::env::var("BP_RELAY_CLIENT_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8081".to_string())
        .parse()?;
    let mtls_addr: SocketAddr = std::env::var("BP_RELAY_MTLS_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8443".to_string())
        .parse()?;
    let mtls_host_raw = std::env::var("BP_RELAY_MTLS_HOST").unwrap_or_else(|_| "localhost".into());
    let mtls_hosts: Vec<&str> = mtls_host_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mtls_hosts = if mtls_hosts.is_empty() { vec!["localhost"] } else { mtls_hosts };

    let client_app = client_router_with_state(state.clone());
    let mtls_app = mtls_router_with_state(state.clone());
    let mtls_server = MtlsRelayServer::new(&state.ca, &mtls_hosts, mtls_app)?;

    let client_listener = TcpListener::bind(client_addr).await?;
    let mtls_listener = TcpListener::bind(mtls_addr).await?;
    tracing::info!(%client_addr, %mtls_addr, "bp-ent-relay listening");

    let reaper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if let Err(err) = reap_idle_vms_with_registry(
                &reaper_state.ctx.db,
                &reaper_state.provisioner,
                &reaper_state.meter_sink,
                reaper_state.config.idle_timeout,
                Some(&reaper_state.registry),
            )
            .await
            {
                tracing::error!(error = %err, "idle VM reaper sweep failed");
            }
        }
    });

    tokio::try_join!(
        async {
            axum::serve(client_listener, client_app)
                .await
                .map_err(anyhow::Error::from)
        },
        mtls_server.serve(mtls_listener),
    )?;

    Ok(())
}

fn parse_flags(args: &[String]) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i]
            .strip_prefix("--")
            .with_context(|| format!("unexpected argument {:?}", args[i]))?;
        // A switch (`--no-browser`) stands alone; anything else takes a value.
        if matches!(key, "no-browser" | "exit-on-provider-change") {
            out.insert(key.to_string(), "true".to_string());
            i += 1;
            continue;
        }
        let val = args
            .get(i + 1)
            .with_context(|| format!("--{key} requires a value"))?;
        out.insert(key.to_string(), val.clone());
        i += 2;
    }
    Ok(out)
}

fn one<'a>(f: &'a HashMap<String, String>, key: &str) -> anyhow::Result<&'a str> {
    f.get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("--{key} is required"))
}
