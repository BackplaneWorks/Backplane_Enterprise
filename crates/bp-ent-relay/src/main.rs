//! Standalone `bp-ent-relay` binary and bridge agents:
//! - Server mode (default): client WSS + Boat VM mTLS listener + idle-VM reaper
//! - `boat-agent`: outbound TLS 1.3 mTLS bridge running inside a Boat VM/container
//! - `desktop-bridge`: outbound authenticated WSS bridge running on the Desktop
//! - `login` / `status` / `logout`: sign a Backplane hub in to Enterprise (browser, no files to edit)
//! - `connect`: bridge this machine's hub to the person's remote hub with that sign-in
//! - `vm-secrets-sync`: on a remote hub, fetch the credentials its person granted it
//! - `vm-config-sync`: on a remote hub, sync policy-filtered MCP servers and custom skills
//! - `vm-pairing`: on a remote hub, let its person's desktop pair with it (nobody is at the VM)
//! - `vm-secrets-applied`: on a remote hub, record which sign-in the hub was started with

#![forbid(unsafe_code)]

use anyhow::{bail, Context};
use bp_ent_core::{config::env_parse, AppCtx};
use bp_ent_relay::{
    bridge, login, vm_config, vm_pairing, vm_secrets, client_router_with_state, mtls_router_with_state, reap_idle_vms_with_registry,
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
                // The hub's own credential (`<hub home>/token`): with it, the person's phone
                // reaches this hub through the control plane (`/v1/relay/hub/{vm}/…`).
                f.get("hub-token-file").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| std::env::var_os("BP_HUB_TOKEN_FILE").filter(|v| !v.is_empty()).map(PathBuf::from)),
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
        Some("desktop-link") => {
            let f = parse_flags(&args[1..])?;
            let stop = bp_ent_relay::desktop_link::run_desktop_link(bp_ent_relay::desktop_link::LinkOpts {
                api_url: one(&f, "api-url")?.to_string(),
                token_file: PathBuf::from(one(&f, "token-file")?),
                state_dir: PathBuf::from(one(&f, "state-dir")?),
                name: one(&f, "name")?.to_string(),
                local_hub: one(&f, "local-hub")?.to_string(),
                peer_listen: one(&f, "peer-listen")?.parse().context("invalid --peer-listen")?,
                ca_cert: f.get("ca-cert").filter(|v| !v.is_empty()).map(PathBuf::from),
                relay_url: f.get("relay-url").filter(|v| !v.is_empty()).cloned(),
                relink: f.contains_key("relink"),
                hub_token_file: f
                    .get("hub-token-file")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| std::env::var_os("BP_HUB_TOKEN_FILE").filter(|v| !v.is_empty()).map(PathBuf::from)),
            })
            .await?;
            bp_ent_relay::desktop_link::finish(stop)
        }
        Some("desktop-unlink") => {
            let f = parse_flags(&args[1..])?;
            return bp_ent_relay::desktop_link::run_desktop_unlink(bp_ent_relay::desktop_link::UnlinkOpts {
                api_url: one(&f, "api-url")?.to_string(),
                token_file: PathBuf::from(one(&f, "token-file")?),
                state_dir: PathBuf::from(one(&f, "state-dir")?),
                ca_cert: f.get("ca-cert").filter(|v| !v.is_empty()).map(PathBuf::from),
            })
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
            let peer_listen: SocketAddr = match f.get("peer-listen") {
                Some(a) => a.parse().context("invalid --peer-listen")?,
                None => login::default_door(vm.id),
            };
            eprintln!("Connecting to remote hub {} through {base}. It is reachable on this machine at http://{peer_listen} while this runs.", vm.name);
            let bridge = bridge::run_desktop_bridge(
                base.clone(),
                vm.id,
                login::secret_file(&home),
                f.get("ca-cert").filter(|v| !v.is_empty()).map(PathBuf::from),
                local_hub,
                peer_listen,
            );
            if !f.contains_key("pair") {
                return bridge.await;
            }
            // --pair: once the bridge reaches the remote hub, pair this desktop's
            // hub with it (nobody has to be at the VM), then keep the bridge up.
            let backplane_bin = PathBuf::from(f.get("backplane-bin").map(String::as_str).unwrap_or("backplane"));
            let over_link = !f.contains_key("no-over-link");
            let pair_wait_secs: u64 = f
                .get("pair-wait-secs")
                .map(|s| s.parse::<u64>())
                .transpose()
                .context("--pair-wait-secs takes seconds")?
                .unwrap_or(300)
                .clamp(30, 600);
            let pairing = async {
                let probe = reqwest::Client::builder().timeout(Duration::from_secs(5)).build()?;
                let mut reached = false;
                for _ in 0..pair_wait_secs {
                    if matches!(probe.get(format!("http://{peer_listen}/healthz")).send().await, Ok(r) if r.status().is_success()) {
                        reached = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                if !reached {
                    bail!("the remote hub did not answer through the relay within {pair_wait_secs} seconds (it may still be starting)");
                }
                let Some((_, token)) = login::read_sign_in(&home)? else { bail!("not signed in: run `bp-ent-relay login` first") };
                vm_pairing::pair_desktop(vm_pairing::DesktopPair { base: &base, token: &token, vm_id: vm.id, home: &home, door: peer_listen, backplane_bin: &backplane_bin, over_link }).await
            };
            tokio::pin!(bridge);
            tokio::select! {
                r = &mut bridge => return r,
                paired = pairing => match paired {
                    Ok(line) => eprintln!("{line} Your desktop and {} now share projects, threads and bots.", vm.name),
                    Err(e) => eprintln!("Connected, but not paired: {}", bridge::scrub_err(&format!("{e:#}"))),
                },
            }
            return bridge.await;
        }
        // The supervisor runs this right before it starts the hub: it records
        // which provider environment the hub is running with.
        Some("vm-secrets-applied") => {
            let f = parse_flags(&args[1..])?;
            vm_secrets::mark_applied(&PathBuf::from(one(&f, "provider-env")?), &PathBuf::from(one(&f, "applied-stamp")?))?;
            return Ok(());
        }
        // On a remote hub: let its person pair their desktop with it, with nobody at the VM.
        Some("vm-pairing") => {
            let f = parse_flags(&args[1..])?;
            let cfg = vm_pairing::VmPairConfig {
                api_url: one(&f, "api-url")?.to_string(),
                ca_cert: PathBuf::from(one(&f, "ca-cert")?),
                client_cert: PathBuf::from(one(&f, "client-cert")?),
                client_key: PathBuf::from(one(&f, "client-key")?),
                home: PathBuf::from(one(&f, "home")?),
                backplane_bin: PathBuf::from(f.get("backplane-bin").map(String::as_str).unwrap_or("backplane")),
            };
            let every = Duration::from_secs(f.get("watch").map(|s| s.parse::<u64>()).transpose().context("--watch takes seconds")?.unwrap_or(3).clamp(2, 60));
            return vm_pairing::run_vm(cfg, every).await;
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
        Some("vm-config-sync") => {
            let f = parse_flags(&args[1..])?;
            let cfg = vm_config::ConfigSyncConfig {
                api_url: one(&f, "api-url")?.to_string(),
                ca_cert: PathBuf::from(one(&f, "ca-cert")?),
                client_cert: PathBuf::from(one(&f, "client-cert")?),
                client_key: PathBuf::from(one(&f, "client-key")?),
                home: PathBuf::from(one(&f, "home")?),
            };
            let every = match f.get("watch") {
                Some(s) => Some(Duration::from_secs(s.parse::<u64>().context("--watch takes seconds")?.max(5))),
                None => None,
            };
            return vm_config::run(cfg, every).await;
        }
        Some("serve") | None => {}
        Some(other) => bail!("unknown subcommand {other:?} (expected serve | login | status | connect | logout | boat-agent | desktop-bridge | desktop-link | desktop-unlink | vm-secrets-sync | vm-secrets-applied | vm-config-sync | vm-pairing)"),
    }

    let ctx = AppCtx::from_env().await?;
    let mut state = RelayState::from_ctx(ctx)?;
    state.provisioner = bp_ent_relay::ec2_provisioner::tier_provisioner_from_env(
        state.ctx.db.clone(),
        state.ctx.cipher.clone(),
    )
    .await?;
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
        if matches!(key, "no-browser" | "exit-on-provider-change" | "pair" | "no-over-link" | "relink") {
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
