//! `bp-ent-relay vm-secrets-sync`: runs on a remote hub (VM) and brings it
//! the credentials its person granted it.
//!
//! It asks the control plane over the VM's own mTLS certificate
//! (`POST /v1/relay/vm/secrets`) and writes what comes back where the
//! Backplane hub and its agents already look:
//!
//! - `<home>/secrets/api.env` (`NAME='value'` lines, 0600): the hub's API
//!   keys file. Agents are told the names and load the file themselves; the
//!   hub re-reads it, so a new, rotated or revoked key applies without a
//!   restart. Lines the person added on the VM by hand are left alone.
//! - an optional provider environment file (`--provider-env`): only the
//!   well-known sign-in variables of the agent CLIs ([`PROVIDER_VARS`]), for
//!   the hub's own environment (`EnvironmentFile=` / `source`). A change
//!   there needs a hub restart, which is why the command can report it
//!   (`--exit-on-provider-change`, exit code [`EXIT_PROVIDER_CHANGED`]).
//! - `<home>/secrets/enterprise-vm-secrets.json`: which names this command
//!   manages and at which version. No values.
//!
//! A credential that is revoked, deleted, or whose grant stopped holding is
//! removed from both files at the next run. Values are never logged or
//! printed, and files are replaced atomically with owner-only permissions.

use anyhow::{bail, Context};
use bp_ent_core::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// The agent CLIs' own sign-in variables: the only names that go into the
/// hub's environment.
pub const PROVIDER_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
];

/// Exit code of a run that changed the provider environment file.
pub const EXIT_PROVIDER_CHANGED: i32 = 10;

const STATE_FILE: &str = "enterprise-vm-secrets.json";

pub struct SyncConfig {
    /// Base URL of the control plane's mTLS listener (`https://host:8443`).
    pub api_url: String,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// The hub's home on this VM.
    pub home: PathBuf,
    pub provider_env: Option<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub total: usize,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub provider_changed: bool,
}

impl std::fmt::Display for SyncReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} credential(s) on this remote hub ({} new, {} updated, {} removed)", self.total, self.added, self.updated, self.removed)?;
        if self.provider_changed {
            write!(f, "; agent sign-in changed: restart the hub to apply it")?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Held {
    id: Uuid,
    version: i32,
}

/// `envName -> what is held`. No values.
#[derive(Serialize, Deserialize, Default, Debug)]
struct State {
    v: u32,
    #[serde(default)]
    secrets: BTreeMap<String, Held>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSecret {
    id: Uuid,
    env_name: String,
    version: i32,
    #[serde(default)]
    value: Option<Secret<String>>,
}

#[derive(Deserialize)]
struct WireOut {
    secrets: Vec<WireSecret>,
}

// ------------------------------------------------------------ file helpers

fn valid_env_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.starts_with(|c: char| c.is_ascii_digit())
        && n.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The name an `api.env` line sets ("" for anything else).
fn line_name(l: &str) -> &str {
    match l.trim().split_once('=') {
        Some((n, _)) if valid_env_name(n) => n,
        _ => "",
    }
}

/// Single quotes, each `'` written `'\''`, line breaks dropped (the hub's
/// own quoting).
fn quote(v: &str) -> String {
    let mut o = String::from("'");
    for c in v.trim().chars() {
        match c {
            '\'' => o.push_str("'\\''"),
            '\n' | '\r' => {}
            _ => o.push(c),
        }
    }
    o.push('\'');
    o
}

fn read_or_empty(p: &Path) -> anyhow::Result<String> {
    match std::fs::read_to_string(p) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", p.display())),
    }
}

/// Replace `path` atomically, owner-only. An empty text removes the file.
fn write_private(path: &Path, text: &str) -> anyhow::Result<()> {
    if text.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
        };
    }
    let dir = path.parent().context("path has no folder")?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("file"), std::process::id()));
    let res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("write {}", path.display()))
}

fn secrets_dir(home: &Path) -> anyhow::Result<PathBuf> {
    let dir = home.join("secrets");
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

// ---------------------------------------------------------------- the sync

/// What the control plane says this VM may hold, given what it holds.
async fn fetch(cfg: &SyncConfig, have: &BTreeMap<Uuid, i32>) -> anyhow::Result<Vec<WireSecret>> {
    let base = cfg.api_url.trim().trim_end_matches('/');
    if !base.starts_with("https://") {
        bail!("--api-url must be https:// (the control plane's mTLS listener)");
    }
    let ca_pem = std::fs::read(&cfg.ca_cert).context("read CA cert")?;
    let cert_pem = std::fs::read(&cfg.client_cert).context("read client cert")?;
    let key_pem = std::fs::read(&cfg.client_key).context("read client key")?;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut std::io::Cursor::new(&ca_pem)) {
        roots.add(c?)?;
    }
    let certs: Vec<_> = rustls_pemfile::certs(&mut std::io::Cursor::new(&cert_pem)).collect::<Result<_, _>>()?;
    let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(&key_pem))?.context("missing private key")?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let resp = client
        .post(format!("{base}/v1/relay/vm/secrets"))
        .json(&serde_json::json!({ "have": have }))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach the control plane: {}", e.without_url()))?;
    let status = resp.status();
    if !status.is_success() {
        bail!(match status.as_u16() {
            401 => "the control plane did not accept this VM's certificate (expired or revoked)".to_string(),
            403 => "this VM is stopped or no longer exists on the control plane".to_string(),
            404 => "the control plane does not offer credential handoff (it needs an update)".to_string(),
            429 => "too many syncs; try again in a minute".to_string(),
            c => format!("the control plane answered {c}"),
        });
    }
    // The body holds values: parse it straight into `Secret`s, never to text.
    let out: WireOut = resp.json().await.map_err(|_| anyhow::anyhow!("the control plane sent an answer this version does not understand"))?;
    Ok(out.secrets)
}

/// Apply `wire` to the files. `Ok(None)` means the VM's record did not match
/// its files (a value was needed but not sent): sync again holding nothing.
fn apply(cfg: &SyncConfig, state: &State, wire: Vec<WireSecret>) -> anyhow::Result<Option<SyncReport>> {
    let dir = secrets_dir(&cfg.home)?;
    let api_path = dir.join("api.env");
    let old_api = read_or_empty(&api_path)?;
    let mut report = SyncReport::default();
    let mut next = State { v: 1, secrets: BTreeMap::new() };

    // Lines we do not manage stay; lines we manage are rebuilt below.
    let mut lines: Vec<String> = Vec::new();
    let mut ours: BTreeMap<String, String> = BTreeMap::new();
    for l in old_api.lines().filter(|l| !l.trim().is_empty()) {
        let n = line_name(l);
        if !n.is_empty() && state.secrets.contains_key(n) {
            ours.insert(n.to_string(), l.to_string());
        } else {
            lines.push(l.to_string());
        }
    }
    let mut provider: BTreeMap<String, String> = BTreeMap::new();
    let old_provider = match &cfg.provider_env {
        Some(p) => read_or_empty(p)?,
        None => String::new(),
    };
    for s in wire {
        if !valid_env_name(&s.env_name) || next.secrets.contains_key(&s.env_name) {
            continue;
        }
        let held = state.secrets.get(&s.env_name);
        let line = match (&s.value, ours.get(&s.env_name)) {
            (Some(v), _) => format!("{}={}", s.env_name, quote(v.expose())),
            (None, Some(l)) if held.map(|h| (h.id, h.version)) == Some((s.id, s.version)) => l.clone(),
            _ => return Ok(None),
        };
        match held {
            None => report.added += 1,
            Some(h) if h.id != s.id || h.version != s.version => report.updated += 1,
            Some(_) => {}
        }
        // A name the person also set by hand: the granted one replaces it.
        lines.retain(|l| line_name(l) != s.env_name);
        if PROVIDER_VARS.contains(&s.env_name.as_str()) {
            let quoted = line.split_once('=').map(|(_, v)| v.to_string()).unwrap_or_default();
            // systemd's EnvironmentFile has no `'\''`: such a value stays in api.env only.
            if !quoted.contains("'\\''") {
                provider.insert(s.env_name.clone(), quoted);
            }
        }
        lines.push(line);
        next.secrets.insert(s.env_name, Held { id: s.id, version: s.version });
    }
    report.total = next.secrets.len();
    report.removed = state.secrets.keys().filter(|n| !next.secrets.contains_key(*n)).count();

    let new_api = if lines.is_empty() { String::new() } else { format!("{}\n", lines.join("\n")) };
    if new_api != old_api {
        write_private(&api_path, &new_api)?;
    }
    if let Some(p) = &cfg.provider_env {
        let text: String = provider.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        if text != old_provider {
            write_private(p, &text)?;
            report.provider_changed = true;
        }
    }
    let state_text = if next.secrets.is_empty() { String::new() } else { format!("{}\n", serde_json::to_string_pretty(&next)?) };
    write_private(&dir.join(STATE_FILE), &state_text)?;
    Ok(Some(report))
}

fn load_state(home: &Path) -> State {
    std::fs::read_to_string(home.join("secrets").join(STATE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<State>(&t).ok())
        .filter(|s| s.v == 1)
        .unwrap_or_default()
}

/// One sync. Safe to run as often as wanted: it only writes on a change.
pub async fn sync_once(cfg: &SyncConfig) -> anyhow::Result<SyncReport> {
    let state = load_state(&cfg.home);
    let have: BTreeMap<Uuid, i32> = state.secrets.values().map(|h| (h.id, h.version)).collect();
    let wire = fetch(cfg, &have).await?;
    if let Some(r) = apply(cfg, &state, wire)? {
        return Ok(r);
    }
    // Our record said we hold something the files no longer have: start over.
    let wire = fetch(cfg, &BTreeMap::new()).await?;
    apply(cfg, &state, wire)?.context("the control plane did not send a value it listed")
}

/// Sync every `every`, forever (or until a provider change, when asked to
/// exit on one so a supervisor restarts the hub with its new environment).
pub async fn run(cfg: SyncConfig, every: Option<Duration>, exit_on_provider_change: bool) -> anyhow::Result<i32> {
    let mut failures = 0u32;
    loop {
        match sync_once(&cfg).await {
            Ok(r) => {
                failures = 0;
                if r.added + r.updated + r.removed > 0 || r.provider_changed || every.is_none() {
                    tracing::info!(total = r.total, added = r.added, updated = r.updated, removed = r.removed, provider_changed = r.provider_changed, "vm-secrets-sync");
                    println!("{r}");
                }
                if r.provider_changed && exit_on_provider_change {
                    return Ok(EXIT_PROVIDER_CHANGED);
                }
            }
            Err(e) => {
                let msg = crate::bridge::scrub_err(&format!("{e:#}"));
                if every.is_none() {
                    bail!(msg);
                }
                failures += 1;
                tracing::warn!(error = %msg, failures, "vm-secrets-sync failed; will retry");
            }
        }
        let Some(every) = every else { return Ok(0) };
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(home: &Path, provider: bool) -> SyncConfig {
        SyncConfig {
            api_url: "https://unused".into(),
            ca_cert: PathBuf::new(),
            client_cert: PathBuf::new(),
            client_key: PathBuf::new(),
            home: home.to_path_buf(),
            provider_env: provider.then(|| home.join("provider.env")),
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bpe-vmsec-{tag}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn w(id: Uuid, name: &str, version: i32, value: Option<&str>) -> WireSecret {
        WireSecret { id, env_name: name.into(), version, value: value.map(|v| Secret::new(v.to_string())) }
    }

    fn step(c: &SyncConfig, wire: Vec<WireSecret>) -> Option<SyncReport> {
        apply(c, &load_state(&c.home), wire).unwrap()
    }

    #[test]
    fn grants_rotate_and_leave_without_touching_the_persons_own_keys() {
        let home = tmp("flow");
        let c = cfg(&home, true);
        let api = home.join("secrets/api.env");
        std::fs::create_dir_all(home.join("secrets")).unwrap();
        std::fs::write(&api, "# mine\nMY_OWN='keep-me'\nGH_TOKEN='hand-written'\n").unwrap();
        let (a, g, d) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());

        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, Some("sk-ant-1")), w(g, "GH_TOKEN", 1, Some("ghp_1")), w(d, "DIGIKEY_API_KEY", 3, Some("it's"))]).unwrap();
        assert_eq!(r, SyncReport { total: 3, added: 3, updated: 0, removed: 0, provider_changed: true });
        let t = std::fs::read_to_string(&api).unwrap();
        assert_eq!(t, "# mine\nMY_OWN='keep-me'\nANTHROPIC_API_KEY='sk-ant-1'\nGH_TOKEN='ghp_1'\nDIGIKEY_API_KEY='it'\\''s'\n");
        assert_eq!(std::fs::read_to_string(home.join("provider.env")).unwrap(), "ANTHROPIC_API_KEY='sk-ant-1'\nGH_TOKEN='ghp_1'\n", "only agent sign-in variables");
        let state = std::fs::read_to_string(home.join("secrets").join(STATE_FILE)).unwrap();
        assert!(!state.contains("sk-ant") && !state.contains("ghp_"), "the record holds no value");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [&api, &home.join("provider.env"), &home.join("secrets").join(STATE_FILE)] {
                assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600, "{}", f.display());
            }
        }

        // Nothing new: nothing is rewritten, nothing reported.
        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, None), w(g, "GH_TOKEN", 1, None), w(d, "DIGIKEY_API_KEY", 3, None)]).unwrap();
        assert_eq!(r, SyncReport { total: 3, ..Default::default() });
        assert_eq!(std::fs::read_to_string(&api).unwrap(), t);

        // A rotation, and a revocation.
        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, Some("sk-ant-2")), w(d, "DIGIKEY_API_KEY", 3, None)]).unwrap();
        assert_eq!(r, SyncReport { total: 2, added: 0, updated: 1, removed: 1, provider_changed: true });
        let t = std::fs::read_to_string(&api).unwrap();
        assert!(t.contains("ANTHROPIC_API_KEY='sk-ant-2'") && !t.contains("sk-ant-1") && !t.contains("GH_TOKEN") && t.contains("MY_OWN='keep-me'"), "{t}");
        assert_eq!(std::fs::read_to_string(home.join("provider.env")).unwrap(), "ANTHROPIC_API_KEY='sk-ant-2'\n");

        // A non-provider change does not ask for a hub restart.
        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, None), w(d, "DIGIKEY_API_KEY", 4, Some("dk4"))]).unwrap();
        assert!(!r.provider_changed && r.updated == 1);

        // Everything revoked: our lines and files go, the person's stay.
        let r = step(&c, vec![]).unwrap();
        assert_eq!(r, SyncReport { total: 0, added: 0, updated: 0, removed: 2, provider_changed: true });
        assert_eq!(std::fs::read_to_string(&api).unwrap(), "# mine\nMY_OWN='keep-me'\n");
        assert!(!home.join("provider.env").exists() && !home.join("secrets").join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_record_that_does_not_match_the_files_starts_over() {
        let home = tmp("resync");
        let c = cfg(&home, false);
        let a = Uuid::new_v4();
        step(&c, vec![w(a, "OPENAI_API_KEY", 1, Some("sk-1"))]).unwrap();
        std::fs::remove_file(home.join("secrets/api.env")).unwrap();
        assert!(step(&c, vec![w(a, "OPENAI_API_KEY", 1, None)]).is_none(), "the value is needed again");
        // A different secret under the same name, without a value, is not trusted either.
        step(&c, vec![w(a, "OPENAI_API_KEY", 1, Some("sk-1"))]).unwrap();
        assert!(step(&c, vec![w(Uuid::new_v4(), "OPENAI_API_KEY", 1, None)]).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn bad_names_and_duplicates_are_ignored() {
        let home = tmp("names");
        let c = cfg(&home, false);
        let r = step(&c, vec![w(Uuid::new_v4(), "lower", 1, Some("x")), w(Uuid::new_v4(), "A B", 1, Some("x")), w(Uuid::new_v4(), "OK", 1, Some("x\ny")), w(Uuid::new_v4(), "OK", 1, Some("z"))]).unwrap();
        assert_eq!(r.total, 1);
        assert_eq!(std::fs::read_to_string(home.join("secrets/api.env")).unwrap(), "OK='xy'\n");
        let _ = std::fs::remove_dir_all(&home);
    }
}
