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
//! - `<home>/secrets/enterprise.json`: the server address and the hub's
//!   push-only credential (`bpe_v_…`), so the hub can alert its person's
//!   phones. It replaces any token found there: a person's own API token
//!   does not belong on a machine that runs agents.
//! - `<home>/secrets/enterprise-vm-secrets.json`: which names this command
//!   manages and at which version. No values.
//!
//! A credential that is revoked, deleted, or whose grant stopped holding is
//! removed from both files at the next run. Values are never logged or
//! printed, and files are replaced atomically with owner-only permissions.
//!
//! Crash safety: the record of which names are ours is written BEFORE any
//! value reaches a file, so a run killed half-way never leaves a granted
//! value looking like one the person typed (which would survive revocation).
//! With `--applied-stamp` the restart request is "the hub runs with
//! something other than this file" (the supervisor records what it started
//! the hub with, [`mark_applied`]), so a restart owed to a killed run is
//! asked for again until it has happened.
//! One sync runs at a time per home (an OS-held lock). A value an environment file cannot
//! hold (a line break, edge whitespace) is reported by name and not loaded,
//! never silently changed.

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
    /// Where the supervisor records which provider environment the running
    /// hub was started with ([`mark_applied`]). With it, "the hub must be
    /// restarted" means "the file differs from what the hub was started
    /// with", which survives this command being killed at any point. Without
    /// it, only a change made by this very run is reported.
    pub applied_stamp: Option<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub total: usize,
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub provider_changed: bool,
    /// The hub's push credential (phone alerts) was set up, renewed or removed.
    pub push_changed: bool,
    /// Why the push credential the control plane offered was not installed.
    /// The model credentials are in place regardless.
    pub push_refused: Option<String>,
    /// Names granted but not usable as an environment variable (see [`unsupported`]).
    pub skipped: Vec<String>,
}

impl std::fmt::Display for SyncReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} credential(s) on this remote hub ({} new, {} updated, {} removed)", self.total, self.added, self.updated, self.removed)?;
        if self.provider_changed {
            write!(f, "; agent sign-in changed: restart the hub to apply it")?;
        }
        if self.push_changed {
            write!(f, "; phone alerts updated")?;
        }
        if let Some(why) = &self.push_refused {
            write!(f, "\nPhone alerts were not set up: {why}. The control plane's API address (BP_API_BASE_URL) must be https")?;
        }
        for n in &self.skipped {
            write!(f, "\n{n} was not loaded: its value has a line break or starts or ends with a space, which an environment file cannot hold. Store it without them")?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Held {
    id: Uuid,
    /// The version whose value is in the files; [`UNKNOWN_VERSION`] while a
    /// write is under way (the journal), so an interrupted run fetches again.
    version: i32,
    /// Granted, but its value cannot be an environment variable: no line.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    skipped: bool,
}

/// Never a real version (they start at 1): "owned by us, value not known to be written".
const UNKNOWN_VERSION: i32 = -1;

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
    #[serde(default)]
    push: Option<WirePush>,
}

/// The remote hub's push-only credential (it can alert its person's phones;
/// it is not an API token).
#[derive(Deserialize)]
struct WirePush {
    id: Uuid,
    url: String,
    #[serde(default)]
    token: Option<Secret<String>>,
}

const PUSH_STATE_FILE: &str = "enterprise-vm-push.json";
const PUSH_PREFIX: &str = "bpe_v_";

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

/// Why a value cannot be a line of an environment file: the hub's `api.env`
/// (and systemd's) are one `NAME='value'` per line and trim the ends, so a
/// line break or edge whitespace would be silently changed. Such a value is
/// reported and not loaded, never altered.
fn unsupported(v: &str) -> bool {
    v.is_empty() || v.contains(['\n', '\r', '\0']) || v.trim() != v
}

/// Single quotes, each `'` written `'\''` (the hub's own quoting). Only for
/// values that passed [`unsupported`].
fn quote(v: &str) -> String {
    let mut o = String::from("'");
    for c in v.chars() {
        match c {
            '\'' => o.push_str("'\\''"),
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
    // A fresh, unguessable name opened exclusively: never follows or reuses
    // something another process left (or planted) there.
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("file"), Uuid::new_v4().simple()));
    let res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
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

/// One sync at a time per home: two interleaved runs could each write files
/// from the other's half-finished record. The lock is held by the operating
/// system on an open file, so it ends exactly when its holder does (killed,
/// crashed or done) and can never be taken over from a holder that is merely
/// slow or suspended.
#[derive(Debug)]
struct SyncLock(#[allow(dead_code)] std::fs::File);

impl SyncLock {
    fn take(dir: &Path) -> anyhow::Result<SyncLock> {
        let path = dir.join(".enterprise-vm-secrets.lock");
        let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path).with_context(|| format!("open {}", path.display()))?;
        #[cfg(unix)]
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::WOULDBLOCK => bail!("another credential sync is running for this home"),
            Err(e) => return Err(std::io::Error::from(e)).with_context(|| format!("lock {}", path.display())),
        }
        Ok(SyncLock(file))
    }
}

/// What a provider environment file holds, as a digest (never its content).
fn provider_digest(path: &Path) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    match std::fs::read(path) {
        Ok(bytes) => Ok(hex::encode(Sha256::digest(&bytes))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("none".to_string()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// The supervisor calls this right before it starts the hub with
/// `provider_env`: it records which environment the hub is running with.
pub fn mark_applied(provider_env: &Path, stamp: &Path) -> anyhow::Result<()> {
    write_private(stamp, &format!("{}\n", provider_digest(provider_env)?))
}

/// Does the hub run with something other than what `provider_env` now holds?
fn restart_needed(provider_env: &Path, stamp: &Path) -> anyhow::Result<bool> {
    let applied = read_or_empty(stamp)?;
    let applied = if applied.trim().is_empty() { "none" } else { applied.trim() };
    Ok(provider_digest(provider_env)? != applied)
}

// ---------------------------------------------------------------- the sync

/// A client for the control plane's mTLS listener, presenting this VM's
/// device certificate: (base URL, client). TLS 1.3 only; trusts only the VM CA.
pub(crate) fn mtls_client(api_url: &str, ca_cert: &Path, client_cert: &Path, client_key: &Path) -> anyhow::Result<(String, reqwest::Client)> {
    let base = api_url.trim().trim_end_matches('/').to_string();
    if !base.starts_with("https://") {
        bail!("--api-url must be https:// (the control plane's mTLS listener)");
    }
    let ca_pem = std::fs::read(ca_cert).context("read CA cert")?;
    let cert_pem = std::fs::read(client_cert).context("read client cert")?;
    let key_pem = std::fs::read(client_key).context("read client key")?;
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
    Ok((base, client))
}

/// What the control plane says this VM may hold, given what it holds.
async fn fetch(cfg: &SyncConfig, have: &BTreeMap<Uuid, i32>, have_push: Option<Uuid>) -> anyhow::Result<(Vec<WireSecret>, Option<WirePush>)> {
    let (base, client) = mtls_client(&cfg.api_url, &cfg.ca_cert, &cfg.client_cert, &cfg.client_key)?;
    let resp = client
        .post(format!("{base}/v1/relay/vm/secrets"))
        .json(&serde_json::json!({ "have": have, "havePush": have_push }))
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
    Ok((out.secrets, out.push))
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
    // Pass 1: decide every line without writing anything.
    let mut new_lines: Vec<String> = Vec::new();
    for s in wire {
        if !valid_env_name(&s.env_name) || next.secrets.contains_key(&s.env_name) {
            continue;
        }
        let held = state.secrets.get(&s.env_name);
        let same = held.map(|h| (h.id, h.version)) == Some((s.id, s.version));
        let line = match (&s.value, ours.get(&s.env_name)) {
            (Some(v), _) if unsupported(v.expose()) => None,
            (Some(v), _) => Some(format!("{}={}", s.env_name, quote(v.expose()))),
            (None, _) if same && held.is_some_and(|h| h.skipped) => None,
            (None, Some(l)) if same => Some(l.clone()),
            _ => return Ok(None),
        };
        match held {
            None => report.added += 1,
            Some(_) if !same => report.updated += 1,
            Some(_) => {}
        }
        if let Some(line) = &line {
            if PROVIDER_VARS.contains(&s.env_name.as_str()) {
                let quoted = line.split_once('=').map(|(_, v)| v.to_string()).unwrap_or_default();
                // systemd's EnvironmentFile has no `'\''`: such a value stays in api.env only.
                if !quoted.contains("'\\''") {
                    provider.insert(s.env_name.clone(), quoted);
                }
            }
            new_lines.push(line.clone());
        } else {
            report.skipped.push(s.env_name.clone());
        }
        next.secrets.insert(s.env_name, Held { id: s.id, version: s.version, skipped: line.is_none() });
    }
    // A name the person also set by hand: the granted one replaces it.
    lines.retain(|l| !next.secrets.contains_key(line_name(l)));
    lines.extend(new_lines);
    report.total = next.secrets.len() - report.skipped.len();
    report.removed = state.secrets.keys().filter(|n| !next.secrets.contains_key(*n)).count();

    // Pass 2: write. First the journal: every name we are about to own (and
    // every name we still own) is recorded BEFORE its value reaches a file,
    // at a version that matches nothing. A run killed after this point leaves
    // lines that are known to be ours, so the next run rewrites or removes
    // them; a granted value can never be mistaken for one the person typed
    // and so survive its revocation.
    let state_path = dir.join(STATE_FILE);
    let encode = |st: &State| -> anyhow::Result<String> { Ok(if st.secrets.is_empty() { String::new() } else { format!("{}\n", serde_json::to_string_pretty(st)?) }) };
    let new_api = if lines.is_empty() { String::new() } else { format!("{}\n", lines.join("\n")) };
    let provider_text: String = provider.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    let provider_differs = cfg.provider_env.is_some() && provider_text != old_provider;
    if new_api != old_api || provider_differs {
        let mut journal = State { v: 1, secrets: state.secrets.clone() };
        for (name, held) in &next.secrets {
            let unchanged = state.secrets.get(name) == Some(held);
            journal.secrets.insert(name.clone(), if unchanged { held.clone() } else { Held { version: UNKNOWN_VERSION, ..held.clone() } });
        }
        write_private(&state_path, &encode(&journal)?)?;
        if new_api != old_api {
            write_private(&api_path, &new_api)?;
        }
        #[cfg(test)]
        if tests::KILL_AFTER_VALUES.with(|k| k.get()) {
            bail!("killed after writing values (test)");
        }
        if let (Some(p), true) = (&cfg.provider_env, provider_differs) {
            write_private(p, &provider_text)?;
            report.provider_changed = true;
        }
        #[cfg(test)]
        if tests::KILL_AFTER_PROVIDER.with(|k| k.get()) {
            bail!("killed after writing the provider environment (test)");
        }
    }
    // With a stamp, the question is not "did this run change the file" but
    // "does the hub run with something else": a run killed right after the
    // rename above (or a supervisor that never got to restart the hub) is
    // then caught by the next run, however often it takes.
    if let (Some(p), Some(stamp)) = (&cfg.provider_env, &cfg.applied_stamp) {
        report.provider_changed = restart_needed(p, stamp)?;
    }
    // Last, the record of what the files now hold.
    let final_text = encode(&next)?;
    if final_text != read_or_empty(&state_path)? {
        write_private(&state_path, &final_text)?;
    }
    Ok(Some(report))
}

/// The push credential this command put in `<home>/secrets/enterprise.json`,
/// if it is really there: (its id). A record without the token in the file
/// (a killed run) does not count as held.
fn held_push(home: &Path) -> Option<Uuid> {
    let id = std::fs::read_to_string(home.join("secrets").join(PUSH_STATE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()))?;
    let in_file = matches!(crate::login::read_sign_in(home), Ok(Some((_, t))) if t.expose().starts_with(PUSH_PREFIX));
    in_file.then_some(id)
}

/// Put the push credential where the hub reads it (`enterprise.json`), or
/// take it away. `Ok(None)`: the answer assumed we hold something we do not;
/// sync again saying so. Otherwise whether anything changed.
///
/// Whatever token was in `enterprise.json` is replaced: a person's own API
/// token must not stay on a machine that runs agents.
fn apply_push(home: &Path, wire: Option<WirePush>) -> anyhow::Result<Option<bool>> {
    let dir = secrets_dir(home)?;
    let record = dir.join(PUSH_STATE_FILE);
    match wire {
        Some(WirePush { id, url, token: Some(token) }) => {
            let url = crate::login::check_url(&url)?;
            // The record first: a killed run then leaves a credential that is known to be ours.
            write_private(&record, &format!("{}\n", serde_json::json!({ "v": 1, "id": id })))?;
            crate::login::write_sign_in(home, Some((&url, &token)))?;
            Ok(Some(true))
        }
        Some(WirePush { id, token: None, .. }) => Ok((held_push(home) == Some(id)).then_some(false)),
        None => {
            let ours = record.exists() || matches!(crate::login::read_sign_in(home), Ok(Some((_, t))) if t.expose().starts_with(PUSH_PREFIX));
            if ours {
                crate::login::write_sign_in(home, None)?;
                write_private(&record, "")?;
            }
            Ok(Some(ours))
        }
    }
}

/// [`apply_push`], except that an address the hub would refuse (not https)
/// is reported instead of failing the sync: the model credentials were
/// already written, and whoever restarts the hub on a change must still hear
/// of it. Nothing is written and whatever was there stays.
fn settle_push(home: &Path, wire: Option<WirePush>) -> anyhow::Result<Option<(bool, Option<String>)>> {
    if let Some(WirePush { url, token: Some(_), .. }) = &wire {
        if crate::login::check_url(url).is_err() {
            // A fixed text: the refused address (it could carry a credential) stays out of the journal.
            return Ok(Some((false, Some("the control plane gave an address this hub does not accept".into()))));
        }
    }
    Ok(apply_push(home, wire)?.map(|changed| (changed, None)))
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
    let _lock = SyncLock::take(&secrets_dir(&cfg.home)?)?;
    let state = load_state(&cfg.home);
    // Only what is known to be written counts as held.
    let have: BTreeMap<Uuid, i32> = state.secrets.values().filter(|h| h.version != UNKNOWN_VERSION).map(|h| (h.id, h.version)).collect();
    let (wire, push) = fetch(cfg, &have, held_push(&cfg.home)).await?;
    if let (Some(mut r), Some(push)) = (apply(cfg, &state, wire)?, settle_push(&cfg.home, push)?) {
        (r.push_changed, r.push_refused) = push;
        return Ok(r);
    }
    // Our record said we hold something the files no longer have: start over.
    let state = load_state(&cfg.home);
    let (wire, push) = fetch(cfg, &BTreeMap::new(), None).await?;
    let mut r = apply(cfg, &state, wire)?.context("the control plane did not send a value it listed")?;
    (r.push_changed, r.push_refused) = settle_push(&cfg.home, push)?.context("the control plane did not send the push credential it listed")?;
    Ok(r)
}

/// Delay before the next sync attempt: full `every` after a success or a 429
/// rate-limit, else capped exponential backoff (3s, 6s, 12s, 24s, 48s, capped
/// at `every`) so a brief control-plane restart recovers in seconds instead of
/// waiting a full watch interval.
fn retry_delay(every: Duration, failures: u32, rate_limited: bool) -> Duration {
    if failures == 0 || rate_limited {
        return every;
    }
    let exp = failures.saturating_sub(1).min(4);
    Duration::from_secs(3u64.saturating_mul(1u64 << exp)).min(every)
}

/// Sync every `every`, forever (or until a provider change, when asked to
/// exit on one so a supervisor restarts the hub with its new environment).
pub async fn run(cfg: SyncConfig, every: Option<Duration>, exit_on_provider_change: bool) -> anyhow::Result<i32> {
    let mut failures = 0u32;
    loop {
        let mut rate_limited = false;
        match sync_once(&cfg).await {
            Ok(r) => {
                failures = 0;
                if r.added + r.updated + r.removed > 0 || r.provider_changed || r.push_changed || every.is_none() {
                    tracing::info!(total = r.total, added = r.added, updated = r.updated, removed = r.removed, skipped = r.skipped.len(), provider_changed = r.provider_changed, "vm-secrets-sync");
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
                failures = failures.saturating_add(1);
                rate_limited = msg.contains("too many syncs");
                let wait = retry_delay(every.unwrap_or_default(), failures, rate_limited);
                tracing::warn!(error = %msg, failures, retry_secs = wait.as_secs(), "vm-secrets-sync failed; will retry");
            }
        }
        let Some(every) = every else { return Ok(0) };
        tokio::time::sleep(retry_delay(every, failures, rate_limited)).await;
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
            applied_stamp: None,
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
        assert_eq!(r, SyncReport { total: 3, added: 3, updated: 0, removed: 0, provider_changed: true, ..Default::default() });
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
        assert_eq!(r, SyncReport { total: 2, added: 0, updated: 1, removed: 1, provider_changed: true, ..Default::default() });
        let t = std::fs::read_to_string(&api).unwrap();
        assert!(t.contains("ANTHROPIC_API_KEY='sk-ant-2'") && !t.contains("sk-ant-1") && !t.contains("GH_TOKEN") && t.contains("MY_OWN='keep-me'"), "{t}");
        assert_eq!(std::fs::read_to_string(home.join("provider.env")).unwrap(), "ANTHROPIC_API_KEY='sk-ant-2'\n");

        // A non-provider change does not ask for a hub restart.
        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, None), w(d, "DIGIKEY_API_KEY", 4, Some("dk4"))]).unwrap();
        assert!(!r.provider_changed && r.updated == 1);

        // Everything revoked: our lines and files go, the person's stay.
        let r = step(&c, vec![]).unwrap();
        assert_eq!(r, SyncReport { total: 0, added: 0, updated: 0, removed: 2, provider_changed: true, ..Default::default() });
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
        let r = step(&c, vec![w(Uuid::new_v4(), "lower", 1, Some("x")), w(Uuid::new_v4(), "A B", 1, Some("x")), w(Uuid::new_v4(), "OK", 1, Some("x y")), w(Uuid::new_v4(), "OK", 1, Some("z"))]).unwrap();
        assert_eq!(r.total, 1);
        assert_eq!(std::fs::read_to_string(home.join("secrets/api.env")).unwrap(), "OK='x y'\n");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_value_an_environment_file_cannot_hold_is_reported_not_altered() {
        let home = tmp("unsupported");
        let c = cfg(&home, true);
        let (pem, ok, sp) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let r = step(&c, vec![w(pem, "DEPLOY_KEY", 1, Some("-----BEGIN-----\nabc\n-----END-----")), w(ok, "GH_TOKEN", 1, Some("ghp_1")), w(sp, "PADDED", 1, Some(" x "))]).unwrap();
        assert_eq!((r.total, r.added, r.skipped.clone()), (1, 3, vec!["DEPLOY_KEY".to_string(), "PADDED".to_string()]));
        assert!(r.to_string().contains("DEPLOY_KEY was not loaded") && !r.to_string().contains("BEGIN"), "names only, never the value");
        assert_eq!(std::fs::read_to_string(home.join("secrets/api.env")).unwrap(), "GH_TOKEN='ghp_1'\n");
        // Held as skipped: the next sync neither asks for the value again nor reports a change.
        let st = load_state(&home);
        assert!(st.secrets["DEPLOY_KEY"].skipped && st.secrets["DEPLOY_KEY"].version == 1);
        let r = step(&c, vec![w(pem, "DEPLOY_KEY", 1, None), w(ok, "GH_TOKEN", 1, None), w(sp, "PADDED", 1, None)]).unwrap();
        assert_eq!((r.added, r.updated, r.removed, r.provider_changed), (0, 0, 0, false));
        // Stored again without the line break, it loads.
        let r = step(&c, vec![w(pem, "DEPLOY_KEY", 2, Some("abc")), w(ok, "GH_TOKEN", 1, None), w(sp, "PADDED", 1, None)]).unwrap();
        assert_eq!((r.total, r.updated), (2, 1));
        assert!(std::fs::read_to_string(home.join("secrets/api.env")).unwrap().contains("DEPLOY_KEY='abc'"));
        let _ = std::fs::remove_dir_all(&home);
    }

    thread_local! {
        pub(super) static KILL_AFTER_VALUES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The run is killed right after a first grant's value reached api.env.
    /// The grant is then revoked. The value must not outlive that.
    #[test]
    fn a_run_killed_mid_write_still_removes_the_value_once_revoked() {
        let home = tmp("journal");
        let c = cfg(&home, true);
        let api = home.join("secrets/api.env");
        std::fs::create_dir_all(home.join("secrets")).unwrap();
        std::fs::write(&api, "MY_OWN='keep-me'\n").unwrap();
        let a = Uuid::new_v4();

        KILL_AFTER_VALUES.with(|k| k.set(true));
        let killed = apply(&c, &load_state(&home), vec![w(a, "ANTHROPIC_API_KEY", 1, Some("sk-ant-1"))]);
        KILL_AFTER_VALUES.with(|k| k.set(false));
        assert!(killed.is_err());
        assert!(std::fs::read_to_string(&api).unwrap().contains("sk-ant-1"), "the value did reach the file");
        let st = load_state(&home);
        assert_eq!(st.secrets["ANTHROPIC_API_KEY"].version, UNKNOWN_VERSION, "and it was recorded as ours before that");

        // Not counted as held: the next sync would ask for the value again...
        assert!(st.secrets.values().all(|h| h.version == UNKNOWN_VERSION));
        // ...and, the grant having been revoked meanwhile, removes the leftover.
        let r = step(&c, vec![]).unwrap();
        assert_eq!(r.removed, 1);
        assert_eq!(std::fs::read_to_string(&api).unwrap(), "MY_OWN='keep-me'\n");
        assert!(!home.join("secrets").join(STATE_FILE).exists());

        // Killed during a rotation instead: the next run with the grant intact rewrites it.
        step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, Some("sk-ant-1"))]).unwrap();
        KILL_AFTER_VALUES.with(|k| k.set(true));
        assert!(apply(&c, &load_state(&home), vec![w(a, "ANTHROPIC_API_KEY", 2, Some("sk-ant-2"))]).is_err());
        KILL_AFTER_VALUES.with(|k| k.set(false));
        assert!(step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, None)]).is_none(), "a value-less answer is not trusted after a killed run");
        let r = step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, Some("sk-ant-2"))]).unwrap();
        assert!(r.provider_changed && std::fs::read_to_string(home.join("provider.env")).unwrap().contains("sk-ant-2"));
        let _ = std::fs::remove_dir_all(&home);
    }

    thread_local! {
        pub(super) static KILL_AFTER_PROVIDER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A sign-in credential is revoked; the run that removes it from the
    /// provider environment is killed before it can ask for the hub restart.
    /// The hub still runs with the revoked token: the next run must say so.
    #[test]
    fn a_restart_owed_to_a_killed_run_is_still_asked_for() {
        let home = tmp("stamp");
        let mut c = cfg(&home, true);
        let (prov, stamp) = (home.join("provider.env"), home.join("provider.applied"));
        c.applied_stamp = Some(stamp.clone());
        let a = Uuid::new_v4();

        // Nothing granted, hub started with nothing: no restart.
        assert!(!step(&c, vec![]).unwrap().provider_changed);
        // Granted: restart asked, and asked again until the supervisor says the hub has it.
        assert!(step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, Some("sk-ant-1"))]).unwrap().provider_changed);
        assert!(step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, None)]).unwrap().provider_changed, "not acknowledged yet");
        mark_applied(&prov, &stamp).unwrap();
        assert!(!std::fs::read_to_string(&stamp).unwrap().contains("sk-ant"), "the stamp is a digest");
        assert!(!step(&c, vec![w(a, "ANTHROPIC_API_KEY", 1, None)]).unwrap().provider_changed);

        // Revoked; killed right after provider.env was replaced.
        KILL_AFTER_PROVIDER.with(|k| k.set(true));
        assert!(apply(&c, &load_state(&home), vec![]).is_err());
        KILL_AFTER_PROVIDER.with(|k| k.set(false));
        assert!(!prov.exists(), "the file no longer holds the revoked token");
        // The next run changes no byte of it, and still asks for the restart.
        let r = step(&c, vec![]).unwrap();
        assert!(r.provider_changed, "the hub still runs with the revoked token");
        mark_applied(&prov, &stamp).unwrap();
        assert!(!step(&c, vec![]).unwrap().provider_changed);

        // Without a stamp only this run's own change is reported (the weaker, older behaviour).
        c.applied_stamp = None;
        assert!(step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, Some("sk-ant-2"))]).unwrap().provider_changed);
        assert!(!step(&c, vec![w(a, "ANTHROPIC_API_KEY", 2, None)]).unwrap().provider_changed);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_push_credential_replaces_any_token_and_leaves_when_withdrawn() {
        let home = tmp("push");
        let ent = crate::login::secret_file(&home);
        std::fs::create_dir_all(home.join("secrets")).unwrap();
        // The old documented step: the person's full API token, typed by hand.
        std::fs::write(&ent, r#"{"url":"https://old.example","token":"bpe_u_full-api-token","keep":1}"#).unwrap();
        assert_eq!(held_push(&home), None);
        let id = Uuid::new_v4();
        let push = |token: Option<&str>| Some(WirePush { id, url: "https://ent.example".into(), token: token.map(|t| Secret::new(t.to_string())) });

        assert_eq!(apply_push(&home, push(Some("bpe_v_t_narrow"))).unwrap(), Some(true));
        let text = std::fs::read_to_string(&ent).unwrap();
        assert!(text.contains("bpe_v_t_narrow") && text.contains("https://ent.example") && !text.contains("bpe_u_full-api-token") && text.contains("\"keep\""), "{text}");
        assert_eq!(held_push(&home), Some(id));
        assert!(!std::fs::read_to_string(home.join("secrets").join(PUSH_STATE_FILE)).unwrap().contains("narrow"), "the record holds no token");

        // Held: nothing to do. A different id without a token is not trusted.
        assert_eq!(apply_push(&home, push(None)).unwrap(), Some(false));
        assert_eq!(apply_push(&home, Some(WirePush { id: Uuid::new_v4(), url: "https://ent.example".into(), token: None })).unwrap(), None);
        // The file lost the token (edited, or a killed run): not held, ask again.
        crate::login::write_sign_in(&home, None).unwrap();
        assert_eq!(held_push(&home), None);
        assert_eq!(apply_push(&home, push(None)).unwrap(), None);
        assert_eq!(apply_push(&home, push(Some("bpe_v_t_narrow2"))).unwrap(), Some(true));

        // Withdrawn (reassigned, stopped, suspended): the token goes.
        assert_eq!(apply_push(&home, None).unwrap(), Some(true));
        assert!(!std::fs::read_to_string(&ent).unwrap().contains("bpe_v_"));
        assert!(!home.join("secrets").join(PUSH_STATE_FILE).exists());
        assert_eq!(apply_push(&home, None).unwrap(), Some(false));
        // A token the person put there themselves, with no record of ours, is not touched by a withdrawal.
        std::fs::write(&ent, r#"{"url":"https://ent.example","token":"bpe_u_mine"}"#).unwrap();
        assert_eq!(apply_push(&home, None).unwrap(), Some(false));
        assert!(std::fs::read_to_string(&ent).unwrap().contains("bpe_u_mine"));
        // A non-https address from the server is refused.
        let bad = || Some(WirePush { id, url: "http://evil.example".into(), token: Some(Secret::new("bpe_v_x".into())) });
        assert!(apply_push(&home, bad()).is_err());
        // ...without failing the sync, and without touching what is there or leaving a record of ours.
        let (changed, why) = settle_push(&home, bad()).unwrap().unwrap();
        let why = why.unwrap();
        assert!(!changed && !why.contains("evil") && !why.contains("http"), "the refused address is not repeated: {why}");
        let (_, why) = settle_push(&home, Some(WirePush { id, url: "https://u:hunter2@ent.example".into(), token: Some(Secret::new("bpe_v_x".into())) })).unwrap().unwrap();
        assert!(!why.unwrap().contains("hunter2"));
        assert!(std::fs::read_to_string(&ent).unwrap().contains("bpe_u_mine") && !std::fs::read_to_string(&ent).unwrap().contains("bpe_v_x"));
        assert!(!home.join("secrets").join(PUSH_STATE_FILE).exists());
        assert_eq!(held_push(&home), None);
        let said = SyncReport { push_refused: Some("x".into()), ..Default::default() }.to_string();
        assert!(said.contains("Phone alerts were not set up: x"), "{said}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn one_sync_at_a_time_and_private_exclusive_writes() {
        let home = tmp("lock");
        let dir = secrets_dir(&home).unwrap();
        let first = SyncLock::take(&dir).unwrap();
        assert!(SyncLock::take(&dir).unwrap_err().to_string().contains("another credential sync"));
        // Held by the OS for as long as its holder lives: however old the
        // lock file is, it is not taken over.
        let lock_file = dir.join(".enterprise-vm-secrets.lock");
        let old = std::time::SystemTime::now() - Duration::from_secs(24 * 3600);
        std::fs::File::options().write(true).open(&lock_file).unwrap().set_modified(old).unwrap();
        assert!(SyncLock::take(&dir).is_err(), "a slow or suspended holder keeps its lock");
        drop(first);
        drop(SyncLock::take(&dir).unwrap());
        // Nothing is left behind next to the file, and a planted temp name is not reused.
        let f = dir.join("api.env");
        std::fs::write(dir.join(format!(".api.env.{}.tmp", std::process::id())), "planted").unwrap();
        write_private(&f, "A='1'\n").unwrap();
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names.iter().filter(|n| n.ends_with(".tmp")).count(), 1, "only the planted one: {names:?}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "A='1'\n");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn transient_sync_failures_back_off_from_three_seconds_up_to_watch_interval() {
        let every = Duration::from_secs(60);
        assert_eq!(retry_delay(every, 0, false), every);
        assert_eq!(retry_delay(every, 1, false), Duration::from_secs(3));
        assert_eq!(retry_delay(every, 2, false), Duration::from_secs(6));
        assert_eq!(retry_delay(every, 3, false), Duration::from_secs(12));
        assert_eq!(retry_delay(every, 4, false), Duration::from_secs(24));
        assert_eq!(retry_delay(every, 5, false), Duration::from_secs(48));
        assert_eq!(retry_delay(every, 6, false), Duration::from_secs(48));
        // Short watch interval caps the backoff.
        assert_eq!(retry_delay(Duration::from_secs(10), 4, false), Duration::from_secs(10));
        // Rate-limit (429) always waits the full watch interval.
        assert_eq!(retry_delay(every, 1, true), every);
    }
}
