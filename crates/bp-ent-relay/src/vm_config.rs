//! `bp-ent-relay vm-config-sync`: runs on a remote hub (VM) and brings it the
//! effective, policy-filtered MCP servers and custom skills from the control
//! plane.
//!
//! It asks the control plane over the VM's own mTLS certificate
//! (`POST /v1/relay/vm/config`) and materializes what comes back under `<home>`:
//!
//! - `<home>/enterprise-hub-config.json` (0600): the full synced policy,
//!   MCP servers, disabled bundled skills, and fingerprint.
//! - `<home>/mcp.enterprise.json` (0600): OSS-aligned MCP server definitions
//!   (`{ "version": 1, "fingerprint": "...", "servers": [...] }`).
//! - `<home>/skills/<slug>/SKILL.md` (+ any supporting files) for inline
//!   custom skills. Hand-added skills in `<home>/skills/` that this command
//!   never managed are left untouched.
//! - `<home>/enterprise-vm-config.json` (0600): crash-safe journal recording
//!   the synced fingerprint and the exact skill slugs / files this command
//!   manages.
//!
//! Crash safety: the journal is written with `fingerprint: null` BEFORE any
//! skill file is written, so a run killed mid-sync always re-fetches on the
//! next attempt and never leaves a managed skill orphaned as hand-added.
//! One sync runs at a time per home (OS-held `flock`).

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const STATE_FILE: &str = "enterprise-vm-config.json";
const HUB_CONFIG_FILE: &str = "enterprise-hub-config.json";
const MCP_CONFIG_FILE: &str = "mcp.enterprise.json";

pub struct ConfigSyncConfig {
    /// Base URL of the control plane's mTLS listener (`https://host:8443`).
    pub api_url: String,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// The hub's home on this VM.
    pub home: PathBuf,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConfigSyncReport {
    pub unchanged: bool,
    pub fingerprint: String,
    pub mcp_servers: usize,
    pub skills_synced: usize,
    pub skills_removed: usize,
    pub skipped_skills: Vec<String>,
}

impl std::fmt::Display for ConfigSyncReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.unchanged {
            write!(f, "hub config unchanged (fingerprint {})", short_fp(&self.fingerprint))
        } else {
            write!(
                f,
                "hub config synced ({} MCP server(s), {} skill(s) materialized, {} removed, fingerprint {})",
                self.mcp_servers,
                self.skills_synced,
                self.skills_removed,
                short_fp(&self.fingerprint)
            )?;
            if !self.skipped_skills.is_empty() {
                write!(f, "; skipped invalid skill(s): {}", self.skipped_skills.join(", "))?;
            }
            Ok(())
        }
    }
}

fn short_fp(fp: &str) -> &str {
    if fp.len() > 12 { &fp[..12] } else { fp }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct State {
    v: u32,
    #[serde(default)]
    fingerprint: Option<String>,
    /// `slug -> managed relative file paths` (including `SKILL.md`).
    #[serde(default)]
    managed_skills: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    managed_mcp_ids: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct WireConfigOut {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    unchanged: bool,
    fingerprint: String,
    #[serde(default)]
    policy: Option<Value>,
    #[serde(default)]
    mcp_servers: Option<Vec<Value>>,
    #[serde(default)]
    skills: Option<Vec<WireSkill>>,
    #[serde(default)]
    disabled_bundled_skills: Option<Vec<String>>,
}

fn default_version() -> u32 {
    1
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
struct WireSkill {
    id: String,
    #[serde(default)]
    source_kind: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

// --------------------------------------------------------------- validation

fn valid_slug(slug: &str) -> bool {
    let b = slug.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

/// Defense-in-depth relative path check for skill supporting files.
fn validate_rel_path(rel: &str) -> Option<String> {
    let clean = rel.trim().replace('\\', "/");
    if clean.is_empty() || clean.len() > 240 || clean.starts_with('/') || clean.contains('\0') {
        return None;
    }
    if clean.as_bytes().get(1) == Some(&b':') && clean.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(&clean).components() {
        match comp {
            Component::Normal(s) => {
                let text = s.to_string_lossy();
                if text == ".git" || text.chars().any(|c| c.is_control()) {
                    return None;
                }
                parts.push(text.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    let norm = parts.join("/");
    if norm.eq_ignore_ascii_case("SKILL.md") {
        return None;
    }
    Some(norm)
}

// -------------------------------------------------------------- file utils

fn write_atomic(path: &Path, text: &str, mode: u32) -> anyhow::Result<()> {
    let dir = path.parent().context("path has no parent directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        Uuid::new_v4().simple()
    ));
    let res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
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

#[derive(Debug)]
struct SyncLock(#[allow(dead_code)] std::fs::File);

impl SyncLock {
    fn take(home: &Path) -> anyhow::Result<SyncLock> {
        std::fs::create_dir_all(home).with_context(|| format!("create {}", home.display()))?;
        let path = home.join(".enterprise-vm-config.lock");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        #[cfg(unix)]
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(e) if e == rustix::io::Errno::WOULDBLOCK => bail!("another hub config sync is running for this home"),
            Err(e) => return Err(std::io::Error::from(e)).with_context(|| format!("lock {}", path.display())),
        }
        Ok(SyncLock(file))
    }
}

fn load_state(home: &Path) -> State {
    std::fs::read_to_string(home.join(STATE_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<State>(&t).ok())
        .filter(|s| s.v == 1)
        .unwrap_or_default()
}

fn remove_empty_parents(mut dir: &Path, stop_at: &Path) {
    while dir != stop_at && dir.starts_with(stop_at) {
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        let Some(parent) = dir.parent() else { break };
        dir = parent;
    }
}

// ---------------------------------------------------------------- the sync

async fn fetch(cfg: &ConfigSyncConfig, have_fingerprint: Option<&str>) -> anyhow::Result<WireConfigOut> {
    let (base, client) = crate::vm_secrets::mtls_client(&cfg.api_url, &cfg.ca_cert, &cfg.client_cert, &cfg.client_key)?;
    let resp = client
        .post(format!("{base}/v1/relay/vm/config"))
        .json(&serde_json::json!({ "haveFingerprint": have_fingerprint }))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("could not reach the control plane: {}", e.without_url()))?;
    let status = resp.status();
    if !status.is_success() {
        bail!(match status.as_u16() {
            401 => "the control plane did not accept this VM's certificate (expired or revoked)".to_string(),
            403 => "this VM is stopped or no longer exists on the control plane".to_string(),
            404 => "the control plane does not offer hub config sync (it needs an update)".to_string(),
            429 => "too many config syncs; try again in a minute".to_string(),
            c => format!("the control plane answered {c}"),
        });
    }
    resp.json::<WireConfigOut>()
        .await
        .map_err(|_| anyhow::anyhow!("the control plane sent a hub config answer this version does not understand"))
}

fn apply(home: &Path, prev: &State, wire: WireConfigOut) -> anyhow::Result<ConfigSyncReport> {
    if wire.unchanged {
        return Ok(ConfigSyncReport {
            unchanged: true,
            fingerprint: wire.fingerprint,
            mcp_servers: prev.managed_mcp_ids.len(),
            skills_synced: prev.managed_skills.len(),
            skills_removed: 0,
            skipped_skills: Vec::new(),
        });
    }

    let mcp_servers = wire.mcp_servers.unwrap_or_default();
    let skills = wire.skills.unwrap_or_default();
    let disabled_bundled = wire.disabled_bundled_skills.unwrap_or_default();

    let mut report = ConfigSyncReport {
        unchanged: false,
        fingerprint: wire.fingerprint.clone(),
        mcp_servers: mcp_servers.len(),
        skills_synced: 0,
        skills_removed: 0,
        skipped_skills: Vec::new(),
    };

    // Plan which inline skills and files will be materialized.
    let mut planned: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for s in &skills {
        if !s.enabled {
            continue;
        }
        if !valid_slug(&s.id) {
            report.skipped_skills.push(s.id.clone());
            continue;
        }
        if s.source_kind != "inline" && !s.source_kind.is_empty() {
            // Git skills are recorded in enterprise-hub-config.json for the hub/git fetcher;
            // only inline skills are materialized directly to <home>/skills/<slug>/.
            continue;
        }
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), s.content.clone());
        let mut bad_file = false;
        for (rel, body) in &s.files {
            if let Some(clean_rel) = validate_rel_path(rel) {
                files.insert(clean_rel, body.clone());
            } else {
                bad_file = true;
            }
        }
        if bad_file {
            report.skipped_skills.push(s.id.clone());
            continue;
        }
        planned.insert(s.id.clone(), files);
    }

    let managed_mcp_ids: Vec<String> = mcp_servers
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();

    // Journal BEFORE touching skill files: union of previous and new managed paths,
    // with fingerprint = None so an interrupted run re-syncs and cleans up cleanly.
    let mut journal_skills = prev.managed_skills.clone();
    for (slug, files) in &planned {
        let entry = journal_skills.entry(slug.clone()).or_default();
        let mut set: BTreeSet<String> = entry.iter().cloned().collect();
        set.extend(files.keys().cloned());
        *entry = set.into_iter().collect();
    }
    let state_path = home.join(STATE_FILE);
    let journal = State {
        v: 1,
        fingerprint: None,
        managed_skills: journal_skills,
        managed_mcp_ids: managed_mcp_ids.clone(),
    };
    write_atomic(&state_path, &format!("{}\n", serde_json::to_string_pretty(&journal)?), 0o600)?;

    // Materialize planned skills and remove stale managed files/dirs.
    let skills_root = home.join("skills");
    for (slug, files) in &planned {
        let skill_dir = skills_root.join(slug);
        for (rel, content) in files {
            write_atomic(&skill_dir.join(rel), content, 0o600)?;
        }
        // Remove any previously managed files in this skill that are no longer present.
        if let Some(old_files) = prev.managed_skills.get(slug) {
            for old_rel in old_files {
                if !files.contains_key(old_rel) {
                    let p = skill_dir.join(old_rel);
                    let _ = std::fs::remove_file(&p);
                    if let Some(parent) = p.parent() {
                        remove_empty_parents(parent, &skill_dir);
                    }
                }
            }
        }
        report.skills_synced += 1;
    }

    // Remove previously managed skills that are no longer in the planned set.
    for (old_slug, old_files) in &prev.managed_skills {
        if !planned.contains_key(old_slug) && valid_slug(old_slug) {
            let skill_dir = skills_root.join(old_slug);
            for old_rel in old_files {
                if old_rel == "SKILL.md" || validate_rel_path(old_rel).is_some() {
                    let p = skill_dir.join(old_rel);
                    let _ = std::fs::remove_file(&p);
                    if let Some(parent) = p.parent() {
                        remove_empty_parents(parent, &skill_dir);
                    }
                }
            }
            let _ = std::fs::remove_dir(&skill_dir);
            report.skills_removed += 1;
        }
    }

    // Write MCP server config and full enterprise hub config atomically.
    let mcp_doc = serde_json::json!({
        "version": wire.version,
        "fingerprint": wire.fingerprint,
        "servers": mcp_servers,
    });
    write_atomic(&home.join(MCP_CONFIG_FILE), &format!("{}\n", serde_json::to_string_pretty(&mcp_doc)?), 0o600)?;

    let full_doc = serde_json::json!({
        "version": wire.version,
        "fingerprint": wire.fingerprint,
        "policy": wire.policy,
        "mcpServers": mcp_servers,
        "disabledBundledSkills": disabled_bundled,
        "materializedSkills": planned.keys().collect::<Vec<_>>(),
    });
    write_atomic(&home.join(HUB_CONFIG_FILE), &format!("{}\n", serde_json::to_string_pretty(&full_doc)?), 0o600)?;

    // Commit final state journal with the synced fingerprint.
    let next_state = State {
        v: 1,
        fingerprint: Some(wire.fingerprint),
        managed_skills: planned
            .into_iter()
            .map(|(slug, files)| (slug, files.into_keys().collect()))
            .collect(),
        managed_mcp_ids,
    };
    write_atomic(&state_path, &format!("{}\n", serde_json::to_string_pretty(&next_state)?), 0o600)?;

    Ok(report)
}

/// One hub config sync. Safe to run repeatedly: sends `haveFingerprint` so
/// unchanged configs are a no-op.
pub async fn sync_once(cfg: &ConfigSyncConfig) -> anyhow::Result<ConfigSyncReport> {
    let _lock = SyncLock::take(&cfg.home)?;
    let state = load_state(&cfg.home);
    // If files were deleted on disk, force a full fetch.
    let have_fp = if cfg.home.join(HUB_CONFIG_FILE).exists() && cfg.home.join(MCP_CONFIG_FILE).exists() {
        state.fingerprint.as_deref()
    } else {
        None
    };
    let wire = fetch(cfg, have_fp).await?;
    if wire.unchanged && have_fp.is_none() {
        bail!("control plane returned unchanged without a cached fingerprint");
    }
    apply(&cfg.home, &state, wire)
}

fn retry_delay(every: Duration, failures: u32, rate_limited: bool) -> Duration {
    if failures == 0 || rate_limited {
        return every;
    }
    let exp = failures.saturating_sub(1).min(4);
    Duration::from_secs(3u64.saturating_mul(1u64 << exp)).min(every)
}

/// Sync once, or every `every` forever with exponential backoff on transient failures.
pub async fn run(cfg: ConfigSyncConfig, every: Option<Duration>) -> anyhow::Result<()> {
    let mut failures = 0u32;
    loop {
        let mut rate_limited = false;
        match sync_once(&cfg).await {
            Ok(r) => {
                failures = 0;
                if !r.unchanged || every.is_none() {
                    tracing::info!(
                        unchanged = r.unchanged,
                        mcp_servers = r.mcp_servers,
                        skills_synced = r.skills_synced,
                        skills_removed = r.skills_removed,
                        skipped = r.skipped_skills.len(),
                        fingerprint = %short_fp(&r.fingerprint),
                        "vm-config-sync"
                    );
                    println!("{r}");
                }
            }
            Err(e) => {
                let msg = crate::bridge::scrub_err(&format!("{e:#}"));
                if every.is_none() {
                    bail!(msg);
                }
                failures = failures.saturating_add(1);
                rate_limited = msg.contains("too many config syncs");
                let wait = retry_delay(every.unwrap_or_default(), failures, rate_limited);
                tracing::warn!(error = %msg, failures, retry_secs = wait.as_secs(), "vm-config-sync failed; will retry");
            }
        }
        let Some(every) = every else { return Ok(()) };
        tokio::time::sleep(retry_delay(every, failures, rate_limited)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bpe-vmcfg-{tag}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn inline_skill(id: &str, content: &str, extra: &[(&str, &str)]) -> WireSkill {
        WireSkill {
            id: id.into(),
            source_kind: "inline".into(),
            content: content.into(),
            files: extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            enabled: true,
        }
    }

    #[test]
    fn syncs_updates_and_removes_managed_skills_without_touching_hand_added_ones() {
        let home = tmp("lifecycle");
        let hand_dir = home.join("skills/my-hand-skill");
        std::fs::create_dir_all(&hand_dir).unwrap();
        std::fs::write(hand_dir.join("SKILL.md"), "# hand written\n").unwrap();

        let wire1 = WireConfigOut {
            version: 1,
            unchanged: false,
            fingerprint: "fp-111111111111".into(),
            policy: Some(serde_json::json!({"allowUserMcp": true})),
            mcp_servers: Some(vec![serde_json::json!({"id": "kicad-lib", "transport": "http", "url": "https://mcp.example.com"})]),
            skills: Some(vec![
                inline_skill("pcb-review", "---\nname: pcb-review\n---\nCheck DRC.", &[("references/checklist.md", "- Check silk")]),
                inline_skill("bom-audit", "---\nname: bom-audit\n---\nCheck BOM.", &[]),
            ]),
            disabled_bundled_skills: Some(vec!["legacy-skill".into()]),
        };

        let r1 = apply(&home, &load_state(&home), wire1).unwrap();
        assert_eq!(r1.mcp_servers, 1);
        assert_eq!(r1.skills_synced, 2);
        assert_eq!(r1.skills_removed, 0);
        assert_eq!(std::fs::read_to_string(home.join("skills/pcb-review/SKILL.md")).unwrap(), "---\nname: pcb-review\n---\nCheck DRC.");
        assert_eq!(std::fs::read_to_string(home.join("skills/pcb-review/references/checklist.md")).unwrap(), "- Check silk");
        assert!(home.join("skills/bom-audit/SKILL.md").exists());
        assert!(home.join(MCP_CONFIG_FILE).exists());
        assert!(home.join(HUB_CONFIG_FILE).exists());

        // Unchanged response is a no-op.
        let wire_same = WireConfigOut {
            version: 1,
            unchanged: true,
            fingerprint: "fp-111111111111".into(),
            policy: None,
            mcp_servers: None,
            skills: None,
            disabled_bundled_skills: None,
        };
        let r_same = apply(&home, &load_state(&home), wire_same).unwrap();
        assert!(r_same.unchanged);
        assert_eq!(r_same.skills_synced, 2);

        // Update: remove `bom-audit` and remove `references/checklist.md` from `pcb-review`.
        let wire2 = WireConfigOut {
            version: 1,
            unchanged: false,
            fingerprint: "fp-222222222222".into(),
            policy: Some(serde_json::json!({"allowUserMcp": false})),
            mcp_servers: Some(vec![]),
            skills: Some(vec![inline_skill("pcb-review", "---\nname: pcb-review\n---\nUpdated.", &[])]),
            disabled_bundled_skills: Some(vec![]),
        };
        let r2 = apply(&home, &load_state(&home), wire2).unwrap();
        assert_eq!(r2.mcp_servers, 0);
        assert_eq!(r2.skills_synced, 1);
        assert_eq!(r2.skills_removed, 1);
        assert!(!home.join("skills/bom-audit").exists(), "removed managed skill must be deleted");
        assert!(!home.join("skills/pcb-review/references/checklist.md").exists(), "stale extra file must be deleted");
        assert!(!home.join("skills/pcb-review/references").exists(), "empty subdir must be cleaned");
        assert_eq!(std::fs::read_to_string(hand_dir.join("SKILL.md")).unwrap(), "# hand written\n", "hand-added skill must stay");

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn rejects_traversal_slugs_and_extra_file_paths() {
        let home = tmp("traversal");
        let wire = WireConfigOut {
            version: 1,
            unchanged: false,
            fingerprint: "fp-bad".into(),
            policy: None,
            mcp_servers: Some(vec![]),
            skills: Some(vec![
                inline_skill("../escape", "bad", &[]),
                inline_skill("good-slug", "ok", &[("../escape.txt", "bad")]),
                inline_skill("valid-skill", "safe", &[("notes/guide.md", "hello")]),
            ]),
            disabled_bundled_skills: Some(vec![]),
        };
        let r = apply(&home, &load_state(&home), wire).unwrap();
        assert_eq!(r.skills_synced, 1);
        assert_eq!(r.skipped_skills, vec!["../escape".to_string(), "good-slug".to_string()]);
        assert!(!home.join("escape.txt").exists());
        assert!(!home.join("skills/good-slug").exists());
        assert!(home.join("skills/valid-skill/notes/guide.md").exists());
        let _ = std::fs::remove_dir_all(&home);
    }
}
