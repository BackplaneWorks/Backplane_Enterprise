//! Pairing a desktop hub with a headless remote hub (VM), with nobody at the VM.
//!
//! Backplane hubs pair with a code made on one hub and a check code a person
//! compares on both before approving. On a VM there is no one to read the
//! code or approve. Both ends therefore drive their own hub through the
//! `backplane` command the hub ships with, and the control plane carries the
//! two short values between them (see `bp_ent_workspace::vm_pairing`):
//!
//! - on the VM, `bp-ent-relay vm-pairing` asks the control plane (over the
//!   VM's device certificate) what is wanted: `backplane pair --machine`
//!   when a code is asked for, and `backplane pair --approve <id>` for the
//!   ONE waiting request whose check code is the one the desktop deposited;
//! - on the desktop, `bp-ent-relay connect --pair` asks to pair, takes the
//!   code, runs `backplane pair --join <bridge address> <code>`, and deposits
//!   the check code that command shows.
//!
//! The VM never approves a request it was not told the check code of, never
//! approves when more than one request carries that check code, and only
//! ever acts on its own hub. The pairing code has to be passed to the hub's
//! command as an argument (that is its interface); it is single use, minutes
//! lived, and worthless once the pairing is approved or expires.

use anyhow::{bail, Context};
use bp_ent_core::Secret;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use uuid::Uuid;

pub struct VmPairConfig {
    /// Base URL of the control plane's mTLS listener (`https://host:8443`).
    pub api_url: String,
    pub ca_cert: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// The hub's home on this VM.
    pub home: PathBuf,
    /// The hub's command-line tool (`backplane`).
    pub backplane_bin: PathBuf,
}

/// Run the hub's own tool against the hub in `home`. Output and success.
async fn backplane(bin: &Path, home: &Path, args: &[&str]) -> anyhow::Result<(bool, String)> {
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(bin).args(args).arg("--home").arg(home).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("`{} {}` did not finish", bin.display(), args.first().copied().unwrap_or("")))?
    .with_context(|| format!("could not run {} (the hub's command-line tool)", bin.display()))?;
    Ok((out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned()))
}

/// The code in `backplane pair --machine`'s output (`Code: UPY33MC2`).
pub fn parse_machine_code(out: &str) -> Option<String> {
    let code = out.lines().find_map(|l| l.trim().strip_prefix("Code:"))?.trim();
    ((4..=32).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())).then(|| code.to_string())
}

/// The ids of the waiting requests in `backplane pair --requests`' output
/// that carry exactly this check code
/// (`a41293f941ad43c9  desk  http://…  check code 616010  118s left …`).
pub fn requests_with_check(out: &str, check: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let id = *words.first()?;
            // The LAST "check code": the machine's name comes earlier on the line
            // and is whatever the other side chose to call itself.
            let at = words.windows(2).rposition(|w| w == ["check", "code"])?;
            let shown = *words.get(at + 2)?;
            // An id is the hub's hex id; "asked …" lines are this hub's own attempts, not requests.
            let is_id = id.len() >= 8 && id.bytes().all(|b| b.is_ascii_hexdigit());
            (is_id && shown == check).then(|| id.to_string())
        })
        .collect()
}

/// The check code `backplane pair --join` shows (`Check code 616010: it must be …`).
pub fn parse_join_check(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("Check code ")?;
    let code: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    (4..=10).contains(&code.len()).then_some(code)
}

async fn vm_post(client: &reqwest::Client, base: &str, body: Value) -> anyhow::Result<Value> {
    let resp = client.post(format!("{base}/v1/relay/vm/pairing")).json(&body).send().await.map_err(|e| anyhow::anyhow!("could not reach the control plane: {}", e.without_url()))?;
    if !resp.status().is_success() {
        bail!(match resp.status().as_u16() {
            401 => "the control plane did not accept this VM's certificate (expired or revoked)".to_string(),
            404 => "the control plane does not offer pairing (it needs an update)".to_string(),
            429 => "asking too often".to_string(),
            c => format!("the control plane answered {c}"),
        });
    }
    resp.json().await.map_err(|_| anyhow::anyhow!("the control plane's answer was not understood"))
}

/// One round on the VM: ask what is wanted and do it. Says what it did.
pub async fn vm_step(cfg: &VmPairConfig) -> anyhow::Result<&'static str> {
    let (base, client) = crate::vm_secrets::mtls_client(&cfg.api_url, &cfg.ca_cert, &cfg.client_cert, &cfg.client_key)?;
    let want = vm_post(&client, &base, json!({})).await?;
    // Every answer names the exchange it was asked in.
    let exchange = want["id"].clone();
    match want["want"].as_str() {
        Some("code") => {
            let (ok, out) = backplane(&cfg.backplane_bin, &cfg.home, &["pair", "--machine"]).await?;
            let code = parse_machine_code(&out).filter(|_| ok).context("the hub did not make a pairing code (is it running?)")?;
            vm_post(&client, &base, json!({ "id": exchange, "code": code })).await?;
            Ok("gave the control plane a pairing code")
        }
        Some("approve") => {
            let check = want["check"].as_str().unwrap_or("");
            let (_, out) = backplane(&cfg.backplane_bin, &cfg.home, &["pair", "--requests"]).await?;
            match requests_with_check(&out, check).as_slice() {
                // The desktop's request has not arrived yet: next round.
                [] => Ok("waiting for the desktop's request"),
                [id] => {
                    let (ok, _) = backplane(&cfg.backplane_bin, &cfg.home, &["pair", "--approve", id]).await?;
                    if !ok {
                        bail!("the hub did not approve the request");
                    }
                    vm_post(&client, &base, json!({ "id": exchange, "approved": check })).await?;
                    Ok("approved the desktop's pairing request")
                }
                _ => bail!("more than one waiting request shows that check code: approving none"),
            }
        }
        _ => Ok(""),
    }
}

/// Serve pairing on the VM forever: ask every `every`.
pub async fn run_vm(cfg: VmPairConfig, every: Duration) -> anyhow::Result<()> {
    let mut failing = false;
    loop {
        match vm_step(&cfg).await {
            Ok("") => failing = false,
            Ok(did) => {
                failing = false;
                tracing::info!(did, "vm-pairing");
            }
            Err(e) => {
                // Say it once per outage, not every few seconds.
                if !failing {
                    tracing::warn!(error = %crate::bridge::scrub_err(&format!("{e:#}")), "vm-pairing failed; will keep trying");
                }
                failing = true;
            }
        }
        tokio::time::sleep(every).await;
    }
}

// ------------------------------------------------------------ the desktop

pub struct DesktopPair<'a> {
    /// The control plane (`https://…`) and the person's sign-in.
    pub base: &'a str,
    pub token: &'a Secret<String>,
    pub vm_id: Uuid,
    /// This desktop's hub home.
    pub home: &'a Path,
    /// Where the relay bridge reaches the remote hub on this machine.
    pub door: std::net::SocketAddr,
    pub backplane_bin: &'a Path,
    /// Pair over the desktop's own outbound link (the remote hub needs no
    /// address for the desktop). Needs a hub that knows `--over-link`.
    pub over_link: bool,
}

async fn person(client: &reqwest::Client, method: reqwest::Method, url: &str, token: &Secret<String>, body: Option<Value>, what: &str) -> anyhow::Result<Value> {
    let mut req = client.request(method, url).bearer_auth(token.expose());
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await.map_err(|e| anyhow::anyhow!("{what}: could not reach the server ({})", e.without_url()))?;
    let status = resp.status();
    if !status.is_success() {
        bail!(match status.as_u16() {
            401 => format!("{what}: the sign-in is no longer valid. Run `bp-ent-relay login` again"),
            404 => format!("{what}: this server cannot pair for you (not your remote hub, or the server needs an update)"),
            409 => format!("{what}: the remote hub is not running or the pairing was restarted; try again"),
            c => format!("{what}: the server answered {c}"),
        });
    }
    Ok(resp.json().await.unwrap_or(Value::Null))
}

/// Pair this desktop's hub with the remote hub behind the bridge. Returns the
/// hub tool's last line (`Paired with <name>.`).
pub async fn pair_desktop(p: DesktopPair<'_>) -> anyhow::Result<String> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none()).build()?;
    let url = format!("{}/v1/vms/{}/pairing", p.base, p.vm_id);
    let asked = person(&client, reqwest::Method::POST, &url, p.token, None, "asking to pair").await?;
    // This ask's id: every later step names it, so nothing left over from an earlier attempt can interfere.
    let exchange = asked["id"].as_str().context("the server did not start a pairing")?.to_string();
    let status_url = format!("{url}?id={exchange}");

    // The remote hub makes a code; it is handed to us once.
    let mut code = None;
    for _ in 0..90 {
        let st = person(&client, reqwest::Method::GET, &status_url, p.token, None, "waiting for the remote hub").await?;
        match st["state"].as_str() {
            Some("code") => {
                code = st["code"].as_str().map(|c| Secret::new(c.to_string()));
                break;
            }
            Some("wanted") => tokio::time::sleep(Duration::from_secs(1)).await,
            _ => bail!("the pairing was interrupted (the remote hub restarted or was reassigned); run connect --pair again"),
        }
    }
    let code = code.context("the remote hub did not answer the pairing request within 90 seconds. Is it online (`bp-ent-relay status`)? Its image may predate pairing")?;

    let mut cmd = tokio::process::Command::new(p.backplane_bin);
    cmd.arg("pair").arg("--join").arg(format!("http://{}", p.door)).arg(code.expose());
    if p.over_link {
        cmd.arg("--over-link");
    }
    let mut child = cmd
        .arg("--home")
        .arg(p.home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("could not run {} (Backplane's command-line tool; pass --backplane-bin)", p.backplane_bin.display()))?;
    // What the hub tool says when it cannot pair (the remote hub is still
    // starting, or is too old for --over-link) is the best explanation there is.
    let mut errors = BufReader::new(child.stderr.take().context("no error output from the hub tool")?).lines();
    let said_wrong = tokio::spawn(async move {
        let mut all = String::new();
        while let Ok(Some(l)) = errors.next_line().await {
            if all.len() < 4096 {
                all.push_str(&l);
                all.push('\n');
            }
        }
        join_failure(&all)
    });
    drop(code);
    let mut lines = BufReader::new(child.stdout.take().context("no output from the hub tool")?).lines();
    let mut last = String::new();
    let mut deposited = false;
    let done = async {
        while let Some(line) = lines.next_line().await? {
            if !deposited {
                if let Some(check) = parse_join_check(&line) {
                    // The remote hub will approve the one request showing this check code.
                    person(&client, reqwest::Method::PUT, &format!("{url}/check"), p.token, Some(json!({ "id": exchange, "check": check })), "sending the check code").await?;
                    deposited = true;
                    continue;
                }
            }
            if !line.trim().is_empty() {
                last = line.trim().to_string();
            }
        }
        anyhow::Ok(child.wait().await?)
    };
    let status = tokio::time::timeout(Duration::from_secs(150), done).await.map_err(|_| anyhow::anyhow!("the remote hub did not approve the pairing in time; run connect --pair again"))??;
    let why = said_wrong.await.unwrap_or_default();
    verify_join_outcome(status.success(), deposited, p.backplane_bin, &last, &why)
}

/// Check the outcome of `backplane pair --join`: an older or wrapper CLI that
/// ignores `--join` (for example printing a phone QR code and exiting 0) must
/// never be mistaken for a completed machine pairing.
fn verify_join_outcome(success: bool, deposited: bool, backplane_bin: &Path, last: &str, stderr_reason: &str) -> anyhow::Result<String> {
    if !success {
        let why = if stderr_reason.is_empty() { last } else { stderr_reason };
        bail!("pairing did not complete{}", if why.is_empty() { String::new() } else { format!(": {why}") });
    }
    if !deposited {
        bail!(
            "pairing did not complete: {} exited without starting a machine pairing (no check code was shown; update Backplane or pass --backplane-bin)",
            backplane_bin.display()
        );
    }
    Ok(if last.is_empty() { "Paired.".into() } else { last.to_string() })
}

/// Why `backplane pair --join` failed, from what it printed: its own reason
/// (the last line), or, when it only printed its usage, that it does not know
/// a flag we passed.
pub fn join_failure(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    match lines.first() {
        None => String::new(),
        Some(first) if first.starts_with("usage:") => "this Backplane is too old to pair over its own link. Update Backplane, or pass --no-over-link".to_string(),
        Some(_) => lines.last().map(|l| l.chars().take(300).collect()).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Output captured from a real hub (build 20261130).
    const MACHINE: &str = "Code: UPY33MC2\nAddress:\n  http://127.0.0.1:39511\nOn the other machine: backplane pair --join http://127.0.0.1:39511 UPY33MC2\nThen approve its request here: backplane pair --requests\n";
    const REQUESTS: &str = "a41293f941ad43c9  desk  http://127.0.0.1:39512  check code 616010  118s left   (backplane pair --approve a41293f941ad43c9 / --deny a41293f941ad43c9)\n";
    const OWN_ATTEMPT: &str = "No machine is waiting for you.\nasked http://127.0.0.1:39511  check code 616010  waiting\n";
    const JOIN: &str = "Check code 616010: it must be the same on the other machine's request. Waiting for it to be approved there...";

    #[test]
    fn the_hub_tools_output_is_read_as_it_is_printed() {
        assert_eq!(parse_machine_code(MACHINE).as_deref(), Some("UPY33MC2"));
        assert_eq!(parse_machine_code("Code: lower-case\n"), None);
        assert_eq!(parse_machine_code("no hub is running\n"), None);
        assert_eq!(parse_join_check(JOIN).as_deref(), Some("616010"));
        assert_eq!(parse_join_check("Paired with vmhub."), None);
        assert_eq!(parse_join_check("Check code : x"), None);
    }

    #[test]
    fn a_failed_join_says_why() {
        assert_eq!(join_failure(""), "");
        assert_eq!(join_failure("That hub is still starting. Try again in a moment.\n"), "That hub is still starting. Try again in a moment.");
        // What the hub tool of build 20261130 prints for `--over-link`, which it does not know.
        let usage = "usage: backplane pair                          a link, a short code and a QR code for a new phone or computer\n       backplane pair --machine                make a code\n";
        assert!(join_failure(usage).contains("--no-over-link"));
    }

    #[test]
    fn only_the_request_with_the_deposited_check_code_is_picked() {
        assert_eq!(requests_with_check(REQUESTS, "616010"), ["a41293f941ad43c9"]);
        assert!(requests_with_check(REQUESTS, "616011").is_empty(), "another check code");
        assert!(requests_with_check(REQUESTS, "61601").is_empty(), "a prefix is not a match");
        assert!(requests_with_check(OWN_ATTEMPT, "616010").is_empty(), "this hub's own attempt is not a request to approve");
        assert!(requests_with_check("No machine is waiting for you.\n", "616010").is_empty());
        // Two requests with the same check code: both are reported, so the caller approves neither.
        let two = format!("{REQUESTS}b41293f941ad43c9  evil  http://127.0.0.1:1  check code 616010  100s left\n");
        assert_eq!(requests_with_check(&two, "616010").len(), 2);
        // A machine that names itself "check code 616010" is not taken for the request that shows it.
        let spoof = "c41293f941ad43c9  check code 616010  http://127.0.0.1:1  check code 222222  100s left\n";
        assert!(requests_with_check(spoof, "616010").is_empty());
        assert_eq!(requests_with_check(spoof, "222222"), ["c41293f941ad43c9"]);
    }

    #[test]
    fn exit_zero_without_check_code_is_refused() {
        let bin = Path::new("/usr/local/bin/backplane");
        let err = verify_join_outcome(true, false, bin, "QR as a picture: /home/u/pair-qr.png", "").unwrap_err().to_string();
        assert!(err.contains("no check code was shown") && err.contains("--backplane-bin"), "{err}");
        assert_eq!(verify_join_outcome(true, true, bin, "Paired with vm.", "").unwrap(), "Paired with vm.");
        let fail = verify_join_outcome(false, true, bin, "", "rejected").unwrap_err().to_string();
        assert!(fail.contains("rejected"), "{fail}");
    }
}
