//! Transactional e-mail (team invitations) through Resend or AWS SES.
//!
//! `BP_MAIL_PROVIDER` = `resend` (needs `BP_RESEND_API_KEY`), `ses` (uses
//! `AWS_REGION` and the standard AWS credentials) or `log` (development: logs
//! that a message was sent, never its body, which holds a live token).
//! `BP_MAIL_FROM` is the sender address (must be verified with the provider).

use async_trait::async_trait;
use bp_ent_core::{Error, Result, SafeHttp, Secret};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub text: String,
}

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, mail: &Mail) -> Result<()>;
}

/// Strip anything that could start a new header line, and cap the length.
fn header_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Development mailer: records the fact, not the content.
#[derive(Default)]
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, mail: &Mail) -> Result<()> {
        let domain = mail.to.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        tracing::info!(to_domain = domain, subject = %header_safe(&mail.subject), "mail not sent (BP_MAIL_PROVIDER=log)");
        Ok(())
    }
}

/// Test mailer: keeps every message.
#[derive(Default)]
pub struct MemoryMailer(pub Mutex<Vec<Mail>>);

#[async_trait]
impl Mailer for MemoryMailer {
    async fn send(&self, mail: &Mail) -> Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(mail.clone());
        Ok(())
    }
}

pub struct Resend {
    http: SafeHttp,
    api_key: Secret<String>,
    from: String,
    base: String,
}

impl Resend {
    pub fn new(http: SafeHttp, api_key: Secret<String>, from: String) -> Self {
        Self { http, api_key, from, base: "https://api.resend.com".into() }
    }
}

#[async_trait]
impl Mailer for Resend {
    async fn send(&self, mail: &Mail) -> Result<()> {
        let body = serde_json::json!({
            "from": self.from,
            "to": [mail.to],
            "subject": header_safe(&mail.subject),
            "text": mail.text,
        });
        let req = self
            .http
            .post(&format!("{}/emails", self.base))?
            .header("authorization", format!("Bearer {}", self.api_key.expose()))
            .header("content-type", "application/json")
            .body(body.to_string());
        let (status, _) = self.http.fetch(req, 64 * 1024).await?;
        if !status.is_success() {
            return Err(Error::upstream(anyhow::anyhow!("resend answered {status}")));
        }
        Ok(())
    }
}

#[cfg(feature = "orders")]
pub struct SesMailer(pub bp_ent_orders::mail::ses::Ses);

#[cfg(feature = "orders")]
#[async_trait]
impl Mailer for SesMailer {
    async fn send(&self, mail: &Mail) -> Result<()> {
        let msg = bp_ent_orders::mail::OutboundMessage { to: mail.to.clone(), subject: header_safe(&mail.subject), text: mail.text.clone() };
        self.0.send(&msg).await.map_err(|e| Error::upstream(anyhow::anyhow!("ses: {e}")))
    }
}

/// The mailer the environment asks for (default `log`).
pub fn from_env(http: SafeHttp) -> anyhow::Result<Arc<dyn Mailer>> {
    let provider = std::env::var("BP_MAIL_PROVIDER").unwrap_or_else(|_| "log".into());
    let from = std::env::var("BP_MAIL_FROM").unwrap_or_default();
    match provider.trim() {
        "" | "log" => Ok(Arc::new(LogMailer)),
        "resend" => {
            let key = std::env::var("BP_RESEND_API_KEY").map_err(|_| anyhow::anyhow!("BP_MAIL_PROVIDER=resend needs BP_RESEND_API_KEY"))?;
            anyhow::ensure!(from.contains('@'), "BP_MAIL_FROM must be a sender address");
            Ok(Arc::new(Resend::new(http, Secret::new(key), from)))
        }
        #[cfg(feature = "orders")]
        "ses" => {
            let region = std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".into());
            let ses = bp_ent_orders::mail::ses::Ses::new(bp_ent_orders::net::client(true), &region, &from)
                .ok_or_else(|| anyhow::anyhow!("BP_MAIL_PROVIDER=ses needs a valid AWS_REGION and BP_MAIL_FROM"))?;
            Ok(Arc::new(SesMailer(ses)))
        }
        other => anyhow::bail!("unknown BP_MAIL_PROVIDER {other:?} (resend, ses or log)"),
    }
}
