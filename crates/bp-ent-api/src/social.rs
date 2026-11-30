//! Platform social sign-in for self-serve signup: Google (OpenID Connect) and
//! GitHub (OAuth 2.0 + PKCE). These are Backplane's own OAuth apps, set by
//! the operator in the environment, unlike an org's SSO providers which live
//! in `identity_providers`.
//!
//! Every provider answers the same thing: a stable subject, a *verified*
//! e-mail address and a display name. An unverified address is refused: the
//! e-mail is what invitations and org SSO match on.

use crate::oidc::{pkce_challenge, OidcClient};
use async_trait::async_trait;
use bp_ent_core::{Error, Result, SafeHttp, Secret};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const GITHUB_AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN: &str = "https://github.com/login/oauth/access_token";
const GITHUB_API: &str = "https://api.github.com";

/// The person a provider vouched for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocialIdentity {
    pub provider: &'static str,
    pub subject: String,
    /// Lower-case, verified.
    pub email: String,
    pub name: String,
}

/// One sign-in provider. `state`, `nonce` and the PKCE verifier are minted
/// and checked by the caller; the provider only builds URLs and redeems codes.
#[async_trait]
pub trait SocialProvider: Send + Sync {
    fn id(&self) -> &'static str;
    async fn authorize_url(&self, redirect_uri: &str, state: &str, nonce: &str, pkce_verifier: &str) -> Result<String>;
    async fn exchange(&self, redirect_uri: &str, code: &str, pkce_verifier: &str, nonce: &str) -> Result<SocialIdentity>;
}

/// The configured providers, by id (`google`, `github`).
#[derive(Clone, Default)]
pub struct SocialProviders(pub HashMap<&'static str, Arc<dyn SocialProvider>>);

impl SocialProviders {
    pub fn get(&self, id: &str) -> Option<Arc<dyn SocialProvider>> {
        self.0.get(id).cloned()
    }

    pub fn ids(&self) -> Vec<&'static str> {
        let mut v: Vec<_> = self.0.keys().copied().collect();
        v.sort_unstable();
        v
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn with(mut self, p: Arc<dyn SocialProvider>) -> Self {
        self.0.insert(p.id(), p);
        self
    }

    /// `BP_SIGNUP_GOOGLE_CLIENT_ID/SECRET`, `BP_SIGNUP_GITHUB_CLIENT_ID/SECRET`.
    /// A provider is enabled only when both of its values are set.
    pub fn from_env(http: SafeHttp, oidc: OidcClient) -> Self {
        let pair = |id: &str, secret: &str| match (std::env::var(id), std::env::var(secret)) {
            (Ok(i), Ok(s)) if !i.trim().is_empty() && !s.trim().is_empty() => Some((i.trim().to_string(), Secret::new(s.trim().to_string()))),
            _ => None,
        };
        let mut out = Self::default();
        if let Some((client_id, client_secret)) = pair("BP_SIGNUP_GOOGLE_CLIENT_ID", "BP_SIGNUP_GOOGLE_CLIENT_SECRET") {
            out = out.with(Arc::new(Google { http: http.clone(), oidc, client_id, client_secret }));
        }
        if let Some((client_id, client_secret)) = pair("BP_SIGNUP_GITHUB_CLIENT_ID", "BP_SIGNUP_GITHUB_CLIENT_SECRET") {
            out = out.with(Arc::new(GitHub { http, client_id, client_secret }));
        }
        out
    }
}

pub fn normalize_name(raw: &str, email: &str) -> String {
    let n: String = raw.chars().filter(|c| !c.is_control()).take(200).collect();
    let n = n.trim();
    if n.is_empty() {
        email.split('@').next().unwrap_or_default().chars().take(200).collect()
    } else {
        n.to_string()
    }
}

// ----------------------------------------------------------------- Google

pub struct Google {
    http: SafeHttp,
    oidc: OidcClient,
    client_id: String,
    client_secret: Secret<String>,
}

#[async_trait]
impl SocialProvider for Google {
    fn id(&self) -> &'static str {
        "google"
    }

    async fn authorize_url(&self, redirect_uri: &str, state: &str, nonce: &str, pkce_verifier: &str) -> Result<String> {
        let (disco, _) = self.oidc.provider(&self.http, GOOGLE_ISSUER).await?;
        OidcClient::authorize_url(&disco, &self.client_id, redirect_uri, state, nonce, pkce_verifier, None)
    }

    async fn exchange(&self, redirect_uri: &str, code: &str, pkce_verifier: &str, nonce: &str) -> Result<SocialIdentity> {
        let c = self
            .oidc
            .exchange(&self.http, GOOGLE_ISSUER, &self.client_id, self.client_secret.expose(), redirect_uri, code, pkce_verifier, nonce)
            .await?;
        if c.email_verified() != Some(true) {
            return Err(Error::Forbidden);
        }
        let email = crate::routes::sso::normalize_email(c.email.as_deref().ok_or(Error::Forbidden)?)?;
        Ok(SocialIdentity { provider: "google", subject: c.sub.clone(), name: normalize_name(c.name.as_deref().unwrap_or(""), &email), email })
    }
}

// ----------------------------------------------------------------- GitHub

pub struct GitHub {
    http: SafeHttp,
    client_id: String,
    client_secret: Secret<String>,
}

#[derive(Deserialize)]
struct GhUser {
    id: i64,
    #[serde(default)]
    login: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct GhEmail {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

/// The primary address, if GitHub has verified it.
fn github_primary_verified(emails: &[GhEmail]) -> Option<&str> {
    emails.iter().find(|e| e.primary && e.verified).map(|e| e.email.as_str())
}

#[async_trait]
impl SocialProvider for GitHub {
    fn id(&self) -> &'static str {
        "github"
    }

    async fn authorize_url(&self, redirect_uri: &str, state: &str, _nonce: &str, pkce_verifier: &str) -> Result<String> {
        let mut u = url::Url::parse(GITHUB_AUTHORIZE).map_err(Error::internal)?;
        u.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "read:user user:email")
            .append_pair("state", state)
            .append_pair("allow_signup", "true")
            .append_pair("code_challenge", &pkce_challenge(pkce_verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(u.into())
    }

    async fn exchange(&self, redirect_uri: &str, code: &str, pkce_verifier: &str, _nonce: &str) -> Result<SocialIdentity> {
        #[derive(Deserialize)]
        struct Token {
            access_token: Option<String>,
        }
        let form = [
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.expose().as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", pkce_verifier),
        ];
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let req = self
            .http
            .post(GITHUB_TOKEN)?
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body);
        let (status, bytes) = self.http.fetch(req, 64 * 1024).await?;
        if !status.is_success() {
            return Err(Error::upstream(anyhow::anyhow!("github token endpoint answered {status}")));
        }
        // GitHub answers 200 with {"error": ...} for a bad code: no token => refused.
        let tok = serde_json::from_slice::<Token>(&bytes).ok().and_then(|t| t.access_token).ok_or(Error::Unauthorized)?;
        let tok = Secret::new(tok);
        let get = |path: &str| {
            self.http.get(&format!("{GITHUB_API}{path}")).map(|r| {
                r.header("accept", "application/vnd.github+json")
                    .header("authorization", format!("Bearer {}", tok.expose()))
                    .header("user-agent", "backplane-enterprise")
                    .header("x-github-api-version", "2022-11-28")
            })
        };
        let (s, b) = self.http.fetch(get("/user")?, 256 * 1024).await?;
        if !s.is_success() {
            return Err(Error::upstream(anyhow::anyhow!("github /user answered {s}")));
        }
        let user: GhUser = serde_json::from_slice(&b).map_err(|_| Error::upstream(anyhow::anyhow!("github /user sent invalid JSON")))?;
        let (s, b) = self.http.fetch(get("/user/emails")?, 256 * 1024).await?;
        if !s.is_success() {
            return Err(Error::upstream(anyhow::anyhow!("github /user/emails answered {s}")));
        }
        let emails: Vec<GhEmail> = serde_json::from_slice(&b).map_err(|_| Error::upstream(anyhow::anyhow!("github /user/emails sent invalid JSON")))?;
        let email = crate::routes::sso::normalize_email(github_primary_verified(&emails).ok_or(Error::Forbidden)?)?;
        let name = normalize_name(user.name.as_deref().unwrap_or(&user.login), &email);
        Ok(SocialIdentity { provider: "github", subject: user.id.to_string(), email, name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_needs_a_verified_primary_address() {
        let e = |email: &str, primary, verified| GhEmail { email: email.into(), primary, verified };
        assert_eq!(github_primary_verified(&[e("a@x.io", false, true), e("b@x.io", true, true)]), Some("b@x.io"));
        assert_eq!(github_primary_verified(&[e("a@x.io", true, false), e("b@x.io", false, true)]), None);
        assert_eq!(github_primary_verified(&[]), None);
    }

    #[test]
    fn names_are_cleaned_and_defaulted() {
        assert_eq!(normalize_name("  Ada\u{7}  ", "ada@x.io"), "Ada");
        assert_eq!(normalize_name("", "ada@x.io"), "ada");
    }
}
