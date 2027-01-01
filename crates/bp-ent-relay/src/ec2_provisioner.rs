//! Dedicated AWS EC2 VM provisioner for managed remote hub VMs.
//!
//! Security & tenancy properties:
//! - Every VM launches with `AssociatePublicIpAddress=false` in a private subnet
//!   (or, with `BP_VM_ASSIGN_PUBLIC_IP=1`, with its own address in a subnet
//!   that routes out through an internet gateway),
//!   IMDSv2 required (`HttpTokens=required`, `HttpPutResponseHopLimit=1`),
//!   encrypted EBS root volume, and the configured zero-inbound security group.
//! - First boot receives only a single-use short-lived enrollment token
//!   (`bpe_enroll_...`) in cloud-init; the ECDSA P-256 device keypair is
//!   generated locally inside the VM and never crosses the control plane.
//! - Production uses `backplane:managed=true`, staging uses its own tag key,
//!   `backplane:tenant_id=<uuid>`, and `backplane:vm_id=<uuid>`, and all stop /
//!   terminate / describe lookups filter strictly on those tags.
//! - Never runs customer workloads on the control-plane host kernel.

use crate::lifecycle::{LocalMockProvisioner, ManualProvisioner, UnavailableProvisioner, VmProvisioner};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bp_ent_core::crypto::{random_token, sha256};
use bp_ent_core::{audit, Db, EnvelopeCipher, Error, Result, Secret, TenantId};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

const CLOUD_INIT_TMPL: &str = include_str!("../../../infra/boat/cloud-init/user-data.yaml.tmpl");
const ENROLL_TOKEN_TTL_SECS: i64 = 15 * 60;
const EC2_API_VERSION: &str = "2016-11-15";

pub(crate) const TAG_MANAGED: &str = "backplane:managed";
pub(crate) const TAG_TENANT: &str = "backplane:tenant_id";
pub(crate) const TAG_VM: &str = "backplane:vm_id";
/// On a disk: the snapshot schedule takes every volume that carries it.
pub(crate) const TAG_BACKUP: &str = "backplane:backup";
/// On a disk: `boat_vms.assignment_gen` when it was launched, so a backup of one
/// person's home is not restored for the next person the hub was given to.
pub(crate) const TAG_ASSIGNMENT: &str = "backplane:assignment_gen";

/// Configuration for [`Ec2VmProvisioner`].
#[derive(Clone, Debug)]
pub struct Ec2Config {
    pub aws_region: String,
    pub ami_id: String,
    pub instance_type: String,
    pub subnet_id: String,
    pub security_group_id: String,
    pub relay_mtls_url: String,
    pub relay_mtls_api_url: String,
    pub relay_api_url: String,
    pub volume_gb: u32,
    pub instance_profile: Option<String>,
    /// Give each VM a public IPv4 address of its own. Off: the subnet must
    /// route out through a NAT. On: for a subnet whose route out is an
    /// internet gateway; the security group still admits nothing inbound.
    pub assign_public_ip: bool,
    /// The KiCad the machine image carries (`BP_VM_KICAD_VERSION`): what a
    /// Cloud Hub's row says, whatever the request that made it named.
    pub kicad_version: String,
}

/// The KiCad of the image when the server is not told another.
pub const DEFAULT_VM_KICAD_VERSION: &str = "10.99.0-bp.13.5";

/// Default fixed-rate x86_64 EC2 instance type for Tier 2 Cloud Workspaces (4 vCPU / 16 GiB).
pub const DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_X86: &str = "m8i.xlarge";
/// Default fixed-rate Arm64 (Graviton4) EC2 instance type for Tier 2 Cloud Workspaces (4 vCPU / 16 GiB).
pub const DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_ARM64: &str = "m8g.xlarge";
/// Default ephemeral encrypted gp3 scratch volume size (GiB) for Tier 2 Cloud Workspaces.
pub const DEFAULT_CLOUD_WORKSPACE_VOLUME_GB: u32 = 40;
/// Maximum TTL for guest-driven S3 delta sync pre-signed URLs (15 minutes).
pub const S3_PRESIGN_MAX_TTL_SECS: u64 = 15 * 60;

impl Ec2Config {
    /// Construct a hardened Tier 2 Cloud Workspace EC2 configuration with:
    /// - Fixed-rate `m8i.xlarge` (x86_64) or `m8g.xlarge` (arm64)
    /// - `instance_profile = None` (zero AWS IAM credentials in guest)
    /// - Ephemeral 40 GB encrypted gp3 scratch (`DeleteOnTermination=true`)
    /// - Direct public IPv4 with zero-inbound SG (zero NAT Gateway leak)
    #[allow(clippy::too_many_arguments)]
    pub fn cloud_workspace(
        aws_region: impl Into<String>,
        ami_id: impl Into<String>,
        arch: crate::lifecycle::VmArch,
        subnet_id: impl Into<String>,
        security_group_id: impl Into<String>,
        relay_mtls_url: impl Into<String>,
        relay_api_url: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let relay_mtls_url = relay_mtls_url.into();
        let relay_mtls_api_url = derive_https_from_wss(&relay_mtls_url)?;
        let instance_type = match arch {
            crate::lifecycle::VmArch::X86_64 => DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_X86,
            crate::lifecycle::VmArch::Arm64 => DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_ARM64,
        }
        .to_string();
        let cfg = Self {
            aws_region: aws_region.into(),
            ami_id: ami_id.into(),
            instance_type,
            subnet_id: subnet_id.into(),
            security_group_id: security_group_id.into(),
            relay_mtls_url,
            relay_mtls_api_url,
            relay_api_url: relay_api_url.into(),
            volume_gb: DEFAULT_CLOUD_WORKSPACE_VOLUME_GB,
            instance_profile: None,
            assign_public_ip: true,
            kicad_version: DEFAULT_VM_KICAD_VERSION.to_string(),
        };
        cfg.validate()?;
        cfg.validate_cloud_workspace_posture()?;
        Ok(cfg)
    }

    /// Enforce Tier 2 Cloud Workspace isolation posture: zero IAM instance profile
    /// attached to the tenant VM (guest uses short-lived S3 pre-signed URLs instead).
    pub fn validate_cloud_workspace_posture(&self) -> anyhow::Result<()> {
        if self.instance_profile.is_some() {
            anyhow::bail!(
                "Cloud Workspace EC2 instances must not attach an IAM instance_profile; \
                 use guest-driven S3 pre-signed URLs instead"
            );
        }
        Ok(())
    }

    /// Load EC2 VM provisioning config from environment variables.
    ///
    /// Primary variable names (`BP_VM_*`) fall back to legacy `BP_BOAT_*`
    /// aliases for backward compatibility.
    pub fn from_env() -> anyhow::Result<Self> {
        let aws_region = env_any(&["BP_VM_AWS_REGION", "BP_BOAT_AWS_REGION", "AWS_REGION"])
            .ok_or_else(|| anyhow::anyhow!("BP_VM_AWS_REGION (or AWS_REGION) is required for BP_VM_PROVISIONER=ec2"))?;
        let ami_id = env_any(&["BP_VM_AMI_ID", "BP_BOAT_AMI_ID"])
            .ok_or_else(|| anyhow::anyhow!("BP_VM_AMI_ID is required for BP_VM_PROVISIONER=ec2"))?;
        let default_instance_type = match env_any(&["BP_VM_ARCH"]).as_deref() {
            Some("arm64") => DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_ARM64,
            _ => DEFAULT_CLOUD_WORKSPACE_INSTANCE_TYPE_X86,
        };
        let instance_type = env_any(&["BP_VM_INSTANCE_TYPE", "BP_BOAT_INSTANCE_TYPE"])
            .unwrap_or_else(|| default_instance_type.to_string());
        let subnet_id = env_any(&["BP_VM_SUBNET_ID", "BP_BOAT_SUBNET_ID"])
            .ok_or_else(|| anyhow::anyhow!("BP_VM_SUBNET_ID is required for BP_VM_PROVISIONER=ec2"))?;
        let security_group_id = env_any(&["BP_VM_SECURITY_GROUP_ID", "BP_BOAT_SECURITY_GROUP_ID"])
            .ok_or_else(|| anyhow::anyhow!("BP_VM_SECURITY_GROUP_ID is required for BP_VM_PROVISIONER=ec2"))?;
        let relay_mtls_url = env_any(&["BP_VM_RELAY_MTLS_URL", "BP_BOAT_RELAY_MTLS_URL"])
            .ok_or_else(|| anyhow::anyhow!("BP_VM_RELAY_MTLS_URL is required for BP_VM_PROVISIONER=ec2"))?;
        let relay_api_url = env_any(&[
            "BP_VM_RELAY_API_URL",
            "BP_BOAT_RELAY_API_URL",
            "BP_API_BASE_URL",
            "BP_PUBLIC_ORIGIN",
        ])
        .ok_or_else(|| anyhow::anyhow!("BP_VM_RELAY_API_URL (or BP_API_BASE_URL) is required for BP_VM_PROVISIONER=ec2"))?;
        let relay_mtls_api_url = match env_any(&["BP_VM_RELAY_MTLS_API_URL", "BP_BOAT_RELAY_MTLS_API_URL"]) {
            Some(v) => v,
            None => derive_https_from_wss(&relay_mtls_url)?,
        };
        let volume_gb = match env_any(&["BP_VM_VOLUME_GB", "BP_BOAT_VOLUME_GB"]) {
            Some(v) => v
                .parse::<u32>()
                .map_err(|_| anyhow::anyhow!("BP_VM_VOLUME_GB must be an integer"))?,
            None => DEFAULT_CLOUD_WORKSPACE_VOLUME_GB,
        };
        let instance_profile = env_any(&["BP_VM_INSTANCE_PROFILE", "BP_BOAT_INSTANCE_PROFILE"]);
        let assign_public_ip = match env_any(&["BP_VM_ASSIGN_PUBLIC_IP"]).as_deref() {
            None | Some("0") | Some("false") => false,
            Some("1") | Some("true") => true,
            Some(_) => anyhow::bail!("BP_VM_ASSIGN_PUBLIC_IP must be 0 or 1"),
        };

        let kicad_version = env_any(&["BP_VM_KICAD_VERSION"]).unwrap_or_else(|| DEFAULT_VM_KICAD_VERSION.to_string());
        if !crate::routes::kicad_version_shaped(&kicad_version) {
            anyhow::bail!("BP_VM_KICAD_VERSION must look like 10.0.1 or 10.99.0-bp.13.5 (at most 32 characters)");
        }

        let cfg = Self {
            aws_region,
            ami_id,
            instance_type,
            subnet_id,
            security_group_id,
            relay_mtls_url,
            relay_mtls_api_url,
            relay_api_url,
            volume_gb,
            instance_profile,
            assign_public_ip,
            kicad_version,
        };
        cfg.validate()?;
        cfg.validate_cloud_workspace_posture()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.aws_region.is_empty()
            || self.aws_region.len() > 32
            || !self
                .aws_region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            anyhow::bail!("invalid AWS region {:?}", self.aws_region);
        }
        check_aws_id("ami_id", &self.ami_id, "ami-")?;
        check_aws_id("subnet_id", &self.subnet_id, "subnet-")?;
        check_aws_id("security_group_id", &self.security_group_id, "sg-")?;
        if self.instance_type.is_empty()
            || self.instance_type.len() > 64
            || !self
                .instance_type
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            anyhow::bail!("invalid EC2 instance_type");
        }
        check_safe_url("relay_mtls_url", &self.relay_mtls_url, "wss")?;
        check_safe_url("relay_mtls_api_url", &self.relay_mtls_api_url, "https")?;
        check_safe_url("relay_api_url", &self.relay_api_url, "https")?;
        if !(20..=2000).contains(&self.volume_gb) {
            anyhow::bail!("BP_VM_VOLUME_GB must be between 20 and 2000");
        }
        if let Some(p) = &self.instance_profile {
            if p.is_empty()
                || p.len() > 256
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b'_' | b'-' | b':' | b'/'))
            {
                anyhow::bail!("invalid EC2 instance_profile");
            }
        }
        Ok(())
    }
}

const STAGING_TAG: &str = "backplane:staging-managed";

pub(crate) fn staging_origin() -> Option<String> {
    env_any(&["BP_STAGING_ORIGIN"])
}

fn fleet_tag(cfg: &Ec2Config, staging: Option<&str>, public: Option<&str>) -> anyhow::Result<&'static str> {
    let Some(origin) = staging else {
        anyhow::ensure!(
            !cfg.relay_api_url.starts_with("https://staging.") && !public.is_some_and(|url| url.starts_with("https://staging.")),
            "staging EC2 requires BP_STAGING_ORIGIN"
        );
        return Ok(TAG_MANAGED);
    };
    let url = url::Url::parse(origin)?;
    let host = url.host_str().unwrap_or_default();
    anyhow::ensure!(
        host.starts_with("staging.") && origin == format!("https://{host}")
            && public == Some(origin) && cfg.relay_api_url == origin
            && cfg.relay_mtls_api_url == format!("{origin}:8443")
            && cfg.relay_mtls_url == format!("wss://{host}:8443/v1/relay/boat/connect"),
        "all staging guest endpoints must use BP_STAGING_ORIGIN"
    );
    Ok(STAGING_TAG)
}

fn staging_tags(params: &mut Vec<(String, String)>) {
    for (index, resource) in [(1, "instance"), (2, "volume"), (3, "network-interface")] {
        let prefix = format!("TagSpecification.{index}");
        if index != 1 {
            params.push((format!("{prefix}.ResourceType"), resource.into()));
        }
        let first = if index == 1 { 5 } else { 1 };
        for (number, key) in [(first, "Env"), (first + 1, "env")] {
            params.push((format!("{prefix}.Tag.{number}.Key"), key.into()));
            params.push((format!("{prefix}.Tag.{number}.Value"), "staging".into()));
        }
    }
}

fn staging_bootstrap(template: &str, digest: &str) -> String {
    let script = B64.encode(include_bytes!("../../../infra/boat/cloud-init/staging-relay.sh"));
    let unit = B64.encode(include_bytes!("../../../infra/boat/systemd/bp-vm-config-sync.service"));
    template.replace("write_files:", &format!(
        "write_files:\n  - path: /usr/local/sbin/staging-relay\n    permissions: '0700'\n    encoding: b64\n    content: {script}\n  - path: /etc/systemd/system/bp-vm-config-sync.service\n    permissions: '0644'\n    encoding: b64\n    content: {unit}"
    )).replace("  - [systemctl, daemon-reload]", &format!(
        "  - /usr/local/sbin/staging-relay {digest} || exit 1\n  - [systemctl, daemon-reload]"
    ))
}

fn env_any(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

fn check_aws_id(field: &str, val: &str, prefix: &str) -> anyhow::Result<()> {
    if !val.starts_with(prefix)
        || val.len() <= prefix.len()
        || val.len() > 64
        || !val[prefix.len()..].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        anyhow::bail!("invalid {field}: expected {prefix}<id>");
    }
    Ok(())
}

fn check_safe_url(field: &str, raw: &str, expected_scheme: &str) -> anyhow::Result<()> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '$')) {
        anyhow::bail!("{field} contains disallowed characters");
    }
    let u = url::Url::parse(raw).map_err(|_| anyhow::anyhow!("{field} is not a valid URL"))?;
    if u.scheme() != expected_scheme || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        anyhow::bail!("{field} must be a {expected_scheme}:// URL without credentials or fragments");
    }
    Ok(())
}

fn derive_https_from_wss(wss: &str) -> anyhow::Result<String> {
    let u = url::Url::parse(wss).map_err(|_| anyhow::anyhow!("invalid BP_VM_RELAY_MTLS_URL"))?;
    if u.scheme() != "wss" {
        anyhow::bail!("BP_VM_RELAY_MTLS_URL must start with wss://");
    }
    let host = u
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("BP_VM_RELAY_MTLS_URL missing host"))?;
    Ok(match u.port() {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    })
}

fn check_env_token_safe(label: &str, val: &str) -> Result<()> {
    if val.is_empty()
        || val.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '$' | '\\'))
    {
        return Err(Error::invalid(format!("{label} contains disallowed characters")));
    }
    Ok(())
}

/// Render `infra/boat/cloud-init/user-data.yaml.tmpl` for a first-boot VM.
///
/// Embeds only non-secret identifiers and a single-use short-lived enrollment
/// token; never embeds any private key.
pub fn render_vm_cloud_init(
    cfg: &Ec2Config,
    tenant_id: TenantId,
    vm_id: Uuid,
    enrollment_token: &str,
) -> Result<String> {
    render_vm_cloud_init_named(cfg, tenant_id, vm_id, enrollment_token, "")
}

/// A host name for the machine of a Cloud Hub called `name`: what a hub shows its
/// owner's other machines is its host name, and EC2's own is an address
/// (`ip-172-31-60-54`). Lower-case letters, digits and single hyphens, at most 63;
/// a name with none of those gives `cloud-hub-<the id's first 8>`.
pub fn vm_hostname(name: &str, vm_id: Uuid) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 63 {
            break;
        }
    }
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        format!("cloud-hub-{}", &vm_id.simple().to_string()[..8])
    } else {
        out.to_string()
    }
}

/// [`render_vm_cloud_init`] for a Cloud Hub called `vm_name`.
pub fn render_vm_cloud_init_named(
    cfg: &Ec2Config,
    tenant_id: TenantId,
    vm_id: Uuid,
    enrollment_token: &str,
    vm_name: &str,
) -> Result<String> {
    render_cloud_init(cfg, tenant_id, vm_id, enrollment_token, vm_name, false)
}

/// On the first boot of a restored disk, before the network is up and so before
/// bp-vm-cert-ensure.service: that unit would renew with the old machine's
/// certificate while cloud-init enrolls anew, both writing the same key and
/// certificate. Without the old certificate it does not run. Once per instance,
/// and never on a machine that is only started again: nothing would enroll it.
const RESTORED_BOOTCMD: &str =
    "bootcmd:\n  - [cloud-init-per, instance, bp-drop-old-cert, rm, -f, /etc/backplane-boat/certs/device.crt, /etc/backplane-boat/certs/device.key]\n";

fn render_cloud_init(
    cfg: &Ec2Config,
    tenant_id: TenantId,
    vm_id: Uuid,
    enrollment_token: &str,
    vm_name: &str,
    restored: bool,
) -> Result<String> {
    cfg.validate().map_err(|e| Error::invalid(e.to_string()))?;
    check_env_token_safe("enrollment_token", enrollment_token)?;
    let rendered = CLOUD_INIT_TMPL
        .replace("${relay_mtls_url}", &cfg.relay_mtls_url)
        .replace("${relay_mtls_api_url}", &cfg.relay_mtls_api_url)
        .replace("${relay_api_url}", cfg.relay_api_url.trim_end_matches('/'))
        .replace("${tenant_id}", &tenant_id.to_string())
        .replace("${vm_id}", &vm_id.to_string())
        .replace("${hostname}", &vm_hostname(vm_name, vm_id))
        .replace("${restored_bootcmd}\n", if restored { RESTORED_BOOTCMD } else { "" })
        .replace("${enrollment_token}", enrollment_token);
    if rendered.contains("${") {
        return Err(Error::internal(anyhow::anyhow!(
            "cloud-init template retained an unsubstituted placeholder"
        )));
    }
    Ok(rendered)
}

/// Transport abstraction for EC2 Query API calls (`POST https://ec2.<region>.amazonaws.com/`).
#[async_trait]
pub trait Ec2Transport: Send + Sync {
    async fn call(&self, params: Vec<(String, String)>) -> Result<String>;
}

#[derive(Clone)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: Secret<String>,
    pub session_token: Option<Secret<String>>,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn format_amz_date(now: OffsetDateTime) -> String {
    let n = now.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        n.year(),
        u8::from(n.month()),
        n.day(),
        n.hour(),
        n.minute(),
        n.second()
    )
}

/// Inputs to [`sigv4_authorization`].
pub struct SigV4Input<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub payload: &'a [u8],
    pub region: &'a str,
    pub service: &'a str,
    pub amz_date: &'a str,
}

/// Compute AWS SigV4 `Authorization` header for a signed request.
pub fn sigv4_authorization(
    access_key_id: &str,
    secret_access_key: &str,
    input: &SigV4Input<'_>,
) -> String {
    let date = &input.amz_date[..8];
    let canonical_headers: String = input
        .headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed_headers = input
        .headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        input.method,
        input.path,
        input.query,
        hex::encode(Sha256::digest(input.payload))
    );
    let scope = format!("{date}/{}/{}/aws4_request", input.region, input.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{secret_access_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, input.region.as_bytes());
    let k_service = hmac_sha256(&k_region, input.service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}")
}

/// Real HTTPS EC2 Query API transport signed with AWS SigV4.
pub struct HttpsEc2Transport {
    https: reqwest::Client,
    imds: reqwest::Client,
    region: String,
}

impl HttpsEc2Transport {
    pub fn new(region: impl Into<String>) -> anyhow::Result<Self> {
        let https = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?;
        let imds = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()?;
        Ok(Self {
            https,
            imds,
            region: region.into(),
        })
    }

    async fn credentials(&self) -> Result<AwsCredentials> {
        if let (Ok(id), Ok(secret)) = (
            std::env::var("AWS_ACCESS_KEY_ID"),
            std::env::var("AWS_SECRET_ACCESS_KEY"),
        ) {
            if !id.is_empty() && !secret.is_empty() {
                return Ok(AwsCredentials {
                    access_key_id: id,
                    secret_access_key: Secret::new(secret),
                    session_token: std::env::var("AWS_SESSION_TOKEN")
                        .ok()
                        .filter(|t| !t.is_empty())
                        .map(Secret::new),
                });
            }
        }

        #[derive(Deserialize)]
        struct CredJson {
            #[serde(rename = "AccessKeyId")]
            id: String,
            #[serde(rename = "SecretAccessKey")]
            secret: String,
            #[serde(rename = "Token")]
            token: Option<String>,
        }

        // ECS task credentials endpoint (link-local).
        if let Ok(rel) = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            if rel.starts_with('/') && !rel.contains("..") && !rel.contains('@') {
                let c: CredJson = self
                    .imds
                    .get(format!("http://169.254.170.2{rel}"))
                    .send()
                    .await
                    .map_err(|e| Error::upstream(anyhow::anyhow!("ECS credentials request failed: {e}")))?
                    .error_for_status()
                    .map_err(|e| Error::upstream(anyhow::anyhow!("ECS credentials rejected: {e}")))?
                    .json()
                    .await
                    .map_err(|e| Error::upstream(anyhow::anyhow!("ECS credentials decode failed: {e}")))?;
                return Ok(AwsCredentials {
                    access_key_id: c.id,
                    secret_access_key: Secret::new(c.secret),
                    session_token: c.token.map(Secret::new),
                });
            }
        }

        // EC2 IMDSv2 (session token required).
        let imds_tok = self
            .imds
            .put("http://169.254.169.254/latest/api/token")
            .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 token failed: {e}")))?
            .error_for_status()
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 token status failed: {e}")))?
            .text()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 token read failed: {e}")))?;

        let role = self
            .imds
            .get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
            .header("X-aws-ec2-metadata-token", &imds_tok)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 role lookup failed: {e}")))?
            .error_for_status()
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 role status failed: {e}")))?
            .text()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 role read failed: {e}")))?;
        let role = role.lines().next().unwrap_or("").trim();
        if role.is_empty() || role.contains(['/', '\\']) || role.contains("..") {
            return Err(Error::upstream(anyhow::anyhow!("EC2 IMDSv2 returned invalid role name")));
        }

        let c: CredJson = self
            .imds
            .get(format!(
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/{role}"
            ))
            .header("X-aws-ec2-metadata-token", &imds_tok)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 creds fetch failed: {e}")))?
            .error_for_status()
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 creds status failed: {e}")))?
            .json()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 IMDSv2 creds decode failed: {e}")))?;

        Ok(AwsCredentials {
            access_key_id: c.id,
            secret_access_key: Secret::new(c.secret),
            session_token: c.token.map(Secret::new),
        })
    }
}

#[async_trait]
impl Ec2Transport for HttpsEc2Transport {
    async fn call(&self, mut params: Vec<(String, String)>) -> Result<String> {
        params.push(("Version".into(), EC2_API_VERSION.into()));
        let body = {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in &params {
                ser.append_pair(k, v);
            }
            ser.finish().into_bytes()
        };

        let creds = self.credentials().await?;
        let host = format!("ec2.{}.amazonaws.com", self.region);
        let endpoint = format!("https://{host}/");
        let amz_date = format_amz_date(OffsetDateTime::now_utc());
        let ct = "application/x-www-form-urlencoded; charset=utf-8";
        let token = creds.session_token.as_ref().map(|t| t.expose().clone());
        let mut headers: Vec<(&str, &str)> =
            vec![("content-type", ct), ("host", host.as_str()), ("x-amz-date", amz_date.as_str())];
        if let Some(t) = token.as_deref() {
            headers.push(("x-amz-security-token", t));
        }

        let auth = sigv4_authorization(
            &creds.access_key_id,
            creds.secret_access_key.expose(),
            &SigV4Input {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                payload: &body,
                region: &self.region,
                service: "ec2",
                amz_date: &amz_date,
            },
        );

        let mut req = self
            .https
            .post(&endpoint)
            .header("content-type", ct)
            .header("x-amz-date", &amz_date)
            .header("authorization", auth);
        if let Some(t) = token.as_deref() {
            req = req.header("x-amz-security-token", t);
        }

        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 API call failed: {}", e.without_url())))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| Error::upstream(anyhow::anyhow!("EC2 API response read failed: {e}")))?;

        if !status.is_success() {
            let detail = parse_ec2_error(&text).unwrap_or_else(|| format!("HTTP {status}"));
            return Err(Error::upstream(anyhow::anyhow!("EC2 API error: {detail}")));
        }
        Ok(text)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Ec2InstanceInfo {
    instance_id: String,
    state: String,
    pub(crate) tenant_id: Option<TenantId>,
    pub(crate) vm_id: Option<Uuid>,
}

pub(crate) fn child_text<'a>(node: roxmltree::Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .and_then(|n| n.text())
        .map(str::trim)
}

pub(crate) fn parse_ec2_error(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let err = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Error")?;
    let code = child_text(err, "Code").unwrap_or("Unknown");
    let msg = child_text(err, "Message").unwrap_or("");
    Some(if msg.is_empty() {
        code.to_string()
    } else {
        format!("{code}: {msg}")
    })
}

/// The code of an error EC2 itself answered with (`EC2 API error: <Code>: <message>`),
/// as opposed to a reply that never came.
fn ec2_error_code(e: &Error) -> Option<String> {
    let Error::Upstream(cause) = e else {
        return None;
    };
    let text = cause.to_string();
    let rest = text.strip_prefix("EC2 API error: ")?;
    let code = rest.split(':').next().unwrap_or("").trim();
    (!code.is_empty() && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') && !code.starts_with("HTTP")).then(|| code.to_string())
}

pub(crate) fn parse_describe_instances(xml: &str) -> Result<(Vec<Ec2InstanceInfo>, Option<String>)> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| Error::upstream(anyhow::anyhow!("invalid EC2 XML response: {e}")))?;
    let root = doc.root_element();
    if root.tag_name().name() == "Response" {
        if let Some(detail) = parse_ec2_error(xml) {
            return Err(Error::upstream(anyhow::anyhow!("EC2 API error: {detail}")));
        }
    }

    let next_token = child_text(root, "nextToken")
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut out = Vec::new();
    for res_set in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "reservationSet")
    {
        for res in res_set
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "item")
        {
            for inst_set in res
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "instancesSet")
            {
                for inst in inst_set
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "item")
                {
                    let Some(instance_id) = child_text(inst, "instanceId").filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let state = inst
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "instanceState")
                        .and_then(|s| child_text(s, "name"))
                        .unwrap_or("unknown")
                        .to_string();
                    let mut tenant_id = None;
                    let mut vm_id = None;
                    for tag_set in inst
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "tagSet")
                    {
                        for tag in tag_set
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "item")
                        {
                            match (child_text(tag, "key"), child_text(tag, "value")) {
                                (Some(TAG_TENANT), Some(v)) => {
                                    tenant_id = Uuid::parse_str(v).ok().map(TenantId);
                                }
                                (Some(TAG_VM), Some(v)) => {
                                    vm_id = Uuid::parse_str(v).ok();
                                }
                                _ => {}
                            }
                        }
                    }
                    out.push(Ec2InstanceInfo {
                        instance_id: instance_id.to_string(),
                        state,
                        tenant_id,
                        vm_id,
                    });
                }
            }
        }
    }
    Ok((out, next_token))
}

fn parse_run_instances_id(xml: &str) -> Result<String> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| Error::upstream(anyhow::anyhow!("invalid EC2 RunInstances XML response: {e}")))?;
    let root = doc.root_element();
    if root.tag_name().name() == "Response" {
        if let Some(detail) = parse_ec2_error(xml) {
            return Err(Error::upstream(anyhow::anyhow!("EC2 API error: {detail}")));
        }
    }
    let inst_id = root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "instancesSet")
        .flat_map(|s| s.children().filter(|n| n.is_element() && n.tag_name().name() == "item"))
        .find_map(|item| child_text(item, "instanceId"))
        .map(str::trim)
        .filter(|id| id.starts_with("i-") && (3..=64).contains(&id.len()))
        .ok_or_else(|| Error::upstream(anyhow::anyhow!("EC2 RunInstances response missing valid instanceId")))?;
    Ok(inst_id.to_string())
}

/// What a hub is launched from.
struct LaunchImage {
    id: String,
    /// `boat_vms.assignment_gen`, for the new disk's tag.
    assignment: i64,
    restored: bool,
}

struct PersistedAttempt {
    client_token: Uuid,
    enrollment_token_enc: Vec<u8>,
    token_expires_at: OffsetDateTime,
    used_at: Option<OffsetDateTime>,
    instance_id: Option<String>,
}

fn launch_attempt_aad(vm_id: Uuid, client_token: Uuid) -> Vec<u8> {
    format!("boat_vm_launch_attempts|{vm_id}|{client_token}|enrollment_token_enc").into_bytes()
}

/// Real AWS EC2 `VmProvisioner` for isolated managed remote hub VMs.
pub struct Ec2VmProvisioner {
    db: Db,
    cipher: EnvelopeCipher,
    cfg: Ec2Config,
    transport: Arc<dyn Ec2Transport>,
    fleet_tag: &'static str,
    enforce_zero_iam: bool,
    disk_backups: bool,
}

impl Ec2VmProvisioner {
    pub fn new(db: Db, cipher: EnvelopeCipher, cfg: Ec2Config) -> anyhow::Result<Self> {
        cfg.validate()?;
        cfg.validate_cloud_workspace_posture()?;
        let transport = Arc::new(HttpsEc2Transport::new(cfg.aws_region.clone())?);
        Ok(Self {
            db,
            cipher,
            fleet_tag: fleet_tag(&cfg, staging_origin().as_deref(), env_any(&["BP_PUBLIC_ORIGIN"]).as_deref())?,
            cfg,
            transport,
            enforce_zero_iam: true,
            disk_backups: crate::hub_snapshots::enabled_from_env(),
        })
    }

    pub fn with_transport(
        db: Db,
        cipher: EnvelopeCipher,
        cfg: Ec2Config,
        transport: Arc<dyn Ec2Transport>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        Ok(Self {
            db,
            cipher,
            cfg,
            transport,
            fleet_tag: TAG_MANAGED,
            enforce_zero_iam: false,
            disk_backups: crate::hub_snapshots::enabled_from_env(),
        })
    }

    /// Whether the disks of this server's hubs are backed up (`BP_VM_DISK_BACKUPS`):
    /// each new disk is tagged for the snapshot schedule, a lost hub is launched
    /// from its restore image, and never silently launched empty.
    pub fn with_disk_backups(mut self, on: bool) -> Self {
        self.disk_backups = on;
        self
    }

    /// Construct a hardened Tier 2 Cloud Workspace `Ec2VmProvisioner` with a custom
    /// transport (for tests), strictly enforcing `instance_profile = None`.
    pub fn with_transport_cloud_workspace(
        db: Db,
        cipher: EnvelopeCipher,
        cfg: Ec2Config,
        transport: Arc<dyn Ec2Transport>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        cfg.validate_cloud_workspace_posture()?;
        Ok(Self {
            db,
            cipher,
            cfg,
            transport,
            fleet_tag: TAG_MANAGED,
            enforce_zero_iam: true,
            disk_backups: crate::hub_snapshots::enabled_from_env(),
        })
    }

    async fn describe_vm_instances(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<Vec<Ec2InstanceInfo>> {
        let mut all = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut params = vec![
                ("Action".into(), "DescribeInstances".into()),
                ("Filter.1.Name".into(), format!("tag:{}", self.fleet_tag)),
                ("Filter.1.Value.1".into(), "true".into()),
                ("Filter.2.Name".into(), format!("tag:{TAG_TENANT}")),
                ("Filter.2.Value.1".into(), tenant_id.to_string()),
                ("Filter.3.Name".into(), format!("tag:{TAG_VM}")),
                ("Filter.3.Value.1".into(), vm_id.to_string()),
                ("Filter.4.Name".into(), "instance-state-name".into()),
                ("Filter.4.Value.1".into(), "pending".into()),
                ("Filter.4.Value.2".into(), "running".into()),
                ("Filter.4.Value.3".into(), "stopping".into()),
                ("Filter.4.Value.4".into(), "stopped".into()),
            ];
            if let Some(tok) = &next_token {
                params.push(("NextToken".into(), tok.clone()));
            }
            let xml = self.transport.call(params).await?;
            let (page, nt) = parse_describe_instances(&xml)?;
            all.extend(page);
            next_token = nt;
            if next_token.is_none() {
                break;
            }
        }
        Ok(all)
    }

    async fn describe_instance_by_id(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        instance_id: &str,
    ) -> Result<Option<Ec2InstanceInfo>> {
        let params = vec![
            ("Action".into(), "DescribeInstances".into()),
            ("InstanceId.1".into(), instance_id.to_string()),
            ("Filter.1.Name".into(), format!("tag:{}", self.fleet_tag)),
            ("Filter.1.Value.1".into(), "true".into()),
        ];
        let xml = match self.transport.call(params).await {
            Ok(xml) => xml,
            Err(Error::Upstream(e)) if e.to_string().contains("InvalidInstanceID.NotFound") => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let (items, _) = parse_describe_instances(&xml)?;
        let matched = items.into_iter().find(|inst| {
            inst.instance_id == instance_id
                && !inst.tenant_id.is_some_and(|t| t != tenant_id)
                && !inst.vm_id.is_some_and(|v| v != vm_id)
        });
        Ok(matched)
    }

    async fn fetch_attempt_row(
        &self,
        tx: &mut sqlx::PgConnection,
        tenant_id: TenantId,
        vm_id: Uuid,
        for_update: bool,
    ) -> Result<Option<PersistedAttempt>> {
        let lock_clause = if for_update { " FOR UPDATE OF a" } else { "" };
        let sql = format!(
            "SELECT a.client_token, a.enrollment_token_enc, a.token_expires_at, a.instance_id, t.used_at \
               FROM boat_vm_launch_attempts a \
               LEFT JOIN boat_enrollment_tokens t \
                 ON t.token_hash = a.token_hash \
                AND t.tenant_id = a.tenant_id \
                AND t.vm_id = a.vm_id \
              WHERE a.tenant_id = $1 AND a.vm_id = $2{lock_clause}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id.0)
            .bind(vm_id)
            .fetch_optional(tx)
            .await?;
        Ok(row.map(|r| PersistedAttempt {
            client_token: r.get("client_token"),
            enrollment_token_enc: r.get("enrollment_token_enc"),
            token_expires_at: r.get("token_expires_at"),
            used_at: r.get("used_at"),
            instance_id: r.get("instance_id"),
        }))
    }

    async fn load_persisted_attempt(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<Option<PersistedAttempt>> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let row = self
            .fetch_attempt_row(&mut tx, tenant_id, vm_id, false)
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    fn validate_reusable_attempt(attempt: &PersistedAttempt, min_valid: OffsetDateTime) -> Result<()> {
        if attempt.instance_id.is_some() {
            return Err(Error::conflict(
                "managed VM launch already produced an instance; reconciling status",
            ));
        }
        if attempt.used_at.is_some() {
            return Err(Error::conflict(
                "previous VM launch already enrolled; awaiting reconciliation",
            ));
        }
        if attempt.token_expires_at <= min_valid {
            return Err(Error::conflict(
                "the last start of this VM was never confirmed; stop it, then wake it again",
            ));
        }
        Ok(())
    }

    async fn get_or_prepare_launch(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
    ) -> Result<(Uuid, Secret<String>)> {
        let min_valid = OffsetDateTime::now_utc() + time::Duration::seconds(60);

        // 1. Check persisted launch attempt without holding any transaction during unwrap.
        if let Some(attempt) = self.load_persisted_attempt(tenant_id, vm_id).await? {
            Self::validate_reusable_attempt(&attempt, min_valid)?;
            let aad = launch_attempt_aad(vm_id, attempt.client_token);
            let token = self
                .cipher
                .open_str(tenant_id, &aad, &attempt.enrollment_token_enc)
                .await?;
            return Ok((attempt.client_token, Secret::new(token)));
        }

        // 2. Seal candidate outside DB transaction so PgDekStore never contends for a pool conn.
        let client_token = Uuid::new_v4();
        let token = format!("bpe_enroll_{}_{}", tenant_id.0.simple(), random_token(32));
        let token_hash = sha256(token.as_bytes());
        let token_expires_at =
            OffsetDateTime::now_utc() + time::Duration::seconds(ENROLL_TOKEN_TTL_SECS);
        let aad = launch_attempt_aad(vm_id, client_token);
        let enc = self.cipher.seal_str(tenant_id, &aad, &token).await?;

        // 3. Persist atomically only when no unconfirmed launch attempt exists.
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let vm_state: Option<String> =
            sqlx::query_scalar("SELECT state FROM boat_vms WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id.0)
                .bind(vm_id)
                .fetch_optional(&mut *tx)
                .await?;
        if vm_state.is_none() || vm_state.as_deref() == Some("terminated") {
            return Err(Error::NotFound);
        }

        if let Some(winner) = self
            .fetch_attempt_row(&mut tx, tenant_id, vm_id, true)
            .await?
        {
            tx.commit().await?;
            Self::validate_reusable_attempt(&winner, min_valid)?;
            let winner_aad = launch_attempt_aad(vm_id, winner.client_token);
            let winner_tok = self
                .cipher
                .open_str(tenant_id, &winner_aad, &winner.enrollment_token_enc)
                .await?;
            return Ok((winner.client_token, Secret::new(winner_tok)));
        }

        sqlx::query(
            "INSERT INTO boat_enrollment_tokens (token_hash, tenant_id, vm_id, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(token_hash.as_slice())
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(token_expires_at)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO boat_vm_launch_attempts \
             (tenant_id, vm_id, client_token, enrollment_token_enc, token_hash, token_expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(client_token)
        .bind(&enc)
        .bind(token_hash.as_slice())
        .bind(token_expires_at)
        .execute(&mut *tx)
        .await?;

        audit::append_system(
            &mut tx,
            tenant_id,
            "ec2-provisioner",
            "boat_vm.enrollment_token_minted",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "via": "ec2_run_instances" }),
        )
        .await?;
        tx.commit().await?;
        Ok((client_token, Secret::new(token)))
    }

    async fn record_launch_instance_id(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        instance_id: &str,
    ) -> Result<()> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        sqlx::query(
            "UPDATE boat_vm_launch_attempts \
                SET instance_id = $3 \
              WHERE tenant_id = $1 AND vm_id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(instance_id)
        .execute(&mut *tx)
        .await?;
        Self::note_disk(&mut tx, tenant_id, vm_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The hub has a machine, and so a disk. A restore that led to it is done: a
    /// later launch must not go back to that image. Never touches `boat_vms`,
    /// whose row the caller of `start_vm` holds locked in another transaction.
    async fn note_disk(tx: &mut sqlx::PgConnection, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        sqlx::query(
            "INSERT INTO boat_vm_disks (tenant_id, vm_id, launched_at) VALUES ($1, $2, now()) \
             ON CONFLICT (tenant_id, vm_id) DO UPDATE SET launched_at = now(), restore_image_id = NULL \
              WHERE boat_vm_disks.launched_at IS NULL OR boat_vm_disks.restore_image_id IS NOT NULL",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(tx)
        .await?;
        Ok(())
    }

    async fn clear_pending_launch(&self, tenant_id: TenantId, vm_id: Uuid) {
        let res: Result<()> = async {
            let mut tx = self.db.tenant_tx(tenant_id).await?;
            sqlx::query("DELETE FROM boat_vm_launch_attempts WHERE tenant_id = $1 AND vm_id = $2")
                .bind(tenant_id.0)
                .bind(vm_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = res {
            tracing::warn!(%tenant_id, %vm_id, error = %e, "failed to clear pending launch attempt");
        }
    }

    async fn collect_teardown_instance_ids(
        &self,
        tenant_id: TenantId,
        vm_id: Uuid,
        include_stopped: bool,
    ) -> Result<Vec<String>> {
        let matches_target = |state: &str| {
            if include_stopped {
                !matches!(state, "terminated" | "shutting-down")
            } else {
                matches!(state, "pending" | "running")
            }
        };
        let existing = self.describe_vm_instances(tenant_id, vm_id).await?;
        let mut ids: Vec<String> = existing
            .iter()
            .filter(|i| matches_target(&i.state))
            .map(|i| i.instance_id.clone())
            .collect();

        if let Some(attempt) = self.load_persisted_attempt(tenant_id, vm_id).await? {
            match attempt.instance_id.as_deref() {
                None => {
                    // A launch whose reply never came may still have made an instance the
                    // tag filter does not show yet. Once its enrollment token has expired
                    // (minutes later, and no launch is sent that close to expiry) an empty
                    // answer is the outcome: nothing was launched, so there is nothing to
                    // tear down and the caller clears the attempt. Without this a launch
                    // EC2 refused outright left the VM impossible to wake, stop or delete.
                    if existing.is_empty() && attempt.token_expires_at > OffsetDateTime::now_utc() {
                        return Err(Error::conflict(
                            "managed VM launch outcome is still unconfirmed; retry after reconciliation",
                        ));
                    }
                }
                Some(inst_id) if !existing.iter().any(|i| i.instance_id == inst_id) => {
                    match self.describe_instance_by_id(tenant_id, vm_id, inst_id).await? {
                        None => {
                            return Err(Error::conflict(
                                "managed VM instance is still reconciling; retry shortly",
                            ));
                        }
                        Some(info) => {
                            if matches_target(&info.state) && !ids.contains(&info.instance_id) {
                                ids.push(info.instance_id);
                            }
                        }
                    }
                }
                Some(_) => {}
            }
        }
        Ok(ids)
    }

    /// A single-use enrollment token for an instance that is about to be
    /// started again. Its device certificate lives at most 24 hours, so after
    /// a longer stop the VM has nothing left to renew with; the image trades
    /// this token for a new certificate at boot when it needs one.
    async fn mint_resume_token(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<Secret<String>> {
        let token = format!("bpe_enroll_{}_{}", tenant_id.0.simple(), random_token(32));
        let token_hash = sha256(token.as_bytes());
        let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(ENROLL_TOKEN_TTL_SECS);
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        // Tokens of earlier resumes that were never used are of no use to anyone now.
        sqlx::query(
            "DELETE FROM boat_enrollment_tokens t \
              WHERE t.tenant_id = $1 AND t.vm_id = $2 AND t.used_at IS NULL \
                AND NOT EXISTS (SELECT 1 FROM boat_vm_launch_attempts a \
                                 WHERE a.tenant_id = t.tenant_id AND a.token_hash = t.token_hash)",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO boat_enrollment_tokens (token_hash, tenant_id, vm_id, expires_at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(token_hash.as_slice())
        .bind(tenant_id.0)
        .bind(vm_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        audit::append_system(
            &mut tx,
            tenant_id,
            "ec2-provisioner",
            "boat_vm.enrollment_token_minted",
            &format!("vm:{vm_id}"),
            serde_json::json!({ "via": "ec2_start_instances" }),
        )
        .await?;
        tx.commit().await?;
        Ok(Secret::new(token))
    }

    /// Start a stopped instance (its disk, and so the hub's home, is kept),
    /// first replacing its user data with one that carries a fresh enrollment
    /// token. An instance's user data can only be changed while it is stopped.
    async fn resume_stopped_instance(&self, tenant_id: TenantId, vm_id: Uuid, instance_id: &str) -> Result<()> {
        let token = self.mint_resume_token(tenant_id, vm_id).await?;
        let name = self.vm_name(tenant_id, vm_id).await?;
        let user_data = render_vm_cloud_init_named(&self.cfg, tenant_id, vm_id, token.expose(), &name)?;
        drop(token);
        let params = vec![
            ("Action".into(), "ModifyInstanceAttribute".into()),
            ("InstanceId".into(), instance_id.to_string()),
            ("UserData.Value".into(), B64.encode(user_data.as_bytes())),
        ];
        drop(user_data);
        let _ = self.transport.call(params).await?;
        let params = vec![
            ("Action".into(), "StartInstances".into()),
            ("InstanceId.1".into(), instance_id.to_string()),
        ];
        let _ = self.transport.call(params).await?;
        tracing::info!(%tenant_id, %vm_id, %instance_id, "started stopped EC2 remote hub VM");
        Ok(())
    }

    /// The name its person gave this Cloud Hub ("" when the row is gone).
    async fn vm_name(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<String> {
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM boat_vms WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id.0)
                .bind(vm_id)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(name.unwrap_or_default())
    }

    /// What a failed RunInstances means for the VM. When EC2 itself named the
    /// refusal, nothing was launched: the attempt is dropped, so the next Wake
    /// starts clean, and the two refusals a person can act on are said in
    /// plain words instead of "upstream unavailable". A reply that never came,
    /// or a fault on EC2's side, may still have launched: the attempt stays.
    async fn launch_refused(&self, tenant_id: TenantId, vm_id: Uuid, e: Error) -> Error {
        let Some(code) = ec2_error_code(&e) else {
            return e;
        };
        // Only a refusal says nothing was launched. A fault on EC2's side (whatever it is
        // called: its named ones, anything it files under `Server.`, anything "internal")
        // or a throttled request may have launched one, so the attempt stays (fail closed).
        if matches!(code.as_str(), "InternalError" | "InternalFailure" | "ServiceUnavailable" | "Unavailable" | "RequestLimitExceeded")
            || code.starts_with("Server.")
            || code.contains("Internal")
            || code.contains("Unavailable")
        {
            return e;
        }
        self.clear_pending_launch(tenant_id, vm_id).await;
        tracing::warn!(%tenant_id, %vm_id, %code, "EC2 refused to launch a remote hub VM");
        match code.as_str() {
            "InsufficientInstanceCapacity" | "InsufficientCapacity" | "InsufficientHostCapacity" => Error::conflict(
                "the cloud has no machine of this size free right now; wake it again in a few minutes",
            ),
            "VcpuLimitExceeded" | "InstanceLimitExceeded" => Error::conflict(
                "this server's cloud account has reached its limit of running machines; stop another Cloud Hub or ask an administrator to raise the limit",
            ),
            _ => e,
        }
    }

    /// The image to launch a hub from: the standard one, or the operator's restore
    /// image. A hub that already had a machine is never given an empty disk: its
    /// person would find their home gone and the hub "running".
    /// With it, the assignment number the new disk is launched under.
    async fn launch_image(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<LaunchImage> {
        let standard = |assignment| LaunchImage { id: self.cfg.ami_id.clone(), assignment, restored: false };
        if !self.disk_backups {
            return Ok(standard(0));
        }
        let mut tx = self.db.tenant_tx(tenant_id).await?;
        // Hubs from before boat_vm_disks: a certificate is issued only to a machine
        // that booted and enrolled.
        let row: Option<(Option<String>, i64, bool)> = sqlx::query_as(
            "SELECT d.restore_image_id, v.assignment_gen, \
                    d.launched_at IS NOT NULL OR EXISTS (SELECT 1 FROM boat_device_certs c WHERE c.tenant_id = v.tenant_id AND c.vm_id = v.id) \
               FROM boat_vms v LEFT JOIN boat_vm_disks d ON d.tenant_id = v.tenant_id AND d.vm_id = v.id \
              WHERE v.tenant_id = $1 AND v.id = $2",
        )
        .bind(tenant_id.0)
        .bind(vm_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let (restore, assignment, had_machine) = row.ok_or(Error::NotFound)?;
        match restore {
            Some(image) => {
                check_aws_id("restore_image_id", &image, "ami-").map_err(|e| Error::invalid(e.to_string()))?;
                self.check_restore_image(tenant_id, vm_id, assignment, &image).await?;
                tracing::warn!(%tenant_id, %vm_id, %image, "launching a Cloud Hub from its restore image");
                Ok(LaunchImage { id: image, assignment, restored: true })
            }
            None if had_machine => Err(Error::conflict(
                "the machine of this Cloud Hub is gone; it has to be restored from its backup before it can start",
            )),
            None => Ok(standard(assignment)),
        }
    }

    /// A restore image holds one person's home. It may become the disk of that
    /// hub, for the same person, and of no other, whatever the row says.
    async fn check_restore_image(&self, tenant_id: TenantId, vm_id: Uuid, assignment: i64, image: &str) -> Result<()> {
        let xml = self
            .transport
            .call(vec![
                ("Action".into(), "DescribeImages".into()),
                ("Owner.1".into(), "self".into()),
                ("ImageId.1".into(), image.to_string()),
            ])
            .await?;
        let images = crate::hub_snapshots::parse_tagged_items(&xml, "imagesSet", "imageId")?;
        let ours = images.iter().any(|i| {
            i.id == image
                && i.tags.get(TAG_TENANT).is_some_and(|t| *t == tenant_id.to_string())
                && i.tags.get(TAG_VM).is_some_and(|v| *v == vm_id.to_string())
                && i.tags.get(TAG_ASSIGNMENT).is_some_and(|g| *g == assignment.to_string())
        });
        if !ours {
            tracing::error!(%tenant_id, %vm_id, %image, "restore image is not tagged for this hub; refusing to launch it");
            return Err(Error::conflict("the restore image does not belong to this Cloud Hub and the person it is assigned to"));
        }
        Ok(())
    }

    async fn launch_instance(&self, tenant_id: TenantId, vm_id: Uuid, relay_binary: &str) -> Result<()> {
        let image = self.launch_image(tenant_id, vm_id).await?;
        let (client_token, token) = self.get_or_prepare_launch(tenant_id, vm_id).await?;
        let name = self.vm_name(tenant_id, vm_id).await?;
        let user_data = render_cloud_init(&self.cfg, tenant_id, vm_id, token.expose(), &name, image.restored)?;
        drop(token);
        let user_data = if self.fleet_tag == STAGING_TAG {
            let relay = tokio::fs::read(relay_binary).await.map_err(Error::internal)?;
            staging_bootstrap(&user_data, &hex::encode(Sha256::digest(relay)))
        } else {
            user_data
        };
        let user_data_b64 = B64.encode(user_data.as_bytes());
        drop(user_data);

        let mut params = vec![
            ("Action".into(), "RunInstances".into()),
            ("ImageId".into(), image.id),
            ("InstanceType".into(), self.cfg.instance_type.clone()),
            ("MinCount".into(), "1".into()),
            ("MaxCount".into(), "1".into()),
            ("ClientToken".into(), client_token.to_string()),
            ("NetworkInterface.1.DeviceIndex".into(), "0".into()),
            ("NetworkInterface.1.SubnetId".into(), self.cfg.subnet_id.clone()),
            (
                "NetworkInterface.1.SecurityGroupId.1".into(),
                self.cfg.security_group_id.clone(),
            ),
            (
                "NetworkInterface.1.AssociatePublicIpAddress".into(),
                self.cfg.assign_public_ip.to_string(),
            ),
            ("MetadataOptions.HttpTokens".into(), "required".into()),
            ("MetadataOptions.HttpPutResponseHopLimit".into(), "1".into()),
            ("BlockDeviceMapping.1.DeviceName".into(), "/dev/sda1".into()),
            ("BlockDeviceMapping.1.Ebs.VolumeSize".into(), self.cfg.volume_gb.to_string()),
            ("BlockDeviceMapping.1.Ebs.VolumeType".into(), "gp3".into()),
            ("BlockDeviceMapping.1.Ebs.Encrypted".into(), "true".into()),
            ("BlockDeviceMapping.1.Ebs.DeleteOnTermination".into(), "true".into()),
            ("UserData".into(), user_data_b64),
            ("TagSpecification.1.ResourceType".into(), "instance".into()),
            ("TagSpecification.1.Tag.1.Key".into(), "Name".into()),
            ("TagSpecification.1.Tag.1.Value".into(), format!("backplane-vm-{vm_id}")),
            ("TagSpecification.1.Tag.2.Key".into(), self.fleet_tag.into()),
            ("TagSpecification.1.Tag.2.Value".into(), "true".into()),
            ("TagSpecification.1.Tag.3.Key".into(), TAG_TENANT.into()),
            ("TagSpecification.1.Tag.3.Value".into(), tenant_id.to_string()),
            ("TagSpecification.1.Tag.4.Key".into(), TAG_VM.into()),
            ("TagSpecification.1.Tag.4.Value".into(), vm_id.to_string()),
        ];

        if self.fleet_tag == STAGING_TAG {
            staging_tags(&mut params);
        } else if self.disk_backups {
            // Copied by the schedule onto each snapshot: whose home it is.
            params.push(("TagSpecification.2.ResourceType".into(), "volume".into()));
            let tags = [
                (TAG_MANAGED, "true".to_string()),
                (TAG_TENANT, tenant_id.to_string()),
                (TAG_VM, vm_id.to_string()),
                (TAG_BACKUP, "hub".to_string()),
                (TAG_ASSIGNMENT, image.assignment.to_string()),
            ];
            for (i, (k, v)) in tags.into_iter().enumerate() {
                params.push((format!("TagSpecification.2.Tag.{}.Key", i + 1), k.into()));
                params.push((format!("TagSpecification.2.Tag.{}.Value", i + 1), v));
            }
        }

        if let Some(profile) = &self.cfg.instance_profile {
            if self.enforce_zero_iam {
                return Err(Error::invalid(
                    "Cloud Workspace EC2 instances must not attach an IAM instance_profile",
                ));
            }
            if profile.starts_with("arn:") {
                params.push(("IamInstanceProfile.Arn".into(), profile.clone()));
            } else {
                params.push(("IamInstanceProfile.Name".into(), profile.clone()));
            }
        }

        let xml = match self.transport.call(params).await {
            Ok(xml) => xml,
            Err(e) => return Err(self.launch_refused(tenant_id, vm_id, e).await),
        };
        let instance_id = parse_run_instances_id(&xml)?;
        // Keep the attempt row (now carrying instance_id) until tag-filtered
        // DescribeInstances converges after wake_vm commits running.
        self.record_launch_instance_id(tenant_id, vm_id, &instance_id).await?;
        tracing::info!(%tenant_id, %vm_id, %instance_id, region = %self.cfg.aws_region, "launched dedicated EC2 remote hub VM");
        Ok(())
    }
}

#[async_trait]
impl VmProvisioner for Ec2VmProvisioner {
    async fn describe_vm(&self, tenant: TenantId, vm: Uuid) -> Result<Option<crate::lifecycle::VmSeen>> {
        let machines = self.describe_vm_instances(tenant, vm).await?;
        let [machine] = machines.as_slice() else {
            return Ok(None);
        };
        if machine.tenant_id != Some(tenant) || machine.vm_id != Some(vm) {
            return Ok(None);
        }
        Ok(Some(crate::lifecycle::VmSeen {
            instance_id: machine.instance_id.clone(),
            state: machine.state.clone(),
        }))
    }

    async fn resume_vm(&self, tenant: TenantId, vm: Uuid, instance: &str) -> Result<()> {
        // The reservation committed between observations. Never replace a lost
        // disk or resume another instance if the provider inventory changed.
        match self.describe_vm(tenant, vm).await? {
            Some(m) if m.state == "stopped" && m.instance_id == instance => {
                self.resume_stopped_instance(tenant, vm, instance).await
            }
            _ => Err(Error::conflict("expected one matching stopped cloud VM")),
        }
    }

    async fn start_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let existing = self.describe_vm_instances(tenant_id, vm_id).await?;
        if !existing.is_empty() {
            // Also after a launch whose reply was lost: the disk is there.
            let mut tx = self.db.tenant_tx(tenant_id).await?;
            Self::note_disk(&mut tx, tenant_id, vm_id).await?;
            tx.commit().await?;
            self.clear_pending_launch(tenant_id, vm_id).await;
            if existing
                .iter()
                .any(|i| matches!(i.state.as_str(), "pending" | "running"))
            {
                return Ok(());
            }
            if existing.iter().any(|i| i.state == "stopping") {
                return Err(Error::conflict("managed VM is stopping; retry shortly"));
            }
            if let Some(stopped) = existing.iter().find(|i| i.state == "stopped") {
                self.resume_stopped_instance(tenant_id, vm_id, &stopped.instance_id).await?;
                return Ok(());
            }
        }

        if let Some(attempt) = self.load_persisted_attempt(tenant_id, vm_id).await? {
            if let Some(inst_id) = attempt.instance_id.as_deref() {
                match self.describe_instance_by_id(tenant_id, vm_id, inst_id).await? {
                    Some(info) if matches!(info.state.as_str(), "pending" | "running") => {
                        // Do not clear the attempt yet so a second rollback before durable
                        // wake_vm commit can still reconcile this instance ID.
                        return Ok(());
                    }
                    Some(info) if info.state == "stopped" => {
                        self.resume_stopped_instance(tenant_id, vm_id, &info.instance_id).await?;
                        return Ok(());
                    }
                    Some(info) if info.state == "stopping" => {
                        return Err(Error::conflict("managed VM is stopping; retry shortly"));
                    }
                    Some(info) if matches!(info.state.as_str(), "terminated" | "shutting-down") => {
                        self.clear_pending_launch(tenant_id, vm_id).await;
                    }
                    Some(_) | None => {
                        return Err(Error::conflict(
                            "managed VM launch is still reconciling; retry shortly",
                        ));
                    }
                }
            } else {
                let min_valid = OffsetDateTime::now_utc() + time::Duration::seconds(60);
                Self::validate_reusable_attempt(&attempt, min_valid)?;
            }
        }

        self.launch_instance(tenant_id, vm_id, "/usr/local/bin/bp-ent-relay").await
    }

    async fn stop_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let ids = self.collect_teardown_instance_ids(tenant_id, vm_id, false).await?;
        if !ids.is_empty() {
            let mut params = vec![("Action".into(), "StopInstances".into())];
            for (idx, id) in ids.iter().enumerate() {
                params.push((format!("InstanceId.{}", idx + 1), id.clone()));
            }
            if let Err(e) = self.transport.call(params).await {
                // EC2 stops no instance that has not reached `running` yet: a Stop pressed
                // in the first seconds after a Wake. That is the person being early, not
                // a fault here or at EC2, so it is said as such and not as a 502.
                if ec2_error_code(&e).as_deref() == Some("IncorrectInstanceState") {
                    return Err(Error::conflict(
                        "managed VM is still starting; stop it again in a moment",
                    ));
                }
                return Err(e);
            }
            tracing::info!(%tenant_id, %vm_id, count = ids.len(), "stopped EC2 remote hub VM(s)");
        }
        self.clear_pending_launch(tenant_id, vm_id).await;
        Ok(())
    }

    async fn terminate_vm(&self, tenant_id: TenantId, vm_id: Uuid) -> Result<()> {
        let ids = self.collect_teardown_instance_ids(tenant_id, vm_id, true).await?;
        if !ids.is_empty() {
            let mut params = vec![("Action".into(), "TerminateInstances".into())];
            for (idx, id) in ids.iter().enumerate() {
                params.push((format!("InstanceId.{}", idx + 1), id.clone()));
            }
            match self.transport.call(params).await {
                Ok(_) => {
                    tracing::info!(%tenant_id, %vm_id, count = ids.len(), "terminated EC2 remote hub VM(s)");
                }
                Err(e)
                    if matches!(
                        ec2_error_code(&e).as_deref(),
                        Some("InvalidInstanceID.NotFound")
                    ) =>
                {
                    tracing::info!(%tenant_id, %vm_id, "EC2 instance(s) already absent during terminate; treating as idempotent");
                }
                Err(e) => return Err(e),
            }
        }
        self.clear_pending_launch(tenant_id, vm_id).await;
        Ok(())
    }

    fn launches_machines(&self) -> bool {
        true
    }

    fn region(&self) -> Option<String> {
        Some(self.cfg.aws_region.clone())
    }

    fn kicad_version(&self) -> Option<String> {
        Some(self.cfg.kicad_version.clone())
    }

    async fn list_running_all(&self) -> Result<Option<Vec<(TenantId, Uuid)>>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut params = vec![
                ("Action".into(), "DescribeInstances".into()),
                ("Filter.1.Name".into(), format!("tag:{}", self.fleet_tag)),
                ("Filter.1.Value.1".into(), "true".into()),
                ("Filter.2.Name".into(), "instance-state-name".into()),
                ("Filter.2.Value.1".into(), "pending".into()),
                ("Filter.2.Value.2".into(), "running".into()),
            ];
            if let Some(tok) = &next_token {
                params.push(("NextToken".into(), tok.clone()));
            }
            let xml = self.transport.call(params).await?;
            let (page, nt) = parse_describe_instances(&xml)?;
            for inst in page {
                if let (Some(t), Some(v)) = (inst.tenant_id, inst.vm_id) {
                    if seen.insert((t, v)) {
                        out.push((t, v));
                    }
                }
            }
            next_token = nt;
            if next_token.is_none() {
                break;
            }
        }
        Ok(Some(out))
    }
}

/// What backs cloud VMs (`BP_VM_PROVISIONER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloudVmBackend {
    Ec2,
    Manual,
    Mock,
    Unavailable,
}

impl CloudVmBackend {
    /// The mock reports machines that do not exist, so it is for a local
    /// development server only. Anywhere else, asking for it stops the server
    /// at startup, and setting nothing means cloud VMs are refused.
    fn select(mode: Option<&str>, local_dev: bool) -> anyhow::Result<Self> {
        match mode.filter(|m| !m.is_empty()).map(str::to_ascii_lowercase).as_deref() {
            Some("ec2") => Ok(Self::Ec2),
            Some("manual") => Ok(Self::Manual),
            Some("mock") if local_dev => Ok(Self::Mock),
            Some("mock") => anyhow::bail!(
                "BP_VM_PROVISIONER=mock launches nothing and is only for local development \
                 (BP_INSECURE_COOKIES=1 and an http BP_PUBLIC_ORIGIN); use ec2, or manual when people enroll their own machines"
            ),
            None if local_dev => Ok(Self::Mock),
            None => Ok(Self::Unavailable),
            Some(other) => anyhow::bail!("unknown BP_VM_PROVISIONER {other:?} (expected ec2, manual or mock)"),
        }
    }
}

/// What backs Bot Homes (`BP_BOT_HOME_PROVISIONER`). Never the mock and never
/// a guess from other settings: unset means Bot Homes are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BotHomeBackend {
    /// A dedicated EC2 machine per Bot Home, launched like a cloud VM.
    Ec2,
    Firecracker,
    Unavailable,
}

impl BotHomeBackend {
    fn select(mode: Option<&str>, cloud_launches: bool) -> anyhow::Result<Self> {
        match mode.filter(|m| !m.is_empty()).map(str::to_ascii_lowercase).as_deref() {
            None => Ok(Self::Unavailable),
            Some("ec2") if cloud_launches => Ok(Self::Ec2),
            Some("ec2") => anyhow::bail!("BP_BOT_HOME_PROVISIONER=ec2 needs BP_VM_PROVISIONER=ec2"),
            Some("firecracker") => Ok(Self::Firecracker),
            Some(other) => anyhow::bail!("unknown BP_BOT_HOME_PROVISIONER {other:?} (expected ec2 or firecracker)"),
        }
    }
}

/// A local development server allows cookies over http and is itself served
/// over http. The cookie flag alone is not enough: the Compose file turns it
/// on by default, so a real https server may carry it too.
fn is_local_dev(insecure_cookies: bool, public_origin: Option<&str>) -> bool {
    insecure_cookies && public_origin.is_some_and(|o| o.to_ascii_lowercase().starts_with("http://"))
}

fn cloud_backend_from_env() -> anyhow::Result<CloudVmBackend> {
    CloudVmBackend::select(
        env_any(&["BP_VM_PROVISIONER", "BP_BOAT_PROVISIONER"]).as_deref(),
        is_local_dev(
            bp_ent_core::config::env_flag("BP_INSECURE_COOKIES"),
            env_any(&["BP_PUBLIC_ORIGIN"]).as_deref(),
        ),
    )
}

/// The [`VmProvisioner`] for cloud VMs, from `BP_VM_PROVISIONER`: `ec2`,
/// `manual` (people enroll their own machines) or, in local development only,
/// `mock`. Unset outside local development, cloud VMs are refused.
pub fn provisioner_from_env(db: Db, cipher: EnvelopeCipher) -> anyhow::Result<Arc<dyn VmProvisioner>> {
    // The snapshot scheduler and retirement sweep operate on the production fleet.
    if staging_origin().is_some() {
        anyhow::ensure!(
            !crate::hub_snapshots::enabled_from_env(),
            "staging does not support BP_VM_DISK_BACKUPS"
        );
    }
    Ok(match cloud_backend_from_env()? {
        CloudVmBackend::Ec2 => Arc::new(Ec2VmProvisioner::new(db, cipher, Ec2Config::from_env()?)?),
        CloudVmBackend::Manual => Arc::new(ManualProvisioner),
        CloudVmBackend::Mock => Arc::new(LocalMockProvisioner::default()),
        CloudVmBackend::Unavailable => {
            tracing::warn!("BP_VM_PROVISIONER is not set: creating and waking cloud VMs is refused");
            Arc::new(UnavailableProvisioner::cloud_workspace())
        }
    })
}

/// Build the two-tier [`crate::lifecycle::TierRouterProvisioner`]:
/// - `bot_home` → `BP_BOT_HOME_PROVISIONER`: `ec2` (a dedicated machine each) or
///   `firecracker` ([`crate::lifecycle::FirecrackerHostProvisioner`] over the
///   operator-only `BP_SCHEDULER_DATABASE_URL` pool). Unset, they are refused.
/// - `cloud_workspace` → [`provisioner_from_env`].
/// - `desktop` → rejected (user-managed local machine).
pub async fn tier_provisioner_from_env(
    db: Db,
    cipher: EnvelopeCipher,
) -> anyhow::Result<Arc<dyn VmProvisioner>> {
    let cloud_workspace = provisioner_from_env(db.clone(), cipher)?;
    tier_provisioner_over(db, cloud_workspace).await
}

/// [`tier_provisioner_from_env`] over a given backend for cloud VMs: Bot Homes
/// still come from `BP_BOT_HOME_PROVISIONER` alone, never from that backend
/// unless the setting says so.
pub async fn tier_provisioner_over(
    db: Db,
    cloud_workspace: Arc<dyn VmProvisioner>,
) -> anyhow::Result<Arc<dyn VmProvisioner>> {
    let bot_home_backend = BotHomeBackend::select(
        env_any(&["BP_BOT_HOME_PROVISIONER"]).as_deref(),
        cloud_workspace.launches_machines(),
    )?;
    let bot_home: Arc<dyn VmProvisioner> = match bot_home_backend {
        BotHomeBackend::Unavailable => Arc::new(UnavailableProvisioner::bot_home()),
        BotHomeBackend::Ec2 => cloud_workspace.clone(),
        BotHomeBackend::Firecracker => {
            let sched_url = env_any(&["BP_SCHEDULER_DATABASE_URL"]).ok_or_else(|| {
                anyhow::anyhow!("BP_BOT_HOME_PROVISIONER=firecracker needs BP_SCHEDULER_DATABASE_URL")
            })?;
            let sched_pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(10))
                .connect(&sched_url)
                .await?;
            let agent_port: u16 = env_any(&["BP_MICROVM_AGENT_PORT"])
                .and_then(|v| v.parse().ok())
                .unwrap_or(9443);
            let region = env_any(&["BP_VM_AWS_REGION", "AWS_REGION"])
                .unwrap_or_else(|| "us-east-2".to_string());
            let inv = Arc::new(
                crate::lifecycle::PgSchedulerHostInventory::new(sched_pool, agent_port).await?,
            );
            let agent = Arc::new(crate::lifecycle::HttpsMtlsHostAgent::build_default()?);
            let placement = Arc::new(crate::lifecycle::DbVmPlacementStore::new(db.clone()));
            Arc::new(crate::lifecycle::FirecrackerHostProvisioner::new(
                inv, agent, placement, region,
            ))
        }
    };

    let resolver = Arc::new(crate::lifecycle::DbVmTierResolver::new(db));
    Ok(Arc::new(crate::lifecycle::TierRouterProvisioner::new(
        resolver,
        bot_home,
        cloud_workspace,
    )))
}

/// HTTP method for guest-driven S3 workspace delta sync pre-signed URLs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3SyncMethod {
    GetObject,
    PutObject,
}

impl S3SyncMethod {
    fn as_http(self) -> &'static str {
        match self {
            Self::GetObject => "GET",
            Self::PutObject => "PUT",
        }
    }
}

/// Configuration for guest-driven S3 durable workspace delta sync.
/// Guests hold zero AWS IAM credentials; the control plane mints short-lived
/// (<= 15m) pre-signed URLs strictly scoped to `s3://{bucket}/{tenant_id}/{workspace_id}/`.
#[derive(Clone, Debug)]
pub struct S3WorkspaceSyncConfig {
    pub bucket: String,
    pub region: String,
    pub ttl_secs: u64,
}

/// Opt-in durable guest storage. Only the control plane has IAM credentials.
/// Never include the returned bearer URL in logs, audits or error bodies.
pub(crate) async fn workspace_snapshot_url(
    tenant: TenantId,
    vm: Uuid,
    rev: i64,
    method: S3SyncMethod,
) -> Result<Option<String>> {
    let Some(bucket) = env_any(&["BP_VM_WORKSPACE_S3_BUCKET"]) else {
        return Ok(None);
    };
    let region = env_any(&["BP_VM_WORKSPACE_S3_REGION", "BP_VM_AWS_REGION", "AWS_REGION"])
        .ok_or_else(|| Error::invalid("workspace storage region missing"))?;
    let transport = HttpsEc2Transport::new(&region).map_err(Error::upstream)?;
    let creds = transport.credentials().await?;
    let config = S3WorkspaceSyncConfig { bucket, region, ttl_secs: 120 };
    presign_workspace_s3_url(
        &config, &creds, tenant, vm, &format!("snapshots/{rev}.bpws"),
        method, OffsetDateTime::now_utc(),
    ).map(Some)
}

fn uri_encode_s3(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Mint a SigV4 pre-signed S3 URL strictly scoped to
/// `s3://{cfg.bucket}/{tenant_id}/{workspace_id}/{relative_key}`.
///
/// Rejects path traversal (`..`), leading slashes, empty keys, control chars,
/// and TTLs exceeding [`S3_PRESIGN_MAX_TTL_SECS`] (15 minutes).
pub fn presign_workspace_s3_url(
    cfg: &S3WorkspaceSyncConfig,
    creds: &AwsCredentials,
    tenant_id: TenantId,
    workspace_id: Uuid,
    relative_key: &str,
    method: S3SyncMethod,
    now: OffsetDateTime,
) -> Result<String> {
    if cfg.bucket.is_empty()
        || cfg.bucket.len() > 63
        || !cfg
            .bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(Error::invalid("invalid S3 workspace sync bucket"));
    }
    if cfg.region.is_empty()
        || cfg.region.len() > 32
        || !cfg
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::invalid("invalid S3 workspace sync region"));
    }
    if cfg.ttl_secs == 0 || cfg.ttl_secs > S3_PRESIGN_MAX_TTL_SECS {
        return Err(Error::invalid(
            "S3 pre-signed URL TTL must be between 1 and 900 seconds",
        ));
    }
    if relative_key.is_empty()
        || relative_key.starts_with('/')
        || relative_key.contains('\\')
        || relative_key.chars().any(|c| c.is_control() || c.is_whitespace())
        || relative_key.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(Error::invalid(
            "S3 workspace sync key must be a normalized relative path without traversal",
        ));
    }

    let object_key = format!("{tenant_id}/{workspace_id}/{relative_key}");
    let canonical_uri = format!("/{}", uri_encode_s3(&object_key, false));
    let host = format!("{}.s3.{}.amazonaws.com", cfg.bucket, cfg.region);
    let amz_date = format_amz_date(now);
    let date = &amz_date[..8];
    let scope = format!("{date}/{}/s3/aws4_request", cfg.region);
    let credential = format!("{}/{scope}", creds.access_key_id);

    let mut qparams: Vec<(&str, String)> = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".into()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", cfg.ttl_secs.to_string()),
        ("X-Amz-SignedHeaders", "host".into()),
    ];
    if let Some(tok) = creds.session_token.as_ref() {
        qparams.push(("X-Amz-Security-Token", tok.expose().clone()));
    }
    qparams.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query: String = qparams
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode_s3(k, true), uri_encode_s3(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD",
        method.as_http()
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key.expose()).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));

    Ok(format!(
        "https://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_guest_bootstrap_and_tags() {
        let init = staging_bootstrap(CLOUD_INIT_TMPL, &"a".repeat(64));
        assert!(init.len() < 15000);
        let install = init.find("  - /usr/local/sbin/staging-relay ").unwrap();
        assert!(init.find("boat-relay-agent, enroll").unwrap() < install);
        assert!(install < init.find("systemctl, enable").unwrap());
        assert_ne!(STAGING_TAG, TAG_MANAGED);
        let mut tags = Vec::new();
        staging_tags(&mut tags);
        for (index, number) in [(1, 5), (2, 1), (3, 1)] {
            let prefix = format!("TagSpecification.{index}.Tag.{number}");
            assert!(tags.contains(&(format!("{prefix}.Key"), "Env".into())));
            assert!(tags.contains(&(format!("{prefix}.Value"), "staging".into())));
        }
    }

    #[tokio::test]
    async fn staging_launch_tags_one_volume_and_no_production_resources() {
        struct CheckLaunch;
        #[async_trait]
        impl Ec2Transport for CheckLaunch {
            async fn call(&self, params: Vec<(String, String)>) -> Result<String> {
                assert!(params.iter().any(|(k, v)| k == "Action" && v == "RunInstances"));
                assert!(params.iter().any(|(_, v)| v == STAGING_TAG));
                assert!(!params.iter().any(|(_, v)| v == TAG_MANAGED || v == "backplane:backup"));
                let volumes: Vec<_> = params.iter()
                    .filter(|(k, v)| k.ends_with(".ResourceType") && v == "volume")
                    .map(|(k, _)| k.as_str())
                    .collect();
                assert_eq!(volumes, ["TagSpecification.2.ResourceType"]);
                let keys: HashSet<_> = params.iter().map(|(k, _)| k).collect();
                assert_eq!(keys.len(), params.len(), "duplicate EC2 query key");
                Ok("<RunInstancesResponse><instancesSet><item><instanceId>i-0abc123</instanceId></item></instancesSet></RunInstancesResponse>".into())
            }
        }
        let Some(db) = bp_ent_core::testkit::TestDb::new([crate::migrator()]).await else {
            return;
        };
        let tenant = db.tenant("staging").await;
        let vm = Uuid::new_v4();
        sqlx::query("INSERT INTO boat_vms (tenant_id,id,name,state) VALUES ($1,$2,'fixture','stopped')")
            .bind(tenant.0)
            .bind(vm)
            .execute(db.admin_pool())
            .await
            .unwrap();
        let origin = "https://staging.example.invalid";
        let cfg = Ec2Config::cloud_workspace(
            "us-east-2", "ami-0123456789abcdef0", VmArch::X86_64,
            "subnet-0123456789abcdef0", "sg-0123456789abcdef0",
            "wss://staging.example.invalid:8443/v1/relay/boat/connect", origin,
        ).unwrap();
        let ctx = db.app_ctx();
        let mut provisioner = Ec2VmProvisioner::with_transport_cloud_workspace(
            ctx.db.clone(), ctx.cipher.clone(), cfg, Arc::new(CheckLaunch),
        ).unwrap();
        provisioner.fleet_tag = fleet_tag(&provisioner.cfg, Some(origin), Some(origin)).unwrap();
        provisioner.launch_instance(tenant, vm, concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).await.unwrap();
        drop(provisioner);
        drop(ctx);
        db.cleanup().await;
    }

    #[test]
    fn the_mock_is_for_local_development_only() {
        use CloudVmBackend::*;
        let pick = |mode, local_dev| CloudVmBackend::select(mode, local_dev);
        assert!(pick(Some("mock"), false).is_err());
        assert!(pick(Some("MOCK"), false).is_err());
        assert_eq!(pick(None, false).unwrap(), Unavailable);
        assert_eq!(pick(Some("ec2"), false).unwrap(), Ec2);
        assert_eq!(pick(Some("manual"), false).unwrap(), Manual);
        assert_eq!(pick(None, true).unwrap(), Mock);
        assert!(pick(Some("ec3"), true).is_err());
        // Compose and Helm pass an unset setting as an empty string.
        assert_eq!(pick(Some(""), false).unwrap(), Unavailable);
    }

    #[test]
    fn an_https_server_never_counts_as_local_development() {
        assert!(is_local_dev(true, Some("http://localhost:8080")));
        assert!(!is_local_dev(false, Some("http://localhost:8080")));
        assert!(!is_local_dev(true, None));
        for origin in ["https://enterprise.example.com", "HTTPS://enterprise.example.com"] {
            let local = is_local_dev(true, Some(origin));
            assert!(!local, "{origin}");
            assert_eq!(CloudVmBackend::select(None, local).unwrap(), CloudVmBackend::Unavailable);
            assert!(CloudVmBackend::select(Some("mock"), local).is_err());
        }
    }

    /// A setting the deployment files do not pass on never reaches the server,
    /// however carefully it is set.
    #[test]
    fn compose_and_helm_pass_on_the_machine_settings() {
        let compose = include_str!("../../../infra/docker/docker-compose.yml");
        let helm = include_str!("../../../infra/helm/backplane-enterprise/templates/configmap.yaml");
        for name in [
            "BP_VM_PROVISIONER",
            "BP_BOT_HOME_PROVISIONER",
            "BP_VM_AWS_REGION",
            "BP_VM_AMI_ID",
            "BP_VM_SUBNET_ID",
            "BP_VM_SECURITY_GROUP_ID",
            "BP_VM_RELAY_MTLS_URL",
            "BP_VM_RELAY_API_URL",
            "BP_VM_RELAY_MTLS_API_URL",
            "BP_VM_ARCH",
            "BP_VM_INSTANCE_TYPE",
            "BP_VM_INSTANCE_PROFILE",
            "BP_VM_VOLUME_GB",
            "BP_VM_ASSIGN_PUBLIC_IP",
            "BP_VM_DISK_BACKUPS",
            "BP_VM_KICAD_VERSION",
            "BP_VM_WORKSPACE_S3_BUCKET",
            "BP_VM_WORKSPACE_S3_REGION",
        ] {
            assert!(compose.contains(&format!("\n      {name}: ${{{name}:-}}\n")), "docker-compose.yml lacks {name}");
            assert!(helm.contains(&format!("\n  {name}: {{{{ .Values.vm.")), "configmap.yaml lacks {name}");
        }
        assert!(compose.contains("\n      BP_VM_ALWAYS_ON_RESTART: ${BP_VM_ALWAYS_ON_RESTART:-0}\n"));
        assert!(helm.contains("\n  BP_VM_ALWAYS_ON_RESTART: {{ .Values.vm.alwaysOnRestart | quote }}\n"));
    }

    #[test]
    fn a_bot_home_needs_a_backend_named_for_it() {
        for cloud_launches in [true, false] {
            assert_eq!(BotHomeBackend::select(None, cloud_launches).unwrap(), BotHomeBackend::Unavailable);
            assert_eq!(BotHomeBackend::select(Some("ec2"), cloud_launches).is_ok(), cloud_launches);
            assert_eq!(BotHomeBackend::select(Some(""), cloud_launches).unwrap(), BotHomeBackend::Unavailable);
            assert!(BotHomeBackend::select(Some("mock"), cloud_launches).is_err());
        }
    }
    use crate::lifecycle::VmArch;

    #[test]
    fn cloud_workspace_defaults_enforce_zero_iam_and_fixed_rate_instance_types() {
        let x86 = Ec2Config::cloud_workspace(
            "us-east-2",
            "ami-0123456789abcdef0",
            VmArch::X86_64,
            "subnet-0123456789abcdef0",
            "sg-0123456789abcdef0",
            "wss://relay.example.com:8443/v1/relay/boat/connect",
            "https://enterprise.example.com",
        )
        .unwrap();
        assert_eq!(fleet_tag(&x86, None, None).unwrap(), TAG_MANAGED);
        let mut staged = x86.clone();
        let origin = "https://staging.example.invalid";
        staged.relay_api_url = origin.into();
        assert!(fleet_tag(&staged, None, Some(origin)).is_err());
        assert!(fleet_tag(&staged, Some(origin), Some(origin)).is_err());
        staged.relay_mtls_url = "wss://staging.example.invalid:8443/v1/relay/boat/connect".into();
        staged.relay_mtls_api_url = format!("{origin}:8443");
        assert!(fleet_tag(&staged, Some(origin), None).is_err());
        assert_eq!(fleet_tag(&staged, Some(origin), Some(origin)).unwrap(), STAGING_TAG);
        assert_eq!(x86.instance_type, "m8i.xlarge");
        assert_eq!(x86.volume_gb, 40);
        assert!(x86.instance_profile.is_none());
        assert!(x86.assign_public_ip);

        let arm = Ec2Config::cloud_workspace(
            "us-east-2",
            "ami-0123456789abcdef0",
            VmArch::Arm64,
            "subnet-0123456789abcdef0",
            "sg-0123456789abcdef0",
            "wss://relay.example.com:8443/v1/relay/boat/connect",
            "https://enterprise.example.com",
        )
        .unwrap();
        assert_eq!(arm.instance_type, "m8g.xlarge");
        assert!(arm.instance_profile.is_none());

        let mut bad = x86.clone();
        bad.instance_profile = Some("arn:aws:iam::123456789012:instance-profile/bad".into());
        assert!(bad.validate_cloud_workspace_posture().is_err());
    }

    #[test]
    fn presign_workspace_s3_url_enforces_tenant_prefix_and_rejects_traversal() {
        let cfg = S3WorkspaceSyncConfig {
            bucket: "bp-ws-prod".into(),
            region: "us-east-2".into(),
            ttl_secs: 900,
        };
        let creds = AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: Secret::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        };
        let tenant = TenantId::new();
        let ws = Uuid::new_v4();
        let now = OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap();

        let url = presign_workspace_s3_url(
            &cfg,
            &creds,
            tenant,
            ws,
            "manifests/rev-42.json",
            S3SyncMethod::GetObject,
            now,
        )
        .unwrap();
        assert!(url.starts_with(&format!(
            "https://bp-ws-prod.s3.us-east-2.amazonaws.com/{tenant}/{ws}/manifests/rev-42.json?"
        )));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Expires=900"));
        assert!(url.contains("X-Amz-Signature="));

        // Traversal and oversized TTL must be rejected.
        assert!(presign_workspace_s3_url(
            &cfg,
            &creds,
            tenant,
            ws,
            "../other-ws/manifest.json",
            S3SyncMethod::GetObject,
            now
        )
        .is_err());
        assert!(presign_workspace_s3_url(
            &cfg,
            &creds,
            tenant,
            ws,
            "/etc/passwd",
            S3SyncMethod::PutObject,
            now
        )
        .is_err());

        let bad_ttl = S3WorkspaceSyncConfig {
            ttl_secs: 901,
            ..cfg
        };
        assert!(presign_workspace_s3_url(
            &bad_ttl,
            &creds,
            tenant,
            ws,
            "manifests/rev-42.json",
            S3SyncMethod::PutObject,
            now
        )
        .is_err());
    }
}
