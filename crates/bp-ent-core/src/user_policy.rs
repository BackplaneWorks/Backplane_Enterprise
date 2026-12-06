//! Per-user permissions, seat tiers, org-wide hard-denies, scoped constraints,
//! and fail-closed effective-policy resolution.
//!
//! Precedence (highest to lowest):
//! 1. **Org hard-deny** (`OrgGovernancePolicy::hard_denied_capabilities`) — cannot be bypassed by any role or per-user allow override.
//! 2. **Seat tier ceiling** (`SeatTier::BotOnly` $5/mo vs `SeatTier::EnterpriseFull` $49/mo) — bot-only seats cannot bypass full-seat capability ceilings via override.
//! 3. **Per-user explicit override** (`Allow` or `Deny` in `user_permission_overrides`).
//! 4. **Role default** (`Role` baseline matrix).
//! 5. **Credential token scopes** (runtime narrowing only; never widens).

use crate::policy::{LlmPolicy, LlmProvider};
use crate::rbac::Scopes;
use crate::{audit, Error, Permission, Principal, Result, Role, TenantId, Tx, UserId};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

// ================================================================ Seat tiers

/// Subscription seat tier assigned to a user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatTier {
    /// $49/mo full Enterprise seat.
    #[default]
    #[serde(alias = "full")]
    EnterpriseFull,
    /// $5/mo persistent bot-only tier.
    BotOnly,
}

impl SeatTier {
    pub const ALL: [SeatTier; 2] = [SeatTier::EnterpriseFull, SeatTier::BotOnly];

    pub fn as_str(&self) -> &'static str {
        match self {
            SeatTier::EnterpriseFull => "enterprise_full",
            SeatTier::BotOnly => "bot_only",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "enterprise_full" | "full" => Ok(SeatTier::EnterpriseFull),
            "bot_only" => Ok(SeatTier::BotOnly),
            _ => Err(Error::invalid("seatTier must be enterprise_full or bot_only")),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            SeatTier::EnterpriseFull => "Enterprise Full",
            SeatTier::BotOnly => "Persistent Bot-Only",
        }
    }

    pub fn monthly_price_cents(&self) -> i64 {
        match self {
            SeatTier::EnterpriseFull => 4900,
            SeatTier::BotOnly => 500,
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            SeatTier::EnterpriseFull => {
                "Full Enterprise seat ($49/mo): interactive workspaces, AI models, tools, git, remote machines, cloud workspaces, persistent bots, and governance."
            }
            SeatTier::BotOnly => {
                "Persistent Bot-Only seat ($5/mo): scoped to operating persistent cloud bots and read-only library/board context; interactive shell, file write, git, and admin capabilities are blocked."
            }
        }
    }

    pub fn info(&self) -> SeatTierInfo {
        SeatTierInfo {
            id: *self,
            label: self.label(),
            monthly_price_cents: self.monthly_price_cents(),
            description: self.description(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatTierInfo {
    pub id: SeatTier,
    pub label: &'static str,
    pub monthly_price_cents: i64,
    pub description: &'static str,
}

// =============================================================== Effort caps

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortCap {
    Low,
    Medium,
    High,
    Max,
}

impl EffortCap {
    pub fn tighter(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }
}

// ============================================================== Capabilities

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityCategory {
    AiModels,
    ToolsExecution,
    GitCode,
    MachinesCompute,
    DataSecretsCollab,
    HardwareAdmin,
}

impl CapabilityCategory {
    pub fn label(&self) -> &'static str {
        match self {
            CapabilityCategory::AiModels => "AI Providers & Models",
            CapabilityCategory::ToolsExecution => "Tools & Execution",
            CapabilityCategory::GitCode => "Git & Code Governance",
            CapabilityCategory::MachinesCompute => "Machines, Remote & Cloud Compute",
            CapabilityCategory::DataSecretsCollab => "Data, Secrets & Collaboration",
            CapabilityCategory::HardwareAdmin => "Hardware, Orders & Org Admin",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Complete, granular capability taxonomy across Backplane Enterprise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    // --- AI Providers & Models ---
    #[serde(rename = "ai.llm.use")]
    AiLlmUse,
    #[serde(rename = "ai.models.high_effort")]
    AiModelsHighEffort,
    #[serde(rename = "ai.models.external_providers")]
    AiModelsExternalProviders,

    // --- Tools & Execution ---
    #[serde(rename = "tools.shell.exec")]
    ToolsShellExec,
    #[serde(rename = "tools.files.write")]
    ToolsFilesWrite,
    #[serde(rename = "tools.files.delete")]
    ToolsFilesDelete,
    #[serde(rename = "tools.mcp.use")]
    ToolsMcpUse,
    #[serde(rename = "tools.mcp.register_personal")]
    ToolsMcpRegisterPersonal,
    #[serde(rename = "tools.skills.run")]
    ToolsSkillsRun,
    #[serde(rename = "tools.skills.install")]
    ToolsSkillsInstall,
    #[serde(rename = "tools.web.search")]
    ToolsWebSearch,
    #[serde(rename = "tools.web.fetch")]
    ToolsWebFetch,

    // --- Git & Code Governance ---
    #[serde(rename = "git.repo.read")]
    GitRepoRead,
    #[serde(rename = "git.push")]
    GitPush,
    #[serde(rename = "git.force_push")]
    GitForcePush,
    #[serde(rename = "git.branch.merge")]
    GitBranchMerge,
    #[serde(rename = "git.pr.create")]
    GitPrCreate,

    // --- Machines, Remote & Cloud Compute ---
    #[serde(rename = "machines.pair")]
    MachinesPair,
    #[serde(rename = "machines.remote_far")]
    MachinesRemoteFar,
    #[serde(rename = "machines.remote_browser")]
    MachinesRemoteBrowser,
    #[serde(rename = "compute.vm.use")]
    ComputeVmUse,
    #[serde(rename = "compute.vm.manage")]
    ComputeVmManage,
    #[serde(rename = "compute.bots.operate")]
    ComputeBotsOperate,
    #[serde(rename = "compute.bots.manage")]
    ComputeBotsManage,
    #[serde(rename = "compute.bots.grant")]
    ComputeBotsGrant,

    // --- Data, Secrets & Collaboration ---
    #[serde(rename = "collab.rooms.use")]
    CollabRoomsUse,
    #[serde(rename = "collab.files.share_external")]
    CollabFilesShareExternal,
    #[serde(rename = "secrets.read")]
    SecretsRead,
    #[serde(rename = "secrets.inject")]
    SecretsInject,
    #[serde(rename = "secrets.manage")]
    SecretsManage,

    // --- Hardware, Orders & Org Admin ---
    #[serde(rename = "parts.read")]
    PartsRead,
    #[serde(rename = "parts.write")]
    PartsWrite,
    #[serde(rename = "parts.release")]
    PartsRelease,
    #[serde(rename = "boards.read")]
    BoardsRead,
    #[serde(rename = "boards.comment")]
    BoardsComment,
    #[serde(rename = "boards.write")]
    BoardsWrite,
    #[serde(rename = "orders.read")]
    OrdersRead,
    #[serde(rename = "orders.write")]
    OrdersWrite,
    #[serde(rename = "orders.approve")]
    OrdersApprove,
    #[serde(rename = "mail.manage")]
    MailManage,
    #[serde(rename = "audit.read")]
    AuditRead,
    #[serde(rename = "audit.export")]
    AuditExport,
    #[serde(rename = "billing.manage")]
    BillingManage,
    #[serde(rename = "admin.manage")]
    AdminManage,
}

impl Capability {
    pub const ALL: [Capability; 44] = [
        Capability::AiLlmUse,
        Capability::AiModelsHighEffort,
        Capability::AiModelsExternalProviders,
        Capability::ToolsShellExec,
        Capability::ToolsFilesWrite,
        Capability::ToolsFilesDelete,
        Capability::ToolsMcpUse,
        Capability::ToolsMcpRegisterPersonal,
        Capability::ToolsSkillsRun,
        Capability::ToolsSkillsInstall,
        Capability::ToolsWebSearch,
        Capability::ToolsWebFetch,
        Capability::GitRepoRead,
        Capability::GitPush,
        Capability::GitForcePush,
        Capability::GitBranchMerge,
        Capability::GitPrCreate,
        Capability::MachinesPair,
        Capability::MachinesRemoteFar,
        Capability::MachinesRemoteBrowser,
        Capability::ComputeVmUse,
        Capability::ComputeVmManage,
        Capability::ComputeBotsOperate,
        Capability::ComputeBotsManage,
        Capability::ComputeBotsGrant,
        Capability::CollabRoomsUse,
        Capability::CollabFilesShareExternal,
        Capability::SecretsRead,
        Capability::SecretsInject,
        Capability::SecretsManage,
        Capability::PartsRead,
        Capability::PartsWrite,
        Capability::PartsRelease,
        Capability::BoardsRead,
        Capability::BoardsComment,
        Capability::BoardsWrite,
        Capability::OrdersRead,
        Capability::OrdersWrite,
        Capability::OrdersApprove,
        Capability::MailManage,
        Capability::AuditRead,
        Capability::AuditExport,
        Capability::BillingManage,
        Capability::AdminManage,
    ];

    pub fn id(&self) -> &'static str {
        match self {
            Capability::AiLlmUse => "ai.llm.use",
            Capability::AiModelsHighEffort => "ai.models.high_effort",
            Capability::AiModelsExternalProviders => "ai.models.external_providers",
            Capability::ToolsShellExec => "tools.shell.exec",
            Capability::ToolsFilesWrite => "tools.files.write",
            Capability::ToolsFilesDelete => "tools.files.delete",
            Capability::ToolsMcpUse => "tools.mcp.use",
            Capability::ToolsMcpRegisterPersonal => "tools.mcp.register_personal",
            Capability::ToolsSkillsRun => "tools.skills.run",
            Capability::ToolsSkillsInstall => "tools.skills.install",
            Capability::ToolsWebSearch => "tools.web.search",
            Capability::ToolsWebFetch => "tools.web.fetch",
            Capability::GitRepoRead => "git.repo.read",
            Capability::GitPush => "git.push",
            Capability::GitForcePush => "git.force_push",
            Capability::GitBranchMerge => "git.branch.merge",
            Capability::GitPrCreate => "git.pr.create",
            Capability::MachinesPair => "machines.pair",
            Capability::MachinesRemoteFar => "machines.remote_far",
            Capability::MachinesRemoteBrowser => "machines.remote_browser",
            Capability::ComputeVmUse => "compute.vm.use",
            Capability::ComputeVmManage => "compute.vm.manage",
            Capability::ComputeBotsOperate => "compute.bots.operate",
            Capability::ComputeBotsManage => "compute.bots.manage",
            Capability::ComputeBotsGrant => "compute.bots.grant",
            Capability::CollabRoomsUse => "collab.rooms.use",
            Capability::CollabFilesShareExternal => "collab.files.share_external",
            Capability::SecretsRead => "secrets.read",
            Capability::SecretsInject => "secrets.inject",
            Capability::SecretsManage => "secrets.manage",
            Capability::PartsRead => "parts.read",
            Capability::PartsWrite => "parts.write",
            Capability::PartsRelease => "parts.release",
            Capability::BoardsRead => "boards.read",
            Capability::BoardsComment => "boards.comment",
            Capability::BoardsWrite => "boards.write",
            Capability::OrdersRead => "orders.read",
            Capability::OrdersWrite => "orders.write",
            Capability::OrdersApprove => "orders.approve",
            Capability::MailManage => "mail.manage",
            Capability::AuditRead => "audit.read",
            Capability::AuditExport => "audit.export",
            Capability::BillingManage => "billing.manage",
            Capability::AdminManage => "admin.manage",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.id() == s)
            .ok_or_else(|| Error::invalid(format!("unknown capability `{s}`")))
    }

    /// Map a legacy RBAC `Permission` to its canonical `Capability`.
    pub fn from_permission(p: Permission) -> Self {
        match p {
            Permission::PartsRead => Capability::PartsRead,
            Permission::PartsWrite => Capability::PartsWrite,
            Permission::PartsRelease => Capability::PartsRelease,
            Permission::BoardsRead => Capability::BoardsRead,
            Permission::BoardsComment => Capability::BoardsComment,
            Permission::BoardsWrite => Capability::BoardsWrite,
            Permission::OrdersRead => Capability::OrdersRead,
            Permission::OrdersWrite => Capability::OrdersWrite,
            Permission::OrdersApprove => Capability::OrdersApprove,
            Permission::MailManage => Capability::MailManage,
            Permission::BillingManage => Capability::BillingManage,
            Permission::VmUse => Capability::ComputeVmUse,
            Permission::VmManage => Capability::ComputeVmManage,
            Permission::LlmUse => Capability::AiLlmUse,
            Permission::AdminManage => Capability::AdminManage,
            Permission::AuditRead => Capability::AuditRead,
            Permission::SecretsRead => Capability::SecretsRead,
            Permission::SecretsManage => Capability::SecretsManage,
            Permission::BotsManage => Capability::ComputeBotsManage,
            Permission::BotsOperate => Capability::ComputeBotsOperate,
            Permission::BotsGrant => Capability::ComputeBotsGrant,
        }
    }

    /// Legacy RBAC `Permission` corresponding to this capability, if any.
    pub fn to_permission(self) -> Option<Permission> {
        Some(match self {
            Capability::PartsRead => Permission::PartsRead,
            Capability::PartsWrite => Permission::PartsWrite,
            Capability::PartsRelease => Permission::PartsRelease,
            Capability::BoardsRead => Permission::BoardsRead,
            Capability::BoardsComment => Permission::BoardsComment,
            Capability::BoardsWrite => Permission::BoardsWrite,
            Capability::OrdersRead => Permission::OrdersRead,
            Capability::OrdersWrite => Permission::OrdersWrite,
            Capability::OrdersApprove => Permission::OrdersApprove,
            Capability::MailManage => Permission::MailManage,
            Capability::BillingManage => Permission::BillingManage,
            Capability::ComputeVmUse => Permission::VmUse,
            Capability::ComputeVmManage => Permission::VmManage,
            Capability::AiLlmUse => Permission::LlmUse,
            Capability::AdminManage => Permission::AdminManage,
            Capability::AuditRead => Permission::AuditRead,
            Capability::SecretsRead => Permission::SecretsRead,
            Capability::SecretsManage => Permission::SecretsManage,
            Capability::ComputeBotsManage => Permission::BotsManage,
            Capability::ComputeBotsOperate => Permission::BotsOperate,
            Capability::ComputeBotsGrant => Permission::BotsGrant,
            _ => return None,
        })
    }

    pub fn category(self) -> CapabilityCategory {
        match self {
            Capability::AiLlmUse
            | Capability::AiModelsHighEffort
            | Capability::AiModelsExternalProviders => CapabilityCategory::AiModels,
            Capability::ToolsShellExec
            | Capability::ToolsFilesWrite
            | Capability::ToolsFilesDelete
            | Capability::ToolsMcpUse
            | Capability::ToolsMcpRegisterPersonal
            | Capability::ToolsSkillsRun
            | Capability::ToolsSkillsInstall
            | Capability::ToolsWebSearch
            | Capability::ToolsWebFetch => CapabilityCategory::ToolsExecution,
            Capability::GitRepoRead
            | Capability::GitPush
            | Capability::GitForcePush
            | Capability::GitBranchMerge
            | Capability::GitPrCreate => CapabilityCategory::GitCode,
            Capability::MachinesPair
            | Capability::MachinesRemoteFar
            | Capability::MachinesRemoteBrowser
            | Capability::ComputeVmUse
            | Capability::ComputeVmManage
            | Capability::ComputeBotsOperate
            | Capability::ComputeBotsManage
            | Capability::ComputeBotsGrant => CapabilityCategory::MachinesCompute,
            Capability::CollabRoomsUse
            | Capability::CollabFilesShareExternal
            | Capability::SecretsRead
            | Capability::SecretsInject
            | Capability::SecretsManage => CapabilityCategory::DataSecretsCollab,
            Capability::PartsRead
            | Capability::PartsWrite
            | Capability::PartsRelease
            | Capability::BoardsRead
            | Capability::BoardsComment
            | Capability::BoardsWrite
            | Capability::OrdersRead
            | Capability::OrdersWrite
            | Capability::OrdersApprove
            | Capability::MailManage
            | Capability::AuditRead
            | Capability::AuditExport
            | Capability::BillingManage
            | Capability::AdminManage => CapabilityCategory::HardwareAdmin,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Capability::AiLlmUse => "Use AI Models",
            Capability::AiModelsHighEffort => "High / Max Reasoning Effort",
            Capability::AiModelsExternalProviders => "External Hosted LLM Providers",
            Capability::ToolsShellExec => "Shell & Command Execution",
            Capability::ToolsFilesWrite => "Workspace File Write",
            Capability::ToolsFilesDelete => "Workspace File Delete",
            Capability::ToolsMcpUse => "Use Approved MCP Servers",
            Capability::ToolsMcpRegisterPersonal => "Register Personal MCP Servers",
            Capability::ToolsSkillsRun => "Run Custom Skills",
            Capability::ToolsSkillsInstall => "Install Custom Skills",
            Capability::ToolsWebSearch => "Web Search",
            Capability::ToolsWebFetch => "Web Fetch & Browsing",
            Capability::GitRepoRead => "Repository Read & Clone",
            Capability::GitPush => "Git Push",
            Capability::GitForcePush => "Git Force-Push",
            Capability::GitBranchMerge => "Branch Merge",
            Capability::GitPrCreate => "Pull Request Creation",
            Capability::MachinesPair => "Machine Pairing",
            Capability::MachinesRemoteFar => "Remote /far Machine Access",
            Capability::MachinesRemoteBrowser => "Remote Browser Sessions",
            Capability::ComputeVmUse => "Use Cloud Workspaces / MicroVMs",
            Capability::ComputeVmManage => "Manage Cloud Workspaces / MicroVMs",
            Capability::ComputeBotsOperate => "Operate Persistent Cloud Bots",
            Capability::ComputeBotsManage => "Manage Shared Org Bots",
            Capability::ComputeBotsGrant => "Grant Bot Capabilities",
            Capability::CollabRoomsUse => "Shared Rooms & Swarms",
            Capability::CollabFilesShareExternal => "External File & Artifact Sharing",
            Capability::SecretsRead => "Read Vault & Role Secrets",
            Capability::SecretsInject => "Inject Secrets Into Commands",
            Capability::SecretsManage => "Manage Org Secrets",
            Capability::PartsRead => "Read Part Library",
            Capability::PartsWrite => "Edit Draft Parts",
            Capability::PartsRelease => "Release Parts",
            Capability::BoardsRead => "Read Boards & Designs",
            Capability::BoardsComment => "Comment on Boards",
            Capability::BoardsWrite => "Edit Boards & ECOs",
            Capability::OrdersRead => "Read Orders",
            Capability::OrdersWrite => "Draft Orders & Quotes",
            Capability::OrdersApprove => "Approve Purchase Orders",
            Capability::MailManage => "Manage Order Mailboxes",
            Capability::AuditRead => "Read Audit Logs",
            Capability::AuditExport => "Export Audit Logs",
            Capability::BillingManage => "Manage Billing & Seats",
            Capability::AdminManage => "Organization Administration",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Capability::AiLlmUse => "Invoke allowed AI providers and models under org policy.",
            Capability::AiModelsHighEffort => "Select high or maximum reasoning effort tiers on supported models.",
            Capability::AiModelsExternalProviders => "Route prompts to external hosted LLM providers instead of self-hosted endpoints only.",
            Capability::ToolsShellExec => "Execute local or workspace shell commands through agent tools.",
            Capability::ToolsFilesWrite => "Create and modify files inside authorized workspaces.",
            Capability::ToolsFilesDelete => "Delete files or directories inside authorized workspaces.",
            Capability::ToolsMcpUse => "Connect to and call tools on org-approved MCP servers.",
            Capability::ToolsMcpRegisterPersonal => "Register personal user-scoped MCP servers.",
            Capability::ToolsSkillsRun => "Execute custom skills and skill scripts.",
            Capability::ToolsSkillsInstall => "Install or register new custom skills.",
            Capability::ToolsWebSearch => "Run web search queries from agent sessions.",
            Capability::ToolsWebFetch => "Fetch external URLs and documentation subject to web domain rules.",
            Capability::GitRepoRead => "Clone and inspect git repositories.",
            Capability::GitPush => "Push commits to remote git branches.",
            Capability::GitForcePush => "Force-push or rewrite remote branch history.",
            Capability::GitBranchMerge => "Merge branches into target or protected branches.",
            Capability::GitPrCreate => "Create and update pull requests.",
            Capability::MachinesPair => "Pair new workstations or remote machines to the org.",
            Capability::MachinesRemoteFar => "Access paired machines remotely via /far.",
            Capability::MachinesRemoteBrowser => "Launch and interact with hosted remote browser previews.",
            Capability::ComputeVmUse => "Connect to assigned cloud workspaces and MicroVMs.",
            Capability::ComputeVmManage => "Provision, assign, stop, and delete cloud workspaces and MicroVMs.",
            Capability::ComputeBotsOperate => "Start, stop, and message persistent cloud bots.",
            Capability::ComputeBotsManage => "Publish, configure, and edit shared organization bots.",
            Capability::ComputeBotsGrant => "Grant or revoke capability grants for organization bots.",
            Capability::CollabRoomsUse => "Join and post in shared team rooms and multi-agent swarms.",
            Capability::CollabFilesShareExternal => "Share files, renders, or artifacts outside the organization.",
            Capability::SecretsRead => "Access personal vault entries and org secrets shared with the user's role.",
            Capability::SecretsInject => "Inject vault secrets into command environments via secret_run.",
            Capability::SecretsManage => "Create, rotate, share, and delete organization secrets.",
            Capability::PartsRead => "Browse and search the private component library.",
            Capability::PartsWrite => "Create and edit draft parts, symbols, and footprints.",
            Capability::PartsRelease => "Promote parts through review to Released or Obsolete.",
            Capability::BoardsRead => "View schematics, PCB layouts, and design revisions.",
            Capability::BoardsComment => "Leave review comments and annotations on boards.",
            Capability::BoardsWrite => "Push board revisions and manage engineering change orders.",
            Capability::OrdersRead => "View fabrication and assembly orders.",
            Capability::OrdersWrite => "Draft orders and request manufacturing quotes.",
            Capability::OrdersApprove => "Approve purchase orders and fabrication spend.",
            Capability::MailManage => "Connect vendor mailboxes and inspect the order mail ledger.",
            Capability::AuditRead => "Inspect the immutable hash-chained organization audit log.",
            Capability::AuditExport => "Export audit log bundles for SIEM or compliance review.",
            Capability::BillingManage => "Manage subscriptions, seat tiers, compute credits, and invoices.",
            Capability::AdminManage => "Manage users, roles, per-user permissions, SSO, and org policies.",
        }
    }

    pub fn risk_level(self) -> RiskLevel {
        match self {
            Capability::AdminManage
            | Capability::BillingManage
            | Capability::SecretsManage
            | Capability::ComputeBotsGrant
            | Capability::GitForcePush
            | Capability::CollabFilesShareExternal => RiskLevel::Critical,
            Capability::ToolsShellExec
            | Capability::ToolsFilesDelete
            | Capability::ToolsMcpRegisterPersonal
            | Capability::ToolsSkillsInstall
            | Capability::GitPush
            | Capability::GitBranchMerge
            | Capability::MachinesPair
            | Capability::MachinesRemoteFar
            | Capability::ComputeVmManage
            | Capability::ComputeBotsManage
            | Capability::SecretsInject
            | Capability::OrdersApprove
            | Capability::PartsRelease
            | Capability::AuditExport => RiskLevel::High,
            Capability::AiModelsHighEffort
            | Capability::AiModelsExternalProviders
            | Capability::ToolsFilesWrite
            | Capability::ToolsSkillsRun
            | Capability::ToolsWebFetch
            | Capability::GitPrCreate
            | Capability::MachinesRemoteBrowser
            | Capability::ComputeVmUse
            | Capability::ComputeBotsOperate
            | Capability::CollabRoomsUse
            | Capability::SecretsRead
            | Capability::PartsWrite
            | Capability::BoardsWrite
            | Capability::OrdersWrite
            | Capability::MailManage
            | Capability::AuditRead => RiskLevel::Medium,
            Capability::AiLlmUse
            | Capability::ToolsMcpUse
            | Capability::ToolsWebSearch
            | Capability::GitRepoRead
            | Capability::PartsRead
            | Capability::BoardsRead
            | Capability::BoardsComment
            | Capability::OrdersRead => RiskLevel::Low,
        }
    }

    /// Capabilities allowed on the `$5/mo` persistent bot-only tier.
    /// Everything else requires `SeatTier::EnterpriseFull` ($49/mo).
    pub fn bot_only_allowed(self) -> bool {
        matches!(
            self,
            Capability::AiLlmUse
                | Capability::ComputeBotsOperate
                | Capability::ComputeVmUse
                | Capability::CollabRoomsUse
                | Capability::PartsRead
                | Capability::BoardsRead
        )
    }

    pub fn requires_full_seat(self) -> bool {
        !self.bot_only_allowed()
    }

    /// Baseline default granted by each role before per-user overrides.
    pub fn role_default(role: Role, cap: Capability) -> bool {
        if let Some(perm) = cap.to_permission() {
            return role.has(perm);
        }
        match role {
            Role::OrgAdmin => true,
            Role::Engineer => matches!(
                cap,
                Capability::AiModelsHighEffort
                    | Capability::AiModelsExternalProviders
                    | Capability::ToolsShellExec
                    | Capability::ToolsFilesWrite
                    | Capability::ToolsFilesDelete
                    | Capability::ToolsMcpUse
                    | Capability::ToolsMcpRegisterPersonal
                    | Capability::ToolsSkillsRun
                    | Capability::ToolsSkillsInstall
                    | Capability::ToolsWebSearch
                    | Capability::ToolsWebFetch
                    | Capability::GitRepoRead
                    | Capability::GitPush
                    | Capability::GitBranchMerge
                    | Capability::GitPrCreate
                    | Capability::MachinesPair
                    | Capability::MachinesRemoteFar
                    | Capability::MachinesRemoteBrowser
                    | Capability::CollabRoomsUse
                    | Capability::SecretsInject
            ),
            Role::Librarian => matches!(
                cap,
                Capability::AiModelsExternalProviders
                    | Capability::ToolsFilesWrite
                    | Capability::ToolsMcpUse
                    | Capability::ToolsSkillsRun
                    | Capability::ToolsWebSearch
                    | Capability::ToolsWebFetch
                    | Capability::GitRepoRead
                    | Capability::GitPush
                    | Capability::GitPrCreate
                    | Capability::MachinesPair
                    | Capability::CollabRoomsUse
            ),
            Role::Purchasing => matches!(
                cap,
                Capability::ToolsMcpUse
                    | Capability::ToolsWebSearch
                    | Capability::ToolsWebFetch
                    | Capability::CollabRoomsUse
            ),
            Role::ExternalReviewer => false,
        }
    }

    pub fn meta(self, org_policy: &OrgGovernancePolicy) -> CapabilityMeta {
        let mut role_defaults = BTreeMap::new();
        for r in Role::ALL {
            role_defaults.insert(r.as_str().to_string(), Self::role_default(r, self));
        }
        let risk = self.risk_level();
        CapabilityMeta {
            id: self.id(),
            key: self.id(),
            category: self.category(),
            category_label: self.category().label(),
            label: self.label(),
            description: self.description(),
            risk_level: risk,
            sensitive: matches!(risk, RiskLevel::High | RiskLevel::Critical),
            requires_full_seat: self.requires_full_seat(),
            bot_only_allowed: self.bot_only_allowed(),
            legacy_scope: self.to_permission().map(|p| p.scope()),
            org_hard_denied: org_policy.is_hard_denied(self),
            role_defaults,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityMeta {
    pub id: &'static str,
    pub key: &'static str,
    pub category: CapabilityCategory,
    pub category_label: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub risk_level: RiskLevel,
    pub sensitive: bool,
    pub requires_full_seat: bool,
    pub bot_only_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_scope: Option<&'static str>,
    pub org_hard_denied: bool,
    pub role_defaults: BTreeMap<String, bool>,
}

// =================================================== Org governance policy

/// Org-wide hard-denies and baseline caps/allowlists that per-user overrides
/// can NEVER widen or bypass.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgGovernancePolicy {
    /// Capabilities hard-denied across the entire org (cannot be overridden to Allow).
    /// `admin.manage` is forbidden here so an org cannot lock itself out.
    #[serde(default)]
    pub hard_denied_capabilities: Vec<Capability>,
    /// Org-wide ceiling on reasoning effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effort: Option<EffortCap>,
    /// Org-wide per-user monthly spend cap in cents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_spend_cap_cents: Option<i64>,
    /// Org-wide per-user monthly token cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_token_cap: Option<i64>,
    /// Org-wide per-user monthly cloud compute credit cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_compute_credit_cap: Option<i64>,
    /// Org-wide MCP server allowlist (empty = all approved catalog servers).
    #[serde(default)]
    pub mcp_allowlist: Vec<String>,
    /// Org-wide MCP server denylist (always wins over allowlists).
    #[serde(default)]
    pub mcp_denylist: Vec<String>,
    /// Org-wide web domain allowlist (empty = any non-denied domain).
    #[serde(default)]
    pub web_domain_allowlist: Vec<String>,
    /// Org-wide web domain denylist (always wins over allowlists).
    #[serde(default)]
    pub web_domain_denylist: Vec<String>,
}

fn valid_identifier_list(items: &[String], kind: &str) -> Result<Vec<String>> {
    if items.len() > 200 {
        return Err(Error::invalid(format!("at most 200 entries in {kind}")));
    }
    let mut out = Vec::new();
    for raw in items {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty()
            || s.len() > 253
            || s.chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '?' | '#'))
        {
            return Err(Error::invalid(format!("invalid entry `{raw}` in {kind}")));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out.sort();
    Ok(out)
}

fn validate_non_negative_cap(val: Option<i64>, field: &str) -> Result<()> {
    if matches!(val, Some(v) if v < 0) {
        return Err(Error::invalid(format!("{field} cannot be negative")));
    }
    Ok(())
}

impl OrgGovernancePolicy {
    pub fn is_hard_denied(&self, cap: Capability) -> bool {
        self.hard_denied_capabilities.contains(&cap)
    }

    pub fn normalized(&self) -> Result<Self> {
        if self.hard_denied_capabilities.contains(&Capability::AdminManage) {
            return Err(Error::invalid(
                "admin.manage cannot be hard-denied at the organization level",
            ));
        }
        validate_non_negative_cap(self.monthly_spend_cap_cents, "monthlySpendCapCents")?;
        validate_non_negative_cap(self.monthly_token_cap, "monthlyTokenCap")?;
        validate_non_negative_cap(self.monthly_compute_credit_cap, "monthlyComputeCreditCap")?;

        let mut hard_denied: Vec<Capability> = self
            .hard_denied_capabilities
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        hard_denied.sort();

        Ok(Self {
            hard_denied_capabilities: hard_denied,
            max_effort: self.max_effort,
            monthly_spend_cap_cents: self.monthly_spend_cap_cents,
            monthly_token_cap: self.monthly_token_cap,
            monthly_compute_credit_cap: self.monthly_compute_credit_cap,
            mcp_allowlist: valid_identifier_list(&self.mcp_allowlist, "mcpAllowlist")?,
            mcp_denylist: valid_identifier_list(&self.mcp_denylist, "mcpDenylist")?,
            web_domain_allowlist: valid_identifier_list(
                &self.web_domain_allowlist,
                "webDomainAllowlist",
            )?,
            web_domain_denylist: valid_identifier_list(
                &self.web_domain_denylist,
                "webDomainDenylist",
            )?,
        })
    }
}

// ====================================================== Per-user overrides

/// Tri-state input for editing a single capability on a user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideState {
    Inherit,
    Allow,
    Deny,
}

/// Persisted explicit override (only `Allow` or `Deny`; `Inherit` removes the key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideDecision {
    Allow,
    Deny,
}

/// Per-user scoped quotas and allow/deny lists. Can only narrow org policy,
/// never widen beyond org caps or bypass org denylists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserPolicyConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_providers: Option<Vec<LlmProvider>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_models: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effort: Option<EffortCap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_spend_cap_cents: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_token_cap: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_compute_credit_cap: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub mcp_denylist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_domain_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub web_domain_denylist: Vec<String>,
}

impl UserPolicyConstraints {
    pub fn is_empty(&self) -> bool {
        self.allowed_providers.is_none()
            && self.allowed_models.is_none()
            && self.max_effort.is_none()
            && self.monthly_spend_cap_cents.is_none()
            && self.monthly_token_cap.is_none()
            && self.monthly_compute_credit_cap.is_none()
            && self.mcp_allowlist.is_none()
            && self.mcp_denylist.is_empty()
            && self.web_domain_allowlist.is_none()
            && self.web_domain_denylist.is_empty()
    }

    pub fn normalized(&self) -> Result<Self> {
        validate_non_negative_cap(self.monthly_spend_cap_cents, "monthlySpendCapCents")?;
        validate_non_negative_cap(self.monthly_token_cap, "monthlyTokenCap")?;
        validate_non_negative_cap(self.monthly_compute_credit_cap, "monthlyComputeCreditCap")?;

        let allowed_providers = match &self.allowed_providers {
            Some(list) => {
                let mut dedup = Vec::new();
                for p in list {
                    if !dedup.contains(p) {
                        dedup.push(*p);
                    }
                }
                Some(dedup)
            }
            None => None,
        };
        let allowed_models = match &self.allowed_models {
            Some(list) => {
                if list.len() > 200 {
                    return Err(Error::invalid("at most 200 allowedModels patterns"));
                }
                let mut out = Vec::new();
                for m in list {
                    let m = m.trim().to_string();
                    let body = m.strip_suffix('*').unwrap_or(&m);
                    if m.is_empty() || m.len() > 200 || body.contains('*') {
                        return Err(Error::invalid(
                            "model patterns are exact ids or a prefix ending in *",
                        ));
                    }
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
                out.sort();
                Some(out)
            }
            None => None,
        };
        let mcp_allowlist = match &self.mcp_allowlist {
            Some(list) => Some(valid_identifier_list(list, "mcpAllowlist")?),
            None => None,
        };
        let web_domain_allowlist = match &self.web_domain_allowlist {
            Some(list) => Some(valid_identifier_list(list, "webDomainAllowlist")?),
            None => None,
        };

        Ok(Self {
            allowed_providers,
            allowed_models,
            max_effort: self.max_effort,
            monthly_spend_cap_cents: self.monthly_spend_cap_cents,
            monthly_token_cap: self.monthly_token_cap,
            monthly_compute_credit_cap: self.monthly_compute_credit_cap,
            mcp_allowlist,
            mcp_denylist: valid_identifier_list(&self.mcp_denylist, "mcpDenylist")?,
            web_domain_allowlist,
            web_domain_denylist: valid_identifier_list(
                &self.web_domain_denylist,
                "webDomainDenylist",
            )?,
        })
    }
}

/// Stored per-user override document in `user_permission_overrides.overrides`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserPermissionOverrides {
    #[serde(default)]
    pub capabilities: BTreeMap<Capability, OverrideDecision>,
    #[serde(default)]
    pub constraints: UserPolicyConstraints,
}

impl UserPermissionOverrides {
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty() && self.constraints.is_empty()
    }

    pub fn normalized(&self) -> Result<Self> {
        Ok(Self {
            capabilities: self.capabilities.clone(),
            constraints: self.constraints.normalized()?,
        })
    }

    pub fn apply_patch(&mut self, patch: &BTreeMap<Capability, OverrideState>) {
        for (cap, state) in patch {
            match state {
                OverrideState::Inherit => {
                    self.capabilities.remove(cap);
                }
                OverrideState::Allow => {
                    self.capabilities.insert(*cap, OverrideDecision::Allow);
                }
                OverrideState::Deny => {
                    self.capabilities.insert(*cap, OverrideDecision::Deny);
                }
            }
        }
    }

    pub fn override_counts(&self) -> (usize, usize, usize) {
        let mut allow = 0;
        let mut deny = 0;
        for d in self.capabilities.values() {
            match d {
                OverrideDecision::Allow => allow += 1,
                OverrideDecision::Deny => deny += 1,
            }
        }
        (self.capabilities.len(), allow, deny)
    }
}

// ============================================== Effective policy resolution

/// Why a capability resolved to `allowed` or `denied`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionSource {
    OrgHardDeny,
    SeatTier,
    UserOverrideDeny,
    UserOverrideAllow,
    RoleDefault,
    TokenScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveCapability {
    pub id: Capability,
    pub allowed: bool,
    pub source: ResolutionSource,
    pub state: OverrideState,
    pub role_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_override: Option<OverrideDecision>,
    pub org_hard_denied: bool,
    pub seat_tier_blocked: bool,
    pub explanation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveConstraints {
    pub allowed_providers: Vec<LlmProvider>,
    pub allowed_models: Option<Vec<String>>,
    pub max_effort: Option<EffortCap>,
    pub monthly_spend_cap_cents: Option<i64>,
    pub monthly_token_cap: Option<i64>,
    pub monthly_compute_credit_cap: Option<i64>,
    pub mcp_allowlist: Option<Vec<String>>,
    pub mcp_denylist: Vec<String>,
    pub web_domain_allowlist: Option<Vec<String>>,
    pub web_domain_denylist: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveUserPolicy {
    pub role: Role,
    pub seat_tier: SeatTier,
    pub capabilities: Vec<EffectiveCapability>,
    pub allowed_capabilities: Vec<Capability>,
    pub effective_permissions: Vec<Permission>,
    pub constraints: EffectiveConstraints,
}

fn tighter_cap(org: Option<i64>, user: Option<i64>) -> Option<i64> {
    match (org, user) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn intersect_allowlist(org: &[String], user: Option<&[String]>) -> Option<Vec<String>> {
    match (org.is_empty(), user) {
        (true, None) => None,
        (true, Some(u)) => Some(u.to_vec()),
        (false, None) => Some(org.to_vec()),
        (false, Some(u)) => {
            let set: BTreeSet<&String> = org.iter().collect();
            Some(u.iter().filter(|x| set.contains(*x)).cloned().collect())
        }
    }
}

fn union_denylist(org: &[String], user: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = org.iter().cloned().collect();
    set.extend(user.iter().cloned());
    set.into_iter().collect()
}

/// Resolve a user's complete effective policy with fail-closed precedence.
///
/// Precedence:
/// 1. Org hard-deny (cannot be overridden)
/// 2. Seat tier ceiling (`bot_only` cannot bypass full-seat capabilities)
/// 3. Per-user explicit override (`deny` / `allow`)
/// 4. Role default
/// 5. Credential token scopes (if provided, narrows only)
pub fn resolve_effective_policy(
    org_policy: &OrgGovernancePolicy,
    llm_policy: &LlmPolicy,
    role: Role,
    seat_tier: SeatTier,
    overrides: &UserPermissionOverrides,
    token_scopes: Option<&Scopes>,
) -> EffectiveUserPolicy {
    let mut capabilities = Vec::with_capacity(Capability::ALL.len());
    let mut allowed_capabilities = Vec::new();
    let mut effective_permissions = Vec::new();

    for cap in Capability::ALL {
        let role_default = Capability::role_default(role, cap);
        let user_override = overrides.capabilities.get(&cap).copied();
        let state = match user_override {
            Some(OverrideDecision::Allow) => OverrideState::Allow,
            Some(OverrideDecision::Deny) => OverrideState::Deny,
            None => OverrideState::Inherit,
        };
        let org_hard_denied = org_policy.is_hard_denied(cap);
        let seat_tier_blocked = seat_tier == SeatTier::BotOnly && cap.requires_full_seat();

        let (mut allowed, mut source, mut explanation) = if org_hard_denied {
            (
                false,
                ResolutionSource::OrgHardDeny,
                if user_override == Some(OverrideDecision::Allow) {
                    "Denied by organization hard-deny policy (overrides per-user Allow).".to_string()
                } else {
                    "Denied by organization hard-deny policy.".to_string()
                },
            )
        } else if seat_tier_blocked {
            (
                false,
                ResolutionSource::SeatTier,
                if user_override == Some(OverrideDecision::Allow) {
                    "Blocked by Persistent Bot-Only ($5/mo) seat tier (upgrade to Enterprise Full to enable)."
                        .to_string()
                } else {
                    "Requires Enterprise Full ($49/mo) seat tier; blocked on Persistent Bot-Only tier."
                        .to_string()
                },
            )
        } else {
            match user_override {
                Some(OverrideDecision::Deny) => (
                    false,
                    ResolutionSource::UserOverrideDeny,
                    format!(
                        "Explicitly denied for this user (overrides {} role default).",
                        role.as_str()
                    ),
                ),
                Some(OverrideDecision::Allow) => (
                    true,
                    ResolutionSource::UserOverrideAllow,
                    format!(
                        "Explicitly allowed for this user (overrides {} role default).",
                        role.as_str()
                    ),
                ),
                None => (
                    role_default,
                    ResolutionSource::RoleDefault,
                    if role_default {
                        format!("Inherited as allowed from {} role default.", role.as_str())
                    } else {
                        format!("Inherited as denied from {} role default.", role.as_str())
                    },
                ),
            }
        };

        if allowed {
            if let (Some(scopes), Some(perm)) = (token_scopes, cap.to_permission()) {
                if !scopes.allows(perm) {
                    allowed = false;
                    source = ResolutionSource::TokenScope;
                    explanation = format!(
                        "Narrowed by credential token scope (missing `{}`).",
                        perm.scope()
                    );
                }
            }
        }

        if allowed {
            allowed_capabilities.push(cap);
            if let Some(perm) = cap.to_permission() {
                effective_permissions.push(perm);
            }
        }

        capabilities.push(EffectiveCapability {
            id: cap,
            allowed,
            source,
            state,
            role_default,
            user_override,
            org_hard_denied,
            seat_tier_blocked,
            explanation,
        });
    }

    let external_providers_allowed = allowed_capabilities.contains(&Capability::AiModelsExternalProviders);
    let org_providers: Vec<LlmProvider> = llm_policy
        .providers
        .iter()
        .filter(|r| !llm_policy.zdr_required || r.zdr)
        .map(|r| r.provider)
        .filter(|p| external_providers_allowed || *p == LlmProvider::SelfHosted)
        .collect();
    let allowed_providers = match &overrides.constraints.allowed_providers {
        Some(user_list) => user_list
            .iter()
            .copied()
            .filter(|p| org_providers.contains(p))
            .collect(),
        None => org_providers,
    };

    let org_spend_cap = tighter_cap(
        llm_policy.monthly_budget_cents,
        org_policy.monthly_spend_cap_cents,
    );

    let constraints = EffectiveConstraints {
        allowed_providers,
        allowed_models: overrides.constraints.allowed_models.clone(),
        max_effort: EffortCap::tighter(org_policy.max_effort, overrides.constraints.max_effort),
        monthly_spend_cap_cents: tighter_cap(
            org_spend_cap,
            overrides.constraints.monthly_spend_cap_cents,
        ),
        monthly_token_cap: tighter_cap(
            org_policy.monthly_token_cap,
            overrides.constraints.monthly_token_cap,
        ),
        monthly_compute_credit_cap: tighter_cap(
            org_policy.monthly_compute_credit_cap,
            overrides.constraints.monthly_compute_credit_cap,
        ),
        mcp_allowlist: intersect_allowlist(
            &org_policy.mcp_allowlist,
            overrides.constraints.mcp_allowlist.as_deref(),
        ),
        mcp_denylist: union_denylist(&org_policy.mcp_denylist, &overrides.constraints.mcp_denylist),
        web_domain_allowlist: intersect_allowlist(
            &org_policy.web_domain_allowlist,
            overrides.constraints.web_domain_allowlist.as_deref(),
        ),
        web_domain_denylist: union_denylist(
            &org_policy.web_domain_denylist,
            &overrides.constraints.web_domain_denylist,
        ),
    };

    EffectiveUserPolicy {
        role,
        seat_tier,
        capabilities,
        allowed_capabilities,
        effective_permissions,
        constraints,
    }
}

fn allowlist_narrowed(before: &Option<Vec<String>>, after: &Option<Vec<String>>) -> bool {
    match (before, after) {
        (None, Some(_)) => true,
        (Some(b), Some(a)) => {
            let after_set: BTreeSet<&String> = a.iter().collect();
            b.iter().any(|item| !after_set.contains(item))
        }
        _ => false,
    }
}

fn denylist_expanded(before: &[String], after: &[String]) -> bool {
    let before_set: BTreeSet<&String> = before.iter().collect();
    after.iter().any(|item| !before_set.contains(item))
}

/// Returns true if moving from `before` to `after` removed any previously
/// allowed capability or narrowed any constraint (requiring API token revocation).
pub fn privileges_dropped(before: &EffectiveUserPolicy, after: &EffectiveUserPolicy) -> bool {
    let after_set: BTreeSet<Capability> = after.allowed_capabilities.iter().copied().collect();
    if before.allowed_capabilities.iter().any(|c| !after_set.contains(c)) {
        return true;
    }
    if before.seat_tier == SeatTier::EnterpriseFull && after.seat_tier == SeatTier::BotOnly {
        return true;
    }
    if before
        .constraints
        .allowed_providers
        .iter()
        .any(|p| !after.constraints.allowed_providers.contains(p))
    {
        return true;
    }
    if allowlist_narrowed(&before.constraints.allowed_models, &after.constraints.allowed_models) {
        return true;
    }
    if allowlist_narrowed(&before.constraints.mcp_allowlist, &after.constraints.mcp_allowlist)
        || denylist_expanded(&before.constraints.mcp_denylist, &after.constraints.mcp_denylist)
    {
        return true;
    }
    if allowlist_narrowed(
        &before.constraints.web_domain_allowlist,
        &after.constraints.web_domain_allowlist,
    ) || denylist_expanded(
        &before.constraints.web_domain_denylist,
        &after.constraints.web_domain_denylist,
    ) {
        return true;
    }
    if let Some(after_eff) = after.constraints.max_effort {
        if before.constraints.max_effort.is_none_or(|b| after_eff < b) {
            return true;
        }
    }
    for (b, a) in [
        (before.constraints.monthly_spend_cap_cents, after.constraints.monthly_spend_cap_cents),
        (before.constraints.monthly_token_cap, after.constraints.monthly_token_cap),
        (
            before.constraints.monthly_compute_credit_cap,
            after.constraints.monthly_compute_credit_cap,
        ),
    ] {
        if let Some(a_cap) = a {
            if b.is_none_or(|b_cap| a_cap < b_cap) {
                return true;
            }
        }
    }
    false
}

/// Returns true if an org governance policy update tightened any restriction
/// (hard-denies, effort/spend/token/compute caps, or MCP/web allowlists/denylists).
pub fn governance_policy_tightened(
    before: &OrgGovernancePolicy,
    after: &OrgGovernancePolicy,
) -> bool {
    if after
        .hard_denied_capabilities
        .iter()
        .any(|c| !before.hard_denied_capabilities.contains(c))
    {
        return true;
    }
    if let Some(after_eff) = after.max_effort {
        if before.max_effort.is_none_or(|b| after_eff < b) {
            return true;
        }
    }
    for (b, a) in [
        (before.monthly_spend_cap_cents, after.monthly_spend_cap_cents),
        (before.monthly_token_cap, after.monthly_token_cap),
        (before.monthly_compute_credit_cap, after.monthly_compute_credit_cap),
    ] {
        if let Some(a_cap) = a {
            if b.is_none_or(|b_cap| a_cap < b_cap) {
                return true;
            }
        }
    }
    let opt_list = |v: &[String]| if v.is_empty() { None } else { Some(v.to_vec()) };
    if allowlist_narrowed(&opt_list(&before.mcp_allowlist), &opt_list(&after.mcp_allowlist))
        || denylist_expanded(&before.mcp_denylist, &after.mcp_denylist)
    {
        return true;
    }
    if allowlist_narrowed(
        &opt_list(&before.web_domain_allowlist),
        &opt_list(&after.web_domain_allowlist),
    ) || denylist_expanded(&before.web_domain_denylist, &after.web_domain_denylist)
    {
        return true;
    }
    false
}

/// Compute a concise diff of capabilities that changed between two effective policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityDiffEntry {
    pub capability: Capability,
    pub before_allowed: bool,
    pub after_allowed: bool,
    pub before_source: ResolutionSource,
    pub after_source: ResolutionSource,
}

pub fn diff_effective_policies(
    before: &EffectiveUserPolicy,
    after: &EffectiveUserPolicy,
) -> Vec<CapabilityDiffEntry> {
    before
        .capabilities
        .iter()
        .zip(after.capabilities.iter())
        .filter(|(b, a)| b.allowed != a.allowed || b.source != a.source)
        .map(|(b, a)| CapabilityDiffEntry {
            capability: a.id,
            before_allowed: b.allowed,
            after_allowed: a.allowed,
            before_source: b.source,
            after_source: a.source,
        })
        .collect()
}

// =========================================================== Persistence

/// Fail-closed parser for `tenant_settings.governance_policy`.
/// Empty JSON object `{}` yields defaults; malformed/corrupted JSON returns an error!
pub fn parse_org_governance_policy(raw: serde_json::Value) -> Result<OrgGovernancePolicy> {
    if raw.as_object().is_some_and(|o| o.is_empty()) {
        return Ok(OrgGovernancePolicy::default());
    }
    let parsed: OrgGovernancePolicy = serde_json::from_value(raw).map_err(|e| {
        Error::internal(anyhow::anyhow!(
            "stored organization governance policy is unreadable (fail-closed): {e}"
        ))
    })?;
    parsed.normalized()
}

/// Fail-closed parser for `user_permission_overrides.overrides`.
/// Empty JSON object `{}` yields empty overrides; malformed/corrupted JSON returns an error!
pub fn parse_user_overrides(raw: serde_json::Value) -> Result<UserPermissionOverrides> {
    if raw.as_object().is_some_and(|o| o.is_empty()) {
        return Ok(UserPermissionOverrides::default());
    }
    let parsed: UserPermissionOverrides = serde_json::from_value(raw).map_err(|e| {
        Error::internal(anyhow::anyhow!(
            "stored user permission overrides are unreadable (fail-closed): {e}"
        ))
    })?;
    parsed.normalized()
}

pub async fn load_org_governance_policy(tx: &mut Tx, tenant: TenantId) -> Result<OrgGovernancePolicy> {
    let row = sqlx::query("SELECT governance_policy FROM tenant_settings WHERE tenant_id = $1")
        .bind(tenant.0)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else {
        return Ok(OrgGovernancePolicy::default());
    };
    parse_org_governance_policy(row.get("governance_policy"))
}

pub async fn save_org_governance_policy(
    tx: &mut Tx,
    admin: &Principal,
    policy: &OrgGovernancePolicy,
) -> Result<OrgGovernancePolicy> {
    admin.require(Permission::AdminManage)?;
    admin.require_interactive()?;
    let normalized = policy.normalized()?;
    let before = load_org_governance_policy(tx, admin.tenant_id).await?;
    crate::policy::store_defaults(tx, admin.tenant_id).await?;
    sqlx::query(
        "UPDATE tenant_settings SET governance_policy = $2, updated_at = now() WHERE tenant_id = $1",
    )
    .bind(admin.tenant_id.0)
    .bind(sqlx::types::Json(&normalized))
    .execute(&mut **tx)
    .await?;
    audit::append(
        tx,
        admin,
        "governance_policy.updated",
        "tenant_settings:governance_policy",
        serde_json::json!({ "before": before, "after": normalized }),
    )
    .await?;
    Ok(normalized)
}

pub async fn load_user_overrides(
    tx: &mut Tx,
    tenant: TenantId,
    user_id: UserId,
) -> Result<UserPermissionOverrides> {
    let row = sqlx::query(
        "SELECT overrides FROM user_permission_overrides WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant.0)
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(UserPermissionOverrides::default());
    };
    parse_user_overrides(row.get("overrides"))
}

pub async fn load_all_user_overrides(
    tx: &mut Tx,
    tenant: TenantId,
) -> Result<BTreeMap<Uuid, UserPermissionOverrides>> {
    let rows = sqlx::query(
        "SELECT user_id, overrides FROM user_permission_overrides WHERE tenant_id = $1",
    )
    .bind(tenant.0)
    .fetch_all(&mut **tx)
    .await?;
    let mut map = BTreeMap::new();
    for r in rows {
        let uid: Uuid = r.get("user_id");
        let parsed = parse_user_overrides(r.get("overrides"))?;
        map.insert(uid, parsed);
    }
    Ok(map)
}

pub async fn save_user_overrides(
    tx: &mut Tx,
    tenant: TenantId,
    user_id: UserId,
    updated_by: UserId,
    overrides: &UserPermissionOverrides,
) -> Result<()> {
    if overrides.is_empty() {
        sqlx::query(
            "DELETE FROM user_permission_overrides WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.0)
        .bind(user_id.0)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO user_permission_overrides (tenant_id, user_id, overrides, updated_by, updated_at) \
             VALUES ($1, $2, $3, $4, now()) \
             ON CONFLICT (tenant_id, user_id) DO UPDATE \
             SET overrides = EXCLUDED.overrides, updated_by = EXCLUDED.updated_by, updated_at = now()",
        )
        .bind(tenant.0)
        .bind(user_id.0)
        .bind(sqlx::types::Json(overrides))
        .bind(updated_by.0)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Resolve the effective `Permission` and `Capability` sets for a user during `auth::verify_token`.
/// Fails closed if stored JSON is corrupted.
pub async fn resolve_principal_policy(
    tx: &mut Tx,
    tenant: TenantId,
    user_id: UserId,
    role: Role,
    seat_tier: SeatTier,
) -> Result<(Vec<Permission>, Vec<Capability>)> {
    let org_policy = load_org_governance_policy(tx, tenant).await?;
    let overrides = load_user_overrides(tx, tenant, user_id).await?;
    let effective = resolve_effective_policy(
        &org_policy,
        &LlmPolicy::default(),
        role,
        seat_tier,
        &overrides,
        None,
    );
    Ok((effective.effective_permissions, effective.allowed_capabilities))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_ids_and_legacy_permissions_are_complete_and_unique() {
        let mut ids = BTreeSet::new();
        for cap in Capability::ALL {
            assert!(ids.insert(cap.id()), "duplicate capability id {}", cap.id());
            assert_eq!(Capability::parse(cap.id()).unwrap(), cap);
            // Zero "Boat" branding anywhere in labels or descriptions.
            assert!(!cap.label().to_ascii_lowercase().contains("boat"));
            assert!(!cap.description().to_ascii_lowercase().contains("boat"));
        }
        for tier in SeatTier::ALL {
            assert!(!tier.label().to_ascii_lowercase().contains("boat"));
            assert!(!tier.description().to_ascii_lowercase().contains("boat"));
        }
        // Every legacy Permission round-trips through Capability.
        for perm in Permission::ALL {
            let cap = Capability::from_permission(perm);
            assert_eq!(cap.to_permission(), Some(perm));
        }
    }

    #[test]
    fn org_hard_deny_always_beats_user_allow_override_and_admin_role() {
        let org = OrgGovernancePolicy {
            hard_denied_capabilities: vec![
                Capability::ToolsShellExec,
                Capability::CollabFilesShareExternal,
            ],
            ..Default::default()
        };
        let mut overrides = UserPermissionOverrides::default();
        overrides
            .capabilities
            .insert(Capability::ToolsShellExec, OverrideDecision::Allow);
        overrides
            .capabilities
            .insert(Capability::CollabFilesShareExternal, OverrideDecision::Allow);

        let eff = resolve_effective_policy(
            &org,
            &LlmPolicy::default(),
            Role::OrgAdmin,
            SeatTier::EnterpriseFull,
            &overrides,
            None,
        );
        let shell = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::ToolsShellExec)
            .unwrap();
        assert!(!shell.allowed);
        assert_eq!(shell.source, ResolutionSource::OrgHardDeny);
        assert!(shell.org_hard_denied);
        assert_eq!(shell.user_override, Some(OverrideDecision::Allow));

        let share = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::CollabFilesShareExternal)
            .unwrap();
        assert!(!share.allowed);
        assert_eq!(share.source, ResolutionSource::OrgHardDeny);
    }

    #[test]
    fn bot_only_seat_tier_blocks_full_seat_capabilities_even_with_allow_override() {
        let mut overrides = UserPermissionOverrides::default();
        overrides
            .capabilities
            .insert(Capability::ToolsShellExec, OverrideDecision::Allow);
        overrides
            .capabilities
            .insert(Capability::AdminManage, OverrideDecision::Allow);

        let eff = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &LlmPolicy::default(),
            Role::OrgAdmin,
            SeatTier::BotOnly,
            &overrides,
            None,
        );
        let shell = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::ToolsShellExec)
            .unwrap();
        assert!(!shell.allowed);
        assert_eq!(shell.source, ResolutionSource::SeatTier);
        assert!(shell.seat_tier_blocked);

        let admin = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::AdminManage)
            .unwrap();
        assert!(!admin.allowed);
        assert_eq!(admin.source, ResolutionSource::SeatTier);

        // Bot-only allowed capabilities still work.
        let bots = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::ComputeBotsOperate)
            .unwrap();
        assert!(bots.allowed);
        assert_eq!(bots.source, ResolutionSource::RoleDefault);
    }

    #[test]
    fn user_override_allow_and_deny_override_role_defaults() {
        let mut overrides = UserPermissionOverrides::default();
        // Deny shell to an Engineer, allow GitForcePush to an Engineer.
        overrides
            .capabilities
            .insert(Capability::ToolsShellExec, OverrideDecision::Deny);
        overrides
            .capabilities
            .insert(Capability::GitForcePush, OverrideDecision::Allow);

        let eff = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &LlmPolicy::default(),
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &overrides,
            None,
        );
        let shell = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::ToolsShellExec)
            .unwrap();
        assert!(!shell.allowed);
        assert_eq!(shell.source, ResolutionSource::UserOverrideDeny);
        assert!(shell.role_default);

        let force_push = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::GitForcePush)
            .unwrap();
        assert!(force_push.allowed);
        assert_eq!(force_push.source, ResolutionSource::UserOverrideAllow);
        assert!(!force_push.role_default);
    }

    #[test]
    fn token_scopes_narrow_effective_permissions_and_never_widen() {
        let mut overrides = UserPermissionOverrides::default();
        overrides
            .capabilities
            .insert(Capability::PartsWrite, OverrideDecision::Deny);
        let scopes = Scopes::Only(vec![Permission::PartsRead, Permission::PartsWrite]);

        let eff = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &LlmPolicy::default(),
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &overrides,
            Some(&scopes),
        );
        // PartsRead: allowed by role AND in token scope -> allowed.
        assert!(eff.effective_permissions.contains(&Permission::PartsRead));
        // PartsWrite: denied by user override even though token requested it -> denied!
        assert!(!eff.effective_permissions.contains(&Permission::PartsWrite));
        // BoardsRead: allowed by role, NOT in token scope -> narrowed to denied!
        let boards = eff
            .capabilities
            .iter()
            .find(|c| c.id == Capability::BoardsRead)
            .unwrap();
        assert!(!boards.allowed);
        assert_eq!(boards.source, ResolutionSource::TokenScope);
    }

    #[test]
    fn constraints_only_narrow_never_widen() {
        let org = OrgGovernancePolicy {
            max_effort: Some(EffortCap::High),
            monthly_spend_cap_cents: Some(50_000),
            monthly_token_cap: Some(10_000_000),
            monthly_compute_credit_cap: Some(500),
            mcp_allowlist: vec!["kicad".into(), "github".into()],
            mcp_denylist: vec!["shell-remote".into()],
            web_domain_allowlist: vec!["docs.rs".into(), "github.com".into()],
            web_domain_denylist: vec!["pastebin.com".into()],
            ..Default::default()
        };
        let overrides = UserPermissionOverrides {
            capabilities: BTreeMap::new(),
            constraints: UserPolicyConstraints {
                allowed_providers: Some(vec![LlmProvider::Anthropic, LlmProvider::SelfHosted]),
                allowed_models: Some(vec!["claude-sonnet-*".into()]),
                // Tries to widen effort/spend/token/compute caps: org ceiling MUST win!
                max_effort: Some(EffortCap::Max),
                monthly_spend_cap_cents: Some(100_000),
                monthly_token_cap: Some(5_000_000), // tighter -> wins
                monthly_compute_credit_cap: Some(999),
                mcp_allowlist: Some(vec!["github".into(), "unapproved".into()]),
                mcp_denylist: vec!["linear".into()],
                web_domain_allowlist: Some(vec!["github.com".into(), "evil.test".into()]),
                web_domain_denylist: vec!["reddit.com".into()],
            },
        };
        let eff = resolve_effective_policy(
            &org,
            &LlmPolicy::default(),
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &overrides,
            None,
        );
        // SelfHosted is not in default LlmPolicy -> dropped by intersection.
        assert_eq!(eff.constraints.allowed_providers, vec![LlmProvider::Anthropic]);
        assert_eq!(eff.constraints.max_effort, Some(EffortCap::High));
        assert_eq!(eff.constraints.monthly_spend_cap_cents, Some(50_000));
        assert_eq!(eff.constraints.monthly_token_cap, Some(5_000_000));
        assert_eq!(eff.constraints.monthly_compute_credit_cap, Some(500));
        assert_eq!(eff.constraints.mcp_allowlist, Some(vec!["github".into()]));
        assert_eq!(
            eff.constraints.mcp_denylist,
            vec!["linear".to_string(), "shell-remote".to_string()]
        );
        assert_eq!(
            eff.constraints.web_domain_allowlist,
            Some(vec!["github.com".into()])
        );
        assert_eq!(
            eff.constraints.web_domain_denylist,
            vec!["pastebin.com".to_string(), "reddit.com".to_string()]
        );
    }

    #[test]
    fn corrupted_json_and_org_hard_deny_admin_fail_closed() {
        assert!(parse_org_governance_policy(serde_json::json!({ "unknownField": true })).is_err());
        assert!(parse_user_overrides(serde_json::json!({ "capabilities": { "not.a.cap": "allow" } })).is_err());
        assert!(parse_user_overrides(serde_json::json!("corrupted")).is_err());

        let bad_org = OrgGovernancePolicy {
            hard_denied_capabilities: vec![Capability::AdminManage],
            ..Default::default()
        };
        assert!(bad_org.normalized().is_err());
    }

    #[test]
    fn privileges_dropped_detects_capability_and_quota_tightening() {
        let base = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &LlmPolicy::default(),
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &UserPermissionOverrides::default(),
            None,
        );
        let mut denied = UserPermissionOverrides::default();
        denied
            .capabilities
            .insert(Capability::GitPush, OverrideDecision::Deny);
        let tighter = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &LlmPolicy::default(),
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &denied,
            None,
        );
        assert!(privileges_dropped(&base, &tighter));
        assert!(!privileges_dropped(&tighter, &base));

        // Narrowing providers, models, MCP allow/deny, or web allow/deny MUST trigger privileges_dropped.
        for mut_fn in [
            |c: &mut UserPolicyConstraints| c.allowed_providers = Some(vec![LlmProvider::Anthropic]),
            |c: &mut UserPolicyConstraints| c.allowed_models = Some(vec!["claude-sonnet-*".into()]),
            |c: &mut UserPolicyConstraints| c.mcp_allowlist = Some(vec!["kicad".into()]),
            |c: &mut UserPolicyConstraints| c.mcp_denylist = vec!["shell-remote".into()],
            |c: &mut UserPolicyConstraints| c.web_domain_allowlist = Some(vec!["docs.rs".into()]),
            |c: &mut UserPolicyConstraints| c.web_domain_denylist = vec!["pastebin.com".into()],
        ] {
            let mut ov = UserPermissionOverrides::default();
            mut_fn(&mut ov.constraints);
            let narrowed = resolve_effective_policy(
                &OrgGovernancePolicy::default(),
                &LlmPolicy::default(),
                Role::Engineer,
                SeatTier::EnterpriseFull,
                &ov,
                None,
            );
            assert!(privileges_dropped(&base, &narrowed));
        }
    }

    #[test]
    fn zdr_and_external_providers_capability_filter_effective_providers() {
        let llm = LlmPolicy {
            providers: vec![
                crate::policy::ProviderRule {
                    provider: LlmProvider::Anthropic,
                    models: vec!["*".into()],
                    zdr: true,
                    base_url: None,
                },
                crate::policy::ProviderRule {
                    provider: LlmProvider::Openai,
                    models: vec!["*".into()],
                    zdr: false,
                    base_url: None,
                },
                crate::policy::ProviderRule {
                    provider: LlmProvider::SelfHosted,
                    models: vec!["*".into()],
                    zdr: true,
                    base_url: Some("https://llm.corp.internal".into()),
                },
            ],
            zdr_required: true,
            allow_external_mcp: false,
            monthly_budget_cents: None,
        };
        // ZDR required drops non-ZDR OpenAI from effective allowed_providers.
        let eff_zdr = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &llm,
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &UserPermissionOverrides::default(),
            None,
        );
        assert_eq!(
            eff_zdr.constraints.allowed_providers,
            vec![LlmProvider::Anthropic, LlmProvider::SelfHosted]
        );

        // Denying AiModelsExternalProviders restricts allowed_providers to SelfHosted only.
        let mut no_ext = UserPermissionOverrides::default();
        no_ext
            .capabilities
            .insert(Capability::AiModelsExternalProviders, OverrideDecision::Deny);
        let eff_local = resolve_effective_policy(
            &OrgGovernancePolicy::default(),
            &llm,
            Role::Engineer,
            SeatTier::EnterpriseFull,
            &no_ext,
            None,
        );
        assert_eq!(eff_local.constraints.allowed_providers, vec![LlmProvider::SelfHosted]);
    }

    #[test]
    fn governance_policy_tightened_detects_all_tightening_dimensions() {
        let base = OrgGovernancePolicy::default();
        assert!(!governance_policy_tightened(&base, &base));

        let mut p1 = base.clone();
        p1.max_effort = Some(EffortCap::High);
        assert!(governance_policy_tightened(&base, &p1));

        let mut p2 = base.clone();
        p2.monthly_spend_cap_cents = Some(10_000);
        assert!(governance_policy_tightened(&base, &p2));

        let mut p3 = base.clone();
        p3.web_domain_denylist = vec!["pastebin.com".into()];
        assert!(governance_policy_tightened(&base, &p3));

        let mut p4 = base.clone();
        p4.mcp_allowlist = vec!["kicad".into()];
        assert!(governance_policy_tightened(&base, &p4));
    }

    #[test]
    fn seat_tier_accepts_full_alias_in_json() {
        let t: SeatTier = serde_json::from_str("\"full\"").unwrap();
        assert_eq!(t, SeatTier::EnterpriseFull);
        let t2: SeatTier = serde_json::from_str("\"enterprise_full\"").unwrap();
        assert_eq!(t2, SeatTier::EnterpriseFull);
        let t3: SeatTier = serde_json::from_str("\"bot_only\"").unwrap();
        assert_eq!(t3, SeatTier::BotOnly);
    }
}
