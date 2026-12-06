//! Roles, permissions and the authenticated principal.

use crate::{Error, Result, TenantId, UserId};
use serde::{Deserialize, Serialize};

/// The five org roles of the spec (§3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    OrgAdmin,
    Engineer,
    Librarian,
    Purchasing,
    ExternalReviewer,
}

impl Role {
    pub const ALL: [Role; 5] =
        [Role::OrgAdmin, Role::Engineer, Role::Librarian, Role::Purchasing, Role::ExternalReviewer];

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::OrgAdmin => "org_admin",
            Role::Engineer => "engineer",
            Role::Librarian => "librarian",
            Role::Purchasing => "purchasing",
            Role::ExternalReviewer => "external_reviewer",
        }
    }

    pub fn parse(s: &str) -> Result<Role> {
        Role::ALL
            .into_iter()
            .find(|r| r.as_str() == s)
            .ok_or_else(|| Error::invalid("unknown role"))
    }

    /// What this role may do. The table is the single source of truth: no
    /// handler compares roles directly.
    pub fn permissions(&self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Role::OrgAdmin => &Permission::ALL,
            Role::Engineer => &[
                PartsRead, PartsWrite, BoardsRead, BoardsComment, BoardsWrite, OrdersRead,
                OrdersWrite, VmUse, LlmUse, SecretsRead, BotsOperate,
            ],
            Role::Librarian => &[
                PartsRead, PartsWrite, PartsRelease, BoardsRead, BoardsComment, VmUse, LlmUse, SecretsRead,
            ],
            Role::Purchasing => &[
                PartsRead, BoardsRead, BoardsComment, OrdersRead, OrdersWrite, OrdersApprove,
                MailManage, SecretsRead,
            ],
            Role::ExternalReviewer => &[BoardsRead, BoardsComment],
        }
    }

    pub fn has(&self, p: Permission) -> bool {
        self.permissions().contains(&p)
    }
}

/// A capability checked by a handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read the private part library (includes the KiCad HTTP library).
    PartsRead,
    /// Create and edit draft parts, symbols and footprints.
    PartsWrite,
    /// Move parts through review to Released / Obsolete.
    PartsRelease,
    BoardsRead,
    /// Pin review comments; the only write an external reviewer has.
    BoardsComment,
    /// Push revisions, manage ECOs.
    BoardsWrite,
    OrdersRead,
    /// Draft orders and request quotes.
    OrdersWrite,
    /// Approve purchase orders.
    OrdersApprove,
    /// Connect mailboxes, read the order mail ledger.
    MailManage,
    /// Stripe subscription, seats, invoices.
    BillingManage,
    /// Connect to one's own assigned cloud workspace / MicroVM.
    VmUse,
    /// Create, assign, stop and delete cloud workspaces / MicroVMs.
    VmManage,
    /// Call LLM providers through the org policy.
    LlmUse,
    /// Users, roles, SSO, LLM policy, approval gates, key rotation.
    AdminManage,
    AuditRead,
    /// Keep personal secrets in the vault and reveal the org secrets shared
    /// with one's role.
    SecretsRead,
    /// Create, rotate, share and delete org secrets.
    SecretsManage,
    /// Publish and edit shared org bots.
    BotsManage,
    /// Start, stop, and move shared org bots.
    BotsOperate,
    /// Grant or revoke org bot capability grants (OrgAdmin, browser session only).
    BotsGrant,
}

impl Permission {
    pub const ALL: [Permission; 21] = [
        Permission::PartsRead,
        Permission::PartsWrite,
        Permission::PartsRelease,
        Permission::BoardsRead,
        Permission::BoardsComment,
        Permission::BoardsWrite,
        Permission::OrdersRead,
        Permission::OrdersWrite,
        Permission::OrdersApprove,
        Permission::MailManage,
        Permission::BillingManage,
        Permission::VmUse,
        Permission::VmManage,
        Permission::LlmUse,
        Permission::AdminManage,
        Permission::AuditRead,
        Permission::SecretsRead,
        Permission::SecretsManage,
        Permission::BotsManage,
        Permission::BotsOperate,
        Permission::BotsGrant,
    ];

    /// The scope string used in tokens, e.g. `parts:read`.
    pub fn scope(&self) -> &'static str {
        match self {
            Permission::PartsRead => "parts:read",
            Permission::PartsWrite => "parts:write",
            Permission::PartsRelease => "parts:release",
            Permission::BoardsRead => "boards:read",
            Permission::BoardsComment => "boards:comment",
            Permission::BoardsWrite => "boards:write",
            Permission::OrdersRead => "orders:read",
            Permission::OrdersWrite => "orders:write",
            Permission::OrdersApprove => "orders:approve",
            Permission::MailManage => "mail:manage",
            Permission::BillingManage => "billing:manage",
            Permission::VmUse => "vm:use",
            Permission::VmManage => "vm:manage",
            Permission::LlmUse => "llm:use",
            Permission::AdminManage => "admin:manage",
            Permission::AuditRead => "audit:read",
            Permission::SecretsRead => "secrets:read",
            Permission::SecretsManage => "secrets:manage",
            Permission::BotsManage => "bots:manage",
            Permission::BotsOperate => "bots:operate",
            Permission::BotsGrant => "bots:grant",
        }
    }

    pub fn from_scope(s: &str) -> Option<Permission> {
        Permission::ALL.into_iter().find(|p| p.scope() == s)
    }
}

/// How the caller proved who they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// Browser session cookie, issued after SSO. The only kind that counts as
    /// "a human at the keyboard" for approvals.
    Session,
    /// A user API token (desktop app, scripts, agents).
    UserToken,
    /// A narrow device token (e.g. KiCad's HTTP library config).
    DeviceToken,
}

impl AuthKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthKind::Session => "user",
            AuthKind::UserToken => "token",
            AuthKind::DeviceToken => "device",
        }
    }
}

/// Token scopes: everything the role allows, or an explicit subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scopes {
    All,
    Only(Vec<Permission>),
}

impl Scopes {
    pub fn parse(raw: &[String]) -> Scopes {
        if raw.iter().any(|s| s == "*") {
            return Scopes::All;
        }
        // Unknown scope strings grant nothing.
        Scopes::Only(raw.iter().filter_map(|s| Permission::from_scope(s)).collect())
    }

    pub fn to_strings(&self) -> Vec<String> {
        match self {
            Scopes::All => vec!["*".into()],
            Scopes::Only(ps) => ps.iter().map(|p| p.scope().to_string()).collect(),
        }
    }

    pub fn allows(&self, p: Permission) -> bool {
        match self {
            Scopes::All => true,
            Scopes::Only(ps) => ps.contains(&p),
        }
    }
}

/// The verified caller. Built only by [`crate::auth`]; the tenant in here is the
/// only tenant a request may touch.
#[derive(Clone)]
pub struct Principal {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub role: Role,
    pub seat_tier: crate::SeatTier,
    pub email: String,
    pub auth: AuthKind,
    pub scopes: Scopes,
    /// Effective permissions resolved from org hard-deny, seat tier, per-user
    /// overrides, and role defaults. Always populated by `auth::verify_token`;
    /// `None` falls back to `role.has(p)` only for in-memory test fixtures.
    pub effective_permissions: Option<Vec<Permission>>,
    /// Effective granular capabilities resolved alongside `effective_permissions`.
    pub effective_capabilities: Option<Vec<crate::user_policy::Capability>>,
    /// The `auth_tokens.id` of the credential used.
    pub token_id: uuid::Uuid,
}

// The e-mail address is personal data: keep it out of logs and spans.
impl std::fmt::Debug for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Principal")
            .field("tenant_id", &self.tenant_id)
            .field("user_id", &self.user_id)
            .field("role", &self.role)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl Principal {
    /// Effective policy allows it AND the credential's scopes allow it.
    pub fn can(&self, p: Permission) -> bool {
        let allowed_by_policy = match &self.effective_permissions {
            Some(perms) => perms.contains(&p),
            None => self.role.has(p),
        };
        allowed_by_policy && self.scopes.allows(p)
    }

    pub fn require(&self, p: Permission) -> Result<()> {
        if self.can(p) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }

    /// Check a granular capability against the resolved effective capabilities
    /// (and narrow by token scopes if the capability maps to a legacy Permission).
    pub fn can_capability(&self, cap: crate::user_policy::Capability) -> bool {
        let allowed_by_policy = match &self.effective_capabilities {
            Some(caps) => caps.contains(&cap),
            None => {
                if self.seat_tier == crate::SeatTier::BotOnly && cap.requires_full_seat() {
                    false
                } else {
                    crate::user_policy::Capability::role_default(self.role, cap)
                }
            }
        };
        if !allowed_by_policy {
            return false;
        }
        match cap.to_permission() {
            Some(p) => self.scopes.allows(p),
            None => true,
        }
    }

    pub fn require_capability(&self, cap: crate::user_policy::Capability) -> Result<()> {
        if self.can_capability(cap) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }

    /// For actions that need a person, not an agent holding a token.
    pub fn require_interactive(&self) -> Result<()> {
        if self.auth == AuthKind::Session {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(role: Role, scopes: Scopes) -> Principal {
        Principal {
            tenant_id: TenantId::new(),
            user_id: UserId::new(),
            role,
            seat_tier: crate::SeatTier::EnterpriseFull,
            email: "a@example.com".into(),
            auth: AuthKind::UserToken,
            scopes,
            effective_permissions: None,
            effective_capabilities: None,
            token_id: uuid::Uuid::new_v4(),
        }
    }

    #[test]
    fn role_strings_round_trip() {
        for r in Role::ALL {
            assert_eq!(Role::parse(r.as_str()).unwrap(), r);
        }
        assert!(Role::parse("root").is_err());
    }

    #[test]
    fn scope_strings_round_trip_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for p in Permission::ALL {
            assert_eq!(Permission::from_scope(p.scope()), Some(p));
            assert!(seen.insert(p.scope()));
        }
    }

    #[test]
    fn external_reviewer_can_only_read_and_comment_on_boards() {
        let allowed: Vec<_> =
            Permission::ALL.into_iter().filter(|p| Role::ExternalReviewer.has(*p)).collect();
        assert_eq!(allowed, vec![Permission::BoardsRead, Permission::BoardsComment]);
    }

    #[test]
    fn only_admin_holds_admin_permissions() {
        for r in Role::ALL {
            let admin = r == Role::OrgAdmin;
            for p in [
                Permission::AdminManage,
                Permission::AuditRead,
                Permission::BillingManage,
                Permission::VmManage,
                Permission::SecretsManage,
                Permission::BotsManage,
            ] {
                assert_eq!(r.has(p), admin, "{r:?} {p:?}");
            }
        }
        assert!(!Role::Engineer.has(Permission::OrdersApprove));
        assert!(!Role::Engineer.has(Permission::PartsRelease));
        assert!(!Role::Purchasing.has(Permission::PartsWrite));
    }

    #[test]
    fn scopes_narrow_but_never_widen() {
        let p = principal(Role::Engineer, Scopes::Only(vec![Permission::PartsRead]));
        assert!(p.can(Permission::PartsRead));
        assert!(!p.can(Permission::PartsWrite));
        // A scope the role lacks grants nothing.
        let p = principal(Role::ExternalReviewer, Scopes::Only(vec![Permission::AdminManage]));
        assert!(!p.can(Permission::AdminManage));
        // Unknown scope strings are dropped.
        assert_eq!(Scopes::parse(&["nope".into()]), Scopes::Only(vec![]));
        assert_eq!(Scopes::parse(&["*".into()]), Scopes::All);
    }

    #[test]
    fn debug_hides_email() {
        let p = principal(Role::Engineer, Scopes::All);
        assert!(!format!("{p:?}").contains("example.com"));
    }

    #[test]
    fn require_capability_enforces_effective_capabilities_and_seat_tier() {
        use crate::user_policy::Capability;
        let mut p = principal(Role::Engineer, Scopes::All);
        assert!(p.require_capability(Capability::ToolsMcpRegisterPersonal).is_ok());
        assert!(p.require_capability(Capability::AuditExport).is_err());

        // Explicit effective_capabilities overrides role defaults.
        p.effective_capabilities = Some(vec![Capability::AuditExport]);
        assert!(p.require_capability(Capability::AuditExport).is_ok());
        assert!(p.require_capability(Capability::ToolsMcpRegisterPersonal).is_err());

        // BotOnly seat tier blocks full-seat capabilities even when effective_capabilities is None.
        p.effective_capabilities = None;
        p.seat_tier = crate::SeatTier::BotOnly;
        assert!(p.require_capability(Capability::ToolsSkillsInstall).is_err());
        assert!(p.require_capability(Capability::ComputeBotsOperate).is_ok());
    }
}
