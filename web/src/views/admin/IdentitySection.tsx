import React, { useState } from "react";
import { apiRequest } from "../../api/client";
import { api } from "../../api/endpoints";
import { Empty, Panel, Status } from "../../components/ui";
import { useSession } from "../../context/SessionContext";
import { fmtTime, personName } from "../../lib/format";
import { CredentialsPanel } from "./CredentialsPanel";
import type {
  IdpConfig,
  IdpProviderKind,
  NewIdpRequest,
  OrgUser,
  Role,
} from "../../types/domain";

const IDP_LABEL: Record<IdpProviderKind, string> = {
  google: "Google Workspace",
  microsoft: "Microsoft Entra ID",
  oidc: "OpenID Connect",
  saml: "SAML 2.0",
};

const ROLE_OPTIONS: Array<[Role, string]> = [
  ["org_admin", "Org Admin"],
  ["engineer", "Engineer"],
  ["librarian", "Librarian"],
  ["purchasing", "Purchasing"],
  ["external_reviewer", "External Reviewer"],
];

const message = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message : fallback;

const splitDomains = (raw: string) =>
  raw
    .split(/[\s,]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

/** Admin → SSO & RBAC: identity providers and the member list, with the flows that change them. */
export const IdentitySection: React.FC = () => {
  const {
    principal,
    sandboxMode,
    users,
    setUsers,
    idps,
    setIdps,
    notify,
    recordAudit,
  } = useSession();

  // ---- members -----------------------------------------------------------
  const [inviting, setInviting] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [inviteRole, setInviteRole] = useState<Role>("engineer");
  const [busy, setBusy] = useState(false);
  // Removing a member or a provider asks once more, in the row itself.
  const [confirming, setConfirming] = useState<string | null>(null);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    const email = inviteEmail.trim().toLowerCase();
    if (!email) return;
    setBusy(true);
    try {
      if (sandboxMode) {
        const created: OrgUser = {
          id: `user-${Date.now().toString(36)}`,
          email,
          displayName: inviteName.trim(),
          role: inviteRole,
          status: "invited",
          lastLoginAt: null,
        };
        setUsers((prev) => [...prev, created]);
        recordAudit("user.invited", created.email);
        notify("success", `${created.email} invited.`);
      } else {
        // A single-use, 7-day link is e-mailed; the member is pre-provisioned
        // so org SSO with the same address works too.
        const inv = await apiRequest<{
          userId: string;
          email: string;
          acceptUrl: string;
          emailSent: boolean;
        }>("/v1/admin/invitations", {
          method: "POST",
          body: { email, role: inviteRole },
        });
        const created: OrgUser = {
          id: inv.userId,
          email: inv.email,
          displayName: "",
          role: inviteRole,
          status: "invited",
          lastLoginAt: null,
        };
        setUsers((prev) => [
          ...prev.filter((u) => u.id !== created.id),
          created,
        ]);
        recordAudit("invitation.created", inv.email);
        if (inv.emailSent) {
          notify("success", `Invitation e-mailed to ${inv.email}.`);
        } else {
          let copied = false;
          try {
            await navigator.clipboard.writeText(inv.acceptUrl);
            copied = true;
          } catch {
            copied = false;
          }
          notify(
            "success",
            copied
              ? `Invitation created for ${inv.email}; e-mail is not set up, so the link was copied to your clipboard.`
              : `Invitation created for ${inv.email}; e-mail is not set up. Share this link: ${inv.acceptUrl}`,
          );
        }
      }
      setInviteEmail("");
      setInviteName("");
      setInviting(false);
    } catch (err) {
      notify("error", message(err, "Could not invite the member"));
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (userId: string, role: Role) => {
    try {
      const updated = sandboxMode
        ? null
        : await api.updateUserRole(userId, role);
      setUsers((prev) =>
        prev.map((u) =>
          u.id === userId ? { ...u, ...(updated ?? {}), role } : u,
        ),
      );
      recordAudit("user.role_changed", `${userId} -> ${role}`);
      notify("success", "Role updated. The member’s API tokens were revoked.");
    } catch (err) {
      notify("error", message(err, "Could not change the role"));
    }
  };

  const handleStatus = async (
    user: OrgUser,
    status: "active" | "suspended",
  ) => {
    try {
      const updated = sandboxMode
        ? null
        : await api.setUserStatus(user.id, status);
      setUsers((prev) =>
        prev.map((u) =>
          u.id === user.id ? { ...u, ...(updated ?? {}), status } : u,
        ),
      );
      recordAudit("user.status_changed", `${user.email} -> ${status}`);
      notify(
        "success",
        status === "suspended"
          ? `${user.email} suspended. Their sessions and tokens are revoked.`
          : `${user.email} reactivated.`,
      );
    } catch (err) {
      notify("error", message(err, "Could not change the member’s status"));
    }
  };

  const handleRemoveUser = async (user: OrgUser) => {
    try {
      if (!sandboxMode) await api.deleteUser(user.id);
      setUsers((prev) => prev.filter((u) => u.id !== user.id));
      recordAudit("user.deleted", user.email);
      notify("success", `${user.email} removed from the organization.`);
    } catch (err) {
      notify("error", message(err, "Could not remove the member"));
    } finally {
      setConfirming(null);
    }
  };

  // ---- identity providers --------------------------------------------------
  const [addingIdp, setAddingIdp] = useState(false);
  const [kind, setKind] = useState<IdpProviderKind>("google");
  const [idpName, setIdpName] = useState("");
  const [directoryId, setDirectoryId] = useState("");
  const [issuer, setIssuer] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [domains, setDomains] = useState("");
  const [samlEntityId, setSamlEntityId] = useState("");
  const [samlSsoUrl, setSamlSsoUrl] = useState("");
  const [samlCert, setSamlCert] = useState("");
  const [autoProvision, setAutoProvision] = useState(false);
  const [defaultRole, setDefaultRole] = useState<Role>("engineer");

  const resetIdpForm = () => {
    setIdpName("");
    setDirectoryId("");
    setIssuer("");
    setClientId("");
    setClientSecret("");
    setDomains("");
    setSamlEntityId("");
    setSamlSsoUrl("");
    setSamlCert("");
    setAutoProvision(false);
    setDefaultRole("engineer");
  };

  const handleAddIdp = async (e: React.FormEvent) => {
    e.preventDefault();
    const allowedDomains = splitDomains(domains);
    const req: NewIdpRequest = {
      provider: kind,
      displayName: idpName.trim() || IDP_LABEL[kind],
      enabled: true,
      allowedDomains,
      autoProvision,
      defaultRole,
    };
    if (kind === "google" || kind === "microsoft")
      req.directoryId = directoryId.trim();
    if (kind === "oidc") req.issuer = issuer.trim();
    if (kind !== "saml") {
      req.clientId = clientId.trim();
      req.clientSecret = clientSecret;
    } else {
      req.samlEntityId = samlEntityId.trim();
      req.samlSsoUrl = samlSsoUrl.trim();
      req.samlCertPem = samlCert.trim();
    }
    setBusy(true);
    try {
      const created: IdpConfig = sandboxMode
        ? {
            id: `idp-${Date.now().toString(36)}`,
            provider: kind,
            displayName: req.displayName,
            domain:
              allowedDomains[0] ??
              (kind === "google" ? (req.directoryId ?? "") : ""),
            enabled: true,
            enforcedSso: true,
          }
        : await api.createIdp(req);
      setIdps((prev) => [...prev, created]);
      recordAudit("idp.created", created.displayName ?? created.provider);
      notify(
        "success",
        `${created.displayName ?? IDP_LABEL[kind]} added. Members can sign in with it now.`,
      );
      resetIdpForm();
      setAddingIdp(false);
    } catch (err) {
      notify("error", message(err, "Could not add the identity provider"));
    } finally {
      // The secret never outlives the request in page state.
      setClientSecret("");
      setBusy(false);
    }
  };

  const handleRemoveIdp = async (idp: IdpConfig) => {
    try {
      if (!sandboxMode) await api.deleteIdp(idp.id);
      setIdps((prev) => prev.filter((i) => i.id !== idp.id));
      recordAudit("idp.deleted", idp.displayName ?? idp.provider);
      notify(
        "success",
        `${idp.displayName ?? IDP_LABEL[idp.provider]} removed.`,
      );
    } catch (err) {
      notify("error", message(err, "Could not remove the identity provider"));
    } finally {
      setConfirming(null);
    }
  };

  const roleSelect = (
    value: Role,
    onChange: (r: Role) => void,
    label: string,
    admin = true,
  ) => (
    <select
      aria-label={label}
      className="select auto"
      value={value}
      onChange={(e) => onChange(e.target.value as Role)}
    >
      {ROLE_OPTIONS.filter(([id]) => admin || id !== "org_admin").map(
        ([id, text]) => (
          <option key={id} value={id}>
            {text}
          </option>
        ),
      )}
    </select>
  );

  return (
    <>
      <Panel
        title="Identity providers"
        meta={idps.length || undefined}
        actions={
          !addingIdp && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setAddingIdp(true)}
            >
              Add provider
            </button>
          )
        }
      >
        {addingIdp && (
          <form
            className="panel-body stack inset-form"
            onSubmit={(e) => void handleAddIdp(e)}
          >
            <div className="form-grid three">
              <label className="field">
                <span className="field-cap">Protocol</span>
                <select
                  className="select"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as IdpProviderKind)}
                >
                  {(Object.keys(IDP_LABEL) as IdpProviderKind[]).map((id) => (
                    <option key={id} value={id}>
                      {IDP_LABEL[id]}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span className="field-cap">Display name</span>
                <input
                  className="input"
                  maxLength={100}
                  placeholder={IDP_LABEL[kind]}
                  value={idpName}
                  onChange={(e) => setIdpName(e.target.value)}
                />
              </label>
              {(kind === "google" || kind === "microsoft") && (
                <label className="field">
                  <span className="field-cap">
                    {kind === "google"
                      ? "Workspace domain *"
                      : "Entra tenant ID *"}
                  </span>
                  <input
                    className="input mono"
                    required
                    placeholder={
                      kind === "google"
                        ? "example.com"
                        : "00000000-0000-0000-0000-000000000000"
                    }
                    value={directoryId}
                    onChange={(e) => setDirectoryId(e.target.value)}
                  />
                </label>
              )}
              {kind === "oidc" && (
                <label className="field">
                  <span className="field-cap">Issuer URL *</span>
                  <input
                    className="input mono"
                    type="url"
                    required
                    placeholder="https://id.example.com"
                    value={issuer}
                    onChange={(e) => setIssuer(e.target.value)}
                  />
                </label>
              )}
              {kind === "saml" && (
                <label className="field">
                  <span className="field-cap">IdP entity ID *</span>
                  <input
                    className="input mono"
                    required
                    value={samlEntityId}
                    onChange={(e) => setSamlEntityId(e.target.value)}
                  />
                </label>
              )}
            </div>

            {kind !== "saml" ? (
              <div className="form-grid two">
                <label className="field">
                  <span className="field-cap">Client ID *</span>
                  <input
                    className="input mono"
                    required
                    autoComplete="off"
                    value={clientId}
                    onChange={(e) => setClientId(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span className="field-cap">Client secret *</span>
                  <input
                    className="input mono"
                    type="password"
                    required
                    autoComplete="new-password"
                    value={clientSecret}
                    onChange={(e) => setClientSecret(e.target.value)}
                  />
                  <span className="field-hint">
                    Encrypted at rest, never shown again.
                  </span>
                </label>
              </div>
            ) : (
              <>
                <label className="field">
                  <span className="field-cap">IdP sign-on URL *</span>
                  <input
                    className="input mono"
                    type="url"
                    required
                    placeholder="https://idp.example.com/sso/saml"
                    value={samlSsoUrl}
                    onChange={(e) => setSamlSsoUrl(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span className="field-cap">
                    IdP signing certificate (PEM) *
                  </span>
                  <textarea
                    className="textarea mono"
                    required
                    rows={4}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    value={samlCert}
                    onChange={(e) => setSamlCert(e.target.value)}
                  />
                </label>
              </>
            )}

            <div className="form-grid three">
              <label className="field span-2">
                <span className="field-cap">
                  Allowed e-mail domains
                  {kind === "oidc" || kind === "saml" ? " *" : ""}
                </span>
                <input
                  className="input mono"
                  required={kind === "oidc" || kind === "saml"}
                  placeholder="example.com, example.org"
                  value={domains}
                  onChange={(e) => setDomains(e.target.value)}
                />
                <span className="field-hint">
                  Only these domains can sign in.
                </span>
              </label>
              <label className="field">
                <span className="field-cap">New members</span>
                <select
                  className="select"
                  aria-label="New members"
                  value={autoProvision ? "auto" : "invite"}
                  onChange={(e) => setAutoProvision(e.target.value === "auto")}
                >
                  <option value="invite">Invited only</option>
                  <option value="auto">Join on first sign-in</option>
                </select>
              </label>
            </div>
            {autoProvision && (
              <label className="field">
                <span className="field-cap">
                  Role for members who join on first sign-in
                </span>
                {roleSelect(defaultRole, setDefaultRole, "Default role", false)}
              </label>
            )}

            <div className="row">
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={busy}
              >
                Add provider
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  resetIdpForm();
                  setAddingIdp(false);
                }}
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        {idps.length === 0 ? (
          !addingIdp && (
            <Empty
              title="No identity provider configured"
              icon="people"
              variant="compact"
              actions={
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => setAddingIdp(true)}
                >
                  Add provider
                </button>
              }
            >
              Configure Google Workspace, Entra ID, OIDC, or SAML 2.0.
            </Empty>
          )
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Domain</th>
                  {idps.some((i) => i.redirectUri) && (
                    <th>Redirect URI to register</th>
                  )}
                  <th>State</th>
                  <th className="r">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {idps.map((idp) => (
                  <tr key={idp.id} className={idp.enabled ? "" : "off"}>
                    <td>
                      <div className="cell-main">
                        {idp.displayName ??
                          IDP_LABEL[idp.provider] ??
                          idp.provider}
                      </div>
                      <div className="cell-sub">
                        {idp.provider}
                        {idp.autoProvision
                          ? " · joins on first sign-in"
                          : " · invited members only"}
                      </div>
                    </td>
                    <td className="break">
                      {idp.domain || <span className="faint">any</span>}
                    </td>
                    {idps.some((i) => i.redirectUri) && (
                      <td className="mono sm break">
                        {idp.redirectUri ?? <span className="faint">—</span>}
                      </td>
                    )}
                    <td>
                      <Status tone={idp.enabled ? "ok" : "idle"}>
                        {idp.enabled ? "enabled" : "disabled"}
                      </Status>
                    </td>
                    <td className="r shrink">
                      {confirming === idp.id ? (
                        <span className="row tight nowrap end">
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => void handleRemoveIdp(idp)}
                          >
                            Remove provider
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setConfirming(null)}
                          >
                            Keep
                          </button>
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          aria-label={`Remove ${idp.displayName ?? idp.provider}`}
                          onClick={() => setConfirming(idp.id)}
                        >
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        title="Members & roles"
        meta={users.length || undefined}
        actions={
          !inviting && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setInviting(true)}
            >
              Invite member
            </button>
          )
        }
      >
        {inviting && (
          <form
            className="panel-body stack inset-form"
            onSubmit={(e) => void handleInvite(e)}
          >
            <div className="form-grid three">
              <label className="field">
                <span className="field-cap">Work e-mail *</span>
                <input
                  className="input mono"
                  type="email"
                  required
                  autoFocus
                  placeholder="name@example.com"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-cap">Name</span>
                <input
                  className="input"
                  maxLength={200}
                  value={inviteName}
                  onChange={(e) => setInviteName(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-cap">Role</span>
                {roleSelect(inviteRole, setInviteRole, "Invite role")}
              </label>
            </div>
            <div className="row">
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={busy || !inviteEmail.trim()}
              >
                Send invite
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setInviting(false)}
              >
                Cancel
              </button>
              <span className="field-hint">
                Pre-approves this email for SSO sign-in.
              </span>
            </div>
          </form>
        )}

        {users.length === 0 ? (
          !inviting && (
            <Empty title="No members" icon="people" variant="compact">
              Invite a member or enable auto-join on an identity provider.
            </Empty>
          )
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Status</th>
                  <th>Last sign-in</th>
                  <th>Role</th>
                  <th className="r">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const self = u.id === principal?.userId;
                  return (
                    <tr
                      key={u.id}
                      className={u.status === "suspended" ? "off" : ""}
                    >
                      <td>
                        <div className="cell-main">
                          {personName(u.displayName, u.email)}
                          {self && <span className="faint"> (you)</span>}
                        </div>
                        <div className="cell-sub break">{u.email}</div>
                      </td>
                      <td>
                        <Status
                          tone={
                            u.status === "active"
                              ? "ok"
                              : u.status === "invited"
                                ? "accent"
                                : "bad"
                          }
                        >
                          {u.status}
                        </Status>
                      </td>
                      <td className="faint nowrap">
                        {fmtTime(u.lastLoginAt, "never")}
                      </td>
                      <td className="shrink">
                        {roleSelect(
                          u.role,
                          (role) => void handleRoleChange(u.id, role),
                          `Role for ${u.email}`,
                        )}
                      </td>
                      <td className="r shrink">
                        {self ? (
                          <span className="faint sm">—</span>
                        ) : confirming === u.id ? (
                          <span className="row tight nowrap end">
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={() => void handleRemoveUser(u)}
                            >
                              Remove member
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setConfirming(null)}
                            >
                              Keep
                            </button>
                          </span>
                        ) : (
                          <span className="row tight nowrap end">
                            {u.status === "suspended" ? (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm"
                                onClick={() => void handleStatus(u, "active")}
                              >
                                Reactivate
                              </button>
                            ) : (
                              u.status === "active" && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() =>
                                    void handleStatus(u, "suspended")
                                  }
                                >
                                  Suspend
                                </button>
                              )
                            )}
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              aria-label={`Remove ${u.email}`}
                              onClick={() => setConfirming(u.id)}
                            >
                              Remove
                            </button>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <CredentialsPanel />
    </>
  );
};
