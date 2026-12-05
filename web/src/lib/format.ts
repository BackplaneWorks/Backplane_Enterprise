/** Display formatting shared by every view. Pure, no locale surprises. */

const ISO_RE = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/;

/** ISO-8601 timestamps become `YYYY-MM-DD HH:MM UTC`; anything else passes through. */
export function fmtTime(value: string | null | undefined, fallback = '—'): string {
  if (!value) return fallback;
  const m = ISO_RE.exec(value);
  return m ? `${m[1]} ${m[2]} UTC` : value;
}

/** Long digests are shown as head…tail; short ones untouched. */
export function shortHash(value: string | null | undefined): string {
  if (!value) return '—';
  return value.length > 20 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value;
}

export function usd(amount: number): string {
  return `$${amount.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

export function personName(displayName: string | null | undefined, email: string): string {
  const trimmed = displayName?.trim();
  if (trimmed) return trimmed;
  return email.split('@')[0] || email;
}

export function initials(name: string): string {
  const parts = name.split(/[\s._-]+/).filter(Boolean);
  const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2);
  return letters.toUpperCase();
}

/** `pending_approval` -> `pending approval` */
export function humanize(value: string): string {
  return value.replace(/_/g, ' ');
}

/**
 * An audit action as shown on screen. The stored names of VM events carry an
 * old internal prefix; the log itself (and its export) keeps them as written.
 */
export function auditAction(action: string): string {
  return action.replace(/^boat_vm\./, 'vm.').replace(/^boat\./, 'vm.');
}

const ACTIVITY_NOUNS: Record<string, string> = {
  boat_vm: 'Cloud Hub',
  boat: 'Cloud Hub',
  vm: 'Cloud Hub',
  auth: 'Sign-in',
  idp: 'Identity provider',
  llm: 'LLM',
  llm_policy: 'LLM policy',
  mcp_server: 'MCP server',
  mcp_skill_policy: 'MCP & skill policy',
  skill: 'Skill',
  kms: 'Encryption',
  scim: 'SCIM',
  po: 'Order',
};

const ACTIVITY_PHRASES: Record<string, string> = {
  'auth.login': 'Signed in',
  'auth.logout': 'Signed out',
  'auth.login_refused': 'Sign-in refused',
  'vault.secret_granted_to_vm': 'Vault secret given to a Cloud Hub',
  'vault.secret_revoked_from_vm': 'Vault secret taken back from a Cloud Hub',
  'push.vm_credential_issued': 'Phone alert credential issued to a Cloud Hub',
};

/**
 * An audit action as a sentence for the overview feed: `boat_vm.created` reads
 * "Cloud Hub created". The audit log itself shows the stored id (`auditAction`).
 */
export function activityLabel(action: string): string {
  const phrase = ACTIVITY_PHRASES[action];
  if (phrase) return phrase;
  const dot = action.indexOf('.');
  if (dot < 0) return sentence(humanize(action));
  const subject = action.slice(0, dot);
  const noun = ACTIVITY_NOUNS[subject] ?? sentence(humanize(subject));
  const rest = humanize(action.slice(dot + 1))
    .replace(/\./g, ' ')
    .replace(/\b(boat vm|boat|vm)\b/g, 'Cloud Hub')
    .replace(ACRONYM_RE, (word) => word.toUpperCase());
  return `${noun} ${rest}`;
}

const ACRONYM_RE = /\b(eco|dek|kms|po|sso|idp|llm|scim|mcp|zdr|bom|oidc|saml|api)\b/g;

// Stored names of the server's own parts that write audit entries.
const SYSTEM_ACTORS: Record<string, string> = {
  'boat-relay': 'Cloud Hub relay',
  'ec2-provisioner': 'Cloud Hub launcher',
  vm: 'Cloud Hub',
  boat: 'Cloud Hub',
};

/**
 * Who an audit entry names, as shown: a person's email as stored, one of the server's own parts by
 * what it does. The stored name stays in the record and in its CSV export.
 */
export function actorLabel(actor: string | null | undefined): string {
  if (!actor) return 'system';
  return SYSTEM_ACTORS[actor] ?? actor;
}

function sentence(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

/** `vm:c3200538-4bbe-…` -> `c3200538`: long ids are cut to their first group and the kind prefix dropped. */
export function shortTarget(target: string | null | undefined): string {
  if (!target) return '';
  return target.replace(UUID_RE, (id) => id.slice(0, 8)).replace(/^[a-z_]+:/, '');
}
