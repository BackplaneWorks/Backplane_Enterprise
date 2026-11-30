import React, { useEffect, useState } from 'react';
import { ApiError, apiRequest } from '../api/client';
import { Mark, ThemeSwitch } from '../components/ui';
import { sanitizeServerRedirectUrl } from '../lib/safeUrl';
import { desktopParams } from './SignupView';

type Provider = 'google' | 'github';
const PROVIDER_LABEL: Record<Provider, string> = { google: 'Google', github: 'GitHub' };

interface Preview {
  orgName: string;
  ssoRequired: boolean;
  orgSlug?: string;
  role: string;
  emailHint: string;
  expiresAt: string;
}

const ROLE_LABEL: Record<string, string> = {
  org_admin: 'Org Admin',
  engineer: 'Engineer',
  librarian: 'Librarian',
  purchasing: 'Purchasing',
  external_reviewer: 'CM / Reviewer',
};

const INVITE_ERRORS: Record<string, string> = {
  sso_required: 'This organization signs in with its own single sign-on. Use “Sign in with SSO” with the invited address.',
  not_allowed: 'That account’s verified e-mail is not the invited address. Sign in with the invited account.',
  invite_invalid: 'This invitation has expired, was revoked or was already used. Ask your admin for a new one.',
  failed: 'Accepting the invitation did not complete. Please try again.',
  idp_unavailable: 'The sign-in provider is not answering. Please try again shortly.',
  rate_limited: 'Too many attempts. Please wait a minute and try again.',
};

/** The token stays in this tab's memory and the address bar only; it is sent only to our own API. */
export const InviteAcceptView: React.FC = () => {
  const search = typeof window === 'undefined' ? '' : window.location.search;
  const params = new URLSearchParams(search);
  const token = params.get('token') ?? '';
  const desktop = desktopParams(search);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [busy, setBusy] = useState<Provider | null>(null);
  const [error, setError] = useState<string | null>(() => {
    const code = params.get('error');
    return code ? (INVITE_ERRORS[code] ?? 'Accepting the invitation did not complete.') : null;
  });

  useEffect(() => {
    apiRequest<{ providers: Provider[] }>('/v1/signup/config')
      .then((c) => setProviders(c.providers))
      .catch(() => setProviders([]));
    if (!token) {
      setError((e) => e ?? 'This invitation link is incomplete. Open the link from your e-mail again.');
      return;
    }
    apiRequest<Preview>(`/v1/invites/preview?token=${encodeURIComponent(token)}`)
      .then(setPreview)
      .catch(() => setError((e) => e ?? INVITE_ERRORS.invite_invalid));
  }, [token]);

  const accept = async (provider: Provider) => {
    setError(null);
    setBusy(provider);
    try {
      const res = await apiRequest<{ authorizeUrl: string }>('/v1/signup/start', {
        method: 'POST',
        body: { provider, invite: token, ...(desktop ?? {}) },
      });
      const url = sanitizeServerRedirectUrl(res.authorizeUrl);
      if (!url) throw new Error('Blocked an unexpected sign-in redirect.');
      window.location.assign(url);
    } catch (err) {
      setError(err instanceof ApiError || err instanceof Error ? err.message : 'The server is not answering.');
      setBusy(null);
    }
  };

  return (
    <div className="login">
      <section className="login-brand">
        <div className="login-logo">
          <Mark size={44} />
          <span className="brand-name">backplane</span>
        </div>
        <div className="login-hero">
          <h1 className="login-headline">
            {preview ? (
              <>
                Join <em>{preview.orgName}</em>
              </>
            ) : (
              'Your invitation'
            )}
          </h1>
        </div>
      </section>
      <section className="login-form">
        <div className="login-box">
          <h2 className="login-title">Accept invitation</h2>
          {preview && (
            <p className="field-hint">
              You are invited as <strong>{ROLE_LABEL[preview.role] ?? preview.role}</strong>. Continue with the account for{' '}
              <span className="mono">{preview.emailHint}</span>.
            </p>
          )}
          {error && (
            <div className="note error" role="alert">
              <span>{error}</span>
            </div>
          )}
          {preview?.ssoRequired && (
            <div className="stack sm-gap">
              <a className="btn btn-block btn-bone" href="/login">
                <span>Sign in with {preview.orgName} SSO (org/{preview.orgSlug})</span>
                <span className="arrow">→</span>
              </a>
            </div>
          )}
          {preview && !preview.ssoRequired && (
            <div className="stack sm-gap">
              {providers.map((p, i) => (
                <button key={p} type="button" className={`btn btn-block${i === 0 ? ' btn-bone' : ''}`} disabled={busy !== null} onClick={() => void accept(p)}>
                  <span>{busy === p ? 'Redirecting…' : `Continue with ${PROVIDER_LABEL[p]}`}</span>
                  <span className="arrow">→</span>
                </button>
              ))}
              <a className="field-hint" href="/login">
                My organization uses SSO: sign in there with the invited address
              </a>
            </div>
          )}
          <div className="login-foot">
            <span />
            <ThemeSwitch />
          </div>
        </div>
      </section>
    </div>
  );
};

export default InviteAcceptView;
