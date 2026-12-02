import React, { useEffect, useMemo, useState } from 'react';
import { ApiError, apiRequest } from '../api/client';
import { Mark, ThemeSwitch } from '../components/ui';
import { sanitizeServerRedirectUrl } from '../lib/safeUrl';

type Provider = 'google' | 'github';
type Kind = 'personal' | 'team';

const PROVIDER_LABEL: Record<Provider, string> = { google: 'Google', github: 'GitHub' };

const SIGNUP_ERRORS: Record<string, string> = {
  not_allowed: 'That account could not be used. Sign in with an account whose e-mail address is verified.',
  failed: 'Sign-up did not complete. Please start again.',
  idp_unavailable: 'The sign-in provider is not answering. Please try again shortly.',
  rate_limited: 'Too many attempts. Please wait a minute and try again.',
  slug_taken: 'That organization URL was taken in the meantime. Pick another one.',
  too_many_workspaces: 'This account already owns the maximum number of workspaces.',
  sso_required: 'Your organization signs in with its own SSO. Use the organization sign-in page instead.',
  no_account: 'No workspace is linked to that account yet. Create one below.',
};

/** The phone apps' redirect (the server's MOBILE_REDIRECT): this one exact string. */
export const MOBILE_REDIRECT = 'backplane://enterprise/callback';

/** App hand-off: the desktop opens this page with its loopback listener, a phone with MOBILE_REDIRECT, and a PKCE challenge. */
export function desktopParams(search: string): { desktopRedirect: string; desktopChallenge: string } | null {
  const p = new URLSearchParams(search);
  const redirect = p.get('desktopRedirect');
  const challenge = p.get('desktopChallenge');
  if (!redirect || !challenge) return null;
  if (redirect !== MOBILE_REDIRECT) try {
    const u = new URL(redirect);
    const loopback = u.hostname === '127.0.0.1' || u.hostname === '[::1]';
    if (u.protocol !== 'http:' || !loopback || !u.port) return null;
  } catch {
    return null;
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) return null;
  return { desktopRedirect: redirect, desktopChallenge: challenge };
}

/** Same rule as the server: 2-63 of a-z, 0-9 and single inner dashes. */
export function slugShapeOk(slug: string): boolean {
  return /^[a-z0-9](?:[a-z0-9]|-(?!-)){0,61}[a-z0-9]$/.test(slug);
}

export function slugFromName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
    .replace(/-+$/g, '');
}

interface SlugCheck {
  slug: string;
  available: boolean;
  reason?: 'invalid' | 'reserved' | 'taken';
}

export const SignupView: React.FC = () => {
  const search = typeof window === 'undefined' ? '' : window.location.search;
  const desktop = useMemo(() => desktopParams(search), [search]);
  const [providers, setProviders] = useState<Provider[] | null>(null);
  const [kind, setKind] = useState<Kind>('personal');
  const [orgName, setOrgName] = useState('');
  const [orgSlug, setOrgSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [slugState, setSlugState] = useState<SlugCheck | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(() => {
    const code = new URLSearchParams(search).get('error');
    return code ? (SIGNUP_ERRORS[code] ?? 'Sign-up did not complete.') : null;
  });

  useEffect(() => {
    apiRequest<{ enabled: boolean; providers: Provider[] }>('/v1/signup/config')
      .then((c) => setProviders(c.providers))
      .catch(() => setProviders([]));
  }, []);

  useEffect(() => {
    if (!slugTouched) setOrgSlug(slugFromName(orgName));
  }, [orgName, slugTouched]);

  useEffect(() => {
    if (kind !== 'team' || !orgSlug) {
      setSlugState(null);
      return;
    }
    if (!slugShapeOk(orgSlug)) {
      setSlugState({ slug: orgSlug, available: false, reason: 'invalid' });
      return;
    }
    const ctl = new AbortController();
    const t = window.setTimeout(() => {
      apiRequest<SlugCheck>(`/v1/signup/slug-check?slug=${encodeURIComponent(orgSlug)}`, { signal: ctl.signal })
        .then(setSlugState)
        .catch(() => undefined);
    }, 300);
    return () => {
      window.clearTimeout(t);
      ctl.abort();
    };
  }, [kind, orgSlug]);

  const teamReady = kind === 'personal' || (orgName.trim().length > 0 && slugState?.available === true && slugState.slug === orgSlug);

  const start = async (provider: Provider, intent: 'signup' | 'login') => {
    setError(null);
    setBusy(`${intent}:${provider}`);
    try {
      const body: Record<string, string> = { provider, intent, ...(desktop ?? {}) };
      if (intent === 'signup') {
        body.kind = kind;
        if (kind === 'team') {
          body.orgName = orgName.trim();
          body.orgSlug = orgSlug;
        }
      }
      const res = await apiRequest<{ authorizeUrl: string }>('/v1/signup/start', { method: 'POST', body });
      const url = sanitizeServerRedirectUrl(res.authorizeUrl);
      if (!url) throw new Error('Blocked an unexpected sign-in redirect.');
      window.location.assign(url);
    } catch (err) {
      setError(err instanceof ApiError || err instanceof Error ? err.message : 'The server is not answering.');
      setBusy(null);
    }
  };

  const slugHint =
    slugState && !slugState.available
      ? { invalid: 'Use 2-63 lowercase letters, digits or single dashes.', reserved: 'That URL is reserved.', taken: 'That URL is taken.' }[
          slugState.reason ?? 'invalid'
        ]
      : slugState?.available
        ? 'Available.'
        : null;

  return (
    <div className="login">
      <section className="login-brand">
        <div className="login-logo">
          <Mark size={44} />
          <span className="brand-name">backplane</span>
        </div>
        <div className="login-hero">
          <h1 className="login-headline">
            Start a workspace for your boards, parts and <em>agents</em>.
          </h1>
        </div>
      </section>

      <section className="login-form">
        <div className="login-box">
          <h2 className="login-title">Create your account</h2>
          {desktop && (
            <div className="note" role="status">
              <span>You will return to Backplane Desktop, signed in, when you finish.</span>
            </div>
          )}

          <div className="form-grid two" role="radiogroup" aria-label="Workspace type">
            <button
              type="button"
              role="radio"
              aria-checked={kind === 'personal'}
              className={`btn btn-block${kind === 'personal' ? ' btn-bone' : ''}`}
              onClick={() => setKind('personal')}
            >
              <span>Cloud Home · just me</span>
            </button>
            <button
              type="button"
              role="radio"
              aria-checked={kind === 'team'}
              className={`btn btn-block${kind === 'team' ? ' btn-bone' : ''}`}
              onClick={() => setKind('team')}
            >
              <span>Enterprise · my team</span>
            </button>
          </div>

          {kind === 'team' && (
            <div className="stack sm-gap">
              <label className="field">
                <span className="field-cap">Organization name</span>
                <input className="input" value={orgName} maxLength={200} onChange={(e) => setOrgName(e.target.value)} placeholder="Acme Hardware" />
              </label>
              <label className="field">
                <span className="field-cap">Organization URL</span>
                <div className="inset">
                  <span className="inset-pre">org/</span>
                  <input
                    aria-label="Organization URL"
                    className="input mono"
                    value={orgSlug}
                    maxLength={63}
                    autoCapitalize="none"
                    spellCheck={false}
                    onChange={(e) => {
                      setSlugTouched(true);
                      setOrgSlug(e.target.value.toLowerCase());
                    }}
                    placeholder="acme-hw"
                  />
                </div>
                {slugHint && <span className="field-hint">{slugHint}</span>}
              </label>
            </div>
          )}

          {error && (
            <div className="note error" role="alert">
              <span>{error}</span>
            </div>
          )}

          <div className="stack sm-gap">
            {providers === null && <span className="field-hint">Loading sign-in options…</span>}
            {providers?.length === 0 && (
              <div className="note" role="status">
                <span>Self-serve sign-up is not enabled on this server. Ask your organization admin for an invitation.</span>
              </div>
            )}
            {providers?.map((p, i) => (
              <button
                key={p}
                type="button"
                className={`btn btn-block${i === 0 ? ' btn-bone' : ''}`}
                disabled={busy !== null || !teamReady}
                onClick={() => void start(p, 'signup')}
              >
                <span>{busy === `signup:${p}` ? 'Redirecting…' : `Sign up with ${PROVIDER_LABEL[p]}`}</span>
                <span className="arrow">→</span>
              </button>
            ))}
          </div>

          {providers && providers.length > 0 && (
            <div className="stack sm-gap">
              <span className="field-cap">Already have a workspace?</span>
              {providers.map((p) => (
                <button key={p} type="button" className="btn btn-block" disabled={busy !== null} onClick={() => void start(p, 'login')}>
                  <span>{busy === `login:${p}` ? 'Redirecting…' : `Sign in with ${PROVIDER_LABEL[p]}`}</span>
                  <span className="arrow">→</span>
                </button>
              ))}
              <a className="field-hint" href="/login">
                Sign in with your organization's SSO instead
              </a>
            </div>
          )}

          <div className="login-foot">
            <span className="field-hint">
              By continuing you agree to the <a href="https://backplaneworks.com/terms">Terms</a> and{' '}
              <a href="https://backplaneworks.com/privacy">Privacy Policy</a>.
            </span>
            <ThemeSwitch />
          </div>
        </div>
      </section>
    </div>
  );
};

export default SignupView;
