// The portal's theme: Backplane's dark palette, its light one, or whichever the
// system asks for. The choice is a device preference kept in localStorage; the
// class on <html> is first set by /theme-init.js before paint.
import { useEffect, useState } from 'react';

export type ThemePref = 'system' | 'light' | 'dark';

export const THEME_KEY = 'bp-ent-theme';
export const THEME_ORDER: ThemePref[] = ['system', 'light', 'dark'];

const THEME_COLOR = { dark: '#0d0f12', light: '#fafaf8' } as const;
const listeners = new Set<() => void>();

function systemPrefersLight(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: light)').matches;
}

export function readThemePref(): ThemePref {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // storage blocked: follow the system
  }
  return 'system';
}

export function resolveTheme(pref: ThemePref): 'light' | 'dark' {
  if (pref === 'system') return systemPrefersLight() ? 'light' : 'dark';
  return pref;
}

/** Paint the document in the theme the preference resolves to. */
export function applyTheme(pref: ThemePref = readThemePref()): void {
  const theme = resolveTheme(pref);
  document.documentElement.classList.toggle('light', theme === 'light');
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', THEME_COLOR[theme]);
  document
    .querySelector('link[rel="icon"]')
    ?.setAttribute('href', theme === 'light' ? '/favicon-light.svg' : '/favicon.svg');
}

export function setThemePref(pref: ThemePref): void {
  try {
    if (pref === 'system') window.localStorage.removeItem(THEME_KEY);
    else window.localStorage.setItem(THEME_KEY, pref);
  } catch {
    // storage blocked: the choice lasts for this page only
  }
  applyTheme(pref);
  listeners.forEach((fn) => fn());
}

/** Follow the system while the preference is "system", and other tabs' changes. */
export function watchTheme(): () => void {
  applyTheme();
  const onChange = () => {
    applyTheme();
    listeners.forEach((fn) => fn());
  };
  const media = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: light)') : null;
  media?.addEventListener?.('change', onChange);
  const onStorage = (e: StorageEvent) => {
    if (e.key === THEME_KEY || e.key === null) onChange();
  };
  window.addEventListener('storage', onStorage);
  return () => {
    media?.removeEventListener?.('change', onChange);
    window.removeEventListener('storage', onStorage);
  };
}

export function useThemePref(): [ThemePref, (pref: ThemePref) => void] {
  const [pref, setPref] = useState<ThemePref>(readThemePref);
  useEffect(() => {
    const sync = () => setPref(readThemePref());
    listeners.add(sync);
    return () => {
      listeners.delete(sync);
    };
  }, []);
  return [pref, setThemePref];
}
