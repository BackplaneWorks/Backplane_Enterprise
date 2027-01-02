// The portal's look: one of the desktop app's themes (src/themes/), or Auto, which is Workbench
// on a dark system and Light on a light one; and the theme's own accent or one of the app's.
// It is a device preference in one localStorage key, "<theme>" or "<theme>/<accent>". The
// attributes on <html> are first set by /theme-init.js before paint: keep the two in step
// (themes.test.ts runs both on the same values).
import { useSyncExternalStore } from 'react';
import { ACCENTS, THEMES } from '../themes/list';

export type ThemeId = (typeof THEMES)[number]['id'];
export type ThemePref = 'system' | ThemeId;
/** '' is the theme's own accent. */
export type AccentPref = '' | (typeof ACCENTS)[number]['id'];

export const THEME_KEY = 'bp-ent-theme';
export const THEME_ORDER: ThemePref[] = ['system', ...THEMES.map((t) => t.id)];
export { ACCENTS, THEMES };

/** Themes the desktop app has retired, and what each became (theme.rs, `migrate_id`). */
const RETIRED: Record<string, ThemeId> = {
  ...Object.fromEntries(
    ['matte', 'chassis', 'steel', 'graphite', 'neon', 'night', 'warm', 'contrast', 'keycap', 'glass', 'wire', 'soft'].map(
      (id) => [id, 'cockpit' as const],
    ),
  ),
  daylight: 'light',
  ink: 'light',
};

// What is in force when storage is blocked: the choice then lasts for this page only.
let blocked: string | null = null;
const listeners = new Set<() => void>();

function systemPrefersLight(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: light)').matches;
}

function saved(): string {
  try {
    return window.localStorage.getItem(THEME_KEY) ?? blocked ?? '';
  } catch {
    return blocked ?? '';
  }
}

function parse(value: string): { theme: ThemePref; accent: AccentPref } {
  const [name = '', colour = ''] = value.split('/');
  const id = Object.hasOwn(RETIRED, name) ? RETIRED[name] : name;
  return {
    theme: THEMES.find((t) => t.id === id)?.id ?? 'system',
    accent: ACCENTS.find((a) => a.id === colour)?.id ?? '',
  };
}

export const readThemePref = (): ThemePref => parse(saved()).theme;
export const readAccentPref = (): AccentPref => parse(saved()).accent;

export function resolveTheme(pref: ThemePref): ThemeId {
  if (pref === 'system') return systemPrefersLight() ? 'light' : 'cockpit';
  return pref;
}

/** Paint the document as the preference says. */
export function applyTheme(): void {
  const { theme, accent } = parse(saved());
  const now = THEMES.find((t) => t.id === resolveTheme(theme)) ?? THEMES[0];
  const root = document.documentElement;
  root.dataset.theme = now.id;
  if (accent) root.dataset.accent = accent;
  else delete root.dataset.accent;
  root.classList.toggle('light', now.light);
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', now.bg);
  document
    .querySelector('link[rel="icon"]')
    ?.setAttribute('href', now.light ? '/favicon-light.svg' : '/favicon.svg');
}

function save(theme: ThemePref, accent: AccentPref): void {
  const value = accent ? `${theme}/${accent}` : theme === 'system' ? '' : theme;
  blocked = null;
  try {
    if (value) window.localStorage.setItem(THEME_KEY, value);
    else window.localStorage.removeItem(THEME_KEY);
  } catch {
    blocked = value;
  }
  changed();
}

function changed(): void {
  applyTheme();
  listeners.forEach((fn) => fn());
}

export const setThemePref = (pref: ThemePref): void => save(pref, readAccentPref());
export const setAccentPref = (accent: AccentPref): void => save(readThemePref(), accent);

/** Follow the system while the preference is "system", and other tabs' changes. */
export function watchTheme(): () => void {
  applyTheme();
  const media = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: light)') : null;
  media?.addEventListener?.('change', changed);
  const onStorage = (e: StorageEvent) => {
    if (e.key === THEME_KEY || e.key === null) changed();
  };
  window.addEventListener('storage', onStorage);
  return () => {
    media?.removeEventListener?.('change', changed);
    window.removeEventListener('storage', onStorage);
  };
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export const useThemePref = (): [ThemePref, (pref: ThemePref) => void] => [
  useSyncExternalStore(subscribe, readThemePref),
  setThemePref,
];
export const useAccentPref = (): [AccentPref, (accent: AccentPref) => void] => [
  useSyncExternalStore(subscribe, readAccentPref),
  setAccentPref,
];
