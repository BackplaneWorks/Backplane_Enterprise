import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ACCENTS, THEMES, THEME_KEY, applyTheme, readAccentPref, readThemePref, setAccentPref, setThemePref } from '../lib/theme';
// @ts-expect-error a plain script, used here as the library it also is
import * as made from '../../scripts/themes.mjs';

const WEB = path.resolve(__dirname, '../..');
const at = (p: string) => fs.readFileSync(path.join(WEB, p), 'utf8');
type Vars = Record<string, string>;
const vars = (id: string, light: boolean, accent?: string): Vars => made.faces(made.resolve(id, light, accent));
const contrast = (a: string, b: string): number => made.ratio(made.hex(a), made.hex(b));

describe('the themes are the desktop app’s', () => {
  it('themes.css and list.ts are what the theme files give', () => {
    expect(at('src/styles/themes.css')).toBe(made.stylesheet());
    expect(at('src/themes/list.ts')).toBe(made.list());
  });

  // BACKPLANE_SRC=<a Backplane checkout> also compares the copies with the app's own files.
  it.runIf(process.env.BACKPLANE_SRC)('the copies equal the app’s files', () => {
    execFileSync('node', [path.join(WEB, 'scripts/themes.mjs'), '--drift', process.env.BACKPLANE_SRC!, process.env.BACKPLANE_REF ?? 'origin/ui-facelift']);
  });

  it('Hub is exactly Dark and Light, which is why Auto needs no Hub tile', () => {
    expect(vars('hub', false)).toEqual(vars('dark', false));
    expect(vars('hub', true)).toEqual(vars('light', true));
  });

  it('keeps every colour a theme file names', () => {
    const cockpit = JSON.parse(at('src/themes/cockpit.json')) as { colors: Vars };
    expect(vars('cockpit', false)).toMatchObject(cockpit.colors);
  });
});

describe('words read in every theme and accent (AA)', () => {
  for (const t of THEMES) {
    for (const accent of [undefined, ...ACCENTS.map((a) => a.color)]) {
      it(`${t.name}${accent ? ` with ${accent}` : ''}`, () => {
        const v = vars(t.id, t.light, accent);
        const low: string[] = [];
        const check = (ink: string, ...grounds: string[]) => {
          for (const g of grounds) {
            if (v[g]!.startsWith('rgba')) continue; // see-through: an underlined tab has no face
            const r = contrast(v[ink]!, v[g]!);
            if (r < 4.5) low.push(`${ink} on ${g}: ${r.toFixed(2)}`);
          }
        };
        const surfaces = ['bg', 'panel', 'raise', 'view', 'well-a', 'bar-a', 'bar-b', 'tools-a', 'strip-a', 'strip-b', 'sect-a', 'sect-b'];
        check('text', ...surfaces, 'key-a', 'key-b', 'key-over-a', 'on-a', 'on-b', 'on-over-a', 'row-a', 'row-b', 'tab-b');
        check('dim', ...surfaces);
        for (const ink of ['accent-ink', 'ok-ink', 'warn-ink', 'bad-ink']) check(ink, 'bg', 'panel', 'raise', 'quiet-over');
        for (const ink of ['ok-ink', 'bad-ink']) check(ink, 'key-a', 'key-b', 'key-over-a', 'key-over-b', 'key-down-a', 'key-down-b');
        check('on-ink', 'on-a', 'on-b', 'on-over-a', 'on-over-b', 'on-down-a', 'on-down-b');
        check('dim', 'key-a', 'key-b', 'tab-b'); // a choice not chosen, a tab not on show
        for (const n of ['call', 'bad-call', 'ok-call'])
          check(`${n}-ink`, ...['', '-over', '-down'].flatMap((s) => [`${n}${s}-a`, `${n}${s}-b`]));
        expect(low).toEqual([]);
      });
    }
  }
});

describe('the preference', () => {
  const root = document.documentElement;
  const look = () => [root.dataset.theme, root.dataset.accent ?? '', root.classList.contains('light')];
  const system = (light: boolean) =>
    vi.stubGlobal('matchMedia', () => ({ matches: light, addEventListener() {}, removeEventListener() {} }));
  const clear = () => {
    window.localStorage.clear();
    root.removeAttribute('data-theme');
    root.removeAttribute('data-accent');
    root.className = '';
  };
  beforeEach(clear);
  afterEach(() => {
    vi.unstubAllGlobals();
    clear();
  });

  it('is painted the same before first paint and after', () => {
    const values = ['', 'dark', 'light', 'cockpit', 'system/blue', 'light/green', 'matte', 'ink/red', 'nope', 'constructor', 'dark/nope', '/pink'];
    for (const light of [false, true]) {
      for (const value of [...values, ...THEMES.map((t) => t.id), ...ACCENTS.map((a) => `system/${a.id}`)]) {
        clear();
        system(light);
        window.localStorage.setItem(THEME_KEY, value);
        window.eval(at('public/theme-init.js'));
        const first = look();
        applyTheme();
        expect(look(), `"${value}" on a ${light ? 'light' : 'dark'} system`).toEqual(first);
      }
    }
  });

  it('Auto is Workbench on a dark system and Light on a light one', () => {
    system(false);
    applyTheme();
    expect(look()).toEqual(['cockpit', '', false]);
    system(true);
    applyTheme();
    expect(look()).toEqual(['light', '', true]);
  });

  it('keeps choices saved before the themes, and theme and accent apart', () => {
    window.localStorage.setItem(THEME_KEY, 'dark');
    expect([readThemePref(), readAccentPref()]).toEqual(['dark', '']);
    setAccentPref('blue');
    setThemePref('light');
    expect([readThemePref(), readAccentPref()]).toEqual(['light', 'blue']);
    setThemePref('system');
    setAccentPref('');
    expect(window.localStorage.getItem(THEME_KEY)).toBeNull();
  });
});
