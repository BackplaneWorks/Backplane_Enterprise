#!/usr/bin/env node
// Backplane's themes as CSS variables.
//
//   node scripts/themes.mjs                 write src/styles/themes.css from src/themes/
//   node scripts/themes.mjs --check         fail if themes.css is not what src/themes/ gives
//   node scripts/themes.mjs --sync <repo> [ref]   copy the theme files from a Backplane checkout, then write
//   node scripts/themes.mjs --drift <repo> [ref]  fail if the copies differ from that checkout
//
// The colours are resolved here the way the desktop app resolves them, so the page holds no
// colour maths of its own: `palette` and `resolve` follow native/gpui/src/theme.rs, `faces`
// follows native/gpui/src/screens/kit.rs (the plain bevel, which every built-in theme uses).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const THEMES = path.join(WEB, 'src/themes');
const OUT = path.join(WEB, 'src/styles/themes.css');
const LIST = path.join(WEB, 'src/themes/list.ts');
const IDS = ['cockpit', 'dark', 'light', 'hub'];
/** Hub means "as the system is": it has no block of its own, Auto does its work here. */
export const PAGE_THEMES = ['cockpit', 'dark', 'light'];

// Colour -------------------------------------------------------------------------------------
// A colour is { r, g, b, a } from 0 to 1, as gpui keeps it.
const clamp = (v, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));
export const hex = (s) => {
  const n = parseInt(s.slice(1), 16);
  return { r: (n >> 16) / 255, g: ((n >> 8) & 255) / 255, b: (n & 255) / 255, a: 1 };
};
const byte = (v) => Math.round(clamp(v) * 255);
export const css = (c) => {
  const h = [c.r, c.g, c.b].map((v) => byte(v).toString(16).padStart(2, '0')).join('');
  return c.a >= 1 ? `#${h}` : `rgba(${byte(c.r)}, ${byte(c.g)}, ${byte(c.b)}, ${+c.a.toFixed(3)})`;
};
const toHsl = ({ r, g, b, a }) => {
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const d = max - min;
  const l = (max + min) / 2;
  const s = l === 0 || l === 1 ? 0 : l < 0.5 ? d / (2 * l) : d / (2 - 2 * l);
  let h = 0;
  if (d !== 0) {
    if (max === r) h = ((((g - b) / d) % 6) + 6) % 6;
    else if (max === g) h = (b - r) / d + 2;
    else h = (r - g) / d + 4;
  }
  return { h: h / 6, s, l, a };
};
const fromHsl = ({ h, s, l, a }) => {
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h * 6) % 2) - 1));
  const m = l - c / 2;
  const [r, g, b] = [
    [c, x, 0],
    [x, c, 0],
    [0, c, x],
    [0, x, c],
    [x, 0, c],
    [c, 0, x],
  ][Math.min(5, Math.floor(h * 6))];
  return { r: r + m, g: g + m, b: b + m, a };
};
const withL = (c, f) => {
  const h = toHsl(c);
  return fromHsl({ ...h, l: clamp(f(h.l)) });
};
const mix = (a, b, t) => {
  const k = clamp(t);
  const f = (x, y) => x + (y - x) * k;
  return { r: f(a.r, b.r), g: f(a.g, b.g), b: f(a.b, b.b), a: f(a.a, b.a) };
};
const fade = (c, a) => ({ ...c, a: c.a * clamp(a) });
/** `top` with its alpha laid over an opaque `under`. */
const blend = (under, top) => ({ ...mix(under, { ...top, a: 1 }, top.a), a: under.a });
const lum = (c) => {
  const f = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(byte(c.r) / 255) + 0.7152 * f(byte(c.g) / 255) + 0.0722 * f(byte(c.b) / 255);
};
export const ratio = (a, b) => {
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
};
const WHITE = hex('#ffffff');
const BLACK = hex('#000000');
/** The lettering an accent of the person's own gets. */
const lettering = (accent) => {
  const dark = withL(accent, () => 0.05);
  return ratio(dark, accent) >= ratio(WHITE, accent) ? dark : WHITE;
};
/** `c`, moved towards white or black until it reads on every one of `on`. */
const readable = (c, on, least) => {
  const worst = (x) => Math.min(...on.map((g) => ratio(x, g)));
  if (worst(c) >= least) return c;
  const up = worst(WHITE) >= worst(BLACK);
  let out = c;
  for (let i = 0; i < 100 && worst(out) < least; i++) out = withL(out, (l) => l + (up ? 0.01 : -0.01));
  return out;
};

// A theme ------------------------------------------------------------------------------------
const read = (name) => JSON.parse(fs.readFileSync(path.join(THEMES, `${name}.json`), 'utf8'));

/** Theme `id`, light or dark, with an accent of the person's own or the theme's. */
export function resolve(id, light, accent) {
  const base = read('base');
  const skin = read(id);
  const colors = { ...base.dark, ...(light ? base.light : {}) };
  // a theme that is only dark leaves a light page alone, and the other way round
  if (skin.light === undefined || skin.light === light) Object.assign(colors, skin.colors);
  for (const k of ['contrast', 'surface', 'base', 'kit'])
    if (skin[k] !== undefined) throw new Error(`${id}: "${k}" is not resolved here yet`);
  const c = Object.fromEntries(Object.entries(colors).map(([k, v]) => [k, hex(v)]));
  if (accent) {
    c.accent = hex(accent);
    c['on-accent'] = lettering(c.accent);
  }
  return { id, light, c, skin, fine: { ...base.fine, ...skin.relief } };
}

/** Every variable of a theme, resolved. `-a` and `-b` are the top and the foot of a surface. */
export function faces({ light, c, skin, fine: t }) {
  const depth = skin.depth ?? 0;
  const flat = depth < 0.1;
  const GROUNDS = ['bg', 'panel', 'raise', 'view', 'line', 'rule'];
  const shade = (n, by) => withL(c[n], (l) => l + (light && GROUNDS.includes(n) ? -by * 0.6 : by));
  const lit = (n, by) => shade(n, by * depth);
  const two = (a, b) => [lit('panel', a), lit('panel', b)];
  const same = (x) => [x, x];
  const dark = light ? c.line : BLACK;
  const edge = mix(c.line, dark, t.seam);
  const seam = mix(c.line, edge, depth * 2);
  const tint = (top, low, rise) => {
    const g = shade(light ? 'panel' : 'bg', light ? 0 : rise);
    const k = light ? 0.62 : 1;
    const m = ((top + low) / 2) * k;
    const d = ((top - low) / 2) * depth;
    return [blend(g, fade(c.accent, m + d)), blend(g, fade(c.accent, m - d))];
  };
  const neutral = t.on_top === 0 && t.on_low === 0;
  const on = (delta) => {
    const r = t.on_rise + delta;
    if (!neutral) return tint(t.on_top, t.on_low, r);
    return flat ? same(shade('panel', r)) : two(r + 0.014, r - 0.014);
  };
  const clear = { ...BLACK, a: 0 };
  // The app letters every solid face in on-accent. Here AA is asked of each: another colour's face
  // takes lettering of its own where on-accent does not read on it, and a face that is still too
  // near its lettering (white on a hovered purple) stops where it reads. The rest are the app's.
  const call = (n) => {
    const states = {
      '': [lit(n, t.call_top), lit(n, t.call_low)],
      '-over': [shade(n, t.call_top * depth + 0.06), shade(n, t.call_low * depth + 0.05)],
      '-down': [shade(n, t.call_low * depth - 0.04), shade(n, t.call_low * depth - 0.02)],
    };
    const ink = ratio(c['on-accent'], c[n]) >= 4.5 ? c['on-accent'] : lettering(c[n]);
    for (const k of Object.keys(states)) states[k] = states[k].map((f) => readable(f, [ink], 4.5));
    return { ...states, ink, lit: flat ? clear : lit(n, t.call_lit), edge: mix(c[n], edge, depth * 2) };
  };
  const v = {};
  const pair = (n, [a, b]) => {
    v[`${n}-a`] = css(a);
    v[`${n}-b`] = css(b);
  };
  for (const k of Object.keys(c)) v[k] = css(c[k]);
  // words in a colour: the same colour, as far towards the page's text as AA asks for on every
  // ground they stand on, a button under the mouse (red, green) and a chosen segment included
  const grounds = [c.bg, c.panel, c.raise, shade('panel', 0.09)];
  const keyOver = flat ? shade('raise', 0.065) : lit('panel', t.key_top + 0.055);
  for (const k of ['accent', 'warn']) v[`${k}-ink`] = css(readable(c[k], grounds, 4.5));
  for (const k of ['ok', 'bad']) v[`${k}-ink`] = css(readable(c[k], [...grounds, keyOver], 4.5));
  v.ground = css(flat ? c.bg : c.panel);
  v.chip = css(flat ? c.panel : c.raise);
  v.gutter = css(mix(c.rule, dark, depth * 4 * t.gutter));
  v.seam = css(seam);
  pair('bar', flat ? same(c.bg) : two(t.bar_top, t.bar_low));
  pair('tools', two(t.tools_top, t.tools_low));
  pair('strip', two(t.strip_top, t.strip_low));
  pair('sect', flat ? same(shade('panel', 0.036)) : two(t.sect_top, t.sect_low));
  pair('key', flat ? same(c.raise) : two(t.key_top, t.key_low));
  pair('key-over', flat ? same(shade('raise', 0.065)) : two(t.key_top + 0.055, t.key_low + 0.048));
  pair('key-down', flat ? same(shade('raise', -0.025)) : two(t.key_low - 0.028, t.key_low - 0.015));
  v['key-lit'] = css(flat ? clear : lit('panel', t.key_lit));
  for (const [n, of] of [['call', 'accent'], ['bad-call', 'bad'], ['ok-call', 'ok']]) {
    const f = call(of);
    for (const s of ['', '-over', '-down']) pair(n + s, f[s]);
    v[`${n}-ink`] = css(f.ink);
    v[`${n}-lit`] = css(f.lit);
    v[`${n}-edge`] = css(f.edge);
  }
  pair('on', on(0));
  pair('on-over', on(0.048));
  pair('on-down', on(-0.025));
  v['on-edge'] = css(neutral && t.on_edge === 0 ? seam : mix(mix(c.accent, edge, depth * 2), c.accent, t.on_edge));
  v['on-lit'] = css(
    flat ? clear : neutral && t.on_lit === 0 ? lit('panel', Math.min(t.on_rise + 0.08, 0.35)) : fade(c.accent, t.on_lit),
  );
  v['on-ink'] = css(mix(c.text, c.accent, t.on_ink));
  pair('row', tint(t.row_top, t.row_low, t.row_rise));
  v['row-bar'] = `${t.row_bar}px`;
  pair('fill', tint(t.fill_top, t.fill_low, t.row_rise));
  pair('well', [lit('view', -t.well_dip), c.view]);
  v['well-edge'] = css(mix(c.line, shade('panel', 0.055), depth * 2));
  pair('rim', [lit('line', -0.09), lit('line', 0.01)]);
  v['quiet-over'] = css(shade('panel', 0.09));
  v['quiet-down'] = css(shade('panel', 0.045));
  v['segment-over'] = css(shade('panel', 0.08));
  v['row-over'] = css(shade('panel', 0.045));
  const under = skin.tabs === 'underline';
  pair('tab', under ? same(clear) : [lit('panel', t.tab_top), lit(flat ? 'bg' : 'panel', t.tab_low)]);
  v['tab-glow'] = css(fade(c.accent, under ? 0 : t.tab_glow * (light ? 0.65 : 1)));
  v['tab-line'] = under ? '0px' : `${t.tab_line}px`;
  v['tab-foot'] = under ? '2px' : '0px';
  pair('knob', [shade('panel', 0.34), shade('panel', 0.26)]);
  pair('knob-on', [lit('accent', 0.1), c.accent]);
  v.corner = `${skin.corners ?? 0}px`;
  v['corner-in'] = `${+(((skin.corners ?? 0) * 2) / 3).toFixed(2)}px`;
  v.gap = `${Math.round(skin.gap ?? 1)}px`;
  v.density = String(skin.density ?? 1);
  return v;
}

const MONO = "'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, Consolas, monospace";
const SANS = "system-ui, -apple-system, 'Segoe UI', 'Noto Sans', sans-serif";
// a theme that brings no typeface is set in the app's default, which is the mono
const face = (f) => (f ? `'${f}', ${SANS}` : MONO);

const block = (selector, vars, scheme) =>
  `${selector} {\n${Object.entries(vars)
    .map(([k, v]) => `  --${k}: ${v};\n`)
    .join('')}${scheme ? `  color-scheme: ${scheme};\n` : ''}}\n`;

export function stylesheet() {
  const { accents, source } = read('base');
  let out = `/* Made by scripts/themes.mjs from src/themes/. Do not edit: run \`node scripts/themes.mjs\`.
   Theme files: ${source}. */\n`;
  for (const id of PAGE_THEMES) {
    const light = read(id).light === true;
    const own = faces(resolve(id, light));
    const { font, heads } = read(id);
    const sel = id === PAGE_THEMES[0] ? `:root,\nhtml[data-theme='${id}']` : `html[data-theme='${id}']`;
    out += `\n${block(sel, { ...own, font: face(font), heads: face(heads ?? font) }, light ? 'light' : 'dark')}`;
    for (const [name, rgb] of Object.entries(accents)) {
      const v = faces(resolve(id, light, rgb));
      const diff = Object.fromEntries(Object.entries(v).filter(([k, x]) => own[k] !== x));
      if (Object.keys(diff).length) out += `\n${block(`html[data-theme='${id}'][data-accent='${name}']`, diff)}`;
    }
  }
  return out;
}

/** What the theme picker offers: names, and the colours its tiles and the browser's own bar show. */
export function list() {
  const { accents } = read('base');
  const themes = PAGE_THEMES.map((id) => {
    const light = read(id).light === true;
    const { c } = resolve(id, light);
    return { id, name: read(id).name, light, bg: css(c.bg), card: css(c.raise), accent: css(c.accent) };
  });
  const offered = Object.entries(accents).map(([id, color]) => ({ id, name: id[0].toUpperCase() + id.slice(1), color }));
  const rows = (v) => v.map((x) => `  ${JSON.stringify(x)},\n`).join('');
  return `// Made by scripts/themes.mjs from this folder's theme files. Do not edit.
export const THEMES = [\n${rows(themes)}] as const;
export const ACCENTS = [\n${rows(offered)}] as const;
`;
}

// The copies ---------------------------------------------------------------------------------
/** What src/themes/ should hold, read from a Backplane checkout at `ref`. */
export function upstream(repo, ref) {
  const git = (...a) => execFileSync('git', ['-C', repo, ...a], { encoding: 'utf8' });
  const show = (f) => git('show', `${ref}:${f}`);
  const files = Object.fromEntries(IDS.map((id) => [id, JSON.parse(show(`native/gpui/src/themes/${id}.json`))]));
  const style = show('assets/web/style.css');
  const tokens = (selector) =>
    Object.fromEntries(
      [...style.split(selector)[1].split('}')[0].matchAll(/^\s*--([\w-]+):\s*(#[0-9a-f]{6});/gm)].map((m) => [m[1], m[2]]),
    );
  const rust = show('native/gpui/src/theme.rs');
  const fine = Object.fromEntries(
    [...rust.split('\nfine! {')[1].split('\n}')[0].replace(/\/\/.*$/gm, '').matchAll(/(\w+) = (-?[\d.]+)/g)].map((m) => [
      m[1],
      Number(m[2]),
    ]),
  );
  const accents = Object.fromEntries(
    [...rust.split('pub const ACCENTS')[1].split('];')[0].matchAll(/\("(\w+)", "\w+", 0x([0-9a-f]{6})\)/g)].map((m) => [
      m[1],
      `#${m[2]}`,
    ]),
  );
  const source = `BackplaneWorks/Backplane ${git('rev-parse', '--short=10', ref).trim()}, MIT`;
  return {
    ...files,
    base: { source, dark: tokens(':root {'), light: tokens('html.light, .app.light, .bub-move.light {'), fine, accents },
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, repo, ref = 'origin/ui-facelift'] = process.argv.slice(2);
  const fail = (m) => {
    console.error(m);
    process.exit(1);
  };
  if (mode === '--drift' || mode === '--sync') {
    if (!repo) fail(`${mode} needs the path of a Backplane checkout`);
    const want = upstream(repo, ref);
    for (const [name, v] of Object.entries(want)) {
      const file = path.join(THEMES, `${name}.json`);
      if (mode === '--sync') fs.writeFileSync(file, `${JSON.stringify(v, null, 2)}\n`);
      else {
        const strip = (o) => JSON.stringify({ ...o, source: undefined });
        if (strip(read(name)) !== strip(v)) fail(`src/themes/${name}.json differs from ${ref}: run --sync`);
      }
    }
  }
  const text = stylesheet();
  if (mode === '--check' || mode === '--drift') {
    for (const [file, want] of [[OUT, text], [LIST, list()]])
      if (fs.readFileSync(file, 'utf8') !== want) fail(`${path.relative(WEB, file)} is stale: run node scripts/themes.mjs`);
  } else {
    fs.writeFileSync(OUT, text);
    fs.writeFileSync(LIST, list());
  }
}
