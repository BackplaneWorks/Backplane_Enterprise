# Backplane Enterprise web console

The portal the control plane serves at `/`: boards and review, the part library, orders, the
team workspace (machines, shared bots, vault, settings sync, tokens) and the admin console.
React 19 + Vite, no UI framework: three stylesheets and a handful of primitives.

## Run it

    npm ci
    npm run dev          # http://localhost:5173, /v1 proxied to the API on :8080
    npm run build        # tsc + production bundle in dist/ (what the app image serves)

Against the local stack (`./infra/docker/local/bootstrap-local.sh`, see `docs/QUICKSTART.md`)
sign in through the local OIDC provider as `admin@acme.test`.

The dev server injects styles inline, which the page's own CSP refuses, so `npm run dev`
is for logic only. To see the real thing against a live API, preview a build:

    npx vite build && npx vite preview --port 5179   # /v1 is proxied here too

`VITE_ENABLE_SANDBOX=1` adds "Enter as <role>" to the sign-in page: the whole console on
synthetic data, with no backend. It is off in the image the control plane ships.

## Check it

    npm run typecheck
    npm test                       # vitest: contract tests against a recording fetch
    node visual/shoot.mjs          # every route × role × theme × width; see visual/README.md
    ../e2e/scripts/run-live.sh live   # Playwright against the local stack

`src/__tests__/live.test.tsx` and `codev.test.tsx` pin what the console sends: exact paths,
bodies and the CSRF header for each flow, and which endpoints a role's page load touches.
`security.test.ts` keeps the source free of `innerHTML`, inline styles, `eval` and web
storage (the theme preference in `lib/theme.ts` is the one allowed key).

## The kit

`src/components/kit` holds the desktop app's primitives for the web: same names, same states, same
theme values (`styles/kit.css`). Build new screens from it. The `.btn`, `.seg`, `.tabs`, `.input`
and `.switch` classes still work while older screens move over; do not use them in new ones.
`node visual/kit.mjs` draws every control in every theme into `visual/out/`.

```tsx
import {
  Button, ButtonLink, Choice, Field, IconButton, Input, PageState, Row, Section, Segmented,
  Select, Sheet, Slide, Squinner, Switch, Tabs, TextArea, Tick,
} from '../components/kit';

// One `call` in a place: the thing to press. Everything else is plain, quiet or danger.
<Button kind="call" busy={saving} onClick={save}>Save</Button>
<Button onClick={cancel}>Cancel</Button>
<Button kind="quiet" size="sm">Details</Button>
<Button kind="danger">Remove</Button>            // asks once more in its own row…
<Button kind="fill-bad">Yes, remove it</Button>  // …with this
<Button open={menuOpen} onClick={toggle}>More</Button>
<ButtonLink href="/signup">Create a workspace</ButtonLink>
<IconButton label="Refresh" icon={<Icon name="overview" />} onClick={refresh} />

// Choosing. Segmented: one of a few in view. Choice: a filter. Switch: takes effect now. Tick: for a form.
<Segmented label="Layers" value={mode} onChange={setMode}
  options={[{ value: 'show', label: 'Show' }, { value: 'hide', label: 'Hide' }]} />
<Choice chosen={mine} onChange={setMine}>Only mine</Choice>
<Switch on={alwaysOn} onChange={setAlwaysOn}>Always on</Switch>
<Tick checked={agreed} onChange={(e) => setAgreed(e.target.checked)}>I have a backup</Tick>
<Slide label="Monthly limit" value={limit} max={500} say={(v) => `$${v}`} onChange={setLimit} />

// Fields. Field ties the label, hint and error to the one control inside it.
<Field label="Name" hint="Shown to everyone" error={nameError}>
  <Input value={name} onChange={(e) => setName(e.target.value)} />
</Field>
<Field label="Role"><Select value={role} onChange={pickRole}><option>Engineer</option></Select></Field>
<Field label="Notes"><TextArea rows={3} /></Field>

// Layout.
<Tabs label="Team sections" tabs={[{ id: 'people', label: 'People' }]} value={tab} onChange={setTab} controls="team" />
<div role="tabpanel" id="team" aria-labelledby={`team-tab-${tab}`}>…</div>
<Section title="Seats" note="3 of 5" actions={<Button size="sm">Add</Button>}>
  <Row side="Engineer" chosen={id === picked} onClick={() => pick(id)}>Ada</Row>
</Section>
<Sheet open={adding} title="Add a seat" busy={saving} onClose={close}
  actions={<Button kind="call" onClick={add}>Add</Button>}>…</Sheet>

// Every page and panel has all four of these.
<PageState state="loading" title="Loading seats…" />
<PageState state="empty" title="No seats yet" actions={<Button kind="call">Add a seat</Button>} />
<PageState state="error" onRetry={load}>{message}</PageState>
<PageState state="denied">Ask an admin for the Members permission.</PageState>
<Squinner />  // beside words that say what is happening
```

Words in a colour use `--ok-ink`, `--warn-ink`, `--bad-ink` and `--accent-ink`, which read on every
surface; the plain `--ok`, `--warn`, `--bad` and `--accent` are for fills and lines. `--faint` is
never for words.

### Where each one comes from

| Desktop (`screens/kit.rs`) | Web |
| --- | --- |
| `call`, `plain`, `button` | `Button` with `kind="call"`, or none |
| `fill` | `Button` with `kind="fill-ok"` or `"fill-bad"` |
| `quiet`, `danger` | `Button` with `kind="quiet"` or `"danger"` |
| `open` | `Button` with `open` |
| `on`, `choice` | `Choice`; also what `Segmented`, `Switch` and `open` show when in force |
| `track`, `segment` | `Segmented` |
| `well` | `Input`, `TextArea`, `Select` |
| `switch`, `tick`, `slide` | `Switch`, `Tick`, `Slide` |
| `squinner` | `Squinner` |
| `row`, `row_bar` | `Row` with `chosen` |
| `strip`, the shell's `tab` | `Tabs` |
| `sect`, the shell's `section` | `Section` |
| `boxed`, `rim` (menus, cards) | `Sheet` |
| `bar`, `tools`, `gutter` | No component: surfaces the page frame draws from `--bar-*`, `--tools-*`, `--gutter` |
| `soft`, `keycap`, `glass`, `wire`, `ink` | None: other ways to draw the same controls, which no built-in theme selects |
| None | `Field`, `ButtonLink`, `PageState`: the web needs labels, links and page states |

## Design language

It is the desktop app's: dark panels with a little relief, quiet colours, one accent. The rules
that keep it that way:

- **Tokens only.** Colours, relief and corners come from `styles/themes.css`, which
  `node scripts/themes.mjs` makes from the desktop app's theme files in `src/themes/`; never edit
  it by hand. No hex in components; SVG takes `var(--…)` too.
- **Every theme is an equal.** Workbench, Dark and Light, each with its own accent or one of
  eight. Auto is Workbench on a dark system and Light on a light one. The choice is a device
  preference applied before first paint by `/theme-init.js` (the CSP allows no inline script).
- **Text.** `--text` for content, `--dim` for second lines and captions on a plain surface. On a
  chosen row or a hovered control everything is `--text`: `--dim` does not read there.
- **One idiom each.** The kit for anything to press, set or choose, and `PageState` for a page
  with nothing to show. `Panel` for a bordered section, `.tbl` inside `.tbl-wrap` for tables
  (identifiers never wrap; the table scrolls), `Status` for state, `Tag` for labels.
  A destructive action asks once more in its own row; there are no modal confirms.
- **Nothing invented.** The console shows what the server returned. After a change it applies
  the server's record, not a local guess; it draws no decorative data (the board view shows
  the pushed KiCad render, or the real placement and nothing else).
- **Narrow screens.** The sidebar becomes a tab row under 860px and sign-out moves to the top
  bar. A page never scrolls sideways: the sweep fails if one does.

## Where things are

    src/views/            one file per tab; larger sections in views/<tab>/
    src/components/       primitives (ui.tsx), the app shell, the board viewport
    src/context/          the session: principal, permissions, shared stores, hash routes
    src/api/              the typed client (cookie session, X-BP-CSRF on every write)
    src/lib/rbac.ts       mirror of the server's role matrix, used only in the sandbox;
                          a live session uses the permissions `/v1/me` returns
    src/data/             sandbox data
    visual/               the headless screenshot sweep
