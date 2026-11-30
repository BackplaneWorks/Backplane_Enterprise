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

## Design language

It is Backplane's: square corners, quiet colours, one accent, mono type. The rules that keep
it that way:

- **Tokens only.** Colours come from `styles/tokens.css` (Backplane's dark palette and its
  light one, `html.light`). No hex in components; SVG takes `var(--…)` too. Washes derive
  from the palette with `color-mix`, so both themes follow.
- **Light and dark are equals.** Auto follows the system; the choice is a device preference
  applied before first paint by `/theme-init.js` (the CSP allows no inline script).
- **Text.** `--text` for content, `--dim` for second lines that carry data and for captions,
  `--faint` (about 3:1) for decoration and placeholders only.
- **One idiom each.** `Panel` for a bordered section, `.tbl` inside `.tbl-wrap` for tables
  (identifiers never wrap; the table scrolls), `Status` for state, `Tag` for labels, `.seg`
  for a switch, `Empty` for nothing-here, `.inset-form` for a create form opened in a panel.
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
