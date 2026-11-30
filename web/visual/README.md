# Visual sweep

`node visual/shoot.mjs` builds the sandbox bundle, serves it from the script and drives a
headless Chrome over the DevTools protocol: every route × role × theme (dark, light) ×
width (1440, 768, 390) lands in `visual/out/` as a PNG, with `report.txt` beside them.

It exits 1 when any page logs a console error or warning, throws, or scrolls sideways, so
it doubles as a layout regression check. No dependencies, no display, no backend: the
`/v1` API answers 401 and the pages are entered through the sandbox roles.

    node visual/shoot.mjs            # full sweep (about a minute)
    node visual/shoot.mjs --quick    # org admin, 1440 wide, both themes
    node visual/shoot.mjs --no-build # reuse the last bundle
    VISUAL_ROUTES=workspace node visual/shoot.mjs   # extra `#/route`s for every role

`CHROME_BIN` picks the browser. `visual/out/` and `visual/.dist/` are not committed.
