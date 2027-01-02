// Runs before first paint (a blocking same-origin script: the CSP allows no
// inline code) so nobody sees a flash of another theme.
// Keep in step with src/lib/theme.ts; themes.test.ts runs both.
(function () {
  var value = '';
  try {
    value = window.localStorage.getItem('bp-ent-theme') || '';
  } catch (e) {
    /* storage blocked: follow the system */
  }
  var parts = value.split('/');
  var theme = parts[0];
  if (/^(matte|chassis|steel|graphite|neon|night|warm|contrast|keycap|glass|wire|soft)$/.test(theme)) theme = 'cockpit';
  if (/^(daylight|ink)$/.test(theme)) theme = 'light';
  if (!/^(cockpit|dark|light)$/.test(theme)) {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'cockpit';
  }
  var root = document.documentElement;
  root.setAttribute('data-theme', theme);
  if (/^(orange|amber|red|pink|purple|blue|cyan|green)$/.test(parts[1])) root.setAttribute('data-accent', parts[1]);
  root.classList.toggle('light', theme === 'light');
})();
