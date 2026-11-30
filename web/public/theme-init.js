// Runs before first paint (a blocking same-origin script: the CSP allows no
// inline code) so a light-theme reader never sees a dark flash.
// Keep in step with src/lib/theme.ts.
(function () {
  var pref = 'system';
  try {
    var saved = window.localStorage.getItem('bp-ent-theme');
    if (saved === 'light' || saved === 'dark') pref = saved;
  } catch (e) {
    /* storage blocked: follow the system */
  }
  var light =
    pref === 'light' ||
    (pref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
  document.documentElement.classList.toggle('light', light);
})();
