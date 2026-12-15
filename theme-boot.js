// Loaded synchronously in <head> of privacy.html and terms.html so the app's saved theme applies
// before first paint. Inline scripts are blocked by CSP (script-src 'self'), which is why this
// lives in its own file. The key must match THEME_KEY in app.js.
(() => {
  try {
    const t = window.localStorage.getItem("txtshell-theme-v1");
    if (t === "dark" || t === "light") document.documentElement.setAttribute("data-theme", t);
  } catch {
    // Storage unavailable -> follow the OS theme.
  }
})();
