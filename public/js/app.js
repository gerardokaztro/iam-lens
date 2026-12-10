// Navegación: modos (Política · Diff · Plan · Cuenta) y tema claro/oscuro. Todo vive en memoria: nada se guarda.
(function(){
  const L = window.IAMLens;
  const $ = id => document.getElementById(id);
  const modesEl = $("ws-modes");
  if (!modesEl) return;
  const panels = { policy: $("mode-policy"), diff: $("mode-diff"), plan: $("mode-plan"), account: $("mode-account") };

  function setMode(name){
    Object.keys(panels).forEach(k => { panels[k].hidden = k !== name; });
    window.scrollTo(0, 0);
  }
  const tabs = L.setupTabs(modesEl, btn => setMode(btn.dataset.mode));
  // Para enlaces internos ("Modo cuenta" en la nota de Riesgos).
  L.goMode = name => { const b = $("mode-tab-" + name); if (b) { tabs.select(b, false); b.focus(); } };

  // ---- tema ----
  const root = document.documentElement, meta = document.querySelector('meta[name="theme-color"]');
  const dark = $("theme-dark"), light = $("theme-light");
  let chosen = false; // si la persona eligió un tema, deja de seguir al sistema
  function setTheme(t){
    root.setAttribute("data-theme", t);
    dark.classList.toggle("on", t === "dark"); light.classList.toggle("on", t === "light");
    dark.setAttribute("aria-pressed", t === "dark" ? "true" : "false"); light.setAttribute("aria-pressed", t === "light" ? "true" : "false");
    if (meta) meta.setAttribute("content", t === "light" ? "#F7F8FB" : "#0B0F1A");
  }
  setTheme(root.getAttribute("data-theme") === "light" ? "light" : "dark");
  dark.addEventListener("click", () => { chosen = true; setTheme("dark"); });
  light.addEventListener("click", () => { chosen = true; setTheme("light"); });
  if (window.matchMedia) {
    const mq = matchMedia("(prefers-color-scheme: light)");
    const follow = e => { if (!chosen) setTheme(e.matches ? "light" : "dark"); };
    if (mq.addEventListener) mq.addEventListener("change", follow); else if (mq.addListener) mq.addListener(follow);
  }
})();
