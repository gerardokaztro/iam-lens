// ================= CONDICIONES =================
// Render (renderHtml) de cada bloque Condition en lenguaje simple. La traducción y los avisos son del motor
// (js/engine/conditions.js), con la semántica de AWS. Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const L = window.IAMLens;
  const { esc, icon, statementsOf, stmtLabel } = L;
  const E = L.engine;

  // Un elemento por statement (tenga o no Condition). Forma: ver .agents/tasks/sync-uiux-etapa3.md.
  const explain = policy => E.conditions.explain(policy);
  const withCondition = items => items.filter(x => x.hasCondition);

  const LEVEL = { error: "Error", security: "Seguridad", warning: "Aviso", suggestion: "Sugerencia" };
  // Partes del motor -> HTML. Lo que viene de la política (val, key) va escapado y en mono.
  function parts(list){
    return (list || []).map(p => p.t === "val" || p.t === "key" ? `<span class="v">${esc(p.v)}</span>`
      : p.t === "op" ? `<span class="op">${esc(p.v)}</span>` : esc(p.v)).join("");
  }
  function warningHtml(w){
    return `<div class="note warn">${icon("alert")}<div><b>${esc(LEVEL[w.level] || "Aviso")}:</b> ${parts(w.parts)} ` +
      `<a href="${esc(w.doc)}" target="_blank" rel="noopener noreferrer">Fuente: AWS ${icon("link")}</a></div></div>`;
  }
  function renderHtml(policy){
    const stmts = statementsOf(policy);
    const items = withCondition(explain(policy));
    if (!items.length) {
      return `<div class="note">${icon("info")}<div>Esta política no tiene bloques Condition. Sus ${stmts.length} statement${stmts.length === 1 ? "" : "s"} aplican siempre que la acción y el recurso coincidan, sin restricciones adicionales.</div></div>`;
    }
    const nWarn = items.reduce((n, x) => n + x.warnings.length, 0);
    const head = `<div class="note">${icon("info")}<div>Todas las condiciones de un statement se tienen que cumplir (Y); dentro de una condición, basta con uno de los valores (O), salvo en los operadores negados, donde no puede ser ninguno. ` +
      `<a href="${esc(items[0].logicDoc)}" target="_blank" rel="noopener noreferrer">Cómo lo evalúa AWS ${icon("link")}</a>` +
      (nWarn ? ` · ${nWarn} aviso${nWarn === 1 ? "" : "s"} en las tarjetas.` : "") + `</div></div>`;
    return `<div class="stack">${head}` + items.map(x => {
      const label = stmts[x.index] ? stmtLabel(stmts[x.index], x.index) : "Statement " + x.index;
      const eff = x.effect === "Deny" ? "Deny" : "Allow";
      const sentence = parts(x.sentence).replace(/ solo si:$/, " <em>solo si</em> ") +
        x.clauses.map((c, i) => (i > 0 ? "<em> y </em>" : "") + parts(c.parts)).join("");
      return `<div class="card cx" data-stmt="${x.index}"><div class="cx-h"><span class="eff ${eff}">${x.effect === "Deny" ? "Deniega" : x.effect === "Allow" ? "Permite" : "Effect inválido"}</span><span class="code">${esc(label)}</span>` +
        (x.warnings.length ? `<span class="chip">${x.warnings.length} aviso${x.warnings.length === 1 ? "" : "s"}</span>` : "") + `</div>` +
        `<p class="sentence">${sentence}.</p><div class="clauses">` + x.clauses.map((c, i) =>
          `<div class="clause"><span class="num">${i + 1}</span><div><div>${parts(c.parts)}</div>` +
          `<div class="raw">${esc(c.raw)}</div></div></div>`).join("") + `</div>` +
        x.warnings.map(warningHtml).join("") + `</div>`;
    }).join("") + `</div>`;
  }
  window.IAMLens.conditions = { explain, withCondition, renderHtml, parts };
})();
