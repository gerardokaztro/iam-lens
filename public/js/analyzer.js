// ================= ANALIZADOR DE RIESGOS =================
// Render (renderHtml) de los hallazgos. El análisis es el del motor (js/engine/policy.js), el mismo que usan la CLI
// y la GitHub Action. Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const L = window.IAMLens;
  const { esc, icon, statementsOf, stmtLabel } = L;
  const E = L.engine;

  const DATA = window.IAMLensData && window.IAMLensData.privesc;
  const PRIVESC_PATTERNS = DATA ? DATA.patterns : [];
  const SOURCES = DATA ? DATA.meta.sources : [];
  const SRC_BY_KEY = {};
  SOURCES.forEach(s => { SRC_BY_KEY[s.key] = s; });

  // Hallazgos: { sev, stmt, title, desc, fix, src, sevBy, kind, id, stmtIdx, actions, conditional, conditions, scope,
  // scopeNote, denyNote, doc }. Ver la API en .agents/tasks/sync-uiux-etapa3.md.
  const analyzeRisk = policy => E.policy.analyzeRisk(policy);

  // ---------- Render ----------
  // Severidad del repo -> clase visual: crit -> critical, high -> high, med -> medium, na (sin severidad) -> none.
  const SEV_CLASS = { crit: "critical", high: "high", med: "medium", na: "none" };
  const SEV_LABEL = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
  const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
  const SEVS = ["crit", "high", "med", "na"];
  const KIND_LABEL = { wildcard: "Wildcard", passrole: "PassRole", notaction: "NotAction", pattern: "Escalación de privilegios" };
  function sevPill(sev){ return `<span class="sev ${SEV_CLASS[sev]}"><i></i>${SEV_LABEL[sev]}</span>`; }
  // Partes de texto del motor ({ t, v }) -> HTML: los valores de la política van escapados y en mono.
  function partsHtml(parts){
    return (parts || []).map(p => p.t === "val" || p.t === "key" ? `<span class="v">${esc(p.v)}</span>` : p.t === "op" ? `<span class="op">${esc(p.v)}</span>` : esc(p.v)).join("");
  }
  // Enlaces a las fuentes que documentan el patrón. Nunca se atribuye una severidad a una fuente que no la define.
  function sourceLinks(f){
    const out = (f.src || []).map(r => {
      const s = SRC_BY_KEY[r.key];
      if (!s) return esc(r.key + " " + r.id);
      const isCategory = r.id.indexOf("category/") === 0;
      const url = r.key === "pf" && !isCategory ? s.refUrl.replace("{id}", encodeURIComponent(r.id)) : (r.key === "pf" ? s.url : s.refUrl);
      const label = isCategory ? `${s.name} (categoría ${r.id.slice(9)})` : `${s.name} ${r.id}`;
      return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)} ${icon("link")}</a>`;
    });
    if (f.doc) out.push(`<a href="${esc(f.doc.url)}" target="_blank" rel="noopener noreferrer">${esc(f.doc.label)} ${icon("link")}</a>`);
    return out;
  }
  function severityText(f){
    return f.sevBy === "own" ? "criterio de IAM Lens"
         : f.sevBy ? esc((SRC_BY_KEY[f.sevBy.split(":")[0]] || {}).name || f.sevBy)
         : f.sev === "na" ? "ninguna fuente la define para este conjunto de permisos" : "";
  }
  function keyOf(f){ return f.kind + "|" + f.id + "|" + f.title + "|" + (f.stmtIdx || []).join(","); }
  function sortFindings(findings){
    return findings.slice().sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev] || (a.conditional - b.conditional));
  }
  function countBySev(findings){
    const counts = { crit: 0, high: 0, med: 0, na: 0 };
    findings.forEach(f => { if (counts[f.sev] !== undefined) counts[f.sev]++; });
    return counts;
  }
  // Detalle de un hallazgo (también lo usan el Diff y el modo Plan).
  function detailHtml(f, stmts){
    const links = sourceLinks(f), sevTxt = severityText(f);
    const where = f.stmtIdx && f.stmtIdx.length ? f.stmtIdx.map(i => `<span class="code">${esc(stmts && stmts[i] ? stmtLabel(stmts[i], i) : "Statement " + i)}</span>`).join("")
      : '<span class="muted">Combina varios statements de la política</span>';
    const conds = (f.conditions || []).map(c => `<li>${partsHtml(c.parts)} <span class="raw">${esc(c.raw)}</span></li>`).join("");
    return `<div class="fi-b"><p>${esc(f.desc)}</p><dl class="kv">` +
      (f.actions && f.actions.length ? `<dt>Acciones</dt><dd>${f.actions.map(a => `<span class="code">${esc(a)}</span>`).join("")}</dd>` : "") +
      `<dt>Statement</dt><dd>${where}</dd>` +
      (f.scope && f.scope.length ? `<dt>Limitado a</dt><dd>${f.scope.map(r => `<span class="code">${esc(r)}</span>`).join("")}</dd>` : "") +
      (links.length ? `<dt>Fuente</dt><dd>${links.join(" · ")}</dd>` : "") +
      (sevTxt ? `<dt>Severidad</dt><dd>${sevTxt}</dd>` : "") +
      `</dl><div class="note">${icon("info")}<div><b>Fix sugerido:</b> ${esc(f.fix)}</div></div>` +
      (f.conditional ? `<div class="note warn">${icon("alert")}<div><b>Condicionado, no evaluado.</b> La ruta existe solo si se cumple esta condición, que IAM Lens no puede comprobar:` +
        (conds ? `<ul class="conds">${conds}</ul>` : "") + `</div></div>` : "") +
      (f.scopeNote ? `<div class="note">${icon("info")}<div>${esc(f.scopeNote)}</div></div>` : "") +
      (f.denyNote ? `<div class="note warn">${icon("alert")}<div>${esc(f.denyNote)}</div></div>` : "") + `</div>`;
  }
  // Fila con acordeón. opts: { open, key, sub } (sub: texto bajo el título).
  function rowHtml(f, stmts, opts){
    const key = opts.key || keyOf(f), isOpen = !!opts.open;
    const first = f.src && f.src[0] ? (SRC_BY_KEY[f.src[0].key] || {}).name : (f.doc ? "AWS" : "");
    const chip = first ? `<span class="chip src-chip hide-sm">${esc(first)}${f.src && f.src.length > 1 ? " +" + (f.src.length - 1) : ""}</span>` : `<span class="src-chip"></span>`;
    const where = opts.sub !== undefined ? opts.sub : (f.stmtIdx && f.stmtIdx.length ? f.stmtIdx.map(i => stmts && stmts[i] ? stmtLabel(stmts[i], i) : "Statement " + i) : ["política completa"]).join(", ");
    return `<div class="fi${isOpen ? " open" : ""}"><button type="button" class="fi-h" data-key="${esc(key)}" aria-expanded="${isOpen ? "true" : "false"}">` +
      `${sevPill(f.sev)}<span class="fi-t">${esc(f.title)}<small>${[esc(KIND_LABEL[f.kind] || "Hallazgo"), esc(where)].filter(Boolean).join(" · ")}${f.conditional ? ' · <span class="cond-tag">condicionado</span>' : ""}</small></span>${chip}${icon("chev", "chev")}</button>` +
      (isOpen ? detailHtml(f, stmts) : "") + `</div>`;
  }
  // state = { filter: sev | null, open: clave del hallazgo abierto | null }
  function renderHtml(findings, policy, state){
    state = state || {};
    const counts = countBySev(findings);
    const stmts = statementsOf(policy);
    const summary = `<div class="summary" role="group" aria-label="Filtrar por severidad">` + SEVS.map(s =>
      `<button type="button" data-sev="${s}" aria-pressed="${state.filter === s ? "true" : "false"}"${counts[s] ? "" : ' class="zero"'}>` +
      `<div class="n ${SEV_CLASS[s]}">${counts[s]}</div><div class="l"><i class="bg-${SEV_CLASS[s]}"></i>${SEV_LABEL[s]}</div></button>`).join("") + `</div>`;
    let body;
    if (findings.length === 0) {
      body = `<div class="ok-state">${icon("check")}<div><b>Sin hallazgos</b><span class="fg2">No se detectaron wildcards críticos ni patrones conocidos de escalación de privilegios en esta política.</span></div></div>`;
    } else {
      const list = sortFindings(findings).filter(f => !state.filter || f.sev === state.filter);
      body = `<div class="fl">` + list.map(f => rowHtml(f, stmts, { open: state.open === keyOf(f) })).join("") + `</div>`;
    }
    const nCond = findings.filter(f => f.conditional).length;
    const condNote = nCond ? `<div class="note warn">${icon("alert")}<div>${nCond} hallazgo${nCond === 1 ? "" : "s"} depende${nCond === 1 ? "" : "n"} de condiciones que IAM Lens no evalúa (solo evalúa <span class="code">iam:PassedToService</span>). Ábrelos para ver qué tiene que cumplirse.</div></div>` : "";
    const note = `<div class="note">${icon("info")}<div>La política se evalúa de forma aislada contra ${PRIVESC_PATTERNS.length} patrones documentados. Una identidad puede completar una ruta con permisos que tenga en otras políticas. Para eso usa <button type="button" class="linkbtn" data-go="account">Modo cuenta</button>.</div></div>`;
    return `<div class="stack">${summary}${body}${condNote}${note}</div>`;
  }
  window.IAMLens.analyzer = { analyzeRisk, PRIVESC_PATTERNS, renderHtml, rowHtml, detailHtml, partsHtml, sourceLinks, countBySev, SEV_CLASS, SEV_LABEL, keyOf, sevPill };
})();
