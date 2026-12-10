// ================= DIFF DE POLÍTICAS =================
// Motor (diffPolicies) + render (renderHtml). Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const { norm, expandActions, expandList, esc, icon, statementsOf } = window.IAMLens;
  // Pares "acción → recurso" de los Allow de la política. La clave "a  →  r" decide qué es igual y qué cambia.
  function statementKeySet(policy){
    const pairs = new Map();
    statementsOf(policy).forEach(stmt => {
      if (!stmt || stmt.Effect !== "Allow") return;
      const actions = expandActions(stmt.Action);
      const resources = expandList(stmt.Resource).map(norm);
      actions.forEach(a => {
        (resources.length ? resources : ["(sin resource)"]).forEach(r => pairs.set(a + "  →  " + r, { a, r }));
      });
    });
    return pairs;
  }
  // Riesgos que aparecen en B y no estaban en A (se comparan por título: cada patrón y cada wildcard tiene el suyo).
  function newRisks(polA, polB){
    const an = window.IAMLens.analyzer;
    if (!an) return [];
    const before = new Set(an.analyzeRisk(polA).map(f => f.title));
    return an.analyzeRisk(polB).filter(f => !before.has(f.title));
  }
  function diffPolicies(polA, polB){
    const A = statementKeySet(polA), B = statementKeySet(polB);
    const gained = [...B.keys()].filter(k => !A.has(k)).sort().map(k => B.get(k));
    const lost = [...A.keys()].filter(k => !B.has(k)).sort().map(k => A.get(k));
    const same = [...A.keys()].filter(k => B.has(k));
    const svcOf = x => x.a.indexOf(":") > 0 ? x.a.slice(0, x.a.indexOf(":")) : x.a;
    const gainedBySvc = {}, lostBySvc = {};
    gained.forEach(x => (gainedBySvc[svcOf(x)] = gainedBySvc[svcOf(x)] || []).push(x));
    lost.forEach(x => (lostBySvc[svcOf(x)] = lostBySvc[svcOf(x)] || []).push(x));
    return { gained, lost, same, gainedBySvc, lostBySvc, newRisks: newRisks(polA, polB) };
  }
  // ---------- Render ----------
  const SEV_CLASS = { crit: "critical", high: "high", med: "medium", na: "none" };
  const SEV_LABEL = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
  const row = (cls, sign, x) => `<div class="dl ${cls}"><span class="sg">${sign}</span><span class="a" title="${esc(x.a)}">${esc(x.a)}</span><span class="r" title="${esc(x.r)}">${esc(x.r)}</span></div>`;
  function renderHtml(d){
    const svcs = [...new Set([...Object.keys(d.gainedBySvc), ...Object.keys(d.lostBySvc)])].sort();
    const n = d.newRisks.length;
    const sum = `<div class="dsum"><div class="dpill add"><b>+${d.gained.length}</b><span>permisos ganados</span></div>` +
      `<div class="dpill del"><b>−${d.lost.length}</b><span>permisos perdidos</span></div>` +
      `<div class="dpill"><b class="muted">${d.same.length}</b><span>sin cambios</span></div>` +
      (n ? `<div class="dpill risk"><b>${n}</b><span>riesgo${n > 1 ? "s" : ""} nuevo${n > 1 ? "s" : ""}</span></div>` : "") + `</div>`;
    const risks = n ? `<div class="fl">` + d.newRisks.map(f =>
      `<div class="fi"><div class="fi-h static"><span class="sev ${SEV_CLASS[f.sev]}"><i></i>${SEV_LABEL[f.sev]}</span>` +
      `<span class="fi-t">${esc(f.title)}<small>Aparece en B${f.actions && f.actions.length ? " · " + esc(f.actions.join(" + ")) : ""}</small></span><span></span><span></span></div></div>`).join("") + `</div>` : "";
    const changes = !svcs.length
      ? `<div class="ok-state">${icon("check")}<div><b>Sin cambios de permisos</b><span class="fg2">Ambas políticas otorgan exactamente los mismos permisos (acción × recurso).</span></div></div>`
      : svcs.map(s => {
        const g = d.gainedBySvc[s] || [], l = d.lostBySvc[s] || [];
        return `<div class="dgrp"><div class="dgrp-h"><span class="svc-btn static">${esc(s)}</span><span class="muted">${g.length ? "+" + g.length : ""} ${l.length ? "−" + l.length : ""}</span></div>` +
          g.map(x => row("add", "+", x)).join("") + l.map(x => row("del", "−", x)).join("") + `</div>`;
      }).join("");
    return `<div class="stack">${sum}${risks}${changes}</div>`;
  }
  window.IAMLens.diff = { statementKeySet, diffPolicies, renderHtml };
})();
