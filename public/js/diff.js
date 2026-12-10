// ================= DIFF DE SEGURIDAD =================
// Render (renderHtml) del diff del motor (js/engine/diff.js): permisos efectivos por acción y nivel de acceso,
// recursos ampliados o reducidos, condiciones y Deny que cambian, y rutas de escalación que se abren o se cierran.
// Sin acceso al DOM: lo conectan js/workspace.js (modo Diff) y js/plan.js (cambios por recurso del modo Plan).
(function(){
  const L = window.IAMLens;
  const { esc, icon } = L;
  const E = L.engine;

  const diffPolicies = (polA, polB) => E.diff.compare(polA, polB);

  const LEVEL_LABEL = { perm: "Permisos", write: "Write", tag: "Tagging", read: "Read", list: "List" };
  const MAX_ROWS = 40, MAX_SERVICES = 40;
  const lv = level => level ? `<span class="lv ${level}">${LEVEL_LABEL[level]}</span>` : `<span class="lv unk">Sin clasificar</span>`;
  const list = (xs, n) => { const a = xs.slice(0, n || 3).map(esc).join(", "); return xs.length > (n || 3) ? a + " y " + (xs.length - (n || 3)) + " más" : a; };
  const row = (cls, sign, a, r, title) => `<div class="dl ${cls}"><span class="sg">${sign}</span><span class="a" title="${esc(title || "")}">${a}</span><span class="r" title="${esc(r)}">${esc(r)}</span></div>`;

  function status(d){
    if (d.unchanged) return "Sin cambios de seguridad.";
    if (d.created) return "Se crea: todo el acceso es nuevo.";
    if (d.deleted) return "Se borra: todo el acceso se pierde.";
    return d.widens && d.narrows ? "Amplía y reduce el acceso." : d.widens ? "Amplía el acceso." : "Reduce el acceso.";
  }
  function pills(d){
    const c = d.counts, nRisk = c.newFindings + c.nowUnconditional;
    const p = (cls, n, txt, show) => show || n ? `<div class="dpill ${cls}"><b>${n}</b><span>${txt}</span></div>` : "";
    return `<div class="dsum">` +
      `<div class="dpill add"><b>+${c.gained}</b><span>acci${c.gained === 1 ? "ón ganada" : "ones ganadas"}</span></div>` +
      `<div class="dpill del"><b>−${c.lost}</b><span>acci${c.lost === 1 ? "ón perdida" : "ones perdidas"}</span></div>` +
      p("add", c.widened, c.widened === 1 ? "con más recursos" : "con más recursos") +
      p("add", c.conditionsRemoved, c.conditionsRemoved === 1 ? "condición quitada" : "condiciones quitadas") +
      p("add", c.denyRemoved, c.denyRemoved === 1 ? "Deny quitado" : "Deny quitados") +
      p("risk", nRisk, nRisk === 1 ? "riesgo nuevo" : "riesgos nuevos") +
      p("", c.closed, c.closed === 1 ? "ruta que se cierra" : "rutas que se cierran") + `</div>`;
  }
  // Hallazgos (rutas que se abren, nuevos, sin condición ahora): filas del analizador con acordeón.
  function findingList(title, fs, state, prefix){
    if (!fs.length) return "";
    const A = L.analyzer;
    return `<div class="grp-t">${esc(title)}</div><div class="fl">` + fs.map(f => {
      const key = prefix + A.keyOf(f);
      return A.rowHtml(f, null, { key, open: state.open === key, sub: f.actions && f.actions.length ? f.actions.join(" + ") : "" });
    }).join("") + `</div>`;
  }
  // Cambios agrupados por servicio.
  function changes(d){
    const svc = new Map();
    const add = (s, html, rank) => { if (!svc.has(s)) svc.set(s, []); svc.get(s).push({ html, rank }); };
    const bySvc = new Map(d.actions.gainedByService.map(x => [x.service, x]));
    const lostBySvc = new Map(d.actions.lostByService.map(x => [x.service, x]));
    const groupActions = (xs, cls, sign, info) => {
      const per = new Map();
      xs.forEach(x => { if (!per.has(x.service)) per.set(x.service, []); per.get(x.service).push(x); });
      per.forEach((items, s) => {
        const meta = info.get(s);
        if (meta && meta.allOfService) {
          add(s, row(cls, sign, `${lv(items[0].level)} <b>${esc(s)}:*</b> <span class="muted">servicio completo · ${items.length} acciones</span>`, items[0].resources.join(", ")), cls === "add" ? 0 : 3);
          return;
        }
        items.slice(0, MAX_ROWS).forEach(x => add(s, row(cls, sign, lv(x.level) + " " + esc(x.action), (x.conditional ? "con condición · " : "") + x.resources.join(", "), x.action), cls === "add" ? 1 : 4));
        if (items.length > MAX_ROWS) add(s, row(cls, "…", `<span class="muted">y ${items.length - MAX_ROWS} acciones más</span>`, ""), cls === "add" ? 1 : 4);
      });
    };
    groupActions(d.actions.gained, "add", "+", bySvc);
    groupActions(d.actions.lost, "del", "−", lostBySvc);
    d.resources.widened.forEach(g => add(g.service, row("add", "↗", esc(list(g.actions)), "ahora también " + g.changed.join(", ") + (g.possible ? " (posible)" : "") + " · antes " + g.before.join(", "), g.actions.join(", ")), 2));
    d.resources.narrowed.forEach(g => add(g.service, row("del", "↘", esc(list(g.actions)), "ya no " + g.changed.join(", "), g.actions.join(", ")), 5));
    const cond = (xs, cls, sign, txt, rank) => {
      const per = new Map();
      xs.forEach(x => { if (!per.has(x.service)) per.set(x.service, []); per.get(x.service).push(x.action); });
      per.forEach((acts, s) => add(s, row(cls, sign, esc(list(acts)), txt, acts.join(", ")), rank));
    };
    cond(d.conditions.removed, "add", "!", "sin la condición: ahora aplica siempre", 2);
    cond(d.conditions.added, "del", "?", "ahora solo con condición", 5);
    cond(d.conditions.changed, "", "≈", "la condición cambió", 6);
    if (!svc.size) return "";
    const names = Array.from(svc.keys()).sort();
    return names.slice(0, MAX_SERVICES).map(s => {
      const rows = svc.get(s).sort((a, b) => a.rank - b.rank);
      const g = bySvc.get(s), l = lostBySvc.get(s);
      return `<div class="dgrp"><div class="dgrp-h"><span class="svc-btn static">${esc(s)}</span><span class="muted">${g ? "+" + g.total : ""} ${l ? "−" + l.total : ""}</span></div>` +
        rows.map(r => r.html).join("") + `</div>`;
    }).join("") + (names.length > MAX_SERVICES ? `<div class="note">${icon("info")}<div>… y ${names.length - MAX_SERVICES} servicios más con cambios.</div></div>` : "");
  }
  function denies(d){
    const one = (x, verb) => `<li>${verb} ${x.notAction ? "todo salvo " : ""}<span class="code">${esc(list(x.actions, 4))}</span> sobre <span class="code">${esc(list(x.resources, 2))}</span>${x.hasCondition ? " (con condición)" : ""}</li>`;
    const items = d.denies.removed.map(x => one(x, "Se quita el Deny de")).concat(d.denies.added.map(x => one(x, "Se agrega un Deny de")));
    return items.length ? `<div class="note${d.denies.removed.length ? " warn" : ""}">${icon(d.denies.removed.length ? "alert" : "info")}<div><ul class="conds">${items.join("")}</ul></div></div>` : "";
  }
  // state = { open: clave del hallazgo abierto | null }. opts.compact: sin pastillas (para el modo Plan).
  function renderHtml(d, state, opts){
    state = state || {}; opts = opts || {};
    if (d.unchanged) {
      return `<div class="ok-state">${icon("check")}<div><b>Sin cambios de seguridad</b><span class="fg2">Las dos versiones otorgan los mismos permisos efectivos: mismas acciones, recursos, condiciones y Deny. Cambian solo el orden, el Sid o el formato.</span></div></div>`;
    }
    const other = d.newFindings.filter(f => f.kind !== "pattern");
    const closed = d.resolved.length ? `<div class="grp-t">Se cierran o se resuelven</div><div class="chips">` +
      d.resolved.slice(0, 20).map(f => `<span class="chip">${esc(f.title)}</span>`).join("") + (d.resolved.length > 20 ? `<span class="chip">y ${d.resolved.length - 20} más</span>` : "") + `</div>` : "";
    const all = d.actions.allGained ? `<div class="err-box" role="alert">${icon("alert")}<b>Agrega "Action": "*"</b><p>La versión nueva concede todas las acciones de AWS.</p></div>` : "";
    return `<div class="stack">${opts.compact ? "" : `<p class="dstatus"><b>${esc(status(d))}</b></p>` + pills(d)}${all}` +
      findingList("Rutas de escalación que se abren", d.opened, state, "o|") +
      findingList("Ya existían y ahora no dependen de una condición", d.nowUnconditional, state, "u|") +
      findingList("Otros hallazgos nuevos", other, state, "n|") + closed + denies(d) + changes(d) + `</div>`;
  }
  window.IAMLens.diff = { diffPolicies, renderHtml, status };
})();
