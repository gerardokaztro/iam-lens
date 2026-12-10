// ================= BLAST RADIUS =================
// Motor (blastRadius) + render (renderHtml). Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const { expandActions, hasWildcard, globToRegExp, esc, icon, statementsOf } = window.IAMLens;

  // Nivel de acceso de cada acción: tabla real de Policy Sentry (Salesforce, MIT), generada por
  // scripts/build-data.py en public/js/data/access-levels.js. Sin heurísticas: lo que no está en la tabla
  // queda "sin clasificar" en vez de adivinarse.
  const CODE_TO_LEVEL = { L: "list", R: "read", W: "write", P: "perm", T: "tag" };
  const LEVELS = ["perm", "write", "tag", "read", "list"]; // orden de visualización: de mayor a menor impacto
  const LEVEL_LABEL = { list: "List", read: "Read", write: "Write", perm: "Permisos", tag: "Tagging" };
  const LEVEL_ORDER = { perm: 0, write: 1, tag: 2, read: 3, list: 4 };
  const LEVEL_COLOR = { perm: "var(--crit)", write: "var(--high)", tag: "var(--med)", read: "var(--cyan)", list: "var(--fg-disabled)" };
  const ALL_SERVICES = "* (todos los servicios)";
  const MAX_UNCLASSIFIED_SHOWN = 25;

  let db = null; // { actions: Map("svc:accion" -> nivel), byService: Map(svc -> [acciones]), meta }
  function loadDb(){
    if (db) return db;
    const data = window.IAMLensData && window.IAMLensData.accessLevels;
    if (!data) throw new Error("No se cargó la tabla de niveles de acceso (js/data/access-levels.js).");
    const actions = new Map(), byService = new Map();
    Object.keys(data.services).forEach(svc => {
      const names = [];
      Object.keys(data.services[svc]).forEach(code => {
        data.services[svc][code].split(" ").forEach(n => { actions.set(svc + ":" + n, CODE_TO_LEVEL[code]); names.push(n); });
      });
      byService.set(svc, names);
    });
    db = { actions, byService, meta: data.meta };
    return db;
  }

  // Acciones concretas de la tabla que cubre una entrada de la política (acepta comodines IAM * y ?).
  function expand(pattern){
    const { actions, byService } = loadDb();
    if (!hasWildcard(pattern)) return actions.has(pattern) ? [pattern] : [];
    const i = pattern.indexOf(":");
    if (i === -1) return [];
    const svcPat = pattern.slice(0, i);
    const nameRe = globToRegExp(pattern.slice(i + 1));
    const services = hasWildcard(svcPat)
      ? Array.from(byService.keys()).filter(s => globToRegExp(svcPat).test(s))
      : (byService.has(svcPat) ? [svcPat] : []);
    const out = [];
    services.forEach(svc => byService.get(svc).forEach(n => { if (nameRe.test(n)) out.push(svc + ":" + n); }));
    return out;
  }

  const emptyLevels = () => ({ list: new Set(), read: new Set(), write: new Set(), perm: new Set(), tag: new Set() });

  function blastRadius(policy){
    const { actions, meta } = loadDb();
    const granted = new Set();      // acciones concretas "svc:accion" que concede la política
    const unclassified = new Set(); // entradas que no coinciden con ninguna acción de la tabla
    let all = false;
    const statements = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
    statements.forEach(stmt => {
      if (!stmt || stmt.Effect !== "Allow") return;
      expandActions(stmt.Action).forEach(a => {
        if (a === "*" || a === "*:*") { all = true; return; }
        const hits = expand(a);
        if (hits.length === 0) unclassified.add(a); else hits.forEach(h => granted.add(h));
      });
    });

    const byService = {};
    if (all) {
      // "*" ya cubre cualquier otra entrada: una sola tarjeta con los totales reales de toda la tabla.
      unclassified.clear();
      const lv = byService[ALL_SERVICES] = emptyLevels();
      actions.forEach((level, k) => lv[level].add(k));
      return { byService, unclassified, serviceCount: meta.services, meta };
    }
    granted.forEach(k => {
      const svc = k.slice(0, k.indexOf(":"));
      (byService[svc] = byService[svc] || emptyLevels())[actions.get(k)].add(k);
    });
    return { byService, unclassified, serviceCount: Object.keys(byService).length, meta };
  }

  // ---------- Render ----------
  const COLS = ["list", "read", "write", "perm", "tag"]; // de menor a mayor impacto, como la matriz del diseño
  const MAX_CHIPS = 200;
  // Servicios en los que la política concede "svc:*" completo: la celda muestra "todo" en vez de un número.
  function fullServices(policy){
    const out = new Set();
    statementsOf(policy).forEach(stmt => {
      if (!stmt || stmt.Effect !== "Allow") return;
      expandActions(stmt.Action).forEach(a => { if (a.endsWith(":*") && a.indexOf(":") === a.length - 2) out.add(a.slice(0, -2)); });
    });
    return out;
  }
  // Con Action "*" no hay una fila por servicio: se cuentan los servicios de la tabla real que tienen cada nivel.
  function tableServicesWith(level){
    const seen = new Set();
    loadDb().actions.forEach((lv, k) => { if (lv === level) seen.add(k.slice(0, k.indexOf(":"))); });
    return seen.size;
  }
  // state = { sel: servicio seleccionado | null }
  function renderHtml(res, policy, state){
    state = state || {};
    const { byService, unclassified, serviceCount, meta } = res;
    const names = Object.keys(byService);
    if (names.length === 0 && unclassified.size === 0) {
      return `<div class="note">${icon("info")}<div>No se encontraron acciones Allow en esta política.</div></div>`;
    }
    const isAll = names.indexOf(ALL_SERVICES) !== -1;
    const full = fullServices(policy);
    const unkBySvc = {};
    unclassified.forEach(a => { const i = a.indexOf(":"); const svc = i > 0 ? a.slice(0, i) : "(sin servicio)"; (unkBySvc[svc] = unkBySvc[svc] || new Set()).add(a); });
    const rows = names.concat(Object.keys(unkBySvc).filter(x => !byService[x]));
    const worst = svc => byService[svc] ? Math.min(9, ...LEVELS.filter(l => byService[svc][l].size > 0).map(l => LEVEL_ORDER[l])) : 10;
    rows.sort((a, b) => worst(a) - worst(b) || a.localeCompare(b));
    const totals = { list: 0, read: 0, write: 0, perm: 0, tag: 0 };
    names.forEach(s => LEVELS.forEach(l => { totals[l] += byService[s][l].size; }));
    const withWrite = isAll ? tableServicesWith("write") : names.filter(s => byService[s].write.size > 0).length;
    const withPerm = isAll ? tableServicesWith("perm") : names.filter(s => byService[s].perm.size > 0).length;
    const banner = isAll ? `<div class="err-box" role="alert">${icon("alert")}<b>Todos los servicios de AWS</b><p>La política incluye "Action": "*". El alcance es la cuenta completa.</p></div>` : "";
    const stats = `<div class="card pad"><div class="stat-row">` +
      `<div class="stat"><div class="n">${serviceCount}</div><div class="l">servicios</div></div>` +
      `<div class="stat"><div class="n c-medium">${withWrite}</div><div class="l">con escritura</div></div>` +
      `<div class="stat"><div class="n c-high">${withPerm}</div><div class="l">gestionan permisos</div></div></div></div>`;
    const cell = (n, cls, allSvc) => n ? `<span class="cell on ${cls}"><span>${allSvc ? "todo" : n}</span></span>` : `<span class="cell"></span>`;
    const head = `<thead><tr><th scope="col">Servicio</th>${COLS.map(l => `<th scope="col">${LEVEL_LABEL[l]}</th>`).join("")}<th scope="col">Sin clasificar</th></tr></thead>`;
    const body = rows.map(svc => {
      const lv = byService[svc], unk = unkBySvc[svc] ? unkBySvc[svc].size : 0, sel = state.sel === svc;
      return `<tr class="${sel ? "sel" : ""}" data-svc="${esc(svc)}"><td><button type="button" class="svc-btn" data-svc="${esc(svc)}" aria-pressed="${sel ? "true" : "false"}">${esc(svc)}</button></td>` +
        COLS.map(l => `<td>${lv ? cell(lv[l].size, l, full.has(svc) && lv[l].size > 0) : cell(0, l)}</td>`).join("") +
        `<td>${cell(unk, "unk")}</td></tr>`;
    }).join("");
    const matrix = `<div class="mx"><table>${head}<tbody>${body}</tbody></table></div>`;
    let below;
    if (state.sel && (byService[state.sel] || unkBySvc[state.sel])) {
      const lv = byService[state.sel], groups = [];
      LEVELS.forEach(l => {
        if (!lv || !lv[l].size) return;
        const items = Array.from(lv[l]).sort();
        groups.push(`<div><div class="grp-t">${LEVEL_LABEL[l]} · ${items.length}</div><div class="chips">` +
          items.slice(0, MAX_CHIPS).map(a => `<span class="code">${esc(a)}</span>`).join("") +
          (items.length > MAX_CHIPS ? `<span class="chip">y ${items.length - MAX_CHIPS} más</span>` : "") + `</div></div>`);
      });
      if (unkBySvc[state.sel]) groups.push(`<div><div class="grp-t">Sin clasificar · ${unkBySvc[state.sel].size}</div><div class="chips">` +
        Array.from(unkBySvc[state.sel]).sort().map(a => `<span class="code">${esc(a)}</span>`).join("") + `</div></div>`);
      below = `<div class="card pad16"><div class="eyebrow">Acciones · ${esc(state.sel)}</div>${groups.join("")}</div>`;
    } else {
      below = `<div class="legend">` + LEVELS.slice().reverse().map(l => `<span><i class="${l}"></i>${LEVEL_LABEL[l]}: ${totals[l]}</span>`).join("") +
        (unclassified.size ? `<span><i class="unk"></i>Sin clasificar: ${unclassified.size}</span>` : "") + `</div>`;
    }
    let unkNote = "";
    if (unclassified.size) {
      const list = Array.from(unclassified).sort();
      const shown = list.slice(0, MAX_UNCLASSIFIED_SHOWN).map(esc).join(", ");
      const more = list.length > MAX_UNCLASSIFIED_SHOWN ? ` … y ${list.length - MAX_UNCLASSIFIED_SHOWN} más` : "";
      unkNote = `<div class="note warn">${icon("alert")}<div><b>Sin clasificar ×${unclassified.size}.</b> No coinciden con ninguna acción de la base de Policy Sentry (nombre mal escrito, acción posterior al snapshot o servicio no incluido). No se les asigna nivel: ${shown}${more}</div></div>`;
    }
    const src = `<div class="note">${icon("info")}<div>Niveles de acceso según Policy Sentry (Salesforce, MIT), snapshot del ${esc(meta.commitDate)} (${esc(String(meta.commit).slice(0, 7))}). Los comodines se expanden contra esa tabla; las acciones creadas después del snapshot no se cuentan.</div></div>`;
    return `<div class="stack">${banner}${stats}${matrix}${below}${unkNote}${src}</div>`;
  }
  window.IAMLens.blast = { blastRadius, expand, renderHtml, ALL_SERVICES };
})();
