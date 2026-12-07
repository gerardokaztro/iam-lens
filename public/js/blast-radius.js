// ================= TAB 4: BLAST RADIUS =================
(function(){
  const { expandActions, parseOrThrow, hasWildcard, globToRegExp, esc } = window.IAMLens;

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

  function renderBlast(res){
    const { byService, unclassified, serviceCount, meta } = res;
    const services = Object.keys(byService);
    const results = document.getElementById("b-results");
    if (services.length === 0 && unclassified.size === 0) { results.innerHTML = `<div class="empty-ok">No se encontraron acciones Allow en esta política.</div>`; results.style.display = "block"; return; }

    const totals = { list:0, read:0, write:0, perm:0, tag:0 };
    services.forEach(s => { LEVELS.forEach(l => totals[l] += byService[s][l].size); });
    const totalActions = LEVELS.reduce((a, l) => a + totals[l], 0);
    const pctBase = totalActions || 1;

    let bar = `<div class="br-bar">`;
    LEVELS.forEach(l => {
      if (totals[l] > 0) bar += `<div style="width:${(totals[l] / pctBase * 100).toFixed(1)}%;background:${LEVEL_COLOR[l]}"></div>`;
    });
    bar += `</div>`;
    const legend = `<div class="br-legend">` + LEVELS.map(l =>
      `<span><i style="background:${LEVEL_COLOR[l]}"></i>${LEVEL_LABEL[l]}: ${totals[l]}</span>`).join("") +
      (unclassified.size ? `<span><i class="unk"></i>Sin clasificar: ${unclassified.size}</span>` : "") + `</div>`;

    const summary = `<div class="summary">
      <div class="stat"><div class="n">${serviceCount}</div><div class="l">Servicios tocados</div></div>
      <div class="stat"><div class="n" style="color:var(--crittext)">${totals.perm}</div><div class="l">Acciones de permisos</div></div>
      <div class="stat"><div class="n" style="color:var(--hightext)">${totals.write}</div><div class="l">Acciones de escritura</div></div>
      <div class="stat"><div class="n">${totalActions}</div><div class="l">Total acciones</div></div>
    </div>`;

    const worst = s => Math.min(9, ...LEVELS.filter(l => byService[s][l].size > 0).map(l => LEVEL_ORDER[l]));
    const cards = services
      .sort((s1, s2) => worst(s1) - worst(s2))
      .map(svc => {
        const lv = byService[svc];
        const pills = LEVELS.filter(l => lv[l].size > 0)
          .map(l => `<span class="pill ${l}">${LEVEL_LABEL[l]} ×${lv[l].size}</span>`).join("");
        return `<div class="svc-card"><div class="svc-name">${esc(svc)}</div><div class="svc-pills">${pills}</div></div>`;
      }).join("");

    let unkCard = "";
    if (unclassified.size) {
      const list = Array.from(unclassified).sort();
      const shown = list.slice(0, MAX_UNCLASSIFIED_SHOWN).map(esc).join(", ");
      const more = list.length > MAX_UNCLASSIFIED_SHOWN ? ` … y ${list.length - MAX_UNCLASSIFIED_SHOWN} más` : "";
      unkCard = `<div class="svc-card unk"><div><div class="svc-name">Sin clasificar ×${unclassified.size}</div>
        <div class="br-note">No coinciden con ninguna acción de la base de Policy Sentry (nombre mal escrito, acción posterior al snapshot o servicio no incluido). No se les asigna nivel: ${shown}${more}</div></div></div>`;
    }

    const note = `<div class="br-note">Niveles de acceso según Policy Sentry (Salesforce, MIT), snapshot del ${esc(meta.commitDate)} (${esc(String(meta.commit).slice(0, 7))}). Los comodines se expanden contra esa tabla; las acciones creadas después del snapshot no se cuentan.</div>`;

    results.innerHTML = summary + bar + legend + cards + unkCard + note;
    results.style.display = "block";
  }

  const B_EXAMPLE = { Version:"2012-10-17", Statement:[
    { Effect:"Allow", Action:["s3:GetObject","s3:ListBucket"], Resource:"*" },
    { Effect:"Allow", Action:["ec2:RunInstances","ec2:DescribeInstances","ec2:TerminateInstances"], Resource:"*" },
    { Effect:"Allow", Action:"iam:AttachRolePolicy", Resource:"*" }
  ]};
  document.getElementById("b-example").addEventListener("click", () => { document.getElementById("b-input").value = JSON.stringify(B_EXAMPLE, null, 2); });
  document.getElementById("b-clear").addEventListener("click", () => {
    document.getElementById("b-input").value = "";
    document.getElementById("b-results").style.display = "none";
    document.getElementById("b-err").style.display = "none";
  });
  document.getElementById("b-run").addEventListener("click", () => {
    const errEl = document.getElementById("b-err"); errEl.style.display = "none";
    const raw = document.getElementById("b-input").value.trim();
    if (!raw) { errEl.textContent = "Pegá una política IAM en formato JSON."; errEl.style.display = "block"; document.getElementById("b-results").style.display = "none"; return; }
    let policy;
    try { policy = parseOrThrow(raw); }
    catch(e){ errEl.textContent = e.message.startsWith('No se') ? e.message : "JSON inválido: " + e.message; errEl.style.display = "block"; document.getElementById("b-results").style.display = "none"; return; }
    try { renderBlast(blastRadius(policy)); }
    catch(e){ errEl.textContent = e.message; errEl.style.display = "block"; document.getElementById("b-results").style.display = "none"; }
  });

  // Solo para pruebas fuera del navegador (no se usa en la página).
  window.IAMLens.blast = { blastRadius, expand };
})();
