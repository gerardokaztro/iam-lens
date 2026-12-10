// ================= ANALIZADOR DE RIESGOS =================
// Motor (analyzeRisk) + render (renderHtml). Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const { expandActions, expandList, actionMatches, esc, icon, statementsOf, stmtLabel } = window.IAMLens;

  // Patrones de escalación de privilegios: dato estático generado por scripts/build-data.py a partir de fuentes
  // públicas (pathfinding.cloud, cloud-audit, Pacu) más los patrones propios de IAM Lens (origin: "own").
  // Cada patrón: paths = lista de caminos alternativos (OR); cada camino exige TODOS sus permisos (AND) en req.
  // src = fuentes que documentan ese conjunto exacto de permisos; sup = rutas completas que, si disparan,
  // reemplazan un aviso parcial para no duplicar. sev "na" = ninguna fuente define severidad (no se adivina).
  const DATA = window.IAMLensData && window.IAMLensData.privesc;
  const PRIVESC_PATTERNS = DATA ? DATA.patterns : [];
  const SOURCES = DATA ? DATA.meta.sources : [];
  const SRC_BY_KEY = {};
  SOURCES.forEach(s => { SRC_BY_KEY[s.key] = s; });

  function hasAction(allActions, perm){ return allActions.some(g => actionMatches(g, perm)); }
  function pathMatches(allActions, path){ return path.req.every(perm => hasAction(allActions, perm)); }

  function analyzeRisk(policy){
    const findings = [];
    const statements = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
    const allowStmts = []; // { idx, low: acciones en minúscula, raw: acciones tal como las escribió el usuario, cond }
    let allAllowActions = [];
    let fullAdmin = false; // la política ya concede "*": enumerar rutas de escalación no aporta (igual que cloud-audit)

    statements.forEach((stmt, idx) => {
      if (!stmt || stmt.Effect !== "Allow") return;
      const actions = expandActions(stmt.Action);
      allowStmts.push({ idx, low: actions, raw: expandList(stmt.Action).map(String), cond: !!stmt.Condition });
      allAllowActions = allAllowActions.concat(actions);
      const resources = expandList(stmt.Resource);
      const hasWildcardResource = resources.some(r => r === "*");
      const hasCondition = !!stmt.Condition;

      if (actions.includes("*") || actions.includes("*:*")) {
        fullAdmin = true;
        findings.push({ kind: "wildcard", stmts: [idx], actions: ["*"], conditioned: hasCondition, sev: "crit", stmt: idx, title: "Action \"*\" — acceso administrativo total",
          desc: "Esta sentencia permite absolutamente cualquier acción sobre AWS. Equivale a AdministratorAccess.",
          fix: "Reemplazar por la lista mínima de acciones que el rol realmente necesita." });
      }
      actions.forEach(a => {
        if (a !== "*" && a !== "*:*" && a.endsWith(":*") && hasWildcardResource) {
          findings.push({ kind: "wildcard", stmts: [idx], actions: [expandList(stmt.Action).map(String).find(x => x.toLowerCase() === a) || a], conditioned: hasCondition, sev: "high", stmt: idx, title: `${a} sobre Resource "*"`,
            desc: `Acceso completo al servicio "${a.split(":")[0]}" sobre todos los recursos de la cuenta, sin ninguna restricción.`,
            fix: "Acotar Resource a ARNs específicos y/o listar solo las acciones necesarias." });
        }
      });
      if (actions.includes("iam:passrole") && hasWildcardResource && !hasCondition) {
        findings.push({ kind: "wildcard", stmts: [idx], actions: [expandList(stmt.Action).map(String).find(x => x.toLowerCase() === "iam:passrole") || "iam:PassRole"], conditioned: false, sev: "high", stmt: idx, title: "iam:PassRole sin restricción de recurso ni condición",
          desc: "Permite pasar CUALQUIER rol de la cuenta a un servicio. Es la pieza más común en cadenas de escalación de privilegios.",
          fix: "Restringir Resource a roles específicos y agregar iam:PassedToService." });
      }
    });

    if (!fullAdmin) {
      // Un patrón dispara si ALGUNO de sus caminos tiene TODOS sus permisos concedidos por esta política.
      const fired = new Map(); // id de patrón -> caminos que dispararon
      PRIVESC_PATTERNS.forEach(p => {
        if (p.id === "passrole") return;
        const hit = p.paths.filter(path => pathMatches(allAllowActions, path));
        if (hit.length) fired.set(p.id, hit);
      });
      PRIVESC_PATTERNS.forEach(p => {
        const hit = fired.get(p.id);
        if (!hit) return;
        // Un aviso parcial (solo una mitad de la ruta) se omite si la ruta completa que lo reemplaza también disparó.
        const live = hit.filter(path => !(path.sup && path.sup.some(id => fired.has(id))));
        if (live.length === 0) return;
        findings.push(Object.assign({ sev: p.sev, stmt: "política", title: p.title, desc: p.desc, fix: p.fix, src: collectSources(live), sevBy: p.sevBy }, involved(allowStmts, live)));
      });
      if (hasAction(allAllowActions, "iam:passrole") && !findings.some(f => f.title.includes("PassRole sin restricción"))) {
        const p = PRIVESC_PATTERNS.find(p => p.id === "passrole");
        findings.push(Object.assign({ sev: "high", stmt: "política", title: p.title, desc: p.desc, fix: p.fix, src: collectSources(p.paths), sevBy: p.sevBy }, involved(allowStmts, p.paths)));
      }
    }
    return findings;
  }

  // Qué statements y acciones del usuario aportan a un patrón: los que conceden algún permiso exigido por sus caminos.
  // Solo describe el hallazgo para la interfaz (resaltar en el editor, listar acciones); no decide si hay hallazgo.
  function involved(allowStmts, paths){
    const perms = [];
    paths.forEach(path => path.req.forEach(r => { if (perms.indexOf(r) === -1) perms.push(r); }));
    const stmts = [], actions = [], seen = new Set();
    let conditioned = false;
    allowStmts.forEach(st => {
      let hit = false;
      st.low.forEach((a, i) => {
        if (perms.some(perm => actionMatches(a, perm))) {
          hit = true;
          if (!seen.has(a)) { seen.add(a); actions.push(st.raw[i]); }
        }
      });
      if (hit) { stmts.push(st.idx); if (st.cond) conditioned = true; }
    });
    return { kind: "escalation", stmts, actions, conditioned };
  }
  // Refs "pf:iam-001", "ca:CreatePolicyVersion", "pacu:CreateNewPolicyVersion" -> [{key, id}] sin repetir.
  function collectSources(paths){
    const seen = new Set(), out = [];
    paths.forEach(path => (path.src || []).forEach(ref => {
      if (seen.has(ref)) return;
      seen.add(ref);
      const i = ref.indexOf(":");
      out.push({ key: ref.slice(0, i), id: ref.slice(i + 1) });
    }));
    return out;
  }
  // ---------- Render ----------
  // Severidad del repo -> clase visual: crit -> critical, high -> high, med -> medium, na (sin severidad) -> none.
  const SEV_CLASS = { crit: "critical", high: "high", med: "medium", na: "none" };
  const SEV_LABEL = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
  const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
  const SEVS = ["crit", "high", "med", "na"];
  function sevPill(sev){ return `<span class="sev ${SEV_CLASS[sev]}"><i></i>${SEV_LABEL[sev]}</span>`; }
  // Enlaces a las fuentes que documentan el patrón. Nunca se atribuye una severidad a una fuente que no la define.
  function sourceLinks(f){
    return (f.src || []).map(r => {
      const s = SRC_BY_KEY[r.key];
      if (!s) return esc(r.key + " " + r.id);
      const isCategory = r.id.indexOf("category/") === 0;
      const url = r.key === "pf" && !isCategory ? s.refUrl.replace("{id}", encodeURIComponent(r.id)) : (r.key === "pf" ? s.url : s.refUrl);
      const label = isCategory ? `${s.name} (categoría ${r.id.slice(9)})` : `${s.name} ${r.id}`;
      return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)} ${icon("link")}</a>`;
    });
  }
  function severityText(f){
    return f.sevBy === "own" ? "criterio de IAM Lens"
         : f.sevBy ? esc((SRC_BY_KEY[f.sevBy.split(":")[0]] || {}).name || f.sevBy)
         : f.sev === "na" ? "ninguna fuente la define para este conjunto de permisos" : "";
  }
  function keyOf(f){ return f.title + "|" + (f.stmts || []).join(","); }
  function sortFindings(findings){
    return findings.slice().sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);
  }
  function countBySev(findings){
    const counts = { crit: 0, high: 0, med: 0, na: 0 };
    findings.forEach(f => { if (counts[f.sev] !== undefined) counts[f.sev]++; });
    return counts;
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
      body = `<div class="fl">` + list.map(f => {
        const key = keyOf(f), isOpen = state.open === key;
        const where = (f.stmts && f.stmts.length ? f.stmts.map(i => stmtLabel(stmts[i], i)) : ["política completa"]).map(esc).join(", ");
        const first = f.src && f.src[0] ? (SRC_BY_KEY[f.src[0].key] || {}).name : "";
        const chip = first ? `<span class="chip src-chip hide-sm">${esc(first)}${f.src.length > 1 ? " +" + (f.src.length - 1) : ""}</span>` : `<span class="src-chip"></span>`;
        let detail = "";
        if (isOpen) {
          const links = sourceLinks(f), sevTxt = severityText(f);
          detail = `<div class="fi-b"><p>${esc(f.desc)}</p><dl class="kv">` +
            (f.actions && f.actions.length ? `<dt>Acciones</dt><dd>${f.actions.map(a => `<span class="code">${esc(a)}</span>`).join("")}</dd>` : "") +
            `<dt>Statement</dt><dd>${f.stmts && f.stmts.length ? f.stmts.map(i => `<span class="code">${esc(stmtLabel(stmts[i], i))}</span>`).join("") : '<span class="muted">Combina varios statements de la política</span>'}</dd>` +
            (links.length ? `<dt>Fuente</dt><dd>${links.join(" · ")}</dd>` : "") +
            (sevTxt ? `<dt>Severidad</dt><dd>${sevTxt}</dd>` : "") +
            `</dl><div class="note">${icon("info")}<div><b>Fix sugerido:</b> ${esc(f.fix)}</div></div>` +
            (f.conditioned ? `<div class="note warn">${icon("alert")}<div>Uno de los statements tiene condiciones. Revisa si limitan la ruta.</div></div>` : "") + `</div>`;
        }
        return `<div class="fi${isOpen ? " open" : ""}"><button type="button" class="fi-h" data-key="${esc(key)}" aria-expanded="${isOpen ? "true" : "false"}">` +
          `${sevPill(f.sev)}<span class="fi-t">${esc(f.title)}<small>${f.kind === "wildcard" ? "Wildcard" : "Escalación de privilegios"} · ${where}</small></span>${chip}${icon("chev", "chev")}</button>${detail}</div>`;
      }).join("") + `</div>`;
    }
    const note = `<div class="note">${icon("info")}<div>La política se evalúa de forma aislada contra ${PRIVESC_PATTERNS.length} patrones documentados. Una identidad puede completar una ruta con permisos que tenga en otras políticas. Para eso usa <button type="button" class="linkbtn" data-go="account">Modo cuenta</button>.</div></div>`;
    return `<div class="stack">${summary}${body}${note}</div>`;
  }
  window.IAMLens.analyzer = { analyzeRisk, PRIVESC_PATTERNS, renderHtml, countBySev, SEV_CLASS, SEV_LABEL, keyOf };
})();
