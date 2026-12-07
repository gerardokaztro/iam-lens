// ================= TAB 1: ANALYZER =================
(function(){
  const { expandActions, expandList, parseOrThrow, actionMatches, esc } = window.IAMLens;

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
    let allAllowActions = [];
    let fullAdmin = false; // la política ya concede "*": enumerar rutas de escalación no aporta (igual que cloud-audit)

    statements.forEach((stmt, idx) => {
      if (!stmt || stmt.Effect !== "Allow") return;
      const actions = expandActions(stmt.Action);
      allAllowActions = allAllowActions.concat(actions);
      const resources = expandList(stmt.Resource);
      const hasWildcardResource = resources.some(r => r === "*");
      const hasCondition = !!stmt.Condition;

      if (actions.includes("*") || actions.includes("*:*")) {
        fullAdmin = true;
        findings.push({ sev: "crit", stmt: idx, title: "Action \"*\" — acceso administrativo total",
          desc: "Esta sentencia permite absolutamente cualquier acción sobre AWS. Equivale a AdministratorAccess.",
          fix: "Reemplazar por la lista mínima de acciones que el rol realmente necesita." });
      }
      actions.forEach(a => {
        if (a !== "*" && a !== "*:*" && a.endsWith(":*") && hasWildcardResource) {
          findings.push({ sev: "high", stmt: idx, title: `${a} sobre Resource "*"`,
            desc: `Acceso completo al servicio "${a.split(":")[0]}" sobre todos los recursos de la cuenta, sin ninguna restricción.`,
            fix: "Acotar Resource a ARNs específicos y/o listar solo las acciones necesarias." });
        }
      });
      if (actions.includes("iam:passrole") && hasWildcardResource && !hasCondition) {
        findings.push({ sev: "high", stmt: idx, title: "iam:PassRole sin restricción de recurso ni condición",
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
        findings.push({ sev: p.sev, stmt: "política", title: p.title, desc: p.desc, fix: p.fix, src: collectSources(live), sevBy: p.sevBy });
      });
      if (hasAction(allAllowActions, "iam:passrole") && !findings.some(f => f.title.includes("PassRole sin restricción"))) {
        const p = PRIVESC_PATTERNS.find(p => p.id === "passrole");
        findings.push({ sev: "high", stmt: "política", title: p.title, desc: p.desc, fix: p.fix, src: collectSources(p.paths), sevBy: p.sevBy });
      }
    }
    return findings;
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
  function sourceHtml(f){
    if (!f.src || f.src.length === 0) return "";
    const links = f.src.map(r => {
      const s = SRC_BY_KEY[r.key];
      if (!s) return esc(r.key + " " + r.id);
      const isCategory = r.id.indexOf("category/") === 0;
      const url = r.key === "pf" && !isCategory ? s.refUrl.replace("{id}", encodeURIComponent(r.id)) : (r.key === "pf" ? s.url : s.refUrl);
      const label = isCategory ? `${s.name} (categoría ${r.id.slice(9)})` : `${s.name} ${r.id}`;
      return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
    });
    // De dónde sale la severidad: nunca se atribuye a una fuente que no la define.
    const sev = f.sevBy === "own" ? " · Severidad: criterio de IAM Lens"
              : f.sevBy ? ` · Severidad: ${esc((SRC_BY_KEY[f.sevBy.split(":")[0]] || {}).name || f.sevBy)}`
              : f.sev === "na" ? " · Severidad: ninguna fuente la define para este conjunto de permisos" : "";
    return `<div class="src">Fuente: ${links.join(" · ")}${sev}</div>`;
  }
  function sevLabel(sev){ return { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad", ok: "OK" }[sev]; }

  function renderAnalyzer(findings){
    const counts = { crit: 0, high: 0, med: 0, na: 0 };
    findings.forEach(f => { if (counts[f.sev] !== undefined) counts[f.sev]++; });
    document.getElementById("a-summary").innerHTML = `
      <div class="stat"><div class="n" style="color:var(--crittext)">${counts.crit}</div><div class="l">Críticos</div></div>
      <div class="stat"><div class="n" style="color:var(--hightext)">${counts.high}</div><div class="l">Altos</div></div>
      <div class="stat"><div class="n" style="color:var(--medtext)">${counts.med}</div><div class="l">Medios</div></div>
      ${counts.na ? `<div class="stat"><div class="n" style="color:var(--fg-muted)">${counts.na}</div><div class="l">Sin severidad</div></div>` : ""}
      <div class="stat"><div class="n">${findings.length}</div><div class="l">Total hallazgos</div></div>`;
    const list = document.getElementById("a-list");
    if (findings.length === 0) {
      list.innerHTML = `<div class="empty-ok">✅ No se detectaron wildcards críticos ni patrones conocidos de escalación de privilegios en esta política.</div>`;
    } else {
      const order = { crit: 0, high: 1, med: 2, na: 3, ok: 4 };
      findings.sort((a,b) => order[a.sev] - order[b.sev]);
      list.innerHTML = findings.map(f => `
        <div class="finding ${f.sev}">
          <div class="top"><span class="pill ${f.sev}">${sevLabel(f.sev)}</span><span class="stmt">Statement: ${f.stmt}</span></div>
          <div class="title">${esc(f.title)}</div>
          <div class="desc">${esc(f.desc)}</div>
          <div class="fix">Fix sugerido: ${esc(f.fix)}</div>
          ${sourceHtml(f)}
        </div>`).join("");
    }
    document.getElementById("a-results").style.display = "block";
  }

  const countEl = document.getElementById("a-count");
  if (countEl && DATA) countEl.textContent = String(PRIVESC_PATTERNS.length);

  const A_EXAMPLE = { Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: "iam:PassRole", Resource: "*" },
    { Effect: "Allow", Action: ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource: "*" },
    { Effect: "Allow", Action: "s3:*", Resource: "*" }
  ]};

  document.getElementById("a-example").addEventListener("click", () => { document.getElementById("a-input").value = JSON.stringify(A_EXAMPLE, null, 2); });
  document.getElementById("a-clear").addEventListener("click", () => {
    document.getElementById("a-input").value = "";
    document.getElementById("a-results").style.display = "none";
    document.getElementById("a-err").style.display = "none";
  });
  document.getElementById("a-analyze").addEventListener("click", () => {
    const errEl = document.getElementById("a-err"); errEl.style.display = "none";
    const raw = document.getElementById("a-input").value.trim();
    if (!raw) { errEl.textContent = "Pegá una política IAM en formato JSON."; errEl.style.display = "block"; document.getElementById("a-results").style.display = "none"; return; }
    let policy;
    try { policy = parseOrThrow(raw); }
    catch(e){ errEl.textContent = e.message.startsWith('No se') ? e.message : "JSON inválido: " + e.message; errEl.style.display = "block"; document.getElementById("a-results").style.display = "none"; return; }
    renderAnalyzer(analyzeRisk(policy));
  });

  // Solo para pruebas fuera del navegador (no se usa en la página).
  window.IAMLens.analyzer = { analyzeRisk, PRIVESC_PATTERNS };
})();
