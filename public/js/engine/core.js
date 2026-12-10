// ================= MOTOR: NÚCLEO =================
// Lectura de documentos de política, statements normalizados, comodines y tabla de niveles de acceso.
// Sin DOM ni red: lo usan el sitio, la CLI y la GitHub Action (los mismos archivos). Diseño: .agents/tasks/stage3-design.md.
(function(){
  const L = window.IAMLens;
  const { actionMatches, hasWildcard, globToRegExp } = L;

  function asList(v){ return v === undefined || v === null ? [] : (Array.isArray(v) ? v : [v]); }
  function has(o, k){ return Object.prototype.hasOwnProperty.call(o, k); }

  // La CLI v2 y Terraform entregan documentos como objeto o como texto JSON; la API de IAM, como texto URL-encoded.
  function decodeDoc(doc){
    if (doc && typeof doc === "object") return doc;
    if (typeof doc !== "string" || !doc) return null;
    try { return JSON.parse(doc); } catch (e) { /* puede venir URL-encoded */ }
    try { return JSON.parse(decodeURIComponent(doc.replace(/\+/g, "%20"))); } catch (e) { return null; }
  }

  // Texto pegado -> documento. Errores en castellano; la posición del error de sintaxis queda en err.position.
  function parseDocument(raw){
    let doc;
    try { doc = JSON.parse(raw); }
    catch (e) {
      const err = new Error("JSON inválido: " + e.message);
      const m = /position (\d+)/.exec(e.message);
      if (m) err.position = Number(m[1]);
      throw err;
    }
    if (!doc || typeof doc !== "object" || Array.isArray(doc) || !has(doc, "Statement")) {
      throw new Error('No se encontró un campo "Statement": pega el documento de política completo.');
    }
    return doc;
  }

  // Statement normalizado. Las acciones van en minúscula (IAM no distingue mayúsculas en acciones); los ARN se
  // conservan tal cual (sí las distinguen). null = el elemento no está en el statement.
  function normStatement(st, index){
    const lower = v => asList(v).map(a => String(a).toLowerCase());
    const cond = st.Condition && typeof st.Condition === "object" && !Array.isArray(st.Condition) ? st.Condition : null;
    return {
      index,
      sid: typeof st.Sid === "string" && st.Sid ? st.Sid : null,
      effect: st.Effect === "Allow" || st.Effect === "Deny" ? st.Effect : null,
      actions: has(st, "Action") ? lower(st.Action) : null,
      notActions: has(st, "NotAction") ? lower(st.NotAction) : null,
      // Tal como las escribió el usuario (para mostrarlas); mismo orden que actions / notActions.
      actionsRaw: has(st, "Action") ? asList(st.Action).map(String) : null,
      notActionsRaw: has(st, "NotAction") ? asList(st.NotAction).map(String) : null,
      resources: has(st, "Resource") ? asList(st.Resource).map(String) : null,
      notResources: has(st, "NotResource") ? asList(st.NotResource).map(String) : null,
      principal: has(st, "Principal") ? st.Principal : undefined,
      notPrincipal: has(st, "NotPrincipal") ? st.NotPrincipal : undefined,
      condition: cond && Object.keys(cond).length ? cond : null,
    };
  }

  function statements(doc){
    const d = decodeDoc(doc);
    if (!d) return [];
    return asList(d.Statement).map((st, i) => (st && typeof st === "object" && !Array.isArray(st)) ? normStatement(st, i) : null)
      .filter(Boolean);
  }

  // ¿El statement cubre esta acción concreta (en minúscula)? NotAction: todo lo que no está en la lista.
  function coversAction(st, perm){
    if (st.actions) return st.actions.some(a => actionMatches(a, perm));
    if (st.notActions) return !st.notActions.some(a => actionMatches(a, perm));
    return false;
  }

  // Glob de recurso: los ARN distinguen mayúsculas, así que no se normalizan.
  function resourceMatches(pattern, arn){
    return pattern === arn || (hasWildcard(pattern) && globToRegExp(pattern).test(arn));
  }
  function coversResource(st, arn){
    if (st.resources) return st.resources.some(r => resourceMatches(r, arn));
    if (st.notResources) return !st.notResources.some(r => resourceMatches(r, arn));
    return false;
  }
  // ¿El statement aplica a todos los recursos? (Resource "*", o NotResource, que se trata como "*" con nota.)
  function allResources(st){ return (st.resources && st.resources.indexOf("*") !== -1) || !!st.notResources; }

  // Contención de comodines: ¿todo lo que cubre `p` lo cubre también `q`? "*" y "?" en las dos.
  // Es una comprobación segura: si responde true, la contención es cierta. En casos raros puede responder false
  // aunque haya contención; por eso quien la usa informa "posible ampliación", nunca "ampliación" a secas.
  function globCovers(q, p){
    if (q === p || q === "*") return true;
    const memo = new Map();
    function f(i, j){
      const key = i * (p.length + 1) + j;
      if (memo.has(key)) return memo.get(key);
      let r;
      if (i === q.length) r = j === p.length;
      else if (q[i] === "*") { r = false; for (let k = j; k <= p.length && !r; k++) r = f(i + 1, k); }
      else if (j === p.length || p[j] === "*") r = false;          // un "*" de p solo lo cubre un "*" de q
      else if (q[i] === "?") r = f(i + 1, j + 1);
      else r = p[j] !== "?" && q[i] === p[j] && f(i + 1, j + 1);
      memo.set(key, r);
      return r;
    }
    return f(0, 0);
  }

  // ---------- tabla de niveles de acceso (Policy Sentry) ----------
  const CODE_TO_LEVEL = { L: "list", R: "read", W: "write", P: "perm", T: "tag" };
  let db = null;
  function accessDb(){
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
  function levelOf(action){ return accessDb().actions.get(action) || null; }

  // Acciones concretas de la tabla que cubre un patrón (comodines IAM * y ?), ya en minúscula.
  function expandAction(pattern){
    const { actions, byService } = accessDb();
    if (pattern === "*" || pattern === "*:*") return Array.from(actions.keys());
    if (!hasWildcard(pattern)) return actions.has(pattern) ? [pattern] : [];
    const i = pattern.indexOf(":");
    if (i === -1) return [];
    const svcPat = pattern.slice(0, i), nameRe = globToRegExp(pattern.slice(i + 1));
    const services = hasWildcard(svcPat) ? Array.from(byService.keys()).filter(s => globToRegExp(svcPat).test(s))
                                         : (byService.has(svcPat) ? [svcPat] : []);
    const out = [];
    services.forEach(svc => byService.get(svc).forEach(n => { if (nameRe.test(n)) out.push(svc + ":" + n); }));
    return out;
  }

  // Acciones concretas que concede (o niega) un statement. NotAction: toda la tabla menos lo listado.
  // unclassified: entradas de Action que no coinciden con nada de la tabla (no se les asigna nivel).
  function statementActions(st){
    const out = new Set(), unclassified = new Set();
    let all = false;
    if (st.actions) {
      st.actions.forEach(a => {
        if (a === "*" || a === "*:*") { all = true; return; }
        const hits = expandAction(a);
        if (!hits.length) unclassified.add(a); else hits.forEach(h => out.add(h));
      });
      if (all) { unclassified.clear(); expandAction("*").forEach(h => out.add(h)); }
    } else if (st.notActions) {
      accessDb().actions.forEach((lv, k) => { if (!st.notActions.some(n => actionMatches(n, k))) out.add(k); });
    }
    return { actions: out, unclassified, all, notAction: !!st.notActions && !st.actions };
  }

  L.engine = L.engine || {};
  L.engine.core = { asList, decodeDoc, parseDocument, normStatement, statements, coversAction, resourceMatches,
                    coversResource, allResources, globCovers, accessDb, levelOf, expandAction, statementActions };
})();
