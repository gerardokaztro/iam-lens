// ================= MOTOR: DIFF DE SEGURIDAD =================
// Compara dos documentos por permisos efectivos, no por texto (diseño .agents/tasks/stage3-design.md, sección 5):
// - Acciones: los comodines se expanden contra la tabla de Policy Sentry; se compara acción por acción.
// - Recursos: por acción, contención de comodines (los ARN conservan mayúsculas).
// - Condiciones: una acción que pasa de "solo con Condition" a "sin Condition" es una ampliación.
// - Deny: un Deny incondicional sobre "*" quita la acción (igual que el analizador); los Deny agregados o quitados se listan.
// - Rutas de escalación y hallazgos: los del analizador en A frente a B.
// Cualquiera de los dos documentos puede ser null (recurso que se crea o se borra).
(function(){
  const E = window.IAMLens.engine, C = E.core, P = E.policy;
  const { hasWildcard } = window.IAMLens;
  const LEVEL_ORDER = { perm: 0, write: 1, tag: 2, read: 3, list: 4 };
  const lvOrder = l => (l in LEVEL_ORDER ? LEVEL_ORDER[l] : 5);

  // JSON canónico: claves ordenadas y listas de texto ordenadas (el orden no cambia el significado en IAM).
  function canon(v){
    if (Array.isArray(v)) { const a = v.map(canon); return a.every(x => typeof x === "string") ? a.slice().sort() : a; }
    if (v && typeof v === "object") { const o = {}; Object.keys(v).sort().forEach(k => { o[k] = canon(v[k]); }); return o; }
    return v === undefined ? null : (typeof v === "string" ? v : JSON.stringify(v));
  }
  const key = v => JSON.stringify(canon(v));

  // Permisos efectivos: acción -> { u: recursos sin condición, c: recursos con condición, conds, level }.
  function permissions(doc){
    const m = P.model(doc);
    const map = new Map();
    let all = false;
    const isDenied = a => m.hardDenies.some(s => C.coversAction(s, a));
    m.allows.forEach(st => {
      const r = C.statementActions(st);
      if (r.all) all = true;
      const res = st.resources ? st.resources : st.notResources ? ["NotResource: " + st.notResources.join(", ")] : [];
      const cond = st.condition ? key(st.condition) : null;
      const add = (a, level) => {
        if (isDenied(a)) return;
        let e = map.get(a);
        if (!e) map.set(a, e = { u: new Set(), c: new Set(), conds: new Set(), level });
        res.forEach(x => (cond ? e.c : e.u).add(x));
        if (cond) e.conds.add(cond);
      };
      r.actions.forEach(a => add(a, C.levelOf(a)));
      r.unclassified.forEach(a => add(a, null)); // fuera de la tabla: se compara igual, sin nivel
    });
    return { map, all: all && !m.hardDenies.length, model: m };
  }

  const covered = (p, set) => Array.from(set).some(q => C.globCovers(q, p));
  const svcOf = a => a.indexOf(":") === -1 ? a : a.slice(0, a.indexOf(":"));

  function denyKey(st){ return key({ a: st.actions, na: st.notActions, r: st.resources, nr: st.notResources, c: st.condition }); }
  function denyInfo(st){
    return { index: st.index, sid: st.sid, actions: st.actions || st.notActions || [], notAction: !st.actions && !!st.notActions,
             resources: st.resources || st.notResources || [], hasCondition: !!st.condition };
  }

  // Resumen por servicio de una lista de acciones: cuántas por nivel y si es el servicio completo.
  function byService(list){
    const db = C.accessDb(), out = new Map();
    list.forEach(x => {
      let s = out.get(x.service);
      if (!s) out.set(x.service, s = { service: x.service, total: 0, levels: { perm: 0, write: 0, tag: 0, read: 0, list: 0, unclassified: 0 } });
      s.total++; s.levels[x.level || "unclassified"]++;
    });
    return Array.from(out.values()).map(s => {
      const size = (db.byService.get(s.service) || []).length;
      return Object.assign(s, { allOfService: size > 0 && s.total - s.levels.unclassified === size });
    }).sort((a, b) => worstLevel(a) - worstLevel(b) || b.total - a.total || a.service.localeCompare(b.service));
  }
  const worstLevel = s => Math.min.apply(null, ["perm", "write", "tag", "read", "list"].filter(l => s.levels[l]).map(lvOrder).concat([5]));

  const fKey = f => f.kind + "|" + f.id + "|" + f.title;

  function compare(docA, docB){
    const A = permissions(docA), B = permissions(docB);
    const gained = [], lost = [], widened = new Map(), narrowed = new Map(), condRemoved = [], condAdded = [], condChanged = [];
    const entry = (a, e) => ({ action: a, service: svcOf(a), level: e.level, resources: Array.from(e.u.size ? e.u : e.c), conditional: e.u.size === 0 });
    const group = (map, a, added, before) => {
      const k = svcOf(a) + "|" + added.join("\n") + "|" + before.join("\n");
      let g = map.get(k);
      if (!g) map.set(k, g = { service: svcOf(a), actions: [], changed: added, before,
        possible: added.some(p => p.indexOf("?") !== -1) && before.some(q => hasWildcard(q)) });
      g.actions.push(a);
    };

    B.map.forEach((eb, a) => {
      const ea = A.map.get(a);
      if (!ea) { gained.push(entry(a, eb)); return; }
      if (ea.u.size === 0 && eb.u.size > 0) { condRemoved.push({ action: a, service: svcOf(a), level: eb.level, resources: Array.from(eb.u) }); return; }
      if (ea.u.size > 0 && eb.u.size === 0) { condAdded.push({ action: a, service: svcOf(a), level: eb.level, resources: Array.from(eb.c) }); return; }
      const sa = ea.u.size ? ea.u : ea.c, sb = eb.u.size ? eb.u : eb.c;
      const wid = Array.from(sb).filter(p => !covered(p, sa)), nar = Array.from(sa).filter(p => !covered(p, sb));
      if (wid.length) group(widened, a, wid, Array.from(sa));
      if (nar.length) group(narrowed, a, nar, Array.from(sb));
      if (!ea.u.size && !eb.u.size && key(Array.from(ea.conds)) !== key(Array.from(eb.conds))) condChanged.push({ action: a, service: svcOf(a), level: eb.level });
    });
    A.map.forEach((ea, a) => { if (!B.map.has(a)) lost.push(entry(a, ea)); });
    const sortA = (x, y) => lvOrder(x.level) - lvOrder(y.level) || x.action.localeCompare(y.action);
    gained.sort(sortA); lost.sort(sortA); condRemoved.sort(sortA); condAdded.sort(sortA);

    // Deny agregados y quitados (por contenido, sin importar el orden ni el Sid).
    const dA = new Map(A.model.denies.map(s => [denyKey(s), s])), dB = new Map(B.model.denies.map(s => [denyKey(s), s]));
    const denyAdded = [], denyRemoved = [];
    dB.forEach((s, k) => { if (!dA.has(k)) denyAdded.push(denyInfo(s)); });
    dA.forEach((s, k) => { if (!dB.has(k)) denyRemoved.push(denyInfo(s)); });

    // Hallazgos del analizador: nuevos, resueltos y los que dejan de depender de una condición.
    const rA = docA ? P.analyzeRisk(docA) : [], rB = docB ? P.analyzeRisk(docB) : [];
    const mA = new Map(rA.map(f => [fKey(f), f])), mB = new Map(rB.map(f => [fKey(f), f]));
    // Un aviso de media ruta (ej. lambda-chain) que aparece o desaparece solo porque la ruta completa que lo reemplaza
    // se cierra o se abre no cuenta: el cambio real es el de la ruta completa.
    const sup = new Map();
    (((window.IAMLensData && window.IAMLensData.privesc) || {}).patterns || []).forEach(p => p.paths.forEach(path => {
      if (path.sup) { if (!sup.has(p.id)) sup.set(p.id, new Set()); path.sup.forEach(id => sup.get(p.id).add(id)); }
    }));
    const idsA = new Set(rA.map(f => f.id)), idsB = new Set(rB.map(f => f.id));
    const supersededIn = (f, ids) => sup.has(f.id) && Array.from(sup.get(f.id)).some(id => ids.has(id));
    const newFindings = [], resolved = [], nowUnconditional = [];
    mB.forEach((f, k) => {
      const prev = mA.get(k);
      if (!prev) { if (!supersededIn(f, idsA)) newFindings.push(f); }
      else if (prev.conditional && !f.conditional) nowUnconditional.push(f);
    });
    mA.forEach((f, k) => { if (!mB.has(k) && !supersededIn(f, idsB)) resolved.push(f); });
    const isRoute = f => f.kind === "pattern";
    const SEV = { crit: 0, high: 1, med: 2, na: 3 };
    const bySev = (x, y) => (SEV[x.sev] - SEV[y.sev]) || x.title.localeCompare(y.title);
    [newFindings, resolved, nowUnconditional].forEach(l => l.sort(bySev));

    const out = {
      opened: newFindings.filter(isRoute), closed: resolved.filter(isRoute), nowUnconditional,
      newFindings, resolved,
      actions: { gained, lost, gainedByService: byService(gained), lostByService: byService(lost),
                 allGained: B.all && !A.all, allLost: A.all && !B.all },
      resources: { widened: Array.from(widened.values()), narrowed: Array.from(narrowed.values()) },
      conditions: { removed: condRemoved, added: condAdded, changed: condChanged },
      denies: { added: denyAdded, removed: denyRemoved },
      created: !docA && !!docB, deleted: !!docA && !docB,
    };
    out.counts = { opened: out.opened.length, closed: out.closed.length, newFindings: newFindings.length, resolved: resolved.length,
      nowUnconditional: nowUnconditional.length, gained: gained.length, lost: lost.length,
      widened: out.resources.widened.reduce((n, g) => n + g.actions.length, 0), narrowed: out.resources.narrowed.reduce((n, g) => n + g.actions.length, 0),
      conditionsRemoved: condRemoved.length, conditionsAdded: condAdded.length, conditionsChanged: condChanged.length,
      denyAdded: denyAdded.length, denyRemoved: denyRemoved.length };
    out.unchanged = Object.keys(out.counts).every(k => out.counts[k] === 0);
    // Amplía o reduce el acceso (para el resumen y para --fail-on en CI).
    const c = out.counts;
    out.widens = c.gained + c.widened + c.conditionsRemoved + c.denyRemoved + c.newFindings + c.nowUnconditional > 0;
    out.narrows = c.lost + c.narrowed + c.conditionsAdded + c.denyAdded + c.resolved > 0;
    return out;
  }

  E.diff = { compare, permissions, canon };
})();
