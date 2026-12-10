// ================= MOTOR: ANÁLISIS DE UNA POLÍTICA =================
// Riesgos (wildcards y patrones de escalación), condiciones y blast radius de un documento, en una sola llamada.
// Reglas (diseño .agents/tasks/stage3-design.md, sección 4):
// E2 Condition: solo se evalúa iam:PassedToService contra el servicio del camino (dato `svc` de pathfinding.cloud);
//    cualquier otra condición deja el hallazgo "condicionado: no evaluado", con la condición explicada.
// E3 Deny: uno sin Condition sobre Resource "*" quita la acción. Los demás no la quitan, pero se mencionan.
// E4 NotAction: concede todo lo que no lista (contra la tabla de Policy Sentry) y genera su propio hallazgo.
// E5 Resource: un Resource acotado no quita hallazgos; se muestra como alcance.
(function(){
  const E = window.IAMLens.engine, C = E.core, X = E.conditions;
  const NOTACTION_DOC = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html";
  const ALL_SERVICES = "* (todos los servicios)";

  function data(){ return (window.IAMLensData && window.IAMLensData.privesc) || { patterns: [], meta: { sources: [] } }; }

  function model(doc){
    const sts = C.statements(doc);
    const allows = sts.filter(s => s.effect === "Allow");
    const denies = sts.filter(s => s.effect === "Deny");
    const hardDenies = denies.filter(s => !s.condition && s.resources && s.resources.indexOf("*") !== -1);
    return { sts, allows, denies, hardDenies, softDenies: denies.filter(s => hardDenies.indexOf(s) === -1) };
  }
  function denied(m, perm){ return m.hardDenies.some(s => C.coversAction(s, perm)); }

  // Mejor statement que concede `perm`: primero uno sin condiciones. svc: servicios del camino (para E2).
  // Devuelve { st, conditional, soft } o null si ningún Allow lo concede (o un Deny incondicional lo quita).
  function grant(m, perm, svc){
    if (denied(m, perm)) return null;
    let best = null;
    for (const st of m.allows) {
      if (!C.coversAction(st, perm)) continue;
      let conditional = !!st.condition;
      if (perm === "iam:passrole" && st.condition && svc && svc.length) {
        const v = svc.map(s => X.passedToServiceAllows(st.condition, s));
        if (v.every(x => x === false)) continue;   // la condición descarta todos los servicios del camino
        conditional = !v.some(x => x === true);     // true: solo había PassedToService y deja pasar al servicio
      }
      if (!best || (best.conditional && !conditional)) best = { st, conditional };
      if (!conditional) break;
    }
    if (!best) return null;
    best.soft = m.softDenies.filter(s => C.coversAction(s, perm));
    return best;
  }

  // Campos nuevos de un hallazgo a partir de los statements que lo conceden.
  // Acción del statement (como la escribió el usuario) que concede `perm`.
  function rawFor(st, perm){
    if (st.actions) { const i = st.actions.findIndex(a => window.IAMLens.actionMatches(a, perm)); return i === -1 ? null : st.actionsRaw[i]; }
    if (st.notActions) return "NotAction: " + st.notActionsRaw.join(", ");
    return null;
  }
  function evidence(uses){
    const stmtIdx = [], conditions = [], scope = [], soft = [], condSeen = new Set(), actions = [];
    let conditional = false, notResource = false;
    uses.forEach(u => {
      const st = u.g.st;
      if (stmtIdx.indexOf(st.index) === -1) stmtIdx.push(st.index);
      const raw = u.raw || (u.perm ? rawFor(st, u.perm) : null);
      if (raw && actions.indexOf(raw) === -1) actions.push(raw);
      if (u.g.conditional) {
        conditional = true;
        if (!condSeen.has(st.index)) { condSeen.add(st.index); X.parseCondition(st.condition, "Allow").forEach(c => conditions.push(Object.assign({ stmt: st.index }, c))); }
      }
      if (st.notResources) notResource = true;
      else if (!C.allResources(st)) st.resources.forEach(r => { if (scope.indexOf(r) === -1) scope.push(r); });
      (u.g.soft || []).forEach(s => { if (soft.indexOf(s.index) === -1) soft.push(s.index); });
    });
    return {
      stmtIdx, actions, conditional, conditions, scope,
      scopeNote: notResource ? "Un statement usa NotResource: aplica a todos los recursos excepto los listados." : null,
      denyNote: soft.length ? "Un Deny con condición o con recurso acotado (statement " + soft.join(", ") +
        ") podría bloquear esto. IAM Lens no lo evalúa." : null,
    };
  }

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

  // Lista de hallazgos con la forma de siempre ({ sev, stmt, title, desc, fix, src, sevBy }) más los campos de la
  // etapa 3: kind, id, stmtIdx, conditional, conditions, scope, scopeNote, denyNote, doc.
  function analyzeRisk(doc){
    const m = model(doc), D = data(), findings = [];
    const base = { conditional: false, conditions: [], scope: [], scopeNote: null, denyNote: null, doc: null, src: [], sevBy: null };
    let fullAdmin = false;
    const hardDenyNote = m.hardDenies.length ? "Hay un Deny sin condición (statement " + m.hardDenies.map(s => s.index).join(", ") +
      ") que quita acciones: el acceso no es total." : null;

    m.allows.forEach(st => {
      const one = raw => [{ raw, g: { st, conditional: !!st.condition, soft: [] } }];
      const rawOf = low => st.actionsRaw[st.actions.indexOf(low)];
      if (st.actions && (st.actions.indexOf("*") !== -1 || st.actions.indexOf("*:*") !== -1)) {
        if (!m.hardDenies.length) fullAdmin = true;
        findings.push(Object.assign({}, base, evidence(one(rawOf(st.actions.indexOf("*") !== -1 ? "*" : "*:*"))), { kind: "wildcard", id: "action-star", sev: "crit", stmt: st.index,
          title: "Action \"*\" — acceso administrativo total",
          desc: "Esta sentencia permite absolutamente cualquier acción sobre AWS. Equivale a AdministratorAccess.",
          fix: "Reemplazar por la lista mínima de acciones que el rol realmente necesita.", denyNote: hardDenyNote }));
      }
      const anyRes = st.resources && st.resources.indexOf("*") !== -1;
      (st.actions || []).forEach(a => {
        if (a !== "*" && a !== "*:*" && a.endsWith(":*") && anyRes && !denied(m, a)) {
          findings.push(Object.assign({}, base, evidence(one(rawOf(a))), { kind: "wildcard", id: "service-star", sev: "high", stmt: st.index,
            title: `${a} sobre Resource "*"`,
            desc: `Acceso completo al servicio "${a.split(":")[0]}" sobre todos los recursos de la cuenta, sin ninguna restricción.`,
            fix: "Acotar Resource a ARNs específicos y/o listar solo las acciones necesarias." }));
        }
      });
      if (st.actions && st.actions.indexOf("iam:passrole") !== -1 && anyRes && !st.condition && !denied(m, "iam:passrole")) {
        findings.push(Object.assign({}, base, evidence(one(rawOf("iam:passrole"))), { kind: "passrole", id: "passrole-unrestricted", sev: "high", stmt: st.index,
          title: "iam:PassRole sin restricción de recurso ni condición",
          desc: "Permite pasar CUALQUIER rol de la cuenta a un servicio. Es la pieza más común en cadenas de escalación de privilegios.",
          fix: "Restringir Resource a roles específicos y agregar iam:PassedToService." }));
      }
      if (st.notActions && !st.actions) {
        findings.push(Object.assign({}, base, evidence(one("NotAction: " + st.notActionsRaw.join(", "))), { kind: "notaction", id: "allow-notaction", sev: "na", stmt: st.index,
          title: "Allow con NotAction: concede todo lo que no está en la lista",
          desc: "Este statement permite todas las acciones de AWS salvo las que lista NotAction" + (C.allResources(st) ? ", sobre todos los recursos" : "") +
                ", incluidas las que AWS agregue en el futuro. Los riesgos y el blast radius se calculan con todas esas acciones.",
          fix: "Reemplazar NotAction por la lista explícita de acciones que se necesitan (Action).",
          doc: { label: "AWS: elemento NotAction", url: NOTACTION_DOC } }));
      }
    });

    if (!fullAdmin) {
      // Un patrón dispara si ALGUNO de sus caminos tiene TODOS sus permisos concedidos.
      const fired = new Map();
      D.patterns.forEach(p => {
        if (p.id === "passrole") return;
        const hits = [];
        p.paths.forEach(path => {
          const uses = path.req.map(perm => ({ perm, g: grant(m, perm, path.svc) }));
          if (uses.every(u => u.g)) hits.push({ path, uses, cond: uses.filter(u => u.g.conditional).length });
        });
        if (hits.length) fired.set(p.id, hits);
      });
      D.patterns.forEach(p => {
        const hits = fired.get(p.id);
        if (!hits) return;
        // Un aviso parcial (media ruta) se omite si la ruta completa que lo reemplaza también disparó.
        const live = hits.filter(h => !(h.path.sup && h.path.sup.some(id => fired.has(id))));
        if (!live.length) return;
        live.sort((a, b) => a.cond - b.cond); // se muestra primero el camino con menos condiciones
        findings.push(Object.assign({}, base, evidence(live[0].uses), { kind: "pattern", id: p.id, sev: p.sev, stmt: "política",
          title: p.title, desc: p.desc, fix: p.fix, src: collectSources(live.map(h => h.path)), sevBy: p.sevBy,
          conditional: live.every(h => h.cond > 0) }));
      });
      const pr = grant(m, "iam:passrole", null);
      if (pr && !findings.some(f => f.id === "passrole-unrestricted")) {
        const p = D.patterns.find(x => x.id === "passrole");
        if (p) findings.push(Object.assign({}, base, evidence([{ perm: "iam:passrole", g: pr }]), { kind: "pattern", id: "passrole", sev: "high", stmt: "política",
          title: p.title, desc: p.desc, fix: p.fix, src: collectSources(p.paths), sevBy: p.sevBy }));
      }
    }
    return findings;
  }

  // ---------- blast radius ----------
  const emptyLevels = () => ({ list: new Set(), read: new Set(), write: new Set(), perm: new Set(), tag: new Set() });

  // Misma forma que la versión anterior ({ byService, unclassified, serviceCount, meta }) más: all, notAction,
  // denied (acciones quitadas por un Deny incondicional) y conditional (acciones que solo concede un Allow con Condition).
  function blast(doc){
    const m = model(doc), db = C.accessDb();
    const granted = new Set(), unconditional = new Set(), unclassified = new Set(), removed = new Set();
    let all = false, notAction = false;
    m.allows.forEach(st => {
      const r = C.statementActions(st);
      if (r.all) all = true;
      if (r.notAction) notAction = true;
      r.unclassified.forEach(u => unclassified.add(u));
      r.actions.forEach(a => {
        if (denied(m, a)) { removed.add(a); return; }
        granted.add(a);
        if (!st.condition) unconditional.add(a);
      });
    });
    const conditional = Array.from(granted).filter(a => !unconditional.has(a));
    const byService = {};
    const extra = { all, notAction, denied: removed.size, conditional: conditional.length };
    if (all && !removed.size) {
      unclassified.clear();
      const lv = byService[ALL_SERVICES] = emptyLevels();
      db.actions.forEach((level, k) => lv[level].add(k));
      return Object.assign({ byService, unclassified, serviceCount: db.meta.services, meta: db.meta }, extra);
    }
    granted.forEach(k => {
      const svc = k.slice(0, k.indexOf(":"));
      (byService[svc] = byService[svc] || emptyLevels())[db.actions.get(k)].add(k);
    });
    return Object.assign({ byService, unclassified, serviceCount: Object.keys(byService).length, meta: db.meta }, extra);
  }

  function analyzePolicy(doc){
    return { risks: analyzeRisk(doc), conditions: X.explain(doc), blast: blast(doc) };
  }

  E.policy = { analyzePolicy, analyzeRisk, blast, model, grant, collectSources, ALL_SERVICES };
})();
