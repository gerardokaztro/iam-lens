// ================= MODO CUENTA: MOTOR =================
// Analiza el JSON de `aws iam get-account-authorization-details`. Sin DOM ni red: se prueba directo en Node.
// Diseño: .agents/tasks/stage2-design.md (decisiones D1 a D4).
(function(){
  const { actionMatches, globToRegExp, hasWildcard } = window.IAMLens;
  const ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";
  const MAX_HOPS = 4; // como cloud-audit (_MAX_CHAIN_LENGTH = 5 nodos)

  // ---------- lectura ----------
  function asList(v){ return v === undefined || v === null ? [] : (Array.isArray(v) ? v : [v]); }

  // La CLI v2 entrega los documentos como objetos; la API los devuelve URL-encoded. Se aceptan las dos formas.
  function decodeDoc(doc){
    if (doc && typeof doc === "object") return doc;
    if (typeof doc !== "string" || !doc) return null;
    try { return JSON.parse(doc); } catch (e) { /* puede venir URL-encoded */ }
    try { return JSON.parse(decodeURIComponent(doc.replace(/\+/g, "%20"))); } catch (e) { return null; }
  }

  function statementsOf(doc){
    const d = decodeDoc(doc);
    return d ? asList(d.Statement).filter(s => s && typeof s === "object") : [];
  }

  function accountIdOf(arn){ const p = String(arn || "").split(":"); return p.length >= 5 ? p[4] : ""; }

  // Glob de recurso: los ARN distinguen mayúsculas, así que no se normaliza a minúscula.
  function resourceMatches(pattern, arn){
    return pattern === arn || (hasWildcard(pattern) && globToRegExp(pattern).test(arn));
  }

  function parseAccount(data){
    if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("El archivo no es un objeto JSON.");
    const keys = ["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"];
    if (!keys.some(k => Array.isArray(data[k]))) {
      throw new Error("El archivo no parece salir de get-account-authorization-details: faltan UserDetailList, RoleDetailList y Policies.");
    }
    const policies = new Map(); // ARN -> { name, statements }
    asList(data.Policies).forEach(p => {
      if (!p || !p.Arn) return;
      const versions = asList(p.PolicyVersionList);
      const v = versions.find(x => x && x.IsDefaultVersion) || versions.find(x => x && x.VersionId === p.DefaultVersionId);
      policies.set(p.Arn, { name: p.PolicyName || p.Arn.split("/").pop(), statements: v ? statementsOf(v.Document) : [] });
    });
    const groups = new Map();
    asList(data.GroupDetailList).forEach(g => { if (g && g.GroupName) groups.set(g.GroupName, g); });
    return { raw: data, policies, groups,
             users: asList(data.UserDetailList).filter(u => u && u.Arn),
             roles: asList(data.RoleDetailList).filter(r => r && r.Arn) };
  }

  // ---------- permisos por identidad ----------
  // grants: { action, resources, from } de los Allow; con NotAction (E4, etapa 3): { action: null, notActions, ... },
  // que concede todo lo que no lista. denies: patrones de acción de los Deny incondicionales sobre "*" (D3);
  // denyNot: listas de NotAction de esos mismos Deny (niegan todo lo que no listan).
  function collectFromPolicy(model, out, statements, from){
    if (out.sources) out.sources.add(from); // solo informativo: qué políticas se leyeron (también las que solo traen Deny)
    statements.forEach(st => {
      const notAct = st.Action === undefined && st.NotAction !== undefined;
      const actions = asList(notAct ? st.NotAction : st.Action).map(a => String(a).toLowerCase());
      const resources = asList(st.Resource).map(String);
      if (st.Effect === "Allow") {
        if (notAct) out.grants.push({ action: null, notActions: actions, resources, from, conditional: st.Condition !== undefined });
        else actions.forEach(a => out.grants.push({ action: a, resources, from, conditional: st.Condition !== undefined }));
      } else if (st.Effect === "Deny" && st.Condition === undefined && st.NotResource === undefined &&
                 resources.length === 1 && resources[0] === "*") {
        if (notAct) out.denyNot.push(actions);
        else actions.forEach(a => out.denies.push(a));
      }
    });
  }
  function grantCovers(g, perm){
    return g.notActions ? !g.notActions.some(n => actionMatches(n, perm)) : actionMatches(g.action, perm);
  }
  function deniesCover(denies, denyNot, perm){
    return denies.some(d => actionMatches(d, perm)) || denyNot.some(list => !list.some(n => actionMatches(n, perm)));
  }

  function attachedPolicies(model, out, list, prefix){
    asList(list).forEach(ap => {
      if (!ap || !ap.PolicyArn) return;
      const p = model.policies.get(ap.PolicyArn);
      if (!p) { out.missingPolicies.add(ap.PolicyArn); if (ap.PolicyArn === ADMIN_POLICY_ARN) out.adminByArn = true; return; }
      if (ap.PolicyArn === ADMIN_POLICY_ARN) out.adminByArn = true;
      collectFromPolicy(model, out, p.statements, prefix + "política administrada " + p.name);
    });
  }

  function inlinePolicies(model, out, list, prefix){
    asList(list).forEach(ip => {
      if (ip) collectFromPolicy(model, out, statementsOf(ip.PolicyDocument), prefix + "política inline " + (ip.PolicyName || "(sin nombre)"));
    });
  }

  function buildIdentity(model, entity, type){
    const out = { arn: entity.Arn, name: entity.UserName || entity.RoleName || entity.Arn, type, path: entity.Path || "/",
                  grants: [], denies: [], denyNot: [], boundary: null, boundaryMissing: null, missingPolicies: new Set(), sources: new Set(),
                  adminByArn: false };
    if (type === "user") {
      inlinePolicies(model, out, entity.UserPolicyList, "");
      attachedPolicies(model, out, entity.AttachedManagedPolicies, "");
      asList(entity.GroupList).forEach(gn => {
        const g = model.groups.get(gn);
        if (!g) return;
        const prefix = "grupo " + gn + ", ";
        inlinePolicies(model, out, g.GroupPolicyList, prefix);
        attachedPolicies(model, out, g.AttachedManagedPolicies, prefix);
      });
    } else if (type === "group") {
      inlinePolicies(model, out, entity.GroupPolicyList, "");
      attachedPolicies(model, out, entity.AttachedManagedPolicies, "");
    } else {
      inlinePolicies(model, out, entity.RolePolicyList, "");
      attachedPolicies(model, out, entity.AttachedManagedPolicies, "");
    }
    // D4: permissions boundary. Si su política no está en el archivo, se ignora y se avisa.
    const pbArn = entity.PermissionsBoundary && entity.PermissionsBoundary.PermissionsBoundaryArn;
    if (pbArn) {
      const p = model.policies.get(pbArn);
      if (!p) out.boundaryMissing = pbArn;
      else {
        const b = { grants: [], denies: [], denyNot: [], missingPolicies: new Set() };
        collectFromPolicy(model, b, p.statements, "boundary " + p.name);
        out.boundary = { name: p.name, grants: b.grants, denies: b.denies, denyNot: b.denyNot };
      }
    }
    return out;
  }

  function isDenied(id, perm){
    return deniesCover(id.denies, id.denyNot, perm) || !!(id.boundary && deniesCover(id.boundary.denies, id.boundary.denyNot, perm));
  }
  function boundaryAllows(id, perm){ return !id.boundary || id.boundary.grants.some(g => grantCovers(g, perm)); }

  // ¿La identidad tiene el permiso? Devuelve el grant que lo concede (para mostrar de dónde sale) o null.
  function grantFor(id, perm){
    if (isDenied(id, perm) || !boundaryAllows(id, perm)) return null;
    return id.grants.find(g => grantCovers(g, perm)) || null;
  }

  // Igual, pero el Resource del grant debe cubrir este ARN (D2).
  function grantForResource(id, perm, arn){
    if (isDenied(id, perm) || !boundaryAllows(id, perm)) return null;
    return id.grants.find(g => grantCovers(g, perm) && g.resources.some(r => resourceMatches(r, arn))) || null;
  }

  function grantsFor(id, perm){
    if (isDenied(id, perm) || !boundaryAllows(id, perm)) return [];
    return id.grants.filter(g => grantCovers(g, perm));
  }

  // Admin: AdministratorAccess o "Action: *" sobre "Resource: *" (definición de cloud-audit), sin Deny de "*"
  // y con un boundary que también permita "*". Un Allow con NotAction no cuenta como admin: siempre excluye algo.
  const isStar = a => a === "*" || a === "*:*";
  function isAdmin(id){
    const full = id.adminByArn || id.grants.some(g => isStar(g.action) && g.resources.includes("*"));
    if (!full) return false;
    if (id.denies.some(isStar) || id.denyNot.length) return false;
    return !id.boundary || id.boundary.grants.some(g => isStar(g.action));
  }

  window.IAMLens.accountEngine = { parseAccount, buildIdentity, grantFor, grantsFor, grantForResource, isAdmin, isDenied,
                                    boundaryAllows, decodeDoc, statementsOf, accountIdOf, resourceMatches, asList, MAX_HOPS };
})();

// ---------- grafo de roles y detección ----------
(function(){
  const E = window.IAMLens.accountEngine;
  const { actionMatches } = window.IAMLens;
  const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
  const ASSUME = "sts:assumerole";

  function lateralDef(id){
    const data = window.IAMLensData && window.IAMLensData.privesc;
    const def = data && (data.lateral || []).find(l => l.id === id);
    if (!def) throw new Error("Falta la definición del método " + id + " en privesc-patterns.js.");
    return def;
  }

  // Trust policy -> quién puede asumir el rol. Solo Allow con alguna forma de sts:AssumeRole (incluye sts:* y *).
  function parseTrust(role){
    const t = { explicit: new Map(), roots: new Map(), wildcard: null, services: new Set() };
    E.statementsOf(role.AssumeRolePolicyDocument).forEach(st => {
      if (st.Effect !== "Allow") return;
      if (!E.asList(st.Action).some(a => actionMatches(String(a).toLowerCase(), ASSUME))) return;
      const cond = st.Condition !== undefined;
      const add = (map, key) => map.set(key, map.get(key) || cond);
      if (st.Principal && typeof st.Principal === "object") E.asList(st.Principal.Service).forEach(x => t.services.add(String(x)));
      const principals = st.Principal === "*" ? ["*"] : E.asList(st.Principal && st.Principal.AWS);
      principals.map(String).forEach(p => {
        if (p === "*") { t.wildcard = { cond: (t.wildcard && t.wildcard.cond) || cond }; return; }
        if (/^\d{12}$/.test(p)) { add(t.roots, p); return; }
        const m = /^arn:aws[a-z-]*:iam::(\d{12}):root$/.exec(p);
        if (m) { add(t.roots, m[1]); return; }
        add(t.explicit, p);
      });
    });
    return t;
  }

  function analyzeAccount(model){
    const warnings = [];
    const serviceLinked = model.roles.filter(r => (r.Path || "").indexOf("/aws-service-role/") !== -1).length;
    const roles = model.roles.filter(r => (r.Path || "").indexOf("/aws-service-role/") === -1);
    const ids = model.users.map(u => E.buildIdentity(model, u, "user")).concat(roles.map(r => E.buildIdentity(model, r, "role")));
    const byArn = new Map(ids.map(i => [i.arn, i]));
    const accountId = E.accountIdOf((ids[0] || {}).arn);
    ids.forEach(i => { i.admin = E.isAdmin(i); i.findings = []; });

    // Índices de confianza.
    const trusts = new Map(), explicitIndex = new Map(), openRoles = [];
    roles.forEach(r => {
      const t = parseTrust(r);
      trusts.set(r.Arn, t);
      t.explicit.forEach((cond, p) => { if (!explicitIndex.has(p)) explicitIndex.set(p, []); explicitIndex.get(p).push(r.Arn); });
      if (t.wildcard || t.roots.has(accountId)) openRoles.push(r.Arn);
    });

    // ¿X puede asumir el rol R? D1: trust explícita en la misma cuenta no exige sts:AssumeRole en X (para un rol,
    // sí lo limita su boundary). Trust a la raíz de la cuenta o "*": X necesita sts:AssumeRole sobre el ARN de R (D2).
    function canAssume(x, roleArn){
      if (x.arn === roleArn || E.accountIdOf(roleArn) !== E.accountIdOf(x.arn)) return null;
      const t = trusts.get(roleArn);
      if (E.isDenied(x, ASSUME)) return null;
      if (t.explicit.has(x.arn) && (x.type === "user" || E.boundaryAllows(x, ASSUME))) {
        return { via: "explicit", cond: t.explicit.get(x.arn), grant: null };
      }
      const viaRoot = t.roots.has(E.accountIdOf(x.arn));
      if (viaRoot || t.wildcard) {
        const g = E.grantForResource(x, ASSUME, roleArn);
        if (g) return { via: viaRoot ? "account" : "wildcard", cond: viaRoot ? t.roots.get(E.accountIdOf(x.arn)) : t.wildcard.cond, grant: g };
      }
      return null;
    }
    const memo = new Map();
    function neighbors(x){
      if (memo.has(x.arn)) return memo.get(x.arn);
      const cands = new Set((explicitIndex.get(x.arn) || []).concat(openRoles));
      const out = [];
      cands.forEach(r => { const e = canAssume(x, r); if (e) out.push(Object.assign({ to: r }, e)); });
      memo.set(x.arn, out);
      return out;
    }
    // Camino más corto (BFS) hasta un rol admin, máximo MAX_HOPS saltos.
    function chainToAdmin(src){
      const queue = [[src, []]], seen = new Set([src.arn]);
      while (queue.length) {
        const [node, edges] = queue.shift();
        for (const e of neighbors(node)) {
          if (seen.has(e.to)) continue;
          const target = byArn.get(e.to), path = edges.concat([e]);
          if (target.admin) return path;
          if (path.length < E.MAX_HOPS) { seen.add(e.to); queue.push([target, path]); }
        }
      }
      return null;
    }

    // Inventario de recursos de IAM que trae el archivo (para saber qué queda al alcance de cada paso).
    const RES = ((window.IAMLensData && window.IAMLensData.privesc) || {}).res || {};
    const groupIds = new Map(); model.groups.forEach((g, name) => groupIds.set(name, E.buildIdentity(model, g, "group")));
    const attachedTo = new Map(); // ARN de política propia -> nombres de quienes la tienen
    const noteAttach = (list, who) => E.asList(list).forEach(a => { if (a && a.PolicyArn) { if (!attachedTo.has(a.PolicyArn)) attachedTo.set(a.PolicyArn, []); attachedTo.get(a.PolicyArn).push(who); } });
    model.users.forEach(u => noteAttach(u.AttachedManagedPolicies, u.UserName));
    roles.forEach(r => noteAttach(r.AttachedManagedPolicies, r.RoleName));
    model.groups.forEach((g, name) => noteAttach(g.AttachedManagedPolicies, "grupo " + name));
    const INV = {
      role: roles.map(r => ({ name: r.RoleName, arn: r.Arn, admin: byArn.get(r.Arn).admin, services: trusts.get(r.Arn).services })),
      user: model.users.map(u => ({ name: u.UserName, arn: u.Arn, admin: byArn.get(u.Arn).admin, groups: E.asList(u.GroupList) })),
      group: Array.from(model.groups.values()).filter(g => g.Arn).map(g => ({ name: g.GroupName, arn: g.Arn, admin: E.isAdmin(groupIds.get(g.GroupName)) })),
      policy: Array.from(model.policies.entries()).filter(([a]) => a.indexOf(":iam::aws:policy/") === -1)
        .map(([a, p]) => ({ name: p.name, arn: a, admin: false, attachedTo: attachedTo.get(a) || [] })),
    };
    const MAX_ITEMS = 20;
    // ¿Qué recursos alcanza este paso? Recursos de IAM: los del archivo que cubre el Resource de los grants.
    // Con iam:PassRole y `svc` (de pathfinding.cloud), solo los roles que confían en ese servicio.
    // Otros servicios (Lambda, EC2…): el archivo no los trae; se informa el tipo y el alcance del Resource.
    function targetsFor(id, perm, path){
      const info = RES[perm];
      const grants = E.grantsFor(id, perm);
      const patterns = Array.from(new Set([].concat.apply([], grants.map(g => g.resources))));
      const all = patterns.some(p => p === "*" || /:(role|user|group|policy)\/\*$/.test(p) || /^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[^:]*:\*$/.test(p));
      if (!info) return { type: null, iam: false, all, patterns: patterns.slice(0, 3) };
      const inv = INV[info.type];
      if (!inv || perm.split(":")[0] !== "iam") return { type: info.type, service: perm.split(":")[0], iam: false, all, patterns: patterns.slice(0, 3) };
      let items = inv.filter(x => patterns.some(p => E.resourceMatches(p, x.arn)));
      const svc = perm === "iam:passrole" && path.svc ? path.svc : null;
      if (svc) items = items.filter(r => svc.some(sv => r.services.has(sv)));
      const myGroups = id.type === "user" ? (INV.user.find(u => u.arn === id.arn) || { groups: [] }).groups : [];
      items = items.map(x => Object.assign({}, x, { self: x.arn === id.arn || (info.type === "group" && myGroups.indexOf(x.name) !== -1) ||
        (info.type === "policy" && x.attachedTo.some(w => w === id.name || myGroups.some(g => w === "grupo " + g))) }));
      items.sort((a, b) => (b.admin - a.admin) || (b.self - a.self) || a.name.localeCompare(b.name));
      return { type: info.type, service: "iam", iam: true, all, svc, total: items.length, admins: items.filter(x => x.admin).length,
               items: items.slice(0, MAX_ITEMS).map(x => ({ name: x.name, arn: x.arn, admin: x.admin, self: x.self, attachedTo: x.attachedTo })) };
    }

    // 1) Rutas de los patrones, con los permisos sumados de todas las políticas de la identidad.
    const PATTERNS = ((window.IAMLensData && window.IAMLensData.privesc) || { patterns: [] }).patterns
      .filter(p => p.id !== "passrole" && !p.paths.some(path => path.sup)); // los avisos de media ruta no aplican aquí
    ids.filter(i => !i.admin).forEach(i => {
      PATTERNS.forEach(p => {
        const fired = [];
        p.paths.forEach(path => {
          const used = path.req.map(perm => ({ perm, grant: E.grantFor(i, perm) }));
          if (used.every(u => u.grant)) fired.push({ path, used });
        });
        if (!fired.length) return;
        const src = [];
        fired.forEach(f => (f.path.src || []).forEach(s => { if (src.indexOf(s) === -1) src.push(s); }));
        i.findings.push({ kind: "pattern", id: p.id, sev: p.sev, sevBy: p.sevBy, title: p.title, fix: p.fix, src, cat: p.cat || null,
                          perms: fired[0].used.map(u => ({ perm: u.perm, from: u.grant.from, res: targetsFor(i, u.perm, fired[0].path) })),
                          svc: fired[0].path.svc || null,
                          conditions: fired[0].used.some(u => u.grant.conditional) });
      });
    });

    // 2) Asumir roles hasta un admin: Direct (1 salto) o Chain.
    ids.filter(i => !i.admin).forEach(i => {
      const chain = chainToAdmin(i);
      if (!chain) return;
      const def = lateralDef(chain.length === 1 ? "AssumeRole:Direct" : "AssumeRole:Chain");
      i.findings.push({ kind: "lateral", id: def.id, sev: def.sevAdmin, src: def.src,
                        hops: [i.name].concat(chain.map(e => byArn.get(e.to).name)),
                        edges: chain.map(e => ({ to: byArn.get(e.to).name, via: e.via, from: e.grant ? e.grant.from : null,
                                                 cond: !!(e.cond || (e.grant && e.grant.conditional)), admin: byArn.get(e.to).admin })),
                        conditions: chain.some(e => e.cond) || chain.some(e => e.grant && e.grant.conditional) });
    });

    // 3) Roles que confían en "*" o en la raíz de otra cuenta.
    roles.forEach(r => {
      const role = byArn.get(r.Arn), t = trusts.get(r.Arn);
      if (t.wildcard) {
        const def = lateralDef("AssumeRole:WildcardTrust");
        role.findings.push({ kind: "trust", id: def.id, sev: role.admin ? def.sevAdmin : def.sevOther, src: def.src,
                             conditions: t.wildcard.cond, targetAdmin: role.admin });
      }
      t.roots.forEach((cond, acct) => {
        if (acct === accountId) return;
        const def = lateralDef("AssumeRole:CrossAccountRoot");
        role.findings.push({ kind: "trust", id: def.id, sev: role.admin ? def.sevAdmin : def.sevOther, src: def.src,
                             external: acct, conditions: cond, targetAdmin: role.admin });
      });
    });

    // Avisos sobre datos que faltan.
    // (Desde la etapa 3 los statements con NotAction se evalúan: ya no hay aviso "notAction".)
    const missing = new Set();
    ids.forEach(i => { i.missingPolicies.forEach(m => missing.add(m)); });
    if (missing.size) warnings.push({ kind: "missingPolicies", count: missing.size, items: Array.from(missing).sort() });
    const nb = ids.filter(i => i.boundaryMissing);
    if (nb.length) warnings.push({ kind: "missingBoundary", count: nb.length, items: nb.map(i => i.name) });

    const worst = i => Math.min.apply(null, [9].concat(i.findings.map(f => SEV_ORDER[f.sev])));
    ids.forEach(i => i.findings.sort((a, b) => SEV_ORDER[a.sev] - SEV_ORDER[b.sev]));
    const identities = ids.slice().sort((a, b) => worst(a) - worst(b) || a.name.localeCompare(b.name));
    const bySev = { crit: 0, high: 0, med: 0, na: 0 };
    ids.forEach(i => i.findings.forEach(f => bySev[f.sev]++));
    return {
      accountId, warnings,
      summary: { users: model.users.length, roles: roles.length, groups: model.groups.size, serviceLinked,
                 analyzed: ids.length, withFindings: ids.filter(i => i.findings.length).length,
                 admins: ids.filter(i => i.admin).length, bySev },
      identities: identities.map(i => ({ arn: i.arn, name: i.name, type: i.type, admin: i.admin, findings: i.findings, policies: Array.from(i.sources) }))
    };
  }

  // Punto de entrada: texto del archivo -> resultado.
  function analyzeText(text){
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new Error("El archivo no es JSON válido: " + e.message); }
    return analyzeAccount(E.parseAccount(data));
  }

  Object.assign(E, { parseTrust, analyzeAccount, analyzeText });
})();
