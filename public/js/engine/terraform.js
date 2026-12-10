// ================= MOTOR: PLAN DE TERRAFORM =================
// Lee la salida de `terraform show -json <plan>` (diseño .agents/tasks/stage3-design.md, sección 6).
// Solo usa los recursos de IAM y los documentos de política; ignora el resto del plan (variables, otros atributos)
// y el resultado solo cita direcciones, nombres, acciones y ARN.
// - Cada documento (política, inline, trust policy) se analiza y se compara antes/después.
// - Las identidades (roles, usuarios, grupos) se arman con lo que hay en el plan y se analizan con el motor del modo
//   cuenta, antes y después: rutas que se abren y se cierran. Es una vista parcial: lo que no está en el plan no se ve.
// - Un valor que se conoce recién al aplicar (after_unknown) queda "se conoce al aplicar", nunca vacío.
// - Las resource policies (S3, KMS, SQS…) se listan como "detectadas, no evaluadas".
(function(){
  const L = window.IAMLens, E = L.engine, C = E.core, A = L.accountEngine;
  const AA = "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-";
  const PLACEHOLDER_ACCOUNT = "000000000000";
  const GH = "token.actions.githubusercontent.com";

  // Documentos de política de identidad: tipo -> atributo y a qué identidad se aplica.
  const IDENTITY_DOCS = {
    aws_iam_policy:       { attr: "policy", kind: "managed" },
    aws_iam_role_policy:  { attr: "policy", kind: "inline", owner: "role", ownerAttr: "role" },
    aws_iam_user_policy:  { attr: "policy", kind: "inline", owner: "user", ownerAttr: "user" },
    aws_iam_group_policy: { attr: "policy", kind: "inline", owner: "group", ownerAttr: "group" },
  };
  // Adjuntos de políticas administradas.
  const ATTACHMENTS = {
    aws_iam_role_policy_attachment:  { owner: "role", ownerAttr: "role", arnAttr: "policy_arn" },
    aws_iam_user_policy_attachment:  { owner: "user", ownerAttr: "user", arnAttr: "policy_arn" },
    aws_iam_group_policy_attachment: { owner: "group", ownerAttr: "group", arnAttr: "policy_arn" },
    aws_iam_role_policy_attachments_exclusive:  { owner: "role", ownerAttr: "role_name", arnsAttr: "policy_arns" },
    aws_iam_user_policy_attachments_exclusive:  { owner: "user", ownerAttr: "user_name", arnsAttr: "policy_arns" },
    aws_iam_group_policy_attachments_exclusive: { owner: "group", ownerAttr: "group_name", arnsAttr: "policy_arns" },
  };
  const IDENTITIES = { aws_iam_role: "role", aws_iam_user: "user", aws_iam_group: "group" };
  const POLICY_ATTRS = ["policy", "access_policy", "access_policies"];

  const asList = C.asList;
  const isObj = v => v && typeof v === "object" && !Array.isArray(v);

  // ---------- lectura del plan ----------
  function isPlan(json){
    return isObj(json) && typeof json.format_version === "string" && (Array.isArray(json.resource_changes) || isObj(json.planned_values));
  }

  // Índice de `configuration`: dirección sin índices -> expresiones (para resolver referencias entre recursos).
  function configIndex(plan){
    const idx = new Map();
    function walk(mod, prefix){
      if (!isObj(mod)) return;
      asList(mod.resources).forEach(r => { if (r && r.address) idx.set(prefix + r.address, r.expressions || {}); });
      Object.keys(mod.module_calls || {}).forEach(name => walk((mod.module_calls[name] || {}).module, prefix + "module." + name + "."));
    }
    walk(plan.configuration && plan.configuration.root_module, "");
    return idx;
  }
  const stripIndex = a => String(a || "").replace(/\[[^\]]*\]/g, "");

  // Valor de un atributo en un lado del cambio: { known, value }. after_unknown marca lo que se conoce al aplicar.
  function attr(rc, side, name){
    const ch = rc.change || {};
    if (side === "before") return { known: true, value: ch.before ? ch.before[name] : undefined };
    const unk = ch.after_unknown || {};
    if (unk[name] === true) return { known: false, value: undefined };
    return { known: true, value: ch.after ? ch.after[name] : undefined, unknownParts: unk[name] };
  }

  function parseDoc(value){
    if (value === undefined || value === null || value === "") return { status: "empty", doc: null };
    const doc = C.decodeDoc(value);
    if (!doc || !isObj(doc) || !("Statement" in doc)) return { status: "invalid", doc: null };
    return { status: "ok", doc };
  }

  function changeOf(rc){
    const a = asList((rc.change || {}).actions);
    if (a.length === 2 && a.indexOf("delete") !== -1 && a.indexOf("create") !== -1) return "replace";
    return a[0] || "no-op";
  }

  // ---------- referencias (para adjuntos a políticas nuevas, cuyo ARN es desconocido) ----------
  function resolveRef(rc, field, byAddress, cfg){
    const expr = (cfg.get(stripIndex(rc.address)) || {})[field];
    const refs = asList(expr && expr.references);
    const prefix = rc.module_address ? rc.module_address + "." : "";
    for (const ref of refs) {
      const m = /^([a-z0-9_]+)\.([A-Za-z0-9_-]+)(\[[^\]]*\])?/.exec(ref);
      if (!m || m[1] === "data" || m[1] === "module" || m[1] === "var" || m[1] === "local" || m[1] === "each" || m[1] === "count") continue;
      const base = prefix + m[1] + "." + m[2];
      const cands = byAddress.filter(x => x.address === base || stripIndex(x.address) === base && x.module_address === rc.module_address);
      if (cands.length === 1) return cands[0];
      const idx = /\[[^\]]*\]$/.exec(rc.address);
      if (idx) { const same = cands.find(x => x.address === base + idx[0]); if (same) return same; }
    }
    return null;
  }

  // ---------- modelo de un lado (antes o después) ----------
  function sideModel(plan, side, opts){
    const rcs = asList(plan.resource_changes).filter(rc => rc && rc.mode !== "data" && rc.type);
    const present = rc => side === "before" ? !!(rc.change && rc.change.before) : !!(rc.change && rc.change.after) || changeOf(rc) === "create";
    const live = rcs.filter(present);
    const cfg = opts.cfg;
    const acct = opts.accountId || PLACEHOLDER_ACCOUNT;
    const notes = [];
    const val = (rc, name) => attr(rc, side, name);
    const nameOf = (rc, field) => { const v = val(rc, field); return v.known && typeof v.value === "string" && v.value ? v.value : null; };

    // Identidades declaradas en el plan.
    const ids = new Map(); // "role:nombre" -> identidad
    const getId = (type, name, rc) => {
      const k = type + ":" + name;
      if (!ids.has(k)) ids.set(k, { type, name, address: rc ? rc.address : null, external: !rc, path: "/", trust: null, trustStatus: null,
                                    inline: [], attached: [], groups: [], boundary: null, unknown: [] });
      const it = ids.get(k);
      if (rc && !it.address) { it.address = rc.address; it.external = false; }
      return it;
    };
    live.forEach(rc => {
      const type = IDENTITIES[rc.type];
      if (!type) return;
      const name = nameOf(rc, "name") || rc.address;
      const it = getId(type, name, rc);
      const p = val(rc, "path"); if (p.known && p.value) it.path = p.value;
      if (type === "role") {
        const t = val(rc, "assume_role_policy");
        if (!t.known) { it.trustStatus = "unknown"; it.unknown.push(rc.address + " (assume_role_policy)"); }
        else { const d = parseDoc(t.value); it.trust = d.doc; it.trustStatus = d.status; }
        const ip = val(rc, "inline_policy");
        asList(ip.known ? ip.value : []).forEach((b, i) => {
          if (!b || !b.name) return;
          const unk = ip.unknownParts && ip.unknownParts[i] && ip.unknownParts[i].policy === true;
          if (unk) { it.unknown.push(rc.address + " (inline_policy " + b.name + ")"); return; }
          const d = parseDoc(b.policy);
          if (d.doc) it.inline.push({ name: b.name, doc: d.doc, address: rc.address });
        });
        const mpa = val(rc, "managed_policy_arns");
        asList(mpa.known ? mpa.value : []).forEach(arn => it.attached.push({ arn, address: rc.address }));
      }
      const pb = val(rc, "permissions_boundary");
      if (pb.known && pb.value) it.boundary = pb.value;
    });

    // Políticas administradas del plan.
    const policies = []; // { address, name, path, arn, doc, status }
    live.filter(rc => rc.type === "aws_iam_policy").forEach(rc => {
      const name = nameOf(rc, "name") || rc.address;
      const pathV = val(rc, "path"), arnV = val(rc, "arn");
      const path = pathV.known && pathV.value ? pathV.value : "/";
      const arn = arnV.known && arnV.value ? arnV.value : "arn:aws:iam::" + acct + ":policy" + path + name;
      const pv = val(rc, "policy");
      const d = pv.known ? parseDoc(pv.value) : { status: "unknown", doc: null };
      policies.push({ address: rc.address, name, path, arn, doc: d.doc, status: d.status, rc });
    });
    const policyByArn = arn => policies.find(p => p.arn === arn) ||
      policies.find(p => { const m = /^arn:aws[a-z-]*:iam::\d{12}:policy(\/.*\/|\/)([^/]+)$/.exec(arn || ""); return m && p.name === m[2] && p.path === m[1]; });

    // Políticas inline.
    live.forEach(rc => {
      const def = IDENTITY_DOCS[rc.type];
      if (!def || def.kind !== "inline") return;
      let owner = nameOf(rc, def.ownerAttr);
      if (!owner) { const ref = resolveRef(rc, def.ownerAttr, rcs, cfg); owner = ref ? (attr(ref, side, "name").value || ref.address) : null; }
      if (!owner) { notes.push({ kind: "unlinked", address: rc.address }); return; }
      const it = getId(def.owner, owner, null);
      const pv = val(rc, "policy");
      if (!pv.known) { it.unknown.push(rc.address); return; }
      const d = parseDoc(pv.value);
      if (d.doc) it.inline.push({ name: nameOf(rc, "name") || rc.address, doc: d.doc, address: rc.address });
    });

    // Adjuntos.
    live.forEach(rc => {
      const def = ATTACHMENTS[rc.type];
      if (def) {
        let owner = nameOf(rc, def.ownerAttr);
        if (!owner) { const ref = resolveRef(rc, def.ownerAttr, rcs, cfg); owner = ref ? (attr(ref, side, "name").value || ref.address) : null; }
        if (!owner) { notes.push({ kind: "unlinked", address: rc.address }); return; }
        const it = getId(def.owner, owner, null);
        const arns = def.arnsAttr ? asList(val(rc, def.arnsAttr).value) : [val(rc, def.arnAttr).known ? val(rc, def.arnAttr).value : null];
        arns.forEach(arn => {
          if (arn) { it.attached.push({ arn, address: rc.address }); return; }
          const ref = resolveRef(rc, def.arnAttr, rcs, cfg);
          const p = ref && policies.find(x => x.address === ref.address);
          if (p) it.attached.push({ arn: p.arn, address: rc.address });
          else { it.unknown.push(rc.address + " (policy_arn)"); notes.push({ kind: "unlinked", address: rc.address }); }
        });
        return;
      }
      if (rc.type === "aws_iam_policy_attachment") {
        const arnV = val(rc, "policy_arn");
        let arn = arnV.known ? arnV.value : null;
        if (!arn) { const ref = resolveRef(rc, "policy_arn", rcs, cfg); const p = ref && policies.find(x => x.address === ref.address); arn = p ? p.arn : null; }
        [["roles", "role"], ["users", "user"], ["groups", "group"]].forEach(([field, type]) => asList(val(rc, field).value).forEach(n => {
          const it = getId(type, n, null);
          if (arn) it.attached.push({ arn, address: rc.address }); else it.unknown.push(rc.address + " (policy_arn)");
        }));
      }
      if (rc.type === "aws_iam_user_group_membership") {
        const u = nameOf(rc, "user");
        if (u) asList(val(rc, "groups").value).forEach(g => getId("user", u, null).groups.push(g));
      }
      if (rc.type === "aws_iam_group_membership") {
        const g = nameOf(rc, "group");
        if (g) asList(val(rc, "users").value).forEach(u => getId("user", u, null).groups.push(g));
      }
    });

    // Export sintético con la forma de get-account-authorization-details, para el motor del modo cuenta.
    const arnFor = it => "arn:aws:iam::" + acct + ":" + it.type + (it.path || "/") + it.name;
    const pol = (p, prefix) => ({ PolicyName: p.name, PolicyDocument: p.doc });
    const att = it => it.attached.map(a => ({ PolicyArn: a.arn, PolicyName: a.arn.split("/").pop() }));
    const out = { UserDetailList: [], GroupDetailList: [], RoleDetailList: [], Policies: policies.filter(p => p.doc).map(p => ({
      Arn: p.arn, PolicyName: p.name, DefaultVersionId: "v1", PolicyVersionList: [{ VersionId: "v1", IsDefaultVersion: true, Document: p.doc }] })) };
    ids.forEach(it => {
      const pb = it.boundary ? { PermissionsBoundary: { PermissionsBoundaryArn: it.boundary, PermissionsBoundaryType: "Policy" } } : {};
      if (it.type === "role") out.RoleDetailList.push(Object.assign({ RoleName: it.name, Arn: arnFor(it), Path: it.path,
        AssumeRolePolicyDocument: it.trust || { Statement: [] }, RolePolicyList: it.inline.map(pol), AttachedManagedPolicies: att(it) }, pb));
      if (it.type === "user") out.UserDetailList.push(Object.assign({ UserName: it.name, Arn: arnFor(it), Path: it.path, GroupList: it.groups,
        UserPolicyList: it.inline.map(pol), AttachedManagedPolicies: att(it) }, pb));
      if (it.type === "group") out.GroupDetailList.push({ GroupName: it.name, Arn: arnFor(it), Path: it.path,
        GroupPolicyList: it.inline.map(pol), AttachedManagedPolicies: att(it) });
    });
    return { ids, policies, policyByArn, export: out, notes, arnFor };
  }

  // ID de cuenta: de los ARN de recursos de IAM que ya existen (estado previo) o que el plan conoce.
  function inferAccount(plan){
    const found = new Map();
    asList(plan.resource_changes).forEach(rc => {
      if (!rc || !/^aws_iam_/.test(rc.type || "")) return;
      ["before", "after"].forEach(s => {
        const v = rc.change && rc.change[s];
        ["arn", "policy_arn"].forEach(k => {
          const m = v && typeof v[k] === "string" && /^arn:aws[a-z-]*:iam::(\d{12}):/.exec(v[k]);
          if (m) found.set(m[1], (found.get(m[1]) || 0) + 1);
        });
      });
    });
    const list = Array.from(found.entries()).sort((a, b) => b[1] - a[1]);
    return list.length === 1 ? list[0][0] : null; // con más de una cuenta no se adivina
  }

  // ---------- trust policies: principales y avisos de OIDC (Access Analyzer) ----------
  function principals(doc){
    const out = [];
    C.statements(doc).forEach(st => {
      if (st.effect !== "Allow") return;
      const p = st.principal;
      if (p === "*") { out.push("AWS:*"); return; }
      if (!isObj(p)) return;
      Object.keys(p).forEach(k => asList(p[k]).forEach(v => out.push(k + ":" + v)));
    });
    return Array.from(new Set(out)).sort();
  }
  function trustWarnings(doc){
    const out = [];
    C.statements(doc).forEach(st => {
      if (st.effect !== "Allow" || !isObj(st.principal)) return;
      asList(st.principal.Federated).map(String).forEach(fed => {
        const host = fed.replace(/^arn:aws[a-z-]*:iam::\d{12}:oidc-provider\//, "");
        if (host === fed && fed.indexOf("oidc-provider") === -1 && fed.indexOf(".") === -1) return; // SAML u otro
        const keys = [];
        Object.keys(st.condition || {}).forEach(op => Object.keys(st.condition[op] || {}).forEach(k => keys.push({ op, k: k.toLowerCase(), v: asList(st.condition[op][k]).map(String) })));
        const own = keys.filter(x => x.k.indexOf(host.toLowerCase() + ":") === 0);
        if (host === GH) {
          const sub = own.filter(x => x.k === GH + ":sub");
          if (!sub.length) out.push({ code: "github-no-sub", level: "security", stmt: st.index, doc: AA + "security-warning-missing-github-repo-condition-key",
            text: "La trust policy confía en GitHub Actions sin la condición token.actions.githubusercontent.com:sub: cualquier repositorio de GitHub podría asumir el rol." });
          else if (sub.some(x => x.v.some(v => v === "*" || /^repo:[^/]*\*/.test(v) || /^repo:[^:]+\/\*/.test(v)))) out.push({ code: "github-sub-wildcard", level: "warning", stmt: st.index,
            doc: AA + "general-warning-specific-github-repo-and-branch-recommended",
            text: "La condición token.actions.githubusercontent.com:sub usa un comodín amplio: limítala al repositorio y la rama." });
        } else if (!own.length) {
          out.push({ code: "oidc-no-condition", level: "security", stmt: st.index, doc: AA + "security-warning-missing-condition-key-for-oidc-principal",
            text: "La trust policy confía en un proveedor OIDC sin condiciones sobre sus claves: puede asumir el rol más gente de la prevista." });
        }
      });
    });
    return out;
  }

  // ---------- análisis completo ----------
  function analyze(plan, options){
    if (!isPlan(plan)) throw new Error("El archivo no parece un plan de Terraform: falta format_version o resource_changes. Genéralo con terraform show -json.");
    const opts = Object.assign({}, options || {});
    const cfg = configIndex(plan);
    const accountId = opts.accountId || inferAccount(plan);
    const rcs = asList(plan.resource_changes).filter(rc => rc && rc.mode !== "data" && rc.type);
    const resources = [], notEvaluated = [];

    rcs.forEach(rc => {
      const change = changeOf(rc);
      const base = { address: rc.address, type: rc.type, name: rc.name, module: rc.module_address || null, change };
      const def = IDENTITY_DOCS[rc.type];
      if (def || rc.type === "aws_iam_role") {
        const fields = def ? [def.attr] : ["assume_role_policy"];
        const docs = fields.map(f => docResult(rc, f, rc.type === "aws_iam_role" ? "trust" : def.kind));
        if (rc.type === "aws_iam_role") {
          const ib = asList((rc.change.after || {}).inline_policy), bb = asList((rc.change.before || {}).inline_policy);
          const names = Array.from(new Set(ib.concat(bb).filter(Boolean).map(b => b.name).filter(Boolean)));
          names.forEach(n => docs.push(inlineBlockResult(rc, n)));
        }
        resources.push(Object.assign(base, { kind: rc.type === "aws_iam_role" ? "role" : def.kind, docs, status: worstStatus(docs) }));
        return;
      }
      if (ATTACHMENTS[rc.type] || rc.type === "aws_iam_policy_attachment") {
        resources.push(Object.assign(base, { kind: "attachment", docs: [], status: "evaluated", attachment: attachmentInfo(rc) }));
        return;
      }
      if (IDENTITIES[rc.type] || rc.type === "aws_iam_user_group_membership" || rc.type === "aws_iam_group_membership") {
        resources.push(Object.assign(base, { kind: "identity", docs: [], status: "evaluated" }));
        return;
      }
      // Resource policies y cualquier otro atributo con un documento de política: se listan, no se evalúan.
      const side = (rc.change && (rc.change.after || rc.change.before)) || {};
      const unk = (rc.change && rc.change.after_unknown) || {};
      const inConfig = k => !!(cfg.get(stripIndex(rc.address)) || {})[k]; // desconocido y escrito en la configuración (no solo calculado)
      const f = POLICY_ATTRS.find(k => (unk[k] === true && inConfig(k)) || (typeof side[k] === "string" && parseDoc(side[k]).status === "ok") || (isObj(side[k]) && side[k].Statement));
      if (f || rc.type === "aws_lambda_permission") {
        const item = Object.assign(base, { kind: "resource-policy", docs: [], status: "not-evaluated", field: f || null,
          reason: "Resource policy: IAM Lens la detecta pero no la evalúa (ninguna de sus fuentes define reglas para estas políticas)." });
        resources.push(item);
        notEvaluated.push({ address: rc.address, type: rc.type, change, reason: item.reason });
      }
    });

    // Identidades antes y después, con el motor del modo cuenta.
    const before = sideModel(plan, "before", { cfg, accountId }), after = sideModel(plan, "after", { cfg, accountId });
    const resB = runAccount(before.export), resA = runAccount(after.export);
    const identities = [];
    const keys = new Set(Array.from(before.ids.keys()).concat(Array.from(after.ids.keys())));
    keys.forEach(k => {
      const b = before.ids.get(k), a = after.ids.get(k), it = a || b;
      const fa = findingsFor(resA, it, after), fb = findingsFor(resB, it, before);
      const fk = f => f.id + "|" + (f.hops ? f.hops.join(">") : "") + "|" + (f.perms ? f.perms.map(p => p.perm).join("+") : "");
      const kb = new Set(fb.findings.map(fk)), ka = new Set(fa.findings.map(fk));
      identities.push({
        key: k, type: it.type, name: it.name, address: it.address, external: !!it.external,
        created: !b && !!a, deleted: !!b && !a,
        admin: fa.admin, wasAdmin: fb.admin,
        findings: fa.findings, opened: fa.findings.filter(f => !kb.has(fk(f))), closed: fb.findings.filter(f => !ka.has(fk(f))),
        // Rutas que ya existían pero dependían de una condición y ahora no.
        nowUnconditional: fa.findings.filter(f => kb.has(fk(f)) && !f.conditions && fb.findings.some(g => fk(g) === fk(f) && g.conditions)),
        policies: describePolicies(a || b, after.policies),
        unknown: (a ? a.unknown : []).slice(), partial: true,
      });
    });
    const SEV = { crit: 0, high: 1, med: 2, na: 3 };
    const worst = i => Math.min.apply(null, [9].concat(i.opened.map(f => SEV[f.sev])).concat(i.findings.map(f => 4 + SEV[f.sev])));
    identities.sort((x, y) => worst(x) - worst(y) || x.name.localeCompare(y.name));

    const warnings = [];
    if (!accountId) warnings.push({ kind: "accountUnknown", text: "IAM Lens no encontró el ID de tu cuenta en el plan. Las trust policies que confían en la raíz de una cuenta se informan como entre cuentas; si esa cuenta es la tuya, no lo son. Puedes indicarlo con --account-id." });
    const unlinked = after.notes.filter(n => n.kind === "unlinked").map(n => n.address);
    if (unlinked.length) warnings.push({ kind: "unlinked", items: Array.from(new Set(unlinked)), text: "Algunos adjuntos o políticas inline no se pudieron vincular a su identidad o política dentro del plan." });
    const managed = new Set();
    after.ids.forEach(it => it.attached.forEach(a => { if (/^arn:aws[a-z-]*:iam::aws:policy\//.test(a.arn)) managed.add(a.arn); }));
    if (managed.size) warnings.push({ kind: "awsManaged", items: Array.from(managed).sort(), text: "Políticas administradas por AWS: su contenido no está en el plan. Solo AdministratorAccess se reconoce como acceso total." });

    const count = list => list.reduce((o, f) => { o[f.sev] = (o[f.sev] || 0) + 1; return o; }, {});
    const docs = [].concat.apply([], resources.map(r => r.docs));
    const opened = [].concat.apply([], identities.map(i => i.opened));
    const summary = {
      terraformVersion: plan.terraform_version || null, formatVersion: plan.format_version,
      resources: resources.length,
      byChange: resources.reduce((o, r) => { o[r.change] = (o[r.change] || 0) + 1; return o; }, {}),
      documents: docs.length, unknownDocs: docs.filter(d => d.status === "unknown").length, invalidDocs: docs.filter(d => d.status === "invalid").length,
      notEvaluated: notEvaluated.length,
      identities: identities.length, openedRoutes: opened.length, closedRoutes: [].concat.apply([], identities.map(i => i.closed)).length,
      nowUnconditional: [].concat.apply([], identities.map(i => i.nowUnconditional)).length,
      newRisks: count([].concat.apply([], docs.map(d => d.diff ? d.diff.newFindings : []))),
      openedBySev: count(opened),
      widens: docs.some(d => (d.diff && d.diff.widens) || (d.trust && d.trust.added.length)) || opened.length > 0,
      accountId: accountId || null,
    };
    return { kind: "plan", summary, resources, identities, notEvaluated, warnings };

    // --- auxiliares que usan rc ---
    function docResult(rc, field, kind){
      const b = attr(rc, "before", field), a = attr(rc, "after", field);
      const change = changeOf(rc);
      const pb = parseDoc(b.value), pa = change === "delete" ? { status: "empty", doc: null } : (a.known ? parseDoc(a.value) : { status: "unknown", doc: null });
      return buildDoc(field, kind, pb, pa, change);
    }
    function inlineBlockResult(rc, name){
      const find = side => asList((rc.change[side] || {}).inline_policy).find(x => x && x.name === name);
      const bb = find("before"), ab = find("after");
      const unkList = asList((rc.change.after_unknown || {}).inline_policy);
      const ai = asList((rc.change.after || {}).inline_policy).indexOf(ab);
      const unknown = (rc.change.after_unknown || {}).inline_policy === true || (ai >= 0 && unkList[ai] && unkList[ai].policy === true);
      const pa = unknown ? { status: "unknown", doc: null } : parseDoc(ab && ab.policy);
      return buildDoc("inline_policy " + name, "inline", parseDoc(bb && bb.policy), pa, changeOf(rc));
    }
  }

  function buildDoc(field, kind, pb, pa, change){
    const out = { field, kind, status: pa.status === "unknown" ? "unknown" : pa.status === "invalid" ? "invalid" : "evaluated",
                  before: pb.doc, after: pa.doc };
    if (out.status === "unknown") out.reason = "El documento se conoce recién al aplicar (depende de valores que Terraform calcula después). No se evalúa.";
    if (out.status === "invalid") out.reason = "El valor no es un documento de política JSON válido.";
    if (kind === "trust") {
      const pB = pb.doc ? principals(pb.doc) : [], pA = pa.doc ? principals(pa.doc) : [];
      out.trust = { added: pA.filter(x => pB.indexOf(x) === -1), removed: pB.filter(x => pA.indexOf(x) === -1), principals: pA,
                    warnings: pa.doc ? trustWarnings(pa.doc) : [], conditions: pa.doc ? E.conditions.explain(pa.doc) : [] };
      return out;
    }
    if (out.status === "evaluated" || change === "delete") {
      if (pa.doc || pb.doc) out.diff = E.diff.compare(pb.doc, pa.doc);
      if (pa.doc) { out.risks = E.policy.analyzeRisk(pa.doc); out.conditions = E.conditions.explain(pa.doc); }
    }
    return out;
  }

  function worstStatus(docs){
    if (docs.some(d => d.status === "unknown")) return "unknown";
    if (docs.some(d => d.status === "invalid")) return "invalid";
    return "evaluated";
  }

  function attachmentInfo(rc){
    const def = ATTACHMENTS[rc.type] || {};
    const side = rc.change.after || rc.change.before || {};
    const arns = def.arnsAttr ? asList(side[def.arnsAttr]) : [side.policy_arn || null];
    return { owner: def.owner || null, ownerName: side[def.ownerAttr || "name"] || null, policyArns: arns,
             policyArnUnknown: !!((rc.change.after_unknown || {})[def.arnAttr || "policy_arn"]),
             awsManaged: arns.filter(a => a && /^arn:aws[a-z-]*:iam::aws:policy\//.test(a)) };
  }

  function runAccount(exp){
    if (!exp.UserDetailList.length && !exp.RoleDetailList.length && !exp.GroupDetailList.length) return null;
    return A.analyzeAccount(A.parseAccount(exp));
  }
  function findingsFor(res, it, side){
    if (!res || !side.ids.has(it.type + ":" + it.name)) return { findings: [], admin: false };
    const arn = side.arnFor(side.ids.get(it.type + ":" + it.name));
    const r = res.identities.find(x => x.arn === arn);
    return r ? { findings: r.findings, admin: r.admin } : { findings: [], admin: false };
  }
  function describePolicies(it, policies){
    if (!it) return [];
    return it.inline.map(p => ({ kind: "inline", name: p.name, address: p.address }))
      .concat(it.attached.map(a => { const p = policies.find(x => x.arn === a.arn);
        return { kind: /:iam::aws:policy\//.test(a.arn) ? "aws-managed" : "managed", name: p ? p.name : a.arn.split("/").pop(), arn: a.arn,
                 address: p ? p.address : a.address, status: p ? p.status : (/:iam::aws:policy\//.test(a.arn) ? "external" : "external") }; }));
  }

  E.terraform = { analyze, isPlan, principals, trustWarnings, inferAccount };
})();
