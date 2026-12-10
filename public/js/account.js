// ================= MODO CUENTA (pantalla) =================
// El archivo se lee en el navegador con la API de archivos: no hay red (CSP connect-src 'none') ni almacenamiento.
// Los diagramas de ruta, el recorrido paso a paso y "Qué haría un atacante" salen de account-engine.js: acá solo se pintan.
(function(){
  const { esc, icon } = window.IAMLens;
  const E = window.IAMLens.accountEngine;
  const DATA = window.IAMLensData && window.IAMLensData.privesc;
  const SRC = {};
  ((DATA && DATA.meta.sources) || []).forEach(s => { SRC[s.key] = s; });
  const MAX_BYTES = 200 * 1024 * 1024;
  const $ = id => document.getElementById(id);
  const ack = $("acc-ack"), intake = $("acc-intake"), file = $("acc-file"), drop = $("acc-drop"), exampleBtn = $("acc-example");
  const errEl = $("acc-err"), results = $("acc-results"), status = $("acc-status"), dropHint = $("acc-drop-h");
  if (!ack || !E) return;
  const SEV_LABEL = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
  const SEV_CLASS = { crit: "critical", high: "high", med: "medium", na: "none" };
  const LATERAL_TEXT = {
    "AssumeRole:Direct": { title: "Puede asumir un rol administrador",
      fix: "Restringir sts:AssumeRole a los roles que la identidad necesita y revisar la trust policy del rol administrador." },
    "AssumeRole:Chain": { title: "Llega a un rol administrador encadenando roles",
      fix: "Cortar la cadena: restringir sts:AssumeRole en los roles intermedios y revisar las trust policies de cada salto." },
    "AssumeRole:WildcardTrust": { title: "Cualquier principal de AWS puede asumir este rol",
      fix: "Reemplazar Principal \"*\" por las cuentas o roles concretos. Si es intencional, exigir condiciones como aws:PrincipalOrgID." },
    "AssumeRole:CrossAccountRoot": { title: "Una cuenta externa puede asumir este rol",
      fix: "Confiar en roles concretos de la cuenta externa en vez de su raíz y exigir sts:ExternalId cuando corresponda." },
  };

  function srcLink(ref){
    const i = ref.indexOf(":"), key = ref.slice(0, i), id = ref.slice(i + 1), s = SRC[key];
    if (!s) return esc(ref);
    let url = s.refUrl;
    if (key === "pf") url = s.refUrl.replace("{id}", encodeURIComponent(id));
    if (key === "ca" && id.indexOf("AssumeRole:") === 0) url = s.refUrl.replace("iam_analyzer.py", "iam_trust_graph.py");
    return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(s.name + " " + id)}</a>`;
  }
  function sourceLine(f){
    const sev = f.kind !== "pattern" ? " · Severidad: cloud-audit"
              : f.sevBy === "own" ? " · Severidad: criterio de IAM Lens"
              : f.sevBy ? ` · Severidad: ${esc((SRC[f.sevBy.split(":")[0]] || {}).name || f.sevBy)}`
              : " · Severidad: ninguna fuente la define para este conjunto de permisos";
    return `<div class="src">Fuente: ${(f.src || []).map(srcLink).join(" · ")}${sev}</div>`;
  }
  const condNote = f => f.conditions ? `<div class="note warn">${icon("alert")}<div>Hay condiciones en el camino: IAM Lens no las evalúa. Verifica si se cumplen.</div></div>` : "";

  // ---------- diagrama de la ruta ----------
  // Resultado de un patrón según su categoría de pathfinding.cloud (definiciones de su SCHEMA.md).
  const OUTCOME = {
    "self-escalation": "Más permisos para sí misma",
    "principal-access": "Acceso como otra identidad",
    "new-passrole": "Ejecuta con un rol más privilegiado",
    "existing-passrole": "Controla un recurso que corre con un rol privilegiado",
  };
  const TYPE = { user: "Usuario", role: "Rol" };
  const node = (kind, label, name, extra = "", cls = "") =>
    `<li class="rn rn-${kind}${cls}"><span class="rn-k">${esc(label)}</span><span class="rn-n">${name}</span>${extra}</li>`;
  const edge = (label, sub, cond) =>
    `<li class="re${cond ? " cond" : ""}"><span class="re-t"><span class="re-l">${esc(label)}</span>${sub ? `<span class="re-s">${esc(sub)}</span>` : ""}${cond ? '<span class="re-c">con condiciones</span>' : ""}</span><span class="ar" aria-hidden="true"></span></li>`;
  const routeBox = (summary, items) =>
    `<figure class="route"><figcaption class="sr-only">${esc(summary)}</figcaption><ol class="route-flow">${items.join("")}</ol></figure>`;

  // ---------- recorrido paso a paso de un patrón: permiso -> recurso concreto -> resultado ----------
  const RES_ES = { role: ["rol", "roles"], user: ["usuario", "usuarios"], group: ["grupo", "grupos"], policy: ["política", "políticas"] };
  const MAX_CHIPS = 6;
  const plural = (n, t) => (RES_ES[t] || [t, t])[n === 1 ? 0 : 1];
  function chip(x){
    const tags = (x.admin ? '<span class="rc-tag adm">Acceso total</span>' : "") + (x.self ? '<span class="rc-tag self">sí misma</span>' : "") +
      (x.attachedTo && x.attachedTo.length ? `<span class="rc-sub">adjunta a ${esc(x.attachedTo.slice(0, 3).join(", "))}${x.attachedTo.length > 3 ? "…" : ""}</span>` : "");
    return `<li class="rc${x.admin ? " adm" : ""}${x.self ? " self" : ""}" title="${esc(x.arn)}"><code>${esc(x.name)}</code>${tags}</li>`;
  }
  function scopeText(r){
    if (!r.type) return r.all ? "sobre cualquier recurso" : "sobre " + esc(r.patterns.join(", "));
    if (!r.iam) return "sobre recursos " + esc(r.service + ":" + r.type) + (r.all ? " (cualquiera)" : " (" + esc(r.patterns.join(", ")) + ")");
    const base = r.all ? `sobre cualquier ${plural(1, r.type)} de la cuenta` : `sobre ${plural(2, r.type)} que cubre su Resource`;
    return base + (r.svc ? ` que confíe en ${esc(r.svc.join(" o "))}` : "");
  }
  function resourcesHtml(r){
    if (!r.iam) return `<ul class="rcs"><li class="rc ghost"><code>${r.type ? esc(r.service + ":" + r.type) : "recurso"}</code><span class="rc-sub">${r.all ? "cualquiera de la cuenta" : esc(r.patterns.join(", "))}. Este tipo de recurso no viene en el archivo de IAM.</span></li></ul>`;
    if (!r.total) return `<ul class="rcs"><li class="rc none">${r.svc ? `Ningún rol de la cuenta confía en ${esc(r.svc.join(" o "))}` : `Ningún ${plural(1, r.type)} del archivo queda al alcance`}</li></ul>`;
    const more = r.total - Math.min(r.items.length, MAX_CHIPS);
    return `<ul class="rcs">${r.items.slice(0, MAX_CHIPS).map(chip).join("")}${more > 0 ? `<li class="rc more">y ${more} más</li>` : ""}</ul>`;
  }
  // El paso que define a quién/qué alcanza la ruta: iam:PassRole si la ruta lo usa; si no, el primer permiso sobre IAM.
  function pivotOf(f){
    return f.perms.find(p => p.perm === "iam:passrole" && p.res.iam) || f.perms.find(p => p.res.iam) || null;
  }
  function outcomeText(f, who){
    const pv = pivotOf(f), me = who.name;
    if (!pv) {
      const r = f.perms[0].res;
      return (OUTCOME[f.cat] || "Posible escalación de privilegios") + (r.type && !r.iam ? ` (recursos ${r.service}:${r.type}${r.all ? ", cualquiera de la cuenta" : ""}; no vienen en el archivo de IAM)` : "");
    }
    const r = pv.res, top = r.items[0], others = r.total - 1;
    if (!r.total) return pv.perm === "iam:passrole" && r.svc
      ? `La ruta no tiene hoy un rol al cual llegar: ningún rol de la cuenta confía en ${r.svc.join(" o ")}`
      : `Ningún ${plural(1, r.type)} del archivo queda al alcance de ${me}`;
    const adm = top.admin ? " (administrador)" : "";
    const moreAdm = top.admin ? r.admins - 1 : r.admins;
    const rest = others <= 0 ? "" : `. Además alcanza ${others} ${plural(others, r.type)} más` + (moreAdm > 0 ? ` (${moreAdm} con acceso total)` : "");
    if (pv.perm === "iam:passrole") return `${me} ejecuta código con los permisos de ${top.name}${adm}${rest}`;
    if (f.cat === "principal-access") return top.self && r.total === 1 ? `Solo alcanza a ${me} misma` : `${me} puede obtener acceso como ${top.name}${adm}${rest}`;
    if (f.cat === "self-escalation") {
      const mine = r.items.find(x => x.self);
      return mine ? `${me} puede darse más permisos a sí misma (vía ${mine.name})` : `${me} puede cambiar los permisos de ${top.name}${adm}${rest}`;
    }
    return `${OUTCOME[f.cat] || "Posible escalación de privilegios"}: ${top.name}${adm}${rest}`;
  }
  function journeyHtml(f, who){
    const steps = f.perms.map((p, n) => `<li class="st">
        <span class="st-n" aria-hidden="true">${n + 1}</span>
        <div class="st-a"><code>${esc(p.perm)}</code><span class="st-from">de ${esc(p.from)}</span><span class="st-scope">${scopeText(p.res)}</span></div>
        <span class="st-ar" aria-hidden="true"></span>
        <div class="st-r">${resourcesHtml(p.res)}</div>
      </li>`).join("");
    const out = outcomeText(f, who);
    const summary = `Recorrido de ${who.name}: ` + f.perms.map((p, n) => `paso ${n + 1}, ${p.perm} de ${p.from}`).join("; ") + `. Resultado: ${out}.`;
    return `<figure class="journey"><figcaption class="sr-only">${esc(summary)}</figcaption>
      <div class="jy-start">${node(who.type, TYPE[who.type] || "Identidad", esc(who.name), "", " rn-me").replace(/^<li/, "<div").replace(/<\/li>$/, "</div>")}<span class="jy-hint">combina estos permisos:</span></div>
      <ol class="steps">${steps}</ol>
      <div class="jy-out rn-out rn-${f.sev}"><span class="rn-k">Resultado</span><span class="rn-n">${esc(out)}</span></div>
    </figure>`;
  }

  function routeHtml(f, who){
    const me = node(who.type, TYPE[who.type] || "Identidad", esc(who.name), "", " rn-me");
    if (f.kind === "pattern") return journeyHtml(f, who);
    if (f.kind === "lateral") {
      const items = [me];
      f.edges.forEach(e => {
        const label = e.via === "explicit" ? "trust policy la nombra" : "sts:AssumeRole";
        const sub = e.via === "explicit" ? "" : (e.from ? "de " + e.from + " · " : "") + (e.via === "account" ? "el rol confía en la cuenta" : "el rol confía en «*»");
        items.push(edge(label, sub, e.cond));
        items.push(node("role", e.admin ? "Rol administrador" : "Rol", esc(e.to), e.admin ? '<span class="rn-badge">Acceso total</span>' : "", e.admin ? " rn-admin" : ""));
      });
      return routeBox(`Ruta: ${f.hops.join(" asume ")}. El último rol tiene acceso de administrador.`, items);
    }
    const from = f.external ? node("ext", "Cuenta externa", esc(f.external)) : node("ext", "Cualquiera", "«*» cualquier principal de AWS");
    const target = node("role", f.targetAdmin ? "Rol administrador" : "Rol", esc(who.name), f.targetAdmin ? '<span class="rn-badge">Acceso total</span>' : "", f.targetAdmin ? " rn-admin" : " rn-me");
    return routeBox(`Ruta: ${f.external ? "la cuenta " + f.external : "cualquier principal de AWS"} puede asumir el rol ${who.name}.`, [from, edge("puede asumir", "", f.conditions), target]);
  }

  // ---------- "Qué haría un atacante": texto de IAM Lens armado con los nombres reales del archivo ----------
  const DOES = {
    "iam:createaccesskey": t => `crea access keys nuevas para ${t}`,
    "iam:createloginprofile": t => `le crea una contraseña de consola a ${t}`,
    "iam:updateloginprofile": t => `le cambia la contraseña de consola a ${t}`,
    "iam:updateassumerolepolicy": t => `cambia la trust policy de ${t} para que la deje asumirlo`,
    "iam:createpolicyversion": t => `crea una nueva versión de la política ${t} con permisos de administrador y la deja por defecto`,
    "iam:setdefaultpolicyversion": t => `activa una versión anterior y más permisiva de la política ${t}`,
    "iam:attachuserpolicy": t => `adjunta AdministratorAccess al usuario ${t}`,
    "iam:attachrolepolicy": t => `adjunta AdministratorAccess al rol ${t}`,
    "iam:attachgrouppolicy": t => `adjunta AdministratorAccess al grupo ${t}`,
    "iam:putuserpolicy": t => `escribe una política inline con permisos de administrador en el usuario ${t}`,
    "iam:putrolepolicy": t => `escribe una política inline con permisos de administrador en el rol ${t}`,
    "iam:putgrouppolicy": t => `escribe una política inline con permisos de administrador en el grupo ${t}`,
    "iam:addusertogroup": t => `se agrega al grupo ${t}`,
  };
  const c = x => `<code>${esc(x)}</code>`;
  // Nombre legible del servicio a partir de su principal (lambda.amazonaws.com -> Lambda).
  const SVC_NAME = { "lambda.amazonaws.com": "Lambda", "ec2.amazonaws.com": "EC2", "ecs-tasks.amazonaws.com": "ECS", "glue.amazonaws.com": "Glue",
    "cloudformation.amazonaws.com": "CloudFormation", "sagemaker.amazonaws.com": "SageMaker", "codebuild.amazonaws.com": "CodeBuild",
    "states.amazonaws.com": "Step Functions", "datapipeline.amazonaws.com": "Data Pipeline", "batch.amazonaws.com": "Batch",
    "scheduler.amazonaws.com": "EventBridge Scheduler", "tasks.apprunner.amazonaws.com": "App Runner", "elasticmapreduce.amazonaws.com": "EMR",
    "braket.amazonaws.com": "Braket", "cognito-identity.amazonaws.com": "Cognito Identity", "emr-serverless.amazonaws.com": "EMR Serverless",
    "kinesisanalytics.amazonaws.com": "Managed Service for Apache Flink", "omics.amazonaws.com": "HealthOmics", "ssm.amazonaws.com": "Systems Manager" };
  const svcName = list => (list || []).map(x => SVC_NAME[x] || x.replace(/\.amazonaws\.com$/, "")).filter((v, i, a) => a.indexOf(v) === i).join(" o ");
  function scenario(who){
    return who.type === "user"
      ? `Si alguien obtiene las credenciales de ${c(who.name)} (por ejemplo, access keys filtradas en un repositorio, un log o un pipeline comprometido):`
      : `Si alguien logra usar el rol ${c(who.name)} (por ejemplo, comprometiendo el servicio o la persona que lo asume):`;
  }
  function attackHtml(f, who){
    let intro = scenario(who), steps = [], impact = "";
    const others = list => list.length ? list.map(c).join(", ") : "";
    if (f.kind === "pattern") {
      const pv = pivotOf(f), r = pv && pv.res, top = r && r.total ? r.items[0] : null;
      const nonPivot = f.perms.filter(p => p !== pv).map(p => p.perm);
      if (pv && pv.perm === "iam:passrole") {
        const svc = r.svc ? svcName(r.svc) : "el servicio";
        steps.push("Escribe código propio que use los permisos del rol: por ejemplo, para crearse un usuario administrador con access keys.");
        steps.push(`Con ${others(nonPivot)}, lo despliega y ejecuta en ${esc(svc)}. Con ${c("iam:PassRole")}, le asigna ${top ? "el rol " + c(top.name) : "un rol"}.`);
        steps.push(`${esc(svc)} ejecuta ese código con las credenciales de ${top ? c(top.name) : "ese rol"}, no con las de ${c(who.name)}.`);
        impact = !top ? `Hoy ningún rol confía en ${esc(svc)}: la ruta no llega a ningún lado, pero queda abierta si alguien crea uno.`
          : top.admin ? `Termina con acceso de administrador a toda la cuenta, aunque ninguna política de ${c(who.name)} lo diga.`
          : `Obtiene los permisos de ${c(top.name)}.`;
      } else if (pv && (f.cat === "principal-access" || f.cat === "self-escalation" || DOES[pv.perm])) {
        if (!top) {
          steps.push(`Tiene ${c(pv.perm)}, pero hoy ningún recurso del archivo queda a su alcance.`);
          impact = "La ruta existe en sus permisos, aunque hoy no alcanza a nadie.";
        } else {
          const tgt = top.self ? c(top.name) + " (sí misma)" : c(top.name);
          const does = DOES[pv.perm] ? DOES[pv.perm](tgt) : `usa ${c(pv.perm)} sobre ${tgt}`;
          steps.push(`Con ${c(pv.perm)}, ${does}.`);
          if (nonPivot.length) steps.push(`Completa la ruta con ${others(nonPivot)}.`);
          if (f.cat === "principal-access") steps.push(`Inicia sesión o usa la API como ${c(top.name)}, con todos sus permisos.`);
          impact = top.admin ? "Termina con acceso de administrador a toda la cuenta."
            : top.self ? `Se da a sí misma más permisos de los que tiene hoy.`
            : `Obtiene los permisos de ${c(top.name)}${r.total > 1 ? ` (y puede hacer lo mismo con ${r.total - 1} más)` : ""}.`;
        }
      } else {
        const first = f.perms[0].res;
        const where = first.type ? c(first.service + ":" + first.type) : "un recurso";
        steps.push(`Con ${others(f.perms.map(p => p.perm))}, modifica o ejecuta ${where} que ya existe y que corre con su propio rol.`);
        steps.push("El código o la configuración que inyecta se ejecuta con los permisos de ese rol.");
        impact = "Obtiene los permisos del rol que use ese recurso. El archivo de IAM no dice qué recursos existen ni qué rol usan: revísalos en la cuenta.";
      }
    } else if (f.kind === "lateral") {
      f.edges.forEach(e => steps.push(`Asume el rol ${c(e.to)}${e.via === "explicit" ? ", porque su trust policy lo permite explícitamente" : ` con ${c("sts:AssumeRole")}${e.from ? " (de la " + esc(e.from) + ")" : ""}`}${e.cond ? ", si cumple las condiciones de la trust policy" : ""}.`));
      impact = `Termina con acceso de administrador a toda la cuenta a través de ${c(f.hops[f.hops.length - 1])}, sin que ninguna de sus propias políticas le dé esos permisos.`;
    } else {
      intro = f.external
        ? `Cualquier identidad de la cuenta externa ${c(f.external)} con permiso ${c("sts:AssumeRole")} sobre este rol puede hacer esto:`
        : `Cualquier identidad de AWS, de cualquier cuenta, puede hacer esto:`;
      steps.push(`Llama a ${c("sts:AssumeRole")} sobre ${c(who.name)} desde su propia cuenta${f.conditions ? ", si cumple las condiciones de la trust policy" : ""}.`);
      impact = f.targetAdmin ? "Obtiene acceso de administrador a esta cuenta." : `Obtiene los permisos de ${c(who.name)}.`;
    }
    const pf = (f.src || []).find(x => x.indexOf("pf:") === 0 && x.indexOf("pf:category/") !== 0);
    const link = pf && SRC.pf ? `<a href="${esc(SRC.pf.refUrl.replace("{id}", encodeURIComponent(pf.slice(3))))}" target="_blank" rel="noopener noreferrer">Ver la ruta y sus comandos en pathfinding.cloud</a>` : "";
    return `<section class="atk" aria-label="Qué haría un atacante"><h4>Qué haría un atacante</h4><p>${intro}</p>
      <ol>${steps.map(x => `<li>${x}</li>`).join("")}</ol><p class="atk-imp"><span class="atk-imp-l">Impacto:</span> ${impact}</p>${link ? `<p class="atk-link">${link}</p>` : ""}</section>`;
  }

  function titleOf(f){
    return f.kind === "pattern" ? f.title : LATERAL_TEXT[f.id].title + (f.kind === "trust" && f.targetAdmin ? " (y es administrador)" : "");
  }
  // Detalle completo de un hallazgo: se arma recién al abrir la fila (una cuenta grande no carga miles de diagramas).
  function bodyHtml(f, who){
    const fix = f.kind === "pattern" ? f.fix : LATERAL_TEXT[f.id].fix;
    return `<div class="acc-arn">${esc(f.id)} · ${esc(who.arn)}</div>${routeHtml(f, who)}${attackHtml(f, who)}${condNote(f)}
      <div class="fix">Fix sugerido: ${esc(fix)}</div>${sourceLine(f)}`;
  }
  // A dónde llega la ruta, en una línea, para la fila cerrada.
  function targetLine(f){
    const adm = '<span class="acc-adm">acceso total</span>';
    if (f.kind === "lateral") return `→ <code>${esc(f.hops[f.hops.length - 1])}</code> ${adm}${f.hops.length > 2 ? ` <span class="acc-dim">${f.hops.length - 1} saltos</span>` : ""}`;
    if (f.kind === "trust") return (f.external ? `← cuenta <code>${esc(f.external)}</code>` : "← cualquier cuenta de AWS") + (f.targetAdmin ? " " + adm : "");
    const pv = pivotOf(f);
    if (pv) {
      const r = pv.res;
      if (!r.total) return '<span class="acc-dim">sin destino hoy</span>';
      const t = r.items[0];
      return `→ <code>${esc(t.name)}</code>${t.admin ? " " + adm : ""}${r.total > 1 ? ` <span class="acc-dim">+${r.total - 1}</span>` : ""}`;
    }
    const r = f.perms[0].res;
    return r.type ? `→ <span class="acc-dim">${esc(r.service + ":" + r.type)}</span>` : "";
  }

  // ---------- Composición: resumen + lista de identidades + detalle ----------
  const PAGE = 50;
  const SEVS = ["crit", "high", "med", "na"];
  const RANK = { admin: 0, crit: 1, high: 2, med: 3, na: 4, ok: 5 };
  let view = null; // { res, label, ids, q, on:Set, limit, sel, open:Set }
  function statusOf(i){
    if (i.admin) return "admin";
    if (!i.findings.length) return "ok";
    return i.findings.reduce((w, f) => SEVS.indexOf(f.sev) < SEVS.indexOf(w) ? f.sev : w, "na");
  }
  const badge = st => st === "admin" ? '<span class="sev admin"><i></i>Admin</span>'
    : st === "ok" ? '<span class="sev ok"><i></i>Sin rutas</span>' : `<span class="sev ${SEV_CLASS[st]}"><i></i>${SEV_LABEL[st]}</span>`;
  const typeEs = t => t === "user" ? "Usuario" : "Rol";
  const metaLine = i => typeEs(i.type) + " · " + (i.admin ? "acceso total" : i.findings.length ? i.findings.length + (i.findings.length === 1 ? " ruta" : " rutas") : "sin rutas");
  function visible(i){
    const st = statusOf(i);
    if (st === "admin") return view.on.has("admin");
    if (st === "ok") return view.on.has("ok");
    return i.findings.some(f => view.on.has(f.sev));
  }
  function listHtml(){
    const q = view.q;
    const vis = view.ids.filter(i => visible(i) && (!q || i.name.toLowerCase().indexOf(q) !== -1));
    const shown = vis.slice(0, view.limit), rest = vis.length - shown.length;
    view.vis = vis;
    return { vis, shown, rest, html: shown.map(i => { const k = view.ids.indexOf(i);
      return `<button type="button" class="idr${k === view.sel ? " sel" : ""}" data-i="${k}" aria-current="${k === view.sel ? "true" : "false"}" title="${esc(i.arn)}">` +
        `<span class="ic">${icon(i.type === "role" ? "role" : "user")}</span><span><div class="nm">${esc(i.name)}</div><div class="meta">${metaLine(i)}</div></span>${badge(statusOf(i))}</button>`; }).join("") };
  }
  function findingRow(f, j, idn){
    const open = view.open.has(j);
    return `<div class="fi${open ? " open" : ""}"><button type="button" class="fi-h" data-j="${j}" aria-expanded="${open ? "true" : "false"}">` +
      `<span class="sev ${SEV_CLASS[f.sev]}"><i></i>${SEV_LABEL[f.sev]}</span><span class="fi-t">${esc(titleOf(f))}</span><span class="acc-to">${targetLine(f)}</span>${icon("chev", "chev")}</button>` +
      (open ? `<div class="fi-b wide">${bodyHtml(f, idn)}</div>` : "") + `</div>`;
  }
  function detailHtml(){
    const idn = view.ids[view.sel];
    if (!idn) return `<div class="acc-none">Elige una identidad de la lista.</div>`;
    let h = `<div><div class="eyebrow">${typeEs(idn.type)}</div><h3>${esc(idn.name)}</h3><div class="acc-arn">${esc(idn.arn)}</div></div>`;
    if (idn.admin) h += `<div class="note warn">${icon("alert")}<div>Esta identidad ya tiene acceso total (administrador): no necesita escalar privilegios.</div></div>`;
    else if (!idn.findings.length) h += `<div class="ok-state">${icon("check")}<div><b>Sin rutas de escalación</b><span class="fg2">Sumando sus ${idn.policies.length} política${idn.policies.length === 1 ? "" : "s"} y los roles que puede asumir, no completa ningún patrón conocido.</span></div></div>`;
    else {
      h += `<div class="acc-bar"><div class="eyebrow">${idn.findings.length} ruta${idn.findings.length === 1 ? "" : "s"} de escalación</div>` +
        `<div class="acc-bulk"><button type="button" class="btn" id="acc-expand">Expandir todo</button><button type="button" class="btn" id="acc-collapse">Contraer todo</button></div></div>` +
        `<div class="fl">${idn.findings.map((f, j) => findingRow(f, j, idn)).join("")}</div>`;
    }
    if (idn.policies.length) h += `<div class="acc-pol"><div class="eyebrow dim">Políticas evaluadas</div><div class="chips">${idn.policies.map(p => `<span class="chip">${esc(p)}</span>`).join("")}</div></div>`;
    return h;
  }
  function paintList(){
    const L = listHtml();
    $("acc-list").innerHTML = L.html;
    const more = $("acc-more");
    more.hidden = L.rest <= 0;
    more.textContent = `Mostrar ${Math.min(PAGE, L.rest)} más (quedan ${L.rest} identidad${L.rest === 1 ? "" : "es"})`;
    $("acc-none").hidden = L.vis.length !== 0;
    $("acc-showing").textContent = L.vis.length ? `Mostrando ${L.shown.length} de ${L.vis.length} identidad${L.vis.length === 1 ? "" : "es"}.` : "";
  }
  function paintDetail(){ $("acc-detail").innerHTML = detailHtml(); }
  function render(res, label){
    const s = res.summary, w = res.warnings;
    const ids = res.identities.slice().sort((a, b) => RANK[statusOf(a)] - RANK[statusOf(b)] || a.name.localeCompare(b.name));
    const withF = ids.filter(i => i.findings.length).length, admins = ids.filter(i => i.admin).length, clean = ids.filter(i => statusOf(i) === "ok").length;
    const warnText = { missingPolicies: n => `${n} política(s) administrada(s) referenciada(s) no vienen en el archivo: sus permisos no se cuentan.`,
                       missingBoundary: n => `${n} identidad(es) tienen un permissions boundary cuya política no viene en el archivo: se ignora.`,
                       notAction: n => `${n} sentencia(s) con NotAction se omiten.` };
    const chips = [["admin", "Admin", admins], ...SEVS.filter(k => s.bySev[k]).map(k => [k, SEV_LABEL[k], s.bySev[k]]), ["ok", "Sin rutas", clean]].filter(c => c[2]);
    results.innerHTML =
      `<div class="card acc-sum"><div class="stat-row">` +
        `<div class="stat"><div class="n">${s.analyzed}</div><div class="l">identidades analizadas · ${s.users} usuario${s.users === 1 ? "" : "s"}, ${s.roles} rol${s.roles === 1 ? "" : "es"}</div></div>` +
        `<div class="stat"><div class="n c-critical">${withF}</div><div class="l">con rutas de escalación</div></div>` +
        `<div class="stat"><div class="n c-critical">${s.bySev.crit}</div><div class="l">críticos</div></div>` +
        `<div class="stat"><div class="n c-high">${s.bySev.high}</div><div class="l">altos</div></div>` +
        `<div class="stat"><div class="n">${admins}</div><div class="l">ya son administradores</div></div></div>` +
        `<span class="chip">${icon("lock")}<span>${esc(label)} · solo en memoria</span></span>` +
        `<button type="button" class="btn quiet" id="acc-clear">Cerrar archivo</button></div>` +
      (res.accountId ? `<div class="acc-meta">Cuenta ${esc(res.accountId)}</div>` : "") +
      `<div class="note">${icon("info")}<div>Son caminos posibles según las políticas de identidad: no se evalúan condiciones, SCP ni resource policies.${s.serviceLinked ? ` Se omiten ${s.serviceLinked} rol(es) de servicio de AWS.` : ""}</div></div>` +
      (w.length ? `<div class="acc-warnings" role="note">${w.map(x => `<div class="note warn">${icon("alert")}<div>${esc(warnText[x.kind](x.count))}</div></div>`).join("")}</div>` : "") +
      `<div class="acc-grid"><div class="idl"><div class="acc-tools"><input class="inp" type="search" id="acc-q" autocomplete="off" spellcheck="false" placeholder="Buscar identidad" aria-label="Buscar identidad">` +
        `<div class="acc-filters" role="group" aria-label="Filtrar por severidad">${chips.map(c => `<button type="button" class="chip btnish" data-f="${c[0]}" aria-pressed="true">${esc(c[1])} · ${c[2]}</button>`).join("")}</div></div>` +
        `<div class="idl-list" id="acc-list"></div><div class="acc-none" id="acc-none" hidden>Ninguna identidad coincide con la búsqueda o los filtros.</div>` +
        `<p class="acc-showing" id="acc-showing" aria-live="polite"></p><button type="button" class="btn quiet acc-more" id="acc-more" hidden></button></div>` +
        `<div class="card acc-detail" id="acc-detail" aria-live="polite"></div></div>`;
    const first = ids.findIndex(i => i.findings.length) >= 0 ? ids.findIndex(i => i.findings.length) : ids.findIndex(i => statusOf(i) !== "ok");
    view = { res, label, ids, q: "", on: new Set(chips.map(c => c[0])), limit: PAGE, sel: first >= 0 ? first : 0, open: new Set(), vis: [] };
    view.open = new Set(); // al elegir una identidad se abre su primera ruta
    if (view.ids[view.sel] && view.ids[view.sel].findings.length) view.open.add(0);
    paintList(); paintDetail();
    $("acc-q").addEventListener("input", e => { view.q = e.target.value.trim().toLowerCase(); view.limit = PAGE; paintList(); });
    results.querySelector(".acc-filters").addEventListener("click", e => {
      const b = e.target.closest("[data-f]"); if (!b) return;
      const on = b.getAttribute("aria-pressed") !== "true";
      b.setAttribute("aria-pressed", on ? "true" : "false");
      if (on) view.on.add(b.dataset.f); else view.on.delete(b.dataset.f);
      view.limit = PAGE; paintList();
    });
    $("acc-more").addEventListener("click", () => { view.limit += PAGE; paintList(); });
    $("acc-list").addEventListener("click", e => {
      const b = e.target.closest(".idr"); if (!b) return;
      view.sel = +b.dataset.i; view.open = new Set();
      if (view.ids[view.sel].findings.length) view.open.add(0);
      paintList(); paintDetail();
      if (window.matchMedia && matchMedia("(max-width:980px)").matches) $("acc-detail").scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth" });
    });
    $("acc-detail").addEventListener("click", e => {
      const h = e.target.closest(".fi-h[data-j]");
      if (h) { const j = +h.dataset.j; if (view.open.has(j)) view.open.delete(j); else view.open.add(j); paintDetail(); const nb = $("acc-detail").querySelector(`.fi-h[data-j="${j}"]`); if (nb) nb.focus(); return; }
      if (e.target.closest("#acc-expand")) { view.open = new Set(view.ids[view.sel].findings.map((f, j) => j)); paintDetail(); }
      else if (e.target.closest("#acc-collapse")) { view.open = new Set(); paintDetail(); }
    });
    $("acc-clear").addEventListener("click", reset);
    intake.hidden = true; results.hidden = false;
  }

  // ---------- Reconocimiento, carga del archivo y errores ----------
  function setAck(on){
    ack.checked = on;
    drop.classList.toggle("dis", !on);
    drop.setAttribute("aria-disabled", on ? "false" : "true");
    file.disabled = !on; exampleBtn.disabled = !on;
    dropHint.textContent = on ? "Se lee en tu navegador." : "Marca la casilla del aviso para habilitarlo.";
  }
  function showError(msg){
    errEl.innerHTML = `${icon("alert")}<b>${esc(msg)}</b><p>El archivo debe ser la salida de <code>get-account-authorization-details</code>: usa el comando recomendado de arriba.</p>`;
    errEl.hidden = false;
    results.hidden = true; results.innerHTML = ""; intake.hidden = false; status.textContent = ""; view = null;
  }
  function reset(){
    view = null;
    file.value = ""; results.innerHTML = ""; results.hidden = true; intake.hidden = false;
    errEl.hidden = true; errEl.innerHTML = ""; status.textContent = "";
    setAck(false);
    ack.focus();
  }
  function analyze(text, label){
    errEl.hidden = true;
    status.textContent = "Analizando…";
    // Un tick para que el navegador pinte el estado antes de un análisis largo.
    setTimeout(() => {
      try { const res = E.analyzeText(text); status.textContent = ""; render(res, label); }
      catch (e) { showError(e.message); }
    }, 20);
  }
  function readFile(f){
    if (!ack.checked) return;
    if (!f) return;
    if (f.size > MAX_BYTES) { showError("El archivo pesa más de 200 MB. Genéralo con el comando recomendado (--query), que deja solo las versiones vigentes."); return; }
    status.textContent = "Leyendo el archivo…";
    file.value = ""; // permite volver a elegir el mismo archivo (por ejemplo, corregido) y que se analice de nuevo
    const reader = new FileReader();
    reader.onload = () => analyze(String(reader.result), f.name);
    reader.onerror = () => showError("No se pudo leer el archivo.");
    reader.readAsText(f);
  }
  ack.addEventListener("change", () => { setAck(ack.checked); if (ack.checked) file.focus(); });
  file.addEventListener("change", () => readFile(file.files && file.files[0]));
  ["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); if (ack.checked) drop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, () => drop.classList.remove("drag")));
  drop.addEventListener("drop", e => { e.preventDefault(); if (ack.checked && e.dataTransfer) readFile(e.dataTransfer.files[0]); });
  exampleBtn.addEventListener("click", () => {
    if (!ack.checked || !window.IAMLensData.accountExample) return;
    analyze(JSON.stringify(window.IAMLensData.accountExample), "cuenta-ejemplo.json (ficticia)");
  });
  // Copiar el comando: API del portapapeles y, si no está disponible (por ejemplo en file://), selección + execCommand.
  const copyBtn = $("acc-copy"), copyT = $("acc-copy-t"), code = $("acc-cmd-code");
  if (copyBtn && code) {
    let timer = null;
    const done = (ok) => {
      copyT.textContent = ok ? "Copiado" : "Selecciónalo y copia";
      clearTimeout(timer);
      timer = setTimeout(() => { copyT.textContent = "Copiar"; }, 1500);
    };
    const fallback = () => {
      const range = document.createRange(); range.selectNodeContents(code);
      const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      if (ok) sel.removeAllRanges();
      done(ok);
    };
    copyBtn.addEventListener("click", () => {
      const text = code.textContent;
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(() => done(true), fallback);
      else fallback();
    });
  }
  setAck(false);
})();
