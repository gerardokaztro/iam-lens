// ================= MOTOR: REPORTE EN MARKDOWN =================
// Reporte para pegar en un PR (sitio), para la terminal (CLI) o para el resumen del job (GitHub Action).
// Seguridad: todo valor que viene de la entrada (nombres, ARN, acciones, valores de condición) va dentro de `código`,
// donde GitHub no interpreta Markdown, HTML, menciones (@) ni referencias (#). Así un plan malicioso no puede meter
// enlaces, imágenes (que harían pedir una URL externa) ni avisos a personas. Los únicos enlaces son los de las fuentes.
(function(){
  const E = window.IAMLens.engine;
  const SEV = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
  const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
  const LEVELS = [["perm", "Permisos"], ["write", "Write"], ["tag", "Tagging"], ["read", "Read"], ["list", "List"]];
  const CHANGE = { create: "crear", update: "modificar", delete: "borrar", replace: "reemplazar", "no-op": "sin cambios", read: "leer" };
  const CHANGE_N = { create: ["se crea", "se crean"], update: ["se modifica", "se modifican"], delete: ["se borra", "se borran"],
                     replace: ["se reemplaza", "se reemplazan"], read: ["se lee", "se leen"] };
  const plural = (n, one, many) => n + " " + (n === 1 ? one : many);
  const MAX_VALUE = 200;
  const DEFAULT_MAX_LENGTH = 60000; // un comentario de PR de GitHub admite hasta 65.536 caracteres

  // ---------- escape ----------
  function maskIds(s, opts){ return opts && opts.maskAccountIds ? s.replace(/(^|[^0-9])\d{8}(\d{4})(?![0-9])/g, "$1********$2") : s; }
  // Valor no confiable -> `código` (una línea, sin acentos graves que cierren el bloque, | escapado para tablas).
  // Caracteres de control y de dirección bidi (Trojan Source): fuera, para que un nombre no altere la terminal ni el texto.
  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  function clean(v){ return String(v === undefined || v === null ? "" : v).replace(/[\r\n\t]+/g, " ").replace(CONTROL, ""); }
  function code(v, opts){
    let s = maskIds(clean(v), opts);
    if (s.length > MAX_VALUE) s = s.slice(0, MAX_VALUE) + "…";
    s = s.replace(/`/g, "ˋ").replace(/\|/g, "\\|");
    return "`" + (s || " ") + "`";
  }
  // Texto fijo de IAM Lens: se escapa igual por si alguna vez incluye un dato.
  // Además, @ y # llevan un espacio de ancho cero detrás: GitHub no arma menciones ni referencias a issues.
  function text(s){
    return String(s).replace(/[\\`*_[\]<>|#!~]/g, c => "\\" + c).replace(/[\r\n]+/g, " ").replace(/([@#])/g, "$1\u200b");
  }
  function parts(list, opts){ return Array.from(list || []).map(p => (p.t === "val" || p.t === "key") ? code(p.v, opts) : text(p.v)).join(""); }
  function list(values, opts, max){
    const a = Array.from(values || []), n = max || 5;
    const shown = a.slice(0, n).map(v => code(v, opts)).join(", ");
    return a.length > n ? shown + " y " + (a.length - n) + " más" : shown;
  }
  const link = (label, url) => "[" + text(label) + "](" + String(url).replace(/[()\s]/g, encodeURIComponent) + ")";

  // ---------- fuentes ----------
  function sources(){ return ((window.IAMLensData && window.IAMLensData.privesc) || { meta: { sources: [] } }).meta.sources; }
  function srcLinks(src){
    const S = {}; sources().forEach(s => { S[s.key] = s; });
    return Array.from(src || []).map(r => {
      const ref = typeof r === "string" ? { key: r.slice(0, r.indexOf(":")), id: r.slice(r.indexOf(":") + 1) } : r;
      const s = S[ref.key];
      if (!s) return text(ref.key + " " + ref.id);
      const cat = ref.id.indexOf("category/") === 0;
      const url = ref.key === "pf" && !cat ? s.refUrl.replace("{id}", encodeURIComponent(ref.id)) : (ref.key === "pf" ? s.url : s.refUrl);
      return link(cat ? s.name + " (categoría " + ref.id.slice(9) + ")" : s.name + " " + ref.id, url);
    }).join(" · ");
  }
  function sevBy(f){
    if (f.sevBy === "own") return "criterio de IAM Lens";
    if (f.sevBy) { const s = sources().find(x => x.key === String(f.sevBy).split(":")[0]); return s ? s.name : f.sevBy; }
    return f.sev === "na" ? "ninguna fuente la define" : null;
  }

  function footer(opts){
    const al = window.IAMLensData && window.IAMLensData.accessLevels, ck = window.IAMLensData && window.IAMLensData.conditionKeys;
    const src = sources().map(s => s.name + " " + String(s.commit).slice(0, 7) + " (" + s.date + ")");
    if (al) src.unshift("Policy Sentry " + String(al.meta.commit).slice(0, 7) + " (" + al.meta.commitDate + ")");
    if (ck) src.push("claves de condición de AWS (verificadas el " + ck.meta.globals.verified + ")");
    return "\n---\n" + "Generado por " + link("IAM Lens", "https://iam-lens.amplify.app/") + (opts.version ? " " + text(opts.version) : "") +
      " sin conexión: el análisis no hizo ninguna llamada de red. Datos: " + text(src.join(", ")) + "." +
      (opts.maskAccountIds ? " Los IDs de cuenta se muestran ocultos." : "") +
      "\n\nIAM Lens muestra caminos posibles, no confirmados: no ve SCP, resource policies ni el contexto de cada solicitud. " +
      "Para una verificación formal, usa las " + link("verificaciones de políticas personalizadas de IAM Access Analyzer", "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html") + ".\n";
  }

  function sevTable(counts){
    return "| Crítico | Alto | Medio | Sin severidad |\n|---:|---:|---:|---:|\n| " +
      ["crit", "high", "med", "na"].map(k => counts[k] || 0).join(" | ") + " |\n";
  }
  const countSev = fs => Array.from(fs || []).reduce((o, f) => { o[f.sev] = (o[f.sev] || 0) + 1; return o; }, {});
  const bySev = (a, b) => (SEV_ORDER[a.sev] - SEV_ORDER[b.sev]);

  // ---------- hallazgos de política ----------
  // El título de "servicio:* sobre Resource *" incluye la acción tal como viene de la política: va como código.
  function titleOf(f, opts){
    return f.id === "service-star" ? code(String(f.title).split(" sobre ")[0], opts) + " sobre Resource \"\\*\"" : text(f.title);
  }
  function finding(f, opts){
    const L = ["- **" + SEV[f.sev] + "** · " + titleOf(f, opts)];
    if (f.conditional) {
      L.push("  - Condicionado, no evaluado: depende de que se cumpla " +
        (Array.from(f.conditions || []).map(c => parts(c.parts, opts)).join(" y ") || "una condición") + ".");
    }
    if (f.scope && f.scope.length) L.push("  - Limitado a: " + list(f.scope, opts, 3) + ".");
    if (f.scopeNote) L.push("  - " + text(f.scopeNote));
    if (f.denyNote) L.push("  - " + text(f.denyNote));
    if (f.stmtIdx && f.stmtIdx.length) L.push("  - Statement: " + Array.from(f.stmtIdx).join(", ") + ".");
    if (!opts.compact) L.push("  - Qué hacer: " + text(f.fix));
    const s = srcLinks(f.src), by = sevBy(f);
    if (s || f.doc) L.push("  - Fuente: " + [s, f.doc ? link(f.doc.label, f.doc.url) : ""].filter(Boolean).join(" · ") + (by ? " · Severidad: " + text(by) : ""));
    return L.join("\n");
  }
  function findings(fs, opts, max){
    const a = Array.from(fs || []).sort(bySev), n = max || (opts.compact ? 10 : 50);
    return a.slice(0, n).map(f => finding(f, opts)).join("\n") + (a.length > n ? "\n- … y " + (a.length - n) + " más." : "") + "\n";
  }

  function conditionsSection(cx, opts){
    const withCond = Array.from(cx || []).filter(s => s.hasCondition);
    if (!withCond.length) return "";
    let out = "\n## Condiciones\n\n";
    withCond.forEach(s => {
      out += "**Statement " + s.index + (s.sid ? " (" + code(s.sid, opts) + ")" : "") + "**: " + parts(s.sentence, opts) + "\n\n";
      s.clauses.forEach(c => { out += "- " + parts(c.parts, opts) + " — " + code(c.raw, opts) + "\n"; });
      s.warnings.forEach(w => { out += "- Aviso: " + parts(w.parts, opts) + " " + link("Fuente: AWS", w.doc) + "\n"; });
      out += "\n";
    });
    return out;
  }

  function blastSection(b, opts){
    if (!b) return "";
    const svcs = Object.keys(b.byService);
    if (!svcs.length) return "\n## Blast radius\n\nNo concede acciones.\n";
    const rows = svcs.map(s => ({ s, lv: LEVELS.map(([k]) => b.byService[s][k].size) }))
      .sort((x, y) => (y.lv[0] - x.lv[0]) || (y.lv[1] - x.lv[1]) || x.s.localeCompare(y.s));
    const n = opts.compact ? 10 : 25;
    let out = "\n## Blast radius\n\n" + b.serviceCount + " servicios." +
      (b.notAction ? " Incluye un Allow con NotAction." : "") + (b.denied ? " " + b.denied + " acciones quitadas por un Deny sin condición." : "") +
      (b.conditional ? " " + b.conditional + " acciones solo con condiciones." : "") + "\n\n";
    out += "| Servicio | " + LEVELS.map(l => l[1]).join(" | ") + " |\n|---|" + LEVELS.map(() => "---:").join("|") + "|\n";
    rows.slice(0, n).forEach(r => { out += "| " + code(r.s, opts) + " | " + r.lv.join(" | ") + " |\n"; });
    if (rows.length > n) out += "\n… y " + (rows.length - n) + " servicios más.\n";
    if (b.unclassified.size) out += "\nSin clasificar (no están en la base de Policy Sentry): " + list(Array.from(b.unclassified), opts, 10) + ".\n";
    return out;
  }

  function policyReport(r, opts){
    let out = "## Riesgos\n\n" + sevTable(countSev(r.risks)) + "\n";
    out += r.risks.length ? findings(r.risks, opts) : "No se detectaron wildcards críticos ni patrones conocidos de escalación.\n";
    out += conditionsSection(r.conditions, opts);
    out += blastSection(r.blast, opts);
    return "# IAM Lens · Política\n\n" + out;
  }

  // ---------- diff ----------
  function diffStatus(d){
    if (d.unchanged) return "Sin cambios de seguridad.";
    if (d.created) return "Se crea: todo el acceso es nuevo.";
    if (d.deleted) return "Se borra: todo el acceso se pierde.";
    return d.widens && d.narrows ? "Amplía y reduce el acceso." : d.widens ? "Amplía el acceso." : "Reduce el acceso.";
  }
  function serviceTable(rows, opts){
    const n = opts.compact ? 10 : 30;
    let out = "| Servicio | Acciones | " + LEVELS.map(l => l[1]).join(" | ") + " |\n|---|---:|" + LEVELS.map(() => "---:").join("|") + "|\n";
    Array.from(rows).slice(0, n).forEach(s => {
      out += "| " + code(s.service, opts) + (s.allOfService ? " (completo)" : "") + " | " + s.total + " | " + LEVELS.map(([k]) => s.levels[k]).join(" | ") + " |\n";
    });
    if (rows.length > n) out += "\n… y " + (rows.length - n) + " servicios más.\n";
    return out;
  }
  function diffBody(d, opts, h){
    const H = "#".repeat(h);
    let out = "";
    if (d.opened.length) out += "\n" + H + " Rutas de escalación que se abren\n\n" + findings(d.opened, opts);
    if (d.nowUnconditional.length) out += "\n" + H + " Ya existían y ahora no dependen de una condición\n\n" + findings(d.nowUnconditional, opts);
    const other = Array.from(d.newFindings).filter(f => f.kind !== "pattern");
    if (other.length) out += "\n" + H + " Hallazgos nuevos\n\n" + findings(other, opts);
    if (d.closed.length || d.resolved.length) {
      const res = Array.from(d.resolved);
      out += "\n" + H + " Se cierran o se resuelven\n\n" + res.slice(0, 15).map(f => "- " + SEV[f.sev] + " · " + titleOf(f, opts)).join("\n") +
        (res.length > 15 ? "\n- … y " + (res.length - 15) + " más." : "") + "\n";
    }
    if (d.actions.gained.length) out += "\n" + H + " Acciones ganadas: " + d.actions.gained.length + (d.actions.allGained ? " (Action \"*\")" : "") + "\n\n" + serviceTable(d.actions.gainedByService, opts);
    if (d.actions.lost.length) out += "\n" + H + " Acciones perdidas: " + d.actions.lost.length + "\n\n" + serviceTable(d.actions.lostByService, opts);
    const grp = (title, gs, verb) => gs.length ? "\n" + H + " " + title + "\n\n" + Array.from(gs).slice(0, opts.compact ? 5 : 20).map(g =>
      "- " + list(g.actions, opts, 4) + ": " + verb + " " + list(g.changed, opts, 3) + " (antes: " + list(g.before, opts, 3) + ")" + (g.possible ? ", posible" : "")).join("\n") + "\n" : "";
    out += grp("Recursos ampliados", d.resources.widened, "ahora también");
    out += grp("Recursos reducidos", d.resources.narrowed, "ya no");
    const cl = (title, xs) => xs.length ? "\n" + H + " " + title + ": " + plural(xs.length, "acción", "acciones") + "\n\n" + list(Array.from(xs, x => x.action), opts, opts.compact ? 5 : 15) + "\n" : "";
    out += cl("Condiciones quitadas (ahora aplican siempre)", d.conditions.removed);
    out += cl("Condiciones agregadas", d.conditions.added);
    out += cl("Condiciones cambiadas", d.conditions.changed);
    const dn = (title, xs) => xs.length ? "\n" + H + " " + title + "\n\n" + Array.from(xs).map(x => "- " + list(x.actions, opts, 4) + " sobre " + list(x.resources, opts, 2) +
      (x.hasCondition ? " (con condición)" : "")).join("\n") + "\n" : "";
    out += dn("Deny agregados", d.denies.added);
    out += dn("Deny quitados", d.denies.removed);
    return out;
  }
  function diffReport(d, opts){
    const c = d.counts;
    return "# IAM Lens · Diff de seguridad\n\n**" + text(diffStatus(d)) + "**\n\n" +
      "| Rutas que se abren | Se cierran | Acciones ganadas | Perdidas | Recursos ampliados | Condiciones quitadas | Deny quitados |\n" +
      "|---:|---:|---:|---:|---:|---:|---:|\n| " + [c.opened, c.closed, c.gained, c.lost, c.widened, c.conditionsRemoved, c.denyRemoved].join(" | ") + " |\n" +
      diffBody(d, opts, 2);
  }

  // ---------- hallazgos de identidades (modo cuenta y plan) ----------
  function idFinding(f, opts){
    let t;
    if (f.kind === "pattern") t = text(f.title) + ": " + Array.from(f.perms || []).map(p => code(p.perm, opts) + " (" + code(p.from, opts) + ")").join(" + ");
    else if (f.kind === "lateral") t = (f.id === "AssumeRole:Direct" ? "Puede asumir un rol administrador: " : "Puede llegar a un rol administrador asumiendo roles: ") +
      Array.from(f.hops || []).map(h => code(h, opts)).join(" → ");
    else if (f.id === "AssumeRole:WildcardTrust") t = "El rol confía en cualquiera (Principal \"*\")" + (f.targetAdmin ? " y es administrador" : "");
    else if (f.id === "AssumeRole:CrossAccountRoot") t = "El rol confía en la raíz de otra cuenta, " + code(f.external, opts) + (f.targetAdmin ? ", y es administrador" : "");
    else t = text(f.title || f.id);
    return "- **" + SEV[f.sev] + "** · " + t + (f.conditions ? " · tiene condiciones: verifica que se cumplan" : "") +
      (srcLinks(f.src) ? " · Fuente: " + srcLinks(f.src) : "");
  }

  function accountReport(r, opts){
    const s = r.summary;
    let out = "# IAM Lens · Modo cuenta\n\n" + plural(s.analyzed, "identidad analizada", "identidades analizadas") + " (" + plural(s.users, "usuario", "usuarios") + ", " +
      plural(s.roles, "rol", "roles") + "), " + s.withFindings + " con alguna ruta, " + s.admins + " ya " + (s.admins === 1 ? "administradora" : "administradoras") + ".\n\n" + sevTable(s.bySev);
    const ids = r.identities.filter(i => i.findings.length), n = opts.compact ? 15 : 60;
    ids.slice(0, n).forEach(i => {
      // Los de confianza y de asumir roles se muestran siempre; los patrones, hasta un máximo.
      const max = opts.compact ? 3 : 10, other = i.findings.filter(f => f.kind !== "pattern"), pats = i.findings.filter(f => f.kind === "pattern");
      const shown = other.concat(pats.slice(0, max)).sort(bySev);
      out += "\n### " + code(i.name, opts) + " (" + (i.type === "user" ? "usuario" : "rol") + ")\n\n" + shown.map(f => idFinding(f, opts)).join("\n") +
        (pats.length > max ? "\n- … y " + (pats.length - max) + " rutas más." : "") + "\n";
    });
    if (ids.length > n) out += "\n… y " + (ids.length - n) + " identidades más con rutas.\n";
    return out;
  }

  // ---------- plan ----------
  function planReport(r, opts){
    const s = r.summary;
    const ch = Object.keys(s.byChange).filter(k => k !== "no-op").map(k => s.byChange[k] + " " + (CHANGE_N[k] ? CHANGE_N[k][s.byChange[k] === 1 ? 0 : 1] : k)).join(", ");
    const opened = [].concat.apply([], r.identities.map(i => i.opened.map(f => ({ i, f }))));
    let out = "# IAM Lens · terraform plan\n\n**" + (s.widens ? "Amplía el acceso." : opened.length ? "Abre rutas de escalación." : "No amplía el acceso de IAM.") + "** " +
      plural(s.resources, "recurso de IAM o con políticas", "recursos de IAM o con políticas") + " (" + (ch || "sin cambios") + "). " +
      plural(s.openedRoutes, "ruta de escalación nueva", "rutas de escalación nuevas") + ", " + plural(s.closedRoutes, "cerrada", "cerradas") +
      (s.unknownDocs ? ", " + plural(s.unknownDocs, "documento que se conoce al aplicar", "documentos que se conocen al aplicar") : "") +
      (s.notEvaluated ? ", " + plural(s.notEvaluated, "resource policy sin evaluar", "resource policies sin evaluar") : "") + ".\n\n";
    out += "Rutas nuevas por severidad:\n\n" + sevTable(s.openedBySev);

    if (opened.length) {
      out += "\n## Rutas de escalación que se abren\n\n";
      opened.sort((a, b) => bySev(a.f, b.f)).slice(0, opts.compact ? 15 : 60).forEach(x => {
        out += idFinding(x.f, opts).replace(/^- /, "- " + code(x.i.name, opts) + " · ") + "\n";
      });
    }
    const unc = [].concat.apply([], r.identities.map(i => (i.nowUnconditional || []).map(f => ({ i, f }))));
    if (unc.length) out += "\n## Ya existían y ahora no dependen de una condición\n\n" + unc.map(x => idFinding(x.f, opts).replace(/^- /, "- " + code(x.i.name, opts) + " · ")).join("\n") + "\n";
    const closed = [].concat.apply([], r.identities.map(i => i.closed.map(f => ({ i, f }))));
    if (closed.length) out += "\n## Rutas que se cierran: " + closed.length + "\n\n" + closed.slice(0, 10).map(x => "- " + code(x.i.name, opts) + " · " + text(x.f.title || x.f.id)).join("\n") +
      (closed.length > 10 ? "\n- … y " + (closed.length - 10) + " más." : "") + "\n";

    const changed = r.resources.filter(x => x.change !== "no-op" && x.docs.length);
    if (changed.length) {
      out += "\n## Cambios por recurso\n";
      changed.forEach(x => {
        out += "\n### " + code(x.address, opts) + " · " + text(CHANGE[x.change] || x.change) + "\n\n";
        x.docs.forEach(d => {
          if (x.docs.length > 1 || d.kind === "trust") {
            const label = d.kind === "trust" ? "Trust policy" : d.field.indexOf("inline_policy ") === 0
              ? "Inline policy " + code(d.field.slice("inline_policy ".length), opts) : text(d.field);
            out += "**" + label + "**\n\n";
          }
          if (d.status !== "evaluated") { out += text(d.reason) + "\n\n"; return; }
          if (d.trust) {
            if (d.trust.added.length) out += "Ahora también confía en: " + list(d.trust.added, opts, 5) + ".\n\n";
            if (d.trust.removed.length) out += "Deja de confiar en: " + list(d.trust.removed, opts, 5) + ".\n\n";
            if (!d.trust.added.length && !d.trust.removed.length) out += "Confía en: " + list(d.trust.principals, opts, 5) + ".\n\n";
            d.trust.warnings.forEach(w => { out += "- Aviso: " + text(w.text) + " " + link("Fuente: AWS", w.doc) + "\n"; });
            if (d.trust.warnings.length) out += "\n";
            return;
          }
          if (d.diff) out += "**" + text(diffStatus(d.diff)) + "**\n" + (opts.compact ? "" : diffBody(d.diff, Object.assign({}, opts, { compact: true }), 4)) + "\n";
        });
      });
    }
    const notEv = r.resources.filter(x => x.status === "unknown" || x.status === "not-evaluated");
    if (notEv.length) out += "\n## No evaluado\n\n" + notEv.map(x => "- " + code(x.address, opts) + ": " +
      text(x.status === "unknown" ? "se conoce recién al aplicar." : x.reason)).join("\n") + "\n";
    if (r.warnings.length) out += "\n## Avisos\n\n" + r.warnings.map(w => "- " + text(w.text) + (w.items ? " " + list(w.items, opts, 5) : "")).join("\n") + "\n";
    out += "\nVista parcial: las identidades se arman solo con lo que está en el plan. Las políticas y adjuntos que no maneja este Terraform no se ven.\n";
    return out;
  }

  // ---------- entrada ----------
  // result: { kind: "policy" | "diff" | "plan" | "account", data } (data = salida del motor correspondiente).
  function toMarkdown(result, options){
    const opts = Object.assign({ maxLength: DEFAULT_MAX_LENGTH }, options || {});
    const build = o => "<!-- iam-lens-report -->\n" + (result.kind === "policy" ? policyReport(result.data, o) : result.kind === "diff" ? diffReport(result.data, o)
      : result.kind === "plan" ? planReport(result.data, o) : result.kind === "account" ? accountReport(result.data, o) : "") + footer(o);
    let md = build(opts);
    if (md.length > opts.maxLength && !opts.compact) md = build(Object.assign({}, opts, { compact: true }));
    if (md.length > opts.maxLength) {
      const note = "\n\n**Reporte recortado** a " + opts.maxLength + " caracteres. Para verlo completo, usa la salida JSON de la CLI.\n";
      md = md.slice(0, opts.maxLength - note.length - footer(opts).length).replace(/\n[^\n]*$/, "") + note + footer(opts);
    }
    return md;
  }

  // Título en texto plano (para la terminal): sin Markdown y sin caracteres de control.
  function plainTitle(f, opts){
    let t;
    if (f.kind === "lateral") t = "Puede llegar a un rol administrador: " + Array.from(f.hops || []).join(" -> ");
    else if (f.id === "AssumeRole:WildcardTrust") t = "El rol confía en cualquiera (Principal \"*\")";
    else if (f.id === "AssumeRole:CrossAccountRoot") t = "El rol confía en la raíz de otra cuenta, " + f.external;
    else t = f.title || f.id;
    return maskIds(clean(t), opts);
  }

  E.report = { toMarkdown, code, text, plainTitle, clean, SEV };
})();
