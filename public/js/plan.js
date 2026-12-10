// ================= MODO PLAN =================
// Revisa un `terraform show -json`: qué cambia en IAM recurso por recurso, qué rutas de escalación se abren o se
// cierran por identidad y qué no se pudo evaluar. El análisis es del motor (js/engine/terraform.js), el mismo de la
// CLI y la GitHub Action. Todo queda en memoria de la página: nada se envía ni se guarda.
(function(){
  const L = window.IAMLens;
  const { esc, icon, createEditor } = L;
  const $ = id => document.getElementById(id);
  if (!$("ed-plan")) return;
  const E = L.engine, A = L.analyzer;
  const CHANGE = { create: "Se crea", update: "Se modifica", delete: "Se borra", replace: "Se reemplaza", "no-op": "Sin cambios", read: "Se lee" };
  const STATUS = { evaluated: "Evaluado", unknown: "Se conoce al aplicar", invalid: "Documento inválido", "not-evaluated": "No evaluado (resource policy)" };
  const KIND = { managed: "Política administrada", inline: "Política inline", role: "Rol", attachment: "Adjunto de política", identity: "Identidad", "resource-policy": "Resource policy" };
  const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
  const P = { parsed: { empty: true }, result: null, open: new Set() };
  const body = $("plan-body"), live = $("plan-live");

  // Texto -> { empty } | { ok, policy: plan } | { ok: false, error }. Los errores de sintaxis los ubica parsePolicy.
  function parsePlan(text){
    const src = String(text || "");
    if (!src.trim()) return { empty: true };
    let json;
    try { json = JSON.parse(src); } catch (e) { return L.parsePolicy(src); }
    const kind = E.detect(json);
    if (kind === "plan") return { ok: true, policy: json, statements: [], actions: 0 };
    return { ok: false, detected: kind, error: { msg: kind ? "Esto es " + (kind === "policy" ? "una " : "un ") + E.detectLabel(kind) + ", no un plan de Terraform." : "No parece un plan de Terraform.",
      hint: kind === "policy" ? "Para una política, usa el modo Política (o el Diff para comparar dos versiones)." : kind === "account" ? "Para un export de cuenta, usa el modo Cuenta." :
        "Genera el plan con: terraform show -json tfplan > plan.json (falta format_version o resource_changes).", raw: "", line: null, col: null } };
  }
  const describe = p => {
    const rc = (p.policy.resource_changes || []).length;
    return rc + " recurso" + (rc === 1 ? "" : "s") + " en el plan" + (p.policy.terraform_version ? " · Terraform " + p.policy.terraform_version : "");
  };

  const ed = createEditor({
    mount: $("ed-plan"), file: "plan.json", ariaLabel: "Plan de Terraform en JSON (terraform show -json)", placeholderTitle: "Pega el plan de Terraform en JSON",
    sampleLabel: "Ejemplo", maxFile: 25 * 1024 * 1024, parse: parsePlan, describe,
    onSample: () => ed.setValue(JSON.stringify(window.IAMLensData.planExample, null, 2)),
    onParsed: p => { P.parsed = p; P.open = new Set(); compute(); render(); }
  });

  function compute(){
    P.result = null; P.err = null;
    if (!P.parsed.ok) return;
    try { P.result = E.terraform.analyze(P.parsed.policy); } catch (e) { P.err = e.message; }
  }

  // ---------- piezas ----------
  const plural = (n, one, many) => n + " " + (n === 1 ? one : many);
  const titleOf = f => f.kind === "pattern" ? f.title : E.report.plainTitle(f);
  function idDetail(f){
    let out = "";
    if (f.kind === "pattern") out += `<dl class="kv"><dt>Permisos</dt><dd>${(f.perms || []).map(p => `<span class="code">${esc(p.perm)}</span><span class="muted">de ${esc(p.from)}</span>`).join("")}</dd></dl>`;
    if (f.kind === "lateral") out += `<div class="route-txt">${(f.hops || []).map(h => `<span class="code">${esc(h)}</span>`).join(" → ")}</div>`;
    if (f.kind === "trust") out += `<p>${f.external ? `Confía en la raíz de la cuenta <span class="code">${esc(f.external)}</span>.` : "Confía en cualquier principal de AWS."}${f.targetAdmin ? " El rol tiene acceso de administrador." : ""}</p>`;
    if (f.conditions) out += `<div class="note warn">${icon("alert")}<div>Hay condiciones en el camino que IAM Lens no evalúa: verifica que se cumplan.</div></div>`;
    const links = A.sourceLinks({ src: (f.src || []).map(r => typeof r === "string" ? { key: r.slice(0, r.indexOf(":")), id: r.slice(r.indexOf(":") + 1) } : r) });
    if (links.length) out += `<dl class="kv"><dt>Fuente</dt><dd>${links.join(" · ")}</dd></dl>`;
    if (f.fix) out += `<div class="note">${icon("info")}<div><b>Fix sugerido:</b> ${esc(f.fix)}</div></div>`;
    return out;
  }
  function idRows(title, items, prefix){
    if (!items.length) return "";
    items.sort((a, b) => SEV_ORDER[a.f.sev] - SEV_ORDER[b.f.sev]);
    return `<div class="grp-t">${esc(title)}</div><div class="fl">` + items.map((x, i) => {
      const key = prefix + "|" + x.i.key + "|" + x.f.id + "|" + i, open = P.open.has(key);
      return `<div class="fi${open ? " open" : ""}"><button type="button" class="fi-h" data-key="${esc(key)}" aria-expanded="${open}">${A.sevPill(x.f.sev)}` +
        `<span class="fi-t">${esc(titleOf(x.f))}<small>${esc(x.i.type === "role" ? "Rol" : x.i.type === "user" ? "Usuario" : "Grupo")} <span class="code">${esc(x.i.name)}</span>${x.i.address ? " · " + esc(x.i.address) : ""}${x.f.conditions ? ' · <span class="cond-tag">con condiciones</span>' : ""}</small></span>` +
        `<span class="src-chip"></span>${icon("chev", "chev")}</button>${open ? `<div class="fi-b wide">${idDetail(x.f)}</div>` : ""}</div>`;
    }).join("") + `</div>`;
  }
  function docHtml(r, d){
    const label = d.kind === "trust" ? "Trust policy" : d.field.indexOf("inline_policy ") === 0 ? "Inline policy " + `<span class="code">${esc(d.field.slice(14))}</span>` : esc(d.field);
    let out = r.docs.length > 1 || d.kind === "trust" ? `<div class="grp-t">${label}</div>` : "";
    if (d.status !== "evaluated") return out + `<div class="note warn">${icon("alert")}<div>${esc(d.reason)}</div></div>`;
    if (d.trust) {
      const t = d.trust, chips = xs => xs.map(x => `<span class="code">${esc(x)}</span>`).join("");
      out += (t.added.length ? `<dl class="kv"><dt>Ahora confía en</dt><dd>${chips(t.added)}</dd></dl>` : "") +
        (t.removed.length ? `<dl class="kv"><dt>Deja de confiar en</dt><dd>${chips(t.removed)}</dd></dl>` : "") +
        (!t.added.length && !t.removed.length ? `<dl class="kv"><dt>Confía en</dt><dd>${chips(t.principals)}</dd></dl>` : "") +
        t.warnings.map(w => `<div class="note warn">${icon("alert")}<div>${esc(w.text)} <a href="${esc(w.doc)}" target="_blank" rel="noopener noreferrer">Fuente: AWS ${icon("link")}</a></div></div>`).join("");
      return out;
    }
    if (d.diff) out += `<p class="dstatus"><b>${esc(L.diff.status(d.diff))}</b></p>` + L.diff.renderHtml(d.diff, { open: findOpen(r.address) }, { compact: true });
    return out;
  }
  // Clave abierta de un hallazgo dentro del diff de un recurso (el diff usa claves con prefijo propio).
  function findOpen(address){ for (const k of P.open) if (k.indexOf("d|" + address + "|") === 0) return k.slice(("d|" + address + "|").length); return null; }
  function resourceRows(list){
    return `<div class="fl">` + list.map(r => {
      const key = "r|" + r.address, open = P.open.has(key);
      const st = r.status !== "evaluated" ? ` · <span class="cond-tag">${esc(STATUS[r.status] || r.status)}</span>` : "";
      const wid = r.docs.some(d => (d.diff && d.diff.widens) || (d.trust && d.trust.added.length));
      let detail = "";
      if (open) {
        if (r.kind === "attachment") {
          const a = r.attachment;
          detail = `<p>${a.policyArnUnknown ? "Adjunta una política cuyo ARN se conoce al aplicar" : "Adjunta " + a.policyArns.map(x => `<span class="code">${esc(x)}</span>`).join(", ")}` +
            (a.ownerName ? ` a ${esc(a.owner === "role" ? "el rol" : a.owner === "user" ? "el usuario" : "el grupo")} <span class="code">${esc(a.ownerName)}</span>` : "") + `.` +
            (a.awsManaged.length ? " Es una política administrada por AWS: su contenido no está en el plan." : "") + ` Su efecto se ve en las rutas por identidad.</p>`;
        } else if (r.kind === "resource-policy") detail = `<div class="note">${icon("info")}<div>${esc(r.reason)}</div></div>`;
        else detail = r.docs.map(d => docHtml(r, d)).join("");
      }
      return `<div class="fi${open ? " open" : ""}"><button type="button" class="fi-h" data-key="${esc(key)}" aria-expanded="${open}">` +
        `<span class="chg ${esc(r.change)}">${esc(CHANGE[r.change] || r.change)}</span>` +
        `<span class="fi-t"><span class="code">${esc(r.address)}</span><small>${esc(KIND[r.kind] || r.type)}${st}${wid ? ' · <span class="cond-tag hot">amplía el acceso</span>' : ""}</small></span>` +
        `<span class="src-chip"></span>${icon("chev", "chev")}</button>${open ? `<div class="fi-b wide" data-res="${esc(r.address)}">${detail}</div>` : ""}</div>`;
    }).join("") + `</div>`;
  }

  function render(){
    const p = P.parsed;
    if (p.empty) {
      body.innerHTML = `<div class="res-empty"><h3>Qué muestra</h3><ul>` +
        ["Las rutas de escalación que el plan abre o cierra, identidad por identidad (sumando las políticas del plan).",
         "El diff de seguridad de cada política: acciones por nivel de acceso, recursos ampliados, condiciones y Deny.",
         "Lo que no se puede evaluar: valores que se conocen al aplicar y resource policies."].map((t, i) => `<li><span>${String(i + 1).padStart(2, "0")}</span>${esc(t)}</li>`).join("") +
        `</ul><button type="button" class="btn" data-act="sample">Cargar plan de ejemplo</button></div>`;
      live.textContent = ""; return;
    }
    if (!p.ok) {
      const go = p.detected === "policy" ? `<button type="button" class="btn" data-go="policy">Ir al modo Política</button>` : p.detected === "account" ? `<button type="button" class="btn" data-go="account">Ir al modo Cuenta</button>` : "";
      body.innerHTML = `<div class="err-box" role="alert">${icon("alert")}<b>${esc(p.error.msg)}</b><p>${esc(p.error.hint || "")}</p>${p.error.raw ? `<code>${esc(p.error.raw)}</code>` : ""}${go}</div>`;
      live.textContent = p.error.msg; return;
    }
    if (P.err) { body.innerHTML = `<div class="err-box" role="alert">${icon("alert")}<b>${esc(P.err)}</b></div>`; live.textContent = P.err; return; }
    const r = P.result, s = r.summary;
    const opened = [], unc = [], closed = [];
    r.identities.forEach(i => { i.opened.forEach(f => opened.push({ i, f })); (i.nowUnconditional || []).forEach(f => unc.push({ i, f })); i.closed.forEach(f => closed.push({ i, f })); });
    const changed = r.resources.filter(x => x.change !== "no-op" && x.kind !== "identity");
    const ch = Object.keys(s.byChange).filter(k => k !== "no-op").map(k => s.byChange[k] + " " + (CHANGE[k] || k).toLowerCase()).join(", ");
    const statusTxt = s.widens ? "Amplía el acceso." : opened.length ? "Abre rutas de escalación." : "No amplía el acceso de IAM.";
    const pill = (cls, n, one, many, show) => show || n ? `<div class="dpill ${cls}"><b>${n}</b><span>${n === 1 ? one : many}</span></div>` : "";
    let html = `<p class="dstatus"><b>${esc(statusTxt)}</b> ${esc(plural(s.resources, "recurso de IAM o con políticas", "recursos de IAM o con políticas"))}${ch ? " (" + esc(ch) + ")" : ""}.</p>` +
      `<div class="dsum">` + pill("risk", s.openedRoutes, "ruta de escalación nueva", "rutas de escalación nuevas", true) +
      pill("risk", s.nowUnconditional, "ruta sin condición ahora", "rutas sin condición ahora") + pill("", s.closedRoutes, "ruta que se cierra", "rutas que se cierran") +
      pill("", s.unknownDocs, "documento se conoce al aplicar", "documentos se conocen al aplicar") + pill("", s.notEvaluated, "resource policy sin evaluar", "resource policies sin evaluar") + `</div>` +
      L.exporter.barHtml("plan");
    html += idRows("Rutas de escalación que se abren", opened, "o");
    html += idRows("Ya existían y ahora no dependen de una condición", unc, "u");
    if (closed.length) html += `<div class="grp-t">Rutas que se cierran</div><div class="chips">` + closed.slice(0, 30).map(x => `<span class="chip"><span class="code">${esc(x.i.name)}</span> ${esc(titleOf(x.f))}</span>`).join("") +
      (closed.length > 30 ? `<span class="chip">y ${closed.length - 30} más</span>` : "") + `</div>`;
    if (!opened.length && !unc.length) html += `<div class="ok-state">${icon("check")}<div><b>Sin rutas de escalación nuevas</b><span class="fg2">Con lo que hay en este plan, ninguna identidad gana una ruta conocida de escalación de privilegios.</span></div></div>`;
    if (changed.length) html += `<div class="grp-t">Cambios por recurso</div>` + resourceRows(changed);
    r.warnings.forEach(w => { html += `<div class="note warn">${icon("alert")}<div>${esc(w.text)}${w.items ? " " + w.items.slice(0, 5).map(x => `<span class="code">${esc(x)}</span>`).join(" ") + (w.items.length > 5 ? " y " + (w.items.length - 5) + " más" : "") : ""}</div></div>`; });
    html += `<div class="note">${icon("info")}<div>Vista parcial: las identidades se arman solo con lo que está en el plan. Las políticas y adjuntos que no maneja este Terraform no se ven. ` +
      `¿Lo quieres en cada PR? <a href="ci.html">Usar en tu CI</a>.</div></div>`;
    body.innerHTML = `<div class="stack">${html}</div>`;
    live.textContent = statusTxt + " " + plural(s.openedRoutes, "ruta nueva", "rutas nuevas") + ", " + plural(s.closedRoutes, "cerrada", "cerradas") + ".";
  }

  body.addEventListener("click", e => {
    const t = e.target;
    if (t.closest('[data-act="sample"]')) { ed.setValue(JSON.stringify(window.IAMLensData.planExample, null, 2)); return; }
    const go = t.closest("[data-go]"); if (go) { if (L.goMode) L.goMode(go.dataset.go); return; }
    const fi = t.closest(".fi-h[data-key]");
    if (!fi) return;
    const res = fi.closest("[data-res]");
    // Un hallazgo dentro del diff de un recurso: su clave lleva la dirección del recurso.
    const key = res ? "d|" + res.dataset.res + "|" + fi.dataset.key : fi.dataset.key;
    if (res) Array.from(P.open).filter(k => k.indexOf("d|" + res.dataset.res + "|") === 0 && k !== key).forEach(k => P.open.delete(k));
    if (P.open.has(key)) P.open.delete(key); else P.open.add(key);
    render();
  });
  L.exporter.bind(body, () => P.result ? { kind: "plan", data: P.result } : null);

  // Botón Copiar del comando de filtrado.
  const copy = $("plan-copy");
  if (copy) copy.addEventListener("click", async () => {
    const t = $("plan-copy-t");
    try { await navigator.clipboard.writeText($("plan-cmd-code").textContent); t.textContent = "Copiado"; }
    catch (e) { t.textContent = "No se pudo copiar"; }
    setTimeout(() => { t.textContent = "Copiar"; }, 1500);
  });

  render();
  // Lo usa el modo Política cuando alguien pega un plan ahí.
  L.plan = { load(text){ if (L.goMode) L.goMode("plan"); ed.setValue(text); }, parsePlan, state: P };
})();
