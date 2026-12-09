// ================= TAB 5: MODO CUENTA (pantalla) =================
// El archivo se lee en el navegador con la API de archivos: no hay red (CSP connect-src 'none') ni almacenamiento.
(function(){
  const { esc } = window.IAMLens;
  const E = window.IAMLens.accountEngine;
  const DATA = window.IAMLensData && window.IAMLensData.privesc;
  const SRC = {};
  ((DATA && DATA.meta.sources) || []).forEach(s => { SRC[s.key] = s; });
  const MAX_BYTES = 200 * 1024 * 1024;
  const $ = id => document.getElementById(id);
  const ack = $("acc-ack"), gate = $("acc-gate"), load = $("acc-load"), strip = $("acc-strip"), file = $("acc-file");
  const drop = $("acc-drop"), exampleBtn = $("acc-example"), clearBtn = $("acc-clear"), errEl = $("acc-err");
  const results = $("acc-results"), status = $("acc-status");
  if (!ack || !E) return;

  const SEV_LABEL = { crit: "Crítico", high: "Alto", med: "Medio", na: "Sin severidad" };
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

  function setAck(on){
    ack.checked = on;
    gate.hidden = on;
    strip.hidden = !on;
    load.classList.toggle("locked", !on);
    file.disabled = !on; exampleBtn.disabled = !on;
    drop.setAttribute("aria-disabled", on ? "false" : "true");
  }
  function showError(msg){
    errEl.textContent = msg; errEl.style.display = "block";
    results.style.display = "none"; results.innerHTML = ""; status.textContent = "";
  }
  function reset(){
    file.value = ""; results.innerHTML = ""; results.style.display = "none";
    errEl.style.display = "none"; status.textContent = "";
    setAck(false);
    ack.focus();
  }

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
  const condNote = f => f.conditions ? `<div class="acc-cond">Hay condiciones en el camino: IAM Lens no las evalúa. Verifica si se cumplen.</div>` : "";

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

  function routeHtml(f, who){
    const me = node(who.type, TYPE[who.type] || "Identidad", esc(who.name), "", " rn-me");
    if (f.kind === "pattern") {
      const bySrc = new Map();
      f.perms.forEach(p => { if (!bySrc.has(p.from)) bySrc.set(p.from, []); bySrc.get(p.from).push(p.perm); });
      const pols = Array.from(bySrc.entries()).map(([from, perms]) =>
        `<span class="rn-src"><span class="rn-src-n">${esc(from)}</span>${perms.map(x => `<code>${esc(x)}</code>`).join("")}</span>`).join("");
      const outcome = OUTCOME[f.cat] || "Posible escalación de privilegios";
      return routeBox(`Ruta: ${bySrc.size} política(s) le dan permisos a ${who.name}, que puede ejecutar ${f.perms.map(p => p.perm).join(" + ")} y obtiene: ${outcome}.`, [
        node("pol", bySrc.size === 1 ? "Política" : "Políticas", "", pols),
        edge("le dan permisos a", "", false),
        me,
        edge("puede ejecutar", f.perms.map(p => p.perm).join(" + "), f.conditions),
        node("out", "Resultado", esc(outcome), "", " rn-" + f.sev),
      ]);
    }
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

  function findingHtml(f, who){
    // El diagrama de la ruta ya muestra permisos, políticas y saltos como texto: no se repiten en una lista aparte.
    const text = LATERAL_TEXT[f.id];
    const title = f.kind === "pattern" ? f.title : text.title + (f.kind === "trust" && f.targetAdmin ? " (y es administrador)" : "");
    const fix = f.kind === "pattern" ? f.fix : text.fix;
    return `<div class="finding ${f.sev}">
      <div class="top"><span class="pill ${f.sev}">${SEV_LABEL[f.sev]}</span><span class="stmt">${esc(f.id)}</span></div>
      <div class="title">${esc(title)}</div>${routeHtml(f, who)}${condNote(f)}
      <div class="fix">Fix sugerido: ${esc(fix)}</div>${sourceLine(f)}</div>`;
  }

  function render(res, label){
    const s = res.summary, w = res.warnings;
    const withF = res.identities.filter(i => i.findings.length);
    const admins = res.identities.filter(i => i.admin);
    const clean = res.identities.filter(i => !i.findings.length && !i.admin).length;
    const warnText = { missingPolicies: n => `${n} política(s) administrada(s) referenciada(s) no vienen en el archivo: sus permisos no se cuentan.`,
                       missingBoundary: n => `${n} identidad(es) tienen un permissions boundary cuya política no viene en el archivo: se ignora.`,
                       notAction: n => `${n} sentencia(s) con NotAction se omiten.` };
    let html = `<div class="acc-meta">${esc(label)}${res.accountId ? " · cuenta " + esc(res.accountId) : ""}</div>
      <div class="summary">
        <div class="stat"><div class="n">${s.analyzed}</div><div class="l">Identidades analizadas</div></div>
        <div class="stat"><div class="n" style="color:var(--crittext)">${withF.length}</div><div class="l">Con rutas de escalación</div></div>
        <div class="stat"><div class="n" style="color:var(--crittext)">${s.bySev.crit}</div><div class="l">Críticos</div></div>
        <div class="stat"><div class="n" style="color:var(--hightext)">${s.bySev.high}</div><div class="l">Altos</div></div>
        <div class="stat"><div class="n">${admins.length}</div><div class="l">Ya administradores</div></div>
      </div>
      <div class="acc-note">Son caminos posibles según las políticas de identidad: no se evalúan condiciones, SCP ni resource policies.
        ${s.serviceLinked ? `Se omiten ${s.serviceLinked} rol(es) de servicio de AWS.` : ""}</div>`;
    if (w.length) html += `<div class="acc-warnings" role="note">${w.map(x => `<p>${esc(warnText[x.kind](x.count))}</p>`).join("")}</div>`;
    if (withF.length) {
      html += `<label class="acc-search"><span>Buscar identidad</span><input type="search" id="acc-q" autocomplete="off" spellcheck="false" placeholder="Nombre de usuario o rol…"></label><div id="acc-list">`;
      html += withF.map(i => `<section class="acc-id" data-name="${esc(i.name.toLowerCase())}">
          <h3><span class="pill list">${i.type === "user" ? "Usuario" : "Rol"}</span> ${esc(i.name)}
            <span class="acc-count">${i.findings.length} hallazgo${i.findings.length === 1 ? "" : "s"}</span></h3>
          <div class="acc-arn">${esc(i.arn)}</div>${i.findings.map(f => findingHtml(f, i)).join("")}</section>`).join("");
      html += `</div><div class="empty-ok" id="acc-none" hidden>Ninguna identidad con rutas coincide con la búsqueda.</div>`;
    } else {
      html += `<div class="empty-ok">✅ No se detectaron rutas de escalación en las identidades de esta cuenta.</div>`;
    }
    if (admins.length) html += `<details class="acc-admins"><summary>Ya tienen acceso total (${admins.length})</summary><ul>${admins.map(i => `<li><code>${esc(i.name)}</code> <span>${i.type === "user" ? "usuario" : "rol"}</span></li>`).join("")}</ul></details>`;
    if (clean) html += `<p class="acc-clean">${clean} identidad(es) sin rutas detectadas.</p>`;
    results.innerHTML = html;
    results.style.display = "block";
    const q = $("acc-q");
    if (q) q.addEventListener("input", () => {
      const v = q.value.trim().toLowerCase(); let shown = 0;
      results.querySelectorAll(".acc-id").forEach(sec => { const on = !v || sec.dataset.name.indexOf(v) !== -1; sec.hidden = !on; if (on) shown++; });
      $("acc-none").hidden = shown !== 0;
    });
  }

  function analyze(text, label){
    errEl.style.display = "none";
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
    reader.onload = () => analyze(String(reader.result), "Archivo: " + f.name);
    reader.onerror = () => showError("No se pudo leer el archivo.");
    reader.readAsText(f);
  }

  ack.addEventListener("change", () => { if (ack.checked) { setAck(true); file.focus(); } });
  file.addEventListener("change", () => readFile(file.files && file.files[0]));
  ["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); if (ack.checked) drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, () => drop.classList.remove("over")));
  drop.addEventListener("drop", e => { e.preventDefault(); if (ack.checked && e.dataTransfer) readFile(e.dataTransfer.files[0]); });
  exampleBtn.addEventListener("click", () => {
    if (!ack.checked || !window.IAMLensData.accountExample) return;
    analyze(JSON.stringify(window.IAMLensData.accountExample), "Cuenta de ejemplo (ficticia)");
  });
  clearBtn.addEventListener("click", reset);

  // Copiar el comando: API del portapapeles y, si no está disponible (por ejemplo en file://), selección + execCommand.
  const copyBtn = $("acc-copy"), copyT = $("acc-copy-t"), code = $("acc-cmd-code");
  if (copyBtn && code) {
    let timer = null;
    const done = (ok) => {
      copyT.textContent = ok ? "Copiado" : "Selecciónalo y copia";
      copyBtn.classList.toggle("done", ok);
      clearTimeout(timer);
      timer = setTimeout(() => { copyT.textContent = "Copiar"; copyBtn.classList.remove("done"); }, 2000);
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
