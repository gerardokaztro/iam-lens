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
  const VIA = { explicit: "su trust policy nombra a la identidad", account: "confía en toda la cuenta", wildcard: "confía en cualquiera (\"*\")" };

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

  function findingHtml(f){
    let title, body = "", fix;
    if (f.kind === "pattern") {
      title = f.title; fix = f.fix;
      body = `<ul class="acc-perms">${f.perms.map(p => `<li><code>${esc(p.perm)}</code> <span>de ${esc(p.from)}</span></li>`).join("")}</ul>`;
    } else if (f.kind === "lateral") {
      title = LATERAL_TEXT[f.id].title; fix = LATERAL_TEXT[f.id].fix;
      body = `<div class="acc-hops">${f.hops.map(h => `<code>${esc(h)}</code>`).join('<span aria-hidden="true">→</span><span class="sr-only">asume</span>')}</div>` +
        `<ul class="acc-perms">${f.edges.map(e => `<li><code>${esc(e.to)}</code> <span>${esc(VIA[e.via])}${e.from ? esc(" · sts:AssumeRole de " + e.from) : ""}</span></li>`).join("")}</ul>`;
    } else {
      title = LATERAL_TEXT[f.id].title + (f.targetAdmin ? " (y es administrador)" : ""); fix = LATERAL_TEXT[f.id].fix;
      if (f.external) body = `<div class="desc">Cuenta externa: <code>${esc(f.external)}</code></div>`;
    }
    return `<div class="finding ${f.sev}">
      <div class="top"><span class="pill ${f.sev}">${SEV_LABEL[f.sev]}</span><span class="stmt">${esc(f.id)}</span></div>
      <div class="title">${esc(title)}</div>${body}${condNote(f)}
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
          <div class="acc-arn">${esc(i.arn)}</div>${i.findings.map(findingHtml).join("")}</section>`).join("");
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
