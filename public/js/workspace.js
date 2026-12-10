// Modos Política y Diff. Conecta los editores con los motores y pinta los resultados.
// No guarda nada: el estado (pestaña activa, filtros, hallazgo abierto) vive solo en memoria de la página.
(function(){
  const L = window.IAMLens;
  const { esc, icon, createEditor, setupTabs, parsePolicy } = L;
  const $ = id => document.getElementById(id);
  if (!$("ed-policy")) return;
  const DATA = window.IAMLensData || {};
  const nPatterns = DATA.privesc ? DATA.privesc.patterns.length : 0;

  // ---------- Ejemplos ----------
  // Un solo ejemplo para las tres lecturas de una política: escalación + wildcard (riesgos), Condition y varios niveles (blast).
  const POLICY_EXAMPLE = { Version: "2012-10-17", Statement: [
    { Sid: "DeployLambdas", Effect: "Allow", Action: ["lambda:CreateFunction", "lambda:InvokeFunction", "lambda:UpdateFunctionCode", "iam:PassRole"], Resource: "*" },
    { Sid: "ReadAppData", Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::app-data", "arn:aws:s3:::app-data/*"],
      Condition: { StringEquals: { "aws:PrincipalOrgID": "o-abc123" }, IpAddress: { "aws:SourceIp": "190.12.0.0/16" } } },
    { Sid: "ManageInstances", Effect: "Allow", Action: ["ec2:RunInstances", "ec2:DescribeInstances", "ec2:TerminateInstances"], Resource: "*" },
    { Sid: "AllBuckets", Effect: "Allow", Action: "s3:*", Resource: "*" },
    { Sid: "AttachPolicies", Effect: "Allow", Action: "iam:AttachRolePolicy", Resource: "*" } ] };
  const DIFF_A = { Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::mi-bucket", "arn:aws:s3:::mi-bucket/*"] } ] };
  const DIFF_B = { Version: "2012-10-17", Statement: [
    { Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:DeleteObject"], Resource: ["arn:aws:s3:::mi-bucket", "arn:aws:s3:::mi-bucket/*"] },
    { Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" } ] };
  const json = o => JSON.stringify(o, null, 2);

  // ---------- Bloques de resultados comunes ----------
  const errBox = (e, prefix) => `<div class="err-box" role="alert">${icon("alert")}<b>${esc((prefix || "") + e.msg)}</b><p>${esc(e.hint || "")}</p>${e.raw ? `<code>${esc(e.raw)}</code>` : ""}</div>`;
  function emptyBox(title, intro, items, sampleLabel){
    return `<div class="res-empty"><h3>${esc(title)}</h3>${intro ? `<p>${intro}</p>` : ""}<ul>` +
      items.map((t, i) => `<li><span>${String(i + 1).padStart(2, "0")}</span>${esc(t)}</li>`).join("") + `</ul>` +
      `<button type="button" class="btn" data-act="sample">${esc(sampleLabel || "Cargar ejemplo")}</button></div>`;
  }
  const EMPTY = {
    risk: () => emptyBox("Resultados del análisis",
      `Detecta wildcards peligrosos y ${nPatterns} patrones documentados de escalación de privilegios. Cada hallazgo enlaza a su fuente. La política se evalúa de forma aislada: una identidad puede completar una ruta con permisos que tenga en otras políticas.`,
      ["Pega una política IAM en el editor o arrastra un archivo .json.", "El análisis corre al instante, mientras escribes.", "Haz clic en un hallazgo para ver el statement que lo causa."], "Cargar ejemplo riesgoso"),
    cond: () => emptyBox("Condiciones en lenguaje simple",
      "Pega una política con bloques <code>Condition</code> y obtén su traducción en lenguaje simple: «esto permite X solo si Y».",
      ["Pega una política que tenga bloques Condition.", "Cada statement se traduce a «esto permite X solo si Y».", "Pasa el mouse sobre una tarjeta para ver su statement en el editor."]),
    blast: () => emptyBox("Blast radius",
      "Pega una política para ver qué servicios toca y con qué nivel de acceso: List, Read, Write, Permisos o Tagging. Sirve para dimensionar el impacto antes de aprobar un acceso.",
      ["Pega una política para ver qué servicios toca.", "Cada servicio se clasifica por nivel: List, Read, Write, Permisos o Tagging.", "Haz clic en un servicio para ver sus acciones."])
  };

  // ---------- Modo Política ----------
  const S = { sub: "risk", parsed: { empty: true }, text: "", risk: null, cond: null, blast: null, blastErr: null, filter: null, open: null, sel: null };
  const body = $("ws-body"), tabsEl = $("ws-tabs"), live = $("ws-live");
  const toTop = () => { if (window.matchMedia && matchMedia("(max-width:980px)").matches) {
    const r = body.getBoundingClientRect(); if (r.top > window.innerHeight - 80 || r.top < 0) window.scrollTo({ top: window.scrollY + r.top - 112, behavior: matchMedia("(prefers-reduced-motion:reduce)").matches ? "auto" : "smooth" }); } };
  const ed = createEditor({
    mount: $("ed-policy"), file: "policy.json", ariaLabel: "Política IAM (JSON)", placeholderTitle: "Pega una política IAM", sampleLabel: "Ejemplo",
    emptyExtra: '<div class="ed-reads">' +
      `<div>${icon("risk")}<b>Riesgos</b><span>Wildcards y <span id="a-count">${nPatterns}</span> patrones de escalación</span></div>` +
      `<div>${icon("cond")}<b>Condiciones</b><span>Cada Condition en lenguaje simple</span></div>` +
      `<div>${icon("blast")}<b>Blast radius</b><span>Servicios y nivel de acceso</span></div></div>`,
    onSample: () => ed.setValue(json(POLICY_EXAMPLE)),
    onParsed: (p, text, explicit) => { S.parsed = p; S.text = text; compute(); S.open = null; renderAll(); if (explicit && !p.empty) toTop(); }
  });
  function compute(){
    const p = S.parsed;
    S.risk = S.cond = S.blast = null; S.blastErr = null;
    if (!p.ok) return;
    S.risk = L.analyzer.analyzeRisk(p.policy);
    S.cond = L.conditions.explain(p.policy);
    try { S.blast = L.blast.blastRadius(p.policy); } catch (e) { S.blastErr = e.message; }
    const known = S.blast && S.blast.byService;
    if (S.sel && !(known && (known[S.sel] || Array.from(S.blast.unclassified).some(a => a.split(":")[0] === S.sel)))) S.sel = null;
  }
  function counters(){
    const set = (id, n, hot) => { const c = $(id); c.hidden = n === null; c.textContent = n === null ? "" : String(n); c.classList.toggle("hot", !!hot); };
    const r = S.risk, c = L.analyzer.countBySev(r || []);
    set("cnt-risk", r ? r.length : null, r && (c.crit + c.high) > 0);
    const nCond = S.cond ? L.conditions.withCondition(S.cond).length : 0;
    set("cnt-cond", S.cond ? nCond : null);
    set("cnt-blast", S.blast ? S.blast.serviceCount : null);
    if (!S.parsed.ok) live.textContent = S.parsed.empty ? "" : "La política no es válida. " + S.parsed.error.msg;
    else live.textContent = r.length + " hallazgo" + (r.length === 1 ? "" : "s") + " de riesgo, " + nCond + " statement" + (nCond === 1 ? "" : "s") + " con condiciones.";
  }
  function renderBody(){
    const p = S.parsed, sub = S.sub;
    if (p.empty) { body.innerHTML = EMPTY[sub](); return; }
    if (!p.ok) { body.innerHTML = wrongInput(S.text) || errBox(p.error); return; }
    const exp = L.exporter.barHtml("politica");
    if (sub === "risk") body.innerHTML = exp + L.analyzer.renderHtml(S.risk, p.policy, { filter: S.filter, open: S.open });
    else if (sub === "cond") body.innerHTML = exp + L.conditions.renderHtml(p.policy);
    else body.innerHTML = S.blast ? exp + L.blast.renderHtml(S.blast, p.policy, { sel: S.sel }) : errBox({ msg: S.blastErr || "No se pudo calcular el blast radius.", hint: "" });
  }
  function highlight(){
    const p = S.parsed;
    if (S.sub !== "risk" || !p.ok || !S.open) { ed.setHighlight(null); return; }
    const f = S.risk.find(x => L.analyzer.keyOf(x) === S.open);
    ed.setHighlight(f ? f.stmtIdx : null);
  }
  function renderAll(){ counters(); renderBody(); highlight(); }
  setupTabs(tabsEl, btn => {
    S.sub = btn.dataset.sub; S.open = null;
    body.setAttribute("aria-labelledby", btn.id);
    renderBody(); ed.setHighlight(null);
  });
  body.addEventListener("click", e => {
    const t = e.target;
    const go = t.closest("[data-go]"); if (go) { if (L.goMode) L.goMode(go.dataset.go); return; }
    if (t.closest('[data-act="to-plan"]')) { if (L.plan) L.plan.load(S.text); return; }
    if (t.closest('[data-act="sample"]')) { ed.setValue(json(POLICY_EXAMPLE)); return; }
    const sev = t.closest("button[data-sev]");
    if (sev) { S.filter = S.filter === sev.dataset.sev ? null : sev.dataset.sev; renderBody(); return; }
    const fi = t.closest(".fi-h[data-key]");
    if (fi) { S.open = S.open === fi.dataset.key ? null : fi.dataset.key; renderBody(); highlight(); return; }
    const svc = t.closest("[data-svc]");
    if (svc) { S.sel = S.sel === svc.dataset.svc ? null : svc.dataset.svc; renderBody(); }
  });
  // Pasar el mouse (o enfocar) una tarjeta de condiciones resalta su statement en el editor.
  body.addEventListener("mouseover", e => { const c = e.target.closest(".cx"); if (c && S.sub === "cond") ed.setHighlight([+c.dataset.stmt]); });
  body.addEventListener("mouseout", e => { const c = e.target.closest(".cx"); if (c && !c.contains(e.relatedTarget) && S.sub === "cond") ed.setHighlight(null); });
  L.exporter.bind(body, () => S.parsed.ok ? { kind: "policy", data: { risks: S.risk, conditions: S.cond, blast: S.blast } } : null);
  renderAll();

  // Si lo pegado no es una política sino un plan de Terraform o un export de cuenta, se ofrece el modo correcto.
  function wrongInput(text){
    let json; try { json = JSON.parse(text); } catch (e) { return ""; }
    const kind = L.engine.detect(json);
    if (kind === "plan") return `<div class="note warn" role="alert">${icon("alert")}<div><b>Esto parece un plan de Terraform</b>, no una política. ` +
      `El modo Plan muestra qué cambia en IAM, recurso por recurso. <button type="button" class="btn" data-act="to-plan">Abrir en el modo Plan</button></div></div>`;
    if (kind === "account") return `<div class="note warn" role="alert">${icon("alert")}<div><b>Esto parece un export de cuenta</b> (get-account-authorization-details), no una política. ` +
      `Cárgalo en el modo Cuenta, que primero te pide confirmar el aviso de seguridad. Por eso no se pasa solo. <button type="button" class="btn" data-go="account">Ir al modo Cuenta</button></div></div>`;
    return "";
  }

  // ---------- Modo Diff ----------
  const dBody = $("diff-body");
  const D = { a: { empty: true }, b: { empty: true }, result: null, open: null };
  const loadDiff = () => { edA.setValue(json(DIFF_A)); edB.setValue(json(DIFF_B)); };
  const mk = (id, file, tag, title, key) => createEditor({ mount: $(id), file, tag, ariaLabel: "Política " + tag + " (JSON)", placeholderTitle: title, sampleLabel: "Ejemplo",
    onSample: loadDiff, onParsed: (p, t, explicit) => { D[key] = p; D.open = null; renderDiff(explicit); } });
  const edA = mk("ed-diff-a", "politica-a.json", "A · actual", "Política actual", "a");
  const edB = mk("ed-diff-b", "politica-b.json", "B · propuesta", "Política propuesta", "b");
  function renderDiff(explicit){
    const a = D.a, b = D.b;
    let html;
    D.result = null;
    if (a.empty && b.empty) html = emptyBox("Diff de seguridad", "",
      ["Pega la política actual en A y la propuesta en B.", "Verás qué acciones se ganan o se pierden por nivel de acceso, qué recursos se amplían, qué condiciones o Deny se quitan y qué rutas de escalación se abren.", "Útil para revisar un PR de IaC antes de aprobarlo."]);
    else if (a.ok === false) html = errBox(a.error, "Política A: ");
    else if (b.ok === false) html = errBox(b.error, "Política B: ");
    else if (a.empty || b.empty) html = `<div class="note">${icon("info")}<div>Falta la política ${a.empty ? "A (actual)" : "B (propuesta)"} para comparar.</div></div>`;
    else { D.result = L.diff.diffPolicies(a.policy, b.policy); html = L.exporter.barHtml("diff") + L.diff.renderHtml(D.result, { open: D.open }); }
    dBody.innerHTML = html;
    if (explicit && !(a.empty && b.empty)) { const r = dBody.getBoundingClientRect(); if (r.top > window.innerHeight - 80) window.scrollTo({ top: window.scrollY + r.top - 112, behavior: "smooth" }); }
  }
  dBody.addEventListener("click", e => {
    if (e.target.closest('[data-act="sample"]')) { loadDiff(); return; }
    const fi = e.target.closest(".fi-h[data-key]");
    if (fi) { D.open = D.open === fi.dataset.key ? null : fi.dataset.key; renderDiff(false); }
  });
  L.exporter.bind(dBody, () => D.result ? { kind: "diff", data: D.result } : null);
  renderDiff(false);

  window.IAMLens.workspace = { POLICY_EXAMPLE, DIFF_A, DIFF_B, state: S };
})();
