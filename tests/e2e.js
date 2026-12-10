// E2E con Chrome headless real via DevTools Protocol (WebSocket nativo de Node 22). Sin dependencias.
const { spawn } = require("child_process");
const http = require("http");
const https = require("https"); // para IAM_LENS_URL=https://… (el CDN exige User-Agent)
const fs = require("fs");
const os = require("os");
const path = require("path");
const CHROME = process.env.CHROME || ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(p => fs.existsSync(p));
const PUBLIC = path.join(__dirname, "..", "public");
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png" };
// Sirve public/ en un puerto libre, salvo que IAM_LENS_URL apunte a un sitio ya publicado.
const serve = () => new Promise(res => {
  const srv = http.createServer((q, r) => {
    const f = path.join(PUBLIC, path.normalize(decodeURIComponent(q.url.split("?")[0])).replace(/^(\.\.[\/\\])+/, ""));
    fs.readFile(f.endsWith(path.sep) ? f + "index.html" : f, (e, b) => { if (e) { r.writeHead(404); r.end(); } else { r.writeHead(200, { "content-type": TYPES[path.extname(f)] || "application/octet-stream" }); r.end(b); } });
  }).listen(0, "127.0.0.1", () => res(srv));
});
const PORT = 9333;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const getJSON = u => new Promise((res, rej) => {
  http.get(u, r => { let b = ""; r.on("data", d => b += d); r.on("end", () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } }); }).on("error", rej);
});

(async () => {
  if (!CHROME) throw new Error("No se encontró Chrome/Chromium: definí CHROME=/ruta/al/binario");
  const srv = process.env.IAM_LENS_URL ? null : await serve();
  const ORIGIN = srv ? "http://127.0.0.1:" + srv.address().port : process.env.IAM_LENS_URL.replace(/\/$/, "");
  const SITE = ORIGIN + "/index.html";
  const profile = fs.mkdtempSync(os.tmpdir() + "/iamlens-chrome-");
  const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
    "--remote-debugging-port=" + PORT, "--user-data-dir=" + profile, "--window-size=1280,2000", "about:blank"], { stdio: "ignore" });
  let targets;
  for (let i = 0; i < 40; i++) {
    try { targets = await getJSON("http://127.0.0.1:" + PORT + "/json"); if (targets.length) break; } catch (e) { /* aun no arranca */ }
    await sleep(250);
  }
  if (!targets) { chrome.kill(); throw new Error("Chrome no arranco"); }
  const page = targets.find(t => t.type === "page");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener("open", r));
  let id = 0;
  const pending = new Map();
  const events = [];
  ws.addEventListener("message", m => {
    const d = JSON.parse(m.data);
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } else events.push(d);
  });
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async expr => {
    const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.result.exceptionDetails) throw new Error((r.result.exceptionDetails.exception && r.result.exceptionDetails.exception.description || "excepción") + "\n  en: " + expr.slice(0, 260));
    return r.result.result.value;
  };
  await send("Runtime.enable"); await send("Log.enable"); await send("Page.enable"); await send("Network.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });
  await send("Page.navigate", { url: SITE });
  await sleep(process.env.IAM_LENS_URL ? 8000 : 2500);

  const out = { ok: [], fail: [] };
  const check = (name, cond, extra) => (cond ? out.ok : out.fail).push(name + (extra && !cond ? " :: " + extra : ""));

  // --- carga: sin errores de consola / CSP / red (incluye las fuentes propias bajo font-src 'self')
  const problems = events.filter(e =>
    e.method === "Runtime.exceptionThrown" ||
    (e.method === "Log.entryAdded" && ["error", "warning"].includes(e.params.entry.level)) ||
    (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") ||
    e.method === "Network.loadingFailed");
  check("carga sin errores de consola, CSP ni red", problems.length === 0, problems.map(p => JSON.stringify(p.params).slice(0, 300)).join(" | "));
  check("datos embebidos presentes", await ev("!!(window.IAMLensData && IAMLensData.accessLevels && IAMLensData.privesc)"));
  check("contador de patrones = patrones del dato", await ev("document.getElementById('a-count').textContent === String(IAMLensData.privesc.patterns.length)"));
  check("fuente propia cargada (Poppins, 5 pesos desde fonts/) y su licencia OFL publicada junto a los archivos", await ev("(async () => { await Promise.all([400, 500, 600, 700, 800].map(w => document.fonts.load(w + ' 20px Poppins'))); return [400, 500, 600, 700, 800].every(w => document.fonts.check(w + ' 20px Poppins')) && [...document.fonts].filter(f => f.family.replace(/\"/g, '') === 'Poppins' && f.status === 'loaded').length === 5; })()") && await new Promise(res => (ORIGIN.startsWith("https:") ? https : http).get(ORIGIN + "/fonts/OFL.txt", { headers: { "user-agent": "iam-lens-e2e" } }, r => { let t = ""; r.on("data", d => t += d); r.on("end", () => res(r.statusCode === 200 && /SIL OPEN FONT LICENSE/.test(t) && /Poppins/.test(t))); }).on("error", () => res(false))));
  check("CSP: font-src 'self' como única ampliación; sin scripts inline; connect-src 'none'", await ev("(() => { const c = document.querySelector('meta[http-equiv=Content-Security-Policy]').content; return /font-src 'self'/.test(c) && /connect-src 'none'/.test(c) && /script-src 'self'(;|$)/.test(c) && !/unsafe-eval/.test(c) && ![...document.scripts].some(s => !s.src && s.textContent.trim()); })()"));
  check("barra superior: logo, insignia 'en tu navegador', Blog y GitHub con noopener", await ev("(() => { const q = s => document.querySelector(s); const b = q('.top-links a[href=\"https://roadtocloudsec.la/\"]'), g = q('.top-links a[href*=\"github.com/gerardokaztro/iam-lens\"]'); return !!q('.top .logo') && /100% en tu navegador/.test(q('.top .local').textContent) && !!b && !!g && [b, g].every(a => a.target === '_blank' && /noopener/.test(a.rel) && a.getAttribute('aria-label')); })()"));
  check("pie: créditos de las 4 fuentes + licencias, enlaces externos con noopener", await ev("['salesforce/policy_sentry','pathfinding.cloud','gebalamariusz/cloud-audit','RhinoSecurityLabs/pacu','third-party-notices.html'].every(h => document.querySelector('#credits a[href*=\"'+h+'\"]')) && [...document.querySelectorAll('footer a[href^=http]')].every(a => /noopener/.test(a.rel) && a.target==='_blank')"));
  check("todos los scripts y estilos propios se piden con ?v=<hash> (evita mezclar versiones en caché)", await ev("[...document.querySelectorAll('script[src], link[rel=stylesheet]')].every(e => /\\?v=[0-9a-f]{10}$/.test(e.getAttribute('src') || e.getAttribute('href')))"));
  const reqs = events.filter(e => e.method === "Network.requestWillBeSent").map(e => e.params.request.url);
  const external = reqs.filter(u => !u.startsWith(ORIGIN + "/") && !u.startsWith("data:") && !u.startsWith("about:"));
  check("cero peticiones fuera del propio origen (" + reqs.length + " en total)", external.length === 0, external.join(" , "));

  // --- estructura: cuatro modos, sin botones "Analizar"
  const struct = await ev("(() => ({ modes: [...document.querySelectorAll('#ws-modes [role=tab]')].map(t => t.id + ':' + t.getAttribute('aria-selected')), panels: ['policy','diff','plan','account'].map(k => document.getElementById('mode-'+k).hidden), h1: document.querySelectorAll('h1').length, oldButtons: ['a-analyze','d-run','c-run','b-run','a-example','a-clear'].filter(i => document.getElementById(i)).length, color: document.querySelector('meta[name=color-scheme]').content, theme: document.documentElement.dataset.theme }))()");
  check("cuatro modos (Política · Diff · Plan · Cuenta); solo Política visible al entrar; un h1; sin botones Analizar/Comparar/Explicar/Calcular", JSON.stringify(struct.modes) === '["mode-tab-policy:true","mode-tab-diff:false","mode-tab-plan:false","mode-tab-account:false"]' && JSON.stringify(struct.panels) === "[false,true,true,true]" && struct.h1 === 1 && struct.oldButtons === 0 && struct.color === "dark light", JSON.stringify(struct));
  const mode = name => ev("document.getElementById('mode-tab-" + name + "').click()");
  const policyText = policy => ev("(() => { const t = document.querySelector('#ed-policy textarea'); t.value = " + JSON.stringify(JSON.stringify(policy)) + "; t.dispatchEvent(new Event('input')); })()");
  const settle = () => sleep(900); // 300 ms de debounce con holgura
  const body = () => ev("document.getElementById('ws-body').innerText");

  // --- teclado: las pestañas de modo siguen el patrón ARIA (flechas, Home, End)
  const kb = await ev("(() => { const k = (el, key) => el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true })); const tabs = [...document.querySelectorAll('#ws-modes [role=tab]')]; tabs[0].focus(); k(tabs[0], 'ArrowRight'); const a = document.activeElement.id; k(document.activeElement, 'End'); const b = document.activeElement.id; k(document.activeElement, 'Home'); const c = document.activeElement.id; k(document.activeElement, 'ArrowLeft'); const d = document.activeElement.id; const sel = tabs.filter(t => t.getAttribute('aria-selected') === 'true').length; const ti = tabs.map(t => t.tabIndex).join(','); return { a, b, c, d, sel, ti, panelVisible: !document.getElementById('mode-policy').hidden }; })()");
  check("modos: flechas, Home y End mueven el foco y la selección (tabindex itinerante)", kb.a === "mode-tab-diff" && kb.b === "mode-tab-account" && kb.c === "mode-tab-policy" && kb.d === "mode-tab-account" && kb.sel === 1, JSON.stringify(kb));
  await mode("policy");

  // --- editor: estado vacío, ejemplo y pie con conteos
  const empty = await ev("(() => ({ empty: !document.querySelector('#ed-policy .ed-empty').hidden, reads: document.querySelectorAll('#ed-policy .ed-reads > div').length, status: document.querySelector('#ed-policy .ed-f').innerText.replace(/\\s+/g, ' '), res: document.getElementById('ws-body').textContent.slice(0, 40), cnt: [...document.querySelectorAll('.ws-tabs .cnt')].every(c => c.hidden) }))()");
  check("editor vacío: invitación a pegar, 3 tarjetas, pie 'Vacío', resultados explican qué hacer y contadores ocultos", empty.empty && empty.reads === 3 && /Vacío/.test(empty.status) && /Resultados del análisis/.test(empty.res) && empty.cnt, JSON.stringify(empty));
  await ev("document.querySelector('#ed-policy [data-a=sample]').click()"); await settle();
  const loaded = await ev("(() => ({ status: document.querySelector('#ed-policy .ed-f').innerText.replace(/\\s+/g, ' '), cnt: [...document.querySelectorAll('.ws-tabs .cnt')].map(c => c.textContent), hot: document.getElementById('cnt-risk').classList.contains('hot'), lines: document.querySelectorAll('#ed-policy .ed-gut div').length, hasColors: document.querySelectorAll('#ed-policy .ed-pre .k').length > 0 && document.querySelectorAll('#ed-policy .ed-pre .s').length > 0 }))()");
  check("ejemplo: JSON válido con conteos de statements y acciones; números de línea; resaltado de sintaxis; contador de Riesgos en rojo", /JSON válido/.test(loaded.status) && /5 statements · 11 acciones/.test(loaded.status) && loaded.hot && loaded.lines > 40 && loaded.hasColors && loaded.cnt.every(n => +n > 0), JSON.stringify(loaded));

  // --- Riesgos: se ejecuta solo, severidades reales del repo, filtro, hallazgo abierto con fuente y statement resaltado
  const risk = await ev("(() => { const b = document.getElementById('ws-body'); return { sum: [...b.querySelectorAll('.summary button')].map(x => x.innerText.replace(/\\s+/g, ' ')), rows: b.querySelectorAll('.fi-h').length, sevs: [...new Set([...b.querySelectorAll('.fi-h .sev')].map(s => s.textContent))] }; })()");
  check("riesgos: resumen Crítico/Alto/Medio/Sin severidad (sin 'Bajo') y lista de hallazgos al instante", JSON.stringify(risk.sum.map(x => x.replace(/^\d+ /, ""))) === '["Crítico","Alto","Medio","Sin severidad"]' && risk.rows >= 4 && risk.sevs.every(s => /Crítico|Alto|Medio|Sin severidad/.test(s)), JSON.stringify(risk));
  await ev("document.querySelector('#ws-body .fi-h').click()");
  const open1 = await ev("(() => { const b = document.getElementById('ws-body'); const fi = b.querySelector('.fi.open'); return { expanded: b.querySelector('.fi-h').getAttribute('aria-expanded'), kv: fi ? fi.querySelector('.kv').innerText.replace(/\\s+/g, ' ') : '', fix: fi ? /Fix sugerido/.test(fi.innerText) : false, links: fi ? [...fi.querySelectorAll('a')].map(a => a.href) : [], hlLines: document.querySelectorAll('#ed-policy .ed-pre .ln.hl').length, hlGut: document.querySelectorAll('#ed-policy .ed-gut .hl').length }; })()");
  check("riesgos: abrir un hallazgo muestra acciones, statement, fuente y fix; resalta las líneas del statement en el editor", open1.expanded === "true" && /Acciones/.test(open1.kv) && /Statement/.test(open1.kv) && /Fuente/.test(open1.kv) && /Severidad/.test(open1.kv) && open1.fix && open1.hlLines > 0 && open1.hlLines === open1.hlGut, JSON.stringify(open1));
  check("riesgos: enlaces de fuente a dominios esperados y con noopener", open1.links.length >= 2 && open1.links.every(h => /^https:\/\/(pathfinding\.cloud\/paths\/aws\/|github\.com\/(gebalamariusz\/cloud-audit|RhinoSecurityLabs\/pacu)\/blob\/[0-9a-f]{40}\/)/.test(h)) && await ev("[...document.querySelectorAll('#ws-body .fi.open a')].every(a => /noopener/.test(a.rel) && a.target === '_blank')"), open1.links.join(" , "));
  await ev("document.querySelector('#ws-body .fi-h').click()");
  check("riesgos: cerrar el hallazgo quita el resaltado del editor", await ev("document.querySelectorAll('#ed-policy .ed-pre .ln.hl').length === 0"));
  await ev("document.querySelector('#ws-body .summary button[data-sev=high]').click()");
  const filt = await ev("(() => { const b = document.getElementById('ws-body'); return { pressed: b.querySelector('button[data-sev=high]').getAttribute('aria-pressed'), sevs: [...new Set([...b.querySelectorAll('.fi-h .sev')].map(s => s.textContent))] }; })()");
  check("riesgos: tocar una celda del resumen filtra por esa severidad (aria-pressed)", filt.pressed === "true" && JSON.stringify(filt.sevs) === '["Alto"]', JSON.stringify(filt));
  await ev("document.querySelector('#ws-body .summary button[data-sev=high]').click()");
  const analyze = async policy => { await policyText(policy); await settle(); return ev("(() => { const b = document.getElementById('ws-body'); return { text: b.innerText, rows: [...b.querySelectorAll('.fi-h')].map(h => h.innerText.replace(/\\s+/g, ' ')), pills: [...b.querySelectorAll('.fi-h .sev')].map(p => p.textContent) }; })()"); };
  let a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] });
  check("analizador: ruta completa PassRole+RunInstances", a.rows.some(r => /iam:PassRole \+ ec2:RunInstances/.test(r)), a.rows.join(" | "));
  await ev("document.querySelector('#ws-body .fi-h').click()");
  const sevTxt = () => ev("(() => { const fi = document.querySelector('#ws-body .fi.open'); return fi ? fi.innerText.replace(/\\s+/g, ' ') : ''; })()");
  check("analizador: severidad atribuida a cloud-audit", /Severidad cloud-audit/.test(await sevTxt()), await sevTxt());
  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "batch:SubmitJob"], Resource: "*" }] });
  check("analizador: hallazgo 'Sin severidad' cuando ninguna fuente la define", a.pills.includes("Sin severidad"), a.pills.join(","));
  await ev("[...document.querySelectorAll('#ws-body .fi-h')].find(h => /Sin severidad/i.test((h.querySelector('.sev') || {}).textContent || '')).click()");
  check("analizador: 'Sin severidad' explica que ninguna fuente la define", /ninguna fuente la define/.test(await sevTxt()), await sevTxt());
  a = await analyze({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
  check("analizador: Action * -> un solo hallazgo, sin cascada de rutas", a.rows.length === 1, a.rows.join(" | "));
  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:CreateAccessKey"], Resource: "*" }] });
  await ev("document.querySelector('#ws-body .fi-h').click()");
  check("analizador: CreateAccessKey = Alto, severidad atribuida a cloud-audit", JSON.stringify(a.pills) === '["Alto"]' && /Severidad cloud-audit/.test(await sevTxt()), JSON.stringify(a.pills) + " " + await sevTxt());
  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["ec2:RunInstances"], Resource: "*" }] });
  await ev("document.querySelector('#ws-body .fi-h').click()");
  check("analizador: aviso parcial (sin PassRole) = Medio, criterio de IAM Lens", a.pills.includes("Medio") && /criterio de IAM Lens/.test(await sevTxt()), a.pills.join(",") + " " + await sevTxt());
  a = await analyze({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] });
  check("analizador: política sin riesgos -> estado verde 'Sin hallazgos'", /Sin hallazgos/.test(a.text) && a.rows.length === 0, a.text.slice(0, 200));
  check("analizador: la nota de alcance enlaza al Modo cuenta", await ev("(() => { const b = document.querySelector('#ws-body [data-go=account]'); if (!b) return false; b.click(); const ok = !document.getElementById('mode-account').hidden && document.getElementById('mode-tab-account').getAttribute('aria-selected') === 'true'; document.getElementById('mode-tab-policy').click(); return ok; })()"));

  // --- Condiciones: oración en lenguaje simple, cláusulas numeradas, statement resaltado al pasar el mouse
  await ev("document.querySelector('#ed-policy [data-a=sample]').click()"); await settle();
  await ev("document.getElementById('tab-cond').click()");
  const cond = await ev("(() => { const b = document.getElementById('ws-body'); const c = b.querySelector('.cx'); return { sentence: c ? c.querySelector('.sentence').innerText : '', clauses: c ? c.querySelectorAll('.clause').length : 0, raw: c ? c.querySelector('.raw').innerText : '', eff: c ? c.querySelector('.eff').textContent : '' }; })()");
  check("condiciones: oración 'Esto permite X solo si Y', 2 cláusulas y forma original en mono", /^Esto permite/.test(cond.sentence) && /solo si/.test(cond.sentence) && /organización/.test(cond.sentence) && cond.clauses === 2 && /StringEquals · aws:PrincipalOrgID/.test(cond.raw) && cond.eff === "Permite", JSON.stringify(cond));
  await ev("document.querySelector('#ws-body .cx').dispatchEvent(new MouseEvent('mouseover', { bubbles: true }))");
  check("condiciones: pasar el mouse por la tarjeta resalta su statement", await ev("document.querySelectorAll('#ed-policy .ed-pre .ln.hl').length > 5"));
  await ev("document.querySelector('#ws-body .cx').dispatchEvent(new MouseEvent('mouseout', { bubbles: true, relatedTarget: document.body }))");
  check("condiciones: al salir de la tarjeta se quita el resaltado", await ev("document.querySelectorAll('#ed-policy .ed-pre .ln.hl').length === 0"));
  await analyze({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] });
  check("condiciones: sin Condition -> nota informativa", /no tiene bloques Condition/.test(await body()), await body());

  // --- Blast radius: flujo real por la UI
  const blast = async policy => { await policyText(policy); await settle(); await ev("document.getElementById('tab-blast').click()"); return ev("(() => { const b = document.getElementById('ws-body'); return b.innerText; })()"); };
  let bl = await blast({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "s3:GetObject", "ec2:CreateTags", "s3:Get*", "nope:Thing"], Resource: "*" }] });
  check("blast: matriz con una fila por servicio y 'Sin clasificar' como sexta columna", /IAM|iam/.test(bl) && /SIN CLASIFICAR/i.test(bl) && await ev("document.querySelectorAll('.mx tbody tr').length === 4 && document.querySelectorAll('.mx thead th').length === 7"), bl.replace(/\s+/g, " ").slice(0, 300));
  check("blast: PassRole = Permisos x1 en iam; Tagging aparece en ec2; 'Sin clasificar' lista nope:thing", await ev("(() => { const row = s => document.querySelector('.mx tr[data-svc=\"' + s + '\"]'); return !!row('iam').querySelector('.cell.on.perm') && !!row('ec2').querySelector('.cell.on.tag') && !!row('nope').querySelector('.cell.on.unk'); })()") && /nope:thing/.test(bl), bl.replace(/\s+/g, " ").slice(0, 400));
  await ev("(() => { const b = document.querySelector('.mx tr[data-svc=iam] .svc-btn'); if (b.getAttribute('aria-pressed') === 'true') b.click(); })()");
  await ev("document.querySelector('.mx tr[data-svc=iam] .svc-btn').click()");
  check("blast: elegir un servicio lista sus acciones y se marca con aria-pressed", /acciones · iam/i.test(await body()) && /iam:passrole/.test(await body()) && await ev("document.querySelector('.mx tr[data-svc=iam] .svc-btn').getAttribute('aria-pressed') === 'true'"));
  bl = await blast({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
  const M = await ev("IAMLensData.accessLevels.meta");
  check("blast: Action * -> aviso 'Todos los servicios' y totales reales del dato", /Todos los servicios de AWS/.test(bl) && [M.services, M.counts["Permissions management"], M.counts["Tagging"]].every(n => bl.includes(String(n))), bl.replace(/\s+/g, " ").slice(0, 300));

  // --- error de JSON: línea resaltada, mensaje con línea y columna, y no parpadea mientras se escribe
  await policyText({ Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] }); await settle();
  await ev("(() => { const t = document.querySelector('#ed-policy textarea'); t.value = '{\\n  \"Statement\": [\\n    { \"Effect\": \"Allow\", \"Action\": \"s3:*\", \"Resource\": \"*\", }\\n  ]\\n}'; t.dispatchEvent(new Event('input')); })()");
  await sleep(150);
  const typing = await ev("(() => ({ err: !!document.querySelector('#ws-body .err-box'), edErr: document.getElementById('ed-policy').classList.contains('err'), status: document.querySelector('#ed-policy .ed-f').innerText.replace(/\\s+/g, ' ') }))()");
  check("error de JSON: no aparece mientras se escribe (<500 ms); el editor dice 'Escribiendo…'", !typing.err && !typing.edErr && /Escribiendo/.test(typing.status), JSON.stringify(typing));
  await sleep(700);
  const bad = await ev("(() => ({ box: document.querySelector('#ws-body .err-box') ? document.querySelector('#ws-body .err-box').innerText.replace(/\\s+/g, ' ') : '', role: document.querySelector('#ws-body .err-box') && document.querySelector('#ws-body .err-box').getAttribute('role'), edErr: document.getElementById('ed-policy').classList.contains('err'), badLine: [...document.querySelectorAll('#ed-policy .ed-pre .ln')].findIndex(l => l.classList.contains('bad')) + 1, badGut: [...document.querySelectorAll('#ed-policy .ed-gut div')].findIndex(l => l.classList.contains('bad')) + 1, invalid: document.querySelector('#ed-policy textarea').getAttribute('aria-invalid'), status: document.querySelector('#ed-policy .ed-f').innerText.replace(/\\s+/g, ' '), cnt: [...document.querySelectorAll('.ws-tabs .cnt')].every(c => c.hidden) }))()");
  check("error de JSON: mensaje con línea y columna, pista y mensaje original; línea 3 en rojo; aria-invalid", /JSON inválido en la línea 3, columna \d+/.test(bad.box) && /coma sobrante/.test(bad.box) && bad.role === "alert" && bad.edErr && bad.badLine === 3 && bad.badGut === 3 && bad.invalid === "true" && /Error en línea 3/.test(bad.status) && bad.cnt, JSON.stringify(bad));
  await policyText({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] }); await sleep(500);
  check("error de JSON: al corregirlo, desaparece el error y vuelven los resultados", await ev("!document.querySelector('#ws-body .err-box') && !document.getElementById('ed-policy').classList.contains('err') && !document.querySelector('#ed-policy textarea').hasAttribute('aria-invalid')"));
  // Ctrl/⌘ + Enter fuerza el análisis sin esperar el debounce
  await ev("(() => { const t = document.querySelector('#ed-policy textarea'); t.value = '{ \"Statement\": [ { \"Effect\": \"Allow\", \"Action\": \"iam:*\", \"Resource\": \"*\" } ] }'; t.dispatchEvent(new Event('input')); t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true })); })()");
  check("Ctrl/⌘ + Enter fuerza el análisis inmediato (sin esperar el debounce)", await ev("document.querySelectorAll('#ws-body .fi-h, #ws-body .mx').length > 0 && /iam/.test(document.getElementById('ws-body').innerText)"));
  // Limpiar
  await ev("document.querySelector('#ed-policy [data-a=clear]').click()"); await sleep(200);
  check("Limpiar vacía el editor y vuelve el estado inicial", await ev("document.querySelector('#ed-policy textarea').value === '' && !document.querySelector('#ed-policy .ed-empty').hidden && document.querySelector('#ed-policy [data-a=clear]').hidden && [...document.querySelectorAll('.ws-tabs .cnt')].every(c => c.hidden)"));
  // Pestañas de resultados: ARIA y teclado
  const tk = await ev("(() => { const tabs = [...document.querySelectorAll('#ws-tabs [role=tab]')]; const k = (el, key) => el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true })); tabs[0].focus(); k(tabs[0], 'ArrowRight'); const a = document.activeElement.id; k(document.activeElement, 'ArrowRight'); const b = document.activeElement.id; k(document.activeElement, 'ArrowRight'); const c = document.activeElement.id; return { a, b, c, sel: tabs.filter(t => t.getAttribute('aria-selected') === 'true').map(t => t.id), labelled: document.getElementById('ws-body').getAttribute('aria-labelledby'), ti: tabs.map(t => t.tabIndex).join(',') }; })()");
  check("pestañas de resultados: flechas con vuelta al inicio, aria-selected, tabindex itinerante y panel etiquetado", tk.a === "tab-cond" && tk.b === "tab-blast" && tk.c === "tab-risk" && JSON.stringify(tk.sel) === '["tab-risk"]' && tk.labelled === "tab-risk" && tk.ti === "0,-1,-1", JSON.stringify(tk));
  // --- Diff: dos editores, riesgos nuevos, estados
  await mode("diff");
  const dres = () => ev("document.getElementById('diff-body').innerText.replace(/\\s+/g, ' ')");
  const setDiff = (which, pol) => ev("(() => { const t = document.querySelector('#ed-diff-" + which + " textarea'); t.value = " + JSON.stringify(typeof pol === "string" ? pol : JSON.stringify(pol)) + "; t.dispatchEvent(new Event('input')); })()");
  check("diff: al entrar, encabezado '02 / 04', dos editores etiquetados A · actual y B · propuesta y estado vacío explicativo", await ev("(() => { const s = document.getElementById('mode-diff'); return /02 \\/ 04/.test(s.querySelector('.eyebrow').textContent) && s.querySelectorAll('.ed').length === 2 && /A · actual/.test(s.innerText) && /B · propuesta/.test(s.innerText); })()") && /Pega la política actual en A/.test(await dres()), await dres());
  await ev("document.querySelector('#ed-diff-a [data-a=sample]').click()"); await settle();
  let dt = await dres();
  check("diff: ejemplo -> 'Amplía el acceso', acciones ganadas y perdidas, riesgos nuevos y la ruta que se abre", /Amplía el acceso/.test(dt) && /\+4 acciones ganadas/.test(dt) && /−0 acciones perdidas/.test(dt) && /2 riesgos nuevos/.test(dt) && /Rutas de escalación que se abren/.test(dt) && /iam:PassRole \+ ec2:RunInstances/.test(dt), dt.slice(0, 400));
  check("diff: cambios agrupados por servicio con signo, nivel de acceso, acción y recurso", await ev("(() => { const g = [...document.querySelectorAll('#diff-body .dgrp')].map(x => x.querySelector('.dgrp-h').innerText.trim().split(/\\s+/)[0]); return JSON.stringify(g) === '[\"ec2\",\"iam\",\"s3\"]' && document.querySelectorAll('#diff-body .dl.add').length === 4 && /Permisos/.test(document.querySelector('#diff-body .dgrp .lv.perm').textContent) && !!document.querySelector('#diff-body .dl.add .sg') && !!document.querySelector('#diff-body .dl .r'); })()"));
  await setDiff("a", { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: "*" }] });
  await setDiff("b", { Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "*" }] }); await settle();
  dt = await dres();
  check("diff: permisos perdidos se muestran tachados y sin riesgos nuevos", /Reduce el acceso/.test(dt) && /−1 acción perdida/.test(dt) && !/riesgo/.test(dt) && await ev("!!document.querySelector('#diff-body .dl.del .a')"), dt.slice(0, 200));
  await setDiff("b", { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: "*" }] }); await settle();
  check("diff: sin cambios -> estado verde", /Sin cambios de seguridad/.test(await dres()));
  await setDiff("b", "{ roto"); await sleep(900);
  check("diff: error en B -> 'Política B:' con línea y columna", /Política B: JSON inválido en la línea 1/.test(await dres()), await dres());
  await setDiff("b", ""); await setDiff("a", "{ roto"); await sleep(900);
  check("diff: error en A -> 'Política A:'", /Política A: JSON inválido/.test(await dres()), await dres());
  await setDiff("a", ""); await setDiff("b", { Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] }); await settle();
  check("diff: falta una política -> nota", /Falta la política A \(actual\)/.test(await dres()), await dres());
  // el texto pegado nunca se inserta como HTML
  const PAY = '<u id="inj-marker">X</u><img src=x onerror="window.__pwn=1">';
  await setDiff("a", { Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] });
  await setDiff("b", { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", PAY], Resource: "*" }] }); await settle();
  const inj = await ev("({ diff: !!document.querySelector('#diff-body #inj-marker, #diff-body img'), editor: !!document.querySelector('#ed-diff-b .ed-pre #inj-marker, #ed-diff-b .ed-pre img'), pwn: window.__pwn === 1, rendered: document.querySelectorAll('#diff-body .dl').length > 0, text: document.getElementById('diff-body').innerText.includes('<img') })");
  check("diff: HTML pegado se muestra como texto, no se inserta (resultado ni resaltado del editor)", inj.rendered && inj.text && !inj.diff && !inj.editor && !inj.pwn, JSON.stringify(inj));
  await mode("policy");
  await analyze({ Statement: [{ Sid: PAY, Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], Resource: "*", Condition: { [PAY]: { [PAY]: PAY } } }] });
  await ev("document.querySelector('#ws-body .fi-h').click()");
  await ev("document.getElementById('tab-cond').click()");
  const inj2 = await ev("({ cond: !!document.querySelector('#ws-body #inj-marker, #ws-body img'), editor: !!document.querySelector('#ed-policy .ed-pre #inj-marker, #ed-policy .ed-pre img'), pwn: window.__pwn === 1, text: document.getElementById('ws-body').innerText.includes('<img'), rendered: document.querySelectorAll('#ws-body .clause').length > 0 })");
  await ev("document.getElementById('tab-risk').click()");
  const inj3 = await ev("({ risk: !!document.querySelector('#ws-body #inj-marker, #ws-body img'), pwn: window.__pwn === 1, text: document.getElementById('ws-body').innerText.includes('<img') })");
  check("condiciones y riesgos: HTML pegado (Sid, acciones, operadores) se muestra como texto, no se inserta", inj2.rendered && inj2.text && inj3.text && !inj2.cond && !inj2.editor && !inj3.risk && !inj2.pwn && !inj3.pwn, JSON.stringify([inj2, inj3]));

  // --- Riesgos con condiciones (E2) y Condiciones con avisos de AWS
  await mode("policy");
  await analyze({ Statement: [{ Sid: "Pasar", Effect: "Allow", Action: "iam:PassRole", Resource: "*", Condition: { StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" }, Bool: { "aws:MultiFactorAuthPresent": "true" } } },
    { Sid: "Lambda", Effect: "Allow", Action: ["lambda:CreateFunction", "lambda:InvokeFunction", "ec2:RunInstances"], Resource: "*" },
    { Sid: "Tags", Effect: "Allow", Action: "ec2:CreateTags", Resource: "*", Condition: { "ForAllValues:StringEquals": { "aws:TagKeys": ["app"] } } }] });
  const condRisk = await ev("(() => { const rows = [...document.querySelectorAll('#ws-body .fi-h')].map(b => b.innerText.replace(/\\s+/g, ' ')); return { lambda: rows.filter(r => /lambda:CreateFunction/.test(r)), ec2: rows.filter(r => /ec2:RunInstances/.test(r) && /PassRole/.test(r)) }; })()");
  check("riesgos: PassRole limitado a Lambda abre la ruta de Lambda como 'condicionado' (MFA) y no la de EC2 (iam:PassedToService evaluado)", condRisk.lambda.length > 0 && condRisk.lambda.every(r => /condicionado/.test(r)) && condRisk.ec2.length === 0, JSON.stringify(condRisk));
  await ev("[...document.querySelectorAll('#ws-body .fi-h')].find(b => /lambda:CreateFunction/.test(b.innerText)).click()");
  check("riesgos: el hallazgo condicionado explica la condición que falta comprobar", /Condicionado, no evaluado/.test(await body()) && /se usó MFA/.test(await body()), (await body()).slice(0, 300));
  await ev("document.getElementById('tab-cond').click()");
  const cw = await body();
  check("condiciones: aviso de AWS para ForAllValues sin Null en un Allow, con enlace a la fuente", /ForAllValues/.test(cw) && /Null/.test(cw) && await ev("[...document.querySelectorAll('#ws-body .note.warn a')].some(a => /^https:\\/\\/docs\\.aws\\.amazon\\.com\\//.test(a.href) && /noopener/.test(a.rel))"), cw.slice(0, 300));
  check("condiciones: el contador cuenta solo los statements con Condition", await ev("document.getElementById('cnt-cond').textContent") === "2");

  // --- Exportar a Markdown (copiar y descargar) desde Política
  await send("Emulation.setFocusEmulationEnabled", { enabled: true });
  await send("Browser.grantPermissions", { origin: ORIGIN, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  await ev("document.querySelector('#ws-body [data-exp=copy]').click()"); await sleep(400);
  const mdCopy = await ev("(async () => { try { return await navigator.clipboard.readText(); } catch (e) { return 'ERR:' + e.name; } })()");
  check("exportar: Copiar pone el reporte Markdown en el portapapeles (riesgos, condiciones y blast radius)", /^<!-- iam-lens-report -->\n# IAM Lens · Política/.test(mdCopy) && /## Riesgos/.test(mdCopy) && /## Condiciones/.test(mdCopy) && /## Blast radius/.test(mdCopy), String(mdCopy).slice(0, 200));
  const dlDir = fs.mkdtempSync(os.tmpdir() + "/iamlens-dl-");
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dlDir, eventsEnabled: true });
  await ev("document.querySelector('#ws-body [data-exp=mask]').click()");
  await ev("document.querySelector('#ws-body [data-exp=download]').click()"); await sleep(1500);
  const dlFile = path.join(dlDir, "iam-lens-politica.md");
  const dl = fs.existsSync(dlFile) ? fs.readFileSync(dlFile, "utf8") : "";
  check("exportar: Descargar .md guarda el reporte (Blob local, permitido por la CSP) con los IDs ocultos si se marca la opción", /^<!-- iam-lens-report -->/.test(dl) && /IDs de cuenta se muestran ocultos/.test(dl), dl.slice(0, 120) || "(no se descargó)");
  try { fs.rmSync(dlDir, { recursive: true, force: true }); } catch (e) { /* ignorar */ }

  // --- Detección: un plan pegado en Política ofrece el modo Plan
  const planExample = await ev("JSON.stringify(IAMLensData.planExample)");
  await ev("(() => { const t = document.querySelector('#ed-policy textarea'); t.value = " + JSON.stringify(planExample) + "; t.dispatchEvent(new Event('input')); })()"); await sleep(900);
  check("detección: un plan pegado en Política avisa 'Esto parece un plan de Terraform' y ofrece abrirlo", /Esto parece un plan de Terraform/.test(await body()) && await ev("!!document.querySelector('#ws-body [data-act=to-plan]')"), (await body()).slice(0, 200));
  await ev("document.querySelector('#ws-body [data-act=to-plan]').click()"); await sleep(900);

  // --- Modo Plan
  const pl = await ev("(() => { const s = document.getElementById('mode-plan'); return { visible: !s.hidden, sel: document.getElementById('mode-tab-plan').getAttribute('aria-selected'), eyebrow: s.querySelector('.eyebrow').textContent, text: document.getElementById('plan-body').innerText.replace(/\\s+/g, ' '), loaded: document.querySelector('#ed-plan textarea').value.length > 100, status: document.querySelector('#ed-plan .ed-f').innerText }; })()");
  check("plan: 'Abrir en el modo Plan' cambia de modo y carga el plan; encabezado '03 / 04'; pie con recursos y versión de Terraform", pl.visible && pl.sel === "true" && pl.loaded && /03 \/ 04/.test(pl.eyebrow) && /5 recursos en el plan · Terraform 1\.17\.3/.test(pl.status), JSON.stringify(pl).slice(0, 300));
  check("plan: resumen 'Amplía el acceso', rutas nuevas, rutas sin condición y rutas que se cierran", /Amplía el acceso/.test(pl.text) && /1 ruta de escalación nueva/.test(pl.text) && /1 ruta sin condición ahora/.test(pl.text) && /8 rutas que se cierran/.test(pl.text), pl.text.slice(0, 300));
  check("plan: la ruta que se abre es la confianza de 'app' en otra cuenta; la que pierde la condición, PassRole + RunInstances", /Rutas de escalación que se abren/.test(pl.text) && /El rol confía en la raíz de otra cuenta, 999988887777/.test(pl.text) && /Ya existían y ahora no dependen de una condición/.test(pl.text) && /iam:PassRole \+ ec2:RunInstances/.test(pl.text), pl.text.slice(0, 500));
  check("plan: cambios por recurso con su tipo de cambio y la marca 'amplía el acceso'", await ev("(() => { const rows = [...document.querySelectorAll('#plan-body .fi-h[data-key^=\"r|\"]')].map(b => b.innerText.replace(/\\s+/g, ' ')); return rows.length === 4 && rows.some(r => /Se borra.*aws_iam_role_policy\\.legacy/i.test(r)) && rows.some(r => /Se modifica.*aws_iam_policy\\.app.*amplía el acceso/i.test(r)); })()"));
  await ev("[...document.querySelectorAll('#plan-body .fi-h')].find(b => /aws_iam_policy\\.app/.test(b.innerText) && /^r\\|/.test(b.dataset.key)).click()"); await sleep(200);
  const planRes = await ev("document.getElementById('plan-body').innerText.replace(/\\s+/g, ' ')");
  check("plan: abrir un recurso muestra su diff de seguridad (acciones de s3 por nivel, recurso ampliado, PassRole sin restricción)", /Amplía el acceso/.test(planRes) && /ahora también arn:aws:s3:::iam-lens-fixture\/\*/.test(planRes) && /iam:PassRole sin restricción/.test(planRes) && await ev("!!document.querySelector('#plan-body [data-res] .dgrp .lv')"), planRes.slice(0, 400));
  await ev("[...document.querySelectorAll('#plan-body .fi-h')].find(b => /aws_iam_role\\.app/.test(b.innerText) && /^r\\|/.test(b.dataset.key)).click()"); await sleep(200);
  check("plan: abrir la trust policy muestra en quién empieza a confiar", /Ahora confía en AWS:arn:aws:iam::999988887777:root/.test(await ev("document.getElementById('plan-body').innerText.replace(/\\s+/g, ' ')")));
  await ev("document.querySelector('#plan-body [data-exp=copy]').click()"); await sleep(400);
  const planMd = await ev("(async () => { try { return await navigator.clipboard.readText(); } catch (e) { return 'ERR:' + e.name; } })()");
  check("plan: Copiar el Markdown del plan (el mismo reporte de la CLI y la Action)", /# IAM Lens · terraform plan/.test(planMd) && /## Rutas de escalación que se abren/.test(planMd) && /## Cambios por recurso/.test(planMd), String(planMd).slice(0, 200));
  check("plan: aviso de valores sensibles, comando de filtrado con Copiar y plan-filter.jq publicado igual al del repo", await ev("(() => { const w = document.getElementById('plan-warn'); return /texto plano/.test(w.innerText) && !!w.querySelector('a[href=\"plan-filter.jq\"][download]') && /jq -f plan-filter\\.jq/.test(document.getElementById('plan-cmd-code').textContent); })()") &&
    await new Promise(res => (ORIGIN.startsWith("https:") ? https : http).get(ORIGIN + "/plan-filter.jq", { headers: { "user-agent": "iam-lens-e2e" } }, r => { let t = ""; r.on("data", d => t += d); r.on("end", () => res(r.statusCode === 200 && t === fs.readFileSync(path.join(__dirname, "..", "scripts", "plan-filter.jq"), "utf8"))); }).on("error", () => res(false))));
  await ev("(() => { const t = document.querySelector('#ed-plan textarea'); t.value = JSON.stringify({ Statement: [] }); t.dispatchEvent(new Event('input')); })()"); await sleep(900);
  check("plan: una política pegada en Plan avisa que no es un plan y ofrece el modo Política", /no un plan de Terraform/.test(await ev("document.getElementById('plan-body').innerText")) && await ev("!!document.querySelector('#plan-body [data-go=policy]')"));
  const planEvil = { format_version: "1.2", resource_changes: [{ address: "aws_iam_role." + PAY, mode: "managed", type: "aws_iam_role", name: "x", change: { actions: ["create"], before: null, after_unknown: {},
    after: { name: PAY, assume_role_policy: JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }] }) } } }] };
  await ev("(() => { const t = document.querySelector('#ed-plan textarea'); t.value = " + JSON.stringify(JSON.stringify(planEvil)) + "; t.dispatchEvent(new Event('input')); })()"); await sleep(900);
  await ev("document.querySelectorAll('#plan-body .fi-h').forEach(b => b.click())"); await sleep(200);
  const inj4 = await ev("({ el: !!document.querySelector('#plan-body #inj-marker, #plan-body img'), pwn: window.__pwn === 1, text: document.getElementById('plan-body').innerText.includes('<img') })");
  check("plan: nombres hostiles del plan se muestran como texto, no se insertan", inj4.text && !inj4.el && !inj4.pwn, JSON.stringify(inj4));

  // --- Modo cuenta: aviso obligatorio, carga real de archivo y escape de nombres del archivo
  await mode("account");
  const accState = () => ev("(() => ({ intake: !document.getElementById('acc-intake').hidden, gate: !!document.getElementById('acc-gate').offsetParent, ack: document.getElementById('acc-ack').checked, dropOff: document.getElementById('acc-drop').classList.contains('dis'), fileOff: document.getElementById('acc-file').disabled, exOff: document.getElementById('acc-example').disabled, res: !document.getElementById('acc-results').hidden }))()");
  let st = await accState();
  check("cuenta: al entrar se ve el aviso; zona de carga y ejemplo deshabilitados hasta marcar la casilla", st.intake && st.gate && !st.ack && st.dropOff && st.fileOff && st.exOff && !st.res, JSON.stringify(st));
  check("cuenta: encabezado '04 / 04' con el texto del modo", await ev("(() => { const s = document.getElementById('mode-account'); return /04 \\/ 04/.test(s.querySelector('.eyebrow').textContent) && /Carga el inventario de IAM de una cuenta/.test(s.querySelector('.sub').textContent) && /Usa este modo con precaución/.test(s.innerText); })()"));
  const cmdWant = "aws iam get-account-authorization-details --output json --query '{\n    UserDetailList: UserDetailList,";
  const cmdInfo = async () => ev("(() => { const g = document.getElementById('acc-gate'), pre = document.querySelector('#acc-gate .term pre'); return { code: document.getElementById('acc-cmd-code').textContent, inPre: !!pre, gateOverflow: g.scrollWidth - g.clientWidth, pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, copy: !!document.getElementById('acc-copy') }; })()");
  let ci = await cmdInfo();
  check("cuenta: el comando está en un bloque de terminal con botón Copiar y no desborda el aviso", ci.inPre && ci.copy && ci.code.startsWith(cmdWant) && ci.code.endsWith("}' > cuenta.json") && ci.gateOverflow <= 0, JSON.stringify(ci).slice(0, 300));
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 1400, deviceScaleFactor: 1, mobile: true });
  await sleep(300);
  ci = await cmdInfo();
  check("cuenta: en móvil (390 px) el comando no desborda la página ni el aviso", ci.gateOverflow <= 0 && ci.pageOverflow <= 0, JSON.stringify({ g: ci.gateOverflow, p: ci.pageOverflow }));
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });
  await send("Emulation.setFocusEmulationEnabled", { enabled: true }); // el portapapeles exige una página con foco
  await send("Browser.grantPermissions", { origin: ORIGIN, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  await ev("document.getElementById('acc-copy').click()");
  await sleep(300);
  const copied = await ev("(async () => { let clip = null; try { clip = await navigator.clipboard.readText(); } catch (e) { clip = 'ERR:' + e.name; } return { label: document.getElementById('acc-copy-t').textContent, clip }; })()");
  check("cuenta: Copiar pone en el portapapeles el comando exacto y el botón dice 'Copiado'", copied.label === "Copiado" && copied.clip === ci.code, JSON.stringify(copied).slice(0, 200));
  await sleep(1700);
  check("cuenta: 'Copiado' vuelve a 'Copiar' a los ~1,5 s", await ev("document.getElementById('acc-copy-t').textContent === 'Copiar'"));
  await ev("document.getElementById('acc-ack').click()");
  st = await accState();
  check("cuenta: al marcar la casilla se habilita la carga y el ejemplo (el reconocimiento no se guarda)", st.ack && !st.dropOff && !st.fileOff && !st.exOff && st.intake, JSON.stringify(st));
  await ev("document.getElementById('acc-example').click()");
  await sleep(700);
  const sum = await ev("(() => { const r = document.getElementById('acc-results'); return { intakeHidden: document.getElementById('acc-intake').hidden, stats: [...r.querySelectorAll('.acc-sum .stat .n')].map(n => n.textContent), chip: r.querySelector('.acc-sum .chip').innerText, rows: r.querySelectorAll('.idr').length, first: r.querySelector('.idr.sel .nm').textContent, filters: [...r.querySelectorAll('.acc-filters button')].map(b => b.innerText) }; })()");
  check("cuenta: resumen (identidades, con rutas, críticos, altos, administradores), chip 'solo en memoria' y lista de identidades", sum.intakeHidden && sum.stats.length === 5 && /solo en memoria/.test(sum.chip) && sum.rows === 13 && sum.stats[0] === "13", JSON.stringify(sum));
  const order = await ev("[...document.querySelectorAll('#acc-list .idr')].map(r => r.querySelector('.sev').textContent.trim())");
  const rank = { "Admin": 0, "Crítico": 1, "Alto": 2, "Medio": 3, "Sin severidad": 4, "Sin rutas": 5 };
  check("cuenta: la lista va ordenada por gravedad (Admin, Crítico, Alto, Medio, Sin rutas)", order.every((x, i) => i === 0 || rank[order[i - 1]] <= rank[x]) && order[0] === "Admin" && order.includes("Crítico") && order.includes("Alto"), order.join(","));
  check("cuenta: al cargar se elige la primera identidad con rutas y se abre su primera ruta", await ev("(() => { const sel = document.querySelector('#acc-list .idr.sel .nm').textContent; return sel === 'dev-ci' && !!document.querySelector('#acc-detail .fi.open .journey'); })()"));
  const selId = name => ev("[...document.querySelectorAll('#acc-list .idr')].find(b => b.querySelector('.nm').textContent === " + JSON.stringify(name) + ").click()");
  const detail = () => ev("document.getElementById('acc-detail').innerText");
  const chipOf = sev => `.acc-filters button[data-f=${sev}]`;
  // filtros y buscador
  await ev("document.querySelector('" + chipOf("crit") + "').click()");
  const filt2 = await ev("(() => ({ pressed: document.querySelector('" + chipOf("crit") + "').getAttribute('aria-pressed'), rows: document.querySelectorAll('#acc-list .idr').length, anyCrit: [...document.querySelectorAll('#acc-list .idr .sev')].some(s => /Crítico/.test(s.textContent)) }))()");
  check("cuenta: el filtro de severidad oculta los críticos y los vuelve a mostrar", filt2.pressed === "false" && filt2.rows < 13 && !filt2.anyCrit, JSON.stringify(filt2));
  await ev("document.querySelector('" + chipOf("crit") + "').click()");
  check("cuenta: volver a tocar el filtro restaura la lista completa", await ev("document.querySelectorAll('#acc-list .idr').length === 13"));
  const shown = await ev("(() => { const q = document.getElementById('acc-q'); q.value = 'soporte'; q.dispatchEvent(new Event('input')); return [...document.querySelectorAll('#acc-list .idr .nm')].map(n => n.textContent); })()");
  check("cuenta: el buscador filtra por identidad", JSON.stringify(shown) === '["soporte"]', JSON.stringify(shown));
  await ev("(() => { const q = document.getElementById('acc-q'); q.value = ''; q.dispatchEvent(new Event('input')); })()");
  // detalle: administradores, sin rutas, rutas
  await selId("ana.admin");
  check("cuenta: un administrador muestra su aviso 'ya tiene acceso total' y sus políticas evaluadas", /ya tiene acceso total/i.test(await detail()) && /políticas evaluadas/i.test(await detail()) && /AdministratorAccess/.test(await detail()), (await detail()).replace(/\s+/g, " ").slice(0, 200));
  const clean = await ev("(() => { const r = [...document.querySelectorAll('#acc-list .idr')].find(b => /Sin rutas/.test(b.querySelector('.sev').textContent)); if (!r) return null; r.click(); return document.getElementById('acc-detail').innerText.replace(/\\s+/g, ' '); })()");
  check("cuenta: una identidad sin rutas muestra el estado verde con el conteo de políticas sumadas", clean && /Sin rutas de escalación/.test(clean) && /Sumando sus \d+ política/.test(clean), String(clean).slice(0, 200));
  // rutas con diagramas
  await selId("soporte");
  const chain = await ev("(() => { const d = document.getElementById('acc-detail'); const nodes = [...d.querySelectorAll('.route .rn')].map(n => n.querySelector('.rn-n').textContent); return { nodes, adminLast: d.querySelector('.route .rn:last-child').classList.contains('rn-admin'), title: d.querySelector('.fi-h').innerText.replace(/\\s+/g, ' '), admBadge: !!d.querySelector('.route .rn-admin .rn-badge') && /acceso total/i.test(d.querySelector('.route .rn-admin').innerText), fix: /Fix sugerido/.test(d.innerText), atk: !!d.querySelector('.atk ol li') }; })()");
  check("cuenta: cadena soporte -> ops-lectura -> deploy-pipeline (administrador), con título, destino, fix y 'Qué haría un atacante'", JSON.stringify(chain.nodes) === '["soporte","ops-lectura","deploy-pipeline"]' && chain.adminLast && /encadenando roles/.test(chain.title) && chain.admBadge && chain.fix && chain.atk, JSON.stringify(chain));
  await selId("dev-ci");
  const dev = await ev("(() => { const d = document.getElementById('acc-detail'); return { steps: [...d.querySelectorAll('.journey .st .st-a code')].map(c => c.textContent), roles: d.querySelectorAll('.journey .st')[0].querySelectorAll('.rc').length, adm: !!d.querySelector('.journey .rc.adm code'), out: d.querySelector('.journey .jy-out .rn-n').textContent, from: d.querySelector('.journey .st-from').textContent, atk: d.querySelector('.atk').innerText }; })()");
  check("cuenta: recorrido de dev-ci con 3 pasos, la política de origen de cada permiso y los roles concretos que alcanza", JSON.stringify(dev.steps) === '["iam:passrole","lambda:createfunction","lambda:invokefunction"]' && dev.roles === 2 && dev.adm && /^dev-ci ejecuta código con los permisos de lambda-admin-legacy \(administrador\)/.test(dev.out) && /^de /.test(dev.from), JSON.stringify(dev).slice(0, 300));
  check("cuenta: 'Qué haría un atacante' de dev-ci nombra Lambda, el rol lambda-admin-legacy y el impacto de administrador", /ejecuta en Lambda/.test(dev.atk) && /le asigna el rol lambda-admin-legacy/.test(dev.atk) && /acceso de administrador a toda la cuenta/.test(dev.atk), dev.atk.slice(0, 300));
  await selId("rrhh-altas");
  const rrhh = await ev("(() => { const d = document.getElementById('acc-detail'); return { rc: [...d.querySelectorAll('.journey .rc code')].map(c => c.textContent), self: !!d.querySelector('.journey .rc.self'), atk: d.innerText, count: d.querySelectorAll('.fi').length }; })()");
  check("cuenta: rrhh-altas (2 rutas) lista a ana.admin primero y a sí misma marcada; el atacante crea access keys para ana.admin", rrhh.count === 2 && rrhh.rc[0] === "ana.admin" && rrhh.rc.includes("rrhh-altas") && rrhh.self && /crea access keys nuevas para ana\.admin/.test(rrhh.atk), JSON.stringify(rrhh).slice(0, 300));
  await selId("guardia");
  check("cuenta: salto con condiciones marcado en el diagrama y aviso 'Hay condiciones en el camino'", await ev("(() => { const d = document.getElementById('acc-detail'); return !!d.querySelector('.route .re.cond') && /Hay condiciones en el camino/.test(d.innerText) && !!d.querySelector('.note.warn'); })()"));
  await selId("integracion-socio");
  check("cuenta: cuenta externa como origen del diagrama", await ev("(() => { const n = [...document.querySelectorAll('#acc-detail .route .rn')].map(x => x.querySelector('.rn-n').textContent); return JSON.stringify(n) === '[\"222222222222\",\"integracion-socio\"]'; })()"));
  await selId("legacy-abierto");
  check("cuenta: rol abierto a cualquier principal ('«*»') se distingue de la cuenta externa", /Cualquier principal de AWS/i.test(await detail()) && /cualquiera/i.test(await detail()));
  // expandir / contraer
  await selId("rrhh-altas");
  await ev("document.getElementById('acc-collapse').click()");
  const col = await ev("({ open: document.querySelectorAll('#acc-detail .fi.open').length, exp: [...document.querySelectorAll('#acc-detail .fi-h')].map(h => h.getAttribute('aria-expanded')) })");
  await ev("document.getElementById('acc-expand').click()");
  const exp = await ev("({ open: document.querySelectorAll('#acc-detail .fi.open').length, journeys: document.querySelectorAll('#acc-detail .journey').length })");
  check("cuenta: Contraer todo cierra las rutas (aria-expanded) y Expandir todo las abre con su detalle", col.open === 0 && col.exp.every(x => x === "false") && exp.open === 2 && exp.journeys === 2, JSON.stringify([col, exp]));

  // archivo real (con nombres hostiles) por el selector de archivos
  const hostileName = "<img src=x onerror=alert(1)>";
  const tmp = path.join(os.tmpdir(), "iamlens-e2e-cuenta.json");
  const accountFile = obj => fs.writeFileSync(tmp, JSON.stringify(obj));
  accountFile({ UserDetailList: [{ UserName: hostileName, Arn: "arn:aws:iam::111111111111:user/x", GroupList: [], AttachedManagedPolicies: [],
    UserPolicyList: [{ PolicyName: "<b>p</b>", PolicyDocument: { Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] } }] }], RoleDetailList: [], Policies: [] });
  await ev("document.getElementById('acc-clear').click()"); // vuelve al aviso
  await ev("document.getElementById('acc-ack').click()");
  const docNode = await send("DOM.getDocument", { depth: 0 });
  const inputNode = await send("DOM.querySelector", { nodeId: docNode.result.root.nodeId, selector: "#acc-file" });
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(900);
  const hostile = await ev("(() => { const r = document.getElementById('acc-results'); r.querySelector('#acc-expand') && r.querySelector('#acc-expand').click(); return { text: r.innerText, imgs: r.querySelectorAll('img').length, bold: r.querySelectorAll('b').length, name: document.querySelector('#acc-list .nm').textContent, chip: r.querySelector('.acc-sum .chip').textContent }; })()");
  check("cuenta: archivo real cargado; nombres y políticas del archivo se muestran como texto, no como HTML", hostile.imgs === 0 && hostile.name === hostileName && hostile.text.includes(hostileName) && hostile.text.includes("<b>p</b>") && !hostile.bold, JSON.stringify(hostile).slice(0, 300));
  // paginación: 120 identidades con hallazgos se muestran de a 50
  const many = [];
  for (let k = 0; k < 120; k++) many.push({ UserName: "u" + String(k).padStart(3, "0"), Arn: "arn:aws:iam::111111111111:user/u" + k, GroupList: [], AttachedManagedPolicies: [],
    UserPolicyList: [{ PolicyName: "p", PolicyDocument: { Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] } }] });
  accountFile({ UserDetailList: many, RoleDetailList: [], Policies: [] });
  await ev("document.getElementById('acc-clear').click()"); await ev("document.getElementById('acc-ack').click()");
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(1500);
  const pageInfo = async () => ev("({ ids: document.querySelectorAll('#acc-list .idr').length, more: document.getElementById('acc-more').hidden ? '' : document.getElementById('acc-more').textContent, showing: document.getElementById('acc-showing').textContent })");
  const p1 = await pageInfo();
  await ev("document.getElementById('acc-more').click()"); const p2 = await pageInfo();
  await ev("document.getElementById('acc-more').click()"); const p3 = await pageInfo();
  check("cuenta: muestra de a 50 identidades con 'Mostrar más'", p1.ids === 50 && /quedan 70/.test(p1.more) && p2.ids === 100 && p3.ids === 120 && p3.more === "" && /120 de 120/.test(p3.showing), JSON.stringify([p1, p2, p3]));
  const pq = await ev("(() => { const q = document.getElementById('acc-q'); q.value = 'u11'; q.dispatchEvent(new Event('input')); return document.querySelectorAll('#acc-list .idr').length; })()");
  check("cuenta: la búsqueda recorre todas las identidades, no solo las visibles", pq === 10, String(pq));
  fs.writeFileSync(tmp, '{"Statement": []}');
  await ev("document.getElementById('acc-clear').click()"); await ev("document.getElementById('acc-ack').click()");
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(700);
  const badFile = await ev("({ err: !document.getElementById('acc-err').hidden ? document.getElementById('acc-err').innerText : '', res: document.getElementById('acc-results').hidden, intake: !document.getElementById('acc-intake').hidden })");
  check("cuenta: archivo con otra forma -> error claro, sin resultados anteriores y se vuelve al aviso", /get-account-authorization-details/.test(badFile.err) && badFile.res && badFile.intake, JSON.stringify(badFile));
  fs.rmSync(tmp, { force: true });
  await ev("document.getElementById('acc-example').click()"); await sleep(700);
  await ev("document.getElementById('acc-clear').click()");
  st = await accState();
  const emptied = await ev("document.getElementById('acc-results').innerHTML === '' && document.getElementById('acc-file').value === ''");
  check("cuenta: 'Cerrar archivo' borra todo de memoria y vuelve a pedir el reconocimiento", st.intake && st.gate && !st.ack && st.fileOff && !st.res && emptied, JSON.stringify(st));
  const reqs2 = events.filter(e => e.method === "Network.requestWillBeSent").map(e => e.params.request.url);
  const external2 = reqs2.filter(u => !u.startsWith(ORIGIN + "/") && !u.startsWith("data:") && !u.startsWith("about:"));
  check("cero peticiones fuera del origen tras usar todos los modos (con un plan y un archivo de cuenta)", external2.length === 0, external2.join(" , "));
  check("sin almacenamiento local, de sesión ni cookies", await ev("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''"));

  // --- tema: sigue al sistema al entrar, el interruptor cambia solo la sesión, y no se guarda
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });
  await send("Page.navigate", { url: SITE }); await sleep(1500);
  const t1 = await ev("({ theme: document.documentElement.dataset.theme, bg: getComputedStyle(document.body).backgroundColor, meta: document.querySelector('meta[name=theme-color]').content, pressed: document.getElementById('theme-light').getAttribute('aria-pressed') })");
  check("tema: con el sistema en claro la página arranca clara (sin parpadeo: lo fija un script en <head>)", t1.theme === "light" && t1.bg === "rgb(247, 248, 251)" && t1.meta === "#F7F8FB" && t1.pressed === "true", JSON.stringify(t1));
  await ev("document.getElementById('theme-dark').click()"); await sleep(450); // la hoja anima el fondo ~200 ms
  const t2 = await ev("({ theme: document.documentElement.dataset.theme, bg: getComputedStyle(document.body).backgroundColor, ls: localStorage.length + sessionStorage.length })");
  check("tema: el interruptor pasa a oscuro y no escribe nada en el navegador", t2.theme === "dark" && t2.bg === "rgb(11, 15, 26)" && t2.ls === 0, JSON.stringify(t2));
  await send("Page.navigate", { url: SITE }); await sleep(1500);
  check("tema: al recargar vuelve a seguir al sistema (la elección no se guarda)", await ev("document.documentElement.dataset.theme") === "light");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await send("Page.navigate", { url: SITE }); await sleep(1500);
  // contraste real (WCAG) de pares clave en ambos temas, calculado sobre los colores renderizados
  const contrast = await ev(`(() => {
    const lum = c => { const m = c.match(/[\\d.]+/g).map(Number); const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(m[0]) + 0.7152 * f(m[1]) + 0.0722 * f(m[2]); };
    const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
    const out = {};
    for (const th of ["dark", "light"]) {
      document.documentElement.dataset.theme = th; document.body.style.transition = "none"; void document.body.offsetWidth;
      const probe = (cls, extra) => { const e = document.createElement("span"); e.className = cls; document.body.appendChild(e); const cs = getComputedStyle(e); const r = [cs.color, cs.backgroundColor === "rgba(0, 0, 0, 0)" ? getComputedStyle(document.body).backgroundColor : cs.backgroundColor]; e.remove(); return r; };
      const pairs = { texto: [getComputedStyle(document.body).color, getComputedStyle(document.body).backgroundColor] };
      ["sev critical", "sev high", "sev medium", "sev none", "sev ok", "sev admin", "eff Allow", "eff Deny", "cell on list", "cell on read", "cell on write", "cell on perm", "cell on tag"].forEach(c => { pairs[c] = probe(c); });
      const v = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
      const bg = getComputedStyle(document.body).backgroundColor, s1 = v("--s1");
      const hex = h => { h = h.replace("#", ""); return "rgb(" + [0, 2, 4].map(i => parseInt(h.substr(i, 2), 16)).join(",") + ")"; };
      pairs["fg2 sobre bg"] = [hex(th === "dark" ? "#BCC5D4" : "#3E4757"), bg];
      pairs["fg3 sobre bg"] = [hex(th === "dark" ? "#8995A8" : "#5D6878"), bg];
      pairs["acc-ink sobre bg"] = [hex(th === "dark" ? "#FFB590" : "#C4471A"), bg];
      pairs["enlace sobre bg"] = [hex(th === "dark" ? "#8FB2FF" : "#0045BF"), bg];
      out[th] = Object.fromEntries(Object.entries(pairs).map(([k, [fg, b]]) => [k, +ratio(fg, b).toFixed(2)]));
    }
    document.documentElement.dataset.theme = "dark";
    return out;
  })()`);
  const low = Object.entries(contrast).flatMap(([th, o]) => Object.entries(o).filter(([k, r]) => r < 4.5).map(([k, r]) => th + " · " + k + " = " + r + ":1"));
  check("contraste mínimo 4,5:1 en ambos temas (texto, severidades, niveles de blast radius, enlaces)", low.length === 0, low.join(" | "));

  // --- responsive: sin desborde horizontal a 1440, 1024, 768 y 390 px, con resultados en cada modo
  const widths = [[1440, 900, false], [1024, 800, false], [768, 1000, false], [390, 844, true]];
  const overflow = [];
  for (const [w, h, m] of widths) {
    await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: m });
    await send("Page.navigate", { url: SITE }); await sleep(1100);
    await ev("document.querySelector('#ed-policy [data-a=sample]').click()"); await sleep(700);
    const scan = async label => { const o = await ev("(() => { const de = document.documentElement; const bad = [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.right > de.clientWidth + 1 && !e.closest('.ed-body, .mx, .route, .term pre, .ws-tabs, .idl-list, .journey, .steps') && getComputedStyle(e).position !== 'fixed' && !e.closest('.sr-only') && !e.classList.contains('sr-only') && !e.classList.contains('skip'); }).slice(0, 3).map(e => e.tagName + '.' + e.className); return { dx: de.scrollWidth - de.clientWidth, bad }; })()"); if (o.dx > 0 || o.bad.length) overflow.push(w + "px " + label + ": dx=" + o.dx + " " + o.bad.join(",")); };
    for (const t of ["risk", "cond", "blast"]) { await ev("document.getElementById('tab-" + t + "').click()"); await scan("política/" + t); }
    await ev("document.getElementById('mode-tab-diff').click()"); await ev("document.querySelector('#ed-diff-a [data-a=sample]').click()"); await sleep(600); await scan("diff");
    await ev("document.getElementById('mode-tab-plan').click()"); await ev("document.querySelector('#ed-plan [data-a=sample]').click()"); await sleep(700);
    await ev("(() => { const b = document.querySelector('#plan-body .fi-h[data-key^=\"r|\"]'); if (b) b.click(); })()"); await sleep(200); await scan("plan");
    await ev("document.getElementById('mode-tab-account').click()"); await scan("cuenta/aviso");
    await ev("document.getElementById('acc-ack').click()"); await ev("document.getElementById('acc-example').click()"); await sleep(700); await scan("cuenta/resultados");
  }
  check("responsive: sin desborde horizontal de la página a 1440, 1024, 768 y 390 px en los cuatro modos", overflow.length === 0, overflow.join(" | "));
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });
  const mobileNav = await (async () => { await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true }); await send("Page.navigate", { url: SITE }); await sleep(1000);
    return ev("(() => { const tabs = [...document.querySelectorAll('#ws-modes [role=tab]')]; return { hints: tabs.every(t => getComputedStyle(t.querySelector('.m-t')).display === 'none'), names: tabs.every(t => t.getAttribute('aria-label')), small: tabs.every(t => t.getBoundingClientRect().height >= 32 && t.getBoundingClientRect().width >= 36), taFont: getComputedStyle(document.querySelector('#ed-policy textarea')).fontSize }; })()"); })();
  check("móvil (390 px): el selector de modo queda solo con íconos (con nombre accesible) y el editor usa 16 px para evitar el zoom de iOS", mobileNav.hints && mobileNav.names && mobileNav.small && mobileNav.taFont === "16px", JSON.stringify(mobileNav));
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });

  // --- página "Usar en tu CI"
  await send("Page.navigate", { url: ORIGIN + "/ci.html" }); await sleep(1200);
  const ciP = await ev("({ h1: document.querySelector('h1').textContent, terms: document.querySelectorAll('.term').length, ext: [...document.querySelectorAll('a[href^=http]')].every(a => /noopener/.test(a.rel) && a.target === '_blank'), docs: ['docs/cli.md', 'docs/github-actions.md', 'docs/otros-ci.md'].every(d => document.querySelector('a[href$=\"' + d + '\"]')), theme: document.documentElement.dataset.theme, dx: document.documentElement.scrollWidth - document.documentElement.clientWidth })");
  check("CI: la página explica terminal, GitHub Actions y otros CI, enlaza las tres guías y no desborda", /Usar IAM Lens en tu CI/.test(ciP.h1) && ciP.terms === 3 && ciP.ext && ciP.docs && !!ciP.theme && ciP.dx <= 0, JSON.stringify(ciP));
  await send("Browser.grantPermissions", { origin: ORIGIN, permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"] });
  await ev("document.querySelector('[data-copy=cmd-gha]').click()"); await sleep(300);
  check("CI: Copiar copia el bloque de GitHub Actions", /uses: gerardokaztro\/iam-lens@<sha>/.test(await ev("(async () => { try { return await navigator.clipboard.readText(); } catch (e) { return 'ERR'; } })()")));
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await send("Page.navigate", { url: ORIGIN + "/ci.html" }); await sleep(900);
  check("CI: sin desborde a 390 px", await ev("document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0);
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });
  const ciProblems = events.filter(e => (e.method === "Log.entryAdded" && ["error", "warning"].includes(e.params.entry.level)) || e.method === "Runtime.exceptionThrown");
  check("CI: sin errores de consola ni de CSP", ciProblems.length === 0, ciProblems.map(p => JSON.stringify(p.params).slice(0, 250)).join(" | "));
  await send("Page.navigate", { url: SITE }); await sleep(1000);
  check("barra superior y pie enlazan a 'Usar en tu CI'", await ev("!!document.querySelector('.top-links a[href=\"ci.html\"]') && !!document.querySelector('#credits a[href=\"ci.html\"]')"));

  // --- página de licencias (comparte la hoja de estilos; no tiene scripts propios salvo el del tema)
  await send("Page.navigate", { url: ORIGIN + "/third-party-notices.html" }); await sleep(1200);
  const lic = await ev("({ h1: document.querySelector('h1').textContent, sections: document.querySelectorAll('section').length, font: getComputedStyle(document.body).fontFamily.slice(0, 20), theme: document.documentElement.dataset.theme, dx: document.documentElement.scrollWidth - document.documentElement.clientWidth })");
  check("licencias: la página generada sigue legible con la hoja nueva (fuentes, tema, sin desborde)", /Licencias/.test(lic.h1) && lic.sections >= 5 && /Poppins/.test(lic.font) && !!lic.theme && lic.dx <= 0, JSON.stringify(lic));
  const licProblems = events.filter(e => (e.method === "Log.entryAdded" && ["error", "warning"].includes(e.params.entry.level)) || e.method === "Runtime.exceptionThrown");
  check("licencias: sin errores de consola ni de CSP", licProblems.length === 0, licProblems.map(p => JSON.stringify(p.params).slice(0, 250)).join(" | "));

  const late = events.filter(e => e.method === "Runtime.exceptionThrown" || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error"));
  check("sin excepciones durante el uso", late.length === 0, late.map(p => JSON.stringify(p.params).slice(0, 300)).join(" | "));

  console.log("OK (" + out.ok.length + ")\n  " + out.ok.join("\n  "));
  if (out.fail.length) console.log("\nFALLAS (" + out.fail.length + ")\n  " + out.fail.join("\n  "));
  ws.close(); chrome.kill(); if (srv) srv.close();
  try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) { /* ignorar */ }
  process.exit(out.fail.length ? 1 : 0);
})().catch(e => { console.error("ERROR E2E:", e.message); process.exit(2); });
