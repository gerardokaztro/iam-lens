// E2E con Chrome headless real via DevTools Protocol (WebSocket nativo de Node 22). Sin dependencias.
const { spawn } = require("child_process");
const http = require("http");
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
    if (r.result.exceptionDetails) throw new Error(JSON.stringify(r.result.exceptionDetails.exception || r.result.exceptionDetails));
    return r.result.result.value;
  };
  await send("Runtime.enable"); await send("Log.enable"); await send("Page.enable"); await send("Network.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 2000, deviceScaleFactor: 1, mobile: false });
  await send("Page.navigate", { url: SITE });
  await sleep(process.env.IAM_LENS_URL ? 8000 : 2500);

  const out = { ok: [], fail: [] };
  const check = (name, cond, extra) => (cond ? out.ok : out.fail).push(name + (extra && !cond ? " :: " + extra : ""));

  // --- carga: sin errores de consola / CSP / red
  const problems = events.filter(e =>
    e.method === "Runtime.exceptionThrown" ||
    (e.method === "Log.entryAdded" && ["error", "warning"].includes(e.params.entry.level)) ||
    (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") ||
    e.method === "Network.loadingFailed");
  check("carga sin errores de consola, CSP ni red", problems.length === 0, problems.map(p => JSON.stringify(p.params).slice(0, 300)).join(" | "));
  check("datos embebidos presentes", await ev("!!(window.IAMLensData && IAMLensData.accessLevels && IAMLensData.privesc)"));
  check("contador del subtitulo = patrones del dato", await ev("document.getElementById('a-count').textContent === String(IAMLensData.privesc.patterns.length)"));
  check("navbar: enlace al blog roadtocloudsec.la con nombre accesible", await ev("(() => { const a = document.querySelector('.nav a[href=\"https://roadtocloudsec.la/\"]'); return !!a && a.target === '_blank' && /noopener/.test(a.rel) && a.getAttribute('aria-label') === 'Blog Road to CloudSec'; })()"));
  check("footer: sin detalle de snapshots (vive en la página de licencias)", await ev("!document.getElementById('credits-snapshot') && document.querySelectorAll('footer p').length === 2"));
  check("footer: enlaces a las 4 fuentes + licencias", await ev("['salesforce/policy_sentry','pathfinding.cloud','gebalamariusz/cloud-audit','RhinoSecurityLabs/pacu','third-party-notices.html'].every(h => document.querySelector('#credits a[href*=\"'+h+'\"]'))"));
  check("footer: enlaces externos con noopener y _blank", await ev("[...document.querySelectorAll('footer a[href^=http]')].every(a => /noopener/.test(a.rel) && a.target==='_blank')"));

  const reqs = events.filter(e => e.method === "Network.requestWillBeSent").map(e => e.params.request.url);
  const external = reqs.filter(u => !u.startsWith(ORIGIN + "/") && !u.startsWith("data:") && !u.startsWith("about:"));
  check("cero peticiones fuera del propio origen (" + reqs.length + " en total)", external.length === 0, external.join(" , "));

  // --- Blast radius: flujo real por la UI
  const blast = policy => ev("(() => { document.querySelector('[data-tab=blast]').click(); document.getElementById('b-input').value=" + JSON.stringify(JSON.stringify(policy)) + "; document.getElementById('b-run').click(); return { err: document.getElementById('b-err').style.display==='block' ? document.getElementById('b-err').textContent : '', html: document.getElementById('b-results').innerText }; })()");
  let r = await blast({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "s3:GetObject", "ec2:CreateTags", "s3:Get*", "nope:Thing"], Resource: "*" }] });
  check("blast: sin error", !r.err, r.err);
  check("blast: PassRole = Permisos x1 y Tagging aparece", /Permisos ×1/.test(r.html) && /Tagging ×1/.test(r.html), r.html.replace(/\s+/g, " ").slice(0, 400));
  check("blast: 'Sin clasificar' lista nope:thing", /Sin clasificar ×1/.test(r.html) && /nope:thing/.test(r.html), r.html.replace(/\s+/g, " ").slice(0, 400));
  r = await blast({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
  const M = await ev("IAMLensData.accessLevels.meta");
  check("blast: Action * -> totales reales del dato", [M.actions, M.counts["Permissions management"], M.services].every(n => r.html.includes(String(n))), r.html.replace(/\s+/g, " ").slice(0, 300));

  // --- Analizador: flujo real por la UI
  const analyze = policy => ev("(() => { document.querySelector('[data-tab=analyzer]').click(); document.getElementById('a-input').value=" + JSON.stringify(JSON.stringify(policy)) + "; document.getElementById('a-analyze').click(); return { err: document.getElementById('a-err').style.display==='block' ? document.getElementById('a-err').textContent : '', text: document.getElementById('a-results').innerText, links: [...document.querySelectorAll('#a-list .src a')].map(a => a.href), pills: [...document.querySelectorAll('#a-list .finding .pill')].map(p => p.textContent), src: [...document.querySelectorAll('#a-list .src')].map(e => e.textContent) }; })()");
  let a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] });
  check("analizador: ruta completa PassRole+RunInstances", /iam:PassRole \+ ec2:RunInstances/.test(a.text), a.text.replace(/\s+/g, " ").slice(0, 300));
  check("analizador: severidad tomada de cloud-audit", /Severidad: cloud-audit/.test(a.text), a.text.replace(/\s+/g, " ").slice(0, 300));
  check("analizador: enlaces de fuente a dominios esperados", a.links.length >= 3 && a.links.every(h => /^https:\/\/(pathfinding\.cloud\/paths\/aws\/|github\.com\/(gebalamariusz\/cloud-audit|RhinoSecurityLabs\/pacu)\/blob\/[0-9a-f]{40}\/)/.test(h)), a.links.join(" , "));
  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "batch:SubmitJob"], Resource: "*" }] });
  check("analizador: finding 'Sin severidad'", /Sin severidad/.test(a.text) && /ninguna fuente la define/.test(a.text), a.text.replace(/\s+/g, " ").slice(0, 300));
  a = await analyze({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
  check("analizador: Action * -> sin cascada de rutas", (a.text.match(/Statement: /g) || []).length === 1, a.text.replace(/\s+/g, " ").slice(0, 200));

  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["iam:CreateAccessKey"], Resource: "*" }] });
  check("analizador: CreateAccessKey = Alto, severidad atribuida a cloud-audit", JSON.stringify(a.pills) === '["Alto"]' && /Severidad: cloud-audit/.test(a.src.join(" ")), JSON.stringify(a.pills) + " " + a.src.join(" | "));
  a = await analyze({ Statement: [{ Effect: "Allow", Action: ["ec2:RunInstances"], Resource: "*" }] });
  check("analizador: aviso parcial (sin PassRole) = criterio de IAM Lens", /Medio/.test(a.text) && /Severidad: criterio de IAM Lens/.test(a.text), a.text.replace(/\s+/g, " ").slice(0, 300));

  // --- el texto pegado nunca se inserta como HTML
  const PAY = '<u id="inj-marker">X</u><img src=x onerror="window.__pwn=1">';
  const inj = await ev("(() => { const P = " + JSON.stringify(PAY) + "; const set = (id, v) => { document.getElementById(id).value = JSON.stringify(v); };" +
    "document.querySelector('[data-tab=diff]').click(); set('d-a', { Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] }); set('d-b', { Statement: [{ Effect: 'Allow', Action: ['s3:GetObject', P], Resource: '*' }] }); document.getElementById('d-run').click();" +
    "const d = !!document.querySelector('#d-results #inj-marker, #d-results img');" +
    "document.querySelector('[data-tab=cond]').click(); set('c-input', { Statement: [{ Effect: P, Action: P, Resource: P, Condition: { [P]: { [P]: P } } }] }); document.getElementById('c-run').click();" +
    "const c = !!document.querySelector('#c-results #inj-marker, #c-results img');" +
    "return { diff: d, cond: c, pwn: window.__pwn === 1, diffRendered: document.querySelectorAll('#d-results .diffline').length > 0, condText: document.getElementById('c-results').innerText.includes('<img') }; })()");
  check("diff: HTML pegado se muestra como texto, no se inserta", inj.diffRendered && !inj.diff && !inj.pwn, JSON.stringify(inj));
  check("condiciones: HTML pegado se muestra como texto, no se inserta", inj.condText && !inj.cond && !inj.pwn, JSON.stringify(inj));

  // --- las otras pestanas siguen funcionando
  check("diff y condiciones: ejemplos corren sin error", await ev("(() => { document.getElementById('d-example').click(); document.getElementById('d-run').click(); document.getElementById('c-example').click(); document.getElementById('c-run').click(); return document.getElementById('d-results').style.display==='block' && document.getElementById('c-results').style.display==='block'; })()"));
  // Un error al re-ejecutar no debe dejar en pantalla los resultados de la política anterior.
  const stale = await ev("(() => { const out = {}; const valid = JSON.stringify({Statement:[{Effect:'Allow',Action:'s3:GetObject',Resource:'*'}]});" +
    "[['analyzer','a-input','a-analyze','a-results','a-err'],['blast','b-input','b-run','b-results','b-err'],['cond','c-input','c-run','c-results','c-err']].forEach(([tab,i,run,res,err]) => {" +
    " document.querySelector('[data-tab='+tab+']').click(); document.getElementById(i).value = valid; document.getElementById(run).click();" +
    " const shown = document.getElementById(res).style.display === 'block'; document.getElementById(i).value = '{ roto'; document.getElementById(run).click();" +
    " out[tab] = shown && document.getElementById(err).style.display === 'block' && document.getElementById(res).style.display === 'none'; });" +
    " document.querySelector('[data-tab=diff]').click(); document.getElementById('d-example').click(); document.getElementById('d-run').click();" +
    " const shown = document.getElementById('d-results').style.display === 'block'; document.getElementById('d-b').value = '{ roto'; document.getElementById('d-run').click();" +
    " out.diff = shown && document.getElementById('d-err').style.display === 'block' && document.getElementById('d-results').style.display === 'none'; return out; })()");
  check("error al re-ejecutar oculta los resultados anteriores (4 pestañas)", Object.values(stale).length === 4 && Object.values(stale).every(Boolean), JSON.stringify(stale));
  // --- Modo cuenta: aviso obligatorio, carga real de archivo y escape de nombres del archivo
  const accState = () => ev("(() => ({ gate: !document.getElementById('acc-gate').hidden, strip: !document.getElementById('acc-strip').hidden, ack: document.getElementById('acc-ack').checked, fileOff: document.getElementById('acc-file').disabled, exOff: document.getElementById('acc-example').disabled, res: document.getElementById('acc-results').style.display === 'block' }))()");
  await ev("document.querySelector('[data-tab=account]').click()");
  let st = await accState();
  check("cuenta: al entrar solo se ve el aviso; carga y ejemplo deshabilitados", st.gate && !st.strip && !st.ack && st.fileOff && st.exOff, JSON.stringify(st));
  // El comando se ve como código, no desborda el aviso (ni en móvil) y se copia completo.
  const cmdWant = "aws iam get-account-authorization-details --output json --query '{\n    UserDetailList: UserDetailList,";
  const cmdInfo = async () => ev("(() => { const g = document.getElementById('acc-gate'), pre = document.querySelector('#acc-gate .acc-cmd pre'); return { code: document.getElementById('acc-cmd-code').textContent, inPre: !!pre, gateOverflow: g.scrollWidth - g.clientWidth, pageOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, copy: !!document.getElementById('acc-copy') }; })()");
  let ci = await cmdInfo();
  check("cuenta: el comando está en un bloque de código con botón Copiar y no desborda el aviso", ci.inPre && ci.copy && ci.code.startsWith(cmdWant) && ci.code.endsWith("}' > cuenta.json") && ci.gateOverflow <= 0, JSON.stringify(ci).slice(0, 300));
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
  check("cuenta: Copiar pone en el portapapeles el comando exacto", copied.label === "Copiado" && copied.clip === ci.code, JSON.stringify(copied).slice(0, 200));
  check("todos los scripts y estilos propios se piden con ?v=<hash> (evita mezclar versiones en caché)", await ev("[...document.querySelectorAll('script[src], link[rel=stylesheet]')].every(e => /\\?v=[0-9a-f]{10}$/.test(e.getAttribute('src') || e.getAttribute('href')))"));
  await ev("(() => { const c = document.getElementById('acc-ack'); c.click(); })()");
  st = await accState();
  check("cuenta: al marcar la casilla, el aviso se reduce a la franja y se habilita la carga", !st.gate && st.strip && st.ack && !st.fileOff && !st.exOff, JSON.stringify(st));
  await ev("document.getElementById('acc-example').click()");
  await sleep(600);
  // Vista compacta: cada hallazgo es una fila cerrada; el detalle se arma al abrirla.
  const compact = await ev("(() => { const rows = [...document.querySelectorAll('#acc-list details.acc-f')]; const h = rows.map(r => r.getBoundingClientRect().height); return { n: rows.length, open: rows.filter(r => r.open).length, filled: rows.filter(r => r.querySelector('.acc-fb').firstChild).length, maxH: Math.max(...h), dev: (rows.find(r => r.closest('.acc-id').dataset.name === 'dev-ci') || {}).innerText }; })()");
  check("cuenta: hallazgos en filas cerradas de una línea, sin detalle armado", compact.n === 8 && compact.open === 0 && compact.filled === 0 && compact.maxH < 70, JSON.stringify(compact).slice(0, 300));
  check("cuenta: sin 'Mostrar más' visible cuando no queda nada por mostrar", await ev("getComputedStyle(document.getElementById('acc-more')).display === 'none'"));
  check("cuenta: la fila resume severidad, título y a dónde llega", /Crítico/.test(compact.dev) && /lambda-admin-legacy/.test(compact.dev) && /acceso total/.test(compact.dev), compact.dev);
  const opened = await ev("(() => { const d = document.querySelector('#acc-list details.acc-f'); d.open = true; return new Promise(r => setTimeout(() => r(!!d.querySelector('.acc-fb .atk')), 100)); })()");
  check("cuenta: abrir una fila arma su detalle (recorrido y atacante)", opened);
  const filt = await ev("(() => { const c = document.querySelector('.acc-chip[data-sev=crit]'); c.click(); const after = [...document.querySelectorAll('#acc-list details.acc-f')].map(d => d.classList.contains('crit')); c.click(); return { pressed: c.getAttribute('aria-pressed'), n: after.length, anyCrit: after.some(Boolean), back: document.querySelectorAll('#acc-list details.acc-f').length }; })()");
  check("cuenta: el filtro de severidad oculta y vuelve a mostrar los críticos", filt.n === 4 && !filt.anyCrit && filt.back === 8 && filt.pressed === "true", JSON.stringify(filt));
  await ev("document.getElementById('acc-expand').click()");
  await sleep(300);
  check("cuenta: Expandir todo abre todas las filas con su detalle", await ev("[...document.querySelectorAll('#acc-list details.acc-f')].every(d => d.open && d.querySelector('.acc-fb .atk'))"));
  const accText = () => ev("document.getElementById('acc-results').innerText");
  let at = await accText();
  check("cuenta: la cuenta de ejemplo muestra ruta repartida, Direct, Chain, Wildcard y cuenta externa",
    /dev-ci/.test(at) && /grupo developers/.test(at) && /Puede asumir un rol administrador/.test(at) && /encadenando roles/.test(at) &&
    /Cualquier principal de AWS/.test(at) && /cuenta externa puede asumir/.test(at) && /Ya tienen acceso total \(4\)/.test(at), at.replace(/\s+/g, " ").slice(0, 400));
  // Diagrama de la ruta en cada hallazgo.
  const routes = await ev("(() => { const ids = [...document.querySelectorAll('#acc-results .acc-id')]; const pick = n => ids.find(s => s.dataset.name === n); const nodes = s => [...s.querySelectorAll('.route .rn')].map(n => n.querySelector('.rn-n').textContent); return { allHave: [...document.querySelectorAll('#acc-results .finding')].every(f => f.querySelector('.route .route-flow .rn, .journey .steps .st')), chain: nodes(pick('soporte')), chainAdminLast: pick('soporte').querySelector('.route .rn:last-child').classList.contains('rn-admin'), devOutcome: pick('dev-ci').querySelector('.journey .jy-out .rn-n').textContent, devSteps: [...pick('dev-ci').querySelectorAll('.journey .st .st-a code')].map(c => c.textContent), devRoles: [...pick('dev-ci').querySelectorAll('.journey .st')][0].querySelectorAll('.rc').length, devAdminChip: !!pick('dev-ci').querySelector('.journey .rc.adm code'), rrhh: [...pick('rrhh-altas').querySelectorAll('.journey .rc code')].map(c => c.textContent), rrhhSelf: !!pick('rrhh-altas').querySelector('.journey .rc.self'), condEdge: !!pick('guardia').querySelector('.route .re.cond'), ext: nodes(pick('integracion-socio')) }; })()");
  check("cuenta: cada hallazgo trae el diagrama de su ruta", routes.allHave, JSON.stringify(routes));
  check("cuenta: diagrama de cadena soporte -> ops-lectura -> deploy-pipeline (admin)", JSON.stringify(routes.chain) === '["soporte","ops-lectura","deploy-pipeline"]' && routes.chainAdminLast, JSON.stringify(routes.chain));
  check("cuenta: recorrido de dev-ci con 3 pasos y el rol concreto que alcanza", JSON.stringify(routes.devSteps) === '["iam:passrole","lambda:createfunction","lambda:invokefunction"]' && routes.devRoles === 2 && routes.devAdminChip && routes.devOutcome.startsWith("dev-ci ejecuta código con los permisos de lambda-admin-legacy (administrador)"), JSON.stringify([routes.devSteps, routes.devRoles, routes.devOutcome]));
  check("cuenta: recorrido de rrhh-altas lista los usuarios al alcance, con el administrador primero y ella misma marcada", routes.rrhh[0] === "ana.admin" && routes.rrhh.includes("rrhh-altas") && routes.rrhhSelf, JSON.stringify(routes.rrhh));
  check("cuenta: salto con condiciones marcado en el diagrama; cuenta externa como origen", routes.condEdge && JSON.stringify(routes.ext) === '["222222222222","integracion-socio"]', JSON.stringify([routes.condEdge, routes.ext]));
  // "Qué haría un atacante": en cada hallazgo, con los nombres reales de la cuenta.
  const atk = await ev("(() => { const ids = [...document.querySelectorAll('#acc-results .acc-id')]; const t = n => { const s = ids.find(x => x.dataset.name === n); return s ? [...s.querySelectorAll('.atk')].map(a => a.innerText).join(' ### ') : ''; }; return { all: [...document.querySelectorAll('#acc-results .finding')].every(f => f.querySelector('.atk ol li') && f.querySelector('.atk .atk-imp')), dev: t('dev-ci'), soporte: t('soporte'), rrhh: t('rrhh-altas'), links: [...document.querySelectorAll('#acc-results .atk a')].map(a => a.href) }; })()");
  check("cuenta: cada hallazgo trae 'Qué haría un atacante' con pasos e impacto", atk.all, JSON.stringify(atk).slice(0, 300));
  check("cuenta: atacante de dev-ci nombra Lambda, el rol lambda-admin-legacy y el impacto de administrador", /ejecuta en Lambda/.test(atk.dev) && /le asigna el rol lambda-admin-legacy/.test(atk.dev) && /acceso de administrador a toda la cuenta/.test(atk.dev), atk.dev.slice(0, 400));
  check("cuenta: atacante de soporte recorre ops-lectura y deploy-pipeline; rrhh-altas apunta a ana.admin", /Asume el rol ops-lectura[\s\S]*Asume el rol deploy-pipeline/.test(atk.soporte) && /crea access keys nuevas para ana\.admin/.test(atk.rrhh), (atk.soporte + " || " + atk.rrhh).slice(0, 400));
  check("cuenta: los enlaces del bloque van a pathfinding.cloud", atk.links.length > 0 && atk.links.every(h => /^https:\/\/pathfinding\.cloud\/paths\/aws\//.test(h)), atk.links.join(" , "));
  const shown = await ev("(() => { const q = document.getElementById('acc-q'); q.value = 'soporte'; q.dispatchEvent(new Event('input')); return [...document.querySelectorAll('.acc-id')].filter(s => !s.hidden).map(s => s.dataset.name); })()");
  check("cuenta: el buscador filtra por identidad", JSON.stringify(shown) === '["soporte"]', JSON.stringify(shown));
  const hostileName = "<img src=x onerror=alert(1)>";
  const tmp = path.join(os.tmpdir(), "iamlens-e2e-cuenta.json");
  fs.writeFileSync(tmp, JSON.stringify({ UserDetailList: [{ UserName: hostileName, Arn: "arn:aws:iam::111111111111:user/x", GroupList: [], AttachedManagedPolicies: [],
    UserPolicyList: [{ PolicyName: "<b>p</b>", PolicyDocument: { Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] } }] }], RoleDetailList: [], Policies: [] }));
  const docNode = await send("DOM.getDocument", { depth: 0 });
  const inputNode = await send("DOM.querySelector", { nodeId: docNode.result.root.nodeId, selector: "#acc-file" });
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(800);
  await ev("document.getElementById('acc-expand').click()");
  await sleep(200);
  const hostile = await ev("(() => { const r = document.getElementById('acc-results'); return { text: r.innerText, imgs: r.querySelectorAll('img').length, bold: r.querySelectorAll('b').length }; })()");
  check("cuenta: archivo real cargado y nombres del archivo mostrados como texto", hostile.imgs === 0 && hostile.bold === 0 && hostile.text.includes(hostileName) && hostile.text.includes("<b>p</b>"), JSON.stringify(hostile).slice(0, 300));
  // Paginación: 120 identidades con hallazgos se muestran de a 50.
  const many = [];
  for (let k = 0; k < 120; k++) many.push({ UserName: "u" + String(k).padStart(3, "0"), Arn: "arn:aws:iam::111111111111:user/u" + k, GroupList: [], AttachedManagedPolicies: [],
    UserPolicyList: [{ PolicyName: "p", PolicyDocument: { Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] } }] });
  fs.writeFileSync(tmp, JSON.stringify({ UserDetailList: many, RoleDetailList: [], Policies: [] }));
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(1200);
  const pageInfo = async () => ev("({ ids: document.querySelectorAll('#acc-list .acc-id').length, more: getComputedStyle(document.getElementById('acc-more')).display === 'none' ? '' : document.getElementById('acc-more').textContent, showing: document.getElementById('acc-showing').textContent })");
  const p1 = await pageInfo();
  await ev("document.getElementById('acc-more').click()"); const p2 = await pageInfo();
  await ev("document.getElementById('acc-more').click()"); const p3 = await pageInfo();
  check("cuenta: muestra de a 50 identidades con 'Mostrar más'", p1.ids === 50 && /quedan 70/.test(p1.more) && p2.ids === 100 && p3.ids === 120 && p3.more === "" && /120 de 120/.test(p3.showing), JSON.stringify([p1, p2, p3]));
  const pq = await ev("(() => { const q = document.getElementById('acc-q'); q.value = 'u11'; q.dispatchEvent(new Event('input')); return document.querySelectorAll('#acc-list .acc-id').length; })()");
  check("cuenta: la búsqueda recorre todas las identidades, no solo las visibles", pq === 10, String(pq));
  fs.writeFileSync(tmp, '{"Statement": []}');
  await send("DOM.setFileInputFiles", { nodeId: inputNode.result.nodeId, files: [tmp] });
  await sleep(600);
  const bad = await ev("({ err: document.getElementById('acc-err').style.display === 'block' ? document.getElementById('acc-err').textContent : '', res: document.getElementById('acc-results').style.display })");
  check("cuenta: archivo con otra forma -> error claro y sin resultados anteriores", /get-account-authorization-details/.test(bad.err) && bad.res === "none", JSON.stringify(bad));
  fs.rmSync(tmp, { force: true });
  await ev("document.getElementById('acc-clear').click()");
  st = await accState();
  const emptied = await ev("document.getElementById('acc-results').innerHTML === '' && document.getElementById('acc-file').value === ''");
  check("cuenta: Limpiar borra todo y vuelve a pedir el reconocimiento", st.gate && !st.strip && !st.ack && st.fileOff && !st.res && emptied, JSON.stringify(st));
  const reqs2 = events.filter(e => e.method === "Network.requestWillBeSent").map(e => e.params.request.url);
  const external2 = reqs2.filter(u => !u.startsWith(ORIGIN + "/") && !u.startsWith("data:") && !u.startsWith("about:"));
  check("cuenta: cero peticiones fuera del origen con un archivo cargado", external2.length === 0, external2.join(" , "));
  check("cuenta: sin almacenamiento local ni de sesión", await ev("localStorage.length === 0 && sessionStorage.length === 0"));

  const late = events.filter(e => e.method === "Runtime.exceptionThrown" || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error"));
  check("sin excepciones durante el uso", late.length === 0, late.map(p => JSON.stringify(p.params).slice(0, 300)).join(" | "));

  console.log("OK (" + out.ok.length + ")\n  " + out.ok.join("\n  "));
  if (out.fail.length) console.log("\nFALLAS (" + out.fail.length + ")\n  " + out.fail.join("\n  "));
  ws.close(); chrome.kill(); if (srv) srv.close();
  try { fs.rmSync(profile, { recursive: true, force: true }); } catch (e) { /* ignorar */ }
  process.exit(out.fail.length ? 1 : 0);
})().catch(e => { console.error("ERROR E2E:", e.message); process.exit(2); });
