const assert = require("assert");
const { load, ENGINE } = require("./harness");
const { sb } = load(ENGINE.concat(["js/analyzer.js"]));
const { analyzeRisk, PRIVESC_PATTERNS } = sb.IAMLens.analyzer;
const pol = (...a) => ({ Statement: [{ Effect:"Allow", Action:a, Resource:"*" }] });
const titles = f => f.map(x => x.title);
const has = (f, re) => f.some(x => re.test(x.title));

// 0) integridad del dato
assert.strictEqual(PRIVESC_PATTERNS.length, 68);
const ids = PRIVESC_PATTERNS.map(p => p.id); assert.strictEqual(new Set(ids).size, ids.length, "ids repetidos");
PRIVESC_PATTERNS.forEach(p => { assert(["crit","high","med","na"].includes(p.sev), p.id); p.paths.forEach(pa => { assert(pa.req.length > 0 && pa.req.every(r => r === r.toLowerCase() && /^[a-z0-9-]+:[a-z0-9*?]+$/.test(r)), p.id + " " + pa.req); }); });
console.log("ok 0: 68 patrones, ids únicos, permisos normalizados");

// 1) AND dentro del camino: una sola mitad de una ruta NUEVA no dispara
assert.strictEqual(analyzeRisk(pol("ecs:RunTask")).length, 0, "ecs:RunTask solo no debe disparar");
let f = analyzeRisk(pol("iam:PassRole","ecs:RunTask"));
assert(f.some(x => x.title.includes("ecs:RunTask")), "PassRole + RunTask debe disparar ecs-008");
console.log("ok 1: ecs-008 requiere AMBOS permisos");

// 2) los 14 patrones propios siguen disparando igual que antes (misma semántica OR de acciones sueltas)
const legacy = {
  "iam:CreatePolicyVersion": /nueva versión de política/, "iam:SetDefaultPolicyVersion": /versión anterior/, "iam:CreateAccessKey": /access keys/,
  "iam:UpdateLoginProfile": /contraseña de consola/, "iam:AttachRolePolicy": /adjuntar políticas/, "iam:PutGroupPolicy": /política inline/,
  "iam:AddUserToGroup": /añadir usuarios a grupos/, "iam:UpdateAssumeRolePolicy": /trust policy/, "iam:PassRole": /PassRole presente|PassRole sin restricción/,
  "lambda:CreateFunction": /funciones Lambda/, "lambda:InvokeFunction": /funciones Lambda/, "ec2:RunInstances": /instancias EC2/,
  "cloudformation:CreateStack": /CloudFormation stacks/, "glue:UpdateDevEndpoint": /Glue Dev Endpoint/, "glue:CreateDevEndpoint": /Glue Dev Endpoint/,
  "datapipeline:CreatePipeline": /Data Pipelines/, "datapipeline:PutPipelineDefinition": /Data Pipelines/ };
Object.entries(legacy).forEach(([a, re]) => { const r = analyzeRisk(pol(a)); assert(has(r, re), "regresión: " + a + " -> " + titles(r).join(" | ")); });
console.log("ok 2: sin regresión en los 14 patrones propios (" + Object.keys(legacy).length + " disparadores)");

// 3) aviso parcial se suprime si la ruta completa dispara (sin duplicados)
f = analyzeRisk(pol("iam:PassRole","ec2:RunInstances"));
assert(!has(f, /Puede lanzar instancias EC2/), "el aviso parcial debe omitirse");
assert(f.some(x => x.title.includes("iam:PassRole + ec2:RunInstances")), "debe aparecer la ruta completa");
const full = f.find(x => x.title.includes("iam:PassRole + ec2:RunInstances"));
console.log("ok 3: ec2 -> ruta completa (sev=" + full.sev + ", sevBy=" + full.sevBy + ", fuentes=" + full.src.map(s=>s.key+":"+s.id).join(",") + ")");
assert.strictEqual(analyzeRisk(pol("ec2:RunInstances")).filter(x => /instancias EC2/.test(x.title)).length, 1, "sin PassRole el aviso parcial sigue");
// glue: UpdateDevEndpoint es un camino completo por sí solo; el aviso parcial de CreateDevEndpoint se suprime solo con PassRole
assert(has(analyzeRisk(pol("glue:UpdateDevEndpoint")), /Glue Dev Endpoint/));
f = analyzeRisk(pol("iam:PassRole","glue:CreateDevEndpoint"));
assert(!has(f, /Puede crear\/modificar un Glue Dev Endpoint/) && f.some(x => x.title.includes("glue:CreateDevEndpoint")));
console.log("ok 3b: supresión por camino (glue)");

// 4) comodines parciales: antes 'iam:Put*' no matcheaba nada
f = analyzeRisk(pol("iam:Put*"));
assert(has(f, /política inline/), "iam:Put* debe cubrir put*policy");
f = analyzeRisk(pol("iam:*"));
assert(f.length >= 10, "iam:* debe disparar muchas rutas, dispara " + f.length);
console.log("ok 4: iam:Put* ->", titles(analyzeRisk(pol("iam:Put*"))).length, "hallazgos; iam:* ->", f.length);

// 5) Action:"*" -> admin total y NO enumera 68 rutas redundantes
f = analyzeRisk(pol("*"));
assert.strictEqual(f.length, 1); assert(/acceso administrativo total/.test(f[0].title));
assert.strictEqual(analyzeRisk(pol("*:*")).length, 1);
console.log("ok 5: Action * -> 1 hallazgo (no 68 redundantes)");

// 6) fuentes: cada hallazgo de patrón trae sus referencias; severidad 'na' se mantiene sin inventar
f = analyzeRisk(pol("iam:PassRole","batch:SubmitJob"));
const b = f.find(x => x.title.includes("batch-002") || /batch:SubmitJob/.test(x.title));
assert(b && b.sev === "na" && b.src.length === 1 && b.src[0].key === "pf", JSON.stringify(b));
console.log("ok 6: batch-002 -> sev na, fuente", b.src[0].key + ":" + b.src[0].id);

// 7) Deny no cuenta; statement sin Allow no dispara
assert.strictEqual(analyzeRisk({ Statement:[{ Effect:"Deny", Action:["iam:PassRole","iam:CreatePolicyVersion"], Resource:"*" }] }).length, 0);

// 8) render completo, escapado y con enlaces solo a dominios esperados (se abre cada hallazgo: las fuentes viven en el detalle)
const { renderHtml, keyOf } = sb.IAMLens.analyzer;
const hostile = pol("iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction","<img src=x onerror=alert(1)>:x");
const hostileFindings = analyzeRisk(hostile);
let html = "";
hostileFindings.forEach(x => { html += renderHtml(hostileFindings, hostile, { open: keyOf(x) }); });
assert(hostileFindings.length > 0 && html.includes("fi-b"), "el render no abrió ningún detalle: la prueba no es válida");
assert(!/<img |<script/i.test(html), "HTML sin escapar");
const hrefs = (html.match(/href="([^"]+)"/g) || []).map(h => h.slice(6, -1)).filter(h => h !== "#");
assert(hrefs.length > 0 && hrefs.every(h => /^https:\/\/(pathfinding\.cloud\/|github\.com\/(gebalamariusz\/cloud-audit|RhinoSecurityLabs\/pacu)\/)/.test(h)), hrefs.join("\n"));
assert(/rel="noopener noreferrer"/.test(html));
console.log("ok 8: render escapado; enlaces:", [...new Set(hrefs)].join(" , "));
// 9) campos para la interfaz: qué statements y acciones disparan cada hallazgo
const multi = { Statement: [
  { Sid: "A", Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], Resource: "*" },
  { Sid: "B", Effect: "Allow", Action: "s3:GetObject", Resource: "*" },
  { Sid: "C", Effect: "Allow", Action: "s3:*", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } },
  { Sid: "D", Effect: "Deny", Action: "iam:PassRole", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } } ] };
f = analyzeRisk(multi);
const lam = f.find(x => x.kind === "pattern" && /lambda:CreateFunction/.test(x.title));
assert(lam && JSON.stringify(lam.stmtIdx) === "[0]" && lam.actions.includes("iam:PassRole") && lam.actions.includes("lambda:CreateFunction"), JSON.stringify(lam));
assert(lam.conditional === false, "A no tiene Condition");
assert(/Deny con condición/.test(lam.denyNote), "el Deny con condición (statement D) no quita la ruta, pero se menciona");
const s3 = f.find(x => x.kind === "wildcard" && /s3:\*/.test(x.title));
assert(s3 && JSON.stringify(s3.stmtIdx) === "[2]" && JSON.stringify(s3.actions) === '["s3:*"]' && s3.conditional === true, JSON.stringify(s3));
assert(f.every(x => ["wildcard", "passrole", "pattern", "notaction"].includes(x.kind) && Array.isArray(x.stmtIdx) && Array.isArray(x.actions)), "todo hallazgo trae kind, stmtIdx y actions");
assert(f.every(x => !x.stmtIdx.includes(3)), "el Deny (statement D) nunca aporta a un hallazgo");
multi.Statement[3] = { Sid: "D", Effect: "Deny", Action: "iam:PassRole", Resource: "*" };
assert(!analyzeRisk(multi).some(x => /lambda:CreateFunction/.test(x.title)), "un Deny sin condición sobre * quita iam:PassRole y cierra la ruta");
console.log("ok 9: stmtIdx/actions/conditional/denyNote por hallazgo");
// 10) el resumen cuenta por severidad real del repo (crit, high, med, na) y el render filtra
const counts = sb.IAMLens.analyzer.countBySev(f);
assert.strictEqual(counts.crit + counts.high + counts.med + counts.na, f.length);
const only = renderHtml(f, multi, { filter: "high" });
assert(!/class="sev critical"/.test(only) && /class="sev high"/.test(only), "el filtro por severidad debe ocultar el resto");
assert(/aria-pressed="true"[^>]*data-sev|data-sev="high" aria-pressed="true"/.test(only), "el filtro activo se marca con aria-pressed");
console.log("ok 10: conteo por severidad y filtro");
console.log("\nTODO OK (motor)");
