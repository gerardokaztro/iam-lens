// Motor de análisis de una política: sin regresiones respecto del analizador de la etapa 2 y reglas E2 a E5.
const assert = require("assert");
const { load } = require("./harness");
const files = ["js/shared.js", "js/data/access-levels.js", "js/data/privesc-patterns.js", "js/data/condition-keys.js",
               "js/engine/core.js", "js/engine/conditions.js", "js/engine/policy.js"];
const { sb } = load(files);
const P = sb.IAMLens.engine.policy;
// Analizador anterior, para comparar (mismo dato de patrones).
const old = load(["js/shared.js", "js/data/privesc-patterns.js", "../fixtures/legacy/analyzer.js"]).sb.IAMLens.analyzer.analyzeRisk;
const pol = (...a) => ({ Statement: [{ Effect: "Allow", Action: a, Resource: "*" }] });
const titles = f => Array.from(f, x => x.title).sort();
const find = (f, re) => Array.from(f).find(x => re.test(x.title));

// 1) sin regresión: mismas severidades y títulos que el analizador anterior en políticas sin Condition, Deny ni NotAction
const cases = [pol("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"), pol("iam:*"), pol("iam:Put*"), pol("*"), pol("*:*"),
  pol("ecs:RunTask"), pol("iam:PassRole", "ecs:RunTask"), pol("iam:PassRole", "ec2:RunInstances"), pol("ec2:RunInstances"), pol("glue:UpdateDevEndpoint"),
  pol("iam:PassRole", "glue:CreateDevEndpoint"), pol("iam:PassRole", "batch:SubmitJob"), pol("s3:*", "iam:CreatePolicyVersion"),
  { Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::1:role/x" }, { Effect: "Allow", Action: "lambda:*", Resource: "*" }] }];
cases.forEach(doc => {
  const a = old(doc), b = P.analyzeRisk(doc);
  assert.deepStrictEqual(titles(b), titles(a), JSON.stringify(doc));
  assert.deepStrictEqual(Array.from(b, x => x.sev).sort(), Array.from(a, x => x.sev).sort(), JSON.stringify(doc));
});
assert(P.analyzeRisk(pol("iam:*")).length >= 10);
console.log("ok 1: mismos hallazgos que el analizador anterior en", cases.length, "políticas");

// 2) campos nuevos: stmtIdx, scope, conditional
let f = P.analyzeRisk({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" },
  { Sid: "Pr", Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::111122223333:role/app-*" },
  { Effect: "Allow", Action: "lambda:CreateFunction", Resource: "*" }, { Effect: "Allow", Action: "lambda:InvokeFunction", Resource: "*" }] });
let lam = find(f, /lambda:CreateFunction/);
assert(lam, "debe disparar la ruta de Lambda");
assert(lam.stmtIdx.indexOf(1) !== -1 && lam.stmtIdx.indexOf(2) !== -1 && lam.stmtIdx.indexOf(0) === -1, "stmtIdx apunta a los statements que conceden la ruta");
assert.deepStrictEqual(Array.from(lam.scope), ["arn:aws:iam::111122223333:role/app-*"], "E5: Resource acotado se muestra, no quita el hallazgo");
assert.strictEqual(lam.conditional, false);
console.log("ok 2: stmtIdx y alcance (E5)");

// 3) E2: iam:PassedToService se evalúa contra el servicio del camino; otras condiciones -> condicionado
const withCond = cond => ({ Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: "*", Condition: cond },
  { Effect: "Allow", Action: ["lambda:CreateFunction", "lambda:InvokeFunction", "ec2:RunInstances"], Resource: "*" }] });
f = P.analyzeRisk(withCond({ StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } }));
assert(!find(f, /lambda:CreateFunction \+ lambda:InvokeFunction|iam:PassRole \+ lambda/), "PassRole limitado a EC2 no abre la ruta de Lambda");
const ec2 = find(f, /ec2:RunInstances/);
assert(ec2 && ec2.conditional === false, "PassRole a EC2 sí abre la ruta de EC2, sin condiciones pendientes");
f = P.analyzeRisk(withCond({ StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" }, Bool: { "aws:MultiFactorAuthPresent": "true" } }));
lam = Array.from(f).filter(x => /lambda/i.test(x.title) && x.kind === "pattern");
assert(lam.length && lam.every(x => x.conditional), "con otra condición el hallazgo queda condicionado");
assert(lam[0].conditions.some(c => c.key === "aws:MultiFactorAuthPresent"), "las condiciones del hallazgo vienen explicadas");
assert(!find(f, /PassRole sin restricción/), "PassRole con Condition no es 'sin restricción'");
f = P.analyzeRisk(withCond({ Bool: { "aws:SecureTransport": "true" } }));
assert(Array.from(f).filter(x => x.kind === "pattern" && /lambda/i.test(x.title)).every(x => x.conditional));
console.log("ok 3: E2 (iam:PassedToService evaluado; resto, condicionado)");

// 4) E3: Deny sin condición sobre "*" quita la acción; otros Deny se mencionan
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", Action: "iam:*", Resource: "*" }, { Effect: "Deny", Action: "iam:CreatePolicyVersion", Resource: "*" }] });
assert(!find(f, /nueva versión de política/), "Deny incondicional quita iam:CreatePolicyVersion");
assert(find(f, /política inline/), "el resto de iam:* sigue");
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", Action: "iam:CreatePolicyVersion", Resource: "*" },
  { Effect: "Deny", Action: "iam:CreatePolicyVersion", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } }] });
const cpv = find(f, /nueva versión de política/);
assert(cpv && /Deny con condición/.test(cpv.denyNote) && /statement 1/.test(cpv.denyNote));
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", Action: "iam:CreatePolicyVersion", Resource: "*" },
  { Effect: "Deny", Action: "iam:CreatePolicyVersion", Resource: "arn:aws:iam::1:policy/x" }] });
assert(find(f, /nueva versión de política/).denyNote, "Deny con recurso acotado no quita, se menciona");
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }, { Effect: "Deny", Action: "iam:*", Resource: "*" }] });
const star = find(f, /acceso administrativo total/);
assert(star && /no es total/.test(star.denyNote), "Action * con Deny incondicional avisa que no es total");
assert(!find(f, /nueva versión de política/), "con Deny iam:* sobre \"*\", Action * ya no concede iam:CreatePolicyVersion");
assert(!Array.from(f).some(x => ["passrole", "lambda-001", "ec2-001", "createpolicyversion"].indexOf(x.id) !== -1), "sin iam:* no hay rutas que necesiten permisos de IAM");
assert(Array.from(f).some(x => x.kind === "pattern"), "las rutas sin permisos de IAM siguen (se evalúan porque el acceso no es total)");
assert.strictEqual(P.analyzeRisk({ Statement: [{ Effect: "Deny", Action: ["iam:PassRole", "iam:CreatePolicyVersion"], Resource: "*" }] }).length, 0);
console.log("ok 4: E3 (Deny)");

// 5) E4: NotAction
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", NotAction: "iam:*", Resource: "*" }] });
const na = find(f, /NotAction/);
assert(na && na.sev === "na" && na.kind === "notaction" && /docs\.aws\.amazon\.com/.test(na.doc.url));
assert(!Array.from(f).some(x => ["passrole", "lambda-001", "ec2-001", "createpolicyversion"].indexOf(x.id) !== -1), "NotAction iam:* no concede permisos de IAM");
f = P.analyzeRisk({ Statement: [{ Effect: "Allow", NotAction: "s3:*", Resource: "*" }] });
assert(find(f, /iam:PassRole \+ ec2:RunInstances|ec2:RunInstances/), "NotAction s3:* concede PassRole + RunInstances");
assert(Array.from(f).length > 10, "NotAction s3:* abre muchas rutas");
console.log("ok 5: E4 (NotAction):", Array.from(f).length, "hallazgos con NotAction s3:*");

// 6) blast radius: misma forma, NotAction, Deny incondicional, condicionales
const oldBlast = load(["js/shared.js", "js/data/access-levels.js", "../fixtures/legacy/blast-radius.js"]).sb.IAMLens.blast.blastRadius;
const count = r => Object.keys(r.byService).reduce((n, s) => n + Object.keys(r.byService[s]).reduce((m, l) => m + r.byService[s][l].size, 0), 0);
[pol("s3:Get*", "ec2:*", "nope:X"), pol("*"), pol("iam:PassRole")].forEach(doc => {
  const a = oldBlast(doc), b = P.blast(doc);
  assert.strictEqual(count(b), count(a)); assert.strictEqual(b.serviceCount, a.serviceCount); assert.strictEqual(b.unclassified.size, a.unclassified.size);
});
let b = P.blast({ Statement: [{ Effect: "Allow", NotAction: "iam:*", Resource: "*" }] });
assert(b.notAction && !b.byService.iam && b.byService.s3);
b = P.blast({ Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }, { Effect: "Deny", Action: "s3:Delete*", Resource: "*" }] });
assert(b.denied > 0 && !Array.from(b.byService.s3.write).some(a => a.startsWith("s3:delete")));
b = P.blast({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } }] });
assert.strictEqual(b.conditional, 1);
console.log("ok 6: blast radius (igual al anterior, más NotAction, Deny y condicionales)");

// 7) analyzePolicy junta las tres lecturas
const all = P.analyzePolicy(withCond({ StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } }));
assert(all.risks.length && all.conditions.length === 2 && all.blast.serviceCount >= 3);
console.log("ok 7: analyzePolicy -> riesgos, condiciones y blast radius");
console.log("\nTODO OK (motor de políticas)");
