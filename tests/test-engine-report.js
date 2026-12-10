// Reporte Markdown: contenido de cada tipo y escape de entradas hostiles (sin enlaces, imágenes ni menciones inyectadas).
const assert = require("assert");
const fs = require("fs"), path = require("path");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/access-levels.js", "js/data/privesc-patterns.js", "js/data/condition-keys.js",
  "js/engine/core.js", "js/engine/conditions.js", "js/engine/policy.js", "js/engine/diff.js", "js/account-engine.js",
  "js/engine/terraform.js", "js/engine/detect.js", "js/engine/report-md.js"]);
const E = sb.IAMLens.engine, A = sb.IAMLens.accountEngine;
const md = (kind, data, opts) => E.report.toMarkdown({ kind, data }, Object.assign({ version: "0.0.0-test" }, opts || {}));
const read = n => JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "terraform", n + ".plan.json"), "utf8"));

// Fuera de los bloques de código no puede quedar nada que venga de la entrada.
const EVIL = ["<img src=x onerror=alert(1)>", "](https://evil.example/x)", "![p](https://evil.example/p.png)", "@octocat", "#1", "`", "|", "\n# Inyectado"];
const evil = EVIL.join(" ");
const ALLOWED = /^https:\/\/(pathfinding\.cloud\/|github\.com\/(gebalamariusz\/cloud-audit|RhinoSecurityLabs\/pacu)\/|docs\.aws\.amazon\.com\/|iam-lens\.amplify\.app\/)/;
function checkSafe(out, label){
  const outside = out.replace(/`[^`\n]*`/g, "");
  assert(outside.indexOf("<img") === -1, label + ": <img fuera de código");
  assert(outside.indexOf("evil.example") === -1, label + ": URL inyectada fuera de código");
  assert(!/@octocat/.test(outside), label + ": mención fuera de código");
  assert(!/^# Inyectado/m.test(out), label + ": título inyectado");
  // Dentro de `código` GitHub muestra el HTML como texto; afuera no puede haber ninguna etiqueta salvo el marcador.
  const html = (outside.match(/<[a-z!\/][^>]*>/gi) || []).filter(t => t !== "<!-- iam-lens-report -->");
  assert.deepStrictEqual(html, [], label + ": HTML en el reporte: " + html.join(" "));
  const links = Array.from(outside.matchAll(/\]\(([^)]+)\)/g), m => m[1]);
  links.forEach(u => assert(ALLOWED.test(u), label + ": enlace no permitido " + u));
  (out.match(/`[^`\n]*`/g) || []).forEach(c => assert(c.indexOf("\n") === -1));
  return links.length;
}

// 1) política
const policy = { Statement: [
  { Sid: evil, Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction", evil + ":*"], Resource: "*" },
  { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::" + evil, Condition: { StringEquals: { "aws:RequestedRegion": evil, [evil]: "x" } } },
  { Effect: "Allow", NotAction: "iam:*", Resource: "arn:aws:s3:::b/*" }] };
let out = md("policy", E.policy.analyzePolicy(policy));
let n = checkSafe(out, "política");
assert(/^<!-- iam-lens-report -->\n# IAM Lens · Política/.test(out));
assert(/## Riesgos/.test(out) && /## Condiciones/.test(out) && /## Blast radius/.test(out));
assert(/Servicio \+ PassRole|lambda/i.test(out) && /pathfinding\.cloud/.test(out), "hallazgos con fuente");
assert(/Generado por \[IAM Lens\]\(https:\/\/iam-lens\.amplify\.app\/\) 0\.0\.0-test sin conexión/.test(out));
console.log("ok 1: política (" + out.length + " caracteres, " + n + " enlaces, todos a fuentes)");

// 2) diff
out = md("diff", E.diff.compare({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/x" }] }, policy));
checkSafe(out, "diff");
assert(/Amplía el acceso/.test(out) && /Rutas de escalación que se abren/.test(out) && /Acciones ganadas/.test(out));
out = md("diff", E.diff.compare(policy, policy));
assert(/Sin cambios de seguridad/.test(out));
console.log("ok 2: diff");

// 3) plan real y plan hostil
const r = E.terraform.analyze(read("create"));
out = md("plan", r);
checkSafe(out, "plan");
assert(/# IAM Lens · terraform plan/.test(out) && /Rutas de escalación que se abren/.test(out));
assert(out.indexOf("`ci-deploy`") !== -1 && out.indexOf("`aws_s3_bucket_policy.data`") !== -1 && /No evaluado/.test(out));
assert(out.indexOf("no-es-un-secreto-real") === -1, "el valor sensible no aparece en el reporte");
const hostile = { format_version: "1.2", resource_changes: [{ address: "aws_iam_role." + evil, mode: "managed", type: "aws_iam_role", name: "x",
  change: { actions: ["create"], before: null, after_unknown: {}, after: { name: evil, assume_role_policy: JSON.stringify({ Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "sts:AssumeRole" }] }),
    inline_policy: [{ name: evil, policy: JSON.stringify(policy) }] } } }] };
out = md("plan", E.terraform.analyze(hostile));
checkSafe(out, "plan hostil");
console.log("ok 3: plan real y plan con nombres hostiles");

// 4) modo cuenta
const acct = { RoleDetailList: [{ RoleName: evil, Arn: "arn:aws:iam::111122223333:role/x", Path: "/", AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }] },
  RolePolicyList: [{ PolicyName: evil, PolicyDocument: policy }], AttachedManagedPolicies: [] }], UserDetailList: [], GroupDetailList: [], Policies: [] };
out = md("account", A.analyzeAccount(A.parseAccount(acct)));
checkSafe(out, "cuenta");
assert(/# IAM Lens · Modo cuenta/.test(out) && /confía en cualquiera/.test(out));
console.log("ok 4: modo cuenta");

// 5) IDs de cuenta ocultos
out = md("plan", E.terraform.analyze(read("update")), { maskAccountIds: true });
assert(out.indexOf("999988887777") === -1 && out.indexOf("111122223333") === -1 && out.indexOf("********7777") !== -1);
assert(/Los IDs de cuenta se muestran ocultos/.test(out));
assert(md("plan", E.terraform.analyze(read("update"))).indexOf("999988887777") !== -1, "sin la opción se muestran");
console.log("ok 5: IDs de cuenta ocultos con maskAccountIds");

// 6) largo máximo
const big = md("diff", E.diff.compare(null, { Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }), { maxLength: 4000 });
assert(big.length <= 4000, "largo " + big.length);
assert(/sin conexión/.test(big), "el pie se mantiene");
console.log("ok 6: el reporte respeta maxLength (" + big.length + " caracteres)");
console.log("\nTODO OK (reporte Markdown)");
