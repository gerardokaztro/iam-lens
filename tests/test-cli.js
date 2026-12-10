// CLI y GitHub Action: formatos, detección de entrada, --fail-on, códigos de salida y salidas de la Action.
const assert = require("assert");
const fs = require("fs"), os = require("os"), path = require("path");
const { spawnSync } = require("child_process");
const ROOT = path.join(__dirname, "..");
const CLI = path.join(ROOT, "cli", "iam-lens.js");
const FX = path.join(__dirname, "fixtures", "terraform");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "iamlens-cli-"));
const write = (name, obj) => { const p = path.join(tmp, name); fs.writeFileSync(p, typeof obj === "string" ? obj : JSON.stringify(obj)); return p; };
const run = (args, opts) => spawnSync(process.execPath, [CLI].concat(args), Object.assign({ encoding: "utf8" }, opts || {}));

const risky = write("risky.json", { Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], Resource: "*" }] });
const safe = write("safe.json", { Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] });

// 1) ayuda, versión y errores de uso (código 2)
let r = run(["--help"]); assert.strictEqual(r.status, 0); assert(/Códigos de salida/.test(r.stdout));
r = run(["--version"]); assert.strictEqual(r.stdout.trim(), JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"))).version);
assert.strictEqual(run([]).status, 2);
assert.strictEqual(run([risky, "--format", "xml"]).status, 2);
assert.strictEqual(run([risky, "--fail-on", "alto"]).status, 2);
assert.strictEqual(run([path.join(tmp, "no-existe.json")]).status, 2);
assert.strictEqual(run([write("bad.json", "{ nope")]).status, 2);
r = run([write("other.json", { hola: 1 })]); assert.strictEqual(r.status, 2); assert(/No se reconoce el archivo/.test(r.stderr));
r = run([path.join(FX, "create.plan.json"), "--compare", safe]); assert.strictEqual(r.status, 2); assert(/--compare solo sirve con políticas/.test(r.stderr));
console.log("ok 1: ayuda, versión y errores de uso con código 2");

// 2) política: text, md, json y --fail-on
r = run([risky]); assert.strictEqual(r.status, 0); assert(/IAM Lens .* · política/.test(r.stdout) && /\[Crítico\]/.test(r.stdout));
assert.strictEqual(run([risky, "--fail-on", "crit"]).status, 1);
assert.strictEqual(run([safe, "--fail-on", "na"]).status, 0);
r = run([risky, "--format", "md"]); assert(/^<!-- iam-lens-report -->\n# IAM Lens · Política/.test(r.stdout));
r = run([risky, "--format", "json"]); const j = JSON.parse(r.stdout);
assert(j.tool === "iam-lens" && j.kind === "policy" && j.counts.crit > 0 && Array.isArray(j.result.blast.unclassified));
const out = path.join(tmp, "r.md"); assert.strictEqual(run([risky, "--format", "md", "--out", out]).status, 0); assert(/# IAM Lens/.test(fs.readFileSync(out, "utf8")));
r = run(["-", "--format", "json"], { input: fs.readFileSync(risky) }); assert.strictEqual(JSON.parse(r.stdout).kind, "policy", "lee de la entrada estándar");
console.log("ok 2: política en text, md y json; --fail-on; --out; entrada estándar");

// 3) diff: --fail-on cuenta solo lo que agrega el cambio
r = run([risky, "--compare", safe, "--format", "json"]); let d = JSON.parse(r.stdout);
assert(d.kind === "diff" && d.widens === true && d.counts.crit > 0);
assert.strictEqual(run([safe, "--compare", risky, "--fail-on", "na"]).status, 0, "quitar permisos no falla");
assert.strictEqual(run([risky, "--compare", risky, "--fail-on", "na"]).status, 0, "sin cambios no falla aunque la política sea riesgosa");
console.log("ok 3: diff y --fail-on sobre lo que agrega el cambio");

// 4) plan y modo cuenta
r = run([path.join(FX, "update.plan.json"), "--format", "json"]); d = JSON.parse(r.stdout);
assert(d.kind === "plan" && d.widens === true && d.counts.crit === 1 && d.counts.high === 2);
assert.strictEqual(run([path.join(FX, "update.plan.json"), "--fail-on", "crit"]).status, 1);
r = run([path.join(FX, "update.plan.json"), "--format", "md", "--mask-account-ids"]); assert(r.stdout.indexOf("999988887777") === -1 && /\*{8}7777/.test(r.stdout));
const acct = JSON.parse(JSON.stringify(require("./harness").load(["js/data/account-example.js"]).sb.IAMLensData.accountExample)); // cuenta ficticia del sitio
r = run([write("acct.json", acct), "--format", "json"]); d = JSON.parse(r.stdout);
assert(d.kind === "account" && d.result.identities.length > 0);
console.log("ok 4: plan (--mask-account-ids) y export de cuenta");

// 5) nombres hostiles: la terminal no recibe caracteres de control
const evil = write("evil.json", { RoleDetailList: [{ RoleName: "x\u001b]0;pwned\u0007\u001b[31m\u202e", Arn: "arn:aws:iam::111122223333:role/x", Path: "/",
  AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }] }, RolePolicyList: [], AttachedManagedPolicies: [] }],
  UserDetailList: [], GroupDetailList: [], Policies: [] });
r = run([evil]); assert(!/[\u0000-\u0008\u000b-\u001f\u007f\u202e]/.test(r.stdout), "caracteres de control en la salida de texto");
r = run([evil, "--format", "md"]); assert(!/[\u0000-\u0008\u000b-\u001f\u007f\u202e]/.test(r.stdout), "caracteres de control en el Markdown");
console.log("ok 5: sin caracteres de control ni bidi en text y md");

// 6) GitHub Action simulada (mismas variables que define el runner)
function action(inputs){
  const ghOut = path.join(tmp, "out-" + Math.random()), summary = path.join(tmp, "sum-" + Math.random());
  fs.writeFileSync(ghOut, ""); fs.writeFileSync(summary, "");
  const env = Object.assign({}, process.env, { GITHUB_WORKSPACE: tmp, GITHUB_OUTPUT: ghOut, GITHUB_STEP_SUMMARY: summary,
    "INPUT_FAIL-ON": "none", "INPUT_MASK-ACCOUNT-IDS": "true", "INPUT_REPORT-PATH": "iam-lens-report.md", INPUT_SUMMARY: "true", "INPUT_MAX-LENGTH": "60000" });
  Object.keys(inputs).forEach(k => { env["INPUT_" + k.toUpperCase()] = inputs[k]; });
  const p = spawnSync(process.execPath, [path.join(ROOT, "cli", "action.js")], { encoding: "utf8", env });
  const outputs = {};
  const raw = fs.readFileSync(ghOut, "utf8"), re = /^([a-z-]+)<<(IAMLENS_[0-9a-f]+)\n([\s\S]*?)\n\2\n/gm;
  let m; while ((m = re.exec(raw))) outputs[m[1]] = m[3];
  return { status: p.status, stdout: p.stdout, outputs, summary: fs.readFileSync(summary, "utf8") };
}
fs.copyFileSync(path.join(FX, "update.plan.json"), path.join(tmp, "plan.json"));
let a = action({ plan: "plan.json" });
assert.strictEqual(a.status, 0, a.stdout);
assert(a.outputs.kind === "plan" && a.outputs.crit === "1" && a.outputs.widens === "true" && a.outputs.failed === "false");
assert(/# IAM Lens · terraform plan/.test(a.summary) && a.summary.indexOf("999988887777") === -1, "resumen con IDs ocultos");
assert(fs.existsSync(path.join(tmp, "iam-lens-report.md")) && a.outputs["report-path"] === path.join(tmp, "iam-lens-report.md"));
assert(/::stop-commands::[0-9a-f]+\n[\s\S]*\n::[0-9a-f]+::\n/.test(a.stdout), "el log se imprime con los comandos detenidos");
a = action({ plan: "plan.json", "fail-on": "high" });
assert(a.status === 1 && a.outputs.failed === "true" && /::error title=IAM Lens::Hay hallazgos/.test(a.stdout));
a = action({ plan: "plan.json", policy: "x.json" }); assert(a.status === 1 && /exactamente una entrada/.test(a.stdout));
a = action({ plan: "no-existe.json" }); assert(a.status === 1 && /No existe el archivo/.test(a.stdout));
fs.copyFileSync(risky, path.join(tmp, "p.json")); fs.copyFileSync(safe, path.join(tmp, "p0.json"));
a = action({ policy: "p.json", compare: "p0.json", "mask-account-ids": "false", summary: "false" });
assert(a.status === 0 && a.outputs.kind === "diff" && a.summary === "", "summary: false no escribe el resumen");
console.log("ok 6: GitHub Action (outputs, resumen, fail-on, errores, stop-commands)");
console.log("\nTODO OK (CLI y Action)");
