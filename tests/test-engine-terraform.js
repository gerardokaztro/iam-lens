// Plan de Terraform: planes reales generados con Terraform 1.17.3 (tests/fixtures/terraform/generate.sh).
const assert = require("assert");
const fs = require("fs"), path = require("path");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/access-levels.js", "js/data/privesc-patterns.js", "js/data/condition-keys.js",
  "js/engine/core.js", "js/engine/conditions.js", "js/engine/policy.js", "js/engine/diff.js", "js/account-engine.js",
  "js/engine/terraform.js", "js/engine/detect.js"]);
const T = sb.IAMLens.engine.terraform, detect = sb.IAMLens.engine.detect;
const read = n => JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "terraform", n + ".plan.json"), "utf8"));
const res = (r, a) => r.resources.find(x => x.address === a);
const ident = (r, k) => r.identities.find(x => x.key === k);
const ids = l => Array.from(l, f => f.id).sort();

// 0) detección de entrada
assert.strictEqual(detect(read("create")), "plan");
assert.strictEqual(detect({ Statement: [] }), "policy");
assert.strictEqual(detect({ RoleDetailList: [] }), "account");
assert.strictEqual(detect([1]), null); assert.strictEqual(detect({ a: 1 }), null);
assert.throws(() => T.analyze({ Statement: [] }), /no parece un plan de Terraform/);
console.log("ok 0: detección de entrada");

// 1) plan que crea recursos
let r = T.analyze(read("create"));
assert.strictEqual(r.summary.terraformVersion, "1.17.3");
assert.strictEqual(r.summary.byChange.create, 15);
let x = res(r, "aws_iam_role_policy.ci");
assert(x.kind === "inline" && x.status === "evaluated" && x.docs[0].diff.created);
assert(ids(x.docs[0].diff.opened).indexOf("lambda-001") !== -1, "la inline de ci abre lambda-001");
x = res(r, "aws_iam_policy.reader");
assert(x.status === "unknown" && /recién al aplicar/.test(x.docs[0].reason) && !x.docs[0].diff, "documento desconocido: no se evalúa ni se trata como vacío");
x = res(r, "aws_s3_bucket_policy.data");
assert(x.kind === "resource-policy" && x.status === "not-evaluated");
assert.deepStrictEqual(Array.from(r.notEvaluated, n => n.address), ["aws_s3_bucket_policy.data"]);
assert(!r.resources.some(y => y.type === "aws_s3_bucket" || y.type === "aws_ssm_parameter"), "recursos sin documento de política no se listan");
x = res(r, "aws_iam_role.partner");
assert.deepStrictEqual(Array.from(x.docs[0].trust.added), ["AWS:arn:aws:iam::999988887777:root"]);
console.log("ok 1: documentos creados, desconocido al aplicar y resource policy no evaluada");

// 2) identidades del plan: rutas que suman políticas, adjuntos a políticas nuevas (referencias) y módulos
let i = ident(r, "role:ci-deploy");
assert.deepStrictEqual(ids(i.opened), ["createpolicyversion", "lambda-001"], "ci-deploy: inline + política nueva adjunta por referencia");
assert.deepStrictEqual(Array.from(i.policies, p => p.kind + ":" + p.name).sort(), ["inline:ci-inline", "managed:ci-extra"]);
i = ident(r, "role:partner-admin");
assert(i.admin && ids(i.opened).join() === "AssumeRole:CrossAccountRoot" && i.opened[0].sev === "crit", "rol admin que confía en otra cuenta");
i = ident(r, "user:ana");
assert(ids(i.opened).join() === "createaccesskey" && i.opened[0].conditions === true, "la condición MFA se avisa");
i = ident(r, "role:reports-reader");
assert(i && i.address === "module.reports.aws_iam_role.this" && i.opened.length === 0, "identidad dentro de un módulo");
assert(r.warnings.some(w => w.kind === "accountUnknown"), "sin ARN conocidos, avisa que no sabe la cuenta");
assert(r.warnings.some(w => w.kind === "awsManaged" && w.items[0] === "arn:aws:iam::aws:policy/AdministratorAccess"));
console.log("ok 2: identidades (", r.identities.length, "), módulos y políticas administradas de AWS");

// 3) plan con cambios sobre un estado previo
r = T.analyze(read("update"));
assert.deepStrictEqual(JSON.parse(JSON.stringify(r.summary.byChange)), { update: 3, delete: 1, "no-op": 1 });
assert.strictEqual(r.summary.accountId, "111122223333", "la cuenta sale de los ARN del estado");
x = res(r, "aws_iam_policy.app").docs[0].diff;
assert(x.counts.gained > 100 && x.counts.widened === 1 && x.widens, "s3:GetObject sobre reports/* -> s3:* sobre /*");
assert(ids(x.newFindings).indexOf("passrole-unrestricted") !== -1, ids(x.newFindings).join());
x = res(r, "aws_iam_role_policy.app_inline").docs[0].diff;
assert(x.counts.conditionsRemoved === 1 && x.counts.gained === 0, "se quita la condición MFA");
x = res(r, "aws_iam_role_policy.legacy");
assert(x.change === "delete" && x.docs[0].diff.deleted && x.docs[0].diff.counts.lost > 100);
x = res(r, "aws_iam_role.app").docs[0].trust;
assert.deepStrictEqual(Array.from(x.added), ["AWS:arn:aws:iam::999988887777:root"]);
i = ident(r, "role:app");
assert(ids(i.opened).join() === "AssumeRole:CrossAccountRoot" && i.closed.length >= 5, "abre la confianza entre cuentas y cierra lo de iam:*");
assert(ids(i.nowUnconditional).indexOf("ec2-001") !== -1, "PassRole + RunInstances ya existía con MFA y ahora no");
assert(r.summary.widens);
console.log("ok 3: modificar y borrar (" + i.closed.length + " rutas cerradas, " + i.nowUnconditional.length + " sin condición ahora)");

// 4) el resultado no contiene valores de recursos que no son de IAM (el plan trae una contraseña en texto plano)
const plan = read("create");
assert(JSON.stringify(plan).indexOf("no-es-un-secreto-real") !== -1, "la prueba necesita el valor en el plan");
assert(JSON.stringify(T.analyze(plan)).indexOf("no-es-un-secreto-real") === -1, "el valor sensible no debe llegar al resultado");
console.log("ok 4: el valor sensible del plan no llega al resultado");

// 4b) el plan pasado por scripts/plan-filter.jq da el mismo análisis y ya no trae el valor sensible
["create", "update"].forEach(n => {
  const full = read(n), filtered = read(n + ".filtered");
  assert(JSON.stringify(filtered).indexOf("no-es-un-secreto-real") === -1 && !("variables" in filtered) && !("prior_state" in filtered));
  const a = JSON.parse(JSON.stringify(T.analyze(full))), b = JSON.parse(JSON.stringify(T.analyze(filtered)));
  delete a.summary.terraformVersion; delete b.summary.terraformVersion;
  assert.deepStrictEqual(b.summary, a.summary, n);
  assert.deepStrictEqual(b.resources.map(x => x.address + ":" + x.status), a.resources.map(x => x.address + ":" + x.status), n);
  assert.deepStrictEqual(b.identities.map(x => x.key + ":" + x.opened.map(f => f.id) + ":" + x.closed.map(f => f.id)),
                         a.identities.map(x => x.key + ":" + x.opened.map(f => f.id) + ":" + x.closed.map(f => f.id)), n);
});
console.log("ok 4b: con el filtro jq el análisis es idéntico y el plan no trae variables ni estado");

// 5) planes armados a mano: valores desconocidos dentro de inline_policy, NotAction y GitHub OIDC
const rc = (address, type, after, extra) => Object.assign({ address, mode: "managed", type, name: address.split(".").pop(),
  change: Object.assign({ actions: ["create"], before: null, after, after_unknown: {} }, extra || {}) });
const gh = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "sts:AssumeRoleWithWebIdentity",
  Principal: { Federated: "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
  Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" } } }] };
r = T.analyze({ format_version: "1.2", resource_changes: [
  rc("aws_iam_role.gh", "aws_iam_role", { name: "gh", assume_role_policy: JSON.stringify(gh), inline_policy: [{ name: "x", policy: null }] },
     { after_unknown: { inline_policy: [{ policy: true }] } }),
] });
x = res(r, "aws_iam_role.gh");
assert(x.docs[0].trust.warnings.some(w => w.code === "github-no-sub" && /access-analyzer/.test(w.doc)), "GitHub OIDC sin :sub");
assert(x.docs.some(d => d.field === "inline_policy x" && d.status === "unknown") && x.status === "unknown");
const gh2 = JSON.parse(JSON.stringify(gh)); gh2.Statement[0].Condition.StringLike = { "token.actions.githubusercontent.com:sub": "repo:org/*" };
assert(T.trustWarnings(gh2).some(w => w.code === "github-sub-wildcard"));
gh2.Statement[0].Condition.StringLike["token.actions.githubusercontent.com:sub"] = "repo:org/app:ref:refs/heads/main";
assert.strictEqual(T.trustWarnings(gh2).length, 0);
console.log("ok 5: GitHub OIDC y bloques inline desconocidos");
console.log("\nTODO OK (plan de Terraform)");
