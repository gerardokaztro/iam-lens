// Pruebas del motor del modo cuenta con cuentas ficticias (no hay datos de nadie).
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/privesc-patterns.js", "js/account-engine.js"]);
const E = sb.IAMLens.accountEngine;
// Los objetos vienen de otro contexto (vm): se comparan por contenido, no por prototipo.
const eq = (a, b) => assert.deepStrictEqual(JSON.parse(JSON.stringify(a)), b);

const ACCT = "111111111111";
const arn = (kind, name) => `arn:aws:iam::${ACCT}:${kind}/${name}`;
const allow = (Action, Resource = "*", extra = {}) => Object.assign({ Effect: "Allow", Action, Resource }, extra);
const doc = (...Statement) => ({ Version: "2012-10-17", Statement });
const trustAccount = doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${ACCT}:root` }, Action: "sts:AssumeRole" });
const trustArn = a => doc({ Effect: "Allow", Principal: { AWS: a }, Action: "sts:AssumeRole" });
const ADMIN = { Arn: "arn:aws:iam::aws:policy/AdministratorAccess", PolicyName: "AdministratorAccess",
                PolicyVersionList: [{ IsDefaultVersion: true, VersionId: "v1", Document: doc(allow("*")) }] };
const user = (name, policies = [], extra = {}) => Object.assign({ UserName: name, Arn: arn("user", name), Path: "/", GroupList: [],
  AttachedManagedPolicies: [], UserPolicyList: policies.map((d, i) => ({ PolicyName: name + "-p" + i, PolicyDocument: d })) }, extra);
const role = (name, trust, policies = [], extra = {}) => Object.assign({ RoleName: name, Arn: arn("role", name), Path: "/",
  AssumeRolePolicyDocument: trust, AttachedManagedPolicies: [], RolePolicyList: policies.map((d, i) => ({ PolicyName: name + "-p" + i, PolicyDocument: d })) }, extra);
const adminRole = (name, trust) => role(name, trust, [], { AttachedManagedPolicies: [{ PolicyName: "AdministratorAccess", PolicyArn: ADMIN.Arn }] });
const account = parts => Object.assign({ UserDetailList: [], GroupDetailList: [], RoleDetailList: [], Policies: [ADMIN] }, parts);
const run = parts => E.analyzeAccount(E.parseAccount(account(parts)));
const findingsOf = (res, name) => (res.identities.find(i => i.name === name) || { findings: [] }).findings;
const ids = (res, name) => findingsOf(res, name).map(f => f.id);

// 1) Ruta repartida entre una política inline y la política de un grupo (lo que la etapa 1 no ve).
let r = run({
  UserDetailList: [user("dev-ci", [doc(allow("iam:PassRole"))], { GroupList: ["developers"] })],
  GroupDetailList: [{ GroupName: "developers", Arn: arn("group", "developers"), AttachedManagedPolicies: [],
    GroupPolicyList: [{ PolicyName: "lambda-dev", PolicyDocument: doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction"])) }] }],
});
let f = findingsOf(r, "dev-ci").find(x => x.id === "lambda-001");
assert(f, "debe detectar lambda-001: " + JSON.stringify(ids(r, "dev-ci")));
eq(f.perms.map(p => p.from), ["política inline dev-ci-p0", "grupo developers, política inline lambda-dev", "grupo developers, política inline lambda-dev"]);
assert(!ids(r, "dev-ci").some(id => ["lambda-chain", "passrole"].includes(id)), "los avisos de media ruta no aplican en modo cuenta");
console.log("ok 1: ruta repartida entre inline y grupo ->", f.perms.map(p => p.perm + " (" + p.from + ")").join(" + "));

// 2) Direct: sts:AssumeRole sobre un rol admin que confía en la cuenta.
r = run({ UserDetailList: [user("soporte", [doc(allow("sts:AssumeRole", arn("role", "admin-role")))])], RoleDetailList: [adminRole("admin-role", trustAccount)] });
f = findingsOf(r, "soporte")[0];
assert.strictEqual(f.id, "AssumeRole:Direct"); assert.strictEqual(f.sev, "crit"); eq(f.hops, ["soporte", "admin-role"]);
eq(f.src, ["ca:AssumeRole:Direct", "pf:sts-001"]);
console.log("ok 2: Direct ->", f.hops.join(" -> "));

// 3) Chain de 3 saltos, mezclando trust explícita (D1) y trust a la cuenta con permiso (D2).
r = run({
  UserDetailList: [user("ana")],
  RoleDetailList: [
    role("r1", trustArn(arn("user", "ana")), [doc(allow("sts:AssumeRole", arn("role", "r2")))]),
    role("r2", trustAccount, []),
    adminRole("admin-role", trustArn(arn("role", "r2"))),
  ],
});
f = findingsOf(r, "ana").find(x => x.kind === "lateral");
assert(f && f.id === "AssumeRole:Chain", JSON.stringify(findingsOf(r, "ana")));
eq(f.hops, ["ana", "r1", "r2", "admin-role"]);
eq(f.edges.map(e => e.via), ["explicit", "account", "explicit"]);
console.log("ok 3: Chain ->", f.hops.join(" -> "), "| vías:", f.edges.map(e => e.via).join(", "));

// 4) Límite de 4 saltos: a 4 llega, a 5 no.
const chainOf = n => {
  const rs = [];
  for (let k = 1; k <= n; k++) rs.push(role("h" + k, trustArn(k === 1 ? arn("user", "u") : arn("role", "h" + (k - 1)))));
  rs[n - 1] = adminRole("h" + n, rs[n - 1].AssumeRolePolicyDocument);
  return run({ UserDetailList: [user("u")], RoleDetailList: rs });
};
assert.strictEqual(findingsOf(chainOf(4), "u").find(x => x.kind === "lateral").hops.length, 5);
assert(!findingsOf(chainOf(5), "u").some(x => x.kind === "lateral"), "5 saltos supera el máximo");
console.log("ok 4: máximo 4 saltos");

// 5) WildcardTrust y 6) CrossAccountRoot, con severidad según el rol destino.
r = run({ RoleDetailList: [
  role("abierto", doc({ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" })),
  adminRole("abierto-admin", doc({ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "aws:PrincipalOrgID": "o-x" } } })),
  role("externo", doc({ Effect: "Allow", Principal: { AWS: "222222222222" }, Action: "sts:AssumeRole" })),
  adminRole("externo-admin", doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::333333333333:root" }, Action: "sts:AssumeRole" })),
  role("misma-cuenta", trustAccount),
] });
eq(findingsOf(r, "abierto").map(x => [x.id, x.sev]), [["AssumeRole:WildcardTrust", "high"]]);
f = findingsOf(r, "abierto-admin")[0];
eq([f.id, f.sev, f.conditions], ["AssumeRole:WildcardTrust", "crit", true]);
eq(findingsOf(r, "externo").map(x => [x.id, x.sev, x.external]), [["AssumeRole:CrossAccountRoot", "high", "222222222222"]]);
eq(findingsOf(r, "externo-admin").map(x => [x.id, x.sev]), [["AssumeRole:CrossAccountRoot", "crit"]]);
assert.strictEqual(findingsOf(r, "misma-cuenta").length, 0, "confiar en la propia cuenta no es CrossAccountRoot");
console.log("ok 5-6: WildcardTrust y CrossAccountRoot (crit si el rol es admin, high si no; condiciones avisadas)");

// 7) Ya admin: sin hallazgos de escalación. 8) Service-linked: se omite.
r = run({ UserDetailList: [user("root-like", [doc(allow("*"))])],
          RoleDetailList: [adminRole("AWSServiceRoleForX", doc({ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }))] });
r.identities.forEach(i => i.findings.forEach(() => {}));
r.identities[0] && assert.strictEqual(r.identities.find(i => i.name === "root-like").admin, true);
assert.strictEqual(findingsOf(r, "root-like").length, 0);
r = run({ RoleDetailList: [Object.assign(role("AWSServiceRoleForX", doc({ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" })), { Path: "/aws-service-role/x.amazonaws.com/" })] });
assert.strictEqual(r.summary.serviceLinked, 1); assert.strictEqual(r.summary.analyzed, 0);
console.log("ok 7-8: ya admin sin hallazgos; service-linked omitido");

// 9) D1: usuario nombrado en la trust no necesita sts:AssumeRole; un rol nombrado sí queda limitado por su boundary.
const BOUND = { Arn: arn("policy", "solo-s3"), PolicyName: "solo-s3", PolicyVersionList: [{ IsDefaultVersion: true, Document: doc(allow("s3:*")) }] };
r = run({ UserDetailList: [user("sin-permisos")], RoleDetailList: [adminRole("admin-role", trustArn(arn("user", "sin-permisos")))] });
assert.strictEqual(findingsOf(r, "sin-permisos")[0].id, "AssumeRole:Direct");
r = run({ Policies: [ADMIN, BOUND], RoleDetailList: [
  role("limitado", trustAccount, [doc(allow("sts:AssumeRole"))], { PermissionsBoundary: { PermissionsBoundaryType: "Policy", PermissionsBoundaryArn: BOUND.Arn } }),
  adminRole("admin-role", trustArn(arn("role", "limitado"))) ] });
assert.strictEqual(findingsOf(r, "limitado").length, 0, "el boundary del rol bloquea sts:AssumeRole");
console.log("ok 9: D1 (trust explícita) con boundary de rol");

// 10) D2: el Resource de sts:AssumeRole debe cubrir el rol destino.
r = run({ UserDetailList: [user("acotado", [doc(allow("sts:AssumeRole", arn("role", "otro-*")))])], RoleDetailList: [adminRole("admin-role", trustAccount)] });
assert.strictEqual(findingsOf(r, "acotado").length, 0);
r = run({ UserDetailList: [user("comodin", [doc(allow("sts:AssumeRole", arn("role", "admin-*")))])], RoleDetailList: [adminRole("admin-role", trustAccount)] });
assert.strictEqual(findingsOf(r, "comodin")[0].id, "AssumeRole:Direct");
console.log("ok 10: D2 (Resource de sts:AssumeRole)");

// 11) D3: Deny incondicional sobre "*" quita la acción; con condición o recurso acotado no.
const base = [allow(["iam:PassRole", "ec2:RunInstances"])];
r = run({ UserDetailList: [user("d1", [doc(...base, { Effect: "Deny", Action: "iam:PassRole", Resource: "*" })])] });
assert(!ids(r, "d1").includes("ec2-001"));
r = run({ UserDetailList: [user("d2", [doc(...base, { Effect: "Deny", Action: "iam:PassRole", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } })])] });
assert(ids(r, "d2").includes("ec2-001"));
r = run({ UserDetailList: [user("d3", [doc(...base, { Effect: "Deny", Action: "iam:PassRole", Resource: arn("role", "x") })])] });
assert(ids(r, "d3").includes("ec2-001"));
console.log("ok 11: D3 (Deny incondicional)");

// 12) D4: el boundary limita; si su política no está en el archivo, se ignora y se avisa.
r = run({ Policies: [ADMIN, BOUND], UserDetailList: [user("b1", [doc(...base)], { PermissionsBoundary: { PermissionsBoundaryArn: BOUND.Arn } })] });
assert(!ids(r, "b1").includes("ec2-001"), "boundary solo-s3 debe bloquear la ruta");
r = run({ UserDetailList: [user("b2", [doc(...base)], { PermissionsBoundary: { PermissionsBoundaryArn: arn("policy", "no-esta") } })] });
assert(ids(r, "b2").includes("ec2-001"));
eq(r.warnings.find(w => w.kind === "missingBoundary").items, ["b2"]);
console.log("ok 12: D4 (boundary) y aviso de boundary faltante");

// 13) Documentos URL-encoded (forma de la API) y export completo con varias versiones.
const enc = d => encodeURIComponent(JSON.stringify(d));
const CUSTOM = { Arn: arn("policy", "old-admin"), PolicyName: "old-admin", DefaultVersionId: "v2", PolicyVersionList: [
  { VersionId: "v1", IsDefaultVersion: false, Document: enc(doc(allow("*"))) },
  { VersionId: "v2", IsDefaultVersion: true, Document: enc(doc(allow("s3:GetObject"))) } ] };
r = run({ Policies: [ADMIN, CUSTOM], UserDetailList: [user("enc", [enc(doc(...base))], { AttachedManagedPolicies: [{ PolicyName: "old-admin", PolicyArn: CUSTOM.Arn }] })] });
assert(ids(r, "enc").includes("ec2-001"), "inline URL-encoded");
assert.strictEqual(r.identities.find(i => i.name === "enc").admin, false, "solo cuenta la versión por defecto");
console.log("ok 13: URL-encoded y versión por defecto");

// 14) Condiciones avisadas en los permisos; política administrada faltante avisada.
r = run({ UserDetailList: [user("c", [doc(allow(["iam:PassRole", "ec2:RunInstances"], "*", { Condition: { StringEquals: { "aws:RequestedRegion": "us-east-1" } } }))],
          { AttachedManagedPolicies: [{ PolicyName: "X", PolicyArn: arn("policy", "falta") }] })] });
assert.strictEqual(findingsOf(r, "c").find(x => x.id === "ec2-001").conditions, true);
eq(r.warnings.find(w => w.kind === "missingPolicies").items, [arn("policy", "falta")]);
console.log("ok 14: condiciones y políticas faltantes avisadas");

// 14b) Recursos concretos al alcance de cada paso.
const lambdaTrust = doc({ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" });
const ec2Trust = doc({ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" });
const lambdaPerms = allow(["lambda:CreateFunction", "lambda:InvokeFunction"]);
const passRes = (res, f, perm = "iam:passrole") => findingsOf(res, f.user).find(x => x.id === f.id).perms.find(p => p.perm === perm).res;
r = run({ UserDetailList: [user("dev", [doc(allow("iam:PassRole"), lambdaPerms)])],
          RoleDetailList: [adminRole("lam-admin", lambdaTrust), role("lam-basico", lambdaTrust), adminRole("ec2-admin", ec2Trust)] });
let pr = passRes(r, { user: "dev", id: "lambda-001" });
eq([pr.all, pr.total, pr.admins, pr.svc, pr.items.map(x => x.name)], [true, 2, 1, ["lambda.amazonaws.com"], ["lam-admin", "lam-basico"]]);
assert(!pr.items.some(x => x.name === "ec2-admin"), "un rol que no confía en Lambda no es un destino de lambda-001");
const fnRes = passRes(r, { user: "dev", id: "lambda-001" }, "lambda:createfunction");
eq([fnRes.iam, fnRes.type, fnRes.service, fnRes.all], [false, "function", "lambda", true]);
r = run({ UserDetailList: [user("dev2", [doc(allow("iam:PassRole", arn("role", "lam-basico")), lambdaPerms)])],
          RoleDetailList: [adminRole("lam-admin", lambdaTrust), role("lam-basico", lambdaTrust)] });
pr = passRes(r, { user: "dev2", id: "lambda-001" });
eq([pr.all, pr.total, pr.admins, pr.items.map(x => x.name)], [false, 1, 0, ["lam-basico"]]);
r = run({ UserDetailList: [user("dev3", [doc(allow("iam:PassRole"), lambdaPerms)])], RoleDetailList: [adminRole("ec2-admin", ec2Trust)] });
pr = passRes(r, { user: "dev3", id: "lambda-001" });
eq([pr.total, pr.svc], [0, ["lambda.amazonaws.com"]]);
r = run({ UserDetailList: [user("rrhh", [doc(allow("iam:CreateAccessKey", arn("user", "*")))]), user("jefa", [doc(allow("*"))]), user("otro")] });
pr = passRes(r, { user: "rrhh", id: "createaccesskey" }, "iam:createaccesskey");
eq([pr.type, pr.total, pr.admins, pr.items[0].name, pr.items.find(x => x.name === "rrhh").self], ["user", 3, 1, "jefa", true]);
console.log("ok 14b: recursos al alcance (roles que confían en el servicio, Resource acotado, sin destino, usuarios y sí misma)");

// 14c) E4 (etapa 3): NotAction se evalúa. Allow NotAction concede todo lo no listado; Deny NotAction incondicional
// sobre "*" niega todo lo no listado; en un boundary, NotAction permite todo lo no listado. Ya no hay aviso "notAction".
const naAllow = { Effect: "Allow", NotAction: "s3:*", Resource: "*" };
r = run({ UserDetailList: [user("na-user", [doc(naAllow)])] });
assert(ids(r, "na-user").includes("lambda-001"), "Allow NotAction s3:* concede PassRole + Lambda: " + ids(r, "na-user").join(","));
assert(!r.identities.find(i => i.name === "na-user").admin, "Allow NotAction no es admin");
assert(!r.warnings.some(w => w.kind === "notAction"));
r = run({ UserDetailList: [user("na-deny", [doc(allow(["iam:PassRole", "lambda:*"]), { Effect: "Deny", NotAction: "lambda:*", Resource: "*" })])] });
assert(!ids(r, "na-deny").includes("lambda-001"), "Deny NotAction lambda:* niega iam:PassRole");
r = run({ UserDetailList: [user("na-deny-cond", [doc(allow(["iam:PassRole", "lambda:*"]), { Effect: "Deny", NotAction: "lambda:*", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } })])] });
assert(ids(r, "na-deny-cond").includes("lambda-001"), "Deny NotAction con condición no quita (D3)");
const NB = { Arn: `arn:aws:iam::${ACCT}:policy/nb`, PolicyName: "nb", PolicyVersionList: [{ IsDefaultVersion: true, VersionId: "v1", Document: doc({ Effect: "Allow", NotAction: "iam:*", Resource: "*" }) }] };
r = E.analyzeAccount(E.parseAccount(account({ Policies: [ADMIN, NB], UserDetailList: [user("nb-user", [doc(allow(["iam:PassRole", "lambda:*", "ec2:*"]))],
  { PermissionsBoundary: { PermissionsBoundaryArn: NB.Arn } })] })));
assert(!ids(r, "nb-user").includes("lambda-001") && !ids(r, "nb-user").includes("ec2-001"), "boundary NotAction iam:* bloquea PassRole");
console.log("ok 14c: E4 NotAction en Allow, Deny y boundary");

// 15) Archivos inválidos: error claro.
assert.throws(() => E.analyzeText("{no"), /no es JSON válido/);
assert.throws(() => E.analyzeText("[]"), /no es un objeto JSON/);
assert.throws(() => E.analyzeText('{"Statement":[]}'), /get-account-authorization-details/);
console.log("ok 15: archivos inválidos");

// 16) Rendimiento: 500 usuarios y 2.000 roles.
const users = [], rolesBig = [];
for (let k = 0; k < 500; k++) users.push(user("u" + k, [doc(allow(["sts:AssumeRole", "s3:GetObject"], arn("role", "r" + (k % 2000))))]));
for (let k = 0; k < 2000; k++) rolesBig.push(k % 97 === 0 ? adminRole("r" + k, trustAccount) : role("r" + k, trustAccount, [doc(allow("sts:AssumeRole", arn("role", "r" + ((k + 1) % 2000))))]));
const t0 = Date.now();
r = run({ UserDetailList: users, RoleDetailList: rolesBig });
const ms = Date.now() - t0;
assert.strictEqual(r.summary.analyzed, 2500);
assert(ms < 10000, "demasiado lento: " + ms + " ms");
console.log("ok 16: rendimiento 2.500 identidades en", ms, "ms; con hallazgos:", r.summary.withFindings);

console.log("\nTODO OK (modo cuenta, motor)");
