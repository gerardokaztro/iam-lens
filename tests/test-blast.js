const assert = require("assert");
const { load } = require("./harness");
const { sb, els } = load(["js/shared.js","js/data/access-levels.js","js/blast-radius.js"]);
const { blastRadius, expand } = sb.IAMLens.blast;
const pol = (...a) => ({ Statement: [{ Effect:"Allow", Action:a, Resource:"*" }] });
const lv = (r, svc) => Object.fromEntries(Object.entries(r.byService[svc]||{}).map(([k,v])=>[k,v.size]));

// 1) acciones exactas -> nivel real de Policy Sentry
let r = blastRadius(pol("s3:GetObject","s3:ListBucket","ec2:RunInstances","ec2:DescribeInstances","ec2:TerminateInstances","iam:AttachRolePolicy"));
assert.deepStrictEqual(lv(r,"s3"), { list:1, read:1, write:0, perm:0, tag:0 });
assert.deepStrictEqual(lv(r,"ec2"), { list:1, read:0, write:2, perm:0, tag:0 });
assert.deepStrictEqual(lv(r,"iam"), { list:0, read:0, write:0, perm:1, tag:0 });
assert.strictEqual(r.unclassified.size, 0);
console.log("ok 1: exactas ->", JSON.stringify({s3:lv(r,"s3"), ec2:lv(r,"ec2"), iam:lv(r,"iam")}));

// 2) mayúsculas/minúsculas y nivel Tagging (la heurística vieja no tenía Tagging)
r = blastRadius(pol("EC2:CreateTags","S3:PutObjectTagging","iam:PassRole"));
assert.strictEqual(lv(r,"ec2").tag, 1); assert.strictEqual(lv(r,"s3").tag, 1); assert.strictEqual(lv(r,"iam").perm, 1);
console.log("ok 2: Tagging y PassRole=perm");

// 3) comodines: s3:Get* se expande con los niveles reales (no todo es 'read')
r = blastRadius(pol("s3:Get*"));
const g = lv(r,"s3"); const total = Object.values(g).reduce((a,b)=>a+b,0);
assert(total > 20 && g.read > 0, "s3:Get* debe expandirse a varias acciones");
console.log("ok 3: s3:Get* ->", JSON.stringify(g), "total", total, "| perm dentro de s3:Get*:", g.perm);
// todas las acciones que devuelve expand() existen y empiezan por 'get'
assert(expand("s3:get*").every(k => k.startsWith("s3:get")));

// 4) svc:* expande a TODO el servicio con su desglose real (antes: 'perm x1')
r = blastRadius(pol("iam:*"));
const iamAll = lv(r,"iam"); const n = Object.values(iamAll).reduce((a,b)=>a+b,0);
assert.strictEqual(n, expand("iam:*").length); assert(iamAll.perm > 20 && iamAll.read > 0 && iamAll.list > 0);
console.log("ok 4: iam:* ->", JSON.stringify(iamAll), "total", n);

// 5) '?' y comodín en el medio
assert(expand("iam:get?ole").includes("iam:getrole") && expand("iam:get?ole").length === 1);
assert(expand("ec2:*instances").includes("ec2:runinstances"));
console.log("ok 5: '?' y comodín interno");

// 6) '*' => una sola tarjeta con los totales reales de toda la tabla; otras acciones no se cuentan dos veces
r = blastRadius(pol("*","s3:GetObject","algo:invalido"));
assert.deepStrictEqual(Object.keys(r.byService), ["* (todos los servicios)"]);
const all = lv(r,"* (todos los servicios)");
assert.deepStrictEqual(all, { list:3589, read:5672, write:10859, perm:547, tag:709 });
assert.strictEqual(r.unclassified.size, 0); assert.strictEqual(r.serviceCount, 451);
console.log("ok 6: '*' ->", JSON.stringify(all));
r = blastRadius(pol("*:*")); assert.strictEqual(Object.keys(r.byService).length, 1);

// 7) lo que no está en la tabla NO se adivina: queda sin clasificar
r = blastRadius(pol("s3:GetObjectt","fakeservice:DoThing","s3","iam:Get*Zzz"));
assert.deepStrictEqual(Array.from(r.unclassified).sort(), ["fakeservice:dothing","iam:get*zzz","s3","s3:getobjectt"]);
assert.strictEqual(Object.keys(r.byService).length, 0);
console.log("ok 7: sin clasificar ->", Array.from(r.unclassified).sort().join(", "));

// 8) Deny y statements sin Allow se ignoran; Statement como objeto único
r = blastRadius({ Statement: { Effect:"Deny", Action:"s3:*", Resource:"*" } });
assert.strictEqual(Object.keys(r.byService).length, 0);
r = blastRadius({ Statement: { Effect:"Allow", Action:"s3:GetObject", Resource:"*" } });
assert.strictEqual(lv(r,"s3").read, 1);
console.log("ok 8: Deny ignorado / Statement único");

// 9) render: no inyecta HTML con entradas hostiles y muestra las sin clasificar escapadas
sb.IAMLens.blast.blastRadius; // (render no está exportado: se prueba vía el click handler)
console.log("\nTODO OK (lógica)");
