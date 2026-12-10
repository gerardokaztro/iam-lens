// Núcleo del motor: lectura de documentos, statements, comodines y tabla de niveles de acceso.
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/access-levels.js", "js/engine/core.js"]);
const C = sb.IAMLens.engine.core;

// 1) parseDocument
assert.throws(() => C.parseDocument("{ nope"), e => /^JSON inválido/.test(e.message));
try { C.parseDocument('{"a": 1,}'); } catch (e) { assert(typeof e.position === "number", "falta la posición del error"); }
assert.throws(() => C.parseDocument('{"Version":"2012-10-17"}'), /Statement/);
assert.throws(() => C.parseDocument("[1]"), /Statement/);
assert.strictEqual(C.parseDocument('{"Statement":[]}').Statement.length, 0);
console.log("ok 1: lectura de documentos y errores");

// 2) statements normalizados: acciones en minúscula, ARN intactos, elementos ausentes = null
const sts = C.statements({ Statement: [{ Sid: "A", Effect: "Allow", Action: "S3:GetObject", Resource: "arn:aws:s3:::Bucket/Key" }, null, "x",
  { Effect: "Deny", NotAction: ["IAM:*"], NotResource: "arn:aws:iam::*:role/Admin" }] });
assert.strictEqual(sts.length, 2);
assert.deepStrictEqual(Array.from(sts[0].actions), ["s3:getobject"]);
assert.deepStrictEqual(Array.from(sts[0].resources), ["arn:aws:s3:::Bucket/Key"]);
assert.strictEqual(sts[0].notActions, null); assert.strictEqual(sts[1].actions, null);
assert.strictEqual(sts[1].index, 3, "el índice es la posición en el documento original");
assert.strictEqual(C.statements('{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}').length, 1, "documento como texto y Statement como objeto");
assert.strictEqual(C.statements(encodeURIComponent('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')).length, 1, "URL-encoded");
console.log("ok 2: statements normalizados");

// 3) cobertura de acciones y recursos
assert(C.coversAction(sts[0], "s3:getobject") && !C.coversAction(sts[0], "s3:putobject"));
assert(!C.coversAction(sts[1], "iam:passrole") && C.coversAction(sts[1], "s3:putobject"), "NotAction cubre todo lo no listado");
assert(C.coversResource(sts[0], "arn:aws:s3:::Bucket/Key") && !C.coversResource(sts[0], "arn:aws:s3:::bucket/key"), "los ARN distinguen mayúsculas");
assert(C.coversResource(sts[1], "arn:aws:iam::1:role/Other") && !C.coversResource(sts[1], "arn:aws:iam::1:role/Admin"));
assert(C.allResources(sts[1]) && !C.allResources(sts[0]));
console.log("ok 3: cobertura de acciones y recursos");

// 4) contención de comodines
const yes = [["*", "anything"], ["arn:aws:s3:::b/*", "arn:aws:s3:::b/x*"], ["arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y"], ["s3:get*", "s3:getobject"],
  ["a?c", "abc"], ["a?c", "a?c"], ["*a*", "*a*b*"], ["a*", "a?*"], ["arn:aws:iam::*:role/*", "arn:aws:iam::123:role/x"]];
const no = [["arn:aws:s3:::b/x*", "arn:aws:s3:::b/*"], ["s3:getobject", "s3:get*"], ["a?c", "a*c"], ["abc", "a?c"], ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
  ["arn:aws:s3:::B/*", "arn:aws:s3:::b/x"]];
yes.forEach(([q, p]) => assert(C.globCovers(q, p), q + " debería cubrir " + p));
no.forEach(([q, p]) => assert(!C.globCovers(q, p), q + " no debería cubrir " + p));
console.log("ok 4: contención de comodines (" + yes.length + " sí, " + no.length + " no)");

// 5) tabla de niveles: expansión y NotAction
const total = C.accessDb().actions.size;
assert(total > 20000);
assert.strictEqual(C.levelOf("iam:passrole"), "perm"); assert.strictEqual(C.levelOf("s3:getobject"), "read"); assert.strictEqual(C.levelOf("nope:x"), null);
let r = C.statementActions(C.normStatement({ Effect: "Allow", Action: ["s3:Get*", "nope:Thing"], Resource: "*" }, 0));
assert(r.actions.has("s3:getobject") && !r.actions.has("s3:putobject") && r.unclassified.has("nope:thing"));
r = C.statementActions(C.normStatement({ Effect: "Allow", NotAction: "iam:*", Resource: "*" }, 0));
assert(r.notAction && !r.actions.has("iam:passrole") && r.actions.has("lambda:createfunction"));
assert.strictEqual(r.actions.size, total - C.expandAction("iam:*").length);
r = C.statementActions(C.normStatement({ Effect: "Allow", Action: ["*", "nope:x"], Resource: "*" }, 0));
assert(r.all && r.actions.size === total && r.unclassified.size === 0);
console.log("ok 5: expansión contra Policy Sentry (" + total + " acciones), NotAction y \"*\"");
console.log("\nTODO OK (núcleo del motor)");
