// Diff de seguridad: comodines, niveles de acceso, contención de ARN, condiciones, Deny y rutas que se abren o cierran.
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/access-levels.js", "js/data/privesc-patterns.js", "js/data/condition-keys.js",
  "js/engine/core.js", "js/engine/conditions.js", "js/engine/policy.js", "js/engine/diff.js"]);
const D = sb.IAMLens.engine.diff, C = sb.IAMLens.engine.core;
const doc = (...Statement) => ({ Version: "2012-10-17", Statement });
const allow = (Action, Resource = "*", extra) => Object.assign({ Effect: "Allow", Action, Resource }, extra || {});
const ids = l => Array.from(l, f => f.id).sort();

// 1) solo orden, Sid y formato: sin cambios de seguridad
let r = D.compare(doc(allow(["s3:GetObject", "s3:ListBucket"], ["arn:aws:s3:::b", "arn:aws:s3:::b/*"])),
                  doc(Object.assign(allow(["S3:ListBucket", "s3:getobject"], ["arn:aws:s3:::b/*", "arn:aws:s3:::b"]), { Sid: "Nuevo" })));
assert(r.unchanged && !r.widens && !r.narrows, JSON.stringify(r.counts));
r = D.compare(doc(allow("s3:GetObject"), allow("s3:PutObject")), doc(allow(["s3:GetObject", "s3:PutObject"])));
assert(r.unchanged, "dividir o juntar statements no cambia nada");
console.log("ok 1: orden, Sid, mayúsculas de acciones y statements partidos no cuentan como cambios");

// 2) comodines expandidos por acción concreta y nivel
r = D.compare(doc(allow("s3:GetObject")), doc(allow("s3:Get*")));
const getN = C.expandAction("s3:get*").length;
assert.strictEqual(r.counts.gained, getN - 1);
assert(r.actions.gained.every(g => g.service === "s3" && g.action.startsWith("s3:get")));
const s3 = r.actions.gainedByService[0];
assert(s3.service === "s3" && s3.total === getN - 1 && s3.levels.read > 0 && !s3.allOfService);
r = D.compare(doc(allow("s3:GetObject")), doc(allow("s3:*")));
assert(r.actions.gainedByService[0].levels.perm > 0 && r.actions.gained[0].level === "perm", "primero los de nivel Permisos");
r = D.compare(doc(allow("s3:GetObject")), doc(allow(["s3:GetObject", "nope:Thing"])));
assert(r.counts.gained === 1 && r.actions.gained[0].action === "nope:thing" && r.actions.gained[0].level === null);
console.log("ok 2: s3:Get* = " + (getN - 1) + " acciones nuevas; niveles y acciones fuera de la tabla");

// 3) recursos: contención de comodines y mayúsculas de ARN
r = D.compare(doc(allow("s3:GetObject", "arn:aws:s3:::b/x/*")), doc(allow("s3:GetObject", "arn:aws:s3:::b/*")));
assert(r.counts.widened === 1 && r.counts.narrowed === 0 && r.widens && !r.narrows);
assert.deepStrictEqual(Array.from(r.resources.widened[0].changed), ["arn:aws:s3:::b/*"]);
r = D.compare(doc(allow("s3:GetObject", "arn:aws:s3:::b/*")), doc(allow("s3:GetObject", "arn:aws:s3:::b/x/*")));
assert(r.counts.narrowed === 1 && r.counts.widened === 0 && r.narrows && !r.widens);
r = D.compare(doc(allow("s3:GetObject", "arn:aws:s3:::Bucket/*")), doc(allow("s3:GetObject", "arn:aws:s3:::bucket/*")));
assert(r.counts.widened === 1 && r.counts.narrowed === 1, "los ARN distinguen mayúsculas: no es el mismo recurso");
r = D.compare(doc(allow("s3:GetObject", ["arn:aws:s3:::b/a", "arn:aws:s3:::b/b"])), doc(allow("s3:GetObject", "arn:aws:s3:::b/*")));
assert(r.counts.widened === 1 && r.counts.narrowed === 0, "b/* cubre b/a y b/b");
r = D.compare(doc(allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::b/x")), doc(allow(["s3:GetObject", "s3:PutObject"], "*")));
assert(r.resources.widened.length === 1 && r.resources.widened[0].actions.length === 2, "agrupa acciones con el mismo cambio");
console.log("ok 3: recursos ampliados y reducidos, mayúsculas de ARN y agrupación");

// 4) condiciones
const mfa = { Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } };
r = D.compare(doc(allow("iam:CreatePolicyVersion", "*", mfa)), doc(allow("iam:CreatePolicyVersion")));
assert(r.counts.conditionsRemoved === 1 && r.widens && r.counts.gained === 0);
assert.strictEqual(r.counts.nowUnconditional, 1, "el hallazgo deja de depender de la condición");
r = D.compare(doc(allow("iam:CreatePolicyVersion")), doc(allow("iam:CreatePolicyVersion", "*", mfa)));
assert(r.counts.conditionsAdded === 1 && r.narrows && !r.widens);
r = D.compare(doc(allow("s3:GetObject", "*", mfa)), doc(allow("s3:GetObject", "*", { Condition: { Bool: { "aws:SecureTransport": "true" } } })));
assert.strictEqual(r.counts.conditionsChanged, 1);
r = D.compare(doc(allow("s3:GetObject", "*", { Condition: { StringEquals: { "aws:RequestedRegion": ["a", "b"] } } })),
              doc(allow("s3:GetObject", "*", { Condition: { StringEquals: { "aws:RequestedRegion": ["b", "a"] } } })));
assert(r.unchanged, "el orden de los valores de una condición no cuenta");
console.log("ok 4: condiciones quitadas, agregadas y cambiadas");

// 5) Deny
r = D.compare(doc(allow("iam:*"), { Effect: "Deny", Action: "iam:CreatePolicyVersion", Resource: "*" }), doc(allow("iam:*")));
assert(r.counts.denyRemoved === 1 && r.counts.gained === 1 && r.actions.gained[0].action === "iam:createpolicyversion");
assert(ids(r.opened).indexOf("createpolicyversion") !== -1, "quitar el Deny abre la ruta");
r = D.compare(doc(allow("iam:*")), doc(allow("iam:*"), { Effect: "Deny", Action: "s3:*", Resource: "*", Condition: mfa.Condition }));
assert(r.counts.denyAdded === 1 && r.counts.lost === 0, "un Deny con condición se lista pero no quita acciones");
console.log("ok 5: Deny agregados y quitados");

// 6) rutas que se abren y se cierran
r = D.compare(doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction"])), doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"])));
assert(ids(r.opened).indexOf("lambda-001") !== -1 && r.closed.length === 0, ids(r.opened).join(","));
assert(r.newFindings.length >= r.opened.length);
r = D.compare(doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole"])), doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction"])));
assert(ids(r.closed).indexOf("lambda-001") !== -1 && r.opened.length === 0);
console.log("ok 6: rutas que se abren y se cierran");

// 7) crear, borrar y Action "*"
r = D.compare(null, doc(allow("iam:PassRole")));
assert(r.created && r.counts.gained === 1 && r.newFindings.length > 0);
r = D.compare(doc(allow("iam:PassRole")), null);
assert(r.deleted && r.counts.lost === 1 && r.resolved.length > 0);
r = D.compare(doc(allow("s3:*")), doc(allow("*")));
assert(r.actions.allGained && r.counts.gained > 20000);
assert(r.actions.gainedByService.some(s => s.allOfService), "servicios completos marcados");
console.log("ok 7: crear, borrar y Action \"*\" (" + r.counts.gained + " acciones)");
console.log("\nTODO OK (diff de seguridad)");
