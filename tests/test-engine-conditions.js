// Motor de condiciones: semántica de AWS, avisos con fuente y evaluación estática de iam:PassedToService.
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/condition-keys.js", "js/engine/core.js", "js/engine/conditions.js"]);
const C = sb.IAMLens.engine.conditions;
const text = parts => parts.map(p => p.v).join("");
const one = (effect, cond) => C.explain({ Statement: [{ Effect: effect, Action: "s3:GetObject", Resource: "*", Condition: cond }] })[0];
const codes = st => Array.from(st.warnings, w => w.code).sort(); // arreglo del contexto de la prueba (no del vm)
const clauseText = (effect, cond) => text(one(effect, cond).clauses[0].parts);

// 0) dato
const K = sb.IAMLensData.conditionKeys;
assert.strictEqual(Object.keys(K.global).length + Object.keys(K.globalPrefix).length, 62);
assert(Object.keys(K.service).length > 1000);
console.log("ok 0: claves de condición cargadas (62 globales,", Object.keys(K.service).length, "de servicio)");

// 1) varios valores = O; negado con varios valores = NOR, y se cumple si falta la clave
let t = clauseText("Allow", { StringEquals: { "aws:RequestedRegion": ["us-east-1", "us-west-2"] } });
assert.strictEqual(t, "la región a la que se llama es uno de us-east-1 o us-west-2");
let st = one("Allow", { StringNotEquals: { "aws:RequestedRegion": ["us-east-1", "us-west-2"] } });
assert.strictEqual(text(st.clauses[0].parts), "la región a la que se llama no es ninguno de us-east-1 ni us-west-2 (si la solicitud no trae esta clave, también se cumple)");
assert.deepStrictEqual(codes(st), ["negated-allow"]);
assert.deepStrictEqual(codes(one("Deny", { StringNotEquals: { "aws:RequestedRegion": "us-east-1" } })), [], "en un Deny no se avisa del negado");
console.log("ok 1: O, NOR y clave ausente en negados");

// 2) IfExists
st = one("Allow", { StringEqualsIfExists: { "aws:RequestedRegion": "us-east-1" } });
assert(/se cumple igual\)$/.test(text(st.clauses[0].parts)));
assert.deepStrictEqual(codes(st), ["ifexists-allow"]);
assert.deepStrictEqual(codes(one("Deny", { StringEqualsIfExists: { "aws:RequestedRegion": "us-east-1" } })), []);
console.log("ok 2: IfExists");

// 3) ForAllValues: vacío o ausente se cumple; en Allow sin Null avisa; con Null false no
st = one("Allow", { "ForAllValues:StringEquals": { "aws:TagKeys": ["Alpha", "Beta"] } });
assert.strictEqual(text(st.clauses[0].parts), "cada valor de las claves de etiqueta enviadas en la solicitud es uno de Alpha o Beta (también se cumple si la solicitud no trae ningún valor)");
assert.deepStrictEqual(codes(st), ["forall-allow-no-null"]);
st = one("Allow", { "ForAllValues:StringEquals": { "aws:TagKeys": ["Alpha"] }, Null: { "aws:TagKeys": "false" } });
assert.deepStrictEqual(codes(st), []);
assert.strictEqual(text(st.clauses[1].parts), "la solicitud trae las claves de etiqueta enviadas en la solicitud");
st = one("Allow", { "ForAnyValue:StringEquals": { "aws:CalledVia": "athena.amazonaws.com" } });
assert.strictEqual(text(st.clauses[0].parts), "al menos un valor de los servicios que hicieron la solicitud en nombre de quien llama es uno de athena.amazonaws.com");
assert.deepStrictEqual(codes(st), []);
console.log("ok 3: ForAllValues / ForAnyValue");

// 4) prefijos de conjunto con claves de un valor; clave de varios valores sin prefijo
assert.deepStrictEqual(codes(one("Deny", { "ForAllValues:StringEquals": { "aws:RequestedRegion": "us-east-1" } })), ["forall-single"]);
assert.deepStrictEqual(codes(one("Deny", { "ForAnyValue:StringEquals": { "aws:RequestedRegion": "us-east-1" } })), ["foranyvalue-single"]);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "aws:TagKeys": "Alpha" } })), ["missing-qualifier"]);
const multiSvc = Object.keys(K.service).find(k => K.service[k] === "Sm");
assert(multiSvc && C.keyInfo(multiSvc).multi === true);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { [multiSvc]: "x" } })), ["missing-qualifier"]);
console.log("ok 4: claves de uno y de varios valores (" + multiSvc + ")");

// 5) Null y Bool
assert.strictEqual(clauseText("Deny", { Null: { "aws:ResourceTag/Team": "true" } }), "la solicitud no trae la etiqueta Team del recurso");
assert.strictEqual(clauseText("Deny", { Bool: { "aws:SecureTransport": "false" } }), "no se cumple que la solicitud usa TLS (false)");
assert.strictEqual(clauseText("Allow", { Bool: { "aws:MultiFactorAuthPresent": "true" } }), "se usó MFA para obtener las credenciales temporales (true)");
assert.deepStrictEqual(codes(one("Allow", { Bool: { "aws:SecureTransport": "yes" } })), ["bool-value"]);
assert.deepStrictEqual(codes(one("Allow", { Bool: { "aws:SecureTransport": ["true", "false"] } })), ["bool-multiple"]);
assert.deepStrictEqual(codes(one("Allow", { NullIfExists: { "aws:TagKeys": "true" } })), ["null-ifexists"]);
assert.deepStrictEqual(codes(one("Allow", { "ForAllValues:Null": { "aws:TagKeys": "true" } })), ["null-qualifier"]);
assert.deepStrictEqual(codes(one("Allow", { Null: { "aws:TagKeys": "si" } })), ["null-value"]);
console.log("ok 5: Null y Bool");

// 6) operador y claves desconocidas, obsoletas, falsificables, de proveedor de identidad
assert.deepStrictEqual(codes(one("Allow", { StringEqualz: { "aws:RequestedRegion": "x" } })), ["unknown-operator"]);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "aws:SourceIpp": "x" } })), ["unknown-global-key"]);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "s3:prefixx": "x" } })), ["unknown-service-key"]);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "s3:prefix": "home/" } })), []);
assert.strictEqual(clauseText("Deny", { StringEquals: { "s3:prefix": "home/" } }), "el prefijo que se pide al listar el bucket es home/");
assert.deepStrictEqual(codes(one("Deny", { ArnEquals: { "aws:ARN": "arn:aws:iam::111122223333:user/x" } })), ["deprecated-key"]);
assert.deepStrictEqual(codes(one("Allow", { StringEquals: { "aws:UserAgent": "x" } })), ["untrustworthy-key"]);
assert.deepStrictEqual(codes(one("Allow", { StringEquals: { "aws:referer": "x" } })), ["untrustworthy-key"]);
st = one("Allow", { StringLike: { "token.actions.githubusercontent.com:sub": "repo:org/app:*" } });
assert.deepStrictEqual(codes(st), []);
assert.strictEqual(text(st.clauses[0].parts), "el sujeto (sub) del token de token.actions.githubusercontent.com coincide con el patrón repo:org/app:*");
assert.deepStrictEqual(codes(one("Deny", { stringequals: { "AWS:SOURCEVPCE": "vpce-1" } })), [], "operadores y claves sin distinguir mayúsculas");
console.log("ok 6: claves desconocidas, obsoletas, falsificables y de IdP");

// 7) tipos y formatos
assert.deepStrictEqual(codes(one("Deny", { NumericEquals: { "aws:SourceIp": "1" } })), ["type-mismatch"]);
assert.deepStrictEqual(codes(one("Deny", { StringLike: { "aws:PrincipalArn": "arn:aws:iam::*:role/x" } })), ["string-like-arn"]);
assert.deepStrictEqual(codes(one("Deny", { ArnLike: { "aws:PrincipalArn": "arn:aws:iam::*:role/x" } })), []);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "aws:PrincipalArn": "arn:aws:iam::111122223333:role/x" } })), []);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "s3:prefix": "home/*" } })), ["wildcard-without-like"]);
assert.deepStrictEqual(codes(one("Deny", { StringEquals: { "s3:prefix": "home/${aws:username}" } })), []);
assert(/variables de política/.test(clauseText("Deny", { StringEquals: { "s3:prefix": "home/${aws:username}" } })));
assert.deepStrictEqual(codes(one("Deny", { StringLike: { "s3:prefix": "*" } })), ["like-star"]);
assert.deepStrictEqual(codes(one("Deny", { NumericLessThan: { "aws:MultiFactorAuthAge": "una hora" } })), ["number-value"]);
assert.deepStrictEqual(codes(one("Deny", { DateGreaterThan: { "aws:CurrentTime": "ayer" } })), ["date-value"]);
assert.deepStrictEqual(codes(one("Deny", { DateGreaterThan: { "aws:CurrentTime": "2026-01-01T00:00:00Z" } })), []);
assert.deepStrictEqual(codes(one("Deny", { DateGreaterThan: { "aws:EpochTime": "1767225600" } })), []);
assert.deepStrictEqual(codes(one("Deny", { NumericGreaterThan: { "aws:EpochTime": "1767225600" } })), [], "EpochTime acepta Date o Numeric");
assert.deepStrictEqual(codes(one("Deny", { NotIpAddress: { "aws:SourceIp": "300.1.1.1/8" } })), ["ip-value"]);
assert.deepStrictEqual(codes(one("Deny", { NotIpAddress: { "aws:SourceIp": ["203.0.113.0/24", "2001:db8::/32"] } })), []);
console.log("ok 7: tipos, comodines y formatos de valor");

// 8) IP privadas en aws:SourceIp y MFA en un Deny
assert.deepStrictEqual(codes(one("Allow", { IpAddress: { "aws:SourceIp": ["10.0.0.0/8", "192.168.1.0/24"] } })), ["private-ip"]);
assert.deepStrictEqual(codes(one("Deny", { NotIpAddress: { "aws:SourceIp": "172.16.0.0/12" } })), ["private-not-ip"]);
assert.deepStrictEqual(codes(one("Allow", { IpAddress: { "aws:SourceIp": ["10.0.0.0/8", "203.0.113.0/24"] } })), []);
assert.deepStrictEqual(codes(one("Deny", { Bool: { "aws:MultiFactorAuthPresent": "false" } })), ["mfa-deny-no-ifexists"]);
assert.deepStrictEqual(codes(one("Deny", { BoolIfExists: { "aws:MultiFactorAuthPresent": "false" } })), []);
assert.deepStrictEqual(codes(one("Allow", { StringEquals: { "aws:RequestedRegion": [] } })), ["empty-values"]);
console.log("ok 8: IP privadas, MFA y valores vacíos");

// 9) oración del statement
const ex = C.explain({ Statement: [
  { Sid: "Leer", Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: "arn:aws:s3:::b/*" },
  { Effect: "Allow", NotAction: "iam:*", Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } },
  { Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" },
]});
assert.strictEqual(text(ex[0].sentence), "Esto permite s3:getobject y s3:listbucket sobre arn:aws:s3:::b/*, sin condiciones adicionales.");
assert.strictEqual(ex[0].sid, "Leer"); assert.strictEqual(ex[0].hasCondition, false);
assert.strictEqual(text(ex[1].sentence), "Esto permite todas las acciones excepto iam:* sobre * solo si:");
assert(ex[1].notAction && ex[1].hasCondition && ex[1].clauses.length === 1);
assert.strictEqual(text(ex[2].sentence), "Esto permite a lambda.amazonaws.com sts:assumerole, sin condiciones adicionales.");
const long = C.explain({ Statement: [{ Effect: "Allow", Action: ["a:1","a:2","a:3","a:4","a:5","a:6","a:7"], Resource: "*" }] })[0];
assert.strictEqual(text(long.sentence), "Esto permite a:1, a:2, a:3, a:4, a:5 y 2 más sobre *, sin condiciones adicionales.");
console.log("ok 9: oración del statement");

// 10) lo que viene de la política nunca queda dentro de partes "text" u "op" (el render escapa por tipo)
const evil = "<img src=x onerror=alert(1)>";
const hx = C.explain({ Statement: [{ Sid: evil, Effect: "Allow", Action: evil, Resource: evil, Condition: { [evil]: { [evil]: evil }, StringEquals: { [evil + ":k"]: evil } } }] })[0];
const all = hx.sentence.concat(...hx.clauses.map(c => c.parts), ...hx.warnings.map(w => w.parts));
assert(all.every(p => ["text", "op", "val", "key"].includes(p.t)));
assert(all.filter(p => p.t === "text" || p.t === "op").every(p => p.v.indexOf("<") === -1), "texto de la política dentro de una parte de texto fijo");
assert(all.some(p => p.t === "val" && p.v.indexOf(evil.toLowerCase()) !== -1) && all.some(p => p.t === "key" && p.v === evil));
console.log("ok 10: la entrada solo aparece en partes val/key");

// 11) iam:PassedToService (E2)
const P = (op, v, extra) => Object.assign({ [op]: { "iam:PassedToService": v } }, extra || {});
assert.strictEqual(C.passedToServiceAllows(null, "lambda.amazonaws.com"), true);
assert.strictEqual(C.passedToServiceAllows(P("StringEquals", "ec2.amazonaws.com"), "lambda.amazonaws.com"), false);
assert.strictEqual(C.passedToServiceAllows(P("StringEquals", ["ec2.amazonaws.com", "lambda.amazonaws.com"]), "lambda.amazonaws.com"), true);
assert.strictEqual(C.passedToServiceAllows(P("StringLike", "lambda.*"), "lambda.amazonaws.com"), true);
assert.strictEqual(C.passedToServiceAllows(P("StringNotEquals", "lambda.amazonaws.com"), "lambda.amazonaws.com"), false);
assert.strictEqual(C.passedToServiceAllows(P("StringNotEquals", "ec2.amazonaws.com"), "lambda.amazonaws.com"), true);
assert.strictEqual(C.passedToServiceAllows(P("StringEquals", "LAMBDA.amazonaws.com"), "lambda.amazonaws.com"), true);
assert.strictEqual(C.passedToServiceAllows(P("StringEquals", "lambda.amazonaws.com", { Bool: { "aws:SecureTransport": "true" } }), "lambda.amazonaws.com"), null);
assert.strictEqual(C.passedToServiceAllows(P("StringEquals", "ec2.amazonaws.com", { Bool: { "aws:SecureTransport": "true" } }), "lambda.amazonaws.com"), false);
assert.strictEqual(C.passedToServiceAllows({ Bool: { "aws:SecureTransport": "true" } }, "lambda.amazonaws.com"), null);
console.log("ok 11: iam:PassedToService se evalúa; el resto queda como no evaluado");

// 12) cada aviso trae enlace a la documentación de AWS
const docs = new Set();
[["Allow", { "ForAllValues:StringEquals": { "aws:RequestedRegion": "x" } }], ["Allow", { StringNotEqualsIfExists: { "aws:UserAgent": "x" } }],
 ["Deny", { Bool: { "aws:MultiFactorAuthPresent": "false" } }]].forEach(([e, c]) => one(e, c).warnings.forEach(w => docs.add(w.doc)));
assert([...docs].every(d => /^https:\/\/docs\.aws\.amazon\.com\/IAM\/latest\/UserGuide\//.test(d)), [...docs].join("\n"));
console.log("ok 12: avisos con enlace a docs.aws.amazon.com");
console.log("\nTODO OK (motor de condiciones)");
