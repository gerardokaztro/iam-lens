// Lógica de la interfaz nueva que no depende del DOM: análisis del texto pegado, rangos de statements,
// diff con riesgos nuevos, cláusulas de condiciones y datos que el motor de cuenta entrega a la pantalla.
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/privesc-patterns.js", "js/data/access-levels.js", "js/data/account-example.js",
  "js/analyzer.js", "js/conditions.js", "js/diff.js", "js/account-engine.js", "js/editor.js"]);
const L = sb.IAMLens;
const parse = L.parsePolicy;

// 1) vacío, válido y errores con línea, columna y pista
assert.strictEqual(parse("").empty, true);
assert.strictEqual(parse("  \n ").empty, true, "solo espacios cuenta como vacío");
let p = parse('{ "Statement": { "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*" } }');
assert(p.ok && p.statements.length === 1 && p.actions === 2, "Statement como objeto suelto: 1 statement, 2 acciones");
p = parse('{\n  "Statement": [\n    { "Effect": "Allow", "Action": "s3:*", "Resource": "*", }\n  ]\n}');
assert(p.ok === false && p.error.line === 3, "coma sobrante: línea 3, fue " + p.error.line);
assert(/línea 3, columna \d+/.test(p.error.msg) && /coma sobrante/.test(p.error.hint) && /«}»/.test(p.error.hint), p.error.msg + " | " + p.error.hint);
assert(p.error.raw.length > 0, "se conserva el mensaje original del parser");
p = parse("{'Statement': []}");
assert(p.ok === false && /comillas dobles/.test(p.error.hint), p.error.hint);
p = parse('{ "Statement": [ { "Effect": "Allow"');
assert(p.ok === false && /termina antes de tiempo/.test(p.error.hint), p.error.hint);
p = parse('{ "Version": "2012-10-17" }');
assert(p.ok === false && /Statement/.test(p.error.msg), "sin Statement: " + p.error.msg);
p = parse("[1,2]");
assert(p.ok === false && /objeto/.test(p.error.msg), "un arreglo no es una política");
p = parse("hola");
assert(p.ok === false && p.error.line === 1, "texto que no es JSON");
console.log("ok 1: parsePolicy (vacío, válido, línea/columna, pistas, forma)");

// 1b) el localizador de errores de JSON coincide con el parser nativo. Se rompen textos válidos al azar (semilla fija) y se exige:
//     (a) detecta error exactamente cuando JSON.parse falla, (b) no marca ninguno válido, (c) misma posición que informa V8.
//     JSON.parse no informa posición en errores comunes (valor que falta) ni igual en Safari/Firefox: por eso hay localizador propio.
(function(){
  const loc = L.locateJsonError;
  let seed = 12345; const rnd = () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296;
  const pick = a => a[Math.floor(rnd() * a.length)];
  const base = [ { Version: "2012-10-17", Statement: [{ Sid: "A", Effect: "Allow", Action: ["s3:GetObject"], Resource: "*", Condition: { Bool: { "aws:SecureTransport": "true" } } }] },
    { a: [1, -2.5e3, 0, true, false, null, "é\u00f1\\ \"q\" \n\t"], b: {}, c: [], d: { e: [{}, [], [[]]] } }, "str", 42, [], {}, null, true, [1, [2, [3, [4]]]] ];
  const texts = []; base.forEach(b => { texts.push(JSON.stringify(b), JSON.stringify(b, null, 2), JSON.stringify(b, null, "\t")); });
  const junk = ["", " ", ",", ":", "{", "}", "[", "]", '"', "'", "\\", "\n", "x", "1", "-", ".", "tru", "nul", "01", "1.", "1e", '"\\u12"', "\u0001", "//c"];
  let valid = 0, broken = 0, compared = 0; const bad = [];
  texts.forEach(t => assert.strictEqual(loc(t), null, "válido marcado como error: " + t.slice(0, 40)));
  for (let n = 0; n < 20000; n++) {
    let t = pick(texts);
    for (let j = 1 + Math.floor(rnd() * 3); j > 0; j--) {
      const at = Math.floor(rnd() * (t.length + 1)), op = Math.floor(rnd() * 3);
      t = op === 0 ? t.slice(0, at) + pick(junk) + t.slice(at) : op === 1 ? t.slice(0, at) + t.slice(at + 1 + Math.floor(rnd() * 3)) : t.slice(0, at);
    }
    let err = null; try { JSON.parse(t); } catch (e) { err = e; }
    const p = loc(t);
    if (!err) { valid++; if (p !== null) bad.push("válido marcado: " + JSON.stringify(t).slice(0, 60)); continue; }
    broken++;
    if (p === null) { bad.push("error no detectado: " + JSON.stringify(t).slice(0, 60)); continue; }
    const m = /position (\d+)/.exec(err.message);
    if (m) { compared++; if (p !== +m[1]) bad.push("posición distinta a V8 (" + m[1] + " vs " + p + "): " + JSON.stringify(t).slice(0, 60)); }
  }
  assert.strictEqual(JSON.stringify(bad.slice(0, 5)), "[]", bad.length + " discrepancias");
  assert(valid > 1000 && broken > 5000 && compared > 2000, "la muestra debe ser significativa: " + [valid, broken, compared]);
  console.log("ok 1b: localizador de errores = parser nativo (" + valid + " válidos, " + broken + " rotos, " + compared + " con posición de V8 idéntica)");
})();
// errores que V8 reporta SIN posición: la interfaz igual los ubica
p = parse('{\n  "Effect": ,\n  "x": 1\n}');
assert(p.ok === false && p.error.line === 2 && /Falta el valor/.test(p.error.hint), JSON.stringify(p.error));
p = parse("hola");
assert(p.ok === false && p.error.line === 1 && p.error.col === 1, JSON.stringify(p.error));
console.log("ok 1c: errores sin posición del parser nativo se ubican igual");

// 2) rangos de líneas de cada statement (para resaltar el que causa un hallazgo)
const txt = JSON.stringify({ Version: "2012-10-17", Statement: [
  { Sid: "A", Effect: "Allow", Action: ["x:y"], Resource: "*" },
  { Sid: "B {con llaves} y \"comillas\"", Effect: "Deny", Action: "z:w", Resource: "*" } ] }, null, 2);
const lines = txt.split("\n");
let r = L.stmtRanges(txt);
assert.strictEqual(r.length, 2, "dos statements");
assert(lines[r[0][0] - 1].trim() === "{" && lines[r[0][1] - 1].trim() === "}," , "A abre y cierra en sus líneas: " + JSON.stringify(r));
assert(lines[r[1][0] - 1].trim() === "{" && lines[r[1][1] - 1].trim() === "}", "B abre y cierra en sus líneas (las llaves dentro de cadenas no cuentan)");
assert(r[0][1] < r[1][0], "los rangos no se superponen");
r = L.stmtRanges('{\n  "Statement": {\n    "Effect": "Allow"\n  }\n}');
assert.strictEqual(JSON.stringify(r), "[[2,4]]", "Statement como objeto suelto");
assert.strictEqual(JSON.stringify(L.stmtRanges("{}")), "[]", "sin Statement no hay rangos");
console.log("ok 2: stmtRanges");

// 3) diff: ganados, perdidos, sin cambios, por servicio, y riesgos nuevos solo si no estaban antes
const A = { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::b"] }] };
const B = { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: ["arn:aws:s3:::b"] },
                        { Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] };
let d = L.diff.diffPolicies(A, B);
assert.strictEqual(d.same.length, 1, "s3:getobject no cambia");
assert.strictEqual(d.lost.length, 1); assert.strictEqual(d.lost[0].a, "s3:listbucket");
assert.strictEqual(d.gained.length, 3);
assert(d.gainedBySvc.s3.length === 1 && d.gainedBySvc.iam.length === 1 && d.gainedBySvc.ec2.length === 1 && d.lostBySvc.s3.length === 1, "agrupado por servicio");
assert(d.newRisks.some(f => /ec2:RunInstances/.test(f.title)), "PassRole + RunInstances es un riesgo nuevo en B");
d = L.diff.diffPolicies(B, B);
assert(d.gained.length === 0 && d.lost.length === 0 && d.newRisks.length === 0, "una política contra sí misma: sin cambios ni riesgos nuevos");
d = L.diff.diffPolicies(B, A);
assert.strictEqual(d.newRisks.length, 0, "quitar riesgos no crea riesgos nuevos");
const html = L.diff.renderHtml(L.diff.diffPolicies(A, B));
assert(/\+3<\/b><span>permisos ganados/.test(html) && /−1<\/b><span>permisos perdidos/.test(html) && /riesgo/.test(html) && /class="dl del"/.test(html));
assert(/ok-state/.test(L.diff.renderHtml(L.diff.diffPolicies(A, A))), "sin cambios -> estado verde");
console.log("ok 3: diff (ganados/perdidos/sin cambios, por servicio, riesgos nuevos)");

// 4) condiciones: solo los statements con Condition; cláusula por operador y clave; frases conocidas o null
const pol = { Statement: [
  { Sid: "Sin", Effect: "Allow", Action: "s3:GetObject", Resource: "*" },
  { Sid: "Con", Effect: "Deny", Action: ["s3:*"], Resource: "*", Condition: { StringEquals: { "aws:PrincipalOrgID": ["o-1", "o-2"] }, MadeUpOp: { "custom:key": "v" } } } ] };
const ex = L.conditions.explain(pol);
assert.strictEqual(ex.length, 1); assert(ex[0].sid === "Con" && ex[0].effect === "Deny" && ex[0].idx === 1);
assert.strictEqual(ex[0].clauses.length, 2);
assert(ex[0].clauses[0].verb === "es exactamente" && /organización/.test(ex[0].clauses[0].label) && ex[0].clauses[0].vals.length === 2, JSON.stringify(ex[0].clauses[0]));
assert(ex[0].clauses[1].verb === null && ex[0].clauses[1].label === null && ex[0].clauses[1].op === "MadeUpOp" && ex[0].clauses[1].key === "custom:key", "operador y clave desconocidos: sin frase inventada");
const ch = L.conditions.renderHtml(pol);
assert(/Esto deniega/.test(ch) && /solo si/.test(ch) && /MadeUpOp · custom:key|MadeUpOp<\/span>|MadeUpOp/.test(ch) && /o-1/.test(ch) && / o /.test(ch));
assert(/no tiene bloques Condition/.test(L.conditions.renderHtml({ Statement: [pol.Statement[0]] })), "sin Condition: nota informativa");
console.log("ok 4: condiciones (cláusulas, Deny, desconocidos sin inventar frases)");

// 5) modo cuenta: el motor entrega las políticas evaluadas de cada identidad (también las heredadas por grupo)
const res = L.accountEngine.analyzeText(JSON.stringify(sb.IAMLensData.accountExample));
const dev = res.identities.find(i => i.name === "dev-ci");
assert(dev && Array.isArray(dev.policies) && dev.policies.length > 0, "dev-ci trae sus políticas evaluadas: " + JSON.stringify(dev && dev.policies));
assert(res.identities.some(i => i.policies.some(x => /^grupo /.test(x))), "alguna identidad hereda políticas de un grupo y lo dice");
assert(res.identities.every(i => Array.isArray(i.policies)), "todas las identidades traen la lista");
console.log("ok 5: políticas evaluadas por identidad:", dev.policies.join(" | "));
console.log("\nTODO OK (interfaz)");
