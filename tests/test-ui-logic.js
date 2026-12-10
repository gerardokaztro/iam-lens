// Lógica de la interfaz nueva que no depende del DOM: análisis del texto pegado, rangos de statements,
// diff con riesgos nuevos, cláusulas de condiciones y datos que el motor de cuenta entrega a la pantalla.
const assert = require("assert");
const { load, ENGINE } = require("./harness");
const { sb } = load(ENGINE.concat(["js/data/account-example.js", "js/analyzer.js", "js/conditions.js", "js/diff.js", "js/editor.js", "js/export.js"]));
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

// 3) diff de seguridad: acciones por nivel, por servicio, riesgos nuevos solo si no estaban antes, y render
const A = { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::b"] }] };
const B = { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:PutObject"], Resource: ["arn:aws:s3:::b"] },
                        { Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] };
let d = L.diff.diffPolicies(A, B);
assert.strictEqual(d.counts.lost, 1); assert.strictEqual(d.actions.lost[0].action, "s3:listbucket");
assert.strictEqual(d.counts.gained, 3);
assert.deepStrictEqual(Array.from(d.actions.gainedByService, x => x.service).sort(), ["ec2", "iam", "s3"], "agrupado por servicio");
assert(d.opened.some(f => /ec2:RunInstances/.test(f.title)), "PassRole + RunInstances es una ruta que se abre en B");
d = L.diff.diffPolicies(B, B);
assert(d.unchanged && d.newFindings.length === 0, "una política contra sí misma: sin cambios ni riesgos nuevos");
d = L.diff.diffPolicies(B, A);
assert.strictEqual(d.newFindings.length, 0, "quitar riesgos no crea riesgos nuevos");
assert(d.closed.length > 0, "y la ruta se cierra");
let html = L.diff.renderHtml(L.diff.diffPolicies(A, B));
assert(/\+3<\/b><span>acciones ganadas/.test(html) && /−1<\/b><span>acción perdida/.test(html) && /riesgos? nuevos?/.test(html) && /class="dl del"/.test(html), html.slice(0, 400));
assert(/<span class="lv perm">Permisos<\/span> iam:passrole/.test(html), "cada acción ganada lleva su nivel");
assert(/Rutas de escalación que se abren/.test(html), "lista de rutas que se abren");
assert(/ok-state/.test(L.diff.renderHtml(L.diff.diffPolicies(A, A))), "sin cambios -> estado verde");
html = L.diff.renderHtml(L.diff.diffPolicies({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/x/*" }] },
                                               { Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] }));
assert(/ahora también arn:aws:s3:::b\/\*/.test(html) && /con más recursos/.test(html), "recurso ampliado");
console.log("ok 3: diff de seguridad (niveles, servicios, rutas, recursos ampliados) y su render");

// 4) condiciones: un elemento por statement, cláusulas en lenguaje simple, avisos con fuente, desconocidos sin inventar
const pol = { Statement: [
  { Sid: "Sin", Effect: "Allow", Action: "s3:GetObject", Resource: "*" },
  { Sid: "Con", Effect: "Deny", Action: ["s3:*"], Resource: "*", Condition: { StringEquals: { "aws:PrincipalOrgID": ["o-1", "o-2"] }, MadeUpOp: { "custom:key": "v" } } } ] };
const ex = L.conditions.explain(pol);
assert.strictEqual(ex.length, 2); assert.strictEqual(L.conditions.withCondition(ex).length, 1);
const con = ex[1];
assert(con.sid === "Con" && con.effect === "Deny" && con.index === 1 && con.clauses.length === 2);
const ptxt = parts => parts.map(p => p.v).join("");
assert.strictEqual(ptxt(con.clauses[0].parts), "la organización de quien hace la solicitud es uno de o-1 o o-2");
assert(con.clauses[1].op === null && con.warnings.some(w => w.code === "unknown-operator"), "operador desconocido: se avisa, sin frase inventada");
const ch = L.conditions.renderHtml(pol);
assert(/Esto <span class="op">deniega<\/span>/.test(ch) && /<em>solo si<\/em>/.test(ch) && /MadeUpOp · custom:key/.test(ch) && /o-1/.test(ch) && /Fuente: AWS/.test(ch), ch.slice(0, 600));
assert(/no tiene bloques Condition/.test(L.conditions.renderHtml({ Statement: [pol.Statement[0]] })), "sin Condition: nota informativa");
console.log("ok 4: condiciones (cláusulas, Deny, avisos con fuente, desconocidos sin inventar frases)");

// 4b) exportar: la barra y el Markdown que arma el motor
assert(/data-exp="copy"/.test(L.exporter.barHtml("x")) && /data-exp="download"/.test(L.exporter.barHtml("x")) && /data-exp="mask"/.test(L.exporter.barHtml("x")));
const md = L.exporter.markdown({ kind: "diff", data: L.diff.diffPolicies(A, B) }, true);
assert(/^<!-- iam-lens-report -->\n# IAM Lens · Diff de seguridad/.test(md) && /IDs de cuenta se muestran ocultos/.test(md) && new RegExp(L.exporter.VERSION.replace(/\./g, "\\.")).test(md));
console.log("ok 4b: exportar a Markdown");

// 5) modo cuenta: el motor entrega las políticas evaluadas de cada identidad (también las heredadas por grupo)
const res = L.accountEngine.analyzeText(JSON.stringify(sb.IAMLensData.accountExample));
const dev = res.identities.find(i => i.name === "dev-ci");
assert(dev && Array.isArray(dev.policies) && dev.policies.length > 0, "dev-ci trae sus políticas evaluadas: " + JSON.stringify(dev && dev.policies));
assert(res.identities.some(i => i.policies.some(x => /^grupo /.test(x))), "alguna identidad hereda políticas de un grupo y lo dice");
assert(res.identities.every(i => Array.isArray(i.policies)), "todas las identidades traen la lista");
console.log("ok 5: políticas evaluadas por identidad:", dev.policies.join(" | "));
console.log("\nTODO OK (interfaz)");
