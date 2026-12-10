// El texto pegado por el usuario nunca debe llegar como HTML: ni en Diff, ni en Condiciones, ni en el resaltado del editor,
// ni en los avisos de error. (Blast radius y el analizador tienen su prueba en test-blast-render.js y test-analyzer.js.)
const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/privesc-patterns.js", "js/data/access-levels.js", "js/analyzer.js", "js/conditions.js", "js/diff.js", "js/editor.js"]);
const L = sb.IAMLens;
const P = '<img src=x onerror="window.__pwn=1"><u id="m">X</u>';
const dangerous = html => /<img|<u[ >]|<script|onerror=/i.test(html.replace(/&lt;[^&]*&gt;/g, ""));
// Diff: la acción maliciosa solo está en B, así que se renderiza como "ganada".
const a = { Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] };
const b = { Statement: [{ Effect: "Allow", Action: ["s3:GetObject", P], Resource: "*" }] };
let html = L.diff.renderHtml(L.diff.diffPolicies(a, b));
assert(html.includes('class="dl add"'), "el diff no renderizó líneas: la prueba no es válida");
assert(!html.includes("<img") && !html.includes("<u "), "diff: HTML sin escapar: " + html);
assert(html.includes("&lt;img"), "diff: el texto debe verse escapado");
console.log("ok: diff escapa el texto pegado");
// Condiciones: el payload entra como Effect, Action, Resource, operador, clave y valor.
const cpol = { Statement: [{ Effect: P, Action: P, Resource: P, Sid: P, Condition: { [P]: { [P]: P } } }] };
html = L.conditions.renderHtml(cpol);
assert(html.includes("clauses"), "condiciones no renderizó: la prueba no es válida");
assert(!html.includes("<img") && !html.includes("<u "), "condiciones: HTML sin escapar: " + html);
assert(html.includes("&lt;img"), "condiciones: el texto debe verse escapado");
console.log("ok: condiciones escapa el texto pegado");
// Resaltado del editor: se escapa ANTES de aplicar los spans de color.
const hl = L.highlightLine('  "Action": "' + P + '", "n": 12, "ok": true');
assert(!hl.includes("<img") && !hl.includes("<u "), "resaltado: HTML sin escapar: " + hl);
assert(hl.includes("&lt;img") && hl.includes('<span class="k">') && hl.includes('<span class="s">') && hl.includes('<span class="n">'), "el resaltado mantiene los spans de color: " + hl);
// ...y el texto original se recupera intacto al quitar las etiquetas y deshacer el escape
const plain = hl.replace(/<\/?span[^>]*>/g, "").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");
assert.strictEqual(plain, '  "Action": "' + P + '", "n": 12, "ok": true', "el resaltado no debe alterar el texto");
console.log("ok: el resaltado del editor escapa y conserva el texto");
// Avisos de error: el mensaje del parser y la pista pueden traer texto del usuario.
const bad = L.parsePolicy('{ "a": "' + P + '", }');
assert(bad.ok === false && bad.error.line === 1, "debe ubicar el error");
console.log("ok: errores de JSON ubicados en línea y columna:", bad.error.line + ":" + bad.error.col);
// Nombres de statement (Sid) en las filas del analizador.
const evil = { Statement: [{ Sid: P, Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], Resource: "*" }] };
const fs_ = L.analyzer.analyzeRisk(evil);
html = L.analyzer.renderHtml(fs_, evil, { open: L.analyzer.keyOf(fs_[0]) });
assert(fs_.length > 0 && !html.includes("<img") && !html.includes("<u "), "analizador: Sid sin escapar: " + html.slice(0, 300));
assert(html.includes("&lt;img"), "el Sid se muestra escapado");
console.log("ok: el Sid se muestra escapado en el analizador");
console.log("TODO OK (escapado)");
