// El texto pegado por el usuario nunca debe llegar como HTML a Diff ni a Condiciones.
const assert = require("assert");
const { load } = require("./harness");
const { els } = load(["js/shared.js", "js/diff.js", "js/conditions.js"]);
const P = '<img src=x onerror="window.__pwn=1"><u id="m">X</u>';

// Diff: la acción maliciosa solo está en B, así que se renderiza como "ganada".
els["d-a"].value = JSON.stringify({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }] });
els["d-b"].value = JSON.stringify({ Statement: [{ Effect: "Allow", Action: ["s3:GetObject", P], Resource: "*" }] });
els["d-run"].handlers.click();
let html = els["d-results"].innerHTML;
assert(html.includes("diffline"), "el diff no renderizó líneas: la prueba no es válida");
assert(!html.includes("<img") && !html.includes("<u "), "diff: HTML sin escapar: " + html);
assert(html.includes("&lt;img"), "diff: el texto debe verse escapado");
console.log("ok: diff escapa el texto pegado");

// Condiciones: el payload entra como Effect, Action, Resource, operador, clave y valor.
els["c-input"].value = JSON.stringify({ Statement: [{ Effect: P, Action: P, Resource: P, Condition: { [P]: { [P]: P } } }] });
els["c-run"].handlers.click();
html = els["c-results"].innerHTML;
assert(html.includes("cond-card"), "condiciones no renderizó: la prueba no es válida");
assert(!html.includes("<img") && !html.includes("<u "), "condiciones: HTML sin escapar: " + html);
assert(html.includes("&lt;img"), "condiciones: el texto debe verse escapado");
console.log("ok: condiciones escapa el texto pegado");
console.log("TODO OK (escapado)");
