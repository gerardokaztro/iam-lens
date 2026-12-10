// Proceso hijo de la GitHub Action: corre el análisis y entrega el resultado por la salida estándar en JSON.
// cli/action.js lo lanza con el modelo de permisos de Node (--permission y solo lectura del código y de la entrada),
// así el código que procesa la entrada no puede escribir archivos ni lanzar procesos. Ver docs/github-actions.md.
"use strict";
const { analyze, InputError } = require("./engine");
try {
  const opts = JSON.parse(process.argv[2]);
  const r = analyze(opts);
  process.stdout.write(JSON.stringify({ ok: true, kind: r.kind, counts: r.counts, failed: r.failed, widens: r.widens, markdown: r.markdown }));
} catch (e) {
  process.stdout.write(JSON.stringify({ ok: false, input: e instanceof InputError, message: e instanceof InputError ? e.message : String(e && e.stack || e) }));
}
