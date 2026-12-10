// Cada script y estilo propio referenciado en los HTML publicados lleva ?v=<hash de su contenido>.
// Si falla: corre `python3 scripts/stamp-assets.py`. Evita que el CDN mezcle archivos de versiones distintas.
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const PUB = path.join(__dirname, "..", "public");
const REF = /(?:src|href)="((?!https?:|\/\/|data:|#)[^"?#]+\.(?:js|css))(\?v=([0-9a-f]*))?"/g;

let count = 0;
for (const html of ["index.html", "third-party-notices.html", "ci.html"]) {
  const text = fs.readFileSync(path.join(PUB, html), "utf8");
  for (const m of text.matchAll(REF)) {
    const file = path.join(PUB, m[1]);
    assert(fs.existsSync(file), `${html}: referencia a un archivo que no existe: ${m[1]}`);
    const want = crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex").slice(0, 10);
    assert.strictEqual(m[3], want, `${html}: ${m[1]} tiene v=${m[3] || "(ninguna)"}, debería ser v=${want}. Corre: python3 scripts/stamp-assets.py`);
    count++;
  }
}
assert(count >= 10, "se esperaban al menos 10 referencias versionadas, hay " + count);
console.log("ok: versiones de archivos:", count, "referencias");

// Copias que tienen que seguir iguales a su original.
const read = p => fs.readFileSync(path.join(__dirname, "..", p), "utf8");
assert.strictEqual(read("public/plan-filter.jq"), read("scripts/plan-filter.jq"), "public/plan-filter.jq difiere de scripts/plan-filter.jq: cópialo de nuevo");
const ex = read("public/js/data/plan-example.js");
const planExample = JSON.parse(ex.slice(ex.indexOf("d.planExample=") + "d.planExample=".length, ex.lastIndexOf(";})();")));
assert.deepStrictEqual(planExample, JSON.parse(read("tests/fixtures/terraform/update.filtered.plan.json")), "plan-example.js difiere del plan de prueba filtrado");
const pkg = JSON.parse(read("package.json"));
assert(read("public/js/export.js").indexOf('const VERSION = "' + pkg.version + '"') !== -1, "la versión de export.js no coincide con package.json (" + pkg.version + ")");
console.log("ok: plan-filter.jq, plan de ejemplo y versión coinciden con sus originales");
console.log("TODO OK (archivos publicados)");
