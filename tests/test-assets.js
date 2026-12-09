// Cada script y estilo propio referenciado en los HTML publicados lleva ?v=<hash de su contenido>.
// Si falla: corre `python3 scripts/stamp-assets.py`. Evita que el CDN mezcle archivos de versiones distintas.
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const PUB = path.join(__dirname, "..", "public");
const REF = /(?:src|href)="((?!https?:|\/\/|data:|#)[^"?#]+\.(?:js|css))(\?v=([0-9a-f]*))?"/g;

let count = 0;
for (const html of ["index.html", "third-party-notices.html"]) {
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
console.log("TODO OK (versiones de archivos):", count, "referencias");
