const assert = require("assert");
const { load } = require("./harness");
const { sb, els } = load(["js/shared.js","js/data/access-levels.js","js/blast-radius.js"]);
function run(policy){
  els["b-input"].value = typeof policy === "string" ? policy : JSON.stringify(policy);
  els["b-err"].textContent = ""; els["b-err"].style.display = "none";
  els["b-results"].innerHTML = "";
  els["b-run"].handlers.click();
  return { html: els["b-results"].innerHTML, err: els["b-err"].textContent };
}
// ejemplo del propio sitio
els["b-example"].handlers.click();
let out = run(els["b-input"].value);
assert(!out.err, out.err); assert(out.html.includes("Servicios tocados") && out.html.includes("Permisos ×1") && out.html.includes("Tagging: 0"));
console.log("ok: ejemplo del sitio renderiza. Pills:", (out.html.match(/<span class="pill [^"]+">[^<]+<\/span>/g)||[]).join(" | "));

// entrada hostil: debe salir escapada, nunca como HTML vivo
out = run({ Statement:[{ Effect:"Allow", Action:["<img src=x onerror=alert(1)>:foo","s3:<script>"], Resource:"*" }] });
assert(!out.err, out.err);
assert(!/<img |<script/i.test(out.html), "HTML sin escapar: " + out.html.slice(0,300));
assert(out.html.includes("&lt;img src=x onerror=alert(1)&gt;:foo"));
console.log("ok: entrada hostil escapada");

// '*' -> una tarjeta, números reales
out = run({ Statement:[{ Effect:"Allow", Action:"*", Resource:"*" }] });
assert(out.html.includes("* (todos los servicios)") && out.html.includes("451") && out.html.includes("21376"));
assert(out.html.includes("Permisos ×547") && out.html.includes("Tagging ×709"));
console.log("ok: Action * ->", (out.html.match(/<div class="n"[^>]*>(\d+)<\/div>/g)||[]).join(" "));

// vacío / JSON inválido / sin Allow
assert(run("").err.startsWith("Pega una política"));
assert(run("{no json").err.startsWith("JSON inválido"));
out = run({ Statement:[{ Effect:"Deny", Action:"s3:*", Resource:"*" }] });
assert(out.html.includes("No se encontraron acciones Allow"));
console.log("ok: vacío / inválido / sin Allow");

// solo acciones desconocidas: muestra tarjeta de sin clasificar
out = run({ Statement:[{ Effect:"Allow", Action:"nope:Thing", Resource:"*" }] });
assert(out.html.includes("Sin clasificar ×1") && out.html.includes("nope:thing"));
console.log("ok: solo desconocidas");
console.log("\nTODO OK (render)");
