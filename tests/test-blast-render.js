const assert = require("assert");
const { load } = require("./harness");
const { sb } = load(["js/shared.js", "js/data/access-levels.js", "js/blast-radius.js"]);
const B = sb.IAMLens.blast;
const parse = sb.IAMLens.parsePolicy;
// Mismo camino que la página: texto -> política -> motor -> HTML.
function run(policy, state){
  const text = typeof policy === "string" ? policy : JSON.stringify(policy);
  const p = parse(text);
  if (!p.ok) return { err: p.error.msg, html: "" };
  return { err: "", html: B.renderHtml(B.blastRadius(p.policy), p.policy, state) };
}
const stat = (html, label) => { const m = new RegExp('<div class="n[^"]*">(\\d+)</div><div class="l">' + label).exec(html); return m && +m[1]; };
// ejemplo con varios niveles
let out = run({ Statement: [
  { Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: "*" },
  { Effect: "Allow", Action: ["ec2:RunInstances", "ec2:DescribeInstances", "ec2:TerminateInstances"], Resource: "*" },
  { Effect: "Allow", Action: "iam:AttachRolePolicy", Resource: "*" } ] });
assert(!out.err, out.err);
assert.strictEqual(stat(out.html, "servicios"), 3, "3 servicios tocados");
assert.strictEqual(stat(out.html, "gestionan permisos"), 1, "solo iam gestiona permisos");
assert(out.html.includes("<th scope=\"col\">Permisos</th>") && out.html.includes("Sin clasificar</th>"), "la matriz trae las columnas de nivel y 'Sin clasificar'");
assert(/Permisos: 1/.test(out.html) && /Tagging: 0/.test(out.html), "leyenda con los totales reales por nivel");
console.log("ok: ejemplo renderiza la matriz y los totales");
// una fila por servicio; el más delicado (permisos) primero
const order = (out.html.match(/<tr class="[^"]*" data-svc="([^"]+)"/g) || []).map(x => /data-svc="([^"]+)"/.exec(x)[1]);
assert.deepStrictEqual(order, ["iam", "ec2", "s3"], "orden por nivel más delicado: " + order.join(","));
console.log("ok: orden de la matriz:", order.join(" > "));
// "svc:*" completo se muestra como "todo"; una acción suelta como número
out = run({ Statement: [{ Effect: "Allow", Action: ["s3:*", "ec2:RunInstances"], Resource: "*" }] });
assert(/<span class="cell on perm"><span>todo<\/span>/.test(out.html), "s3:* -> 'todo' en Permisos");
assert(/<span class="cell on write"><span>1<\/span>/.test(out.html), "ec2:RunInstances -> 1 en Write");
console.log("ok: 'todo' para svc:* y número para acciones sueltas");
// entrada hostil: nunca como HTML vivo
out = run({ Statement: [{ Effect: "Allow", Action: ["<img src=x onerror=alert(1)>:foo", "s3:<script>"], Resource: "*" }] });
assert(!out.err, out.err);
assert(!/<img |<script/i.test(out.html), "HTML sin escapar: " + out.html.slice(0, 300));
assert(out.html.includes("&lt;img src=x onerror=alert(1)&gt;"), "el texto hostil se muestra escapado");
// y también al abrir el servicio (acciones listadas como chips)
out = run({ Statement: [{ Effect: "Allow", Action: ["<img src=x onerror=alert(1)>:foo"], Resource: "*" }] }, { sel: "<img src=x onerror=alert(1)>" });
assert(!/<img |<script/i.test(out.html), "HTML sin escapar con servicio seleccionado");
console.log("ok: entrada hostil escapada");
// '*' -> una fila, banner y números reales de toda la tabla
out = run({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
assert(out.html.includes("* (todos los servicios)") && out.html.includes("Todos los servicios de AWS") && out.html.includes("451"));
assert(/Permisos: 547/.test(out.html) && /Tagging: 709/.test(out.html) && /List: 3589/.test(out.html));
assert.strictEqual(stat(out.html, "servicios"), 451, "servicios de la tabla real");
console.log("ok: Action * -> totales reales");
// vacío / JSON inválido / sin Allow
assert.strictEqual(parse("").empty, true);
const bad = run("{no json"); assert(/^JSON inválido/.test(bad.err), bad.err);
out = run({ Statement: [{ Effect: "Deny", Action: "s3:*", Resource: "*" }] });
assert(out.html.includes("No se encontraron acciones Allow"));
console.log("ok: vacío / inválido / sin Allow");
// solo acciones desconocidas: fila propia con 'Sin clasificar' y detalle
out = run({ Statement: [{ Effect: "Allow", Action: "nope:Thing", Resource: "*" }] });
assert(out.html.includes("Sin clasificar ×1") && out.html.includes("nope:thing") && /data-svc="nope"/.test(out.html));
assert(/<span class="cell on unk"><span>1<\/span>/.test(out.html), "la celda de Sin clasificar muestra el conteo");
console.log("ok: solo desconocidas");
// una acción desconocida dentro de un servicio conocido cae en la columna 'Sin clasificar' de ese servicio
out = run({ Statement: [{ Effect: "Allow", Action: ["s3:GetObject", "s3:NoExiste"], Resource: "*" }] });
assert(/data-svc="s3"/.test(out.html) && /<span class="cell on unk"><span>1<\/span>/.test(out.html));
// seleccionar un servicio muestra sus acciones agrupadas por nivel
out = run({ Statement: [{ Effect: "Allow", Action: ["iam:PassRole", "iam:ListRoles"], Resource: "*" }] }, { sel: "iam" });
assert(out.html.includes("Acciones · iam") && out.html.includes("iam:passrole") && out.html.includes("Permisos · 1") && out.html.includes("List · 1"));
console.log("ok: detalle por servicio");
console.log("\nTODO OK (render)");
