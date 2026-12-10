#!/usr/bin/env node
// IAM Lens desde la terminal. Guía: docs/cli.md. Sin dependencias y sin red.
"use strict";
const fs = require("fs");
const { parseArgs } = require("util");
const { analyze, toJson, loadEngine, version, InputError, THRESHOLDS } = require("./engine");

const HELP = `IAM Lens ${version() || ""} · revisa IAM sin conexión

Uso:
  iam-lens <archivo>                    política IAM, plan de Terraform (terraform show -json) o export de cuenta
  iam-lens <propuesta.json> --compare <actual.json>   diff de seguridad entre dos políticas
  (<archivo> puede ser "-" para leer de la entrada estándar)

Opciones:
  --format text|md|json   salida (por defecto: text)
  --out <archivo>         escribe la salida en un archivo en vez de la terminal
  --fail-on <nivel>       sale con código 1 si hay hallazgos de ese nivel o más: ${THRESHOLDS.join(", ")} (por defecto: none)
  --mask-account-ids      oculta los IDs de cuenta (deja los últimos 4 dígitos)
  --account-id <id>       ID de tu cuenta, para leer bien las trust policies de un plan
  --max-length <n>        largo máximo del Markdown (por defecto: 60000, cabe en un comentario de PR)
  --version, --help

Códigos de salida: 0 sin hallazgos sobre el umbral · 1 con hallazgos sobre el umbral · 2 error de uso o de entrada.
`;

function main(argv){
  let args;
  try {
    args = parseArgs({ args: argv, allowPositionals: true, options: {
      format: { type: "string", default: "text" }, out: { type: "string" }, "fail-on": { type: "string", default: "none" },
      compare: { type: "string" }, "mask-account-ids": { type: "boolean", default: false }, "account-id": { type: "string" },
      "max-length": { type: "string" }, version: { type: "boolean", default: false }, help: { type: "boolean", short: "h", default: false } } });
  } catch (e) { return usage(e.message); }
  const o = args.values;
  if (o.help) { process.stdout.write(HELP); return 0; }
  if (o.version) { process.stdout.write((version() || "desconocida") + "\n"); return 0; }
  if (args.positionals.length !== 1) return usage(args.positionals.length ? "Indica un solo archivo." : "Falta el archivo a analizar.");
  if (["text", "md", "json"].indexOf(o.format) === -1) return usage("--format debe ser text, md o json.");
  if (o["account-id"] && !/^\d{12}$/.test(o["account-id"])) return usage("--account-id debe tener 12 dígitos.");
  const maxLength = o["max-length"] ? Number(o["max-length"]) : undefined;
  if (o["max-length"] && !(maxLength >= 1000)) return usage("--max-length debe ser un número mayor o igual a 1000.");

  let r;
  try {
    r = analyze({ file: args.positionals[0], compare: o.compare, accountId: o["account-id"], maskAccountIds: o["mask-account-ids"],
                  failOn: o["fail-on"], maxLength });
  } catch (e) {
    if (e instanceof InputError) { process.stderr.write("iam-lens: " + e.message + "\n"); return 2; }
    throw e;
  }
  const output = o.format === "json" ? toJson(r) + "\n" : o.format === "md" ? r.markdown : textSummary(r, o);
  if (o.out) {
    try { fs.writeFileSync(o.out, output, "utf8"); }
    catch (e) {
      const hint = e.code === "ERR_ACCESS_DENIED" ? " Con --permission, agrega --allow-fs-write=" + o.out + "." : "";
      process.stderr.write("iam-lens: no se pudo escribir " + o.out + " (" + (e.code || e.message) + ")." + hint + "\n");
      return 2;
    }
  } else process.stdout.write(output);
  if (r.failed) process.stderr.write("iam-lens: hay hallazgos de nivel " + r.threshold + " o más (--fail-on " + r.threshold + ").\n");
  return r.failed ? 1 : 0;
}

function usage(msg){ process.stderr.write("iam-lens: " + msg + "\n\n" + HELP); return 2; }

const n = (x, one, many) => x + " " + (x === 1 ? one : many);
const KIND = { policy: "política", diff: "diff de seguridad", plan: "plan de Terraform", account: "modo cuenta" };
const SEV_ORDER = { crit: 0, high: 1, med: 2, na: 3 };
function textSummary(r, o){
  const R = loadEngine().engine.report, opts = { maskAccountIds: o["mask-account-ids"] };
  const L = ["IAM Lens " + (version() || "") + " · " + KIND[r.kind]];
  const d = r.data;
  if (r.kind === "plan") {
    const s = d.summary;
    L.push((s.widens ? "Amplía el acceso. " : "No amplía el acceso. ") + n(s.resources, "recurso", "recursos") + ", " + n(s.openedRoutes, "ruta nueva", "rutas nuevas") + ", " +
      n(s.closedRoutes, "cerrada", "cerradas") + ", " + n(s.unknownDocs, "documento que se conoce al aplicar", "documentos que se conocen al aplicar") + ", " +
      n(s.notEvaluated, "resource policy sin evaluar", "resource policies sin evaluar") + ".");
  } else if (r.kind === "diff") {
    L.push(d.unchanged ? "Sin cambios de seguridad." : (d.widens ? "Amplía el acceso. " : "") + (d.narrows ? "Reduce el acceso. " : "") +
      n(d.counts.gained, "acción ganada", "acciones ganadas") + ", " + n(d.counts.lost, "perdida", "perdidas") + ", " + n(d.counts.opened, "ruta que se abre", "rutas que se abren") + ".");
  }
  const c = r.counts;
  L.push((r.kind === "policy" || r.kind === "account" ? "Hallazgos" : "Lo que agrega el cambio") + ": " + n(c.crit, "crítico", "críticos") + ", " +
    n(c.high, "alto", "altos") + ", " + n(c.med, "medio", "medios") + ", " + c.na + " sin severidad.");
  const items = gateItems(r).sort((a, b) => SEV_ORDER[a.f.sev] - SEV_ORDER[b.f.sev]);
  items.slice(0, 25).forEach(x => L.push("  [" + R.SEV[x.f.sev] + "] " + (x.who ? R.clean(x.who) + " · " : "") + R.plainTitle(x.f, opts) + (x.f.conditional || x.f.conditions === true ? " (condicionado)" : "")));
  if (items.length > 25) L.push("  … y " + (items.length - 25) + " más.");
  L.push(r.failed ? "Resultado: hay hallazgos sobre el umbral (--fail-on " + r.threshold + ")." : "Resultado: sin hallazgos sobre el umbral (--fail-on " + r.threshold + ").");
  L.push("Reporte completo: --format md · datos para otras herramientas: --format json.");
  return L.join("\n") + "\n";
}
function gateItems(r){
  const d = r.data;
  if (r.kind === "policy") return Array.from(d.risks, f => ({ f }));
  if (r.kind === "diff") return Array.from(d.newFindings).concat(Array.from(d.nowUnconditional)).map(f => ({ f }));
  if (r.kind === "account") return [].concat.apply([], d.identities.map(i => Array.from(i.findings, f => ({ f, who: i.name }))));
  return [].concat.apply([], d.identities.map(i => Array.from(i.opened).concat(Array.from(i.nowUnconditional || [])).map(f => ({ f, who: i.name }))))
    .concat([].concat.apply([], d.resources.map(res => [].concat.apply([], res.docs.map(doc => doc.diff
      ? Array.from(doc.diff.newFindings).concat(Array.from(doc.diff.nowUnconditional)).map(f => ({ f, who: res.address })) : [])))));
}

if (require.main === module) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch (e) { process.stderr.write("iam-lens: error inesperado: " + (e && e.stack || e) + "\n"); process.exitCode = 2; }
}
module.exports = { main };
