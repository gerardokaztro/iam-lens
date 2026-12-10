// GitHub Action de IAM Lens (action.yml). Sin dependencias, sin red y sin token.
// 1) Lee las entradas (INPUT_*). 2) Corre el análisis en un proceso hijo con --permission: solo puede leer el código
//    de la Action y los archivos de entrada. 3) Escribe el reporte, el resumen del job y los outputs.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");

const input = name => (process.env["INPUT_" + name.toUpperCase()] || "").trim();
const bool = name => /^(true|1|yes|si|sí)$/i.test(input(name));
// Comandos de flujo de trabajo: % y saltos de línea se escapan (formato de GitHub Actions).
const esc = s => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const fail = msg => { process.stdout.write("::error title=IAM Lens::" + esc(msg) + "\n"); process.exitCode = 1; };

function setOutput(name, value){
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  const delim = "IAMLENS_" + crypto.randomBytes(8).toString("hex");
  fs.appendFileSync(file, name + "<<" + delim + "\n" + String(value) + "\n" + delim + "\n", "utf8");
}

function main(){
  const ws = process.env.GITHUB_WORKSPACE || process.cwd();
  const resolve = p => path.resolve(ws, p);
  const given = ["plan", "policy", "account"].filter(k => input(k));
  if (given.length !== 1) return fail("Indica exactamente una entrada: plan, policy o account.");
  if (input("compare") && given[0] !== "policy") return fail("compare solo sirve junto con policy.");
  const file = resolve(input(given[0]));
  const compare = input("compare") ? resolve(input("compare")) : null;
  for (const f of [file, compare].filter(Boolean)) {
    if (!fs.existsSync(f) || !fs.statSync(f).isFile()) return fail("No existe el archivo " + path.relative(ws, f) + ".");
  }
  const failOn = input("fail-on") || "none";
  const accountId = input("account-id");
  if (accountId && !/^\d{12}$/.test(accountId)) return fail("account-id debe tener 12 dígitos.");
  const maxLength = Number(input("max-length") || 60000);
  const opts = { file, compare, failOn, accountId: accountId || null, maskAccountIds: bool("mask-account-ids"), maxLength: maxLength >= 1000 ? maxLength : 60000 };

  // El hijo solo puede leer el código de la Action y la entrada. En Node 25 o superior, --permission también
  // bloquea la red; en Node 24 (el de los runners) bloquea escritura, procesos hijos y workers.
  const root = path.resolve(__dirname, "..");
  const args = ["--permission", "--allow-fs-read=" + root, "--allow-fs-read=" + file].concat(compare ? ["--allow-fs-read=" + compare] : [])
    .concat([path.join(__dirname, "action-child.js"), JSON.stringify(opts)]);
  const child = spawnSync(process.execPath, args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  let res;
  try { res = JSON.parse(child.stdout); }
  catch (e) { return fail("El análisis terminó sin resultado (código " + child.status + "). " + (child.stderr || "").slice(0, 2000)); }
  if (!res.ok) return fail(res.input ? res.message : "Error inesperado: " + res.message);

  const reportPath = resolve(input("report-path") || "iam-lens-report.md");
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  fs.writeFileSync(reportPath, res.markdown, "utf8");
  if (input("summary") === "" || bool("summary")) {
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, res.markdown + "\n", "utf8");
  }
  setOutput("report-path", reportPath);
  setOutput("kind", res.kind);
  ["crit", "high", "med", "na"].forEach(k => setOutput(k, res.counts[k]));
  setOutput("widens", res.widens === null ? "" : String(res.widens));
  setOutput("failed", String(res.failed));

  // El log no interpreta comandos mientras se imprime algo que puede traer texto de la entrada.
  const token = crypto.randomBytes(16).toString("hex");
  process.stdout.write("::stop-commands::" + token + "\n");
  process.stdout.write("IAM Lens: " + res.kind + " · críticos " + res.counts.crit + ", altos " + res.counts.high + ", medios " + res.counts.med +
    ", sin severidad " + res.counts.na + ". Reporte: " + path.relative(ws, reportPath) + "\n");
  process.stdout.write("::" + token + "::\n");
  if (res.failed) fail("Hay hallazgos de nivel " + failOn + " o más (fail-on: " + failOn + "). Revisa el resumen del job.");
}

try { main(); } catch (e) { fail("Error inesperado: " + (e && e.message || e)); }
