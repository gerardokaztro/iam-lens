// Carga el motor de IAM Lens (los mismos archivos que usa el sitio, en public/js) en un contexto aislado de Node
// y ejecuta un análisis. Lo usan la CLI (cli/iam-lens.js) y la GitHub Action (cli/action.js).
// Sin dependencias y sin red: solo lee archivos con fs y los evalúa con vm.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
const PUB = path.join(ROOT, "public", "js");
// Orden de carga: el mismo que en public/index.html.
const FILES = ["shared.js", "data/access-levels.js", "data/privesc-patterns.js", "data/condition-keys.js",
  "engine/core.js", "engine/conditions.js", "engine/policy.js", "engine/diff.js", "account-engine.js",
  "engine/terraform.js", "engine/detect.js", "engine/report-md.js"];
const SEV_RANK = { crit: 3, high: 2, med: 1, na: 0 };
const THRESHOLDS = ["crit", "high", "med", "na", "none"];

function version(){
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version; } catch (e) { return null; }
}

let cached = null;
function loadEngine(){
  if (cached) return cached;
  // Contexto sin acceso a require, process ni red: el código del sitio solo ve window y console.
  const sandbox = { console: { log(){}, warn(){}, error(){} } };
  sandbox.window = sandbox;
  vm.createContext(sandbox, { codeGeneration: { strings: false, wasm: false } });
  FILES.forEach(f => vm.runInContext(fs.readFileSync(path.join(PUB, f), "utf8"), sandbox, { filename: "public/js/" + f }));
  cached = sandbox.IAMLens;
  return cached;
}

class InputError extends Error {}

function readJson(file, label){
  let text;
  try { text = file === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(file, "utf8"); }
  catch (e) { throw new InputError("No se pudo leer " + label + " (" + file + "): " + e.code); }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  try { return JSON.parse(text); }
  catch (e) { throw new InputError(label + " no es JSON válido: " + e.message); }
}

// Hallazgos que cuentan para --fail-on, según el tipo de análisis.
// - política y modo cuenta: todos los hallazgos.
// - diff: lo que el cambio agrega (hallazgos nuevos y los que dejan de depender de una condición).
// - plan: rutas que se abren o dejan de depender de una condición, y hallazgos nuevos de cada documento.
function gateFindings(kind, data){
  if (kind === "policy") return Array.from(data.risks);
  if (kind === "account") return [].concat.apply([], data.identities.map(i => Array.from(i.findings)));
  if (kind === "diff") return Array.from(data.newFindings).concat(Array.from(data.nowUnconditional));
  if (kind === "plan") {
    const ids = [].concat.apply([], data.identities.map(i => Array.from(i.opened).concat(Array.from(i.nowUnconditional || []))));
    const docs = [].concat.apply([], data.resources.map(r => [].concat.apply([], r.docs.map(d => d.diff ? Array.from(d.diff.newFindings).concat(Array.from(d.diff.nowUnconditional)) : []))));
    return ids.concat(docs);
  }
  return [];
}

function countSev(list){
  const c = { crit: 0, high: 0, med: 0, na: 0 };
  list.forEach(f => { if (f.sev in c) c[f.sev]++; });
  return c;
}

// Análisis completo. opts: { file, compare, accountId, maskAccountIds, failOn, maxLength, format }.
// Devuelve { kind, data, markdown, counts, failed, widens }.
function analyze(opts){
  const L = loadEngine(), E = L.engine;
  if (opts.failOn && THRESHOLDS.indexOf(opts.failOn) === -1) throw new InputError("--fail-on debe ser uno de: " + THRESHOLDS.join(", "));
  const input = readJson(opts.file, "el archivo");
  const detected = E.detect(input);
  if (!detected) throw new InputError("No se reconoce el archivo: no es una política IAM (falta Statement), ni un plan de Terraform (terraform show -json), ni un export de get-account-authorization-details.");
  let kind = detected, data;
  if (opts.compare) {
    if (detected !== "policy") throw new InputError("--compare solo sirve con políticas: el archivo es un " + E.detectLabel(detected) + ".");
    const before = readJson(opts.compare, "el archivo de --compare");
    if (E.detect(before) !== "policy") throw new InputError("--compare debe ser una política IAM.");
    kind = "diff";
    data = E.diff.compare(before, input);
  } else if (detected === "policy") data = E.policy.analyzePolicy(input);
  else if (detected === "plan") data = E.terraform.analyze(input, { accountId: opts.accountId || null });
  else data = L.accountEngine.analyzeAccount(L.accountEngine.parseAccount(input));

  const gate = gateFindings(kind, data);
  const counts = countSev(gate);
  const threshold = opts.failOn || "none";
  const failed = threshold !== "none" && gate.some(f => SEV_RANK[f.sev] >= SEV_RANK[threshold]);
  const markdown = E.report.toMarkdown({ kind, data }, { maskAccountIds: !!opts.maskAccountIds, version: version(), maxLength: opts.maxLength || undefined });
  const widens = kind === "diff" ? data.widens : kind === "plan" ? data.summary.widens : null;
  return { kind, data, markdown, counts, failed, widens, threshold };
}

// JSON del resultado: los Set del blast radius pasan a listas.
function toJson(result){
  return JSON.stringify({ tool: "iam-lens", version: version(), kind: result.kind, counts: result.counts, failOn: result.threshold,
    failed: result.failed, widens: result.widens, result: result.data },
    (k, v) => v instanceof Set || (v && v.constructor && v.constructor.name === "Set") ? Array.from(v) : v, 2);
}

module.exports = { analyze, toJson, loadEngine, version, InputError, THRESHOLDS, FILES };
