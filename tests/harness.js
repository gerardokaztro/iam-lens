// Carga los scripts del sitio en un contexto con un DOM mínimo (suficiente para esta lógica).
const fs = require("fs"), vm = require("vm"), path = require("path");
const PUB = path.resolve(process.env.IAM_LENS_PUBLIC || path.join(__dirname, "..", "public"));
// Motor completo, en el orden de public/index.html (lo usan la mayoría de las pruebas).
const ENGINE = ["js/shared.js", "js/data/access-levels.js", "js/data/privesc-patterns.js", "js/data/condition-keys.js",
  "js/engine/core.js", "js/engine/conditions.js", "js/engine/policy.js", "js/engine/diff.js", "js/account-engine.js",
  "js/engine/terraform.js", "js/engine/detect.js", "js/engine/report-md.js"];
function makeEl(){ return { style:{}, value:"", textContent:"", innerHTML:"", handlers:{}, addEventListener(ev, fn){ this.handlers[ev] = fn; }, setAttribute(){}, removeAttribute(){}, classList:{toggle(){}}, closest(){return null;}, querySelectorAll(){return [];} }; }
function load(files){
  const els = {};
  const sandbox = { console, window: {}, document: {
    getElementById: id => els[id] || (els[id] = makeEl()),
    querySelectorAll: () => [], addEventListener(){} }, MutationObserver: function(){ this.observe = () => {}; } };
  sandbox.window = sandbox; vm.createContext(sandbox);
  // Rutas que empiezan con "../" se leen relativas a tests/ (referencias de la etapa 2 en tests/fixtures/legacy).
  files.forEach(f => vm.runInContext(fs.readFileSync(f.indexOf("../") === 0 ? path.join(__dirname, f.slice(3)) : path.join(PUB, f), "utf8"), sandbox, { filename: f }));
  const el = id => els[id] || (els[id] = makeEl());
  return { sb: sandbox, els: new Proxy(els, { get: (t, k) => (k in t ? t[k] : el(String(k))) }) };
}
module.exports = { load, PUB, ENGINE };
