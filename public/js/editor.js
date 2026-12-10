// Editor de políticas: un <textarea> transparente sobre un <pre> con el JSON resaltado.
// Sin dependencias ni red. Todo texto del usuario se escapa con esc() ANTES de aplicar los spans de color.
(function(){
  const { esc, icon, parsePolicy } = window.IAMLens;
  const MAX_FILE = 2 * 1024 * 1024;       // una política IAM pesa unos KB; 2 MB sobra
  const MAX_HIGHLIGHT = 200000;           // por encima de este tamaño se muestra sin colores (evita trabarse al teclear)
  const DEBOUNCE_OK = 300, DEBOUNCE_ERR = 500;
  let uid = 0;

  // Una línea de JSON -> HTML. Las cadenas de JSON no cruzan líneas, así que se puede resaltar línea por línea.
  const TOKEN = /("(?:[^"\\]|\\.)*")(\s*:)?|\b(-?\d+(?:\.\d+)?|true|false|null)\b/g;
  function highlightLine(line){
    let out = "", last = 0, m;
    TOKEN.lastIndex = 0;
    while ((m = TOKEN.exec(line))) {
      out += esc(line.slice(last, m.index));
      if (m[1]) out += m[2] ? '<span class="k">' + esc(m[1]) + "</span>" + esc(m[2]) : '<span class="s">' + esc(m[1]) + "</span>";
      else out += '<span class="n">' + esc(m[3]) + "</span>";
      last = TOKEN.lastIndex;
    }
    return out + esc(line.slice(last));
  }
  // Rango de líneas (1-based) de cada objeto dentro de "Statement". Sirve para resaltar el statement de un hallazgo.
  function stmtRanges(text){
    const i0 = text.indexOf('"Statement"'); if (i0 < 0) return [];
    let i = text.indexOf("[", i0), depth = 0, inStr = false, start = -1; const out = [];
    const lineAt = p => text.slice(0, p).split("\n").length;
    const single = i < 0 || text.indexOf("{", i0) < i; // "Statement": { ... } sin corchetes
    if (single) { i = text.indexOf("{", i0) - 1; if (i < -1) return []; }
    for (let k = i + 1; k < text.length; k++) {
      const c = text[k];
      if (inStr) { if (c === "\\") k++; else if (c === '"') inStr = false; continue; }
      if (c === '"') inStr = true;
      else if (c === "{") { if (depth === 0) start = k; depth++; }
      else if (c === "}") { depth--; if (depth === 0) { out.push([lineAt(start), lineAt(k)]); if (single) break; } }
      else if (c === "]" && depth === 0) break;
    }
    return out;
  }

  // opts: { mount, file, tag, ariaLabel, placeholderTitle, sampleLabel, onSample, emptyExtra (HTML fijo), onParsed(parsed, text),
  //         parse(text) (por defecto parsePolicy), describe(parsed) (texto del pie si es válido), maxFile (bytes) }
  function createEditor(opts){
    const id = ++uid;
    const root = opts.mount;
    const sampleLabel = opts.sampleLabel || "Cargar ejemplo";
    const label = opts.ariaLabel || ((opts.file || "policy.json") + (opts.tag ? " (" + opts.tag + ")" : ""));
    root.classList.add("ed");
    root.innerHTML =
      '<div class="ed-h"><span class="ed-file">' + icon("file") + esc(opts.file || "policy.json") + "</span>" +
        (opts.tag ? '<span class="ed-tag">' + esc(opts.tag) + "</span>" : "") + '<span class="ed-sp"></span>' +
        '<div class="ed-act">' +
          (opts.onSample ? '<button type="button" data-a="sample" title="Cargar ejemplo">' + esc(opts.sampleLabel || "Ejemplo") + "</button>" : "") +
          '<button type="button" data-a="open" title="Abrir archivo .json">' + icon("upload") + '<span class="hide-sm">Abrir</span></button>' +
          '<button type="button" data-a="clear" title="Limpiar" aria-label="Limpiar" hidden>' + icon("trash") + "</button>" +
        "</div></div>" +
      '<div class="ed-body"><div class="ed-gut" aria-hidden="true"></div><div class="ed-stack">' +
        '<pre class="ed-pre" aria-hidden="true"></pre>' +
        '<textarea class="ed-ta" spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off" aria-label="' + esc(label) + '" aria-describedby="ed-st-' + id + '"></textarea>' +
      "</div>" +
      '<div class="ed-empty"><svg class="big" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
        '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg>' +
        "<div><b>" + esc(opts.placeholderTitle || "Pega una política IAM") + "</b><div>o arrastra un archivo .json aquí</div></div>" + (opts.emptyExtra || "") +
        '<div class="row"><button type="button" class="btn" data-a="paste">' + icon("paste") + "Pegar del portapapeles</button>" +
          (opts.onSample ? '<button type="button" class="btn quiet" data-a="sample">' + esc(sampleLabel) + "</button>" : "") + "</div></div></div>" +
      '<div class="ed-f" id="ed-st-' + id + '" aria-live="polite"><span class="est"><i></i><span class="est-t">Vacío</span></span><span class="ed-sp"></span><span class="ed-lines hide-sm"></span></div>';
    const $ = sel => root.querySelector(sel);
    const ta = $(".ed-ta"), pre = $(".ed-pre"), gut = $(".ed-gut"), empty = $(".ed-empty"), foot = $(".ed-f");
    const stEl = foot.querySelector(".est"), stT = foot.querySelector(".est-t"), linesEl = foot.querySelector(".ed-lines");
    const clearBtn = $('[data-a="clear"]');
    let timer = null, flash = null, errLine = null, hl = null, hlLines = new Set(), counts = "";

    function paint(){
      const text = ta.value;
      const lines = text ? text.split("\n") : [""];
      const colour = text.length <= MAX_HIGHLIGHT;
      let h = "", g = "";
      for (let i = 0; i < lines.length; i++) {
        const n = i + 1, cls = errLine === n ? " bad" : hlLines.has(n) ? " hl" : "";
        h += '<span class="ln' + cls + '">' + ((colour ? highlightLine(lines[i]) : esc(lines[i])) || " ") + "</span>";
        g += "<div" + (cls ? ' class="' + cls.trim() + '"' : "") + ">" + n + "</div>";
      }
      pre.innerHTML = h; gut.innerHTML = g;
      empty.hidden = !!text;
      clearBtn.hidden = !text;
      linesEl.textContent = text ? lines.length + " línea" + (lines.length === 1 ? "" : "s") : "";
    }
    function setStatus(cls, text, extra){
      stEl.className = "est" + (cls ? " " + cls : "");
      stT.textContent = text;
      const old = foot.querySelector(".ed-cnt"); if (old) old.remove();
      if (extra) { const s = document.createElement("span"); s.className = "ed-cnt"; s.textContent = extra; stEl.after(s); }
    }
    function showParsed(p){
      errLine = null;
      if (p.empty) setStatus("", "Vacío");
      else if (p.ok) setStatus("ok", "JSON válido", opts.describe ? opts.describe(p) : p.statements.length + " statement" + (p.statements.length === 1 ? "" : "s") + " · " + p.actions + (p.actions === 1 ? " acción" : " acciones"));
      else { errLine = p.error.line; setStatus("bad", p.error.line ? "Error en línea " + p.error.line : "Política no válida"); }
      root.classList.toggle("err", !!(p.ok === false));
      if (p.ok === false) ta.setAttribute("aria-invalid", "true"); else ta.removeAttribute("aria-invalid");
      paint();
    }
    // explicit = ejemplo, archivo, pegar o Ctrl/⌘+Enter (no tecleo): el panel puede llevar los resultados a la vista.
    function emit(p, explicit){ if (opts.onParsed) opts.onParsed(p, ta.value, !!explicit); }
    // Válido: resultados a los 300 ms. Inválido: el error aparece tras 500 ms sin teclear, para no parpadear mientras se escribe.
    function schedule(now){
      clearTimeout(timer);
      const p = (opts.parse || parsePolicy)(ta.value);
      if (p.empty || now) { showParsed(p); emit(p, !!now); return; }
      if (p.ok) { showParsed(p); timer = setTimeout(() => emit(p, false), DEBOUNCE_OK); return; }
      errLine = null; root.classList.remove("err"); ta.removeAttribute("aria-invalid"); setStatus("", "Escribiendo…"); paint();
      timer = setTimeout(() => { showParsed(p); emit(p, false); }, DEBOUNCE_ERR);
    }
    function setValue(v){ ta.value = v; hl = null; hlLines = new Set(); schedule(true); }
    function note(msg){ setStatus("bad", msg); clearTimeout(flash); flash = setTimeout(() => schedule(true), 4000); }
    function readFile(f){
      if (!f) return;
      const max = opts.maxFile || MAX_FILE;
      if (f.size > max) { note("Archivo demasiado grande (máx. " + Math.round(max / 1048576) + " MB)"); return; }
      const r = new FileReader();
      r.onload = () => setValue(String(r.result));
      r.onerror = () => note("No se pudo leer el archivo");
      r.readAsText(f);
    }
    function pick(){
      const inp = document.createElement("input");
      inp.type = "file"; inp.accept = ".json,application/json";
      inp.onchange = () => readFile(inp.files && inp.files[0]);
      inp.click();
    }
    async function paste(){
      try { const t = await navigator.clipboard.readText(); if (t) { setValue(t); return; } } catch (e) { /* sin permiso: se deja pegar a mano */ }
      ta.focus();
    }
    ta.addEventListener("input", () => { hl = null; hlLines = new Set(); schedule(false); });
    ta.addEventListener("keydown", e => {
      if (e.key === "Tab" && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        const s = ta.selectionStart, en = ta.selectionEnd;
        ta.setRangeText("  ", s, en, "end");
        ta.dispatchEvent(new Event("input"));
      } else if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); schedule(true); }
    });
    root.addEventListener("click", e => {
      const b = e.target.closest("[data-a]"); if (!b || !root.contains(b)) return;
      const a = b.dataset.a;
      if (a === "sample" && opts.onSample) opts.onSample();
      else if (a === "open") pick();
      else if (a === "clear") { setValue(""); ta.focus(); }
      else if (a === "paste") paste();
    });
    root.addEventListener("dragover", e => {
      if (!e.dataTransfer || Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") === -1) return;
      e.preventDefault(); root.classList.add("drag");
    });
    root.addEventListener("dragleave", e => { if (!root.contains(e.relatedTarget)) root.classList.remove("drag"); });
    root.addEventListener("drop", e => {
      root.classList.remove("drag");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) { e.preventDefault(); readFile(e.dataTransfer.files[0]); }
    });
    paint();
    return {
      el: root, textarea: ta,
      getValue: () => ta.value,
      setValue,
      focus: () => ta.focus(),
      // idxs: índices de statements a resaltar (o null). Se recalcula contra el texto actual.
      setHighlight(idxs){
        const next = new Set();
        if (idxs && idxs.length) { const r = stmtRanges(ta.value); idxs.forEach(i => { const x = r[i]; if (x) for (let l = x[0]; l <= x[1]; l++) next.add(l); }); }
        hl = idxs || null; hlLines = next; paint();
      }
    };
  }
  window.IAMLens.createEditor = createEditor;
  window.IAMLens.stmtRanges = stmtRanges;
  window.IAMLens.highlightLine = highlightLine;
})();
