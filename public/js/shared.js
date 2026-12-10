// Helpers compartidos por todas las herramientas. Expuestos en window.IAMLens.
(function(){
  function norm(a){ return String(a).toLowerCase(); }
  function expandActions(actionField){
    if (!actionField) return [];
    const arr = Array.isArray(actionField) ? actionField : [actionField];
    return arr.map(norm);
  }
  function expandList(field){
    if (field === undefined || field === null) return [];
    return Array.isArray(field) ? field : [field];
  }
  function parseOrThrow(raw){
    const policy = JSON.parse(raw);
    if (!policy.Statement) throw new Error('No se encontró un campo "Statement" — pega el documento de política completo.');
    return policy;
  }
  // Comodines IAM: "*" = cualquier secuencia (incluso vacía), "?" = exactamente un carácter.
  // Entrada ya en minúscula (ver norm). Las expresiones se cachean: se evalúan muchas veces por análisis.
  const globCache = new Map();
  function hasWildcard(s){ return s.indexOf("*") !== -1 || s.indexOf("?") !== -1; }
  function globToRegExp(glob){
    let re = globCache.get(glob);
    if (!re) {
      re = new RegExp("^" + glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
      globCache.set(glob, re);
    }
    return re;
  }
  // ¿La acción concedida (puede traer comodines) cubre esta acción concreta?
  function actionMatches(granted, action){
    return granted === action || (hasWildcard(granted) && globToRegExp(granted).test(action));
  }
  // Todo texto que viene de la política o del archivo de cuenta pasa por esc() antes de entrar como HTML.
  function esc(s){
    return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
  }
  // Statements de una política como lista (Statement puede ser un objeto suelto) y su nombre para mostrar.
  function statementsOf(policy){
    return Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
  }
  function stmtLabel(stmt, idx){
    return stmt && stmt.Sid ? String(stmt.Sid) : "Statement " + idx;
  }

  // ---------- Análisis del texto pegado: vacío | ok | error con línea y columna ----------
  // Los motores reciben el objeto de política; la interfaz recibe además un error explicable.
  function lineCol(text, pos){
    const before = text.slice(0, pos);
    const line = before.split("\n").length;
    return { line, col: pos - (before.lastIndexOf("\n") + 1) + 1 };
  }
  // Posición (índice) del primer error de sintaxis JSON, o null si el texto es JSON válido.
  // JSON.parse no la informa de forma consistente (V8 la omite en errores comunes, como un valor que falta, y Safari y
  // Firefox formatean el mensaje distinto), así que se recorre el texto con la gramática de JSON: misma línea y columna
  // en todos los navegadores. Solo se usa cuando JSON.parse ya falló.
  function locateJsonError(s){
    const n = s.length;
    let i = 0;
    const fail = () => { throw i; };
    const ws = () => { while (i < n && (s[i] === " " || s[i] === "\n" || s[i] === "\r" || s[i] === "\t")) i++; };
    function str(){
      i++;
      while (i < n) {
        const c = s[i];
        if (c === '"') { i++; return; }
        if (c === "\\") {
          i++; const e = s[i];
          if (e !== undefined && '"\\/bfnrt'.indexOf(e) !== -1) i++;
          else if (e === "u") { // el error está en el primer dígito hexadecimal que falta
            i++;
            for (let k = 0; k < 4; k++, i++) if (!/[0-9a-fA-F]/.test(s[i] || "")) fail();
          }
          else fail();
          continue;
        }
        if (c < " ") fail();
        i++;
      }
      fail();
    }
    const dig = ch => ch >= "0" && ch <= "9";
    function num(){
      if (s[i] === "-") i++;
      if (s[i] === "0") i++;
      else if (dig(s[i])) while (dig(s[i])) i++;
      else fail();
      if (s[i] === ".") { i++; if (!dig(s[i])) fail(); while (dig(s[i])) i++; }
      if (s[i] === "e" || s[i] === "E") { i++; if (s[i] === "+" || s[i] === "-") i++; if (!dig(s[i])) fail(); while (dig(s[i])) i++; }
    }
    function value(){
      ws();
      const c = s[i];
      if (c === "{") return obj();
      if (c === "[") return arr();
      if (c === '"') return str();
      if (c === "-" || (c >= "0" && c <= "9")) return num();
      for (const w of ["true", "false", "null"]) {
        if (c === w[0]) { // el error está en el primer carácter que se aparta del literal ("tru1e" -> el "1")
          for (let k = 0; k < w.length; k++) { if (s[i + k] !== w[k]) { i += k; fail(); } }
          i += w.length; return;
        }
      }
      fail();
    }
    function obj(){
      i++; ws();
      if (s[i] === "}") { i++; return; }
      for (;;) {
        ws(); if (s[i] !== '"') fail();
        str(); ws(); if (s[i] !== ":") fail();
        i++; value(); ws();
        if (s[i] === ",") { i++; continue; }
        if (s[i] === "}") { i++; return; }
        fail();
      }
    }
    function arr(){
      i++; ws();
      if (s[i] === "]") { i++; return; }
      for (;;) {
        value(); ws();
        if (s[i] === ",") { i++; continue; }
        if (s[i] === "]") { i++; return; }
        fail();
      }
    }
    try { value(); ws(); return i < n ? i : null; }
    catch (e) { return typeof e === "number" ? e : null; } // otra cosa (p. ej. anidación extrema): se usa el mensaje del navegador
  }
  function hintFor(text, pos){
    if (pos === null || pos === undefined) return "Revisa comas, llaves y comillas.";
    const ch = text[pos] || "";
    let k = pos - 1; while (k >= 0 && /\s/.test(text[k])) k--;
    const prev = k >= 0 ? text[k] : "";
    if (pos >= text.replace(/\s+$/, "").length) return "El documento termina antes de tiempo: falta cerrar una llave, un corchete o unas comillas.";
    if ((ch === "}" || ch === "]") && prev === ",") return "Hay una coma sobrante antes de «" + ch + "».";
    if (ch === "'" || prev === "'") return "JSON solo admite comillas dobles (\"), no simples (').";
    if ((ch === "}" || ch === "]" || ch === ",") && prev === ":") return "Falta el valor después de «:».";
    if (ch === '"' && /["\d\]}el]/.test(prev) && prev !== ",") return "Falta una coma entre dos elementos.";
    if (/[A-Za-z_]/.test(ch) && prev === "{") return "Las claves van entre comillas dobles.";
    return "Revisa comas, llaves y comillas cerca de ese punto.";
  }
  function parsePolicy(text){
    const src = String(text === undefined || text === null ? "" : text);
    if (!src.trim()) return { empty: true };
    let policy;
    try { policy = JSON.parse(src); }
    catch (e) {
      const m = String(e.message);
      let line = null, col = null, pos = locateJsonError(src), mm;
      if (pos !== null) ({ line, col } = lineCol(src, pos));
      else if ((mm = /position (\d+)/.exec(m))) { pos = +mm[1]; ({ line, col } = lineCol(src, pos)); }
      else if ((mm = /line (\d+) column (\d+)/.exec(m))) { line = +mm[1]; col = +mm[2]; }
      return { ok: false, error: { msg: line ? "JSON inválido en la línea " + line + ", columna " + col + "." : "JSON inválido.",
                                   hint: hintFor(src, pos), raw: m, line, col } };
    }
    if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
      return { ok: false, error: { msg: "La política debe ser un objeto JSON.", hint: "Pega el documento completo, con «Version» y «Statement».", raw: "", line: null, col: null } };
    }
    if (!policy.Statement) {
      return { ok: false, error: { msg: 'No se encontró un campo "Statement".', hint: "Pega el documento de política completo.", raw: "", line: null, col: null } };
    }
    const statements = statementsOf(policy);
    const actions = statements.reduce((n, s) => n + (s && typeof s === "object" ? expandList(s.Action).length + expandList(s.NotAction).length : 0), 0);
    return { ok: true, policy, statements, actions };
  }

  // ---------- Íconos: SVG inline, trazo Lucide de 1.75 px (sin librerías ni red) ----------
  const ICONS = {
    risk: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    diff: '<circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M13 6h3a2 2 0 0 1 2 2v7"/><path d="M11 18H8a2 2 0 0 1-2-2V9"/>',
    cond: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M8 9h8"/><path d="M8 13h5"/>',
    blast: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
    account: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 12a1 1 0 0 0-1 1v1a1 1 0 0 1-1 1 1 1 0 0 1 1 1v1a1 1 0 0 0 1 1"/><path d="M14 18a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1 1 1 0 0 1-1-1v-1a1 1 0 0 0-1-1"/>',
    upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5"/><path d="M12 3v12"/>',
    paste: '<rect width="8" height="4" x="8" y="2" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
    trash: '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>',
    moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
    github: '<path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4"/><path d="M9 18c-4.51 2-5-2-7-2"/>',
    book: '<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>',
    chev: '<path d="m9 18 6-6-6-6"/>',
    arrow: '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
    alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    check: '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><path d="m9 11 3 3L22 4"/>',
    info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    user: '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    role: '<path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z"/><circle cx="16.5" cy="7.5" r=".5"/>',
    copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
    link: '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
    lock: '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>'
  };
  function icon(name, cls){
    return '<svg' + (cls ? ' class="' + cls + '"' : "") + ' viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || "") + '</svg>';
  }

  // ---------- Pestañas ARIA (flechas, Home y End; tabindex itinerante) ----------
  // Los botones son los hijos [role=tab] de `list`. onSelect(button) se llama al activar uno.
  function setupTabs(list, onSelect){
    const tabs = () => Array.from(list.querySelectorAll('[role="tab"]'));
    function select(btn, focus){
      tabs().forEach(t => { const on = t === btn; t.setAttribute("aria-selected", on ? "true" : "false"); t.tabIndex = on ? 0 : -1; if (on && focus) t.focus(); });
      onSelect(btn);
    }
    list.addEventListener("click", e => { const b = e.target.closest('[role="tab"]'); if (b && list.contains(b)) select(b, false); });
    list.addEventListener("keydown", e => {
      const all = tabs(), i = all.indexOf(document.activeElement);
      if (i < 0) return;
      let j = null;
      if (e.key === "ArrowRight") j = (i + 1) % all.length;
      else if (e.key === "ArrowLeft") j = (i - 1 + all.length) % all.length;
      else if (e.key === "Home") j = 0;
      else if (e.key === "End") j = all.length - 1;
      if (j === null) return;
      e.preventDefault();
      select(all[j], true);
    });
    return { select };
  }

  window.IAMLens = { norm, expandActions, expandList, parseOrThrow, hasWildcard, globToRegExp, actionMatches, esc,
                     statementsOf, stmtLabel, parsePolicy, locateJsonError, icon, setupTabs };
})();
