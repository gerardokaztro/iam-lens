// ================= EXPLICADOR DE CONDICIONES =================
// Motor (explain) + render (renderHtml). Sin acceso al DOM: lo conecta js/workspace.js.
(function(){
  const { expandList, esc, icon, statementsOf, stmtLabel } = window.IAMLens;

  const OP_PHRASES = {
    "stringequals": "es exactamente",
    "stringnotequals": "NO es",
    "stringlike": "coincide con el patrón",
    "stringnotlike": "NO coincide con el patrón",
    "ipaddress": "proviene del rango de IP",
    "notipaddress": "NO proviene del rango de IP",
    "bool": "es",
    "numericequals": "es igual a",
    "numericlessthan": "es menor que",
    "numericgreaterthan": "es mayor que",
    "datelessthan": "es antes de",
    "dategreaterthan": "es después de",
    "arnequals": "es exactamente el ARN",
    "arnlike": "coincide con el patrón de ARN",
    "null": "está ausente/presente según"
  };
  const KEY_PHRASES = {
    "aws:principalorgid": "la cuenta que llama pertenece a la organización",
    "aws:sourceip": "la IP de origen",
    "aws:username": "el nombre de usuario IAM que llama",
    "aws:currenttime": "la hora actual",
    "aws:multifactorauthpresent": "MFA está presente",
    "aws:securetransport": "la conexión usa HTTPS",
    "iam:passedtoservice": "el servicio al que se le pasa el rol",
    "s3:prefix": "el prefijo S3 solicitado",
    "aws:requestedregion": "la región solicitada"
  };

  // Cada operador de cada Condition es una cláusula: { label, verb, vals, op, key }.
  // label/verb son texto plano (null cuando no hay frase conocida: se muestra el nombre real en mono).
  function explainConditionBlock(condition){
    const clauses = [];
    Object.keys(condition).forEach(op => {
      const inner = condition[op];
      if (!inner || typeof inner !== "object") return;
      Object.keys(inner).forEach(key => {
        clauses.push({
          op, key,
          verb: OP_PHRASES[op.toLowerCase()] || null,
          label: KEY_PHRASES[key.toLowerCase()] || null,
          vals: expandList(inner[key]).map(String)
        });
      });
    });
    return clauses;
  }
  // Un elemento por statement CON Condition. Los que no la tienen no aparecen.
  function explain(policy){
    const out = [];
    statementsOf(policy).forEach((stmt, idx) => {
      if (!stmt || !stmt.Condition || Object.keys(stmt.Condition).length === 0) return;
      out.push({ idx, sid: stmtLabel(stmt, idx), effect: stmt.Effect === "Deny" ? "Deny" : "Allow", rawEffect: stmt.Effect || "Allow",
        actions: expandList(stmt.Action).map(String), resources: expandList(stmt.Resource).map(String),
        clauses: explainConditionBlock(stmt.Condition) });
    });
    return out;
  }
  // ---------- Render ----------
  const v = t => `<span class="v">${esc(t)}</span>`;
  const join = vals => vals.map((x, i) => (i > 0 ? (i === vals.length - 1 ? " o " : ", ") : "") + v(x)).join("");
  const labelHtml = c => c.label ? esc(c.label) : v(c.key);
  const verbHtml = c => c.verb ? `<span class="op">${esc(c.verb)}</span>` : `cumple el operador ${v(c.op)}`;
  function renderHtml(policy){
    const stmts = statementsOf(policy);
    const items = explain(policy);
    if (!items.length) {
      return `<div class="note">${icon("info")}<div>Esta política no tiene bloques Condition. Sus ${stmts.length} statement${stmts.length === 1 ? "" : "s"} aplican siempre que la acción y el recurso coincidan, sin restricciones adicionales.</div></div>`;
    }
    return `<div class="stack">` + items.map(x => {
      const acts = x.actions.length > 3 ? x.actions.slice(0, 2).join(", ") + " y " + (x.actions.length - 2) + " más" : (x.actions.join(", ") || "(sin action)");
      const res = x.resources.length ? (x.resources.join(", ") === "*" ? "todos los recursos" : x.resources.join(", ")) : "(sin resource)";
      const sentence = (x.effect === "Allow" ? "Esto permite " : "Esto deniega ") + v(acts) + " sobre " + v(res) + " <em>solo si</em> " +
        x.clauses.map((c, i) => (i > 0 ? "<em> y </em>" : "") + labelHtml(c) + " " + verbHtml(c) + " " + join(c.vals)).join("");
      return `<div class="card cx" data-stmt="${x.idx}"><div class="cx-h"><span class="eff ${x.effect}">${x.effect === "Allow" ? "Permite" : "Deniega"}</span><span class="code">${esc(x.sid)}</span></div>` +
        `<p class="sentence">${sentence}.</p><div class="clauses">` + x.clauses.map((c, i) =>
          `<div class="clause"><span class="num">${i + 1}</span><div><div>${labelHtml(c)} ${verbHtml(c)} ${join(c.vals)}</div>` +
          `<div class="raw">${esc(c.op)} · ${esc(c.key)}</div></div></div>`).join("") + `</div></div>`;
    }).join("") + `</div>`;
  }
  window.IAMLens.conditions = { explain, renderHtml };
})();
