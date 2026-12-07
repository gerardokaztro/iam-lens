// ================= TAB 3: CONDITION EXPLAINER =================
(function(){
  const { expandList, parseOrThrow, esc } = window.IAMLens;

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

  function explainConditionBlock(condition){
    const lines = [];
    Object.keys(condition).forEach(op => {
      const opKey = op.toLowerCase();
      const phrase = OP_PHRASES[opKey] || `cumple el operador <b>${esc(op)}</b>`;
      const inner = condition[op];
      Object.keys(inner).forEach(key => {
        const keyLabel = KEY_PHRASES[key.toLowerCase()] || `<b>${esc(key)}</b>`;
        const vals = expandList(inner[key]);
        const valStr = vals.map(v => `<b>${esc(v)}</b>`).join(" o ");
        lines.push(`${keyLabel} <span class="op">${phrase}</span> ${valStr}`);
      });
    });
    return lines;
  }

  function renderConditions(policy){
    const statements = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
    const results = document.getElementById("c-results");
    let html = "";
    statements.forEach((stmt, idx) => {
      if (!stmt) return;
      const actions = esc(expandList(stmt.Action).join(", ") || "(sin action)");
      const resources = esc(expandList(stmt.Resource).join(", ") || "(sin resource)");
      const effect = stmt.Effect || "Allow";
      html += `<div class="cond-card"><div class="stmthead">Statement ${idx} — ${esc(effect)} · ${actions} · ${resources}</div>`;
      if (!stmt.Condition || Object.keys(stmt.Condition).length === 0) {
        html += `<div class="nocond">Sin bloque Condition: este permiso aplica siempre que la acción y el recurso coincidan, sin restricciones adicionales.</div>`;
      } else {
        const lines = explainConditionBlock(stmt.Condition);
        html += `<div class="cond-sentence">Esto <b>${effect === "Deny" ? "deniega" : "permite"}</b> ${actions} solo si:<br>` +
          lines.map(l => `&nbsp;&nbsp;• ${l}`).join("<br>") + `</div>`;
      }
      html += `</div>`;
    });
    results.innerHTML = html;
    results.style.display = "block";
  }

  const C_EXAMPLE = { Version:"2012-10-17", Statement:[
    { Effect:"Allow", Action:"s3:GetObject", Resource:"arn:aws:s3:::mi-bucket/*",
      Condition: { StringEquals: { "aws:PrincipalOrgID": "o-abc123" }, IpAddress: { "aws:SourceIp": "190.12.0.0/16" } } }
  ]};
  document.getElementById("c-example").addEventListener("click", () => { document.getElementById("c-input").value = JSON.stringify(C_EXAMPLE, null, 2); });
  document.getElementById("c-clear").addEventListener("click", () => {
    document.getElementById("c-input").value = "";
    document.getElementById("c-results").style.display = "none";
    document.getElementById("c-err").style.display = "none";
  });
  document.getElementById("c-run").addEventListener("click", () => {
    const errEl = document.getElementById("c-err"); errEl.style.display = "none";
    const raw = document.getElementById("c-input").value.trim();
    if (!raw) { errEl.textContent = "Pega una política IAM en formato JSON."; errEl.style.display = "block"; document.getElementById("c-results").style.display = "none"; return; }
    let policy;
    try { policy = parseOrThrow(raw); }
    catch(e){ errEl.textContent = e.message.startsWith('No se') ? e.message : "JSON inválido: " + e.message; errEl.style.display = "block"; document.getElementById("c-results").style.display = "none"; return; }
    renderConditions(policy);
  });
})();
