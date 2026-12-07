// ================= TAB 2: DIFF =================
(function(){
  const { norm, expandActions, expandList, parseOrThrow, esc } = window.IAMLens;

  function statementKeySet(policy){
    // produce a set of "action|resource" pairs for Allow statements, plus raw action set
    const pairs = new Set();
    const statements = Array.isArray(policy.Statement) ? policy.Statement : [policy.Statement];
    statements.forEach(stmt => {
      if (!stmt || stmt.Effect !== "Allow") return;
      const actions = expandActions(stmt.Action);
      const resources = expandList(stmt.Resource).map(norm);
      actions.forEach(a => {
        (resources.length ? resources : ["(sin resource)"]).forEach(r => pairs.add(a + "  →  " + r));
      });
    });
    return pairs;
  }

  function renderDiff(setA, setB){
    const added = [...setB].filter(x => !setA.has(x)).sort();
    const removed = [...setA].filter(x => !setB.has(x)).sort();
    const unchanged = [...setA].filter(x => setB.has(x));
    const results = document.getElementById("d-results");
    let html = `<div class="summary">
      <div class="stat"><div class="n" style="color:var(--add)">+${added.length}</div><div class="l">Permisos ganados</div></div>
      <div class="stat"><div class="n" style="color:var(--rem)">−${removed.length}</div><div class="l">Permisos perdidos</div></div>
      <div class="stat"><div class="n">${unchanged.length}</div><div class="l">Sin cambios</div></div>
    </div>`;
    if (added.length === 0 && removed.length === 0) {
      html += `<div class="empty-ok">✅ Ambas políticas otorgan exactamente los mismos permisos (action × resource).</div>`;
    } else {
      if (added.length) {
        html += `<div class="diffgroup"><h3>Ganados en B</h3>` +
          added.map(x => `<div class="diffline added"><span class="sym">+</span><span>${esc(x)}</span></div>`).join("") + `</div>`;
      }
      if (removed.length) {
        html += `<div class="diffgroup"><h3>Perdidos respecto a A</h3>` +
          removed.map(x => `<div class="diffline removed"><span class="sym">−</span><span>${esc(x)}</span></div>`).join("") + `</div>`;
      }
    }
    results.innerHTML = html;
    results.style.display = "block";
  }

  const D_A_EXAMPLE = { Version:"2012-10-17", Statement:[
    { Effect:"Allow", Action:["s3:GetObject","s3:ListBucket"], Resource:["arn:aws:s3:::mi-bucket","arn:aws:s3:::mi-bucket/*"] }
  ]};
  const D_B_EXAMPLE = { Version:"2012-10-17", Statement:[
    { Effect:"Allow", Action:["s3:GetObject","s3:ListBucket","s3:PutObject","s3:DeleteObject"], Resource:["arn:aws:s3:::mi-bucket","arn:aws:s3:::mi-bucket/*"] }
  ]};

  document.getElementById("d-example").addEventListener("click", () => {
    document.getElementById("d-a").value = JSON.stringify(D_A_EXAMPLE, null, 2);
    document.getElementById("d-b").value = JSON.stringify(D_B_EXAMPLE, null, 2);
  });
  document.getElementById("d-clear").addEventListener("click", () => {
    document.getElementById("d-a").value = ""; document.getElementById("d-b").value = "";
    document.getElementById("d-results").style.display = "none";
    document.getElementById("d-err").style.display = "none";
  });
  document.getElementById("d-run").addEventListener("click", () => {
    const errEl = document.getElementById("d-err"); errEl.style.display = "none";
    const rawA = document.getElementById("d-a").value.trim();
    const rawB = document.getElementById("d-b").value.trim();
    if (!rawA || !rawB) { errEl.textContent = "Pega las dos políticas (A y B) para compararlas."; errEl.style.display = "block"; document.getElementById("d-results").style.display = "none"; return; }
    let polA, polB;
    try { polA = parseOrThrow(rawA); } catch(e){ errEl.textContent = "Política A inválida: " + e.message; errEl.style.display = "block"; document.getElementById("d-results").style.display = "none"; return; }
    try { polB = parseOrThrow(rawB); } catch(e){ errEl.textContent = "Política B inválida: " + e.message; errEl.style.display = "block"; document.getElementById("d-results").style.display = "none"; return; }
    renderDiff(statementKeySet(polA), statementKeySet(polB));
  });
})();
