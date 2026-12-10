// Exportar el resultado como Markdown (para pegarlo en un PR): copiar al portapapeles o descargar un .md.
// El texto lo arma el motor (js/engine/report-md.js), el mismo que usan la CLI y la GitHub Action. Sin red:
// el portapapeles y la descarga (Blob local) no hacen ninguna petición. Nada se guarda.
(function(){
  const L = window.IAMLens;
  const { esc, icon } = L;
  const VERSION = "0.3.0"; // igual que package.json (tests/test-assets.js lo verifica)
  let uid = 0;

  // Barra con los dos botones y la opción de ocultar IDs de cuenta. name: nombre base del archivo.
  function barHtml(name){
    const id = "exp-" + (++uid);
    return `<div class="exp" data-export="${esc(name)}" role="group" aria-label="Exportar como Markdown">` +
      `<span class="exp-l">${icon("file")}Markdown para el PR</span>` +
      `<button type="button" class="btn quiet" data-exp="copy">${icon("copy")}<span>Copiar</span></button>` +
      `<button type="button" class="btn quiet" data-exp="download">${icon("upload", "rot")}<span>Descargar .md</span></button>` +
      `<label class="exp-mask" for="${id}"><input type="checkbox" id="${id}" data-exp="mask"> Ocultar IDs de cuenta</label>` +
      `<span class="exp-st muted" role="status" aria-live="polite"></span></div>`;
  }

  function markdown(result, mask){
    return L.engine.report.toMarkdown(result, { maskAccountIds: !!mask, version: VERSION });
  }

  // Conecta las barras que aparezcan dentro de `container`. getResult() -> { kind, data } o null.
  function bind(container, getResult){
    container.addEventListener("click", async e => {
      const b = e.target.closest("button[data-exp]");
      if (!b || !container.contains(b)) return;
      const bar = b.closest(".exp"), st = bar.querySelector(".exp-st");
      const result = getResult();
      if (!result) return;
      const md = markdown(result, bar.querySelector('[data-exp="mask"]').checked);
      const say = t => { st.textContent = t; clearTimeout(bar._t); bar._t = setTimeout(() => { st.textContent = ""; }, 2500); };
      if (b.dataset.exp === "copy") {
        try { await navigator.clipboard.writeText(md); say("Copiado (" + md.length.toLocaleString("es") + " caracteres)"); }
        catch (err) { say("El navegador no permitió copiar: usa Descargar .md"); }
      } else {
        const url = URL.createObjectURL(new Blob([md], { type: "text/markdown;charset=utf-8" }));
        const a = document.createElement("a");
        a.href = url; a.download = "iam-lens-" + bar.dataset.export + ".md";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        say("Descargado: " + a.download);
      }
    });
  }

  L.exporter = { barHtml, bind, markdown, VERSION };
})();
