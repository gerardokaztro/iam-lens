// Página "Usar en tu CI": botones Copiar de los bloques de comandos. Sin red ni almacenamiento.
(function(){
  document.querySelectorAll("button[data-copy]").forEach(b => {
    const label = b.querySelector("span");
    b.addEventListener("click", async () => {
      const code = document.getElementById(b.dataset.copy);
      try { await navigator.clipboard.writeText(code.textContent); label.textContent = "Copiado"; }
      catch (e) { label.textContent = "No se pudo copiar"; }
      setTimeout(() => { label.textContent = "Copiar"; }, 1500);
    });
  });
})();
