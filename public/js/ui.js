// Mejoras de UI/accesibilidad y pie de página. No toca la lógica de análisis ni usa red.
(function(){
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const scrollBehavior = reduceMotion ? 'auto' : 'smooth';
  // Cuando aparece un error, marca el textarea como inválido y lleva el error a la vista.
  document.querySelectorAll('.err').forEach(err => {
    const panel = err.closest('.panel');
    const fields = panel ? panel.querySelectorAll('textarea') : [];
    new MutationObserver(() => {
      const visible = err.style.display === 'block';
      fields.forEach(f => visible ? f.setAttribute('aria-invalid', 'true') : f.removeAttribute('aria-invalid'));
      if (visible) err.scrollIntoView({ block: 'nearest', behavior: scrollBehavior });
    }).observe(err, { attributes: true, attributeFilter: ['style'] });
  });
  // Al aparecer resultados, llevarlos a la vista (útil en mobile, donde quedan bajo el pliegue).
  document.querySelectorAll('.results').forEach(r => {
    new MutationObserver(() => {
      if (r.style.display === 'block') r.scrollIntoView({ block: 'nearest', behavior: scrollBehavior });
    }).observe(r, { attributes: true, attributeFilter: ['style'] });
  });
  // Al editar un textarea con error, quita el estado inválido.
  document.querySelectorAll('textarea').forEach(f => f.addEventListener('input', () => f.removeAttribute('aria-invalid')));
  // Atajo Ctrl/⌘ + Enter: dispara el mismo botón principal del panel (no ejecuta lógica propia).
  const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  document.querySelectorAll('.panel').forEach(panel => {
    const run = panel.querySelector('.btn-primary');
    if (!run) return;
    panel.querySelectorAll('textarea').forEach(f => f.addEventListener('keydown', e => {
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run.click(); }
    }));
  });
  document.querySelectorAll('.kbd-hint').forEach(h => {
    [isMac ? '⌘' : 'Ctrl', '↵'].forEach(k => { const kb = document.createElement('kbd'); kb.textContent = k; h.appendChild(kb); });
    h.appendChild(document.createTextNode(' para ejecutar'));
  });
  // Pie de página: fecha y commit de cada snapshot, tomados del dato embebido (no se escriben a mano, no se desactualizan).
  (function(){
    const el = document.getElementById('credits-snapshot');
    const D = window.IAMLensData || {};
    if (!el || !D.accessLevels || !D.privesc) return;
    const short = c => String(c).slice(0, 7);
    const ps = D.accessLevels.meta;
    const parts = ['Policy Sentry ' + ps.commitDate + ' (' + short(ps.commit) + ')']
      .concat(D.privesc.meta.sources.map(s => s.name.split(' ')[0] + ' ' + s.date + ' (' + short(s.commit) + ')'));
    el.textContent = 'Snapshots de datos: ' + parts.join(' · ') + '.';
  })();
})();
