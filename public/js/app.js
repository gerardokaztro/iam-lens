// Navegación entre pestañas (patrón WAI-ARIA tabs: flechas, Home/End, tabindex itinerante).
(function(){
  const tabs = Array.from(document.querySelectorAll('.tab'));
  function tabSwitch(name, focus){
    tabs.forEach(t => {
      const on = t.dataset.tab === name;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex = on ? 0 : -1;
      if (on && focus) t.focus();
    });
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => tabSwitch(t.dataset.tab));
    t.addEventListener('keydown', e => {
      let j = null;
      if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') j = 0;
      else if (e.key === 'End') j = tabs.length - 1;
      if (j === null) return;
      e.preventDefault();
      tabSwitch(tabs[j].dataset.tab, true);
    });
  });
})();
