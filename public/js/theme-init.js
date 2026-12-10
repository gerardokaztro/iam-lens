// Fija el tema antes del primer pintado (se carga en <head>). No guarda nada en el navegador: arranca según
// prefers-color-scheme y el interruptor de la barra cambia solo la sesión actual (ver app.js).
(function(){
  var light = false;
  try { light = !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches); } catch (e) { /* sin matchMedia: oscuro */ }
  document.documentElement.setAttribute("data-theme", light ? "light" : "dark");
  var m = document.querySelector('meta[name="theme-color"]');
  if (m) m.setAttribute("content", light ? "#F7F8FB" : "#0B0F1A");
})();
