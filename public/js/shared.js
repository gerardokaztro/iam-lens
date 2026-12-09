// Helpers compartidos por todas las pestañas. Expuestos en window.IAMLens.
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
  function esc(s){
    return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
  }
  window.IAMLens = { norm, expandActions, expandList, parseOrThrow, hasWildcard, globToRegExp, actionMatches, esc };
})();
