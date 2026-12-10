// ================= MOTOR: CONDICIONES =================
// Traduce cada bloque Condition a lenguaje simple con la semántica de AWS y genera avisos con su fuente.
// Devuelve partes con tipo ({ t: "text"|"key"|"op"|"val", v }), nunca HTML: el sitio escapa y da estilo, el reporte
// Markdown usa `código`. Diseño: .agents/tasks/stage3-design.md, sección 3.
//
// Semántica (guía de IAM de AWS):
// - Varios operadores, y varias claves dentro de un operador: Y. Varios valores para una clave: O.
//   Operador negado con varios valores: NOR (la clave no es ninguno de los valores).
//   https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html
// - Si la clave no viene en la solicitud: la condición es falsa, salvo en operadores negados (verdadera),
//   ...IfExists (verdadera) y Null. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html
// - ForAllValues: se cumple también si la solicitud no trae la clave o la trae vacía. ForAnyValue: no.
//   https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html
(function(){
  const E = window.IAMLens.engine;
  const { asList } = E.core;

  const DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/";
  const AA = DOCS + "access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-";
  const DOC_OPS = DOCS + "reference_policies_elements_condition_operators.html";
  const DOC_IFEXISTS = DOC_OPS + "#Conditions_IfExists";
  const DOC_MULTI = DOCS + "reference_policies_condition-single-vs-multi-valued-context-keys.html";
  const DOC_LOGIC = DOCS + "reference_policies_condition-logic-multiple-context-keys-or-values.html";
  const DOC_KEYS = DOCS + "reference_policies_condition-keys.html";

  // Operadores de la referencia de AWS. fam: familia de tipo; neg: negado; like: admite comodines.
  const OPS = {
    stringequals:              { fam: "S", one: "es", many: "es uno de" },
    stringnotequals:           { fam: "S", neg: true, one: "no es", many: "no es ninguno de" },
    stringequalsignorecase:    { fam: "S", one: "es, sin distinguir mayúsculas,", many: "es, sin distinguir mayúsculas, uno de" },
    stringnotequalsignorecase: { fam: "S", neg: true, one: "no es, sin distinguir mayúsculas,", many: "no es, sin distinguir mayúsculas, ninguno de" },
    stringlike:                { fam: "S", like: true, one: "coincide con el patrón", many: "coincide con alguno de los patrones" },
    stringnotlike:             { fam: "S", neg: true, like: true, one: "no coincide con el patrón", many: "no coincide con ninguno de los patrones" },
    numericequals:             { fam: "N", one: "es igual a", many: "es igual a uno de" },
    numericnotequals:          { fam: "N", neg: true, one: "es distinto de", many: "no es ninguno de" },
    numericlessthan:           { fam: "N", one: "es menor que", many: "es menor que alguno de" },
    numericlessthanequals:     { fam: "N", one: "es menor o igual que", many: "es menor o igual que alguno de" },
    numericgreaterthan:        { fam: "N", one: "es mayor que", many: "es mayor que alguno de" },
    numericgreaterthanequals:  { fam: "N", one: "es mayor o igual que", many: "es mayor o igual que alguno de" },
    dateequals:                { fam: "D", one: "es la fecha", many: "es una de las fechas" },
    datenotequals:             { fam: "D", neg: true, one: "no es la fecha", many: "no es ninguna de las fechas" },
    datelessthan:              { fam: "D", one: "es anterior a", many: "es anterior a alguna de" },
    datelessthanequals:        { fam: "D", one: "es anterior o igual a", many: "es anterior o igual a alguna de" },
    dategreaterthan:           { fam: "D", one: "es posterior a", many: "es posterior a alguna de" },
    dategreaterthanequals:     { fam: "D", one: "es posterior o igual a", many: "es posterior o igual a alguna de" },
    bool:                      { fam: "B", one: "es", many: "es" },
    binaryequals:              { fam: "Bin", one: "es igual, byte a byte, a", many: "es igual, byte a byte, a uno de" },
    ipaddress:                 { fam: "I", one: "está en el rango", many: "está en alguno de los rangos" },
    notipaddress:              { fam: "I", neg: true, one: "no está en el rango", many: "no está en ninguno de los rangos" },
    arnequals:                 { fam: "A", one: "es el ARN", many: "es uno de los ARN" },
    arnlike:                   { fam: "A", like: true, one: "coincide con el ARN", many: "coincide con alguno de los ARN" },
    arnnotequals:              { fam: "A", neg: true, one: "no es el ARN", many: "no es ninguno de los ARN" },
    arnnotlike:                { fam: "A", neg: true, like: true, one: "no coincide con el ARN", many: "no coincide con ninguno de los ARN" },
    null:                      { fam: "Null" },
  };
  // Qué familias de operador acepta cada tipo de clave. Solo se avisa cuando la combinación es claramente
  // incompatible (Access Analyzer TYPE_MISMATCH); ARN acepta también operadores de texto.
  const COMPAT = { S: ["S"], A: ["A", "S"], B: ["B"], N: ["N"], D: ["D"], DN: ["D", "N"], I: ["I"] };
  const TYPE_ES = { S: "texto", A: "ARN", B: "booleano", N: "numérico", D: "fecha", DN: "fecha o número", I: "dirección IP" };

  // Claves de servicio con explicación propia (las demás se muestran con su nombre).
  const SERVICE_ES = {
    "iam:passedtoservice": "el servicio al que se pasa el rol",
    "iam:associatedresourcearn": "el recurso al que se asocia el rol que se pasa",
    "iam:permissionsboundary": "el permissions boundary de la identidad que se crea o modifica",
    "iam:policyarn": "la política que se adjunta o se quita",
    "sts:externalid": "el ExternalId que envía quien asume el rol",
    "sts:rolesessionname": "el nombre de sesión que pide quien asume el rol",
    "sts:sourceidentity": "la identidad de origen que fija quien asume el rol",
    "kms:viaservice": "el servicio de AWS que usa la clave en nombre de quien llama",
    "kms:calleraccount": "la cuenta de quien llama",
    "s3:prefix": "el prefijo que se pide al listar el bucket",
  };
  // Claves de un proveedor de identidad (OIDC/web): "token.actions.githubusercontent.com:sub".
  const IDP_RE = /^([a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^:]*)?):([a-z0-9_]+)$/i;
  const IDP_FIELD = { sub: "el sujeto (sub)", aud: "la audiencia (aud)", amr: "el método de autenticación (amr)" };

  function keyData(){ return (window.IAMLensData && window.IAMLensData.conditionKeys) || null; }

  // Información de una clave: tipo, si tiene varios valores, texto en castellano, enlace. Las claves no distinguen
  // mayúsculas. kind: global | service | idp | deprecated | unknown-global | unknown-service.
  function keyInfo(key){
    const K = keyData(), kl = String(key).toLowerCase();
    if (kl.startsWith("aws:")) {
      if (!K) return { kind: "global", type: null, multi: null };
      const row = K.global[kl];
      if (row) return { kind: "global", display: row[0], type: row[1], multi: !!row[2], doc: DOC_KEYS + "#" + row[3], es: row[4] };
      const pre = Object.keys(K.globalPrefix).find(p => kl.startsWith(p) && kl.length > p.length);
      if (pre) { const r = K.globalPrefix[pre]; return { kind: "global", display: r[0], type: r[1], multi: !!r[2], doc: DOC_KEYS + "#" + r[3], es: r[4], tag: String(key).slice(pre.length) }; }
      if (K.deprecated[kl]) return { kind: "deprecated", replacement: K.deprecated[kl][0], doc: K.deprecated[kl][1], type: null, multi: null };
      return { kind: "unknown-global", type: null, multi: null };
    }
    const idp = IDP_RE.exec(String(key));
    if (idp && idp[1].indexOf(".") !== -1) {
      const f = idp[2].toLowerCase();
      return { kind: "idp", type: "S", multi: f === "amr" ? true : null, es: (IDP_FIELD[f] || "el campo " + idp[2]) + " del token de {tag}", tag: idp[1] };
    }
    if (!K) return { kind: "service", type: null, multi: null, es: SERVICE_ES[kl] };
    let code = K.service[kl];
    if (code === undefined) {
      const pre = Object.keys(K.servicePrefix).find(p => kl.startsWith(p) && kl.length > p.length);
      if (pre) code = K.servicePrefix[pre];
    }
    if (code === undefined) return { kind: "unknown-service", type: null, multi: null, es: SERVICE_ES[kl] };
    if (code === "?") return { kind: "service", type: null, multi: null, es: SERVICE_ES[kl] };
    return { kind: "service", type: code.replace("m", ""), multi: code.endsWith("m"), es: SERVICE_ES[kl] };
  }

  // ---------- partes de texto ----------
  const T = v => ({ t: "text", v }), V = v => ({ t: "val", v: String(v) }), K_ = v => ({ t: "key", v }), O = v => ({ t: "op", v });

  function keyParts(key, info){
    if (!info.es) return [K_(key)];
    const i = info.es.indexOf("{tag}");
    if (i === -1) return [T(info.es)];
    return [T(info.es.slice(0, i)), V(info.tag || ""), T(info.es.slice(i + 5))].filter(p => p.v !== "");
  }
  // "de" + artículo: "de el" -> "del".
  function ofParts(parts){
    const first = parts[0];
    if (first && first.t === "text" && first.v.startsWith("el ")) return [T("del " + first.v.slice(3))].concat(parts.slice(1));
    return [T("de ")].concat(parts);
  }
  function listParts(values, joiner){
    const out = [];
    values.forEach((v, i) => {
      if (i > 0) out.push(T(i === values.length - 1 ? " " + joiner + " " : ", "));
      out.push(V(v));
    });
    return out;
  }

  // ---------- un operador ----------
  function parseOperator(name){
    let rest = String(name), setOp = null, ifExists = false;
    const m = /^(ForAllValues|ForAnyValue):/i.exec(rest);
    if (m) { setOp = /^forall/i.test(m[1]) ? "ForAllValues" : "ForAnyValue"; rest = rest.slice(m[0].length); }
    if (/IfExists$/i.test(rest)) { ifExists = true; rest = rest.slice(0, -"IfExists".length); }
    const base = rest.toLowerCase();
    return { raw: String(name), base, setOp, ifExists, def: OPS[base] || null };
  }

  const isTrueFalse = v => v === "true" || v === "false";
  const looksNumber = v => /^-?\d+(\.\d+)?$/.test(v);
  const looksDate = v => /^\d+$/.test(v) || (/^\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(v) && !isNaN(Date.parse(v.replace(" ", "T"))));
  function looksCidr(v){
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/.exec(v);
    if (m) return m.slice(1, 5).every(x => Number(x) <= 255) && (!m[6] || Number(m[6]) <= 32);
    return /^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) && v.indexOf(":") !== -1;
  }
  function isPrivateV4(v){
    const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(\/(\d{1,2}))?$/.exec(v);
    if (!m) return false;
    const a = Number(m[1]), b = Number(m[2]), len = m[4] ? Number(m[4]) : 32;
    return (a === 10 && len >= 8) || (a === 172 && b >= 16 && b <= 31 && len >= 12) || (a === 192 && b === 168 && len >= 16);
  }
  const hasVar = v => v.indexOf("${") !== -1;

  // Una cláusula = un operador + una clave. ctx: { effect, condition } para avisos que miran el bloque completo.
  function clause(opName, key, rawValues, ctx){
    const op = parseOperator(opName);
    const info = keyInfo(key);
    const values = asList(rawValues).map(v => typeof v === "string" ? v : JSON.stringify(v));
    const warnings = [];
    const warn = (code, level, doc, parts) => warnings.push({ code, level, doc, parts });
    const kp = keyParts(key, info);
    let parts;

    if (!op.def) {
      warn("unknown-operator", "error", AA + "error-invalid-condition-operator",
        [T("El operador "), K_(op.raw), T(" no existe en IAM. AWS rechaza la política o la condición nunca se cumple.")]);
      parts = kp.concat([T(" cumple "), K_(op.raw), T(" con ")], listParts(values, "o"));
    } else if (op.def.fam === "Null") {
      const v = values[0];
      // Con las booleanas globales el texto es una afirmación ("la solicitud usa TLS"): se nombra la clave.
      parts = [O(v === "false" ? "la solicitud trae" : "la solicitud no trae"), T(" ")].concat(info.type === "B" ? [T("la clave "), K_(key)] : kp);
      if (op.ifExists) warn("null-ifexists", "error", AA + "error-null-with-if-exists",
        [T("Null no admite el sufijo IfExists: usa Null para saber si la clave viene o IfExists para tratarla como opcional.")]);
      if (op.setOp) warn("null-qualifier", "suggestion", AA + "suggestion-null-with-qualifier",
        [T("Null con "), K_(op.setOp), T(" da siempre "), V(op.setOp === "ForAllValues" ? "true" : "false"), T(": quita el prefijo.")]);
      if (values.length !== 1 || !isTrueFalse(v)) warn("null-value", "warning", AA + "general-warning-type-mismatch-boolean",
        [T("Null espera un solo valor "), V("true"), T(" o "), V("false"), T(".")]);
    } else {
      const d = op.def;
      let phrase = values.length > 1 ? d.many : d.one;
      if (d.fam === "B") {
        // Las claves booleanas globales tienen un texto que ya es una afirmación ("la solicitud usa TLS").
        const pred = info.kind === "global" && info.type === "B" && values.length === 1 && isTrueFalse(values[0]);
        parts = pred ? (values[0] === "true" ? kp : [T("no se cumple que ")].concat(kp)).concat([T(" ("), V(values[0]), T(")")])
                     : kp.concat([T(" "), O(phrase), T(" ")], listParts(values, "o"));
      } else {
        const subject = op.setOp === "ForAllValues" ? [T("cada valor ")].concat(ofParts(kp))
                      : op.setOp === "ForAnyValue" ? [T("al menos un valor ")].concat(ofParts(kp))
                      : kp;
        if (op.setOp) phrase = d.many;
        parts = subject.concat([T(" "), O(phrase), T(" ")], listParts(values, d.neg ? "ni" : "o"));
      }
      if (op.ifExists) parts.push(T(" (si la solicitud no trae esta clave, se cumple igual)"));
      else if (op.setOp === "ForAllValues") parts.push(T(" (también se cumple si la solicitud no trae ningún valor)"));
      else if (d.neg && !op.setOp) parts.push(T(" (si la solicitud no trae esta clave, también se cumple)"));
      if (values.some(hasVar)) parts.push(T(" (usa variables de política: el valor se completa al evaluar)"));

      const allow = ctx.effect === "Allow";
      if (values.length === 0) {
        const sfx = op.setOp === "ForAllValues" ? "-forallvalues" : op.setOp === "ForAnyValue" ? "-foranyvalue" : op.ifExists ? "-ifexists" : "";
        warn("empty-values", "suggestion", AA + "suggestion-empty-array-condition" + sfx,
          [T("La lista de valores está vacía: la condición no compara nada útil. Para pedir que la clave no venga, usa "), K_("Null"), T(" con "), V("true"), T(".")]);
      }
      if (d.fam === "B" && values.length > 1) warn("bool-multiple", "error", AA + "error-invalid-condition-multiple-boolean",
        [T("Bool admite un solo valor: con varios, el resultado puede no ser el esperado.")]);
      if (d.fam === "B" && values.some(v => !isTrueFalse(v) && !hasVar(v))) warn("bool-value", "warning", AA + "general-warning-type-mismatch-boolean",
        [T("Bool espera "), V("true"), T(" o "), V("false"), T(".")]);
      if (d.fam === "N" && values.some(v => !looksNumber(v) && !hasVar(v))) warn("number-value", "warning", AA + "general-warning-type-mismatch-number",
        [T("Hay un valor que no es un número válido para "), K_(op.raw), T(".")]);
      if (d.fam === "D" && values.some(v => !looksDate(v) && !hasVar(v))) warn("date-value", "warning", AA + "general-warning-type-mismatch-date",
        [T("Hay un valor que no es una fecha válida (usa AAAA-MM-DD u otro formato ISO 8601).")]);
      if (d.fam === "I" && values.some(v => !looksCidr(v) && !hasVar(v))) warn("ip-value", "error", AA + "error-type-mismatch-ip-range",
        [T("Hay un valor que no es un rango IP en formato CIDR.")]);
      if (!d.like && (d.fam === "S" || d.fam === "A") && values.some(v => /[*?]/.test(v) && !hasVar(v))) {
        warn("wildcard-without-like", "warning", AA + "general-warning-wildcard-without-like-operator",
          [K_(op.raw), T(" compara el texto literal: el "), V("*"), T(" o "), V("?"), T(" no funciona como comodín. Si es un patrón, usa el operador con "), K_("Like"), T(".")]);
      }
      if (d.like && !d.neg && values.indexOf("*") !== -1) warn("like-star", "suggestion", AA + "suggestion-redundant-key-due-to-wildcard-in-condition",
        [T("El valor "), V("*"), T(" coincide con cualquier cosa: esta parte de la condición no restringe nada cuando la clave viene en la solicitud.")]);
      if (d.fam === "S" && d.like && info.type === "A") warn("string-like-arn", "security", AA + "security-warning-string-like-operator-with-arn-condition-keys",
        [T("La clave es un ARN: AWS recomienda "), K_("ArnLike"), T(" en lugar de "), K_(op.raw), T(", que no compara el ARN por partes.")]);
      if (info.type && COMPAT[info.type] && d.fam !== "Bin" && COMPAT[info.type].indexOf(d.fam) === -1) {
        warn("type-mismatch", "warning", AA + "general-warning-type-mismatch",
          [T("La clave es de tipo " + TYPE_ES[info.type] + " y el operador "), K_(op.raw), T(" es de otro tipo: la condición no se va a cumplir como esperas.")]);
      }
      if (op.setOp === "ForAllValues" && info.multi === false) warn("forall-single", "security", AA + "security-warning-forallvalues-with-single-valued-key",
        [K_("ForAllValues"), T(" con una clave de un solo valor puede ser demasiado permisivo. AWS recomienda quitar el prefijo.")]);
      if (op.setOp === "ForAnyValue" && info.multi === false) warn("foranyvalue-single", "warning", DOC_MULTI,
        [T("AWS desaconseja "), K_("ForAnyValue"), T(" con claves de un solo valor: quita el prefijo.")]);
      if (!op.setOp && info.multi === true) warn("missing-qualifier", "error", AA + "error-missing-qualifier",
        [T("La clave puede traer varios valores: AWS exige "), K_("ForAllValues"), T(" o "), K_("ForAnyValue"), T(".")]);
      if (allow && op.setOp === "ForAllValues" && !hasNullFalse(ctx.condition, key)) {
        warn("forall-allow-no-null", "security", DOC_MULTI,
          [T("En un Allow, "), K_("ForAllValues"), T(" se cumple también si la solicitud no trae la clave. Para exigirla, agrega "), K_("Null"), T(" con "), V("false"), T(" sobre la misma clave.")]);
      }
      if (allow && op.ifExists) warn("ifexists-allow", "warning", DOC_IFEXISTS,
        [T("En un Allow con "), K_("IfExists"), T(", si la solicitud no trae la clave el permiso aplica igual.")]);
      if (allow && d.neg && !op.setOp && !op.ifExists) warn("negated-allow", "warning", DOC_OPS,
        [T("Operador negado en un Allow: permite todo lo que no esté en la lista, y también cuando la solicitud no trae la clave.")]);
      if (String(key).toLowerCase() === "aws:sourceip" && values.length && values.every(isPrivateV4)) {
        const neg = !!d.neg;
        warn(neg ? "private-not-ip" : "private-ip", "error", AA + (neg ? "error-private-not-ip-address" : "error-private-ip-address"),
          [K_("aws:SourceIp"), T(" solo ve IP públicas. Con rangos privados la condición " + (neg ? "no tiene efecto" : "nunca se cumple") + ". Para tráfico por un endpoint de VPC, usa "), K_("aws:VpcSourceIp"), T(".")]);
      }
      if (ctx.effect === "Deny" && d.fam === "B" && !op.ifExists && String(key).toLowerCase() === "aws:multifactorauthpresent" && values[0] === "false") {
        warn("mfa-deny-no-ifexists", "security", DOC_KEYS + "#condition-keys-multifactorauthpresent",
          [T("Las solicitudes con access keys de larga duración no traen esta clave, así que este Deny no las bloquea. AWS recomienda "), K_("BoolIfExists"), T(".")]);
      }
    }

    if (info.kind === "unknown-global") warn("unknown-global-key", "error", AA + "error-invalid-global-condition-key",
      [T("La clave global "), K_(key), T(" no existe en la lista de AWS: revisa que esté bien escrita.")]);
    if (info.kind === "unknown-service") warn("unknown-service-key", "warning", AA + "error-invalid-service-condition-key",
      [T("La clave "), K_(key), T(" no está en la base de Policy Sentry: revisa que esté bien escrita (o es posterior a esa base).")]);
    if (info.kind === "deprecated") warn("deprecated-key", "warning", info.doc,
      [T("La clave "), K_(key), T(" está obsoleta: AWS recomienda "), K_(info.replacement), T(".")]);
    const K = keyData();
    if (K && K.untrustworthy.indexOf(String(key).toLowerCase()) !== -1) warn("untrustworthy-key", "security", AA + "security-warning-untrustworthy-condition-key",
      [T("Quien llama envía este valor en un encabezado HTTP y puede falsificarlo: no sirve para control de acceso.")]);

    return { op: op.def ? op.base : null, opRaw: op.raw, key: String(key), values, setOp: op.setOp, ifExists: op.ifExists,
             negated: !!(op.def && op.def.neg), keyType: info.type, keyKind: info.kind, keyDoc: info.doc || null,
             parts, raw: op.raw + " · " + key, warnings };
  }

  function hasNullFalse(condition, key){
    if (!condition) return false;
    const kl = String(key).toLowerCase();
    return Object.keys(condition).some(op => op.toLowerCase() === "null" && condition[op] && typeof condition[op] === "object" &&
      Object.keys(condition[op]).some(k => k.toLowerCase() === kl && asList(condition[op][k]).map(String).indexOf("false") !== -1));
  }

  // Bloque Condition completo -> cláusulas (en el orden en que aparecen).
  function parseCondition(condition, effect){
    const out = [];
    if (!condition || typeof condition !== "object") return out;
    Object.keys(condition).forEach(opName => {
      const inner = condition[opName];
      if (!inner || typeof inner !== "object" || Array.isArray(inner)) return;
      Object.keys(inner).forEach(key => out.push(clause(opName, key, inner[key], { effect, condition })));
    });
    return out;
  }

  // ---------- oración del statement ----------
  const MAX_LIST = 5;
  function shortList(values, joiner){
    if (values.length <= MAX_LIST) return listParts(values, joiner);
    const out = [];
    values.slice(0, MAX_LIST).forEach((v, i) => { if (i) out.push(T(", ")); out.push(V(v)); });
    return out.concat([T(" y " + (values.length - MAX_LIST) + " más")]);
  }
  function principalParts(p){
    if (p === "*") return [T("cualquiera ("), V("*"), T(")")];
    if (!p || typeof p !== "object") return [V(JSON.stringify(p))];
    const vals = [];
    Object.keys(p).forEach(k => asList(p[k]).forEach(v => vals.push(String(v))));
    return shortList(vals, "y");
  }
  function sentence(st, hasCond){
    const parts = [T("Esto "), O(st.effect === "Deny" ? "deniega" : st.effect === "Allow" ? "permite" : "tiene un Effect inválido y no aplica"), T(" ")];
    if (st.principal !== undefined) parts.push.apply(parts, [T("a ")].concat(principalParts(st.principal), [T(" ")]));
    if (st.notPrincipal !== undefined) parts.push.apply(parts, [T("a todos excepto ")].concat(principalParts(st.notPrincipal), [T(" ")]));
    if (st.actions) parts.push.apply(parts, st.actions.length ? shortList(st.actions, "y") : [T("ninguna acción")]);
    else if (st.notActions) parts.push.apply(parts, [T("todas las acciones excepto ")].concat(shortList(st.notActions, "y")));
    else parts.push(T("(sin Action)"));
    if (st.resources) parts.push.apply(parts, [T(" sobre ")].concat(st.resources.length ? shortList(st.resources, "y") : [T("ningún recurso")]));
    else if (st.notResources) parts.push.apply(parts, [T(" sobre todos los recursos excepto ")].concat(shortList(st.notResources, "y")));
    parts.push(T(hasCond ? " solo si:" : ", sin condiciones adicionales."));
    return parts;
  }

  // Documento -> un elemento por statement (tenga o no Condition).
  function explain(doc){
    return E.core.statements(doc).map(st => {
      const clauses = parseCondition(st.condition, st.effect);
      const warnings = [];
      clauses.forEach(c => c.warnings.forEach(w => warnings.push(Object.assign({ clause: c.raw }, w))));
      return { index: st.index, sid: st.sid, effect: st.effect, actions: st.actions || st.notActions || [], notAction: !st.actions && !!st.notActions,
               resources: st.resources || st.notResources || [], notResource: !st.resources && !!st.notResources,
               hasCondition: clauses.length > 0, sentence: sentence(st, clauses.length > 0), clauses, warnings, logicDoc: DOC_LOGIC };
    });
  }

  // ---------- evaluación estática (E2): solo iam:PassedToService ----------
  // ¿Este bloque Condition deja pasar el rol al servicio `service` (ej. "lambda.amazonaws.com")?
  // true / false cuando la condición lo decide solo con ese dato; null si depende de otras claves (no evaluable).
  function passedToServiceAllows(condition, service){
    if (!condition) return true;
    const svc = String(service).toLowerCase();
    let verdict = true, other = false;
    parseCondition(condition, "Allow").forEach(c => {
      if (c.key.toLowerCase() !== "iam:passedtoservice") { other = true; return; }
      if (!c.op || c.setOp || OPS[c.op].fam !== "S" || c.values.some(hasVar)) { other = true; return; }
      const like = !!OPS[c.op].like, test = v => like ? window.IAMLens.globToRegExp(v.toLowerCase()).test(svc) : v.toLowerCase() === svc;
      const any = c.values.some(test);
      if (OPS[c.op].neg ? any : !any) verdict = false;
    });
    if (!verdict) return false;   // la condición sobre el servicio ya lo descarta, sin importar el resto
    return other ? null : true;
  }

  E.conditions = { explain, parseCondition, keyInfo, passedToServiceAllows, OPS };
})();
