#!/usr/bin/env python3
"""Genera los datos estáticos de IAM Lens a partir de fuentes públicas.

Salida (scripts clásicos, cargables bajo la CSP del sitio, que prohíbe fetch/XHR):
  public/js/data/access-levels.js      niveles de acceso por acción IAM (Policy Sentry)
  public/js/data/condition-keys.js     claves de condición y su tipo (Policy Sentry + claves globales de AWS)
  public/js/data/privesc-patterns.js   patrones de escalación (pathfinding.cloud, cloud-audit, Pacu + propios)
  public/third-party-notices.html      licencias de las fuentes, copiadas textualmente
  scripts/reports/privesc-report.md    qué se hizo con cada entrada de cada fuente (auditoría)

Uso (cada --flag es un checkout local del repo indicado; ver README):
  python3 scripts/build-data.py access-levels --policy-sentry DIR
  python3 scripts/build-data.py condition-keys --policy-sentry DIR
  python3 scripts/build-data.py privesc --pathfinding DIR --cloud-audit DIR --pacu DIR
  python3 scripts/build-data.py notices --policy-sentry DIR --pathfinding DIR --cloud-audit DIR --pacu DIR

`privesc` y `notices` necesitan PyYAML y que `access-levels`/`privesc` se hayan generado antes.
Compatible con Python 3.9+.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "public" / "js" / "data"

# Policy Sentry usa estos cinco textos exactos en `access_level`.
LEVEL_CODES = {
    "List": "L",
    "Read": "R",
    "Write": "W",
    "Permissions management": "P",
    "Tagging": "T",
}
CODE_NAMES = {v: k for k, v in LEVEL_CODES.items()}
# Nombres de servicio y de acción tal como los acepta IAM; cualquier otra cosa indica un cambio de formato.
SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
ACTION_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")


def git_info(repo_dir):
    """Commit y fecha del checkout, o None si no es un repo git."""
    def run(*args):
        return subprocess.run(
            ["git", "-C", str(repo_dir)] + list(args),
            check=True, capture_output=True, text=True,
        ).stdout.strip()
    try:
        return {"commit": run("rev-parse", "HEAD"), "date": run("log", "-1", "--format=%cs")}
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def write_js(path, global_key, payload, header_lines):
    """Escribe un script clásico: comentario de procedencia + asignación del JSON a window.IAMLensData."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    # JSON válido puede traer U+2028/U+2029; en JS clásico antiguo eran saltos de línea. Se escapan por seguridad.
    body = body.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    text = "".join("// " + line + "\n" for line in header_lines)
    text += "(function(){var d=window.IAMLensData=window.IAMLensData||{};d.%s=%s;})();\n" % (global_key, body)
    path.write_text(text, encoding="utf-8")
    return len(text.encode("utf-8"))


def build_access_levels(policy_sentry_dir):
    src = Path(policy_sentry_dir) / "policy_sentry" / "shared" / "data" / "iam-definition.json"
    if not src.is_file():
        sys.exit("No existe %s (¿es un checkout de policy_sentry?)" % src)
    db = json.loads(src.read_text(encoding="utf-8"))
    schema = db.pop("policy_sentry_schema_version", None)
    if schema != "v2":
        sys.exit("Versión de esquema inesperada de Policy Sentry: %r (se esperaba 'v2')" % (schema,))

    services = {}
    totals = {code: 0 for code in CODE_NAMES}
    total_actions = 0
    for key, svc in sorted(db.items()):
        prefix = svc["prefix"]
        if prefix != key or not SERVICE_RE.match(prefix):
            sys.exit("Prefijo de servicio inesperado: key=%r prefix=%r" % (key, prefix))
        buckets = {code: [] for code in CODE_NAMES}
        seen = {}
        for name, priv in svc["privileges"].items():
            level = priv["access_level"]
            if level not in LEVEL_CODES:
                sys.exit("Nivel de acceso desconocido %r en %s:%s" % (level, prefix, name))
            low = name.lower()
            if not ACTION_RE.match(low):
                sys.exit("Nombre de acción con caracteres inesperados: %s:%s" % (prefix, name))
            if low in seen and seen[low] != level:
                sys.exit("Acción duplicada con niveles distintos: %s:%s" % (prefix, name))
            if low in seen:
                continue
            seen[low] = level
            buckets[LEVEL_CODES[level]].append(low)
        entry = {}
        for code, names in buckets.items():
            if names:
                entry[code] = " ".join(sorted(names))
                totals[code] += len(names)
        if entry:
            services[prefix] = entry
            total_actions += len(seen)

    git = git_info(policy_sentry_dir) or {}
    meta = {
        "source": "Policy Sentry (Salesforce)",
        "repo": "https://github.com/salesforce/policy_sentry",
        "file": "policy_sentry/shared/data/iam-definition.json",
        "commit": git.get("commit"),
        "commitDate": git.get("date"),
        "license": "MIT",
        "services": len(services),
        "actions": total_actions,
        "levels": CODE_NAMES,
        "counts": {CODE_NAMES[c]: n for c, n in totals.items()},
    }
    header = [
        "AUTO-GENERADO por scripts/build-data.py. No editar a mano.",
        "Niveles de acceso de acciones IAM: Policy Sentry (Salesforce, MIT),",
        "policy_sentry/shared/data/iam-definition.json @ %s (%s)." % (git.get("commit", "?"), git.get("date", "?")),
        "Los overrides de access-level-overrides.yml de Policy Sentry ya vienen aplicados en esa base.",
        "Formato: services[prefijo][L|R|W|P|T] = acciones en minúscula separadas por espacio.",
    ]
    out = OUT_DIR / "access-levels.js"
    size = write_js(out, "accessLevels", {"meta": meta, "services": services}, header)
    print("access-levels: %d servicios, %d acciones -> %s (%.0f KB)" % (len(services), total_actions, out.relative_to(ROOT), size / 1024))
    print("  por nivel:", meta["counts"])


# ---------------------------------------------------------------------------------------------
# Claves de condición
# ---------------------------------------------------------------------------------------------
# Tipo de dato -> código corto. Policy Sentry usa String, ArrayOfString, ARN, ArrayOfARN, Bool, ArrayOfBool, Numeric,
# Date e IPAddress; la página de AWS de claves globales usa String, ARN, Boolean, Date, Numeric e "IP address".
TYPE_CODES = {"String": "S", "ARN": "A", "Bool": "B", "Boolean": "B", "Numeric": "N", "Date": "D",
              "IPAddress": "I", "IP address": "I", "Date, Numeric": "DN"}
GLOBAL_KEYS = ROOT / "scripts" / "data" / "global-condition-keys.json"


def type_code(name):
    """'ArrayOfString' -> 'Sm' (m = varios valores). Corta si aparece un tipo nuevo, en vez de adivinarlo."""
    multi = name.startswith("ArrayOf")
    base = name[len("ArrayOf"):] if multi else name
    if base not in TYPE_CODES:
        sys.exit("Tipo de clave de condición desconocido: %r" % name)
    return TYPE_CODES[base] + ("m" if multi else "")


def template_cut(key):
    """'ec2:ResourceTag/${TagKey}' -> 'ec2:resourcetag/' (clave con sufijo variable); None si no tiene."""
    low = key.lower()
    cuts = [i for i in (low.find("${"), low.find("<")) if i >= 0]
    return low[:min(cuts)] if cuts else None


def build_condition_keys(policy_sentry_dir):
    src = Path(policy_sentry_dir) / "policy_sentry" / "shared" / "data" / "iam-definition.json"
    db = json.loads(src.read_text(encoding="utf-8"))
    db.pop("policy_sentry_schema_version", None)
    service, service_prefix, conflicts = {}, {}, []
    for _, svc in sorted(db.items()):
        for key, cond in sorted(svc.get("conditions", {}).items()):
            if key.lower().startswith("aws:"):
                continue  # las globales salen de la página de AWS (scripts/data/global-condition-keys.json)
            code = type_code(cond["type"])
            cut = template_cut(key)
            target, k = (service_prefix, cut) if cut else (service, key.lower())
            if k in target and target[k] != code:
                conflicts.append(k)
                target[k] = "?"  # dos servicios declaran tipos distintos: no se emiten avisos de tipo para esta clave
            else:
                target.setdefault(k, code)

    g = json.loads(GLOBAL_KEYS.read_text(encoding="utf-8"))
    glob, glob_prefix = {}, {}
    for e in g["keys"]:
        row = [e["key"], TYPE_CODES[e["type"]], 1 if e["multi"] else 0, e["anchor"], e["es"]]
        if e.get("prefix"):
            glob_prefix[template_cut(e["key"]) or e["key"].lower().split("/")[0] + "/"] = row
        else:
            glob[e["key"].lower()] = row

    git = git_info(policy_sentry_dir) or {}
    meta = {
        "policySentry": {"commit": git.get("commit"), "commitDate": git.get("date"),
                         "file": "policy_sentry/shared/data/iam-definition.json"},
        "globals": {"source": g["source"], "verified": g["verified"]},
        "counts": {"global": len(glob) + len(glob_prefix), "service": len(service), "servicePrefix": len(service_prefix),
                   "typeConflicts": len(set(conflicts))},
    }
    payload = {"meta": meta, "global": glob, "globalPrefix": glob_prefix, "service": service,
               "servicePrefix": service_prefix,
               "deprecated": {d["key"].lower(): [d["replacement"], d["doc"]] for d in g["deprecated"]},
               "untrustworthy": [k.lower() for k in g["untrustworthy"]["keys"]]}
    header = [
        "AUTO-GENERADO por scripts/build-data.py. No editar a mano.",
        "Claves de condición de IAM y su tipo de dato.",
        "Globales (aws:*): página de AWS 'AWS global condition context keys', verificada el %s; textos de IAM Lens." % g["verified"],
        "De servicio: Policy Sentry (Salesforce, MIT) @ %s (%s)." % (git.get("commit", "?"), git.get("date", "?")),
        "Tipos: S String, A ARN, B Bool, N Numeric, D Date, I IP, DN Date o Numeric; sufijo m = varios valores; ? = tipos en conflicto.",
    ]
    out = OUT_DIR / "condition-keys.js"
    size = write_js(out, "conditionKeys", payload, header)
    print("condition-keys: %d globales, %d de servicio (+%d con sufijo variable), %d en conflicto -> %s (%.0f KB)" % (
        meta["counts"]["global"], len(service), len(service_prefix), meta["counts"]["typeConflicts"],
        out.relative_to(ROOT), size / 1024))


# ---------------------------------------------------------------------------------------------
# Patrones de escalación de privilegios
# ---------------------------------------------------------------------------------------------
SEV_MAP = {"CRITICAL": "crit", "HIGH": "high"}  # cloud-audit solo usa estas dos en sus 60 métodos
# Definiciones de categoría: traducción fiel de SCHEMA.md de pathfinding.cloud (no se agrega semántica propia).
CATEGORY_ES = {
    "self-escalation": ("Auto-escalación", "modifica sus propios permisos directamente"),
    "principal-access": ("Acceso a otras identidades", "obtiene acceso a otros principals"),
    "new-passrole": ("Servicio + PassRole", "escala mediante una combinación de servicio + PassRole"),
    "existing-passrole": ("Recurso existente", "modifica recursos para obtener acceso elevado"),
}
FIX_ES = {
    "self-escalation": "Restringir {perms} con mínimo privilegio: muy pocas identidades lo necesitan. Acotar Resource a recursos específicos, nunca \"*\".",
    "principal-access": "Restringir {perms} con mínimo privilegio y acotar Resource a las identidades que realmente debe administrar.",
    "new-passrole": "Restringir iam:PassRole a ARNs de roles específicos (nunca \"*\"), limitar el servicio destino con la condición iam:PassedToService y evitar roles de servicio con permisos administrativos.",
    "new-passrole-nopass": "Restringir {perms} a los recursos específicos que la identidad necesita y evitar que esos recursos corran con roles de servicio de permisos administrativos.",
    "existing-passrole": "Restringir {perms} a los recursos específicos que la identidad necesita (ARNs concretos) y evitar que esos recursos corran con roles de permisos administrativos.",
}
PF_URL = "https://pathfinding.cloud/paths/aws/%s"  # esquema verificado en docs/js/app.js de pathfinding.cloud


OWN_PERM_RE = re.compile(r"^[a-z0-9][a-z0-9-]*:[a-z0-9*?][a-z0-9*?_.-]*$")


def validate_own_patterns(own):
    """Corta la generación si un patrón propio está mal formado, en vez de publicar uno que nunca dispara.

    El analizador compara contra acciones normalizadas a minúscula: un permiso con mayúsculas en `paths`
    no coincidiría con nada y no daría ningún error en el navegador.
    """
    errors, seen = [], set()
    for i, p in enumerate(own):
        where = "own-patterns.json[%d] (id=%r)" % (i, p.get("id"))
        for key in ("id", "sev", "title", "desc", "fix", "paths"):
            if not p.get(key):
                errors.append("%s: falta el campo %r" % (where, key))
        if p.get("id") in seen:
            errors.append("%s: id repetido" % where)
        seen.add(p.get("id"))
        if p.get("sev") not in ("crit", "high", "med"):
            errors.append("%s: sev debe ser crit, high o med (es %r)" % (where, p.get("sev")))
        for j, path in enumerate(p.get("paths") or []):
            if not isinstance(path, list) or not path:
                errors.append("%s: paths[%d] debe ser una lista no vacía de permisos" % (where, j))
                continue
            for perm in path:
                if not isinstance(perm, str) or not OWN_PERM_RE.match(perm):
                    hint = " (usa %r)" % perm.lower() if isinstance(perm, str) and OWN_PERM_RE.match(perm.lower()) else ""
                    errors.append("%s: permiso inválido %r en paths[%d]: debe ser servicio:accion en minúsculas%s" % (where, perm, j, hint))
    if errors:
        sys.exit("Patrones propios inválidos:\n  " + "\n  ".join(errors))


# Métodos laterales de cloud-audit (modo cuenta). La severidad base sale de LATERAL_METHODS; la regla
# "crítica si el rol destino es admin, alta si no" para WildcardTrust y CrossAccountRoot está en el código de
# cloud-audit (_detect_wildcard_trust y _detect_cross_account_root en iam_trust_graph.py) y se fija aquí.
# Si cloud-audit cambia sus severidades base, la generación se detiene para revisar la regla.
LATERAL_RULES = {
    "AssumeRole:Direct":           {"base": "CRITICAL", "sevAdmin": "crit", "sevOther": None, "pf": ["sts-001"]},
    "AssumeRole:Chain":            {"base": "CRITICAL", "sevAdmin": "crit", "sevOther": None, "pf": ["sts-001"]},
    "AssumeRole:WildcardTrust":    {"base": "CRITICAL", "sevAdmin": "crit", "sevOther": "high", "pf": []},
    "AssumeRole:CrossAccountRoot": {"base": "HIGH",     "sevAdmin": "crit", "sevOther": "high", "pf": []},
}


def annotate_paths(patterns, pf_all):
    """En los caminos con iam:PassRole, `svc` = servicios en los que debe confiar el rol que se pasa.

    Sale de los prerrequisitos de las rutas de pathfinding.cloud que el camino cita. Si no hay ninguno, no se agrega.
    """
    pf_svc = {e["id"]: e["svc"] for e in pf_all}
    for p in patterns:
        for it in p["paths"]:
            if "iam:passrole" not in it["req"]:
                continue
            svc = sorted(set(x for r in (it["src"] if isinstance(it["src"], list) else [])
                             if r.startswith("pf:") and not r.startswith("pf:category/") for x in pf_svc.get(r[3:], [])))
            if svc:
                it["svc"] = svc


def action_resources(policy_sentry_dir, patterns):
    """Tipo de recurso (y formato de ARN) sobre el que actúa cada permiso usado por los patrones, según Policy Sentry.

    Solo el tipo requerido. Si una acción no tiene uno único, no se incluye y el modo cuenta no lista recursos para ella.
    """
    db = json.loads((Path(policy_sentry_dir) / "policy_sentry/shared/data/iam-definition.json").read_text(encoding="utf-8"))
    perms = sorted(set(perm for p in patterns for it in p["paths"] for perm in it["req"] if "*" not in perm and "?" not in perm))
    out = {}
    for perm in perms:
        svc, name = perm.split(":", 1)
        s = db.get(svc)
        real = s and s["privileges_lower_name"].get(name)
        if not real:
            continue
        req = [k for k, v in s["privileges"][real]["resource_types"].items() if v["required"]]
        if len(req) == 1 and req[0] in s["resources"]:
            out[perm] = {"type": req[0], "arn": s["resources"][req[0]]["arn"]}
    return out


def build_lateral(lib, ca_dir, pf_all):
    defs = lib.read_cloud_audit_lateral_defs(ca_dir)
    if sorted(d["id"] for d in defs) != sorted(LATERAL_RULES):
        sys.exit("cloud-audit cambió sus métodos laterales: %s" % [d["id"] for d in defs])
    pf_ids = set(e["id"] for e in pf_all)
    out = []
    for d in defs:
        rule = LATERAL_RULES[d["id"]]
        if d["base_severity"] != rule["base"]:
            sys.exit("cloud-audit cambió la severidad base de %s: %s (se esperaba %s)" % (d["id"], d["base_severity"], rule["base"]))
        for pid in rule["pf"]:
            if pid not in pf_ids:
                sys.exit("El camino %s de pathfinding.cloud ya no existe" % pid)
        out.append({"id": d["id"], "sevAdmin": rule["sevAdmin"], "sevOther": rule["sevOther"],
                    "src": ["ca:" + d["id"]] + ["pf:" + x for x in rule["pf"]]})
    return out


def split_ref(ref):
    src, _, ident = ref.partition(":")
    return src, ident


def build_privesc(args):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import privesc_lib as lib

    pf_dir, ca_dir, pacu_dir = Path(args.pathfinding), Path(args.cloud_audit), Path(args.pacu)
    own = json.loads((ROOT / "scripts/data/own-patterns.json").read_text(encoding="utf-8"))
    validate_own_patterns(own)
    cur = json.loads((ROOT / "scripts/data/curation.json").read_text(encoding="utf-8"))
    excluded = {e["ref"]: e["reason"] for e in cur["exclude"]}
    hints = {k: v for k, v in cur["hints"].items() if not k.startswith("_")}
    blocks = {k: v for k, v in cur["building_blocks"].items() if not k.startswith("_")}

    pf_all = lib.read_pathfinding(pf_dir)
    ca_all = lib.read_cloud_audit(ca_dir)
    pacu_all = lib.read_pacu(pacu_dir)
    report = {"excluded": [], "folded": [], "under": [], "single": [], "sevdiff": [], "absorbed": []}

    def keep(entries):
        out = []
        for e in entries:
            if e["ref"] in excluded:
                if not any(x[0] == e["ref"] for x in report["excluded"]):
                    report["excluded"].append((e["ref"], e["name"], excluded[e["ref"]]))
            else:
                out.append(e)
        return out
    pf, ca, pacu = keep(pf_all), keep(ca_all), keep(pacu_all)
    # Pacu repite métodos en las tablas user/role: una entrada por (método, conjunto)
    pacu_u, seen = [], set()
    for e in pacu:
        k = (e["ref"], e["req"])
        if k not in seen:
            seen.add(k)
            pacu_u.append(e)
    pacu = pacu_u
    everything = pf + ca + pacu
    by_set = lib.group_by_set(everything)

    # Universo de caminos completos: pathfinding.cloud + caminos propios que no son avisos parciales ni piezas sueltas.
    own_complete = {}
    for p in own:
        if p["id"] in hints or p["id"] in blocks:
            continue
        for path in p["paths"]:
            own_complete.setdefault(lib.perm_set(path), p["id"])
    universe = set(e["req"] for e in pf) | set(own_complete)
    minimal = set(s for s in universe if not any(t < s for t in universe))

    def srcs_for(req_set):
        refs = []
        for e in by_set.get(req_set, []):
            if e["ref"] not in refs:
                refs.append(e["ref"])
        return sorted(refs, key=lambda r: ({"pf": 0, "ca": 1, "pacu": 2}[split_ref(r)[0]], r))

    # --- plegado de superconjuntos de pathfinding.cloud en el camino completo más chico que contienen
    for e in pf:
        if e["req"] not in minimal:
            targets = sorted(set(own_complete.get(t) or next(x["id"] for x in pf if x["req"] == t) for t in minimal if t < e["req"]))
            report["folded"].append((e["ref"], e["name"], targets))
    # --- entradas de cloud-audit / Pacu que no coinciden exacto con ningún camino completo
    for e in ca + pacu:
        s = e["req"]
        if s in minimal:
            continue  # coincide exacto con un camino completo mínimo: es fuente de ese patrón
        sup = sorted(set(own_complete.get(t) or next(x["id"] for x in pf if x["req"] == t) for t in minimal if t < s))
        under = sorted(x["id"] for x in pf if s < x["req"])
        if sup:
            report["folded"].append((e["ref"], e["name"], sup))          # variante más exigente de un camino conocido
        elif under:
            report["under"].append((e["ref"], e["name"], under))          # conjunto incompleto frente a pathfinding.cloud: no se usa
        else:
            # Sin relación con pathfinding.cloud: no se incluye automáticamente (exactitud sobre cobertura).
            others = sorted(set(x["src"] for x in by_set[s]) - {e["src"]})
            if others:
                report["single"].append((e["ref"], e["name"], "PENDIENTE: coincide exacto con %s; falta decidir texto y severidad en own-patterns.json" % ", ".join(others)))
            else:
                extra = ""
                if e["src"] == "ca":
                    extra = " Dato de la fuente: severidad %s, categoría %s, «%s»." % (e["severity"], e["category"], e["target"])
                report["single"].append((e["ref"], e["name"], "EXCLUIDA por falta de corroboración: una sola fuente, sin segunda fuente "
                                         "que coincida y sin relación con un camino de pathfinding.cloud." + extra))

    def sev_for(req_set):
        ca_hits = [e for e in ca if e["req"] == req_set]
        if len(ca_hits) > 1 and len(set(h["severity"] for h in ca_hits)) > 1:
            return None, None
        return (SEV_MAP[ca_hits[0]["severity"]], "ca:" + ca_hits[0]["id"]) if ca_hits else (None, None)

    lateral = lib.read_cloud_audit_lateral(ca_dir)
    patterns, own_ids = [], set()
    # --- 1) patrones propios: se conservan; se les agregan fuentes por conjunto exacto
    pf_ids_by_set = {}
    for e in pf:
        pf_ids_by_set.setdefault(e["req"], []).append(e["id"])
    route_pattern = {}  # ref de ruta completa -> id de patrón que la implementa
    for p in own:
        paths = []
        for path in p["paths"]:
            req_set = lib.perm_set(path)
            item = {"req": list(path)}
            if p["id"] in blocks:
                item["src"] = blocks[p["id"]]
            elif p["id"] in hints:
                route_refs = hints[p["id"]].get(path[0], [])
                srcs = []
                for rr in route_refs:
                    route = next((x for x in pf if x["ref"] == rr), None)
                    if route is None:
                        sys.exit("Ruta de la curación no existe en pathfinding.cloud: %s" % rr)
                    srcs += [r for r in srcs_for(route["req"]) if r not in srcs]
                item["src"] = srcs
                item["sup"] = sorted(set(split_ref(r)[1] for r in route_refs))
            else:
                item["src"] = srcs_for(req_set)
            paths.append(item)
        for it in paths:
            if "sup" not in it and p["id"] not in blocks and not it["src"]:
                report["absorbed"].append((p["id"], it["req"], "sin fuente con ese conjunto exacto"))
        # Procedencia de la severidad: si cloud-audit define la de este patrón (conjunto exacto o variante plegada) y
        # coincide, se atribuye a cloud-audit. Si no hay fuente que la defina (avisos parciales, piezas sueltas), es "own".
        sev_by = "own"
        if p["id"] not in hints and p["id"] not in blocks:
            sets = set(lib.perm_set(x) for x in p["paths"])
            rel = [e for e in ca if e["req"] in sets]
            for ref, _n, targets in report["folded"]:
                if ref.startswith("ca:") and p["id"] in targets:
                    rel += [e for e in ca if e["ref"] == ref and e not in rel]
            sevs = set(SEV_MAP[e["severity"]] for e in rel)
            if rel and sevs == {p["sev"]}:
                sev_by = "ca:" + rel[0]["id"]
            elif rel:
                report["sevdiff"].append((p["id"], ", ".join(sorted(e["id"] for e in rel)), p["sev"], "/".join(sorted(sevs)), "exactas y variantes"))
        entry = {"id": p["id"], "origin": "own", "sev": p["sev"], "sevBy": sev_by, "title": p["title"], "desc": p["desc"], "fix": p["fix"], "paths": paths}
        # Categoría de pathfinding.cloud: solo si todas las rutas de esa fuente citadas por el patrón coinciden en una.
        pf_cats = set(x["category"] for it in paths for r in (it["src"] if isinstance(it["src"], list) else [])
                      if r.startswith("pf:") and not r.startswith("pf:category/") for x in pf if x["id"] == r[3:])
        if len(pf_cats) == 1 and p["id"] not in hints and p["id"] not in blocks:
            entry["cat"] = pf_cats.pop()
        patterns.append(entry)
        own_ids.add(p["id"])

    # --- 2) patrones nuevos: un patrón por camino completo mínimo de pathfinding.cloud que no sea uno propio
    new_sets = {}
    for e in pf:
        if e["req"] in minimal and e["req"] not in own_complete:
            new_sets.setdefault(e["req"], []).append(e)
    for req_set, entries in sorted(new_sets.items(), key=lambda kv: kv[1][0]["id"]):
        head = sorted(entries, key=lambda x: x["id"])[0]
        label, definition = CATEGORY_ES[head["category"]]
        perms = " + ".join(head["req_display"])
        sev, sev_ref = sev_for(req_set)
        entry = {
            "id": head["id"], "origin": "src", "cat": head["category"],
            "sev": sev or "na", "title": ("%s: %s" % (label, perms)) if len(perms) <= 80 else "%s (%s)" % (label, head["id"]),
            "desc": "Categoría «%s» de pathfinding.cloud (%s). Permisos mínimos requeridos: %s." % (head["category"], definition, perms),
            "fix": FIX_ES["new-passrole" if head["category"] == "new-passrole" and "iam:passrole" in req_set else
                          "new-passrole-nopass" if head["category"] == "new-passrole" else head["category"]].format(perms=perms),
            "paths": [{"req": [r.lower() for r in head["req_display"]], "src": srcs_for(req_set)}],
        }
        if sev:
            entry["sevBy"] = sev_ref
        patterns.append(entry)
        for e in entries:
            route_pattern[e["ref"]] = head["id"]
    # los avisos parciales suprimen por id de patrón (no por ref)
    ids = set(p["id"] for p in patterns)
    for p in patterns:
        for it in p["paths"]:
            if "sup" in it:
                for sid in it["sup"]:
                    if sid not in ids:
                        sys.exit("El aviso %s suprime una ruta que no está en el dataset: %s" % (p["id"], sid))

    # --- disposición de CADA entrada leída (para poder verificar que nada se perdió en silencio)
    set_to_pattern = {}
    for p in patterns:
        if p["id"] in hints or p["id"] in blocks:
            continue
        for it in p["paths"]:
            set_to_pattern.setdefault(lib.perm_set(it["req"]), p["id"])
    disp = {}
    for ref, _n, why in report["excluded"]:
        disp[ref] = "excluida (curación): " + why
    folded_map = {r: t for r, _n, t in report["folded"]}
    under_map = {r: t for r, _n, t in report["under"]}
    single_map = {r: why for r, _n, why in report["single"]}
    pacu_sets = {}
    for e in pacu:
        pacu_sets.setdefault(e["ref"], set()).add(e["req"])
    for e in pf + ca + pacu:
        ref = e["ref"]
        if e["src"] == "pacu" and len(pacu_sets[ref]) > 1:
            ref = "%s [%s]" % (ref, " + ".join(sorted(e["req"])))  # user/role exigen conjuntos distintos: dos líneas
            e = dict(e, ref=ref)
        if ref in disp:
            continue
        if e["req"] in set_to_pattern:
            disp[ref] = "patrón `%s`" % set_to_pattern[e["req"]]
        elif e["ref"].split(" [")[0] in folded_map and e["req"] not in set_to_pattern:
            disp[ref] = "plegada en `%s`" % ", ".join(folded_map[e["ref"].split(" [")[0]])
        elif e["ref"].split(" [")[0] in under_map:
            disp[ref] = "no usada (incompleta frente a %s)" % ", ".join(under_map[e["ref"].split(" [")[0]])
        elif e["ref"].split(" [")[0] in single_map:
            disp[ref] = single_map[e["ref"].split(" [")[0]][0].lower() + single_map[e["ref"].split(" [")[0]][1:]
        else:
            sys.exit("Entrada sin disposición: %s" % ref)
    pacu_lines = sorted(set(("%s [%s]" % (e["ref"], " + ".join(sorted(e["req"]))) if len(pacu_sets.get(e["ref"], ())) > 1 else e["ref"], e["name"]) for e in pacu))
    excl_pacu = sorted(set((e["ref"], e["name"]) for e in pacu_all if e["ref"] in excluded))
    report["disp"] = {"pf": [(e["ref"], e["name"]) for e in pf_all], "ca": [(e["ref"], e["name"]) for e in ca_all],
                      "pacu": pacu_lines + excl_pacu, "map": disp, "lateral": lateral}

    # --- metadatos de fuentes (para el footer y los avisos): conteo por fuente = patrones que la citan
    def count(key):
        return sum(1 for p in patterns if any(split_ref(r)[0] == key for it in p["paths"] for r in (it["src"] if isinstance(it["src"], list) else [])))
    git = {k: (git_info(d) or {}) for k, d in (("pf", pf_dir), ("ca", ca_dir), ("pacu", pacu_dir))}
    sources = [
        {"key": "pf", "name": "pathfinding.cloud", "org": "Datadog", "license": "Apache-2.0", "url": "https://pathfinding.cloud",
         "repo": "https://github.com/DataDog/pathfinding.cloud", "copyright": "Copyright 2025-Present Datadog, Inc.",
         "refUrl": PF_URL.replace("%s", "{id}"),
         "commit": git["pf"].get("commit"), "date": git["pf"].get("date"), "patterns": count("pf"), "catalog": len(pf_all)},
        {"key": "ca", "name": "cloud-audit", "org": "Mariusz Gebala / HAIT", "license": "MIT", "url": "https://github.com/gebalamariusz/cloud-audit",
         "repo": "https://github.com/gebalamariusz/cloud-audit", "copyright": "Copyright (c) 2026 Mariusz Gebala / HAIT",
         "refUrl": "https://github.com/gebalamariusz/cloud-audit/blob/%s/src/cloud_audit/providers/aws/iam_analyzer.py" % git["ca"].get("commit"),
         "commit": git["ca"].get("commit"), "date": git["ca"].get("date"), "patterns": count("ca"), "catalog": len(ca_all)},
        {"key": "pacu", "name": "Pacu (iam__privesc_scan)", "org": "Rhino Security Labs", "license": "BSD-3-Clause", "url": "https://github.com/RhinoSecurityLabs/pacu",
         "repo": "https://github.com/RhinoSecurityLabs/pacu", "copyright": "Copyright (C) 2018 Rhino Security Labs, Inc.",
         "refUrl": "https://github.com/RhinoSecurityLabs/pacu/blob/%s/pacu/modules/iam__privesc_scan/main.py" % git["pacu"].get("commit"),
         "commit": git["pacu"].get("commit"), "date": git["pacu"].get("date"), "patterns": count("pacu"), "catalog": len(set(e["id"] for e in pacu_all))},
    ]
    orgs, cited = {}, set()
    for p in patterns:
        for it in p["paths"]:
            for r in it["src"]:
                if r.startswith("pf:") and not r.startswith("pf:category/"):
                    cited.add(r[3:])
    for e in pf:
        if e["id"] in cited:
            name = e["origin"]["org"] or "(sin organización indicada)"
            orgs[name] = orgs.get(name, 0) + 1
    meta = {"patterns": len(patterns), "own": len(own_ids), "fromSources": len(patterns) - len(own_ids),
            "sources": sources,
            "firstDocumentedBy": sorted(({"org": k, "paths": v} for k, v in orgs.items()), key=lambda x: (-x["paths"], x["org"]))}
    header = [
        "AUTO-GENERADO por scripts/build-data.py. No editar a mano.",
        "Patrones de escalación de privilegios IAM. Fuentes (commit analizado):",
    ] + ["  - %s (%s, %s) @ %s (%s)" % (s["name"], s["org"], s["license"], s["commit"], s["date"]) for s in sources] + [
        "Cada camino: req = permisos (TODOS requeridos), src = fuentes con ese conjunto exacto, sup = ids de rutas completas que reemplazan el aviso parcial.",
        "sev: crit|high|med = severidad; na = ninguna fuente la define para ese conjunto exacto (no se adivina).",
    ]
    out = OUT_DIR / "privesc-patterns.js"
    lateral_out = build_lateral(lib, ca_dir, pf_all)
    annotate_paths(patterns, pf_all)
    res_out = action_resources(Path(args.policy_sentry), patterns)
    size = write_js(out, "privesc", {"meta": meta, "patterns": patterns, "lateral": lateral_out, "res": res_out}, header)
    print("privesc: %d patrones (%d propios + %d de fuentes) -> %s (%.0f KB)" % (len(patterns), len(own_ids), len(patterns) - len(own_ids), out.relative_to(ROOT), size / 1024))
    for s in sources:
        print("  %-26s %3d patrones lo citan (catálogo leído: %d)" % (s["name"], s["patterns"], s["catalog"]))
    print("  severidad:", dict(__import__("collections").Counter(p["sev"] for p in patterns)))
    write_report(Path(args.report), report, meta, patterns)


def write_report(path, report, meta, patterns):
    L = ["# Reporte de generación de patrones de escalación", "",
         "Generado por `scripts/build-data.py privesc`. Lista todo lo que NO entró como patrón propio y por qué.", ""]
    L += ["## Criterios de inclusión (aplican a las tres fuentes)", "",
          "1. Un patrón se identifica por su conjunto exacto de permisos requeridos (sin distinguir mayúsculas). Cada camino exige TODOS sus permisos.",
          "2. La base son los caminos completos de pathfinding.cloud, que declara permisos requeridos y categoría por camino.",
          "3. cloud-audit y Pacu se asocian a un patrón cuando su conjunto coincide exacto. Si exigen MÁS permisos que un camino ya presente, se pliegan "
          "(variante más exigente: si dispara la variante, ya dispara el camino). Si exigen MENOS que pathfinding.cloud, no se usan (dispararían de más).",
          "4. Una entrada de una sola fuente, sin segunda fuente que coincida ni relación con un camino de pathfinding.cloud, queda EXCLUIDA por falta de "
          "corroboración. Para incluirla, se agrega a `scripts/data/own-patterns.json`; sus fuentes se asocian solas.",
          "5. Exclusiones por criterio técnico: `scripts/data/curation.json`, cada una con su motivo y evidencia.",
          "6. Severidad: solo la que una fuente define para ese conjunto exacto (hoy solo cloud-audit). Sin dato, el patrón queda `sin severidad`. "
          "Los patrones propios usan la de cloud-audit cuando existe; `passrole` y los 5 avisos de media ruta no tienen fuente que los clasifique.",
          "7. Los 4 métodos `AssumeRole:*` de cloud-audit y `sts-001` de pathfinding.cloud necesitan el grafo de confianza de toda la cuenta y no se "
          "pueden evaluar desde una política pegada.", ""]
    L += ["## Resumen", "", "- Patrones en el dataset: %d (%d propios conservados + %d nuevos de fuentes)" % (meta["patterns"], meta["own"], meta["fromSources"])]
    for s in meta["sources"]:
        L.append("- %s: citada por %d patrones; catálogo leído: %d entradas; commit `%s` (%s); %s" % (s["name"], s["patterns"], s["catalog"], s["commit"], s["date"], s["license"]))
    L += ["", "## Excluidas explícitamente (curation.json)", ""] + ["- `%s` (%s): %s" % x for x in report["excluded"]]
    L += ["", "## Plegadas: variantes más exigentes de un camino completo ya presente (no se duplican)", "",
          "Si dispara la variante, ya dispara el camino completo más chico. Entradas: %d" % len(report["folded"]), ""]
    L += ["- `%s` (%s) -> %s" % (r, n, ", ".join(t)) for r, n, t in sorted(report["folded"])]
    L += ["", "## No usadas: conjunto incompleto frente a pathfinding.cloud", "",
          "La fuente exige MENOS permisos que pathfinding.cloud para esa técnica. Usarla dispararía de más; se mantiene el conjunto de pathfinding.cloud.", ""]
    L += ["- `%s` (%s) es parte de: %s" % (r, n, ", ".join(t)) for r, n, t in sorted(report["under"])]
    L += ["", "## Una sola fuente, sin relación con pathfinding.cloud", ""] + ["- `%s` (%s): %s" % x for x in sorted(report["single"])]
    L += ["", "## Diferencias de severidad: patrón propio vs cloud-audit (no se pisa la del usuario)", ""]
    L += ["- `%s` (%s): propia=%s, cloud-audit=%s (`%s`)" % x for x in report["sevdiff"]] or ["- ninguna"]
    L += ["", "## Patrones propios sin fuente con ese conjunto exacto", ""]
    L += ["- `%s` %s: %s" % (i, r, why) for i, r, why in report["absorbed"]] or ["- ninguno"]
    L += ["", "## Patrones sin severidad (`na`)", "", "Ninguna fuente define severidad para ese conjunto exacto de permisos.", ""]
    L += ["- `%s`: %s" % (p["id"], p["title"]) for p in patterns if p["sev"] == "na"]
    d = report["disp"]
    L += ["", "## Disposición de cada entrada fuente", "",
          "Toda entrada leída aparece exactamente una vez. pathfinding.cloud: %d, cloud-audit: %d (+%d laterales), Pacu: %d métodos." % (
              len(d["pf"]), len(d["ca"]), len(d["lateral"]), len(d["pacu"])), ""]
    for key, title in (("pf", "pathfinding.cloud"), ("ca", "cloud-audit"), ("pacu", "Pacu")):
        L += ["### " + title, ""] + ["- `%s`: %s" % (ref, d["map"][ref]) for ref, _n in sorted(d[key])] + [""]
    L += ["### cloud-audit: categoría 9 (laterales, grafo de trust de la cuenta)", "",
          "No evaluables desde una política pegada: requieren las trust policies de todos los roles de la cuenta. El modo cuenta los usa.", ""]
    L += ["- `ca:%s`: usado solo en el modo cuenta (análisis de grafo de cuenta)" % n for n in d["lateral"]]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("reporte ->", path)


def read_generated(name, key):
    """Lee de vuelta el JSON embebido en public/js/data/<name>.js (lo escribe write_js)."""
    text = (OUT_DIR / name).read_text(encoding="utf-8")
    start = text.index("d.%s=" % key) + len("d.%s=" % key)
    end = text.rindex(";})();")
    return json.loads(text[start:end])


def build_notices(args):
    """public/third-party-notices.html: licencias de terceros copiadas textualmente de cada checkout.

    Es HTML (no .txt) para que los navegadores usen UTF-8 sin depender del Content-Type del hosting.
    """
    import html
    dirs = {"ps": Path(args.policy_sentry), "pf": Path(args.pathfinding), "ca": Path(args.cloud_audit), "pacu": Path(args.pacu)}
    al = read_generated("access-levels.js", "accessLevels")["meta"]
    pe = read_generated("privesc-patterns.js", "privesc")["meta"]
    src = {x["key"]: x for x in pe["sources"]}
    e = html.escape
    lic = lambda k, f="LICENSE": (dirs[k] / f).read_text(encoding="utf-8").strip("\n")

    def section(title, rows, licname, texts):
        out = ["<section><h2>%s</h2><dl>" % e(title)]
        for k, v in rows + [("Licencia", licname)]:
            out.append("<dt>%s</dt><dd>%s</dd>" % (e(k), v))
        out.append("</dl>")
        for label, text in texts:
            out.append("<h3>%s</h3><pre>%s</pre>" % (e(label), e(text)))
        out.append("</section>")
        return "\n".join(out)

    link = lambda u, t=None: '<a href="%s" rel="noopener noreferrer">%s</a>' % (e(u), e(t or u))
    sections = [
        section("1. Policy Sentry", [
            ("Proyecto", link("https://github.com/salesforce/policy_sentry")),
            ("Archivo", "<code>policy_sentry/shared/data/iam-definition.json</code>"),
            ("Commit", "<code>%s</code> (%s)" % (e(al["commit"]), e(al["commitDate"]))),
            ("Uso", e("Nivel de acceso (List, Read, Write, Permissions management, Tagging) de %d acciones IAM de %d servicios, "
                      "en public/js/data/access-levels.js (solo nombre en minúscula y nivel; sin descripciones). Además, el tipo de recurso y el formato de ARN "
                      "de cada acción usada por los patrones, en public/js/data/privesc-patterns.js, para el modo cuenta. Y el nombre y el tipo "
                      "de dato de cada clave de condición de servicio, en public/js/data/condition-keys.js (sin descripciones)." % (al["actions"], al["services"]))),
            ("Origen", e("Policy Sentry compila esa base desde la documentación de AWS «Actions, resources, and condition keys for AWS services» ") +
                       link("https://docs.aws.amazon.com/service-authorization/latest/reference/") +
                       e(" y aplica sus correcciones de access-level-overrides.yml, ya incluidas en el archivo usado.")),
        ], "MIT", [("Texto de la licencia", lic("ps"))]),
        section("2. pathfinding.cloud", [
            ("Proyecto", link("https://github.com/DataDog/pathfinding.cloud") + " · sitio: " + link("https://pathfinding.cloud")),
            ("Archivos", "<code>data/paths/aws/**/*.yaml</code>"),
            ("Commit", "<code>%s</code> (%s)" % (e(src["pf"]["commit"]), e(src["pf"]["date"]))),
            ("Uso", e("Conjuntos de permisos requeridos, categoría e ID de cada camino de escalación AWS (%d leídos), en public/js/data/privesc-patterns.js. "
                      "Los textos en español son de IAM Lens; cada hallazgo enlaza a la página del camino. De los prerrequisitos de cada camino se toman "
                      "los servicios en los que debe confiar el rol (por ejemplo lambda.amazonaws.com), para el modo cuenta." % src["pf"]["catalog"])),
            ("Cambios", e("Datos transformados y re-empaquetados (YAML a JavaScript); caminos plegados o excluidos según scripts/reports/privesc-report.md.")),
        ], "Apache License 2.0", [("NOTICE del proyecto", lic("pf", "NOTICE")), ("Texto de la licencia", lic("pf"))]),
        section("3. cloud-audit", [
            ("Proyecto", link("https://github.com/gebalamariusz/cloud-audit")),
            ("Archivo", "<code>src/cloud_audit/providers/aws/iam_analyzer.py</code> (ESCALATION_METHODS)"),
            ("Commit", "<code>%s</code> (%s)" % (e(src["ca"]["commit"]), e(src["ca"]["date"]))),
            ("Uso", e("Conjuntos de permisos por método y severidad (%d métodos action-based leídos), en el analizador y el modo cuenta. "
                      "Los 4 métodos AssumeRole:* de src/cloud_audit/providers/aws/iam_trust_graph.py (LATERAL_METHODS: nombre y severidad) "
                      "se usan solo en el modo cuenta; la lógica de detección es una reimplementación propia, con diferencias documentadas en el README." % src["ca"]["catalog"])),
        ], "MIT", [("Texto de la licencia", lic("ca"))]),
        section("4. Pacu (módulo iam__privesc_scan)", [
            ("Proyecto", link("https://github.com/RhinoSecurityLabs/pacu")),
            ("Archivo", "<code>pacu/modules/iam__privesc_scan/main.py</code> (user_escalation_methods / role_escalation_methods)"),
            ("Commit", "<code>%s</code> (%s)" % (e(src["pacu"]["commit"]), e(src["pacu"]["date"]))),
            ("Uso", e("Permisos requeridos por método (%d métodos leídos); se ignoran los permisos solo de enumeración." % src["pacu"]["catalog"])),
        ], "BSD 3-Clause", [("Texto de la licencia", lic("pacu"))]),
    ]
    orgs = "".join("<li><b>%d</b> %s</li>" % (o["paths"], e(o["org"])) for o in pe["firstDocumentedBy"])
    total = sum(o["paths"] for o in pe["firstDocumentedBy"])
    page = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'">
<title>Licencias y avisos de terceros | IAM Lens</title>
<meta name="color-scheme" content="dark light">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="styles.css">
<script src="js/theme-init.js"></script>
</head>
<body>
<div class="wrap legal">
<main>
<p><a href="index.html">&larr; Volver a IAM Lens</a></p>
<h1>Licencias y avisos de terceros</h1>
<p class="sub">%s</p>
%s
<section><h2>5. Investigación original citada</h2>
<p class="sub">%s</p>
<ul class="orgs">%s</ul></section>
</main>
</div>
</body>
</html>
""" % (
        e("Este sitio incluye datos derivados de los proyectos de código abierto listados abajo. De cada uno se extrajeron hechos (nombres de acciones IAM, "
          "niveles de acceso, conjuntos de permisos por técnica, identificadores y atribuciones) y se re-empaquetaron como JavaScript estático. "
          "No se copia código de esos proyectos. Las licencias originales se reproducen textualmente."),
        "\n".join(sections),
        e("pathfinding.cloud se basa en la investigación fundacional de Spencer Gietzen (Rhino Security Labs) y en contribuciones posteriores de muchos "
          "investigadores. Organización que documentó primero cada uno de los %d caminos de pathfinding.cloud citados por IAM Lens, según el campo "
          "discoveryAttribution de la fuente:" % total),
        orgs)
    out = ROOT / "public" / "third-party-notices.html"
    out.write_text(page, encoding="utf-8")
    old = ROOT / "public" / "THIRD-PARTY-NOTICES.txt"
    if old.exists():
        old.unlink()
    print("avisos ->", out.relative_to(ROOT), "(%.1f KB)" % (out.stat().st_size / 1024))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_al = sub.add_parser("access-levels", help="genera public/js/data/access-levels.js")
    p_al.add_argument("--policy-sentry", required=True, help="checkout de salesforce/policy_sentry")
    p_ck = sub.add_parser("condition-keys", help="genera public/js/data/condition-keys.js")
    p_ck.add_argument("--policy-sentry", required=True, help="checkout de salesforce/policy_sentry")
    p_pe = sub.add_parser("privesc", help="genera public/js/data/privesc-patterns.js y el reporte de auditoría")
    p_pe.add_argument("--pathfinding", required=True, help="checkout de DataDog/pathfinding.cloud")
    p_pe.add_argument("--cloud-audit", required=True, help="checkout de gebalamariusz/cloud-audit")
    p_pe.add_argument("--pacu", required=True, help="checkout de RhinoSecurityLabs/pacu (basta con pacu/modules/iam__privesc_scan)")
    p_pe.add_argument("--policy-sentry", required=True, help="checkout de salesforce/policy_sentry (tipo de recurso de cada acción)")
    p_pe.add_argument("--report", default=str(ROOT / "scripts/reports/privesc-report.md"))
    p_no = sub.add_parser("notices", help="genera public/THIRD-PARTY-NOTICES.txt (requiere haber generado los datos antes)")
    for flag, helptext in (("--policy-sentry", "salesforce/policy_sentry"), ("--pathfinding", "DataDog/pathfinding.cloud"),
                           ("--cloud-audit", "gebalamariusz/cloud-audit"), ("--pacu", "RhinoSecurityLabs/pacu")):
        p_no.add_argument(flag, required=True, help="checkout de " + helptext)
    args = parser.parse_args()
    if args.cmd == "access-levels":
        build_access_levels(args.policy_sentry)
    elif args.cmd == "condition-keys":
        build_condition_keys(args.policy_sentry)
    elif args.cmd == "privesc":
        build_privesc(args)
    elif args.cmd == "notices":
        build_notices(args)


if __name__ == "__main__":
    main()
