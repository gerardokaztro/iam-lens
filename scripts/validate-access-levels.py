#!/usr/bin/env python3
"""Compara la tabla de niveles de acceso de IAM Lens con la referencia oficial de AWS.

Solo para desarrollo: no modifica nada del sitio ni de los datos. Sirve para saber cuándo
conviene regenerar `public/js/data/access-levels.js` y qué acciones clasifica AWS distinto.

Fuentes:
  - Tabla de IAM Lens: public/js/data/access-levels.js (generada desde Policy Sentry).
  - Referencia oficial de AWS: https://servicereference.us-east-1.amazonaws.com/ (pública, sin credenciales).
    Cada acción trae indicadores (IsPermissionManagement, IsTaggingOnly, IsWrite, IsList); de ellos se
    deriva un nivel comparable. Documentación:
    https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html
  - Overrides de Policy Sentry (access-level-overrides.yml) en el mismo commit que la tabla: marcan las
    diferencias que son correcciones deliberadas de Policy Sentry. Requiere PyYAML; sin PyYAML esas
    diferencias quedan sin clasificar.

Uso:
  python3 scripts/validate-access-levels.py
  python3 scripts/validate-access-levels.py --report /tmp/access-levels-validation.md --cache ~/.cache/iam-lens-sr

Sale con código 1 si alguna descarga falla (el resultado sería parcial). Compatible con Python 3.9+.
"""
import argparse
import collections
import datetime
import json
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "public" / "js" / "data"
SR_LIST_URL = "https://servicereference.us-east-1.amazonaws.com/"
OVERRIDES_URL = "https://raw.githubusercontent.com/salesforce/policy_sentry/%s/policy_sentry/shared/data/access-level-overrides.yml"
LEVEL_NAMES = ["Permissions management", "Tagging", "Write", "List", "Read"]
TIMEOUT = 40


def read_generated(name, key):
    """JSON embebido en public/js/data/<name> (formato que escribe scripts/build-data.py)."""
    text = (DATA_DIR / name).read_text(encoding="utf-8")
    marker = "d.%s=" % key
    return json.loads(text[text.index(marker) + len(marker):text.rindex(";})();")])


def http_get(url, retries=3):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "iam-lens-validate"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001 - se reporta al final
            last = e
            time.sleep(1 + attempt)
    raise RuntimeError("%s: %s" % (url, last))


def derive_level(props):
    """Nivel comparable a partir de los indicadores de AWS (no son excluyentes: gana el de mayor impacto).

    Todos en false = Read, como documenta AWS para s3:GetBucketPolicy.
    """
    if props.get("IsPermissionManagement"):
        return "Permissions management"
    if props.get("IsTaggingOnly"):
        return "Tagging"
    if props.get("IsWrite"):
        return "Write"
    if props.get("IsList"):
        return "List"
    return "Read"


def fetch_reference(cache_dir):
    """Descarga la referencia de AWS. Devuelve (acciones, servicios, sin_indicadores, errores, fecha_max)."""
    services = json.loads(http_get(SR_LIST_URL))
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)

    def one(item):
        # El nombre en caché incluye la fecha de modificación de AWS: si el servicio cambia, se vuelve a bajar.
        path = cache_dir / ("%s.%s.json" % (item["service"], item.get("modified", 0))) if cache_dir else None
        try:
            if path and path.is_file():
                raw = path.read_bytes()
            else:
                raw = http_get(item["url"])
                json.loads(raw)
                if path:
                    path.write_bytes(raw)
            return item["service"], json.loads(raw), None
        except Exception as e:  # noqa: BLE001
            return item["service"], None, str(e)[:200]

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(one, services))

    actions, unannotated, errors = {}, [], []
    for svc, doc, err in results:
        if err:
            errors.append((svc, err))
            continue
        prefix = doc["Name"].lower()
        for a in doc.get("Actions", []):
            props = (a.get("Annotations") or {}).get("Properties")
            key = (prefix, a["Name"].lower())
            if props is None:
                unannotated.append(key)
            else:
                actions[key] = derive_level(props)
    newest = max((s.get("modified", 0) for s in services), default=0)
    return actions, {s["service"] for s in services}, unannotated, errors, newest


def load_overrides(commit):
    """{(servicio, accion): nivel} de access-level-overrides.yml en el commit de la tabla, o None."""
    try:
        import yaml
    except ImportError:
        return None, "PyYAML no está instalado: las diferencias no se separan en overrides y pendientes."
    try:
        cfg = yaml.safe_load(http_get(OVERRIDES_URL % commit))
    except Exception as e:  # noqa: BLE001
        return None, "No se pudo descargar access-level-overrides.yml: %s" % e
    out = {}
    for svc, levels in (cfg or {}).items():
        for level, names in (levels or {}).items():
            for n in names or []:
                out[(svc.lower(), n.lower())] = level
    return out, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", help="escribe el detalle en Markdown en esta ruta")
    ap.add_argument("--cache", help="carpeta para reutilizar descargas de la referencia de AWS")
    args = ap.parse_args()

    table = read_generated("access-levels.js", "accessLevels")
    meta = table["meta"]
    code_names = meta["levels"]
    ours = {}
    for svc, by_code in table["services"].items():
        for code, names in by_code.items():
            for n in names.split(" "):
                ours[(svc, n)] = code_names[code]
    our_services = set(table["services"])

    # Permisos que usan las rutas de escalación del Analizador: una diferencia ahí importa más.
    privesc = read_generated("privesc-patterns.js", "privesc")
    privesc_perms = set()
    for p in privesc["patterns"]:
        for path in p["paths"]:
            for perm in path["req"]:
                if ":" in perm and "*" not in perm and "?" not in perm:
                    privesc_perms.add(tuple(perm.split(":", 1)))

    print("Descargando la referencia oficial de AWS…", file=sys.stderr)
    aws, aws_services, unannotated, errors, newest = fetch_reference(Path(args.cache).expanduser() if args.cache else None)
    overrides, ov_note = load_overrides(meta["commit"])

    both = set(ours) & set(aws)
    only_aws = set(aws) - set(ours)
    only_ours = set(ours) - set(aws)
    differ = sorted(k for k in both if ours[k] != aws[k])
    agree = len(both) - len(differ)
    new_services = sorted(aws_services - our_services)
    missing_in_new_svc = [k for k in only_aws if k[0] not in our_services]
    deliberate = [k for k in differ if overrides is not None and overrides.get(k) == ours[k]]
    pending = [k for k in differ if k not in deliberate]
    coverage = 100.0 * len(set(ours) & set(aws)) / len(aws) if aws else 0.0
    ref_date = datetime.datetime.fromtimestamp(newest, datetime.timezone.utc).strftime("%Y-%m-%d") if newest else "?"
    privesc_diff = [k for k in differ if k in privesc_perms]
    privesc_gone = sorted(k for k in privesc_perms if k in ours and k not in aws)

    def pct(n, d):
        return "%.2f %%" % (100.0 * n / d) if d else "n/a"

    summary = [
        "Tabla de IAM Lens: Policy Sentry @ %s (%s), %d acciones de %d servicios." % (meta["commit"][:7], meta["commitDate"], len(ours), len(our_services)),
        "Referencia de AWS: %d acciones de %d servicios, actualizada hasta %s." % (len(aws), len(aws_services), ref_date),
        "",
        "Cobertura: la tabla tiene %d de las %d acciones que publica AWS (%s)." % (len(set(ours) & set(aws)), len(aws), "%.1f %%" % coverage),
        "  Faltan %d: %d de %d servicios nuevos y %d nuevas en servicios que ya están." % (len(only_aws), len(missing_in_new_svc), len(new_services), len(only_aws) - len(missing_in_new_svc)),
        "  En la tabla pero ya no en AWS: %d." % len(only_ours),
        "Nivel de acceso, en las %d acciones en común: coinciden %d (%s), difieren %d (%s)." % (len(both), agree, pct(agree, len(both)), len(differ), pct(len(differ), len(both))),
    ]
    if overrides is not None:
        summary.append("  De las %d diferencias: %d son overrides deliberados de Policy Sentry y %d conviene revisarlas." % (len(differ), len(deliberate), len(pending)))
    else:
        summary.append("  " + ov_note)
    summary.append("Rutas de escalación del Analizador: %d permisos; %d con nivel distinto en AWS, %d que AWS ya no publica." % (len(privesc_perms), len(privesc_diff), len(privesc_gone)))
    if unannotated:
        summary.append("Acciones de AWS sin indicadores (no comparadas): %d." % len(unannotated))
    if errors:
        summary.append("RESULTADO PARCIAL: fallaron %d descargas de servicios: %s" % (len(errors), ", ".join(s for s, _ in errors[:10])))
    print("\n".join(summary))

    if args.report:
        L = ["# Validación de niveles de acceso contra la referencia de AWS", "",
             "Generado por `scripts/validate-access-levels.py` el %s. No modifica datos del sitio." % datetime.date.today().isoformat(), "",
             "## Resumen", ""] + ["- " + s.strip() if s else "" for s in summary if s] + [""]
        L += ["## Cómo se compara", "",
              "AWS no publica un nivel único: publica indicadores por acción que pueden coincidir. El nivel comparable se deriva en este orden: "
              "IsPermissionManagement → Permissions management; IsTaggingOnly → Tagging; IsWrite → Write; IsList → List; ninguno → Read.", ""]
        L += ["## Diferencias en permisos de rutas de escalación", ""]
        L += ["- `%s:%s`: tabla=%s, AWS=%s%s" % (k[0], k[1], ours[k], aws[k], " (override de Policy Sentry)" if k in deliberate else "") for k in privesc_diff] or ["- ninguna"]
        L += ["", "## Permisos de rutas de escalación que AWS ya no publica", ""]
        L += ["- `%s:%s`" % k for k in privesc_gone] or ["- ninguno"]
        L += ["", "## Diferencias para revisar (no son overrides de Policy Sentry)", ""]
        L += ["- `%s:%s`: tabla=%s, AWS=%s" % (k[0], k[1], ours[k], aws[k]) for k in pending] or ["- ninguna"]
        matrix = collections.Counter((ours[k], aws[k]) for k in differ)
        L += ["", "## Matriz de diferencias (tabla → AWS)", "", "| Tabla | AWS | Acciones | De ellas, override |", "|---|---|---|---|"]
        L += ["| %s | %s | %d | %d |" % (a, b, n, sum(1 for k in deliberate if ours[k] == a and aws[k] == b)) for (a, b), n in matrix.most_common()]
        L += ["", "## Servicios nuevos en AWS que la tabla no tiene", ""]
        L += ["- `%s`" % s for s in new_services] or ["- ninguno"]
        by_svc = collections.Counter(k[0] for k in only_aws if k[0] in our_services)
        L += ["", "## Servicios existentes con más acciones nuevas", ""]
        L += ["- `%s`: %d" % kv for kv in by_svc.most_common(25)] or ["- ninguno"]
        L += ["", "## Acciones en la tabla que AWS ya no publica, por servicio", ""]
        L += ["- `%s`: %d" % kv for kv in collections.Counter(k[0] for k in only_ours).most_common()] or ["- ninguna"]
        if errors:
            L += ["", "## Descargas fallidas", ""] + ["- `%s`: %s" % e for e in errors]
        Path(args.report).expanduser().write_text("\n".join(L) + "\n", encoding="utf-8")
        print("\nDetalle -> %s" % args.report)

    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
