#!/usr/bin/env python3
"""Compara scripts/data/global-condition-keys.json con la página viva de AWS de claves de condición globales.

Revisa, para cada clave aws:* de la página: que esté en el JSON, que el tipo de dato (Data type) y el tipo de valor
(Value type: un valor o varios) coincidan, y que el id de la sección (anchor) exista. Informa también las claves del
JSON que ya no están en la página.

Uso: python3 scripts/validate-condition-keys.py            (descarga la página de AWS; solo lectura)
     python3 scripts/validate-condition-keys.py --html F   (usa una copia local de la página)
Sale con 1 si hay diferencias. No modifica nada: las correcciones se hacen a mano en el JSON. Python 3.9+, sin
dependencias.
"""
import html
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "scripts" / "data" / "global-condition-keys.json"
URL = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html"
HEADING = re.compile(r'<h[2-4][^>]*id="([^"]+)"[^>]*>(.*?)</h[2-4]>', re.S)


def text(fragment):
    t = html.unescape(re.sub(r"<[^>]+>", " | ", fragment))
    return re.sub(r"(\|\s*)+", "| ", re.sub(r"\s+", " ", t))


def parse(page):
    heads = [(m.start(), m.group(1), html.unescape(re.sub("<[^>]+>", "", m.group(2))).strip()) for m in HEADING.finditer(page)]
    starts = [h[0] for h in heads]
    out = {}
    for pos, anchor, name in heads:
        if not name.startswith("aws:"):
            continue
        end = min([p for p in starts if p > pos] or [len(page)])
        seg = text(page[pos:end])
        dt = re.search(r"Data type \| – \|? ?([^|]+)\|", seg)
        vt = re.search(r"Value type \| – ?\|? ?([^|]+)\|", seg)
        dtype = dt.group(1).strip().rstrip(",").strip() if dt else None
        if dtype and "Numeric" in seg[dt.start():dt.start() + 80] and dtype == "Date":
            dtype = "Date, Numeric"  # aws:EpochTime: "Date , Numeric" queda partido en dos celdas
        out[name] = {"anchor": anchor, "type": dtype, "multi": (vt.group(1).strip().lower().startswith("multi") if vt else None)}
    return out


def main():
    args = sys.argv[1:]
    if "--html" in args:
        page = Path(args[args.index("--html") + 1]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(URL, timeout=30) as r:  # noqa: S310 (URL fija de AWS)
            page = r.read().decode("utf-8")
    live = parse(page)
    if len(live) < 40:
        sys.exit("La página tiene %d claves aws:*: el formato cambió, revisa el parser." % len(live))
    data = {e["key"]: e for e in json.loads(DATA.read_text(encoding="utf-8"))["keys"]}
    diffs = []
    for key, l in sorted(live.items()):
        d = data.get(key)
        if not d:
            diffs.append("FALTA en el JSON: %s (tipo %s, %s)" % (key, l["type"], "varios valores" if l["multi"] else "un valor"))
            continue
        if l["type"] and d["type"] != l["type"]:
            diffs.append("TIPO distinto en %s: JSON %r, AWS %r" % (key, d["type"], l["type"]))
        if l["multi"] is not None and d["multi"] != l["multi"]:
            diffs.append("VALORES distinto en %s: JSON %s, AWS %s" % (key, d["multi"], l["multi"]))
        if d["anchor"] != l["anchor"]:
            diffs.append("ANCHOR distinto en %s: JSON %s, AWS %s" % (key, d["anchor"], l["anchor"]))
    for key in sorted(set(data) - set(live)):
        diffs.append("YA NO ESTÁ en la página de AWS: %s" % key)
    print("Claves en la página de AWS: %d · en el JSON: %d" % (len(live), len(data)))
    if diffs:
        print("\n".join(diffs))
        sys.exit(1)
    print("Sin diferencias.")


if __name__ == "__main__":
    main()
