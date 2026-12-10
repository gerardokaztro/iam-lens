#!/usr/bin/env python3
"""Versiona los scripts y estilos propios en los HTML publicados: `js/app.js` -> `js/app.js?v=<hash>`.

Por qué: el CDN de Amplify guarda cada archivo hasta un año (s-maxage=31536000) y los nombres no cambian entre
versiones. Sin versión, un navegador o un nodo del CDN puede mezclar un archivo viejo con uno nuevo (por ejemplo,
datos de una versión con el motor de otra). El hash sale del contenido, así que solo cambia cuando el archivo cambia.

Uso: python3 scripts/stamp-assets.py            (reescribe public/*.html)
     python3 scripts/stamp-assets.py --check    (no escribe; sale con 1 si algún HTML está desactualizado)
Correrlo después de cualquier cambio en public/js, public/styles.css o los datos generados. Python 3.9+.
"""
import hashlib
import re
import sys
from pathlib import Path

PUBLIC = Path(__file__).resolve().parent.parent / "public"
HTML = ["index.html", "third-party-notices.html", "ci.html"]
# Solo referencias locales a .js y .css (src= y href=), con o sin ?v= previo.
REF = re.compile(r'(?P<attr>(?:src|href)=")(?P<path>(?!https?:|//|data:|#)[^"?#]+\.(?:js|css))(?:\?v=[0-9a-f]*)?(?P<end>")')


def digest(rel):
    return hashlib.sha256((PUBLIC / rel).read_bytes()).hexdigest()[:10]


def stamp(text):
    def repl(m):
        path = m.group("path")
        if not (PUBLIC / path).is_file():
            sys.exit("Referencia a un archivo que no existe: %s" % path)
        return "%s%s?v=%s%s" % (m.group("attr"), path, digest(path), m.group("end"))
    return REF.sub(repl, text)


def main():
    check = "--check" in sys.argv[1:]
    stale = []
    for name in HTML:
        p = PUBLIC / name
        old = p.read_text(encoding="utf-8")
        new = stamp(old)
        if new != old:
            stale.append(name)
            if not check:
                p.write_text(new, encoding="utf-8")
    if check:
        if stale:
            sys.exit("Versiones desactualizadas en: %s. Corre: python3 scripts/stamp-assets.py" % ", ".join(stale))
        print("Versiones de archivos al día.")
    else:
        print("Actualizados: %s" % (", ".join(stale) or "ninguno (ya estaban al día)"))


if __name__ == "__main__":
    main()
