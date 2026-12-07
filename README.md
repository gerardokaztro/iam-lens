# IAM Lens

Cuatro herramientas para revisar políticas IAM de AWS antes de aplicarlas. Todo corre en tu navegador: no hay backend, no se envía ni se guarda ninguna política.

Proyecto abierto para la **Comunidad de AWS LATAM**. Licencia MIT.

**Úsalo directamente: https://iam-lens.amplify.app/**

## Qué hace

Pega una política (o dos) en JSON y obtén el resultado al instante:

| Herramienta | Qué te dice |
|---|---|
| **Analizador de riesgos** | Detecta `Action: "*"`, servicios completos sobre `Resource: "*"` y rutas documentadas de escalación de privilegios (por ejemplo `iam:PassRole` + `ec2:RunInstances`). Cada hallazgo enlaza a la fuente que lo documenta. |
| **Diff de políticas** | Compara una política A (actual) con una B (propuesta) y lista los permisos (acción × recurso) que se ganan o se pierden. Útil en PRs de IaC. |
| **Explicador de condiciones** | Traduce los bloques `Condition` a lenguaje simple: "esto permite X solo si Y". |
| **Blast radius** | Muestra qué servicios toca la política y con qué nivel de acceso: List, Read, Write, Permissions management o Tagging. |

### Privacidad

La página tiene una Content Security Policy con `connect-src 'none'`, así que el navegador bloquea `fetch`, XHR y WebSocket. Los datos de referencia van embebidos como scripts estáticos. Puedes comprobarlo sin confiar en nadie: abre las DevTools, ve a la pestaña Network y usa las herramientas.

### Limitaciones

El analizador es una ayuda de revisión, no un evaluador de IAM. Antes de apoyarte en un resultado, ten en cuenta que:

- Evalúa la política pegada **de forma aislada**. Una identidad puede completar una ruta de escalación con permisos que vienen de otras políticas.
- **Ignora `Deny`**, `NotAction`, `Resource` y `Condition` al buscar rutas de escalación. Un `Allow` de `iam:CreatePolicyVersion` se marca aunque tenga una condición o un `Deny` aparte.
- Una acción que no está en la tabla de Policy Sentry se muestra como "Sin clasificar" en Blast radius. No se le adivina un nivel.
- Los niveles de acceso vienen de Policy Sentry porque da un nivel único por acción, se basa en la documentación de AWS y es reproducible (la tabla está fijada a un commit). En 27 acciones su nivel no coincide con el de la referencia oficial de AWS; en 13 de ellas AWS las considera de mayor impacto (por ejemplo, `organizations:AttachPolicy` figura como Write y AWS la trata como administración de permisos). `scripts/validate-access-levels.py` las lista una por una.
- La severidad solo se asigna cuando una fuente la define para ese conjunto exacto de permisos. Si no, el hallazgo queda como "Sin severidad".
- Los datos son una foto de un momento dado (las fechas y commits de cada fuente están en la [página de licencias](public/third-party-notices.html)). AWS agrega acciones nuevas todo el tiempo.

## Cómo correrlo localmente

Para auditar el código, probar un cambio o contribuir sin depender de ningún hosting. El sitio es estático: no hay nada que compilar ni instalar para usarlo.

### Requisitos

- Para ver el sitio: cualquier navegador moderno y, opcionalmente, Python 3 para servirlo.
- Para regenerar los datos: Python 3.9 o superior, `git` y PyYAML.

### Clonar y levantar

```bash
git clone https://github.com/gerardokaztro/iam-lens.git
cd iam-lens
python3 -m http.server --directory public 8000
```

Abre http://localhost:8000. También funciona abriendo `public/index.html` directo en el navegador, porque los datos se cargan como `<script>` y no con `fetch`.

### Auditar el código

Todo lo que se publica está en `public/`. Son unas 600 líneas de JavaScript propio, sin dependencias ni paso de build. Este comando no debería imprimir nada, porque el sitio no usa ninguna API de red ni de almacenamiento:

```bash
grep -rnE "fetch\(|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|document\.cookie" public/js
```

La política de seguridad del navegador está en la etiqueta `<meta http-equiv="Content-Security-Policy">` de `public/index.html`.

### Tests

Sin dependencias; hace falta Node.js 22 o superior.

```bash
for t in tests/test-*.js; do node "$t" || break; done   # lógica y renderizado
node tests/e2e.js                                        # navegador real (Chrome o Chromium)
```

El E2E levanta su propio servidor y comprueba, entre otras cosas, que no haya ninguna solicitud fuera del propio origen. Más detalles en [CONTRIBUTING.md](CONTRIBUTING.md#tests).

### Estructura

```
public/                       # lo único que se publica
  index.html  styles.css
  third-party-notices.html    # licencias de las fuentes de datos (generado)
  js/{shared,analyzer,diff,conditions,blast-radius,app,ui}.js
  js/data/access-levels.js    # nivel de acceso por acción IAM (generado)
  js/data/privesc-patterns.js # patrones de escalación (generado)
tests/                        # pruebas de lógica, renderizado y navegador (no se publica)
scripts/                      # generador de los datos (no se publica)
  build-data.py  privesc_lib.py
  validate-access-levels.py   # compara la tabla de niveles de acceso con la referencia de AWS
  data/own-patterns.json      # patrones propios de IAM Lens (se editan a mano)
  data/curation.json          # exclusiones con motivo
  reports/privesc-report.md   # qué entró, se plegó o se excluyó de cada fuente, y por qué
amplify.jsonc                 # configuración de Amplify Gen 3 (solo hosting)
```

Los archivos de `public/js/data/` y `public/third-party-notices.html` son **generados**: no se editan a mano.

### Proponer o cambiar un patrón de escalación

Los patrones propios están en `scripts/data/own-patterns.json`. Consulta [CONTRIBUTING.md](CONTRIBUTING.md) para ver el formato y las reglas. En resumen:

1. Agrega el patrón a `scripts/data/own-patterns.json`.
2. Regenera los datos (sección siguiente).
3. Revisa `scripts/reports/privesc-report.md` y prueba el patrón en el navegador.

### Regenerar los datos

Los datos salen de cuatro proyectos abiertos. Los commits analizados están fijados en la cabecera de cada archivo de `public/js/data/`. Con esos mismos commits, el resultado es idéntico byte a byte al que está publicado.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install pyyaml

S=/ruta/a/los/checkouts
mkdir -p "$S"

# Cada fuente en el commit con el que se generaron los datos actuales:
fetch_at() { git init -q "$1" && git -C "$1" fetch -q --depth 1 "$2" "$3" && git -C "$1" checkout -q FETCH_HEAD; }
fetch_at "$S/policy_sentry" https://github.com/salesforce/policy_sentry.git     2575f2b873e1c1f0fb604a448dee392f39ad74ad
fetch_at "$S/pathfinding"   https://github.com/DataDog/pathfinding.cloud.git    b3f449e50cb7f06a881a4703237d4ce7be627683
fetch_at "$S/cloud-audit"   https://github.com/gebalamariusz/cloud-audit.git    0207aa0a82bf217e3fe68fc5ebb69625d304032c
fetch_at "$S/pacu"          https://github.com/RhinoSecurityLabs/pacu.git       7dd34aa0856b2a964763a70be9dc9d78abc08a81

python3 scripts/build-data.py access-levels --policy-sentry "$S/policy_sentry"
python3 scripts/build-data.py privesc --pathfinding "$S/pathfinding" --cloud-audit "$S/cloud-audit" --pacu "$S/pacu"
python3 scripts/build-data.py notices --policy-sentry "$S/policy_sentry" --pathfinding "$S/pathfinding" --cloud-audit "$S/cloud-audit" --pacu "$S/pacu"
```

Para actualizar a datos más nuevos, usa un checkout de la rama principal de cada fuente en lugar de los commits fijados, y revisa el diff y `scripts/reports/privesc-report.md`: ahí está cada entrada de cada fuente y qué se hizo con ella.

### Validar los niveles de acceso contra AWS

`scripts/validate-access-levels.py` compara la tabla que usa Blast radius con la [referencia oficial de AWS](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html), que es pública y no requiere credenciales. No modifica nada: solo reporta.

```bash
python3 scripts/validate-access-levels.py                                # resumen en la terminal
python3 scripts/validate-access-levels.py --report /tmp/validacion.md   # detalle en Markdown
```

Reporta tres cosas:

- **Cobertura:** cuántas acciones que publica AWS no están en la tabla. Esas acciones aparecen como "Sin clasificar" en Blast radius. Cuando el número crece, conviene regenerar los datos.
- **Coincidencia de nivel** en las acciones en común. Con PyYAML instalado, separa las diferencias que son correcciones deliberadas de Policy Sentry de las que conviene revisar.
- **Permisos de las rutas de escalación** del Analizador que AWS clasifica distinto o ya no publica.

AWS no publica un nivel único por acción, sino indicadores que pueden coincidir. El script toma el de mayor impacto: Permissions management, luego Tagging, Write, List y, si no hay ninguno, Read. Con `--cache <carpeta>` reutiliza las descargas entre ejecuciones. Sale con código 1 si alguna descarga falla, porque el resultado sería parcial.

## De dónde salen los datos

- **Blast radius**: nivel de acceso de cada acción, de [Policy Sentry](https://github.com/salesforce/policy_sentry) (Salesforce, MIT), que a su vez compila la documentación de AWS [Actions, resources, and condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/).
- **Analizador**: patrones de [pathfinding.cloud](https://pathfinding.cloud) (Datadog, Apache-2.0), [cloud-audit](https://github.com/gebalamariusz/cloud-audit) (Mariusz Gebala, MIT) y [Pacu](https://github.com/RhinoSecurityLabs/pacu) (Rhino Security Labs, BSD-3-Clause), más los patrones propios de IAM Lens. Cada patrón lleva sus fuentes.

Las licencias completas de esos proyectos están en [`public/third-party-notices.html`](public/third-party-notices.html).

## Publicar tu propia copia (opcional)

El sitio se publica con [AWS Amplify Gen 3](https://docs.aws.amazon.com/amplify/). No hay `backend`, ni integraciones, ni Lambda. Con credenciales de AWS válidas:

```bash
aws amplifygen3 app list                   # verifica credenciales
aws amplifygen3 create --name <tu-nombre>  # el nombre forma parte de la URL
aws amplifygen3 deploy                     # preview
aws amplifygen3 deploy -e production
```

`amplify.jsonc` ya indica que no hay build y que solo se publica `public/`. Cualquier hosting de archivos estáticos sirve igual. Si usas otro, conserva los encabezados de seguridad, en especial la CSP.

## Contribuir

Los aportes son bienvenidos: patrones de escalación nuevos, correcciones y mejoras. Lee [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

El código y los patrones propios de IAM Lens se publican bajo licencia [MIT](LICENSE). Los datos derivados de Policy Sentry, pathfinding.cloud, cloud-audit y Pacu conservan sus licencias originales, reproducidas en [`public/third-party-notices.html`](public/third-party-notices.html).
