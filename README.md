# IAM Lens

Herramientas para revisar políticas IAM de AWS antes de aplicarlas, y para revisar quién puede escalar privilegios en una cuenta completa. Todo corre en tu navegador: no hay backend, no se envía ni se guarda nada.

Proyecto abierto para la **Comunidad de AWS LATAM**. Licencia MIT.

**Úsalo directamente: https://iam-lens.amplify.app/**

## Qué hace

Pega una política, compara dos o carga el inventario de IAM de una cuenta, y obtén el resultado al instante:

| Herramienta | Qué te dice |
|---|---|
| **Analizador de riesgos** | Detecta `Action: "*"`, servicios completos sobre `Resource: "*"` y rutas documentadas de escalación de privilegios (por ejemplo `iam:PassRole` + `ec2:RunInstances`). Cada hallazgo enlaza a la fuente que lo documenta. |
| **Diff de políticas** | Compara una política A (actual) con una B (propuesta) y lista los permisos (acción × recurso) que se ganan o se pierden. Útil en PRs de IaC. |
| **Explicador de condiciones** | Traduce los bloques `Condition` a lenguaje simple: "esto permite X solo si Y". |
| **Blast radius** | Muestra qué servicios toca la política y con qué nivel de acceso: List, Read, Write, Permissions management o Tagging. |
| **Modo cuenta** | Carga el inventario de IAM de una cuenta y muestra, por identidad, las rutas de escalación que se arman sumando todas sus políticas y asumiendo roles. Ver [Modo cuenta](#modo-cuenta). |

### Privacidad

La página tiene una Content Security Policy con `connect-src 'none'`, así que el navegador bloquea `fetch`, XHR y WebSocket. Los datos de referencia van embebidos como scripts estáticos. Puedes comprobarlo sin confiar en nadie: abre las DevTools, ve a la pestaña Network y usa las herramientas.

### Limitaciones

El analizador es una ayuda de revisión, no un evaluador de IAM. Antes de apoyarte en un resultado, ten en cuenta que:

- Las herramientas de políticas evalúan la política pegada **de forma aislada**. Una identidad puede completar una ruta de escalación con permisos que vienen de otras políticas: para eso está el [modo cuenta](#modo-cuenta).
- **Ignora `Deny`**, `NotAction`, `Resource` y `Condition` al buscar rutas de escalación. Un `Allow` de `iam:CreatePolicyVersion` se marca aunque tenga una condición o un `Deny` aparte.
- Una acción que no está en la tabla de Policy Sentry se muestra como "Sin clasificar" en Blast radius. No se le adivina un nivel.
- Los niveles de acceso vienen de Policy Sentry porque da un nivel único por acción, se basa en la documentación de AWS y es reproducible (la tabla está fijada a un commit). En 27 acciones su nivel no coincide con el de la referencia oficial de AWS; en 13 de ellas AWS las considera de mayor impacto (por ejemplo, `organizations:AttachPolicy` figura como Write y AWS la trata como administración de permisos). `scripts/validate-access-levels.py` las lista una por una.
- La severidad solo se asigna cuando una fuente la define para ese conjunto exacto de permisos. Si no, el hallazgo queda como "Sin severidad".
- Los datos son una foto de un momento dado (las fechas y commits de cada fuente están en la [página de licencias](public/third-party-notices.html)). AWS agrega acciones nuevas todo el tiempo.

### Modo cuenta

Responde "en esta cuenta, ¿quién puede escalar privilegios y cómo?". Lee el inventario de IAM que exportas con tu CLI y, por cada usuario y rol:

- **Junta sus permisos** de políticas inline, administradas y de sus grupos, y aplica los mismos patrones del analizador. Cada hallazgo muestra de qué política sale cada permiso.
- **Muestra el recorrido completo de cada ruta**: cada permiso con la política de la que sale y los recursos concretos que alcanza. Con `iam:PassRole`, lista los roles de la cuenta que el `Resource` cubre y que confían en el servicio de la ruta (según los prerrequisitos de pathfinding.cloud), y marca los que tienen acceso total; el resultado nombra el rol, por ejemplo "`dev-ci` ejecuta código con los permisos de `lambda-admin-legacy` (administrador)". En acciones sobre usuarios, roles, grupos o políticas lista los recursos del archivo que quedan al alcance (el tipo de recurso de cada acción sale de Policy Sentry). Los recursos de otros servicios (funciones Lambda, instancias EC2…) no vienen en el archivo: se indica el tipo y el alcance del permiso.
- **Sigue los roles que puede asumir**, hasta 4 saltos, y detecta los métodos laterales de cloud-audit: llegar a un rol administrador en un salto (`AssumeRole:Direct`) o varios (`AssumeRole:Chain`), roles que confían en `"*"` (`AssumeRole:WildcardTrust`) y roles que confían en la raíz de otra cuenta (`AssumeRole:CrossAccountRoot`).

Genera el archivo con un rol de solo lectura (la política administrada `SecurityAudit` incluye el permiso necesario):

```bash
aws iam get-account-authorization-details --output json --query '{
    UserDetailList: UserDetailList,
    GroupDetailList: GroupDetailList,
    RoleDetailList: RoleDetailList,
    Policies: Policies[].{
      Arn: Arn, PolicyName: PolicyName, DefaultVersionId: DefaultVersionId,
      PolicyVersionList: PolicyVersionList[?IsDefaultVersion]
    }
  }' > cuenta.json
```

El `--query` deja solo la versión vigente de cada política administrada. En una cuenta de prueba con 26 roles, el export completo pesó 47 MB por las versiones históricas de las políticas de AWS; con el `--query`, 1,3 MB, con los mismos datos que usa el análisis. El modo cuenta también acepta el export completo.

**Precauciones.** El archivo describe todos los permisos de tu cuenta: es información sensible aunque no contenga credenciales. IAM Lens lo procesa solo en el navegador, sin red ni almacenamiento, y la pestaña pide un reconocimiento explícito antes de habilitar la carga (no se guarda: se pide en cada visita). Aun así, tú eres responsable del archivo: genéralo preferentemente en una cuenta de pruebas, no lo compartas, bórralo al terminar y, para mayor seguridad, usa una [copia local](#cómo-correrlo-localmente) sin conexión a internet. Nunca cargues el archivo en un sitio que no puedas verificar. Para probar sin exportar nada, la pestaña trae una cuenta de ejemplo ficticia.

**Qué no ve.** El archivo no incluye SCP de Organizations ni resource policies (S3, KMS, etc.), y las `Condition` no se evalúan: el resultado son **caminos posibles**, no confirmados. Si el camino pasa por una trust policy o un permiso con condiciones, el hallazgo lo avisa. Las sentencias con `NotAction` se omiten.

**Diferencias deliberadas con cloud-audit**, que es la fuente de los métodos laterales:

| Caso | cloud-audit | IAM Lens | Por qué |
|---|---|---|---|
| Trust policy que nombra a la identidad, en la misma cuenta | Exige `sts:AssumeRole` en sus políticas | No lo exige (para un rol, sí lo limita su permissions boundary) | Así lo documenta [pathfinding.cloud `sts-001`](https://pathfinding.cloud/paths/aws/sts-001) y la [evaluación de AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) para políticas de recurso en la misma cuenta |
| `Resource` de `sts:AssumeRole` | Se ignora | Debe cubrir el ARN del rol destino | Evita reportar caminos a roles que la identidad no puede asumir |
| `Deny` | Quita la acción | Solo los `Deny` incondicionales sobre `Resource: "*"` | Un `Deny` con condición o recurso acotado no prueba que la ruta esté cerrada |
| Permissions boundary | Se ignora | Se aplica: el boundary también debe permitir cada acción | AWS evalúa la intersección de los dos; el archivo trae el boundary |

Por eso los resultados pueden diferir de los de cloud-audit en esos casos. Los roles de servicio de AWS (`/aws-service-role/`) se omiten, igual que en cloud-audit.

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

Todo lo que se publica está en `public/`. Son unas 1.900 líneas de JavaScript propio, sin dependencias ni paso de build. Este comando no debería imprimir nada, porque el sitio no usa ninguna API de red ni de almacenamiento:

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
  index.html  styles.css      # tokens y temas (oscuro y claro) en styles.css
  fonts/                      # Poppins (SIL OFL 1.1, con su OFL.txt); CSP: font-src 'self'
  third-party-notices.html    # licencias de las fuentes de datos (generado)
  js/theme-init.js            # fija el tema antes del primer pintado (carga en <head>)
  js/{shared,analyzer,diff,conditions,blast-radius}.js  # motor + render de cada herramienta (sin DOM)
  js/editor.js                # editor de políticas (textarea + resaltado, errores con línea y columna)
  js/workspace.js             # modos Política y Diff: conecta editores, motores y resultados
  js/app.js                   # modos, pestañas ARIA y tema
  js/account-engine.js        # modo cuenta: motor (sin DOM, se prueba en Node)
  js/account.js               # modo cuenta: pantalla, aviso y carga del archivo
  js/data/access-levels.js    # nivel de acceso por acción IAM (generado)
  js/data/privesc-patterns.js # patrones de escalación y métodos laterales (generado)
  js/data/account-example.js  # cuenta de ejemplo ficticia para el modo cuenta (escrita a mano)
tests/                        # pruebas de lógica, renderizado y navegador (no se publica)
scripts/                      # generador de los datos (no se publica)
  build-data.py  privesc_lib.py
  validate-access-levels.py   # compara la tabla de niveles de acceso con la referencia de AWS
  stamp-assets.py             # agrega ?v=<hash> a los scripts y estilos de los HTML (correr antes de publicar)
  data/own-patterns.json      # patrones propios de IAM Lens (se editan a mano)
  data/curation.json          # exclusiones con motivo
  reports/privesc-report.md   # qué entró, se plegó o se excluyó de cada fuente, y por qué
amplify.jsonc                 # configuración de Amplify Gen 3 (solo hosting)
```

Los archivos de `public/js/data/` (salvo `account-example.js`) y `public/third-party-notices.html` son **generados**: no se editan a mano.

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
python3 scripts/build-data.py privesc --pathfinding "$S/pathfinding" --cloud-audit "$S/cloud-audit" --pacu "$S/pacu" --policy-sentry "$S/policy_sentry"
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

### Tipografía
La interfaz usa [Poppins](https://github.com/itfoundry/Poppins) (The Poppins Project Authors, licencia [SIL Open Font License 1.1](public/fonts/OFL.txt)). Los archivos de `public/fonts/` son los originales convertidos a WOFF2 sin cambiar sus glifos ni sus métricas, y viajan con el texto de la licencia.

## Publicar tu propia copia (opcional)

El sitio se publica con [AWS Amplify Gen 3](https://docs.aws.amazon.com/amplify/). No hay `backend`, ni integraciones, ni Lambda. Con credenciales de AWS válidas:

```bash
aws amplifygen3 app list                   # verifica credenciales
aws amplifygen3 create --name <tu-nombre>  # el nombre forma parte de la URL
aws amplifygen3 deploy                     # preview
aws amplifygen3 deploy -e production
```

Antes de publicar, corre `python3 scripts/stamp-assets.py`: agrega a cada script y estilo un `?v=` con el hash de su contenido. El CDN guarda los archivos hasta un año, y sin esa versión un navegador puede mezclar archivos de dos versiones distintas. `tests/test-assets.js` falla si alguna versión quedó desactualizada.

`amplify.jsonc` ya indica que no hay build y que solo se publica `public/`. Cualquier hosting de archivos estáticos sirve igual. Si usas otro, conserva los encabezados de seguridad, en especial la CSP.

## Contribuir

Los aportes son bienvenidos: patrones de escalación nuevos, correcciones y mejoras. Lee [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

El código y los patrones propios de IAM Lens se publican bajo licencia [MIT](LICENSE). Los datos derivados de Policy Sentry, pathfinding.cloud, cloud-audit y Pacu conservan sus licencias originales, reproducidas en [`public/third-party-notices.html`](public/third-party-notices.html).
