# IAM Lens desde la terminal (CLI)

La CLI ejecuta el mismo motor que el sitio (los archivos de `public/js`), sin dependencias y sin llamadas de red. Sirve
para revisar una política, un plan de Terraform o un export de cuenta en tu máquina, o dentro de cualquier CI.

- Guía de GitHub Actions: [github-actions.md](github-actions.md)
- GitLab CI, Bitbucket Pipelines, AWS CodeBuild y Jenkins: [otros-ci.md](otros-ci.md)

## Requisitos

Node.js 22 o superior. No hace falta `npm install`: el proyecto no tiene dependencias.

## Instalación

Fija siempre un commit concreto (`<sha>`), no una rama: así sabes exactamente qué código corre.

**Opción A: clonar el repositorio**

```sh
git clone https://github.com/gerardokaztro/iam-lens.git
cd iam-lens
git checkout <sha>
node cli/iam-lens.js --help
```

**Opción B: npx desde GitHub** (npm descarga el repositorio en ese commit y ejecuta la CLI; no está publicada en el
registro de npm)

```sh
npx --yes github:gerardokaztro/iam-lens#<sha> --help
```

En los ejemplos de abajo, `iam-lens` significa `node cli/iam-lens.js` o `npx --yes github:gerardokaztro/iam-lens#<sha>`.

## Qué puedes analizar

La CLI reconoce sola el tipo de archivo.

| Entrada | Comando | Qué muestra |
|---|---|---|
| Una política IAM | `iam-lens politica.json` | Riesgos, condiciones y blast radius |
| Dos versiones de una política | `iam-lens propuesta.json --compare actual.json` | Diff de seguridad: qué se gana, qué se pierde y qué rutas se abren |
| Un plan de Terraform | `iam-lens plan.json` | Cambios de IAM por recurso, rutas que se abren o se cierran por identidad y lo que no se pudo evaluar |
| Un export de cuenta | `iam-lens cuenta.json` | Modo cuenta: quién puede escalar privilegios y cómo |

`-` lee el archivo de la entrada estándar: `cat politica.json | iam-lens -`.

### Plan de Terraform

```sh
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
iam-lens plan.json
```

> **Cuidado con el plan en JSON.** Con `-json`, Terraform muestra en texto plano los valores marcados como sensibles
> ([documentación de Terraform](https://developer.hashicorp.com/terraform/cli/commands/show)). IAM Lens solo lee los
> recursos de IAM y el reporte solo cita direcciones, nombres, acciones y ARN, pero el archivo `plan.json` sigue
> teniendo esos valores. No lo subas como artefacto ni lo compartas.

Si el archivo va a salir de tu máquina (por ejemplo, para pegarlo en el sitio), pásalo antes por el filtro del
repositorio. Deja solo lo que IAM Lens lee, sin variables, sin estado y sin atributos que no sean políticas o nombres
de identidades. El análisis da el mismo resultado:

```sh
terraform show -json tfplan | jq -f scripts/plan-filter.jq > plan-iam.json
```

Si tu plan no trae los ARN de la cuenta (por ejemplo, un plan que solo crea recursos), indica el ID de tu cuenta para
que las trust policies que confían en ella no se informen como "entre cuentas": `--account-id 111122223333`.

### Export de cuenta

```sh
aws iam get-account-authorization-details --output json --query '{
    UserDetailList: UserDetailList, GroupDetailList: GroupDetailList, RoleDetailList: RoleDetailList,
    Policies: Policies[].{Arn: Arn, PolicyName: PolicyName, DefaultVersionId: DefaultVersionId,
                          PolicyVersionList: PolicyVersionList[?IsDefaultVersion]}
  }' > cuenta.json
iam-lens cuenta.json
```

Necesita `iam:GetAccountAuthorizationDetails` (incluido en `SecurityAudit` y `ReadOnlyAccess`). El archivo describe
todos los permisos de la cuenta: trátalo como información sensible y bórralo al terminar.

## Opciones

| Opción | Qué hace |
|---|---|
| `--format text\|md\|json` | `text` (por defecto): resumen para la terminal. `md`: reporte completo en Markdown, listo para un PR. `json`: el resultado completo del motor, para otras herramientas |
| `--out <archivo>` | Escribe la salida en un archivo |
| `--fail-on <nivel>` | Sale con código 1 si hay hallazgos de ese nivel o más: `crit`, `high`, `med`, `na` (cualquiera) o `none` (por defecto) |
| `--compare <archivo>` | Versión anterior de la política, para el diff de seguridad |
| `--mask-account-ids` | Oculta los IDs de cuenta (deja los últimos 4 dígitos) |
| `--account-id <id>` | ID de tu cuenta, para leer bien las trust policies de un plan |
| `--max-length <n>` | Largo máximo del Markdown. Por defecto 60.000 caracteres, que caben en un comentario de PR de GitHub (65.536) |

### Qué cuenta para `--fail-on`

- **Política y export de cuenta:** todos los hallazgos.
- **Diff (`--compare`):** solo lo que agrega el cambio: hallazgos nuevos y los que dejan de depender de una condición.
  Una política que ya era riesgosa y no cambia no hace fallar el paso.
- **Plan:** rutas de escalación que se abren o que dejan de depender de una condición, y hallazgos nuevos en cada
  documento de política del plan.

Los hallazgos son **caminos posibles**: muchos dependen de condiciones que IAM Lens no evalúa (por ejemplo, MFA o IP
de origen). Empieza con `--fail-on none`, revisa los reportes y sube el umbral cuando el equipo esté de acuerdo.

### Códigos de salida

| Código | Significado |
|---|---|
| 0 | Sin hallazgos sobre el umbral |
| 1 | Hay hallazgos sobre el umbral de `--fail-on` |
| 2 | Error de uso o de entrada (archivo que no existe, JSON inválido, tipo no reconocido) |

## Sin red, y que lo garantice Node

El código de la CLI no hace llamadas de red: solo lee archivos y los evalúa. Para no tener que confiar en eso, usa el
[modelo de permisos de Node](https://nodejs.org/api/permissions.html). Con Node 25 o superior, `--permission` bloquea
la red, la escritura en disco y los procesos hijos, salvo lo que autorices:

```sh
node --permission --allow-fs-read="$PWD" --allow-fs-read=plan.json cli/iam-lens.js plan.json
```

Verificado con Node 26.15.0: un `fetch` bajo `--permission` falla con `ERR_ACCESS_DENIED`. Si usas `--out`, agrega
`--allow-fs-write=<archivo>`. En Node 22 y 24, `--permission` bloquea la escritura y los procesos hijos, pero **no** la
red (la opción `--allow-net` existe desde Node 25).

## Qué no hace

- No ve SCP de Organizations, resource policies (S3, KMS, SQS…) ni límites de sesión. En un plan, las resource
  policies se listan como "no evaluadas".
- No evalúa las condiciones contra una solicitud real. La única que evalúa es `iam:PassedToService`; el resto queda
  marcado como "condicionado: no evaluado".
- En un plan solo ve lo que está en ese Terraform: las políticas y los adjuntos que se manejan en otro lado no aparecen.
- No lee CloudFormation.

Para una verificación formal de que un cambio no da acceso nuevo, AWS ofrece las
[verificaciones de políticas personalizadas de IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html)
(`check-no-new-access`, `check-access-not-granted`). Esas sí llaman a la API de AWS.
