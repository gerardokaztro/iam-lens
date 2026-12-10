# IAM Lens en GitHub Actions

La Action revisa el `terraform plan` (o una política, o un export de cuenta) en cada PR y deja el reporte en el
**resumen del job**. No hace llamadas de red, no tiene dependencias y **no usa ningún token**: no puede comentar,
leer secretos ni tocar tu repositorio. Si quieres el reporte como comentario en el PR, lo agregas tú en un paso aparte
(ver más abajo), con los permisos que decidas.

- La CLI y sus opciones: [cli.md](cli.md)
- Otros CI: [otros-ci.md](otros-ci.md)

## Ejemplo mínimo

```yaml
- uses: gerardokaztro/iam-lens@<sha>   # fija siempre un commit, no una rama ni un tag
  with:
    plan: plan.json
```

## Ejemplo completo: plan de Terraform en cada PR

```yaml
name: Revisión de IAM

on:
  pull_request:          # no uses pull_request_target: correría con permisos de escritura sobre código del PR
    paths:
      - "infra/**"

permissions:
  contents: read

jobs:
  iam-lens:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write    # solo para que Terraform obtenga credenciales de AWS con OIDC; IAM Lens no lo usa
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: aws-actions/configure-aws-credentials@dc15517bef6b1d2dbba9c6871a971c61ecfbc08e # v6.3.2
        with:
          role-to-assume: arn:aws:iam::111122223333:role/terraform-plan-solo-lectura
          aws-region: us-east-1

      - uses: hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e # v4.0.1
        with:
          terraform_wrapper: false   # el wrapper puede agregar texto a la salida y dejar el JSON del plan inválido

      - name: terraform plan
        working-directory: infra
        run: |
          terraform init -input=false
          terraform plan -input=false -out="$RUNNER_TEMP/tfplan"
          terraform show -json "$RUNNER_TEMP/tfplan" > "$RUNNER_TEMP/plan.json"

      - name: IAM Lens
        id: lens
        uses: gerardokaztro/iam-lens@<sha>
        with:
          plan: ${{ runner.temp }}/plan.json
          fail-on: none            # empieza solo informando; súbelo a high cuando el equipo esté de acuerdo
```

Los SHA de este ejemplo corresponden a las versiones indicadas en el comentario. Actualízalos con las versiones que
uses; Dependabot puede hacerlo por ti si habilitas las actualizaciones de GitHub Actions.

El plan se guarda en `$RUNNER_TEMP`, que se borra al terminar el job. **No subas `plan.json` como artefacto:** con
`-json`, Terraform muestra en texto plano los valores marcados como sensibles
([documentación de Terraform](https://developer.hashicorp.com/terraform/cli/commands/show)). IAM Lens no los copia al
reporte.

## Comentar el reporte en el PR (opcional)

El comentario lo publica tu workflow con `gh` (viene instalado en los runners de GitHub), no IAM Lens. Agrega el
permiso al job y este paso después del de IAM Lens:

```yaml
    permissions:
      contents: read
      id-token: write
      pull-requests: write   # solo para este paso
    steps:
      # … los pasos de arriba …
      - name: Comentar en el PR
        if: github.event.pull_request.head.repo.full_name == github.repository
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
          REPORT: ${{ steps.lens.outputs.report-path }}
        run: gh pr comment "$PR" --repo "$GITHUB_REPOSITORY" --body-file "$REPORT" --edit-last --create-if-none
```

- `--edit-last --create-if-none` actualiza el último comentario del bot en lugar de sumar uno por cada push. Si otro
  workflow también comenta con `github-actions[bot]`, usa un comentario nuevo cada vez (quita esas dos opciones).
- En un PR que viene de un fork, el token es de solo lectura y el comentario falla. Por eso el paso tiene el `if`. El
  resumen del job funciona igual.
- El reporte está escrito para que un plan malicioso no pueda meter enlaces, imágenes, HTML ni menciones en el
  comentario: todo lo que viene del plan va como código.

## Entradas

Indica exactamente una de `plan`, `policy` o `account`.

| Entrada | Por defecto | Qué hace |
|---|---|---|
| `plan` | | Plan de Terraform en JSON (`terraform show -json tfplan`) |
| `policy` | | Política IAM en JSON |
| `compare` | | Con `policy`: versión anterior de la política (diff de seguridad) |
| `account` | | Export de `aws iam get-account-authorization-details` |
| `fail-on` | `none` | Falla el paso si hay hallazgos de ese nivel o más: `crit`, `high`, `med`, `na`, `none`. Qué cuenta en cada caso: [cli.md](cli.md#qué-cuenta-para---fail-on) |
| `mask-account-ids` | `true` | Oculta los IDs de cuenta (deja los últimos 4 dígitos). En un repo público, el resumen del job lo ve cualquiera |
| `account-id` | | ID de tu cuenta, para distinguir las trust policies de tu cuenta de las de otras |
| `report-path` | `iam-lens-report.md` | Dónde dejar el reporte, relativo al workspace |
| `summary` | `true` | Escribe el reporte en el resumen del job |
| `max-length` | `60000` | Largo máximo del reporte; por defecto cabe en un comentario de PR |

## Salidas

| Salida | Valor |
|---|---|
| `report-path` | Ruta absoluta del reporte |
| `kind` | `plan`, `policy`, `diff` o `account` |
| `crit`, `high`, `med`, `na` | Hallazgos por nivel que cuentan para `fail-on` |
| `widens` | `true` si el cambio amplía el acceso (plan y diff) |
| `failed` | `true` si hubo hallazgos sobre el umbral |

Ejemplo: pedir una revisión extra solo cuando el plan amplía el acceso.

```yaml
      - if: steps.lens.outputs.widens == 'true'
        run: echo "::notice::Este PR amplía permisos de IAM. Pide la revisión del equipo de seguridad."
```

## Qué garantiza la Action y qué no

**No se guarda nada en ningún servidor de IAM Lens.** La Action corre en el runner de tu repo (de GitHub o
self-hosted), que ya tiene el plan porque ahí corrió Terraform. IAM Lens no tiene backend.

**Sin red.** En el sitio, la garantía la impone el navegador con la Content Security Policy. En un runner no hay CSP;
la garantía es esta:

1. El código es abierto, sin dependencias y lo fijas por SHA: puedes auditar exactamente lo que corre (`cli/` y
   `public/js/`).
2. El análisis corre en un proceso hijo con el
   [modelo de permisos de Node](https://nodejs.org/api/permissions.html) (`--permission`): solo puede leer el código
   de la Action y los archivos de entrada. No puede escribir en disco ni lanzar procesos. El proceso padre solo escribe
   el reporte, el resumen y los outputs.
3. Límite: los runners ejecutan las Actions con Node 24, y en Node 24 `--permission` no bloquea la red (la opción
   existe desde Node 25). Si quieres que Node también bloquee la red, usa el modo estricto de abajo.

**Modo estricto:** en lugar de la Action, corre la CLI con Node 26 y `--permission`:

```yaml
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          repository: gerardokaztro/iam-lens
          ref: <sha>
          path: .iam-lens
          persist-credentials: false
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 26
      - name: IAM Lens (Node bloquea red, escritura y procesos)
        run: |
          node --permission --allow-fs-read="$PWD/.iam-lens" --allow-fs-read="$RUNNER_TEMP/plan.json" \
            .iam-lens/cli/iam-lens.js "$RUNNER_TEMP/plan.json" --format md --mask-account-ids >> "$GITHUB_STEP_SUMMARY"
```

La redirección `>>` la hace la shell, no Node, así que el proceso de IAM Lens sigue sin permiso de escritura.

## Qué no hace

Lo mismo que la CLI ([cli.md](cli.md#qué-no-hace)): no ve SCP ni resource policies, no evalúa condiciones contra una
solicitud real (salvo `iam:PassedToService`) y en un plan solo ve lo que está en ese Terraform. Para una garantía
formal, usa además las
[verificaciones de políticas personalizadas de IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html).
