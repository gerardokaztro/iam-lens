# IAM Lens en otros CI

En cualquier CI con Node 22 o superior, IAM Lens es un comando más: generas el plan, corres la CLI y guardas el
reporte. No necesita red (salvo para descargar IAM Lens), ni credenciales, ni token.

Lo común a todos los ejemplos:

1. Fija IAM Lens en un commit (`<sha>`).
2. Genera el plan en JSON en un directorio temporal y **no lo publiques como artefacto**: con `-json`, Terraform muestra
   en texto plano los valores marcados como sensibles. Publica solo el reporte.
3. Usa `--mask-account-ids` si el reporte lo puede ver gente de fuera de tu equipo.
4. Con Node 25 o superior, corre la CLI con `node --permission --allow-fs-read=…` para que Node bloquee la red, la
   escritura en disco y los procesos hijos ([cli.md](cli.md#sin-red-y-que-lo-garantice-node)). Las imágenes oficiales
   `node:26` traen Node 26.
5. `--fail-on` decide si el job falla. Empieza con `none`.

Opciones y códigos de salida: [cli.md](cli.md).

## GitLab CI

```yaml
iam-lens:
  stage: test
  image: node:26-slim
  needs: [terraform-plan]            # el job que deja plan.json (sin publicarlo como artefacto público)
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - apt-get update -qq && apt-get install -y -qq git > /dev/null
    - git clone -q https://github.com/gerardokaztro/iam-lens.git /tmp/iam-lens && git -C /tmp/iam-lens checkout -q <sha>
    - node --permission --allow-fs-read=/tmp/iam-lens --allow-fs-read="$CI_PROJECT_DIR/plan.json"
        /tmp/iam-lens/cli/iam-lens.js plan.json --format md --mask-account-ids --fail-on none > iam-lens-report.md
  artifacts:
    when: always
    paths: [iam-lens-report.md]
    expire_in: 1 week
```

Si el job de Terraform deja `plan.json` como artefacto para pasarlo a este job, márcalo con `expire_in` corto y no lo
expongas en la merge request. Otra opción es correr IAM Lens en el mismo job que hace el `terraform plan`.

Para comentar el reporte en la merge request, usa tu propio paso con `glab mr note` o la API de GitLab y un token con
el permiso mínimo. IAM Lens no lo hace.

## Bitbucket Pipelines

```yaml
pipelines:
  pull-requests:
    "**":
      - step:
          name: IAM Lens
          image: node:26-slim
          script:
            # … aquí tu terraform plan, que deja plan.json …
            - apt-get update -qq && apt-get install -y -qq git > /dev/null
            - git clone -q https://github.com/gerardokaztro/iam-lens.git /tmp/iam-lens && git -C /tmp/iam-lens checkout -q <sha>
            - node --permission --allow-fs-read=/tmp/iam-lens --allow-fs-read="$BITBUCKET_CLONE_DIR/plan.json"
                /tmp/iam-lens/cli/iam-lens.js plan.json --format md --mask-account-ids > iam-lens-report.md
          artifacts:
            - iam-lens-report.md
```

## AWS CodeBuild

```yaml
version: 0.2
phases:
  install:
    commands:
      - git clone -q https://github.com/gerardokaztro/iam-lens.git /tmp/iam-lens && git -C /tmp/iam-lens checkout -q <sha>
  build:
    commands:
      # … aquí tu terraform plan, que deja plan.json …
      - node --version
      - node /tmp/iam-lens/cli/iam-lens.js plan.json --format md --mask-account-ids --fail-on none > iam-lens-report.md
artifacts:
  files:
    - iam-lens-report.md
```

Usa una imagen de CodeBuild con Node 22 o superior. Si tu imagen trae Node 25 o superior, agrega
`--permission --allow-fs-read=/tmp/iam-lens --allow-fs-read=$CODEBUILD_SRC_DIR/plan.json` antes de la ruta del script.

## Jenkins

```groovy
stage('IAM Lens') {
  steps {
    sh '''
      git clone -q https://github.com/gerardokaztro/iam-lens.git "$WORKSPACE_TMP/iam-lens"
      git -C "$WORKSPACE_TMP/iam-lens" checkout -q <sha>
      node "$WORKSPACE_TMP/iam-lens/cli/iam-lens.js" plan.json --format md --mask-account-ids --fail-on none > iam-lens-report.md
    '''
    archiveArtifacts artifacts: 'iam-lens-report.md'
  }
}
```

## Cualquier otro CI

```sh
node cli/iam-lens.js plan.json --format md --out iam-lens-report.md --fail-on high
```

El código de salida es 0 si no hay hallazgos sobre el umbral, 1 si los hay y 2 si hubo un error de entrada. Con
`--format json` tienes el resultado completo del motor para integrarlo con otras herramientas.
