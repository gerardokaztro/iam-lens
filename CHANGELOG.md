# Cambios

Formato: [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado: [SemVer](https://semver.org/lang/es/).

## [1.0.0] - 2026-12-10

Primera versión estable. Sitio: https://iam-lens.amplify.app/

### Sitio (todo corre en el navegador: sin backend, sin red, sin almacenamiento)

- **Política**: se pega una vez y muestra tres lecturas.
  - **Riesgos**: `Action: "*"`, servicios completos sobre `Resource: "*"` y 68 patrones de escalación de privilegios de
    pathfinding.cloud, cloud-audit y Pacu, más patrones propios. Cada hallazgo enlaza a su fuente, y la severidad
    solo se asigna cuando una fuente la define.
  - **Condiciones**: cada `Condition` en lenguaje simple con la semántica de AWS (`ForAllValues`, `ForAnyValue`,
    `IfExists`, `Null`, operadores negados) y avisos con su fuente en la documentación de AWS.
  - **Blast radius**: servicios y nivel de acceso de cada acción, según Policy Sentry.
- **Reglas del analizador**: evalúa `iam:PassedToService`; los hallazgos que dependen de otra condición quedan marcados
  como "condicionado: no evaluado". Aplica los `Deny` sin condición sobre `"*"`, expande `NotAction` y muestra el
  alcance del `Resource`.
- **Diff de seguridad**: compara dos políticas por permisos efectivos. Agrupa las acciones por nivel de acceso y
  muestra los recursos ampliados, las condiciones y `Deny` que se quitan, y las rutas de escalación que se abren o se
  cierran.
- **Plan de Terraform**: lee `terraform show -json` y muestra qué cambia en IAM recurso por recurso, y las rutas que
  se abren o se cierran por identidad. Marca lo que no se puede evaluar. Incluye `plan-filter.jq` para quitar los
  valores sensibles antes de pegar el plan.
- **Modo cuenta**: con el export de `get-account-authorization-details`, muestra quién puede escalar privilegios en
  una cuenta, sumando políticas y siguiendo roles (métodos laterales de cloud-audit).
- **Exportar a Markdown** desde Política, Diff y Plan, para pegar el reporte en un PR.
- Tema claro y oscuro, diseño responsive y accesible.

### CLI y GitHub Action

- `cli/iam-lens.js`: el mismo motor del sitio, sin dependencias. Analiza una política, un diff, un plan o un export
  de cuenta. Tiene `--fail-on` y salida en texto, Markdown o JSON. Se puede correr con `npx github:gerardokaztro/iam-lens#v1.0.0`.
- `action.yml`: GitHub Action sin red ni token. Deja el reporte en el resumen del job y entrega outputs para gating.
- Guías en `docs/`: CLI, GitHub Actions y otros CI (GitLab, Bitbucket, CodeBuild, Jenkins).

### Datos

Policy Sentry `2575f2b`, pathfinding.cloud `b3f449e`, cloud-audit `0207aa0` y Pacu `7dd34aa`, y la lista de claves de
condición globales de AWS (verificada el 2026-12-10). Licencias en `public/third-party-notices.html`.

[1.0.0]: https://github.com/gerardokaztro/iam-lens/releases/tag/v1.0.0
