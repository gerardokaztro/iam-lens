# Cómo contribuir

IAM Lens es un proyecto de la comunidad CloudSec LATAM y se mejora con aportes de la comunidad. Podés sumar patrones de escalación de privilegios, corregir errores o mejorar las herramientas. No hace falta pedir permiso: abrí un issue o un pull request.

Al enviar un aporte aceptás que se publique bajo la licencia [MIT](LICENSE) del proyecto.

## Formas de ayudar

- **Proponer un patrón de escalación.** Es el aporte más útil. Si no querés editar el JSON, abrí un issue con los permisos y un enlace a la fuente.
- **Reportar un falso positivo o un falso negativo** del analizador. Incluí la política mínima que lo reproduce.
- **Corregir textos** (están en español neutro) o mejorar la accesibilidad.
- **Mejorar el código** de `public/js/`.

No pegues políticas reales de tu organización ni IDs de cuenta, ARNs de producción o datos sensibles en issues ni PRs. Reemplazalos por valores de ejemplo.

## Agregar un patrón de escalación

Los patrones propios están en `scripts/data/own-patterns.json`. Cada uno es un objeto:

```json
{
  "id": "mi-patron",
  "sev": "high",
  "title": "Puede hacer X",
  "desc": "Qué permite y por qué es peligroso.",
  "fix": "Cómo mitigarlo.",
  "paths": [
    ["servicio:accionuno", "servicio:acciondos"],
    ["servicio:otra"]
  ]
}
```

Reglas:

- `id`: único, en minúsculas y con guiones.
- `sev`: `crit`, `high` o `med`.
- `paths`: lista de caminos alternativos (**O**). Cada camino es una lista de permisos que se necesitan **todos juntos** (**Y**). El patrón dispara si algún camino queda completo.
- **Los permisos van en minúsculas**: `iam:passrole`, no `iam:PassRole`. El analizador compara en minúsculas, así que un permiso con mayúsculas en `paths` nunca dispara, y no da ningún error.
- Citá la fuente en el PR (investigación, documentación de AWS, herramienta). Un patrón sin referencia es difícil de revisar.
- No inventes severidades. Si no hay criterio para asignarla, explicá el motivo en el PR y elegí la más conservadora.
- Escribí `title`, `desc` y `fix` en español, sin traducir de forma libre detalles que la fuente no dice.

Después de editar, regenerá los datos y revisá el resultado. Los comandos están en el [README](README.md#regenerar-los-datos). Hace falta Python 3.9 o superior y PyYAML. Luego:

1. Abrí `scripts/reports/privesc-report.md` y comprobá que el patrón aparece donde esperás. Si una fuente ya cubre el mismo conjunto exacto de permisos, se asocia sola.
2. Levantá el sitio (`python3 -m http.server --directory public 8000`), pegá una política con los permisos del patrón y comprobá que dispara.
3. Pegá una política con **solo una parte** de los permisos y comprobá que **no** dispara.

Para excluir algo que viene de una fuente, agregalo a `scripts/data/curation.json` con el motivo. Toda exclusión lleva su explicación.

Incluí en el PR los archivos generados (`public/js/data/privesc-patterns.js`, `scripts/reports/privesc-report.md`). Nunca los edites a mano.

## Cambios en el código

- El sitio es estático y sin dependencias. No agregues librerías, ni un paso de build, ni llamadas de red. La CSP usa `connect-src 'none'` y es una garantía de privacidad del proyecto.
- Todo texto que venga de la política pegada debe pasar por `esc()` (en `public/js/shared.js`) antes de insertarse como HTML. Hoy `diff.js` y `conditions.js` no lo hacen: la CSP bloquea que se ejecute código inyectado, pero el HTML sí se inserta. Corregirlo es un buen primer aporte.
- Probalo en el navegador con las cuatro pestañas antes de abrir el PR.

## Pull requests

Mantenelos chicos y enfocados en una sola cosa. Contá qué cambia y por qué, y cómo lo probaste.
