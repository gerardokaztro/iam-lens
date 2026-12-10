# Cómo contribuir

IAM Lens es un proyecto abierto para la Comunidad de AWS LATAM y se mejora con aportes de la comunidad. Puedes sumar patrones de escalación de privilegios, corregir errores o mejorar las herramientas. No hace falta pedir permiso: abre un issue o un pull request.

Al enviar un aporte aceptas que se publique bajo la licencia [MIT](LICENSE) del proyecto.

## Formas de ayudar

- **Proponer un patrón de escalación.** Es el aporte más útil. Si no quieres editar el JSON, abre un issue con los permisos y un enlace a la fuente.
- **Reportar un falso positivo o un falso negativo** del analizador. Incluye la política mínima que lo reproduce.
- **Corregir textos** (están en español neutro) o mejorar la accesibilidad.
- **Mejorar el código** de `public/js/`.

No pegues políticas reales de tu organización ni IDs de cuenta, ARNs de producción o datos sensibles en issues ni PRs. Reemplázalos por valores de ejemplo.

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
- **Los permisos van en minúsculas**: `iam:passrole`, no `iam:PassRole`. El analizador compara en minúsculas. `scripts/build-data.py privesc` valida cada patrón propio y corta con un error si un permiso tiene mayúsculas, si `sev` no es `crit`, `high` o `med`, o si falta un campo.
- Cita la fuente en el PR (investigación, documentación de AWS, herramienta). Un patrón sin referencia es difícil de revisar.
- No inventes severidades. Si no hay criterio para asignarla, explica el motivo en el PR y elige la más conservadora.
- Escribe `title`, `desc` y `fix` en español neutro, sin traducir de forma libre detalles que la fuente no dice.

Después de editar, regenera los datos y revisa el resultado. Los comandos están en el [README](README.md#regenerar-los-datos). Hace falta Python 3.9 o superior y PyYAML. Luego:

1. Abre `scripts/reports/privesc-report.md` y comprueba que el patrón aparece donde esperas. Si una fuente ya cubre el mismo conjunto exacto de permisos, se asocia sola.
2. Levanta el sitio (`python3 -m http.server --directory public 8000`), pega una política con los permisos del patrón y comprueba que dispara.
3. Pega una política con **solo una parte** de los permisos y comprueba que **no** dispara.

Para excluir algo que viene de una fuente, agrégalo a `scripts/data/curation.json` con el motivo. Toda exclusión lleva su explicación.

Incluye en el PR los archivos generados (`public/js/data/privesc-patterns.js`, `scripts/reports/privesc-report.md`). Nunca los edites a mano.

## Cambios en el código

- El sitio es estático y sin dependencias. No agregues librerías, ni un paso de build, ni llamadas de red. La CSP usa `connect-src 'none'` y es una garantía de privacidad del proyecto. La única ampliación permitida es `font-src 'self'` (las fuentes están en `public/fonts/`); no hay scripts inline: lo que debe correr antes del primer pintado va en un archivo, como `public/js/theme-init.js`.
- Los íconos son SVG inline (trazo de 1.75 px, `viewBox` de 24) y salen de `public/js/shared.js`. No agregues librerías de íconos.
- Nada se guarda, tampoco las preferencias: el tema arranca según `prefers-color-scheme` y el interruptor cambia solo la sesión actual. Lo mismo para el modo activo, la pestaña de resultados y los filtros.
- Todo texto que venga de la política pegada o del archivo del modo cuenta (nombres de usuarios, roles y políticas) debe pasar por `esc()` (en `public/js/shared.js`) antes de insertarse como HTML. Eso incluye el resaltado de sintaxis del editor (`public/js/editor.js` escapa cada fragmento antes de envolverlo en un `<span>`). `tests/test-escape.js` lo verifica para Diff, Condiciones, el editor y el analizador; `tests/test-blast-render.js` para Blast radius, y `tests/e2e.js` para el modo cuenta.
- El modo cuenta nunca guarda el archivo ni el reconocimiento del aviso: sin `localStorage`, `sessionStorage` ni cookies. Para probarlo usa la cuenta de ejemplo ficticia (`public/js/data/account-example.js`); no subas exports reales a issues, PRs ni pruebas.
- Si cambias algo en `public/js/`, `public/styles.css` o los datos generados, corre `python3 scripts/stamp-assets.py` para actualizar las versiones (`?v=`) en los HTML. `tests/test-assets.js` lo verifica.
- La lógica del modo cuenta vive en `public/js/account-engine.js`, sin acceso al DOM. Sus casos están en `tests/test-account.js`, con cuentas ficticias.
- La lógica de políticas, condiciones, diff, plan de Terraform y reporte Markdown vive en `public/js/engine/`, también sin DOM. El sitio, la CLI y la GitHub Action ejecutan esos mismos archivos, así que no pueden usar APIs del navegador ni de Node. Sus pruebas son `tests/test-engine-*.js` y `tests/test-cli.js`.
- El motor nunca devuelve HTML: devuelve texto o partes con tipo (`text`, `op`, `key`, `val`) y el render escapa. En el reporte Markdown, todo valor que viene de la entrada va como código (`report.code()`); `tests/test-engine-report.js` lo verifica con entradas hostiles.
- Los planes de prueba de `tests/fixtures/terraform/` se generan con `tests/fixtures/terraform/generate.sh` (Terraform, credenciales falsas y sin llamar a AWS). No los edites a mano.
- Ejecuta los tests (abajo) y prueba el cambio en el navegador con los cuatro modos (Política, Diff, Plan y Cuenta), en tema oscuro y claro y en pantalla angosta (390 px), antes de abrir el PR.

## Tests

No hay dependencias que instalar. Hace falta Node.js 22 o superior:

```bash
for t in tests/test-*.js; do node "$t" || break; done
```

Para la prueba de punta a punta con un navegador real (`node tests/e2e.js`) hace falta Chrome o Chromium. Levanta su propio servidor sobre `public/`. Si no lo encuentra, indícalo con `CHROME=/ruta/al/binario`. Con `IAM_LENS_URL=https://...` prueba un sitio ya publicado.

Si agregas un patrón o cambias un comportamiento, suma un test en `tests/`.

## Pull requests

Mantenlos pequeños y enfocados en una sola cosa. Explica qué cambia, por qué y cómo lo probaste.
