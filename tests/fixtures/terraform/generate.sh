#!/bin/sh
# Genera los planes de prueba (tests/fixtures/terraform/*.plan.json) a partir de src/<caso>/.
# Usa credenciales falsas y -refresh=false: Terraform no llama a AWS. Necesita red solo para descargar el provider.
# Uso: TERRAFORM=/ruta/a/terraform tests/fixtures/terraform/generate.sh
set -eu
TF="${TERRAFORM:-terraform}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$WORK/plugins}"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
# Credenciales falsas por variables de entorno (no quedan en el plan). Con skip_* el provider no llama a AWS.
export TF_IN_AUTOMATION=1 AWS_EC2_METADATA_DISABLED=true AWS_ACCESS_KEY_ID=fake AWS_SECRET_ACCESS_KEY=fake
for dir in "$HERE"/src/*/; do
  name="$(basename "$dir")"
  cp -R "$dir" "$WORK/$name"
  (
    cd "$WORK/$name"
    "$TF" init -input=false -no-color >/dev/null
    "$TF" plan -input=false -no-color -refresh=false -lock=false -out=tfplan >/dev/null
    "$TF" show -json tfplan > "$HERE/$name.plan.json"
  )
  # Mismo plan pasado por el filtro que recomienda la guía (debe dar el mismo análisis).
  jq -f "$HERE/../../../scripts/plan-filter.jq" "$HERE/$name.plan.json" > "$HERE/$name.filtered.plan.json"
  echo "$name -> tests/fixtures/terraform/$name.plan.json (+ .filtered.plan.json)"
done
rm -rf "$WORK"
