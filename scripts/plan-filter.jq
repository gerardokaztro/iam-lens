# Filtro para `terraform show -json`: deja solo lo que IAM Lens lee.
#   terraform show -json tfplan | jq -f plan-filter.jq > plan-iam.json
#
# Quita variables, outputs, valores de estado y todo atributo que no sea un documento de política o el nombre de una
# identidad. Así no viajan valores sensibles (Terraform los muestra en texto plano con -json).
# - Recursos aws_iam_*: solo los atributos de la lista $keep (sin access keys, contraseñas ni secretos).
# - Otros recursos con un documento de política (resource policies): solo la dirección, el tipo y ese documento.
# - configuration: solo las referencias entre recursos (para vincular adjuntos a políticas nuevas), sin valores.
def keep_attrs($keep): if type == "object" then with_entries(select(.key as $k | $keep | index($k))) else . end;
def refs_only: with_entries(select((.value | type) == "object" and (.value | has("references"))) | .value = { references: .value.references });
def module_refs: {
  resources: [ (.resources // [])[] | { address, expressions: ((.expressions // {}) | refs_only) } ],
  module_calls: ((.module_calls // {}) | with_entries(.value = { module: ((.value.module // {}) | module_refs) }))
};
["name", "path", "arn", "policy", "assume_role_policy", "inline_policy", "managed_policy_arns", "permissions_boundary",
 "role", "user", "group", "policy_arn", "policy_arns", "role_name", "user_name", "group_name", "roles", "users", "groups"] as $iam
| ["policy", "access_policy", "access_policies"] as $docs
| {
  format_version, terraform_version,
  resource_changes: [ (.resource_changes // [])[] | select(.mode != "data")
    | if (.type | startswith("aws_iam_")) then
        { address, mode, type, name, index, module_address,
          change: { actions: .change.actions, before: (.change.before | keep_attrs($iam)), after: (.change.after | keep_attrs($iam)),
                    after_unknown: (.change.after_unknown | keep_attrs($iam)) } }
      elif ([.change.before, .change.after, .change.after_unknown] | map(select(type == "object") | keys[]) | any(. as $k | $docs | index($k)))
            or .type == "aws_lambda_permission" then
        { address, mode, type, name, index, module_address,
          change: { actions: .change.actions, before: (.change.before | keep_attrs($docs)), after: (.change.after | keep_attrs($docs)),
                    after_unknown: (.change.after_unknown | keep_attrs($docs)) } }
      else empty end ],
  configuration: { root_module: ((.configuration.root_module // {}) | module_refs) }
}
