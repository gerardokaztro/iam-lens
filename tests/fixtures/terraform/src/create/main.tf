# Configuración ficticia para generar un plan de prueba (solo crea recursos). No se aplica nunca.
# Regenerar: tests/fixtures/terraform/generate.sh
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

variable "db_password" {
  type      = string
  sensitive = true
  default   = "no-es-un-secreto-real"
}

# Rol de CI: confía en Lambda; política inline con PassRole + Lambda (ruta lambda-001).
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ci" {
  name               = "ci-deploy"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "ci" {
  statement {
    sid       = "PassAnyRole"
    actions   = ["iam:PassRole"]
    resources = ["*"]
  }
  statement {
    actions   = ["lambda:CreateFunction", "lambda:InvokeFunction"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ci" {
  name   = "ci-inline"
  role   = aws_iam_role.ci.name
  policy = data.aws_iam_policy_document.ci.json
}

# Política administrada nueva, adjunta al rol: su ARN se conoce recién al aplicar.
resource "aws_iam_policy" "ci_extra" {
  name = "ci-extra"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:CreatePolicyVersion"], Resource = "*" }]
  })
}

resource "aws_iam_role_policy_attachment" "ci_extra" {
  role       = aws_iam_role.ci.name
  policy_arn = aws_iam_policy.ci_extra.arn
}

# Rol que confía en la raíz de otra cuenta, con AdministratorAccess.
resource "aws_iam_role" "partner" {
  name = "partner-admin"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::999988887777:root" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "partner_admin" {
  role       = aws_iam_role.partner.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Usuario y grupo con políticas inline.
resource "aws_iam_user" "ana" {
  name = "ana"
}

resource "aws_iam_user_policy" "ana" {
  name = "ana-keys"
  user = aws_iam_user.ana.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:CreateAccessKey", Resource = "*", Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } } }]
  })
}

resource "aws_iam_group" "ops" {
  name = "ops"
}

resource "aws_iam_group_policy" "ops" {
  name  = "ops-ec2"
  group = aws_iam_group.ops.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["ec2:RunInstances", "iam:PassRole"], Resource = "*" }]
  })
}

# Bucket y su política (resource policy: se lista, no se evalúa).
resource "aws_s3_bucket" "data" {
  bucket = "iam-lens-fixture-data"
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.data.arn}/*" }]
  })
}

# Política cuyo documento depende de un valor que se conoce al aplicar (el ARN del bucket).
resource "aws_iam_policy" "reader" {
  name = "data-reader"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.data.arn}/*" }]
  })
}

# Valor sensible en un recurso que no es de IAM: IAM Lens no lo lee ni lo muestra.
resource "aws_ssm_parameter" "db" {
  name  = "/app/db-password"
  type  = "SecureString"
  value = var.db_password
}

# Módulo con un rol de solo lectura.
module "reports" {
  source = "./modules/role"
  name   = "reports-reader"
}
