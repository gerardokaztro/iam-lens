# Configuración ficticia para un plan de prueba con cambios sobre un estado previo (terraform.tfstate, escrito a mano).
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

# Antes: s3:GetObject sobre b/reports/*. Ahora: s3:* sobre b/* y iam:PassRole sobre "*".
resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:*", Resource = "arn:aws:s3:::iam-lens-fixture/*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = "*" },
    ]
  })
}

# Antes: confiaba solo en EC2. Ahora: también en la raíz de otra cuenta.
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" },
      { Effect = "Allow", Principal = { AWS = "arn:aws:iam::999988887777:root" }, Action = "sts:AssumeRole" },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "app" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app.arn
}

# Antes: ec2:RunInstances con MFA. Ahora: sin la condición.
resource "aws_iam_role_policy" "app_inline" {
  name = "app-inline"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "ec2:RunInstances", Resource = "*" }]
  })
}

# aws_iam_role_policy.legacy (iam:* sobre "*") estaba en el estado y ya no está aquí: se borra.
