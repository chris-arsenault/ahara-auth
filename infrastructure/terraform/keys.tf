# =============================================================================
# API keys
# Keys are stored by id with the SHA-256 of their secret. The token endpoint
# signs 15-minute JWTs with the KMS key; the ALB checks them against the JWKS
# the account API serves at /.well-known/jwks.json.
# =============================================================================

resource "aws_dynamodb_table" "api_keys" {
  name         = "${local.prefix}-api-keys"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  attribute {
    name = "ownerUsername"
    type = "S"
  }

  attribute {
    name = "createdAt"
    type = "N"
  }

  global_secondary_index {
    name            = "by-owner"
    hash_key        = "ownerUsername"
    range_key       = "createdAt"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true
}

data "aws_iam_policy_document" "key_signing" {
  statement {
    sid       = "AccountAdministers"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

# ALB jwt-validation accepts RS256 with 2048-bit keys only.
resource "aws_kms_key" "key_signing" {
  description              = "Signs JWTs issued for Ahara API keys"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_2048"
  deletion_window_in_days  = 30
  policy                   = data.aws_iam_policy_document.key_signing.json
}

resource "aws_kms_alias" "key_signing" {
  name          = "alias/${local.prefix}-key-signing"
  target_key_id = aws_kms_key.key_signing.key_id
}
