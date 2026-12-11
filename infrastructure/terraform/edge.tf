# =============================================================================
# Edge key swapper
# Lambda@Edge viewer-request function. Product CloudFront distributions
# associate the published version below; see edge/swapper.mjs.
# Lambda@Edge takes no environment variables, so edge/config.json carries the
# token endpoint URL.
# =============================================================================

data "aws_iam_policy_document" "edge_assume" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com", "edgelambda.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "edge_swapper" {
  name               = "${local.prefix}-edge-swapper"
  assume_role_policy = data.aws_iam_policy_document.edge_assume.json
}

resource "aws_iam_role_policy_attachment" "edge_swapper_basic" {
  role       = aws_iam_role.edge_swapper.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "archive_file" "edge_swapper" {
  type        = "zip"
  output_path = "${path.module}/.build/edge-swapper.zip"

  source {
    content  = file("${path.module}/../../edge/swapper.mjs")
    filename = "swapper.mjs"
  }
  source {
    content  = file("${path.module}/../../edge/config.json")
    filename = "config.json"
  }
}

resource "aws_lambda_function" "edge_swapper" {
  function_name    = "${local.prefix}-edge-swapper"
  role             = aws_iam_role.edge_swapper.arn
  runtime          = "nodejs24.x"
  handler          = "swapper.handler"
  filename         = data.archive_file.edge_swapper.output_path
  source_code_hash = data.archive_file.edge_swapper.output_base64sha256
  memory_size      = 128
  timeout          = 5
  # CloudFront associates a numbered version, never $LATEST.
  publish = true
}

# Cross-repo contract: product distributions associate this version.
resource "aws_ssm_parameter" "edge_swapper_arn" {
  name  = "/${local.prefix}/edge-swapper/qualified-arn"
  type  = "String"
  value = aws_lambda_function.edge_swapper.qualified_arn
}
