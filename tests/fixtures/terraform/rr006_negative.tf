# FAKE: made-up IAM policies that RR006 must not report.

# Service wildcards are not reported in v1.
resource "aws_iam_policy" "service_wildcards" {
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = "iam:*", Resource = "*" },
      { Effect = "Allow", Action = ["s3:*"], Resource = "*" },
    ]
  })
}

resource "aws_iam_policy" "near_misses" {
  policy = jsonencode({
    Statement = [
      { Effect = "Deny", Action = "*", Resource = "*" },
      { Effect = "allow", Action = "*", Resource = "*" },
      { Action = "*", Resource = "*" },
      { Effect = "Allow", NotAction = "*", Resource = "*" },
      { Effect = "Allow", Action = "*", NotResource = "*" },
      { Effect = "Allow", Action = "*", Resource = "arn:aws:s3:::made-up-bucket/*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "*" },
    ]
  })
}

resource "aws_iam_policy" "unknown_values" {
  policy = <<EOT
{
  "Statement": [
    {"Effect": "${var.effect}", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": "${var.arns["logs"]}", "Resource": "*"},
    {"Effect": "Allow", "Action": "*", "Resource": ["${var.arns["logs"]}"]}
  ]
}
EOT
}

resource "aws_iam_policy" "unknown_policy" {
  policy = data.aws_iam_policy_document.near_misses.json
}

resource "aws_iam_policy" "unknown_local" {
  policy = jsonencode(local.policy)
}

# A trust policy says who may assume the role, not what the role may do.
resource "aws_iam_role" "trust_only" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}

# Not an IAM identity policy.
resource "aws_s3_bucket_policy" "bucket" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}

data "aws_iam_policy_document" "near_misses" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    effect    = var.effect
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    actions   = var.actions
    resources = ["*"]
  }

  statement {
    not_actions = ["*"]
    resources   = ["*"]
  }

  statement {
    actions   = ["s3:*", "iam:*"]
    resources = ["*"]
  }

  dynamic "statement" {
    for_each = var.statements
    content {
      actions   = ["*"]
      resources = ["*"]
    }
  }
}
