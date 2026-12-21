# FAKE: made-up IAM policies that RR006 must report.

resource "aws_iam_policy" "jsonencoded" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::made-up-bucket/*" },
      { "Effect" = "Allow", "Action" = "*", "Resource" = "*" },
    ]
  })
}

resource "aws_iam_policy" "beside_unknown" {
  policy = <<EOT
{
  "Statement": [
    {"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "${var.arns["logs"]}"},
    {"Effect": "Allow", "Action": "*", "Resource": "*"}
  ]
}
EOT
}

resource "aws_iam_role_policy" "indented_heredoc" {
  role = "made-up-role"
  policy = <<-EOT
    {"Statement": {"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["${var.arns["logs"]}", "*"]}}
  EOT
}

resource "aws_iam_user_policy" "quoted_string" {
  user   = "made-up-user"
  policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": [\"*\"], \"Resource\": [\"*\"]}]}"
}

resource "aws_iam_group_policy" "two_on_one_line" {
  group  = "made-up-group"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }, { Effect = "Allow", Action = "*", Resource = "*" }] })
}

resource "aws_iam_role" "inline" {
  name = "made-up-role"

  inline_policy {
    name   = "reads"
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
  }

  inline_policy {
    name   = "everything"
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}

data "aws_iam_policy_document" "documented" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    actions   = ["logs:PutLogEvents"]
    resources = [var.arns["logs"]]
  }

  statement {
    actions   = ["s3:GetObject", "*"]
    resources = [var.arns["logs"], "*"]
  }
}
