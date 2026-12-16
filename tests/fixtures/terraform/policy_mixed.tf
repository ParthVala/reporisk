# FAKE policies: a literal Action "*" in one statement, an unknown ARN in another.
resource "aws_iam_policy" "heredoc" {
  policy = <<POLICY
{
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${var.arn}"}
  ]
}
POLICY
}

resource "aws_iam_policy" "indented" {
  policy = <<-POLICY
    {
      "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${var.arn}"}
      ]
    }
  POLICY
}

resource "aws_iam_policy" "quoted" {
  policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"*\"}, {\"Effect\": \"Allow\", \"Action\": \"s3:GetObject\", \"Resource\": \"${var.arn}\"}]}"
}

resource "aws_iam_policy" "encoded" {
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = "*", Resource = "*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = var.arn },
    ]
  })
}
