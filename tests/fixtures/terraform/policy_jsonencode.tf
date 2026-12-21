# FAKE policy, made-up values only.
resource "aws_iam_policy" "encoded" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = "*"
        Condition = {
          NumericLessThan = { "s3:max-keys" = 10 }
          Bool            = { "aws:SecureTransport" = true }
        }
      },
      {
        Effect   = "Deny"
        Action   = "s3:DeleteBucket"
        Resource = "*"
      },
    ]
  })
}
