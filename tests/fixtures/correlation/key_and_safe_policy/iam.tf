# FAKE: a made-up policy that reads objects from one bucket only.

resource "aws_iam_policy" "made_up_reader" {
  name = "made-up-reader"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::made-up-bucket/*" },
    ]
  })
}
