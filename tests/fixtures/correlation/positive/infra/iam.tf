# FAKE: a made-up policy that allows every action on every resource.

resource "aws_iam_policy" "made_up_admin" {
  name = "made-up-admin"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
