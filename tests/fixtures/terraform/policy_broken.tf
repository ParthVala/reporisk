# FAKE policy with a missing closing bracket.
resource "aws_iam_policy" "broken" {
  policy = <<POLICY
{
  "Statement": [{"Effect": "Allow", "Action": "*"
}
POLICY
}
