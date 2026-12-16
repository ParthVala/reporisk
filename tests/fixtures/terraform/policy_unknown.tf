# FAKE policies that can't be read without evaluating Terraform.
resource "aws_iam_policy" "local_ref" {
  policy = jsonencode(local.p)
}

resource "aws_iam_policy" "merged" {
  policy = jsonencode(merge({ Version = "2012-10-17" }, local.p))
}

resource "aws_iam_policy" "data_ref" {
  policy = data.aws_iam_policy_document.x.json
}

resource "aws_iam_policy" "var_ref" {
  policy = var.policy
}
