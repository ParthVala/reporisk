# FAKE fixture: made-up values only.

resource "aws_security_group" "web" {
  name = "fake-web"
}

data "aws_iam_policy_document" "read" {
  version = "2012-10-17"
}
