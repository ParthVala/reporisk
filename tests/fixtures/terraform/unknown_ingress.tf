# FAKE fixture: made-up values only.
resource "aws_security_group" "web" {
  ingress = var.rules
}
