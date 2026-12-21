# FAKE fixture: made-up values only.
resource "aws_security_group" "web" {
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port = 22
    }
  }
}
