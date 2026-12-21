# FAKE file whose block is never closed.
resource "aws_security_group" "web" {
  name = "fake-web"
