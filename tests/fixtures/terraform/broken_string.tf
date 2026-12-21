# FAKE file whose string is never closed.
resource "aws_security_group" "web" {
  name = "fake-web