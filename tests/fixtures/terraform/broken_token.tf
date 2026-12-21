# FAKE file with a syntax error.
resource "aws_security_group" "web" {
  name = = "fake-web"
}
