# FAKE fixture: made-up values only.
resource "aws_security_group" "web" {
  # leading comment
  name = "fake-web" # trailing comment
  // slash comment
  ingress {
    /* block comment */
    from_port = 22
  }
}
