# FAKE fixture: made-up values only.
resource "aws_security_group" "single" {
  ingress {
    from_port = 22
  }
}

resource "aws_security_group" "several" {
  ingress {
    from_port = 22
  }
  ingress {
    from_port = 3389
  }
}

resource "aws_security_group" "attribute" {
  ingress = [{ from_port = 22 }, { from_port = 443 }]
}
