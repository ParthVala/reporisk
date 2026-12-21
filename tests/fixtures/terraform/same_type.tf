# FAKE fixture: made-up values only.
resource "aws_security_group" "first" {
  name = "fake-first"
}

data "aws_vpc" "between" {
  default = true
}

resource "aws_security_group" "second" {
  name = "fake-second"
  ingress {
    from_port = 22
  }
}


resource "aws_security_group" "third" {
  name = "fake-third"
}
