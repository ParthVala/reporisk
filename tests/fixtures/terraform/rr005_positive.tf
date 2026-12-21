# FAKE: made-up resources. Every ingress rule here must be reported by RR005.
resource "aws_security_group" "ssh" {
  description = "password = MadeUpHunter2Value"

  ingress {
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["10.0.0.0/8", var.office, "0.0.0.0/0"]
  }
}

resource "aws_security_group" "everything" {
  ingress {
    protocol         = "-1"
    from_port        = 0
    to_port          = 0
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }

  ingress {
    protocol    = -1
    from_port   = var.from
    to_port     = var.to
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "ranges" {
  ingress = [
    { protocol = "TCP", from_port = "20", to_port = "25", ipv6_cidr_blocks = ["::/0"] },
    { protocol = 6, from_port = 0, to_port = 65535, cidr_blocks = ["0.0.0.0/0"] },
    { protocol = "udp", from_port = 3389, to_port = 3389, cidr_blocks = ["0.0.0.0/0"] },
    { protocol = "17", from_port = 22, to_port = 3389, cidr_blocks = ["0.0.0.0/0"] },
  ]
}

resource "aws_security_group_rule" "rdp" {
  type        = "ingress"
  protocol    = "tcp"
  from_port   = 3389
  to_port     = 3389
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_vpc_security_group_ingress_rule" "v4" {
  ip_protocol = "tcp"
  from_port   = 22
  to_port     = 22
  cidr_ipv4   = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "v6_all" {
  ip_protocol = "all"
  cidr_ipv6   = "::/0"
}
