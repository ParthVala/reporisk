# FAKE fixture: made-up values only. The default must not be resolved.
variable "cidr" {
  default = "0.0.0.0/0"
}

resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = [var.cidr]
  }
}
