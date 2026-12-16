# FAKE fixture: made-up values only.
resource "aws_fake_thing" "values" {
  from_var      = var.x
  from_template = "${var.x}"
  from_partial  = "prefix-${var.x}"
  from_local    = local.x
  from_resource = aws_x.y.id
  plain         = "10.0.0.0/8"
  number        = 22
  flag          = true
}
