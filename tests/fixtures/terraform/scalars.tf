# FAKE fixture: made-up values only.
resource "aws_db_instance" "db" {
  engine              = "postgres"
  port                = 22
  publicly_accessible = true
  multi_az            = false
}
