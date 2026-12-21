# FAKE policy, made-up values only.
resource "aws_iam_policy" "escapes" {
  policy = <<-POLICY
    {"Sid": "say \"hi\"", "Path": "made\\up", "Note": "two\nlines"}
  POLICY
}
