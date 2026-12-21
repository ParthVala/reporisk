# FAKE policies with quotes, brackets or braces inside `${...}`, made-up values only.
resource "aws_iam_policy" "index_heredoc" {
  policy = <<POLICY
{
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${var.arns["logs"]}"}
  ]
}
POLICY
}

resource "aws_iam_policy" "index_indented" {
  policy = <<-POLICY
    {
      "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${var.arns["logs"]}"}
      ]
    }
  POLICY
}

resource "aws_iam_policy" "index_quoted" {
  policy = "{\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"*\"}, {\"Effect\": \"Allow\", \"Action\": \"s3:GetObject\", \"Resource\": \"${var.arns["logs"]}\"}]}"
}

resource "aws_iam_policy" "braces_heredoc" {
  policy = <<POLICY
{
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${lookup({a = "x}y"}, "a")}"}
  ]
}
POLICY
}

resource "aws_iam_policy" "braces_indented" {
  policy = <<-POLICY
    {
      "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${lookup({a = "x}y"}, "a")}"}
      ]
    }
  POLICY
}

resource "aws_iam_policy" "nested_interpolation" {
  policy = <<POLICY
{
  "Statement": [
    {"Effect": "Allow", "Action": "*", "Resource": "*"},
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "${format("%s", "${var.arns["logs"]}")}"}
  ]
}
POLICY
}

resource "aws_iam_policy" "star_inside" {
  policy = <<POLICY
{"Statement": [{"Effect": "Allow", "Action": "${var.admin ? "*" : "s3:GetObject"}", "Resource": "*"}]}
POLICY
}

resource "aws_iam_policy" "two_keys" {
  policy = <<POLICY
{"${var.first}": "one", "${var.second}": "two"}
POLICY
}

resource "aws_iam_policy" "unclosed_heredoc" {
  policy = <<POLICY
{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "${var.arn"}]}
POLICY
}

resource "aws_iam_policy" "unclosed_indented" {
  policy = <<-POLICY
    {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "${var.arn"}]}
  POLICY
}
