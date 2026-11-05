resource "aws_s3_bucket" "broken_bucket" {
  bucket = "syntax-error-bucket"
  acl    = "private"
  # Missing closing curly brace and broken quote
  broken_attr = "unclosed string

