resource "aws_s3_bucket" "insecure_bucket" {
  bucket = "my-insecure-test-bucket-xyz"
  acl    = "public-read"
}

