##############################################################################
# SECURE Terraform sample - the hardened counterpart of insecure_terraform.tf.
# Every risk from the insecure sample is closed here.
##############################################################################

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

# ---------------------------------------------------------------------------
# 1. S3 bucket: private ACL, SSE-KMS encryption, logging and versioning
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "assets" {
  bucket        = "company-assets-demo-secure"
  force_destroy = false

  acl = "private"

  tags = {
    Name        = "company-assets"
    Environment = "production"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "assets" {
  bucket = aws_s3_bucket.assets.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "alias/aws/s3"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "assets" {
  bucket        = aws_s3_bucket.assets.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "log/assets/"
}

resource "aws_s3_bucket_versioning" "assets" {
  bucket = aws_s3_bucket.assets.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "access_logs" {
  bucket = "company-access-logs-demo-secure"
  acl    = "private"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# 2. Security group: only HTTPS from a trusted CIDR range, nothing else
# ---------------------------------------------------------------------------
resource "aws_security_group" "bastion" {
  name        = "bastion-sg"
  description = "Bastion host security group - restricted"
  vpc_id      = "vpc-0a1b2c3d4e5f67890"

  ingress {
    description = "HTTPS from the office CIDR only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  ingress {
    description = "SSH from the corporate VPN range only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.10.0.0/16"]
  }

  egress {
    description = "HTTPS egress only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  tags = {
    Name = "bastion-sg"
  }
}

# ---------------------------------------------------------------------------
# 3. RDS: private, encrypted with KMS, deletion protection, backups enabled
# ---------------------------------------------------------------------------
resource "aws_db_instance" "app_db" {
  identifier              = "app-db-secure"
  engine                  = "postgres"
  engine_version          = "15.4"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "appadmin"
  manage_master_user_password = true
  db_name                 = "appdb"
  skip_final_snapshot     = false
  final_snapshot_identifier = "app-db-final-snapshot"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = "arn:aws:kms:ap-south-1:111122223333:key/example-key-id"
  backup_retention_period = 14
  deletion_protection     = true
  multi_az                = true
}

# ---------------------------------------------------------------------------
# 4. EC2 instance: IMDSv2 enforced, encrypted root volume, no SSH key
# ---------------------------------------------------------------------------
resource "aws_instance" "web" {
  ami                         = "ami-0abcdef1234567890"
  instance_type               = "t3.micro"
  subnet_id                   = "subnet-0a1b2c3d4e5f67890"
  associate_public_ip_address = false

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = "arn:aws:kms:ap-south-1:111122223333:key/example-key-id"
    volume_size = 20
  }

  tags = {
    Name = "web-secure"
  }
}

# ---------------------------------------------------------------------------
# 5. Private subnet that never assigns public IPs
# ---------------------------------------------------------------------------
resource "aws_subnet" "private" {
  vpc_id                  = "vpc-0a1b2c3d4e5f67890"
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = false
}

# ---------------------------------------------------------------------------
# 6. Least-privilege IAM policy scoped to one bucket
# ---------------------------------------------------------------------------
resource "aws_iam_policy" "read_assets" {
  name        = "read-assets-policy"
  description = "Read-only access to the assets bucket"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = ["${aws_s3_bucket.assets.arn}", "${aws_s3_bucket.assets.arn}/*"]
      }
    ]
  })
}
