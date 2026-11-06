##############################################################################
# INSECURE Terraform sample - intentionally vulnerable, DO NOT DEPLOY.
# Demonstrates: public S3 bucket, security group open to 0.0.0.0/0,
# unencrypted + publicly accessible RDS instance.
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
# 1. S3 bucket: public-read ACL, no encryption, no logging, no versioning
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "assets" {
  bucket        = "company-assets-demo-insecure"
  force_destroy = true

  acl = "public-read"

  tags = {
    Name        = "company-assets"
    Environment = "demo"
  }
}

# ---------------------------------------------------------------------------
# 2. Security group: SSH, RDP and everything else open to the whole internet
# ---------------------------------------------------------------------------
resource "aws_security_group" "bastion" {
  name        = "bastion-sg"
  description = "Bastion host security group"
  vpc_id      = "vpc-0a1b2c3d4e5f67890"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "All traffic from anywhere"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0", "::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "bastion-sg"
  }
}

# ---------------------------------------------------------------------------
# 3. RDS: publicly accessible, storage not encrypted, no deletion protection
# ---------------------------------------------------------------------------
resource "aws_db_instance" "app_db" {
  identifier              = "app-db-insecure"
  engine                  = "postgres"
  engine_version          = "15.4"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "appadmin"
  password                = "SuperSecret123!"
  db_name                 = "appdb"
  skip_final_snapshot     = true
  publicly_accessible     = true
  storage_encrypted       = false
  backup_retention_period = 0
  deletion_protection     = false
}

# ---------------------------------------------------------------------------
# 4. EC2 instance without IMDSv2 or encrypted root volume
# ---------------------------------------------------------------------------
resource "aws_instance" "web" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "t3.micro"
  subnet_id     = "subnet-0a1b2c3d4e5f67890"
  key_name      = "demo-key"

  tags = {
    Name = "web-insecure"
  }
}

# ---------------------------------------------------------------------------
# 5. Internet-facing subnet that auto-assigns public IPs
# ---------------------------------------------------------------------------
resource "aws_subnet" "public" {
  vpc_id                  = "vpc-0a1b2c3d4e5f67890"
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
}
