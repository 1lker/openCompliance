# An example for `oc check plan`. The settings are wrong on purpose, so do not copy or apply them.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = "eu-central-1"
}

# New with this change: the database gets a public address.
# There before: its backups are kept for three days only.
resource "aws_db_instance" "orders" {
  identifier                  = "orders"
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
  publicly_accessible         = true
  backup_retention_period     = 3
  skip_final_snapshot         = true
}

# Repaired by this change: the key is rotated from now on.
resource "aws_kms_key" "orders" {
  description         = "Orders"
  enable_key_rotation = true
}

resource "aws_security_group" "admin" {
  name = "admin"
}

resource "aws_eip" "office" {}

# Cannot be decided: the address is known only once the change is applied.
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.admin.id
  description       = "SSH from the office"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "${aws_eip.office.public_ip}/32"
}

# In order: everybody may reach the website.
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.admin.id
  description       = "HTTPS from everywhere"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
