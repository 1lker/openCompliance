data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ec2_instance_type" "server" {
  instance_type = var.instance_type
}

locals {
  arch   = contains(data.aws_ec2_instance_type.server.supported_architectures, "arm64") ? "arm64" : "amd64"
  domain = var.domain != "" ? var.domain : "${replace(aws_eip.app.public_ip, ".", "-")}.sslip.io"
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/${local.arch}/hvm/ebs-gp3/ami-id"
}

# One server behind a security group; flow logs would add CloudWatch cost for little gain here.
#trivy:ignore:AWS-0178
resource "aws_vpc" "main" {
  cidr_block           = "10.30.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = var.name }
}

resource "aws_subnet" "main" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.30.1.0/24"
  availability_zone = data.aws_availability_zones.available.names[0]
  tags              = { Name = var.name }
}

resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "main" {
  subnet_id      = aws_subnet.main.id
  route_table_id = aws_route_table.main.id
}

# 80 answers Let's Encrypt; the app is served only on 443. No SSH: use Session Manager.
resource "aws_security_group" "web" {
  name        = "${var.name}-web"
  description = "Open Compliance HTTPS and the Lets Encrypt challenge"
  vpc_id      = aws_vpc.main.id
  # Public on purpose: this is the web server. nosemgrep silences "allows public ingress" here.
  ingress { # nosemgrep
    description = "Lets Encrypt HTTP-01 challenge and the redirect to HTTPS"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress { # nosemgrep
    description = "Open Compliance over HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # The server needs outbound HTTPS to many hosts: packages, the image registry, Let's Encrypt and S3.
  #trivy:ignore:AWS-0104
  egress {
    description = "Outbound HTTPS to packages, the image registry, Lets Encrypt and S3"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_eip" "app" {
  domain     = "vpc"
  tags       = { Name = var.name }
  depends_on = [aws_internet_gateway.main]
}

# Nightly backups. The server may only add objects; the bucket deletes them after
# backup_retention_days. `terraform destroy` stops at a bucket that still holds backups.
resource "aws_s3_bucket" "backups" {
  bucket_prefix = "${var.name}-backups-"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3 encryption; a customer managed KMS key adds cost and a key to look after.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# A write that replaces a backup keeps the old one as a previous version.
resource "aws_s3_bucket_versioning" "backups" {
  bucket = aws_s3_bucket.backups.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "backups" {
  bucket     = aws_s3_bucket.backups.id
  depends_on = [aws_s3_bucket_versioning.backups]
  rule {
    id     = "expire-backups"
    status = "Enabled"
    filter {}
    expiration {
      days = var.backup_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = var.backup_retention_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 2
    }
  }
}

resource "aws_s3_bucket_policy" "backups" {
  bucket = aws_s3_bucket.backups.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "RequireTls"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.backups.arn, "${aws_s3_bucket.backups.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.backups]
}

data "aws_partition" "current" {}

resource "aws_iam_role" "server" {
  name_prefix = "${var.name}-server-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.server.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "backups" {
  name = "add-backups"
  role = aws_iam_role.server.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:PutObject", "s3:AbortMultipartUpload"], Resource = "${aws_s3_bucket.backups.arn}/*" }]
  })
}

resource "aws_iam_instance_profile" "server" {
  name_prefix = "${var.name}-server-"
  role        = aws_iam_role.server.name
}

# Database, evidence, secrets and certificates. It outlives the server.
resource "aws_ebs_volume" "data" {
  availability_zone = aws_subnet.main.availability_zone
  size              = var.data_volume_gb
  type              = "gp3"
  encrypted         = true
  tags              = { Name = "${var.name}-data" }
}

resource "aws_instance" "server" {
  ami                    = data.aws_ssm_parameter.ubuntu.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.main.id
  vpc_security_group_ids = [aws_security_group.web.id]
  # Reaches the internet at first boot, before the Elastic IP is associated.
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.server.name
  tags                        = { Name = var.name }

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 20
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = templatefile("${path.module}/cloud-init.sh.tftpl", {
    cloud         = "aws"
    domain        = local.domain
    trust_domain  = var.trust_center_domain
    admin_email   = var.admin_email
    image         = var.image
    version       = var.version_tag
    repository    = var.repository
    ref           = var.repository_ref
    data_device   = "/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_${replace(aws_ebs_volume.data.id, "-", "")}"
    backup_target = "s3://${aws_s3_bucket.backups.bucket}"
    auto_update   = tostring(var.auto_update)
    acme_staging  = tostring(var.acme_staging)
    demo          = tostring(var.demo)
    # An image of your own carries no signature of this project.
    verify_image = tostring(var.image == "ghcr.io/1lker/opencompliance")
  })

  lifecycle {
    # A newer Ubuntu image or changed settings must not replace a running server.
    ignore_changes = [ami, user_data]
  }

  depends_on = [aws_route_table_association.main, aws_iam_role_policy.backups]
}

resource "aws_eip_association" "app" {
  allocation_id = aws_eip.app.id
  instance_id   = aws_instance.server.id
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.server.id
}

resource "aws_route53_record" "app" {
  count   = var.hosted_zone_id != "" && var.domain != "" ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = var.domain
  type    = "A"
  ttl     = 300
  records = [aws_eip.app.public_ip]
}

resource "aws_route53_record" "trust" {
  count   = var.hosted_zone_id != "" && var.trust_center_domain != "" ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = var.trust_center_domain
  type    = "A"
  ttl     = 300
  records = [aws_eip.app.public_ip]
}
