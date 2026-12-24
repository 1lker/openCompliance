data "oci_identity_region_subscriptions" "home" {
  tenancy_id = var.tenancy_ocid
  filter {
    name   = "is_home_region"
    values = [true]
  }
}

data "oci_identity_availability_domains" "all" {
  compartment_id = var.tenancy_ocid
}

data "oci_objectstorage_namespace" "this" {
  compartment_id = var.tenancy_ocid
}

data "oci_core_images" "ubuntu" {
  compartment_id           = var.tenancy_ocid
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04"
  shape                    = var.shape
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

locals {
  home_region = data.oci_identity_region_subscriptions.home.region_subscriptions[0].region_name
  ads         = data.oci_identity_availability_domains.all.availability_domains
  ad          = local.ads[min(var.availability_domain_number, length(local.ads)) - 1].name
  flex        = endswith(var.shape, ".Flex")
  has_ssh     = trimspace(var.ssh_public_key) != ""
  # Without a domain the server finds its address itself and uses <address>.sslip.io.
  domain_setting = var.domain
  ip_address     = var.reserved_public_ip ? oci_core_public_ip.app[0].ip_address : oci_core_instance.server.public_ip
  shown_domain   = var.domain != "" ? var.domain : "${replace(local.ip_address, ".", "-")}.sslip.io"
  backups        = !var.demo
  par_url        = local.backups ? "https://objectstorage.${var.region}.oraclecloud.com${oci_objectstorage_preauthrequest.backups[0].access_uri}" : ""
}

resource "oci_core_vcn" "main" {
  compartment_id = var.compartment_ocid
  cidr_blocks    = ["10.40.0.0/16"]
  display_name   = var.name
  dns_label      = "oc"
}

resource "oci_core_internet_gateway" "main" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = var.name
}

resource "oci_core_route_table" "main" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = var.name
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.main.id
  }
}

# 80 answers Let's Encrypt; the app is served only on 443.
resource "oci_core_security_list" "web" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${var.name}-web"
  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }
  dynamic "ingress_security_rules" {
    for_each = concat([80, 443], local.has_ssh ? [22] : [])
    content {
      protocol = "6"
      source   = ingress_security_rules.value == 22 ? var.ssh_source_cidr : "0.0.0.0/0"
      tcp_options {
        min = ingress_security_rules.value
        max = ingress_security_rules.value
      }
    }
  }
}

resource "oci_core_subnet" "main" {
  compartment_id    = var.compartment_ocid
  vcn_id            = oci_core_vcn.main.id
  cidr_block        = "10.40.1.0/24"
  display_name      = var.name
  dns_label         = "app"
  route_table_id    = oci_core_route_table.main.id
  security_list_ids = [oci_core_security_list.web.id]
}

# Nightly backups go in through a write-only pre-authenticated request: the server can add backups,
# never list, read or delete them, and versioning keeps anything it replaces. The bucket deletes them after backup_retention_days.
resource "oci_objectstorage_bucket" "backups" {
  count          = local.backups ? 1 : 0
  compartment_id = var.compartment_ocid
  namespace      = data.oci_objectstorage_namespace.this.namespace
  name           = "${var.name}-backups"
  access_type    = "NoPublicAccess"
  # A write that replaces a backup keeps the old one as a previous version.
  versioning = "Enabled"
}

resource "oci_objectstorage_preauthrequest" "backups" {
  count        = local.backups ? 1 : 0
  namespace    = data.oci_objectstorage_namespace.this.namespace
  bucket       = oci_objectstorage_bucket.backups[0].name
  name         = "${var.name}-server-writes-backups"
  access_type  = "AnyObjectWrite"
  time_expires = timeadd(timestamp(), "87600h")
  lifecycle {
    ignore_changes = [time_expires]
  }
}

# Object Storage needs this permission to delete expired backups for the lifecycle rule.
resource "oci_identity_policy" "lifecycle" {
  count          = local.backups ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${var.name}-backup-lifecycle"
  description    = "Lets Object Storage delete expired Open Compliance backups"
  statements     = ["Allow service objectstorage-${var.region} to manage object-family in compartment id ${var.compartment_ocid}"]
}

resource "oci_objectstorage_object_lifecycle_policy" "backups" {
  count     = local.backups ? 1 : 0
  namespace = data.oci_objectstorage_namespace.this.namespace
  bucket    = oci_objectstorage_bucket.backups[0].name
  rules {
    name        = "expire-backups"
    action      = "DELETE"
    is_enabled  = true
    target      = "objects"
    time_amount = var.backup_retention_days
    time_unit   = "DAYS"
  }
  rules {
    name        = "expire-replaced-backups"
    action      = "DELETE"
    is_enabled  = true
    target      = "previous-object-versions"
    time_amount = var.backup_retention_days
    time_unit   = "DAYS"
  }
  depends_on = [oci_identity_policy.lifecycle]
}

resource "oci_core_instance" "server" {
  compartment_id      = var.compartment_ocid
  availability_domain = local.ad
  display_name        = var.name
  shape               = var.shape

  dynamic "shape_config" {
    for_each = local.flex ? [1] : []
    content {
      ocpus         = var.ocpus
      memory_in_gbs = var.memory_gb
    }
  }

  source_details {
    source_type             = "image"
    source_id               = data.oci_core_images.ubuntu.images[0].id
    boot_volume_size_in_gbs = 50
  }

  create_vnic_details {
    subnet_id = oci_core_subnet.main.id
    # With a reserved address, it takes the place of an ephemeral one below.
    assign_public_ip = tostring(!var.reserved_public_ip)
  }

  metadata = merge(
    {
      user_data = base64encode(templatefile("${path.module}/cloud-init.sh.tftpl", {
        cloud         = "oracle"
        domain        = local.domain_setting
        trust_domain  = var.trust_center_domain
        admin_email   = var.admin_email
        image         = var.image
        version       = var.version_tag
        repository    = var.repository
        ref           = var.repository_ref
        data_device   = var.create_data_volume ? "/dev/oracleoci/oraclevdb" : ""
        backup_target = local.par_url
        auto_update   = tostring(var.auto_update)
        acme_staging  = tostring(var.acme_staging)
        demo          = tostring(var.demo)
        # An image of your own carries no signature of this project.
        verify_image = tostring(var.image == "ghcr.io/1lker/opencompliance")
      }))
    },
    local.has_ssh ? { ssh_authorized_keys = var.ssh_public_key } : {},
  )

  lifecycle {
    # A newer Ubuntu image or changed settings must not replace a running server.
    ignore_changes = [source_details[0].source_id, metadata]
  }
}

data "oci_core_vnic_attachments" "server" {
  count          = var.reserved_public_ip ? 1 : 0
  compartment_id = var.compartment_ocid
  instance_id    = oci_core_instance.server.id
}

data "oci_core_private_ips" "server" {
  count   = var.reserved_public_ip ? 1 : 0
  vnic_id = data.oci_core_vnic_attachments.server[0].vnic_attachments[0].vnic_id
}

resource "oci_core_public_ip" "app" {
  count          = var.reserved_public_ip ? 1 : 0
  compartment_id = var.compartment_ocid
  lifetime       = "RESERVED"
  display_name   = var.name
  private_ip_id  = data.oci_core_private_ips.server[0].private_ips[0].id
}

# Database, evidence, secrets and certificates. It outlives the server. Without it they stay on
# the boot volume.
resource "oci_core_volume" "data" {
  count               = var.create_data_volume ? 1 : 0
  compartment_id      = var.compartment_ocid
  availability_domain = local.ad
  display_name        = "${var.name}-data"
  size_in_gbs         = var.data_volume_gb
}

resource "oci_core_volume_attachment" "data" {
  count           = var.create_data_volume ? 1 : 0
  attachment_type = "paravirtualized"
  instance_id     = oci_core_instance.server.id
  volume_id       = oci_core_volume.data[0].id
  device          = "/dev/oracleoci/oraclevdb"
}
