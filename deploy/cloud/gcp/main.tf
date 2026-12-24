locals {
  free_regions = ["us-west1", "us-central1", "us-east1"]
  machine_type = var.free_tier ? "e2-micro" : var.machine_type
  disk_type    = var.free_tier ? "pd-standard" : "pd-balanced"
  boot_disk_gb = var.free_tier ? 10 : 20
  data_disk_gb = var.free_tier ? 20 : var.data_disk_gb
  zone         = data.google_compute_zones.available.names[0]
  domain       = var.domain != "" ? var.domain : "${replace(google_compute_address.app.address, ".", "-")}.sslip.io"
  services     = concat(["compute.googleapis.com", "storage.googleapis.com", "iap.googleapis.com"], var.dns_zone != "" ? ["dns.googleapis.com"] : [])
  labels       = { app = "opencompliance" }
}

resource "google_project_service" "required" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

data "google_compute_zones" "available" {
  region     = var.region
  status     = "UP"
  depends_on = [google_project_service.required]
}

data "google_compute_image" "ubuntu" {
  project    = "ubuntu-os-cloud"
  family     = "ubuntu-2404-lts-amd64"
  depends_on = [google_project_service.required]
}

resource "google_compute_network" "main" {
  name                    = var.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.required]
}

# One server behind the firewall; subnet flow logs would add cost for little gain here.
#trivy:ignore:GCP-0076
resource "google_compute_subnetwork" "main" {
  name          = var.name
  network       = google_compute_network.main.id
  region        = var.region
  ip_cidr_range = "10.20.0.0/24"
}

resource "google_compute_firewall" "web" {
  name          = "${var.name}-web"
  network       = google_compute_network.main.id
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  target_tags   = [var.name]
  # 80 answers Let's Encrypt; the app itself is served only on 443.
  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
}

resource "google_compute_firewall" "ssh" {
  count         = length(var.ssh_source_ranges) > 0 ? 1 : 0
  name          = "${var.name}-ssh"
  network       = google_compute_network.main.id
  direction     = "INGRESS"
  source_ranges = var.ssh_source_ranges
  target_tags   = [var.name]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_address" "app" {
  name       = var.name
  region     = var.region
  depends_on = [google_project_service.required]
}

resource "google_service_account" "server" {
  account_id   = "${var.name}-server"
  display_name = "Open Compliance server"
  depends_on   = [google_project_service.required]
}

resource "google_project_iam_member" "server" {
  for_each = toset(["roles/logging.logWriter", "roles/monitoring.metricWriter"])
  project  = var.project_id
  role     = each.value
  member   = google_service_account.server.member
}

resource "random_id" "bucket" {
  byte_length = 3
}

# Nightly backups. The server may add objects and read them, never delete or overwrite them; the
# bucket deletes them after backup_retention_days. Deleting the stack keeps a bucket with backups.
# Access logs would need a second bucket; the server account can only add and read objects.
#trivy:ignore:GCP-0077
resource "google_storage_bucket" "backups" {
  name                        = "${var.name}-backups-${random_id.bucket.hex}"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels
  versioning {
    enabled = true
  }
  lifecycle_rule {
    condition {
      age = var.backup_retention_days
    }
    action {
      type = "Delete"
    }
  }
  lifecycle_rule {
    condition {
      days_since_noncurrent_time = var.backup_retention_days
    }
    action {
      type = "Delete"
    }
  }
  depends_on = [google_project_service.required]
}

resource "google_storage_bucket_iam_member" "server" {
  for_each = toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])
  bucket   = google_storage_bucket.backups.name
  role     = each.value
  member   = google_service_account.server.member
}

# Database, evidence, secrets and certificates. It outlives the server: replace the server and the
# new one picks the data up again.
resource "google_compute_disk" "data" {
  name   = "${var.name}-data"
  zone   = local.zone
  type   = local.disk_type
  size   = local.data_disk_gb
  labels = local.labels
}

resource "google_compute_instance" "server" {
  name                      = var.name
  zone                      = local.zone
  machine_type              = local.machine_type
  tags                      = [var.name]
  labels                    = local.labels
  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = data.google_compute_image.ubuntu.self_link
      size  = local.boot_disk_gb
      type  = local.disk_type
    }
  }

  attached_disk {
    source      = google_compute_disk.data.id
    device_name = "opencompliance-data"
  }

  # A web server: it answers on its own public address.
  #trivy:ignore:GCP-0031
  network_interface {
    subnetwork = google_compute_subnetwork.main.id
    access_config {
      nat_ip = google_compute_address.app.address
    }
  }

  service_account {
    email  = google_service_account.server.email
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
    user-data = templatefile("${path.module}/cloud-init.sh.tftpl", {
      cloud         = "gcp"
      domain        = local.domain
      trust_domain  = var.trust_center_domain
      admin_email   = var.admin_email
      image         = var.image
      version       = var.version_tag
      repository    = var.repository
      ref           = var.repository_ref
      data_device   = "/dev/disk/by-id/google-opencompliance-data"
      backup_target = "gs://${google_storage_bucket.backups.name}"
      auto_update   = tostring(var.auto_update)
      acme_staging  = tostring(var.acme_staging)
      demo          = tostring(var.demo)
      # An image of your own carries no signature of this project.
      verify_image = tostring(var.image == "ghcr.io/1lker/opencompliance")
    })
  }

  lifecycle {
    # A newer Ubuntu image or changed settings must not replace a running server. Change settings on
    # the server (see deploy/cloud/README.md) or replace it on purpose.
    ignore_changes = [boot_disk[0].initialize_params[0].image, metadata["user-data"]]
    precondition {
      condition     = !var.free_tier || contains(local.free_regions, var.region)
      error_message = "The free e2-micro runs only in us-west1, us-central1 and us-east1."
    }
  }

  depends_on = [google_storage_bucket_iam_member.server, google_project_iam_member.server]
}

resource "google_dns_record_set" "app" {
  count        = var.dns_zone != "" && var.domain != "" ? 1 : 0
  managed_zone = var.dns_zone
  name         = "${var.domain}."
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_address.app.address]
}

resource "google_dns_record_set" "trust" {
  count        = var.dns_zone != "" && var.trust_center_domain != "" ? 1 : 0
  managed_zone = var.dns_zone
  name         = "${var.trust_center_domain}."
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_address.app.address]
}
