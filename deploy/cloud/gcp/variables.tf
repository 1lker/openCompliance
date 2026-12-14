# Required: the project and the administrator's email. Everything else has a working default.

variable "project_id" {
  description = "Google Cloud project to install into."
  type        = string
}

variable "admin_email" {
  description = "Administrator's email, for Let's Encrypt expiry notices."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s'\"]+@[^@\\s'\"]+\\.[^@\\s'\"]+$", var.admin_email))
    error_message = "Enter an email address."
  }
}

variable "region" {
  description = "Region for the server, its disk and the backup bucket. The free e2-micro runs only in us-west1, us-central1 and us-east1."
  type        = string
  default     = "us-central1"
}

variable "domain" {
  description = "Host name for the app, such as compliance.example.com. Point an A record at the address this prints. Leave empty to use <address>.sslip.io."
  type        = string
  default     = ""
  validation {
    condition     = var.domain == "" || can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$", var.domain))
    error_message = "Enter a host name such as compliance.example.com, without https://."
  }
}

variable "trust_center_domain" {
  description = "Optional host name for the public Trust Center, such as trust.example.com."
  type        = string
  default     = ""
  validation {
    condition     = var.trust_center_domain == "" || can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$", var.trust_center_domain))
    error_message = "Enter a host name such as trust.example.com, without https://."
  }
}

variable "dns_zone" {
  description = "Optional Cloud DNS managed zone in this project that holds the domain. When set, the A records are created for you."
  type        = string
  default     = ""
}

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "opencompliance"
  validation {
    condition     = can(regex("^[a-z]([a-z0-9-]{0,18}[a-z0-9])?$", var.name))
    error_message = "Use up to 20 lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "free_tier" {
  description = "Use the Always Free e2-micro with 30 GB of standard disk. It is slow; use it to try Open Compliance, not for a team."
  type        = bool
  default     = false
}

variable "machine_type" {
  description = "Machine type when free_tier is false. e2-small (2 GB) is enough for a small team."
  type        = string
  default     = "e2-small"
}

variable "data_disk_gb" {
  description = "Size of the data disk (database, evidence, backups) in GB. Ignored with free_tier."
  type        = number
  default     = 30
}

variable "version_tag" {
  description = "Image tag to run: latest is the newest release, main follows the main branch, a release such as 1.2.3 stays on it."
  type        = string
  default     = "latest"
  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.version_tag))
    error_message = "Enter an image tag."
  }
}

variable "auto_update" {
  description = "Update weekly to the newest image of version_tag, after a backup."
  type        = bool
  default     = false
}

variable "backup_retention_days" {
  description = "Days the backup bucket keeps each nightly backup."
  type        = number
  default     = 30
}

variable "ssh_source_ranges" {
  description = "Addresses that may reach SSH. The default admits only Identity-Aware Proxy, so `gcloud compute ssh --tunnel-through-iap` works and the internet cannot reach port 22."
  type        = list(string)
  default     = ["35.235.240.0/20"]
}

variable "image" {
  description = "Container image of the app."
  type        = string
  default     = "ghcr.io/1lker/opencompliance"
}

variable "repository" {
  description = "Git repository the server reads its Compose files and scripts from."
  type        = string
  default     = "https://github.com/1lker/openCompliance.git"
}

variable "repository_ref" {
  description = "Branch or tag of the repository for the first boot. The server then follows the image's own commit."
  type        = string
  default     = "main"
}

variable "acme_staging" {
  description = "Use Let's Encrypt's staging service (untrusted test certificates)."
  type        = bool
  default     = false
}

variable "demo" {
  description = "Run the public demo with fictional records (compose.demo.yaml): anyone can look around, nobody signs up, and nothing is backed up."
  type        = bool
  default     = false
}
