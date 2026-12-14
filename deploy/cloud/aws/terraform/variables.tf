# Required: the administrator's email. Everything else has a working default.

variable "admin_email" {
  description = "Administrator's email, for Let's Encrypt expiry notices."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s'\"]+@[^@\\s'\"]+\\.[^@\\s'\"]+$", var.admin_email))
    error_message = "Enter an email address."
  }
}

variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "domain" {
  description = "Host name for the app, such as compliance.example.com. Leave empty to use <address>.sslip.io."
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

variable "hosted_zone_id" {
  description = "Optional Route 53 hosted zone ID that holds the domains. When set, the A records are created for you."
  type        = string
  default     = ""
}

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "opencompliance"
}

variable "instance_type" {
  description = "EC2 instance type. Graviton types (t4g, m7g) run the arm64 image."
  type        = string
  default     = "t3.small"
}

variable "data_volume_gb" {
  description = "Size of the encrypted data volume (database, evidence, local backups) in GB."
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
