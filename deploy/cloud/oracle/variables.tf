# Resource Manager fills tenancy_ocid, compartment_ocid and region. From the CLI, set them in
# terraform.tfvars along with admin_email.

variable "tenancy_ocid" {
  description = "Tenancy OCID."
  type        = string
}

variable "compartment_ocid" {
  description = "Compartment to install into."
  type        = string
}

variable "region" {
  description = "Region, such as eu-frankfurt-1."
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

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "opencompliance"
}

variable "shape" {
  description = "Compute shape. VM.Standard.A1.Flex (Arm) is in the Always Free tier up to 2 OCPUs and 12 GB in all, at most two servers of 1 OCPU."
  type        = string
  default     = "VM.Standard.A1.Flex"
}

variable "ocpus" {
  description = "OCPUs for a Flex shape."
  type        = number
  default     = 1
}

variable "memory_gb" {
  description = "Memory in GB for a Flex shape."
  type        = number
  default     = 6
}

variable "availability_domain_number" {
  description = "Availability domain (1, 2 or 3). Try another one if the Always Free shape reports no capacity."
  type        = number
  default     = 1
}

variable "create_data_volume" {
  description = "Keep the data on its own block volume, which survives replacing the server. Without it the data stays on the boot volume."
  type        = bool
  default     = true
}

variable "data_volume_gb" {
  description = "Size of the data volume in GB (at least 50). Each boot volume takes 50 GB; Always Free covers 200 GB of block storage in all."
  type        = number
  default     = 50
}

variable "reserved_public_ip" {
  description = "Give the server a reserved public address, which stays when the server is replaced. Turn off to use an ephemeral one, for a tenancy whose reserved addresses are used up; it changes if the server is replaced."
  type        = bool
  default     = true
}

variable "ssh_public_key" {
  description = "Optional SSH public key for the ubuntu user. Without one, port 22 stays closed."
  type        = string
  default     = ""
}

variable "ssh_source_cidr" {
  description = "Addresses that may reach SSH when a key is given."
  type        = string
  default     = "0.0.0.0/0"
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
  description = "Days the backup bucket keeps each nightly backup. Always Free covers 20 GB of Object Storage: keep retention times one backup's size below that."
  type        = number
  default     = 14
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
