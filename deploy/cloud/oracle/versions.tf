terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0, < 9.0"
    }
  }
}

provider "oci" {
  region = var.region
}

# IAM policies are created in the tenancy's home region.
provider "oci" {
  alias  = "home"
  region = local.home_region
}
