output "url" {
  description = "Open Compliance's address. It answers within about 10 minutes of the first apply."
  value       = "https://${local.domain}"
}

output "trust_center_url" {
  description = "The Trust Center's own address, when set."
  value       = var.trust_center_domain != "" ? "https://${var.trust_center_domain}" : null
}

output "ip_address" {
  description = "The server's fixed public address."
  value       = google_compute_address.app.address
}

output "dns_records" {
  description = "A records to create at your DNS provider, unless dns_zone created them."
  value = var.dns_zone != "" ? [] : compact([
    var.domain != "" ? "${var.domain} A ${google_compute_address.app.address}" : "",
    var.trust_center_domain != "" ? "${var.trust_center_domain} A ${google_compute_address.app.address}" : "",
  ])
}

output "setup_link_command" {
  description = "Prints the one-time link that makes you the first administrator."
  value       = "gcloud compute instances get-serial-port-output ${google_compute_instance.server.name} --zone ${local.zone} --project ${var.project_id} | grep -A2 'First administrator'"
}

output "ssh_command" {
  description = "Opens a shell on the server; then run `sudo opencompliance help`."
  value       = "gcloud compute ssh ${google_compute_instance.server.name} --zone ${local.zone} --project ${var.project_id} --tunnel-through-iap"
}

output "backup_bucket" {
  description = "Bucket that keeps the nightly backups."
  value       = "gs://${google_storage_bucket.backups.name}"
}
