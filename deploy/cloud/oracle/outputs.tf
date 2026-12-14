output "url" {
  description = "Open Compliance's address. It answers within about 10 minutes."
  value       = "https://${local.shown_domain}"
}

output "trust_center_url" {
  description = "The Trust Center's own address, when set."
  value       = var.trust_center_domain != "" ? "https://${var.trust_center_domain}" : null
}

output "ip_address" {
  description = "The server's reserved public address. Point your domain's A record here."
  value       = oci_core_public_ip.app.ip_address
}

output "dns_records" {
  description = "A records to create at your DNS provider."
  value = compact([
    var.domain != "" ? "${var.domain} A ${oci_core_public_ip.app.ip_address}" : "",
    var.trust_center_domain != "" ? "${var.trust_center_domain} A ${oci_core_public_ip.app.ip_address}" : "",
  ])
}

output "setup_link_command" {
  description = "Run in OCI Cloud Shell: prints the one-time link that makes you the first administrator."
  value       = "id=$(oci compute console-history capture --instance-id ${oci_core_instance.server.id} --wait-for-state SUCCEEDED --query data.id --raw-output) && oci compute console-history get-content --instance-console-history-id \"$id\" --length 10000000 --file - | grep -A2 'First administrator'"
}

output "ssh_command" {
  description = "Opens a shell on the server when an SSH key was given; then run `sudo opencompliance help`."
  value       = local.has_ssh ? "ssh ubuntu@${oci_core_public_ip.app.ip_address}" : null
}

output "backup_bucket" {
  description = "Bucket that keeps the nightly backups."
  value       = local.backups ? oci_objectstorage_bucket.backups[0].name : null
}
