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
  value       = aws_eip.app.public_ip
}

output "dns_records" {
  description = "A records to create at your DNS provider, unless hosted_zone_id created them."
  value = var.hosted_zone_id != "" ? [] : compact([
    var.domain != "" ? "${var.domain} A ${aws_eip.app.public_ip}" : "",
    var.trust_center_domain != "" ? "${var.trust_center_domain} A ${aws_eip.app.public_ip}" : "",
  ])
}

output "setup_link_command" {
  description = "Prints the one-time link that makes you the first administrator."
  value       = "aws ec2 get-console-output --region ${var.region} --instance-id ${aws_instance.server.id} --latest --output text | grep -A2 'First administrator'"
}

output "shell_command" {
  description = "Opens a shell on the server through Session Manager; then run `sudo opencompliance help`."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.server.id}"
}

output "backup_bucket" {
  description = "Bucket that keeps the nightly backups."
  value       = "s3://${aws_s3_bucket.backups.bucket}"
}
