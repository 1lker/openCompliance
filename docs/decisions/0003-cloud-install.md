# One-step cloud installs

Self-hosting companies install Open Compliance on Google Cloud, AWS or Oracle Cloud from a template in `deploy/cloud`, entering only where to install, the domains and an email. Decided on 14 December 2026.

## Decisions

- **One server, Docker Compose.** Each template creates one Ubuntu 24.04 server and runs the same `compose.yaml` and `compose.https.yaml` that [Self-hosting](../self-hosting.md) documents, with the bundled PostgreSQL. The app needs one process and one database, and a managed database or Kubernetes cluster would multiply the cost and the moving parts for a team that runs one workspace.
- **A published image.** The server pulls `ghcr.io/1lker/opencompliance` (amd64 and arm64) instead of building Rust, which takes far longer than a small server should spend and more memory than it has. The image workflow attaches build provenance. The server checks out the commit the image was built from, so its Compose files, nginx templates and backup script always match the binary.
- **One host script for every cloud.** `deploy/cloud/host/install.sh` holds all the logic; the templates only create infrastructure and pass the entered values through `cloud-init.sh.tftpl`. The script is idempotent, so `opencompliance update` runs it again.
- **Native launchers.** Google Cloud: an Open in Cloud Shell button and Terraform, which Cloud Shell has. AWS: a CloudFormation template that needs no tool, from CloudShell or the console; CloudFormation quick-create links require a template hosted in S3, which the project does not run. A Terraform version is kept for teams that use it. Oracle: a Deploy to Oracle Cloud button that opens the Terraform stack in Resource Manager.
- **Data on its own disk.** The database, evidence, secrets, certificates and Docker's data live on a separate disk mounted at `/var/lib/opencompliance`, so the server can be replaced without a restore.
- **Let's Encrypt on the host.** certbot answers the HTTP challenge on port 80 and a deploy hook recreates the proxy, which keeps the reviewed nginx configuration unchanged. A self-signed certificate lets the stack start before DNS points at the server. Without a domain the server uses `<address>.sslip.io`.
- **Write-only off-site backups.** Each night `scripts/workspace-recovery.sh backup` runs and the result goes to a bucket in the same account. The server can add backups but not delete them (Cloud Storage object creator, S3 `PutObject` only, an Oracle write-only pre-authenticated request); versioning on S3 and Oracle keeps anything it overwrites, and the bucket's lifecycle rule expires them. A compromised server cannot erase its own backups.
- **No change without the operator.** Automatic weekly updates are off by default, and `latest` names the newest release, not the main branch.
- **No credentials for the containers.** An iptables rule keeps containers away from the metadata service, so a flaw in the app cannot take the server's cloud credentials.
- **No SSH by default.** The first administrator's setup link is written to the serial console, which the cloud's own CLI reads. Google Cloud admits SSH only through Identity-Aware Proxy, AWS uses Session Manager, and Oracle opens port 22 only when a key is given.
- **Validated without a cloud.** CI runs `terraform validate` for each cloud, `cfn-lint`, `shellcheck`, and `deploy/cloud/test/host-config.sh`, which renders the host script's Compose settings and merges them with Docker Compose. Nothing is deployed to a real cloud from CI.

## Not included

- High availability, managed databases and load balancers. They fit a later template for larger teams.
- Azure. The host script works on any Ubuntu server with `OC_CLOUD=generic`; an Azure template would add the infrastructure only.
- Provenance verification during `opencompliance update`, which follows once the first attested image is published.
