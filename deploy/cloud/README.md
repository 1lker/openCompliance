# Install Open Compliance on Google Cloud, AWS or Oracle Cloud

Each package creates one server in your own cloud account and installs Open Compliance on it with:

- HTTPS from Let's Encrypt, renewed automatically;
- a fixed public address;
- the database, evidence, secrets and certificates on a separate disk that survives replacing the server;
- a backup every night, copied to a bucket in the same account that the server can add to but never delete from or overwrite;
- generated passwords and encryption secret, so you type none;
- `sudo opencompliance update` to move to a newer version, after a backup.

You enter a few values: where to install, the domain for the app, an optional domain for the public
Trust Center and your email. Leave the domain empty to get a free `<address>.sslip.io` name that works
straight away. Nothing else is needed.

| Cloud | Start | What it runs on | Monthly cost |
| --- | --- | --- | --- |
| Google Cloud | [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/1lker/openCompliance&cloudshell_git_branch=main&cloudshell_workspace=deploy/cloud/gcp&cloudshell_tutorial=tutorial.md&show=terminal) | e2-small, Ubuntu 24.04 | about $15; the free e2-micro is an option |
| AWS | [CloudFormation template](#aws) | t3.small, Ubuntu 24.04 | about $23, public address included |
| Oracle Cloud | [![Deploy to Oracle Cloud](https://oci-resourcemanager-plugin.plugins.oci.oraclecloud.com/latest/deploy-to-oracle-cloud.svg)](https://cloud.oracle.com/resourcemanager/stacks/create?zipUrl=https://github.com/1lker/openCompliance/releases/latest/download/opencompliance-oracle-stack.zip) | VM.Standard.A1.Flex (Arm), 1 OCPU, 6 GB | $0 in the Always Free tier |

Costs are list prices for the server, disks and address in a US region; check your cloud's pricing
page. The app runs as the published image `ghcr.io/1lker/opencompliance` (amd64 and arm64), so the
server never builds it.

## After the install

1. **Point your domain at the server.** If you entered a domain, create an A record for it (and for
   the Trust Center domain) with the address the install prints, unless you let it create the record
   in Cloud DNS or Route 53. The server asks Let's Encrypt for a certificate as soon as the name points
   at it and tries again every 15 minutes until then. It serves a temporary self-signed certificate
   meanwhile.
2. **Become the first administrator.** A few minutes after the install (an AWS install answered
   about six minutes after it was started), run the `setup_link_command` it printed. It reads the
   server's console, where the server writes a one-time setup link; no SSH is needed. After the
   server has restarted, the console no longer shows the link: open a shell on the server and run
   `sudo opencompliance setup-link` instead. Open the link, name the workspace and yourself, and invite everyone
   else under **Settings > Members**.

The setup link works once. On the server, `sudo opencompliance setup-link` prints a new one while no
administrator exists. A version without setup links (before #701) writes a single-use access code for
the `owner` member instead, valid for 15 minutes; after that, open a shell on the server and run
`sudo opencompliance setup-link` for a new one.

If the app does not come up, the server's console says where the install stopped. The most common cause is an
address the server cannot reach: the [image check](#updates) names the ones it needs. Open a shell on the server
and start the install again; it goes on from where it was:

```sh
sudo /opt/opencompliance/src/deploy/cloud/host/install.sh
```

## Google Cloud

Click **Open in Cloud Shell** above, or in any shell with `gcloud` and Terraform:

```sh
git clone https://github.com/1lker/openCompliance.git
cd openCompliance/deploy/cloud/gcp
./deploy.sh
```

`deploy.sh` asks its questions, writes `terraform.tfvars`, keeps the Terraform state in a versioned
bucket of the project (`<project>-opencompliance-tfstate`) and applies. Run it again to change the
install. You need the Owner or Editor role on a project with billing.

- SSH reaches the server only through Identity-Aware Proxy: `terraform output -raw ssh_command`.
- `free_tier = true` uses the Always Free e2-micro (1 GB) with standard disks in us-west1, us-central1
  or us-east1. It is slow; use it to try the app.
- Set `dns_zone` to a Cloud DNS zone of the project to have the A records created.

## AWS

Open [AWS CloudShell](https://console.aws.amazon.com/cloudshell/home) in the region you want and run,
with your values:

```sh
curl -fsSLO https://raw.githubusercontent.com/1lker/openCompliance/main/deploy/cloud/aws/opencompliance.yaml
aws cloudformation deploy --stack-name opencompliance --template-file opencompliance.yaml \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides AdminEmail=you@example.com DomainName=compliance.example.com
aws cloudformation describe-stacks --stack-name opencompliance --query 'Stacks[0].Outputs' --output table
```

Or in the console: **CloudFormation > Create stack > With new resources > Upload a template file**,
choose `opencompliance.yaml` (also attached to every release), fill in the form and create the stack.

- There is no SSH port. Open a shell with Session Manager: the `ShellCommand` output.
- Set `HostedZoneId` to have the A records created in Route 53.
- Deleting the stack keeps the backup bucket and leaves a snapshot of the data volume.
- The template has a `Demo` parameter for the public demo.

A Terraform version of the same install is in [`aws/terraform`](aws/terraform), for teams that
manage AWS with Terraform. It also picks the arm64 image for Graviton types such as `t4g.small`.

## Oracle Cloud

Click **Deploy to Oracle Cloud** above. Resource Manager opens with a form; fill in the email and
domains, click **Create** and then **Apply**. The defaults stay in the
[Always Free tier](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm).

- The Always Free Arm allowance is 2 OCPUs and 12 GB of memory in all, across every A1 server in the
  tenancy, which allows at most two servers of 1 OCPU each. Two installs of 1 OCPU and 6 GB (for
  example a public demo and your real workspace) use all of it; check the current figures on Oracle's
  [Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) page.
- Always Free block storage is 200 GB in all, boot volumes included, and a boot volume is at least
  47 GB. Each server's boot volume takes 50 GB and its data volume 50 GB more. Turn off
  **Keep the data on its own block volume** to keep the data on the boot volume instead, for example
  for a demo.
- Always Free Object Storage is 20 GB. Backups are kept 14 days by default; keep the days times one
  backup's size below 20 GB.
- If the Arm shape reports "Out of host capacity", choose another availability domain or try later.
- A tenancy may hold only one reserved public address. For a second install, turn off
  **Reserved public address** to use an ephemeral one; it changes if that server is replaced, so point
  DNS at the new address then.
- The setup link is read with the OCI CLI in Cloud Shell: the `setup_link_command` output.
- Give an SSH public key to open port 22 for the `ubuntu` user; without one it stays closed.

From the CLI, put `tenancy_ocid`, `compartment_ocid`, `region` and `admin_email` in
`deploy/cloud/oracle/terraform.tfvars` and run `terraform init && terraform apply` there.

## A public demo

Every package has a demo option (`demo` in Terraform, `Demo` in CloudFormation, **Public demo with
fictional records** on Oracle). It runs `compose.public-example.yaml`: the
[change approval example](../../docs/approval-example.md), Open Compliance's own synthetic
compliance program, with the same sign-in page, role switch and pages as a local example. Anyone
can pick a role and look around; every change other than a role switch or sign-out is refused
(`example_read_only`), nobody can sign up, and nothing is backed up. Use it to show Open
Compliance, never for real records. The demo cannot also publish a separate Trust Center site.

## Run the server

Open a shell on the server and run `sudo opencompliance help`:

| Command | What it does |
| --- | --- |
| `status` | Containers, health, certificates, the last backup |
| `setup-link` | A new one-time administrator setup link while no administrator exists |
| `logs [app\|db\|proxy] [-f]` | Recent logs |
| `backup` | Back up now and copy the backup to the bucket |
| `restore DIR [--encryption-secret FILE] [--replace]` | Replace this server's records with a backup. See [Restore a backup](#restore-a-backup) |
| `sign-in-code [MEMBER [WORKSPACE]]` | A 15-minute sign-in code for an administrator, when none can sign in |
| `confirm production\|drill` | After a restore: resume collection, or keep this copy paused for good |
| `update [--verify] [VERSION]` | Back up, then move to the newest image of the current version, or to `VERSION`. `--verify` first checks the image's build provenance |
| `check` | `check-deployment --live`: sign-in, certificates, connectors, clock and disk |
| `compose ...` | `docker compose` with this server's settings |

### Settings

The install writes its settings to `/etc/opencompliance/deploy.env`. Add your own Open Compliance
settings, such as shared sign-in with OIDC, to
`/var/lib/opencompliance/settings.env` (one `NAME=value` per line, see
[Self-hosting](../../docs/self-hosting.md)) and run `sudo opencompliance update` to apply them. The file is on the data
disk, so it is kept across updates and a replaced server. Email needs no setting here: an administrator sets it
up under **Settings > Notifications > Channels > Email** ([Set up email in Settings](../../docs/notifications.md#set-up-email-in-settings)).

An administrator can connect every connector from its own page in the app
([Connect from the app](../../docs/connector-setup.md#connect-from-the-app)); the installed server already has
the encryption secret that needs, and nothing below is required for it. Connectors start with invitation-link
sign-in too, and their scheduled collection works with either sign-in method.

To set a connector up on the server instead, with its secret in a file (see
[Connector setup](../../docs/connector-setup.md)):

1. Copy each secret file to the data disk, readable only by the app (UID 10001):
   `sudo install -o 10001 -g 10001 -m 0400 github-app.pem /var/lib/opencompliance/secrets/github-app.pem`
2. Add the connector's settings to `settings.env`, with each `_FILE` setting set to that host path.
3. Name the connector's overlay in `settings.env` too, as its file name in `deploy/compose` without `.yaml`,
   separated by spaces: `OC_CONNECTORS=github google-workspace slack`. A connector with several kinds of
   credentials has one overlay for each (`slack` or `slack-token`, `azure` or `azure-certificate`): name the one
   for the credentials you made. `settings.env` wins over an `OC_CONNECTORS` line in `deploy.env`.
4. Run `sudo opencompliance update`. It stops, says why and leaves the running server as it was when an
   overlay's setting is missing, a secret file does not exist, is empty or cannot be read by UID 10001, or
   `OC_CONNECTORS` names something that is not a connector overlay. A wrong name never stops the nightly
   backup: `sudo opencompliance status` shows it until you fix it.

The encryption secret that some connectors also need is already part of every installed server: do not set
`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` in `settings.env`. Keep copies of `settings.env` and the connector
secret files with the encryption secret: a restore needs them.

Containers cannot reach the cloud's metadata service, where the server's own credentials are. A
Google Cloud connector that should use the server's identity
(`OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY`) needs `OC_ALLOW_METADATA='true'` in `deploy.env`.

The Trust Center domain needs a version with `compose.trust-center.yaml` (#693); an older version
ignores it and says so in the install log.

You do not have to name a Trust Center domain at install. An administrator can choose one later in
the app, under **Trust Center → Branding and domain → Custom domain**: once its DNS records are verified
there, the server gets the address's certificate and publishes the page within a few minutes (it
checks every minute; `sudo opencompliance site` does it now). A domain named at install stays fixed
and wins over one chosen in the app. To change a domain named at install, set `OC_TRUST_DOMAIN` in
`/etc/opencompliance/deploy.env` to the new name (or to nothing, to choose it in the app), point the
name's A record at the server and run `sudo opencompliance update`. Changing the install's own
parameter afterwards (`TrustCenterDomainName` on AWS, `trust_center_domain` in Terraform) creates the
DNS record where a zone was given but does not reach a server that is already installed: a server
reads its install values only once, on its first start.

### Updates

- `version_tag` (`VersionTag` on AWS) chooses what the server runs: `latest` is the newest release,
  `main` follows the main branch (every push), and a release such as `1.2.3` stays on that release.
  For a workspace your company relies on, choose `latest` or a release, never `main`.
- `sudo opencompliance update` takes a backup, pulls the newest image of that tag, moves the server's
  copy of the repository to the commit the image was built from, and restarts.
  `sudo opencompliance update 1.3.0` moves to another release.
- An update may skip releases: the new version applies every database migration since the server's
  own in one start. A large database can take minutes: the command waits up to 30. 0.1.0 to `main`
  (89 migrations) took about a minute with its backup; see the
  [recovery drill](../../docs/recovery-drill.md).
- With `auto_update` on, the server does the same every Sunday at about 04:00 UTC. It is off by
  default, so the server never changes on its own.
- After an update has started, it removes the Open Compliance images that earlier updates replaced, except
  the last one, so they do not fill the disk. A failed update removes nothing.
- A server installed from these templates with a release after 0.3.1 checks the published image before it
  downloads it: `gh attestation verify` must show that this repository's Image workflow built it for that
  version, `0.2.0` from the tag `v0.2.0`, `latest` from a release tag, `main` from the main branch. An
  update that fails the check leaves the running server as it is. The check installs the GitHub CLI from
  cli.github.com on first use and needs to reach that host, `ghcr.io`, `pkg-containers.githubusercontent.com`,
  `tuf-repo.github.com` and `tuf-repo-cdn.sigstore.dev`.
- An older server keeps the setting it has, so it checks nothing unless you turned it on. Add
  `OC_VERIFY_IMAGE='true'` to `/etc/opencompliance/deploy.env` to check every update, the automatic ones
  too, or run `sudo opencompliance update --verify` for one. For images you build yourself,
  `OC_VERIFY_REPOSITORY` names your `owner/repository`; without an Image workflow of your own, set
  `OC_VERIFY_IMAGE='false'`.
- The update replaces the server's copy of the repository. A file you edited there by hand is saved as
  a patch under `/var/lib/opencompliance/local-changes/`, named in the update's output, and put back as
  released. Keep your own settings in `settings.env` instead.
- Database migrations only go forward. To return to an older version, restore the backup taken
  before the update into a new install. An older version refuses to start on a database a newer one
  has migrated, and names the release that migrated it.
- `opencompliance status` shows the release the server runs (`"version"`), as `/api/health` does.

### Backups

Every night at about 02:30 UTC the server runs `scripts/workspace-recovery.sh backup`, which takes a
consistent snapshot of the database and the evidence volume while the app keeps running, and copies
it to the bucket under `<domain>/<time>/`. The server keeps its last three backups locally under
`/var/lib/opencompliance/backups`.

The server can only add to the bucket: on Google Cloud it may create and read objects but not replace
them, on AWS it may only put them and versioning keeps anything it replaces, and on Oracle it writes
through a write-only pre-authenticated request, again with versioning. The bucket deletes backups,
and replaced versions, after the retention period.

`terraform destroy` deletes the server and the data disk, then stops at a backup bucket that still
holds backups (Google Cloud, AWS). Deleting the AWS stack keeps the bucket and snapshots the data
volume.

See [server encryption](../../docs/server-encryption.md) for secret storage and rotation. The backup does not contain the encryption secret. Keep a copy of
`/var/lib/opencompliance/secrets/encryption-secret` in your password manager: without it, stored
connector credentials and handoff signing keys cannot be opened after a restore.

### Restore a backup

You need one backup (the three files `database.dump`, `evidence.tar` and `manifest` of one
`<domain>/<time>/` folder in the bucket, or of one folder under `/var/lib/opencompliance/backups`) and
the encryption secret of the server it came from.

1. Install a new server as usual and wait until it runs. It makes a database password and an
   encryption secret of its own; the restore keeps the password and replaces the secret.
2. Copy the backup folder and the kept encryption secret to the server, each readable only by root.
   If the old server had its own `settings.env` (SMTP, shared sign-in, connectors), put it and the
   connector secret files back in place and run `sudo opencompliance update` before you restore.
3. Restore:

   ```sh
   sudo opencompliance restore /root/backup --encryption-secret /root/encryption-secret
   ```

   It first checks the backup, while the server still has everything: the files have the digests
   the manifest records, and the backup is not from a newer version than the server. Then it deletes
   the new server's empty database and evidence files, restores the backup, installs the encryption
   secret, and starts the app only when the evidence files match the database and the secret opens
   every signing key and saved credential in it. A backup of an older version is brought up to date
   by the app, behind a stopped proxy, before that check.

   If it stops after it began, for example with the wrong secret, the app stays off, and `up`,
   `update` and the nightly backup refuse to run until a restore finishes. Run the command again
   with the right secret: it goes on from where it stopped and still knows what this server had
   before. The command and `sudo opencompliance status` say what to run. The state is the file
   `/var/lib/opencompliance/restore-unfinished`; delete it by hand only when you have put a
   database in place yourself and know it is the one you want.

   On a server that already has an administrator the command refuses until you add `--replace`. It
   then takes a backup of the records it is about to delete, deletes no local backup, and names
   that backup and, if it stops, the command that goes back to it. Copy that backup off the server
   if you want to keep it: the nightly backups keep only the newest three on the server.
4. Sign in. A backup holds no sessions and no unused links, so everyone signs in again. With
   invitation links, get a code for an administrator, who then gives the other members a new link
   under **Settings > Members**:

   ```sh
   sudo opencompliance sign-in-code
   ```

   With shared sign-in (`OPEN_COMPLIANCE_AUTH_MODE=oidc` in `settings.env`) no code is needed:
   people sign in through the identity provider as before.
5. Say what this copy is. Until then connectors, schedules and notifications stay paused, so a test
   copy never collects or sends next to the real server. `sudo opencompliance status` shows it.

   ```sh
   sudo opencompliance confirm production   # the old server is gone or stopped
   sudo opencompliance confirm drill        # a test copy: stays paused for good
   ```

The same command rehearses a restore: do it on a second server and confirm it as `drill`. What the
restore checks, and the steps for an install without the host script, are in
[Backup, restore, and upgrade](../../docs/workspace-recovery.md).

### Replace the server

The data disk keeps the database, evidence, secrets and certificates. Delete the server only
(`terraform apply -replace=...` or replace the instance in the console) and the new one formats
nothing: it finds the disk, reuses the secrets and starts the same workspace.

## How it works

The templates create the network, firewall, address, data disk, backup bucket and a server whose first
boot runs `cloud-init.sh.tftpl`. That script writes the values you entered to
`/etc/opencompliance/deploy.env`, clones this repository and runs
[`host/install.sh`](host/install.sh), which:

1. formats and mounts the data disk at `/var/lib/opencompliance` (once), and adds swap on small servers;
2. installs Docker Engine from download.docker.com and certbot, with Docker's data on the data disk;
3. pulls the image and checks out the commit it was built from;
4. generates the database password and encryption secret (once);
5. writes `.env` for Compose with `compose.yaml`, `compose.image.yaml`, `compose.evidence-store.yaml`,
   `compose.encryption-secret.yaml`, `compose.https.yaml`, `compose.trust-center.yaml` when a Trust
   Center domain is set, the connector overlays named in `OC_CONNECTORS`, and
   [`host/compose.host.yaml`](host/compose.host.yaml), and checks that they merge and that every secret file they
   name exists, is not empty and is readable by the container that uses it before it replaces the old `.env`;
6. starts the stack, gets the Let's Encrypt certificates and writes the setup link to the console;
7. installs the systemd timers for certificates, backups and, if on, updates.

`install.sh` checks what is already there, so running it again changes nothing.
`deploy/cloud/test/host-config.sh` checks the Compose settings it writes, and
`deploy/cloud/test/host-e2e.sh` runs its steps against a real Docker with an image built from the
commit: the stack behind the HTTPS proxy, the first administrator's link, a backup, a certificate
deployment and a second run. `deploy/cloud/test/upgrade-e2e.sh` updates a server through published
releases with the example program's data, the way `opencompliance update` does, then rebuilds it from
its last backup on a new server with `opencompliance restore`; the [Upgrade and restore](../../.github/workflows/upgrade-restore.yml)
workflow runs it every week through the last two releases and `main`. The [Deploy checks](../../.github/workflows/deploy-checks.yml) workflow
runs both, with `terraform validate` for every cloud and `cfn-lint`. The hour-long `host-e2e` job
runs on `main` after a merge that changes the deploy files, and when the workflow is started by hand
(Actions → Deploy checks → Run workflow); no pull request waits for it.

## For maintainers

- The [Image](../../.github/workflows/image.yml) workflow publishes `ghcr.io/1lker/opencompliance` on
  every push to `main` that changes more than the website, the docs, the changelog or the root README
  (`main`, `sha-<commit>`), and for every `vX.Y.Z` tag (`X.Y.Z`; `X.Y` and
  `latest` only when it is the newest of its line or of all),
  with build provenance: `gh attestation verify oci://ghcr.io/1lker/opencompliance:latest --repo 1lker/openCompliance`.
  The installs default to `latest`, so they need a first release. After the first run, make the
  package public once under the package's **Package settings**, so servers can pull it without a
  login. Its arm64 build needs GitHub's Arm runners, which are free for public repositories.
- The [Release](../../.github/workflows/release.yml) workflow attaches
  `opencompliance-oracle-stack.zip` and `opencompliance-aws.yaml` to every release as it creates it
  (so immutable releases can stay on). The Oracle button installs the latest release's stack, so it
  works once the first release is published.
- Keep `cloud-init.sh.tftpl` identical in `host/` and in each cloud's directory; the test fails
  otherwise. The CloudFormation template carries the same script inline.
