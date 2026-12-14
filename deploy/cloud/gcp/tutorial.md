# Install Open Compliance on Google Cloud

## Before you start

This installs Open Compliance on one virtual machine in your Google Cloud project, with HTTPS, nightly
backups to a bucket and a fixed address. It takes about 15 minutes.

You need a project with billing turned on, and the Owner or Editor role on it.

<walkthrough-project-setup billing="true"></walkthrough-project-setup>

Click **Start**.

## Choose the project

Set the project you picked above:

```sh
gcloud config set project <walkthrough-project-id/>
```

## Run the installer

The installer asks five questions: the region, the domain for the app, an optional domain for the
public Trust Center, your email and whether to use the free machine. Press Enter to accept a default.

Leave the domain empty to get a free `sslip.io` address that works straight away.

```sh
./deploy.sh
```

When Terraform shows its plan, type `yes`.

## Point your domain at the server

If you entered a domain, create the A record listed under `dns_records` at your DNS provider. The
server gets its certificate from Let's Encrypt as soon as the name points at it, and keeps trying
every 15 minutes until then.

## Become the first administrator

About 10 minutes after the installer finished, print the one-time setup link:

```sh
$(terraform output -raw setup_link_command)
```

Open the link, name your workspace and yourself. You are now the administrator, and you invite
everyone else under **Settings > Members**.

## Done

<walkthrough-conclusion-trophy></walkthrough-conclusion-trophy>

Open Compliance runs at the `url` that `terraform output` shows.

- Backups run every night and go to the bucket under `backup_bucket`.
- Update with `sudo opencompliance update` on the server (`terraform output -raw ssh_command` opens a shell).
- Run `./deploy.sh` again to change the install.

See `deploy/cloud/README.md` for everything else.
