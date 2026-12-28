# Hardening checklist

A short list to go through before you invite people, and again once or twice a year. The defaults already do much of the work; the first section says what they do, and the rest is what only you can do.

## What the defaults do

- `scripts/setup.sh` and the cloud installs make a random database password and encryption secret. No default password exists.
- The first administrator needs a one-time link that only somebody who can read the server's log sees. It stops working once it is used.
- A local install listens on `127.0.0.1` only. PostgreSQL has no port on the host and no way out to the internet.
- The containers run without root, with a read-only file system and no extra Linux capabilities. Two containers that you turn on yourself differ. The [nightly backup](workspace-recovery.md#back-up-every-night) runs as root with three capabilities (`DAC_OVERRIDE`, `CHOWN`, `FOWNER`), to read the documents and give the backups to the owner of their folder; it has no way out to the internet and no access to Docker. [Automatic HTTPS](self-hosting.md#automatic-certificate) prepares its certificate volume with a short step as root (`CHOWN` only) that has no network.
- A password never signs in alone: it also needs an authenticator code or a recovery code.

## Before you invite people

- **Claim the server at once.** Open the setup link right after the install, then set a password and add a passkey, or connect your identity provider. Keep the link out of tickets and screenshots.
- **Serve it over HTTPS on your own host name.** Never publish the app's plain HTTP port. Use the [HTTPS proxy](self-hosting.md#run-shared-deployments-over-https) or a [cloud install](../deploy/cloud/README.md). The free `sslip.io` name is fine for a trial.
- **With a reverse proxy of your own instead, name it.** Set `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` to its addresses, so [sign-in limits](operations.md#sign-in-throttling) count each visitor apart. Leave the setting alone with the HTTPS proxy above or a cloud install: they set it already.
- **Limit who reaches the app, if you can.** `OPEN_COMPLIANCE_APP_ALLOWED_NETWORKS` keeps the app on your office or VPN while the [Trust Center](self-hosting.md#publish-the-trust-center-on-its-own-address) stays public. External auditors need access too.
- **Use your identity provider if you have one**, with multi-factor sign-in required there: [OIDC](sign-in-and-access.md#shared-sign-in-with-oidc) or [SAML](saml.md).
- **Have two administrators**, and give everyone else the smallest [role](permissions.md) that fits.
- **Run the live check** and fix what it reports: `docker compose run --rm --no-deps app check-deployment --live`, or `sudo opencompliance check` on a cloud install.

## The server

- **Keep SSH closed or narrow.** On Google Cloud and AWS the installs open no public SSH port. On Oracle Cloud, port 22 opens only when you give a key: limit the allowed source to your own address.
- **Install the operating system's security updates**, and Docker's.
- **Treat access to Docker as access to everything.** Whoever may run `docker` on the host can read the database and the secrets.
- **Keep `.env` and `secrets/` private** (`chmod 600 .env`, `chmod 700 secrets`), and never commit them.

## Secrets and backups

- **Keep the [encryption secret](server-encryption.md) apart from the backups.** A restore needs both; somebody who finds a backup should not find the secret beside it.
- **Encrypt backups and keep a copy off the server.** `scripts/workspace-recovery.sh` writes files only their owner can read, but does not encrypt them, and they hold evidence and personal data. Use an encrypted disk or bucket, or a tool such as `age` or `restic`. The same goes for the [nightly backup](workspace-recovery.md#back-up-every-night).
- **Practise a restore** into a [separate, empty server](workspace-recovery.md#restore-a-backup) before you need one, and after a large update.
- **Give connectors read-only credentials**, limited to what their [setup guide](connector-setup.md) names. Give [API tokens](api.md) a short expiry and remove unused ones.

## Updates

- **Run a release, never `main`**, and [update](updates.md) soon after a new one. Only the latest release gets security fixes ([Security policy](../SECURITY.md#supported-versions)).
- **Hear about fixes.** On the [repository](https://github.com/1lker/openCompliance), choose **Watch > Custom** and tick **Releases** and **Security alerts**.
- **Check who built the image.** On a cloud install, see that `/etc/opencompliance/deploy.env` has `OC_VERIFY_IMAGE='true'`, and add it if not: every update then refuses an image this repository did not build. Docker Compose, Watchtower and Helm do not check by themselves: [verify the release](maintainers.md#verify-a-release) and pin its digest.

## When something looks wrong

1. Look at **Activity** for sign-ins, new members and exports you do not recognise, and at the [alerts worth setting](operations.md#what-to-alert-on).
2. Deactivate the member or remove the token. Replace connector credentials at their provider.
3. If somebody may have read the server itself, replace every credential it held and [rotate the encryption secret](encryption-rotation.md).
4. If the cause is in Open Compliance, [report it privately](../SECURITY.md#report-a-vulnerability).
