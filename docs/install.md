# Install Open Compliance

## Choose a workspace

Use a private local install to start a program. To explore with sample records instead, run the [change approval example](approval-example.md) on port 3002. Anyone who can reach that port can enter as an operator. Keep it on loopback.

For a team deployment, follow the [cloud installer](../deploy/cloud/README.md) or configure [HTTPS](self-hosting.md#run-shared-deployments-over-https) and [shared sign-in](sign-in-and-access.md#shared-sign-in-with-oidc) before inviting people.

## Start a local server

Install Git, OpenSSL and Docker Engine 28 or later with Compose. Clone the repository and change into it.

```sh
git clone https://github.com/1lker/openCompliance.git
cd openCompliance
```

On a fresh checkout, generate the database password once. Keep the same password for later starts and store a backup in your password manager. Never commit the file.

```sh
(umask 077 && set -C && password=$(openssl rand -hex 24) && echo "OPEN_COMPLIANCE_POSTGRES_PASSWORD=$password" > .env)
docker compose up --build -d
curl --fail --retry 15 --retry-all-errors --retry-delay 1 http://127.0.0.1:3000/api/health
```

If you already have a `.env` file, set `OPEN_COMPLIANCE_POSTGRES_PASSWORD` there instead. If the health check fails, inspect `docker compose ps` and the [operations guide](operations.md).

## Claim the workspace

Find the private setup link in the app logs.

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Open the link on the same machine. Name the workspace and yourself. Keep the link out of tickets and screenshots.

The first sign-in opens a short setup beside a preview of your workspace. Enter your company's website to have the name and logo suggested from its public home page, check them, and pick the frameworks you are working towards. Choose **Set up later** to skip it; everything it asks can be changed afterwards in **Settings** and **Frameworks**.

The sidebar has three groups: **Evidence**, **Program** and **Audits**, with **Home**, **My work** and **Inbox** above them and **Settings** at the foot. Open **Settings → Program scope** and add a system you plan to review, such as your web service. You will use it when selecting repositories.

To use the interface in another language, see [languages](languages.md).

Continue to [your first framework](first-framework.md).
