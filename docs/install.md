# Install Open Compliance

## Choose a workspace

Use a private local install to start a program. To explore with sample records instead, run the [change approval example](approval-example.md) on port 3002. Anyone who can reach that port can enter as an operator. Keep it on loopback.

For a team deployment, follow the [cloud installer](../deploy/cloud/README.md) or configure [HTTPS](self-hosting.md#run-shared-deployments-over-https) and [shared sign-in](sign-in-and-access.md#shared-sign-in-with-oidc) before inviting people. Then go through the [hardening checklist](hardening.md).

## Start a local server

Install Git, OpenSSL and Docker Engine 28 or later with Compose. `scripts/setup.sh` stops on an older Docker, which lets other machines on your network reach the server. Then run:

```sh
git clone --depth 1 --branch v0.5.0 https://github.com/1lker/openCompliance.git
cd openCompliance
scripts/setup.sh
docker compose up -d --wait
```

`scripts/setup.sh` runs once. It writes two things that later starts, updates and backups need:

- `.env`, with a new database password, the release to run and the Compose files. Every later `docker compose` command in this folder reads it, also in a new terminal.
- `secrets/encryption-secret`, which protects connector credentials and signing keys in the database.

Copy both into your password manager. Git ignores them, so never add them to a commit. The script never replaces a value that is there, and on a folder that is set up already it changes no setting. On a machine that already has an Open Compliance server it stops and lists what it found; `scripts/setup.sh --new` makes one more server beside it. The demo does not count.

To open the app from other machines, give the script a host name: `scripts/setup.sh --https compliance.example.com` serves the app over HTTPS, with a free certificate that renews itself. The name must lead to this server, and ports 80 and 443 must be open to the internet. [Automatic certificate](self-hosting.md#automatic-certificate) has the details, and the way for a server the internet does not reach. You can run it later too.

To back up the database and the documents every night, give it an empty folder, best on another disk: `scripts/setup.sh --nightly-backup /mnt/backups/open-compliance`. [Back up every night](workspace-recovery.md#back-up-every-night) says what is kept, and who is told when a backup fails.

The server runs the published image, so nothing is built on your machine, except a small image for the [nightly backup](workspace-recovery.md#back-up-every-night) if you turn that on. It starts again on its own after a crash or a reboot, as long as Docker itself starts with the machine (`sudo systemctl enable docker` on most Linux servers). `docker compose stop` keeps it stopped.

If the health check fails, inspect `docker compose ps` and `docker compose logs app`, and see the [operations guide](operations.md).

To build the image from source instead, remove `compose.image.yaml:` from the `COMPOSE_FILE` line in `.env` and run `docker compose up --build -d --wait`. The first build compiles the whole server: allow up to an hour on a small machine, and at least 8 GB of memory.

## Claim the workspace

Find the private setup link in the app logs.

```sh
docker compose logs app | grep -A1 "no administrator yet"
```

Open the link on the same machine. Name the workspace and yourself, and enter your work email, which you need to set a password. Keep the link out of tickets and screenshots.

The first sign-in opens a short setup beside a preview of your workspace. Enter your company's website to have the name and logo suggested from its public home page, check them, and pick the frameworks you are working towards and the tools you use. **Start with ready drafts** then ticks starter controls, policies, common risks and vendors from your answers. The controls come as one set; change the other lists, leave any of them out, or choose **Start without drafts**. Nothing is created before the last step. Policies are created as drafts. Risks are drafts with suggested ratings until someone reassesses them. Vendors are proposed, and ask for the data they receive, their role and their country before their tier and approval. The last page names the [features](self-hosting.md#features) your frameworks do not use and offers to take them off the menu; everything stays in it unless you press the button. If the page closes while the setup is being saved, Home offers to continue it. Choose **Set up later** to skip it; everything it asks can be changed afterwards in **Settings** and **Frameworks**.

**Home** and **My work** then ask you to set a password. Do it before you leave: the setup link works once, and without a password, a passkey or a connected sign-in provider the only administrator needs a [new code from the server](sign-in-and-access.md).

The sidebar has three groups: **Evidence**, **Program** and **Audits**, with **Home**, **My work** and **Inbox** above them and **Settings** at the foot. Open **Settings → Program scope** and add a system you plan to review, such as your web service. You will use it when selecting repositories.

To use the interface in another language, see [languages](languages.md).

Continue to [your first framework](first-framework.md).

## Add storage to a server you already have

A server started without `scripts/setup.sh`, for example by the quick start of 0.1.5 or earlier, keeps working after an update. Until it has an evidence volume and an encryption secret, document uploads and saving a connector's credentials stay off. To turn them on:

1. [Take a backup](workspace-recovery.md#take-a-backup), and update the checkout to a release that has the script, as [Update by hand](updates.md#update-by-hand) shows. Leave the server running.
2. Run the script in the same folder, then start the server from the settings it saved. The first line clears the release that the terminal of the old quick start still names:

   ```sh
   unset OPEN_COMPLIANCE_VERSION
   scripts/setup.sh
   docker compose up -d --wait
   ```

   It takes the password from the running database, checks that it works, and saves it in `.env`. If the server has other settings that were only exported in a terminal, such as its port, the script names them and stops until you add them to `.env`. Your records stay where they are.

The script completes only a server that the quick start made in the same folder. It stops, and changes nothing, for every other one: a server started with `-p` and a name of its own, with more Compose files than `compose.yaml` and `compose.image.yaml`, with your own PostgreSQL, with one of the two settings already, or in a folder that was renamed since. Do not remove the server's containers then: they may hold the only copy of its password. Add what is missing by hand:

1. Make the secret, if the server has none. The app runs as user 10001 in its container, so that user owns the file. The second line leaves a file that is there alone.

   ```sh
   sudo install -d -m 0755 /etc/open-compliance
   sudo test -e /etc/open-compliance/encryption-secret || openssl rand -base64 32 | sudo install -o 10001 -g 10001 -m 0400 /dev/stdin /etc/open-compliance/encryption-secret
   ```

2. Put the settings in `.env`, which only you should be able to read (`chmod 600 .env`). `docker compose ls -a` shows the server's name and files. `COMPOSE_PROJECT_NAME` is that name; without it Compose would start a second, empty server. `COMPOSE_FILE` names the files your server uses today, in the same order, and the two new ones at the end. The password is the one it was installed with. This prints it, also when the server is stopped, with the server's name for `NAME`: `docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' NAME-db-1 | grep POSTGRES_PASSWORD`. Write it in single quotes. A server with its own PostgreSQL has no such container: put its `OPEN_COMPLIANCE_DATABASE_URL` or `OPEN_COMPLIANCE_DATABASE_URL_FILE` in the file instead. `OPEN_COMPLIANCE_VERSION` is the release of your checkout; without it the server follows the newest one. This example is a server behind the HTTPS proxy, whose own settings, like every other one you exported before, go in the file too:

   ```sh
   COMPOSE_PROJECT_NAME=open-compliance-shared
   OPEN_COMPLIANCE_POSTGRES_PASSWORD='...'
   OPEN_COMPLIANCE_VERSION=0.5.0
   OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/etc/open-compliance/encryption-secret
   COMPOSE_FILE=compose.yaml:compose.image.yaml:compose.https.yaml:compose.evidence-store.yaml:compose.encryption-secret.yaml
   ```

3. Run `docker compose up -d --wait`, or `docker compose up --build -d --wait` when you build from source and `COMPOSE_FILE` has no `compose.image.yaml`. Then run `docker compose run --rm --no-deps app check-deployment`.

## The database password is lost

The password was only in the terminal that installed the server, and Compose now starts the database without it or with another one. The records are safe.

First find the server's name with `docker compose ls -a`, or with `docker volume ls` when its containers are gone: the name stands before `_db-data`. If it is not the name of the folder, for example because the server was started with `-p`, put it in `.env` as `COMPOSE_PROJECT_NAME=NAME`. Without it the commands below make a second, empty server.

Then give the database a new password:

```sh
echo "OPEN_COMPLIANCE_POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose up -d --wait db
docker compose exec -T db sh -c 'psql -U portable -d portable -c "ALTER ROLE portable PASSWORD '"'"'$POSTGRES_PASSWORD'"'"'"'
docker compose up -d --wait
```

Run them in the folder of the server, in a terminal where `OPEN_COMPLIANCE_POSTGRES_PASSWORD` is not set (`unset OPEN_COMPLIANCE_POSTGRES_PASSWORD`). If `.env` has no `COMPOSE_FILE` line, add `-f` for each file your server uses, as you did before.
