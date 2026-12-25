# Keep Open Compliance up to date

New releases come out often: about one a day while a lot is changing, about one a week when less is. You do not have to install each one, because an update can skip releases. Each one is listed on the [releases page](https://github.com/1lker/openCompliance/releases) with its notes and in the [changelog](../CHANGELOG.md), whose upgrade notes name every new database migration.

## Image tags

The image `ghcr.io/1lker/opencompliance` is published with these tags:

| Tag | What it follows |
| --- | --- |
| `latest` | The newest release |
| `0.3` | The newest release of 0.3, so only fixes within that line |
| `0.3.1` | That release only. It never changes |
| `main` | Every change to the main branch. Not for a workspace your company relies on |

Pin a release such as `0.3.1` when you want to choose when to update, and `latest` or `0.3` when an automatic update may move you on its own.

## Before an update

- An update applies every database migration since your version in one start, so you can skip releases.
- Migrations only go forward. An older version refuses to start on a database a newer one has migrated. To go back, swap in the copy the app took before migrating ([Undo an update](workspace-recovery.md#undo-an-update)) or restore the backup taken before the update.
- Take a backup first: [Backup, restore, and upgrade](workspace-recovery.md). If updates run on their own, turn on the [nightly backup](workspace-recovery.md#back-up-every-night) so a recent one always exists.
- If a backup stops with "Private evidence archive is missing a database-referenced object", see [A backup stops after a file was deleted](workspace-recovery.md#a-backup-stops-after-a-file-was-deleted).

## Update by hand

| Install | Command |
| --- | --- |
| [Cloud install](../deploy/cloud/README.md#updates) | `sudo opencompliance update`. It takes a backup first. `sudo opencompliance update 0.3.2` moves to another release |
| Docker Compose with the published image | [Three steps](#docker-compose-by-hand): the files of the new release, its number, and a new start |
| Docker Compose built from source | `git pull` and then `docker compose up --build -d` |
| [Kubernetes with Helm](helm.md#upgrade) | Download the new chart and run `helm upgrade` |

### Docker Compose by hand

An install from the quick start stays on the release it was installed with until you name another one. For example, to move to 0.3.1:

1. Get the Compose files of that release. New settings only work with the files that know them.

   ```sh
   git fetch --depth 1 origin tag v0.3.1
   git checkout v0.3.1
   ```

2. Set the number in `.env`: `OPEN_COMPLIANCE_VERSION=0.3.1`.
3. Download the image and start it:

   ```sh
   docker compose pull app
   docker compose up -d --wait
   ```

   The app answers once it has copied the database and applied the new migrations. That takes seconds on a small database and minutes on a large one, and the command waits up to 30 minutes for it. Do not stop the app meanwhile.

If step 3 fails or takes long, read what the app says:

```sh
docker compose logs app
```

- **No error, and no `Listening` line at the end:** it is still working. Wait, also when the command has given up: the app goes on by itself. Ctrl+C is safe once `docker compose ps` lists the app as `Up`, and only ends the waiting. Earlier it can leave the app stopped: run `docker compose up -d --wait` again.
- **`Listening`:** the update is done, and `docker compose ps` shows the app as healthy within seconds. If it does not, waiting longer will not help. Ask what is missing ([Health checks](operations.md#health-checks-liveness-and-readiness)), with your own port if you changed it:

  ```sh
  curl -s http://127.0.0.1:3000/api/health/ready
  ```

- **"Migration … failed":** the message gives the reason. Fix it and run `docker compose up -d --wait` again, or go back to the version you had: [Undo an update](workspace-recovery.md#undo-an-update).
- **"Could not copy the database":** nothing was changed. The message says what to fix.

If you installed 0.1.5 or earlier from the README, the password and the version are not in `.env`, and the commands need `-f compose.yaml -f compose.image.yaml`. After step 1, with the server still running, [`scripts/setup.sh`](install.md#add-storage-to-a-server-you-already-have) saves them for you, and also turns on document uploads and saved connector credentials. Then go on with step 3.

In step 2 name a release, `latest` or `0.3`, whichever you want to follow. With `latest` or `0.3`, step 3 alone moves you to the newest image, but do step 1 too from time to time.

The database image is not part of an update. `compose.yaml` pins PostgreSQL 16, which gets fixes [until November 2028](https://www.postgresql.org/support/versioning/). Do not change its major version there: PostgreSQL 17 or 18 cannot read the data files of 16 and will not start. To use a newer one, restore a backup into [your own PostgreSQL](self-hosting.md#use-external-postgresql).

### Check who built the image

Each published image is signed by the workflow that built it. The [cloud install](../deploy/cloud/README.md#updates) can check that signature on every update. Docker Compose, Watchtower and Helm don't check it, so do it yourself when your policy asks for it. You need `jq` and the [GitHub CLI](https://cli.github.com), but no GitHub account. In the checkout of the release:

```sh
scripts/verify-image.sh 0.4.0
```

It prints the version with the exact image behind it, `0.4.0@sha256:…`, or says why it refuses.

- **Docker Compose:** `scripts/verify-image.sh --update 0.4.0` checks the image, then writes that line to `.env` and starts it. It takes the place of steps 2 and 3 [above](#docker-compose-by-hand). A refused image changes nothing.
- **Helm:** use the printed line as `image.tag`, and upgrade only when the check passed. Add your release's other [options](helm.md#upgrade):

  ```sh
  tag=$(scripts/verify-image.sh 0.4.0) && helm upgrade office "$CHART" -n compliance -f site.yaml \
    --set-string image.tag="$tag" --wait --timeout 35m
  ```

- **On a schedule, instead of Watchtower:** Watchtower can't check signatures, and a version with `@sha256:…` never moves. Remove `deploy/compose/auto-update.yaml` from `COMPOSE_FILE` and let `cron` run `scripts/verify-image.sh --update latest` after your backup.

## Update automatically

### Cloud install

Set `auto_update` when you install, and the server takes a backup and updates every Sunday at about 04:00 UTC. See [Updates](../deploy/cloud/README.md#updates).

### Docker Compose

[`deploy/compose/auto-update.yaml`](../deploy/compose/auto-update.yaml) adds [Watchtower](https://github.com/nicholas-fedor/watchtower), which pulls the newest image of your tag every Sunday at 04:00 UTC and restarts the app on it. The app applies the new migrations when it starts. Watchtower changes only the app: PostgreSQL stays on the image `compose.yaml` pins.

Add `:deploy/compose/auto-update.yaml` to the end of the `COMPOSE_FILE` line in `.env` and run `docker compose up -d`. Without that line, name the files instead:

```sh
docker compose -f compose.yaml -f compose.image.yaml -f deploy/compose/auto-update.yaml up -d
```

- Choose the tag with `OPEN_COMPLIANCE_VERSION`: `latest` for every release, or `0.3` for fixes only. A full release number such as `0.3.1` never changes, so Watchtower has nothing to update.
- Watchtower reads the Docker socket, which gives it full control of Docker on the host. Leave the file out if that is not acceptable, and use a notification instead.
- To change the time, edit the `--schedule` line. It is a cron expression with seconds first.
- The original `containrrr/watchtower` was archived in December 2025. The file uses its maintained fork, `nickfedor/watchtower`, pinned to one version.

To be told about a new release without changing anything, run [Diun](https://crazymax.dev/diun/) instead. It watches the image and sends a message, for example by email or to Slack, and never restarts a container.

### Kubernetes with Helm and Renovate

[Renovate](https://docs.renovatebot.com/) opens a pull request in your deployment repository when a new release is out, so each update is reviewed and recorded. Keep the values file in a folder of its own in that repository, named `values.yaml` so Renovate finds it, with the image pinned:

```yaml
# deploy/open-compliance/values.yaml
image:
  repository: ghcr.io/1lker/opencompliance
  tag: "0.3.1"
```

Add `renovate.json` at the repository root:

```json
{
  "extends": ["config:recommended"],
  "packageRules": [
    {
      "matchPackageNames": ["ghcr.io/1lker/opencompliance"],
      "groupName": "Open Compliance",
      "prBodyNotes": ["Release notes: https://github.com/1lker/openCompliance/releases/tag/v{{newVersion}}"]
    }
  ]
}
```

When the pull request merges, your pipeline installs the chart of the same release, so the chart and the image always match:

```sh
version=$(yq '.image.tag' deploy/open-compliance/values.yaml)
curl -fsSLO "https://github.com/1lker/openCompliance/releases/download/v$version/open-compliance-$version.tgz"
helm upgrade office "open-compliance-$version.tgz" -n compliance \
  -f deploy/open-compliance/values.yaml --wait --timeout 35m
```

Follow the steps in [Upgrade](helm.md#upgrade) for the backup before the upgrade. Leave Renovate's automerge off for this package, so a person reads the release notes first.
