# Keep Open Compliance up to date

A new release usually comes out every week. Each one is listed on the [releases page](https://github.com/1lker/openCompliance/releases) with its notes and in the [changelog](../CHANGELOG.md), whose upgrade notes name every new database migration.

## Image tags

The image `ghcr.io/1lker/opencompliance` is published with these tags:

| Tag | What it follows |
| --- | --- |
| `latest` | The newest release |
| `0.1` | The newest release of 0.1, so only fixes within that line |
| `0.1.5` | That release only. It never changes |
| `main` | Every change to the main branch. Not for a workspace your company relies on |

Pin a release such as `0.1.5` when you want to choose when to update, and `latest` or `0.1` when an automatic update may move you on its own.

## Before an update

- An update applies every database migration since your version in one start, so you can skip releases.
- Migrations only go forward. An older version refuses to start on a database a newer one has migrated. To go back, swap in the copy the app took before migrating ([Undo an update](workspace-recovery.md#undo-an-update)) or restore the backup taken before the update.
- Take a backup first: [Backup, restore, and upgrade](workspace-recovery.md). If updates run on their own, schedule a nightly backup so a recent one always exists.

## Update by hand

| Install | Command |
| --- | --- |
| [Cloud install](../deploy/cloud/README.md#updates) | `sudo opencompliance update`. It takes a backup first. `sudo opencompliance update 0.1.6` moves to another release |
| Docker Compose with the published image | `docker compose -f compose.yaml -f compose.image.yaml pull` and then `up -d` with the same files |
| Docker Compose built from source | `git pull` and then `docker compose up --build -d` |
| [Kubernetes with Helm](helm.md#upgrade) | Download the new chart and run `helm upgrade` |

## Update automatically

### Cloud install

Set `auto_update` when you install, and the server takes a backup and updates every Sunday at about 04:00 UTC. See [Updates](../deploy/cloud/README.md#updates).

### Docker Compose

[`deploy/compose/auto-update.yaml`](../deploy/compose/auto-update.yaml) adds [Watchtower](https://github.com/nicholas-fedor/watchtower), which pulls the newest image of your tag every Sunday at 04:00 UTC and restarts the app on it. The app applies the new migrations when it starts. Watchtower changes only the app: PostgreSQL stays on the image `compose.yaml` pins.

```sh
docker compose -f compose.yaml -f compose.image.yaml -f deploy/compose/auto-update.yaml up -d
```

- Choose the tag with `OPEN_COMPLIANCE_VERSION`: `latest` for every release, or `0.1` for fixes only. A full release number such as `0.1.5` never changes, so Watchtower has nothing to update.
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
  tag: "0.1.5"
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
  -f deploy/open-compliance/values.yaml --wait --timeout 15m
```

Follow the steps in [Upgrade](helm.md#upgrade) for the backup before the upgrade. Leave Renovate's automerge off for this package, so a person reads the release notes first.
