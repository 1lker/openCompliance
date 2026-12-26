# Optional Compose overlays

`compose.yaml` at the repository root runs Open Compliance on its own. The files here add one optional piece each, usually a connector's credentials mounted read-only as a Compose secret. Add them after `compose.yaml`, and run every command from the repository root:

```sh
docker compose -f compose.yaml -f deploy/compose/github.yaml up -d
```

Compose resolves paths in every file from the first file's folder, so the overlays behave the same as if they sat next to `compose.yaml`.

| File | Adds |
| --- | --- |
| `external-postgres.yaml` | Your own PostgreSQL instead of the bundled one ([self-hosting](../../docs/self-hosting.md#use-external-postgresql)) |
| `auto-update.yaml` | Weekly automatic updates of the app with Watchtower ([updates](../../docs/updates.md#docker-compose)) |
| `nightly-backup.yaml` | A backup every night into a folder you choose; `scripts/setup.sh --nightly-backup` adds it ([guide](../../docs/workspace-recovery.md#back-up-every-night)) |
| `malware-scan.yaml` | A malware scan of every uploaded file, with ClamAV on the same server ([guide](../../docs/evidence-documents.md#malware-scan)) |
| `approval-example.yaml` | The synthetic change approval example ([guide](../../docs/approval-example.md)) |
| every other file | One connector's secret files; [connector setup](../../docs/connector-setup.md) says which one each connector needs |

Every connector overlay starts with the line `# connector-overlay: an installed server adds this file when OC_CONNECTORS names it`. A server installed with [deploy/cloud](../cloud/README.md) adds only files that carry it, so give a new connector overlay that first line, and never give it to an overlay that is not a connector.

The overlays the cloud installs use (`compose.image.yaml`, `compose.https.yaml`, `compose.trust-center.yaml`, `compose.evidence-store.yaml`, `compose.encryption-secret.yaml` and `compose.demo.yaml`) stay at the repository root, because installed servers refer to them by those paths.
