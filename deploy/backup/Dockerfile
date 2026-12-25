# The nightly backup (deploy/compose/nightly-backup.yaml): the PostgreSQL client of the bundled database, and
# Python for scripts/workspace-recovery.sh. Keep the PostgreSQL image the one compose.yaml pins: a backup
# made by a newer client could not be restored into it.
FROM postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
RUN apk add --no-cache python3
ENTRYPOINT ["python3", "-u", "/opt/open-compliance/backup/nightly.py"]
