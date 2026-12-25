# The nightly backup (deploy/compose/nightly-backup.yaml): the PostgreSQL client of the bundled database, and
# Python for scripts/workspace-recovery.sh. Keep the PostgreSQL image the one compose.yaml pins: a backup
# made by a newer client could not be restored into it.
FROM postgres:16-alpine@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf
RUN apk add --no-cache python3
ENTRYPOINT ["python3", "-u", "/opt/open-compliance/backup/nightly.py"]
