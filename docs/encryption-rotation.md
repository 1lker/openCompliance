# Rotate the server encryption secret

Schedule downtime for the entire operation. Keep the API, workers, scheduled jobs and
automatic restarts **stopped** until verification finishes. Servers cache keys. A running
process could save data with the old key after commit. The command refuses other visible
PostgreSQL client sessions in this database (including idle pools, checked in
`pg_stat_activity` before and after), and takes exclusive locks without waiting. It cannot
detect disconnected processes or prevent a later reconnect. Use a direct database connection
and disconnect monitoring clients too.

1. Back up the stopped installation, including PostgreSQL and private evidence. Keep the
   corresponding current secret separately, with restricted access. Check you can restore both.
   Use the API binary matching the migrated database. Allow disk space for updated rows and
   transaction logs.
2. Stage a fresh random secret in a separate, private file readable by the operator and
   service account. For example, in a protected directory use
   `(umask 077; set -C; openssl rand -hex 32 > next.key)`. Never overwrite the current file.
3. With the installation's normal database configuration, run the following as the operator.
   Only paths appear in the environment. Neither file is modified.

   ```sh
   export OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/current.key
   export OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE=/secure/next.key
   open-compliance-api rotate-encryption-secret
   ```

   The command authenticates every sealed value before the first update, including retired
   signing keys. It re-seals with fresh nonces and the original authenticated context, checks
   every value with the replacement and commits once. It leaves sign-in
   secrets kept from before the server had an encryption secret alone; the next start seals them.
   The underlying signing keys, tokens and passwords stay the same. Previously issued
   unsubscribe links and service-token rotation recovery proofs derived from the old secret
   may stop working. Finish outstanding token rotations first.
4. After commit, point every instance at the replacement, remove the replacement variable,
   and run `open-compliance-api verify-recovery` with the new configuration. Inspect
   `encryptionSecret` explicitly, even on exit code zero. Expect `verified` (or
   `not_referenced` when no active sealed records exist). Restart only after confirmation.
   Take a fresh backup. Keep each old secret separately until its last backup expires.

## Failure and rollback

A refusal or error before commit rolls back all updates. Correct the cause and retry with
the same two files. A second run after success with the original inputs refuses to rewrite
values it cannot authenticate. If the connection was lost during commit, keep services
stopped. Run `verify-recovery` separately with each file. If only the new one verifies, finish
step 4. If only the old one verifies, retry. Recovery skips retired keys. If the result is
inconclusive, restore the pre-rotation backup with its original secret before proceeding.
Never start with a guessed key.

To undo a confirmed rotation, repeat the offline command with the paths reversed and
verify the original configuration before restarting. Alternatively restore the matched
backup and original secret, accounting for any writes since that backup. Without the
matching secret the database alone cannot recover sealed values.
