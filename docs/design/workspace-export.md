# Recovery export for one workspace

**Proposal for [#1401](https://github.com/1lker/openCompliance/issues/1401).**
The owner must review the security design before implementation starts.
The acceptance criterion is an offline restore into an empty installation
with exactly the selected workspace's portable records and evidence.

Only the source and target of a `multi` deployment may use this workflow.
With `OPEN_COMPLIANCE_DEPLOYMENT_MODE` unset or `single`, keep first setup,
settings, screens, routes and recovery unchanged. Register no export
operations, start no worker and require no storage or keys in that mode.

[Installation recovery](../workspace-recovery.md) stays separate.
Despite its name, [workspace-recovery.sh](../../scripts/workspace-recovery.sh)
writes a PostgreSQL dump of the installation, a manifest with secret
references and, for external storage, an evidence archive. Never run it
for this job, even as an intermediate step. Filtering that backup would
already have copied other companies' data.

## Who can start and check a job

- The [platform API](../api.md#platform-api) guard admits the mounted
  platform key for an active or suspended workspace. Preserve its request
  budget, backend-only authentication and call logging. The key cannot
  impersonate a member, read records or choose a recipient.
- A directly signed-in workspace administrator may request the same job
  for their active workspace. Derive the workspace from the guarded
  transaction. Exclude embedded sessions, service accounts and other
  roles. Recheck membership, role and suspension before reading and
  before publication. Fail a revoked request. A platform caller can
  request a fresh job during suspension.
- Authorize status reads the same way, binding the opaque job ID to the
  authorized workspace. A foreign job and a missing job give identical
  404 responses. Both operations return only job ID and state on success.
  No contents, counts, digest, path, download link or storage credential
  crosses either interface. Only the storage operator can release a copy
  after independently checking the recipient and workspace.

## Snapshot boundary

Read one repeatable-read, read-only database snapshot at the current
migration level. Record its UTC time as `backupTakenAt`. Keep an explicit
versioned list of record types, portable fields, ownership joins and
excluded fields. Review it with each schema change. Refuse an unclassified
table, field or reference. Never serialize whole rows by default.

| Include | Rule |
| --- | --- |
| Workspace and settings | Preserve ID, display name, non-secret policies, retention, legal holds, branding, connector selections and schedule definitions. Keep external actions disabled on restore. |
| People and records | Preserve workspace memberships, role definitions and assignments, local attribution, controls, checks, reviews, audits, risks, tasks, training, comments, signatures and their history. Project only workspace-local fields of shared identities. Keep public verification material for historical signatures. |
| Activity | Preserve this workspace's event order, timestamps, local actors and allowed details through the snapshot. Project structured payloads field by field. The job's later outcome remains at the source. |
| Evidence | Include authorized inline bytes, live private files, versions and their relationships. Preserve tombstones and redaction restrictions without recovering purged bytes. |

Filter every root by workspace ID. Reach children without that column
through a declared parent in the same snapshot. Check both ends of every
relationship, including IDs inside structured data. Resolve built-in
catalogue references against the target release. Fail on a foreign or
unresolved dependency. Never follow an arbitrary link to complete a row.

For private evidence use
[`evidence_object_references`](../../apps/api/migrations/0512_signature_evidence.sql)
with the selected workspace ID and `live`. Confirm each reference against
its included owning record and object access rules before reading the
store. Require equality between the two sets of live digests. Read each
distinct object once and verify its length and SHA-256. A shared digest
allows only the bytes independently referenced here. Omit all other
owners and reference counts. Never enumerate the source store or use
the installation-wide `live_evidence_objects` view for selection. If a
purge wins the race or a required object fails verification, fail the job.

### Never export

- Another workspace's rows, files or settings, global identity profiles,
  deployment logs, sign-up queue, installation identity, database roles,
  migration ledger, restore markers or operational job queues.
- Environment or file settings, secret references, platform key, server
  encryption secret, private signing keys, connector or webhook secrets,
  including this workspace's sealed values. Omit credential-bearing URLs.
- Sessions, access codes, invitations, first setup tokens, OIDC attempts,
  challenges, password resets, password hashes, passkeys, MFA material,
  bearer tokens, token hashes and reusable access grants.

Keep historical attribution without granting access. Where a required
credential cannot be omitted, represent the integration as disconnected.
If no safe representation exists, fail and require a format review.
Treat free text and uploaded files as sensitive even after field selection.
A user may have put confidential data inside them.

## Package and custody

Use a distinct `open-compliance-workspace-v1` format. Inside the encrypted
package, write a UTF-8 JSON `manifest`, a `records.ndjson` stream in stable
type and primary-key order, and an optional `evidence.tar` with one regular
file per lowercase SHA-256 digest. Each record has a known type, local
key and typed fields. No SQL, executable restore instructions or source
paths. Reject installation recovery formats in this reader and vice versa.

The manifest binds format, schema revision, workspace ID, job ID,
`backupTakenAt`, `storageMode`, per-type counts, record stream length and
SHA-256, and the sorted digest and length of every external file.
For external storage require `evidenceDigest` over the archive. For inline
storage require no archive or external references. Describe omissions by
category only. There is no `database.dump` or `secretReferences` list.

Write to a private operator-controlled export location outside the web
root and live evidence store. Use a server-generated, create-only job
name. Stream into encrypted staging. Sign the manifest with a dedicated
export signer and encrypt the entire package to the configured recovery
recipient using a reviewed authenticated envelope format. Pin the signer
and recipient independently of the package. Keep the decryption key
offline and separate from the worker and platform key. Refuse missing
configuration. The operator retains a protected receipt binding job,
workspace, ciphertext digest and expiry for offline comparison.

## Job states and audit trail

1. **Queued.** Authorize and lock the workspace, persist the job and
   record its start in one transaction. Allow one outstanding job per
   workspace. A duplicate authorized request returns that job.
2. **Running.** One worker holds a time-limited lease. Capture the
   snapshot, stream the package and verify the stored ciphertext against
   the receipt. Keep it inaccessible to the release process.
3. **Completed.** Under the workspace lock, recheck authority and the
   lease, then commit the receipt, state and completion events together.
   Only committed receipts authorize release. Completion records durable
   storage. A successful restore drill is a separate fact.
4. **Failed.** On any error or expired lease, invalidate the worker and
   commit failure events with the state. Reconcile abandoned jobs after
   an outage. Remove uncommitted objects and partial uploads, retrying
   cleanup until confirmed. A new request gets a new ID and snapshot.

For **each start, completion and failure**, append one workspace Activity
event and one durable deployment log event, including administrator starts
and asynchronous outcomes. Record UTC time, workspace and job IDs,
initiator kind, action, state and a bounded failure code. Keep member
attribution in Activity only. Correlate platform starts with the guard's
`platform_calls` ID. Its HTTP status alone cannot describe job completion.
Never log payloads, object names, secrets, raw errors or links. Enforce
one event per job and transition in each log. If either write fails, roll
back the transition and withhold release. Deployment history survives
workspace deletion.

## Restore drill and acceptance

1. Prepare an isolated, freshly migrated `multi` target at the same
   revision with its own installation identity and keys. Require zero
   workspaces (including `default`), no tenant rows and an empty private
   store. Record the clean system baseline. Keep traffic, sign-in,
   collection, notifications, public sharing and outbound calls off.
2. Match the operator's receipt to the intended workspace and job.
   Authenticate and decrypt offline, verify the pinned signature, then
   validate the schema, counts, lengths, hashes and exact archive member
   list before importing. Stage files in a fresh private store. Load
   records transactionally with constraints enabled. Leave the workspace
   suspended. Discard the isolated target and staging on any failure.
3. Independently enumerate all tables, including children without a
   workspace ID. Compare the delta from the baseline with the approved
   projection, including keys, values, settings and ordered Activity.
   Require exactly one workspace, no orphan or foreign relationship,
   no imported credentials and no unexpected system changes. Compare
   the entire target store with the expected live digest set in both
   directions and rehash every file and inline object.
4. Run [`verify-recovery`](../../apps/api/src/deployment_check/recovery.rs)
   before bootstrap. Require exit 0, `database: current`,
   `transientSignIn: absent`, and `privateEvidence: verified` or
   `not_referenced` only for an empty reference set. Require
   `encryptionSecret: not_referenced` on this clean target before issuing
   new credentials. Encryption warnings can coexist with exit 0. The
   command checks referenced objects but cannot detect extra files or
   prove workspace isolation.
5. Record the receipt digest, result, operator, time and duration outside
   the restored dataset. Keep drills isolated. For cutover, independently
   verify the administrator, establish fresh sign-in and credentials,
   review permissions and explicitly resume services.

For acceptance, seed two synthetic workspaces with overlapping local keys,
a shared person and digest, distinct files, inline evidence, tombstones,
different settings and Activity. Build expected sets from the fixtures
independently of the exporter. Export each direction, including a
suspended source. Inspect the decrypted package **and** restored target
against those sets. Require zero foreign markers and exact equality,
including an empty-evidence case. Repeat with a foreign child, extra
file, missing object, altered manifest and nonempty target. Each must
fail before release or activation.

## Threats and controls

| Threat | Required response |
| --- | --- |
| Stolen platform key or guessed job ID | Separate initiation from custody. Bind status to workspace and reauthorize every read. No caller-selected destination. |
| Cross-workspace join, shared digest or stale permission | Check ownership and object access in the snapshot, then recheck authority at publication. Fail closed on ambiguity. |
| Leaked archive or substituted recipient | Encrypt before storage, restrict storage access, pin keys out of band and audit operator release. A compromised source operator remains a trusted-party risk. |
| Tampering, replay or wrong company | Verify the signature and every digest against the expected job and workspace from an independent receipt. Require explicit operator selection of the recovery point. |
| Malicious archive or resource exhaustion | Bound jobs, bytes, entry counts and time. Reject duplicate keys, unknown types, links, traversal, sparse files and trailing data. Never unpack arbitrary paths. |
| Crash, stale worker or deletion during export | Fence writes by lease, serialize deletion with job transitions and refuse deletion during outstanding work. Reconcile staging before release. |
| Restored access or unintended side effects | Restore offline with fresh identity, disabled integrations and no usable sign-in material. Require explicit cutover. |

## Decisions for the owner's security review

- **Require a completed export before deletion?** Recommend yes for
  ordinary deletion. Preserve the existing 30 continuous days of
  suspension and active legal hold veto in
  [the deletion guard](../../apps/api/migrations/0469_platform_workspaces.sql).
  Under the same lock require an unexpired, available completed copy from
  this suspension. Invalidate it on resume or subsequent changes to
  recoverable business data, including background writes. Exclude export
  bookkeeping from this freshness check. Refuse deletion if freshness
  cannot be proven. Where retention policy forbids a copy, require a
  separately approved and logged erasure procedure, never a platform
  override or a bypass of a hold.
- **Who controls retention and release?** Recommend a finite operator
  policy agreed per workspace before enabling export. Require independent
  recipient verification, log handoff and expiry, and purge expired
  copies and replicas subject to holds. Deleting live rows alone leaves
  this separate copy.
- **How portable should v1 be?** Recommend same-revision, empty-target
  restore only, with fresh credentials even for the same operator.
  Defer merges, remapping and credential transfer. Require review of
  the concrete field inventory, envelope library, key custody and
  recovery procedure before implementation.
