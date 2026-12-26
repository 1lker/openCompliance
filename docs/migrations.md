# Import data

Operators migrate controls, evidence documents, plain-text policies, and framework mappings from another compliance platform under **Settings → Import**. Every migration starts with a dry-run preview that changes no workspace records, runs idempotently on confirmation, and records a persisted post-import report linking every migrated record to its source ID and explaining every unresolved item.

## Supported platforms

| Source platform | Input format | What carries over |
| --- | --- | --- |
| **CISO Assistant** (`ciso_assistant`) | `clica.py backup-full` `.tar.gz` archive (`backup.json.gz`, optional `backup-manifest.jsonl`, and `attachments/evidence-revisions/*`) | Controls (with `ref_id` preserved as `externalCode`), evidence documents and versions, control-document pins with collection dates, plain-text policies, requirement mappings to shipped or active custom packs, and policy-control links. |
| **Drata** (`drata`) | Read-only Drata Public API v2 snapshot `.tar.gz` bundle (`drata-snapshot.json` + downloaded `files/*` payloads) or standalone `.json` snapshot | Controls (with Drata `code` such as `DCF-1002` preserved as `externalCode`), `S3_FILE` evidence documents and versions, control-document pins dated by `filedAt` (falling back to `createdAt`), `BUILDER` HTML policies converted to plain text (up to 16,000 characters), requirement mappings to shipped or active custom packs, and policy-control links. |

## Provenance and observation period rules

- **No inferred pass:** Source assessment verdicts, completed tasks, Drata monitoring test results (`PASSED`, `FAILED`, `ERROR`), framework/control `isReady` flags, and audit statuses are recorded strictly as provenance-only findings (`no_inferred_pass`). They never create passing checks, connector check records, or linked check evidence in Open Compliance.
- **Observation periods:** Operators can rehearse and import all dates, a half-open UTC date range (`[periodFrom, periodUntil)`), or a point-in-time cutoff (`<= asOfOn`). Evidence dated outside the window is flagged in the preview and persisted report, and is skipped by default unless the operator opts in to importing outside-period evidence into the document register.
- **Evidence store rules:** Individual evidence files obey the same limits and verified file-type allow-list as manual uploads (`OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES`, up to 8 MiB, and verified PDF, PNG, JPEG, plain text, CSV, DOCX, PPTX or XLSX; see [Private evidence documents](evidence-documents.md)). Oversized files, empty files, and unsupported formats are reported in the preview and skipped without aborting the archive.
- **Idempotency:** Repeating the same archive digest and observation period options reuses existing records and returns the persisted report without duplicating controls, evidence versions, or pins.

## Large backups and chunked uploads

The HTTPS ingress (`deploy/nginx/open-compliance.conf.template`) limits individual HTTP request bodies to `8388608` bytes (8 MiB, matching `evidence_store::MAX_OBJECT_BYTES`), and those of a policy import to 9 MiB.

- **Single-request uploads (up to 8 MiB):** Archives up to 8 MiB upload directly to `POST /api/migrations/preview` and `POST /api/migrations`.
- **Chunked uploads (larger than 8 MiB):** For backups larger than 8 MiB compressed (including backups larger than 16 MiB decompressed), the web app automatically opens a staged upload session and streams sequential chunks up to 8 MiB each:
  1. `POST /api/migrations/uploads` creates a workspace-scoped upload session (`uploadId`).
  2. `PUT /api/migrations/uploads/{uploadId}/chunks?offset=<bytes>` appends each chunk at the exact byte offset (`409 upload_offset_mismatch` if out of order; `413 archive_too_large` if a chunk exceeds 8 MiB or the total exceeds a configured cap).
  3. `POST /api/migrations/preview?uploadId=<uploadId>` streams the staged archive from disk through gzip and tar decompression without buffering the full compressed file or raw tar stream in memory, and leaves the staged upload available for confirmation.
  4. `POST /api/migrations?uploadId=<uploadId>&expectedArchiveDigest=<sha256:...>` imports from the same staged file without re-uploading it.
  5. `DELETE /api/migrations/uploads/{uploadId}` discards the staged session and deletes its temporary file once the import finishes or is cancelled. An import that the [malware scanner](evidence-documents.md#malware-scan) refuses because of a file (`422`) does this itself. Unfinished sessions expire automatically after the session lifetime (8 hours, reusing `SESSION_MAX_AGE_SECONDS`).

### Deployment settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `OPEN_COMPLIANCE_MIGRATION_MAX_ARCHIVE_BYTES` | Unset (no total cap) | Optional maximum total compressed size, in bytes, accepted by a staged chunked upload session. Must be a whole number greater than zero when set; the app refuses to start with an invalid value. Each individual chunk still obeys the 8 MiB request limit, and each individual evidence file obeys `OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES`. |
| `OPEN_COMPLIANCE_MIGRATION_UPLOAD_DIRECTORY` | `<temp dir>/open-compliance-migration-uploads-<uid>` | Optional directory for staged upload `.part` files. Must be an owner-only (`0700`) directory owned by the app user; the app refuses to start if permissions are broader or the path is a symlink. The default is one fixed directory, so a staged upload survives an app restart, and the expiry sweep also removes the files of sessions staged before an unclean stop. The app never stages into a default directory another user owns; on a host shared with other local users, set this to a directory only the app user can reach. `compose.yaml` does not pass this setting, because another directory needs its own mount: add both in a Compose override file. |

Decompression remains bounded against gzip bombs: single-request archives obey the 16 MiB tar stream cap (`MAX_ARCHIVE_TAR_BYTES`, matching `portable_bundle::MAX_ARCHIVE_BYTES`). Staged chunked uploads have no cap on the whole tar stream. The files read into memory may take 256 MiB together, or four times the archive's compressed size when that is more (`HELD_BYTES_FLOOR` and `HELD_BYTES_PER_COMPRESSED`). Every entry counts towards that amount too, with each copy of its path that is kept, also when the file is empty, and a path longer than 4096 bytes (`ENTRY_PATH_BYTES_MAX`) is refused with `400`. One staged archive is read at a time: another one waits a few seconds and then answers `503 server_busy`. Each entry is bounded by the existing limits: metadata payloads (`backup.json.gz`, `backup-manifest.jsonl`, `drata-snapshot.json`) are capped at 8 MiB each (`MAX_BACKUP_JSON_BYTES` and `MAX_MANIFEST_BYTES`), evidence entries up to 8 MiB (`evidence_store::MAX_OBJECT_BYTES`) are buffered, oversized individual evidence entries above 8 MiB are drained without buffering up to the per-entry `MAX_ARCHIVE_TAR_BYTES` (16 MiB) guard, and any entry or trailing stream exceeding its bound returns `413 archive_too_large`.

## Add records from a CSV file

A list you keep in a spreadsheet does not need a migration. **Risks**, **Vendors**, **Assets** (under **Connectors**) and **People** each have **Import from CSV** in the page's menu.

1. Choose **Download template** and fill it in, or use your own file with the same column names. A file holds up to 1,000 rows. Save it as "CSV UTF-8".
2. Choose **Check file**. The review names each problem by its line and shows which records are already there. Nothing is saved yet.
3. Add the new rows. Rows to correct are left out. Correct them in the file and import it again: rows added before are not added twice.

An import only adds records and never changes one that exists. Records are matched by name, and people by work email. Imported vendors start as **Proposed** and still need approval. Importing people is offered on a computer or tablet, not on a phone.

Controls have an import of their own under [starter controls](self-hosting.md#starter-controls), and [vulnerabilities](vulnerabilities.md#bring-findings-in) and [changes](changes.md#bring-changes-in-from-another-tool) on their pages.

## Download a list as a CSV file

**Risks**, **Controls**, **Vendors**, **Incidents**, **Vulnerabilities** and **Assets** have **Download CSV** in the page's menu, for everyone who can read the list. The file holds the list as it is filtered and sorted, with every page of it, and only the records you can see in the app. It holds up to 50,000 records; filter a longer list first.

- The cells are separated the way your browser's region expects: a semicolon and a decimal comma where numbers are written 7,5, otherwise a comma. Names in any script open correctly in Excel.
- Text that a spreadsheet would run as a formula has an apostrophe before it, also after a comma, a semicolon, a tab or a line break inside a cell. An apostrophe typed before such a sign gets a second one. An import takes one apostrophe off again, also in a file that another program wrote.
- The other CSV downloads follow both rules: leavers and new hires, processing activities, policy acknowledgement lists, activity, questionnaire answers, vendor questionnaires and HIPAA risk assessments. Files kept as evidence or packed for an audit, and answers attached to an email to a customer, always have commas.
- A person who has set no name is written as "Name not set".
- States and choices are written by their API names, such as `in_use`, and times are in UTC. An empty cell means nobody has filled the value in. A risk with **Draft** `yes` still has the ratings suggested by the risk library.
- The files for risks, controls and vendors can be imported into another workspace. An import leaves out the columns it does not know, such as a vendor's status, and names each row it cannot add. Split a file with more than 1,000 risks or vendors before you import it.
- The file for vulnerabilities can be imported too, with two limits. The import does not read the status, so findings that were fixed or accepted come in as open. And it takes the file whole or not at all: an affected scope or an owner that the other workspace does not have stops it until you correct or clear that cell. Filter the list to the open findings first.

## Fetching a read-only Drata API v2 snapshot

Drata does not offer a single bulk UI export with stable internal IDs, control-policy links, and backdated `filedAt` timestamps. Open Compliance includes a read-only CLI helper that reads a Drata workspace through the documented Drata Public API v2 `GET` endpoints (never mutating Drata state) and packages a self-contained `.tar.gz` snapshot bundle ready for upload under **Settings → Import**:

```sh
export DRATA_API_TOKEN="<read-only Drata API key or OAuth2 access token>"
open-compliance-api fetch-drata-snapshot \
  --output drata-snapshot.tar.gz \
  --region us \
  --workspace-id 101
```

Options:
- `--output <file.tar.gz>` (`-o`): Destination path for the deterministic `.tar.gz` bundle containing `drata-snapshot.json` and downloaded `files/*` evidence and policy HTML payloads.
- `--region us|eu|apac`: Selects the documented Drata Public API v2 regional base URL (`https://public-api.drata.com/public/v2`, `.eu.`, or `.apac.`; defaults to `us`).
- `--base-url <url>`: Overrides the API base URL (for example against a local test fixture server).
- `--workspace-id <id>`: Selects the Drata workspace when the token can read more than one workspace (defaults to the workspace marked `primary: true`, or the sole workspace).
- `--token-file <path>`: Reads the Bearer token from a file instead of `DRATA_API_TOKEN`. The helper never accepts raw tokens on command-line arguments, disables HTTP redirects so credentials are never forwarded, strips signed artifact URLs before writing `drata-snapshot.json`, and never logs or writes secrets into the snapshot or error messages.
- `--no-artifacts`: Exports Drata metadata and `BUILDER` policy HTML without downloading binary `S3_FILE` evidence attachments.

The helper calls read-only `GET` endpoints using Drata's documented cursor pagination (`size=500`) and fetches companion endpoints whenever Drata's 10-item `expand[]` cap is reached (including `/policies/{id}?expand[]=controls`, `/evidence/{id}/artifacts`, `/controls/{id}/owners`, and `/frameworks/{id}/requirements/{reqId}/controls`). Non-file Drata artifacts (`URL`, `TICKET_PROVIDER`, cloud drive links, `TEST_RESULT`), binary-only `UPLOADED` or `EXTERNAL` policies, discarded policy versions, and out-of-scope entities (such as vendors, risks, devices, or personnel) are preserved in the preview's unresolved list rather than silently dropped.

## Access

Only members whose role grants workspace program management (`program_management:workspace`) can list migrations, stage chunked uploads, rehearse archives, run imports, or read migration reports. Other signed-in roles receive `403 role_not_allowed`. Every persisted import and staged upload session is scoped strictly to the signed-in member's workspace; requesting an import or upload belonging to another workspace returns `404 not_found` with a response identical to a missing record.
