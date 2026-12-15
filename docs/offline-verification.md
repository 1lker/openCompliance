# Verify evidence offline

Evidence bundles and audit handoff packages can be checked on a second machine with no database and no network.

## Verify an evidence bundle offline

Open a captured check and choose **Download verification bundle**. The tar file contains a versioned manifest, the normalized capture, and the recorded check. The manifest holds SHA-256 digests for both evidence files, capture timestamps, and source scope. When the capture is linked to a date-window run, the manifest includes its earliest recorded window and coverage status.

Build the verifier image on the second installation while package registries are reachable. Run the verification with networking disabled and the bundle mounted read-only.

```sh
docker build -t open-compliance-verifier .
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/evidence-bundle.tar,target=/bundle.tar,readonly" \
  open-compliance-verifier verify-bundle /bundle.tar
```

The verifier checks the files and reruns the recorded rule version. It reports the recorded and recomputed outcomes, including Insufficient evidence for valid captures with incomplete coverage. Use a trusted delivery channel when exporter identity matters.

Run `scripts/test-portable-evidence.sh` for the synthetic end-to-end verification in Docker.

## Verify an audit handoff package offline

Open an audit engagement and choose **Export handoff**. The panel exports a ZIP package and lists every earlier export with who made it, when, the engagement's state at the time, the manifest digest and the package file size. The package holds:

- `manifest.json`: the format version, the signing public key and its fingerprint, the export time, the exporter, the engagement's state, the statement that the package is not a certification decision or an audit opinion, each section with whether it is included, not selected or not available yet, and the size and SHA-256 of every other file.
- `manifest.sig`: the Ed25519 signature over the exact bytes of `manifest.json`.
- `handoff.json`: the engagement, its audit team, the selected evidence as pinned, every disposition and follow-up, and the Statement of Applicability when one is selected.
- `documents/`: the bytes of each pinned document version.
- `populations/`: each population released to the audit team, as `population.json` and `population.csv`. `handoff.json` lists it with its rule, completeness, gaps and every draw (with the seed of a random draw), and its digest is the SHA-256 of `population.json`, which the verifier checks. Populations not released to the audit team are left out.
- The audit team's request list, in `handoff.json` under `requests`: each request as the audit team sees it, with its sent answers and their decisions and the shared thread. Owners, internal dates, answers not sent and internal notes are left out. An answer's attached document is named by document and version; its file is in `documents/` only when that version is pinned to the engagement.

Each workspace signs with its own key. Set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` to a file holding the server encryption secret: 32 random bytes encoded as text, for example the output of `openssl rand -base64 32`. The file is read as text, so a raw binary file is refused, and it must hold at least 32 characters, the output length of SHA-256. Make it readable only by the user the app runs as (for example mode `0400`); the server does not refuse wider permissions at start, because container secret mounts often default to wider modes. With Docker Compose, set it to the file's host path and add `compose.encryption-secret.yaml`, which mounts the file read-only as a Compose secret. Each use of the secret derives its own key with HKDF-SHA256 and its own info string; for handoff signing that AES-256-GCM key encrypts the private signing keys stored in PostgreSQL, and for Google Workspace another encrypts the refresh token that scheduled collection uses (see the [connector setup guide](connector-setup.md#consent-and-the-encrypted-refresh-token)). Without the secret no package is exported (`409 handoff_signing_not_configured`). Back the file up with the database: a key encrypted under a lost or changed secret cannot sign (`409 handoff_signing_key_unreadable`) until an operator creates a new one. Rotating the secret itself needs a step that re-encrypts what it protects, which is not built yet. The server creates a workspace's first key with its first export; an operator rotates the key under **Setup check**, retired keys stay listed so earlier packages still verify, and Activity records each rotation. The package is not encrypted, so send it over a channel you trust.

Give the auditor the fingerprint by a channel other than the package. They verify the package with no database and no network:

```sh
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/open-compliance-audit-handoff.zip,target=/package.zip,readonly" \
  open-compliance-verifier verify-handoff /package.zip --fingerprint "FINGERPRINT"
```

The verifier checks the signature, that the fingerprint matches, and the size and digest of every file, and names any file that is missing, changed or not in the manifest. It accepts only the exact ZIP layout the exporter writes, including ZIP64 records for large packages, so a package with hidden entries, comments or file attributes that other ZIP tools could extract or act on does not verify. Control characters from the package are printed escaped. It exits with `0` when the package is verified and `1` when it is not. Without `--fingerprint` it still checks the package is intact, but says that its origin was not checked.
