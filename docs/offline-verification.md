# Verify evidence offline

Evidence bundles and audit handoff packages can be checked on a second machine with no database and no network.

## Verify an evidence bundle offline

Open a captured check and choose **Download verification bundle**. The tar file contains a versioned manifest, the normalized capture, and the recorded check. The manifest holds SHA-256 digests for both evidence files, capture timestamps, and source scope. When the capture is linked to a date-window run, the manifest includes its earliest recorded window and coverage status.

The published image holds the verifier. Pull it on the second machine while that machine has a network, then run the verification with networking disabled and the bundle mounted read-only. Use the release of the server that made the file, or a newer one. Every command here calls the image `open-compliance-verifier`.

```sh
docker pull ghcr.io/1lker/opencompliance:latest
docker tag ghcr.io/1lker/opencompliance:latest open-compliance-verifier
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/evidence-bundle.tar,target=/bundle.tar,readonly" \
  open-compliance-verifier verify-bundle /bundle.tar
```

The verifier checks the files and reruns the recorded rule version. It reports the recorded and recomputed outcomes, including Insufficient evidence for valid captures with incomplete coverage. Use a trusted delivery channel when exporter identity matters.

To check with a verifier you built yourself, run `docker build -t open-compliance-verifier .` in a copy of this repository instead of the pull. The build compiles the whole server, so allow up to an hour.

Run `scripts/test-portable-evidence.sh` for the synthetic end-to-end verification in Docker.

## Verify an audit handoff package offline

Open an audit engagement and choose **Export handoff**. The panel exports a ZIP package and lists every earlier export with who made it, when, the engagement's state at the time, the manifest digest and the package file size. The package holds:

- `manifest.json`: the format version, both signing public keys and their SHA-256 fingerprints, the export time, the exporter, the engagement's state, the statement that the package is not a certification decision or an audit opinion, each section with whether it is included, not selected or not available yet, and the size and SHA-256 of every payload file. The `selectedEvidence` section names selected records the package does not carry (data subject requests, the other privacy records and the responsibility register) with their number, and `verify-handoff` prints that line.
- `manifest.sig`: the Ed25519 signature over the exact bytes of `manifest.json`.
- `manifest.ml-dsa-65.sig`: the ML-DSA-65 (FIPS 204) signature over those same bytes, with an empty context.
- `summary.pdf`: a readable list of what the package holds, written from `handoff.json`: the checks with their results, the exception approved for a check and its last day, and the audit team's latest dispositions, documents, controls, policies and other records with their files, finding reports, samples with how complete each population is, requests, and each disposition and follow-up with the record it is about. The Statement of Applicability, the ISO 27001 Statement of Applicability, the GitHub change sample and the GitHub repository coverage have one row each when the package holds them. Long lists stop at 500 rows and name how many more `handoff.json` holds.
- `handoff.json`: the engagement, its audit team, the selected evidence as pinned, every disposition and follow-up, and the Statement of Applicability when one is selected. A check whose result stands on a decision of a member, a people list confirmed by hand or a test marked as not applicable, carries it with its reason and history under `basis`.
- `documents/`: the bytes of each pinned document version.
- `records/`: one JSON file for each selected vendor, incident, change record and vulnerability, as the record stood at the export, for example `records/vendors/12.json`. `handoff.json` lists each under `records` with its title, file and SHA-256, which the verifier checks. A file holds what the audit team reads in the app: no vendor contacts or comments, and no restricted field of an incident selected with those fields hidden. A linked document or risk is named only when the package carries it too.
- `populations/`: each population released to the audit team, as `population.json` and `population.csv`. `handoff.json` lists it with its rule, completeness, gaps and every draw (with the seed of a random draw), and its digest is the SHA-256 of `population.json`, which the verifier checks. Populations not released to the audit team are left out.
- The audit team's request list, in `handoff.json` under `requests`: each request as the audit team sees it, with its sent answers and their decisions and the shared thread. Owners, internal dates, answers not sent and internal notes are left out. An answer's attached document is named by document and version; its file is in `documents/` only when that version is pinned to the engagement.

Each workspace has its own signing keys. Set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` to a file holding the server encryption secret: 32 random bytes encoded as text, for example the output of `openssl rand -base64 32`. The file is read as text, so a raw binary file is refused, and it must hold at least 32 characters, the output length of SHA-256. Make it readable only by the user the app runs as (for example mode `0400`); the server does not refuse wider permissions at start, because container secret mounts often default to wider modes. With Docker Compose, set it to the file's host path and add `compose.encryption-secret.yaml`, which mounts the file read-only as a Compose secret. Each use of the secret derives its own key with HKDF-SHA256 and its own info string; for handoff signing that AES-256-GCM key encrypts the private signing keys stored in PostgreSQL, and for Google Workspace another encrypts the refresh token that scheduled collection uses (see the [connector setup guide](connectors/google-workspace-setup.md#consent-and-the-encrypted-refresh-token)). Without the secret no package is exported (`409 handoff_signing_not_configured`). Back the file up with the database: a key encrypted under a lost or changed secret cannot sign (`409 handoff_signing_key_unreadable`) until an operator creates a new one. To rotate the secret itself, follow [Rotate the server encryption secret](encryption-rotation.md): one offline step re-encrypts everything it protects. The first export creates both keys. For an existing workspace, the next export adds ML-DSA-65 to the active key without replacing Ed25519. Operators can create or rotate both keys together in **Workspace settings → Audits**. Activity records each rotation. Retired keys stay listed for earlier packages. The package is not encrypted, so send it over a channel you trust.

Give the auditor both fingerprints through an independent channel. Use the fingerprints for that export, especially after a rotation. Take the verifier from a release that reads version 2. It needs neither a database nor a network connection.

```sh
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$(pwd)/open-compliance-audit-handoff.zip,target=/package.zip,readonly" \
  open-compliance-verifier verify-handoff /package.zip --fingerprint "ED25519 FINGERPRINT" \
    --ml-dsa-fingerprint "ML-DSA-65 FINGERPRINT"
```

Version 2 requires both signatures. `signingKey` and `mlDsaSigningKey` contain the algorithm, base64 raw public key and grouped SHA-256 fingerprint. Both signatures cover the version and both key headers. Changing the version or removing a header invalidates the signatures. Version 1 accepts only the Ed25519 header and signature, and rejects any ML-DSA header or signature file.

For an earlier version 1 package, use only `--fingerprint` with the Ed25519 fingerprint. This option alone checks the Ed25519 identity on either version. Adding `--ml-dsa-fingerprint` requires version 2 and checks the second identity too. Use both options for new exports to reject substitution of an entirely different, valid version 1 package.

The verifier checks the size and digest of every payload file and names any missing, changed or unexpected file. It accepts only the exact ZIP layout the exporter writes, including ZIP64 records for large packages, so a package with hidden entries, comments or file attributes that other ZIP tools could extract or act on does not verify. Control characters from the package are printed escaped. It exits with `0` when the package is verified and `1` when it is not. Without `--fingerprint` it still checks the package is intact, but says that its origin was not checked.
