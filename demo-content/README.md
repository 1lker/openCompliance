# Example document pack

These files are synthetic examples for the Open Compliance workspace. People are limited to the example roster, and the records use its Q3–Q4 2026 timeline. Do not add private people's details, customer information, credentials, internal hostnames, or a verdict of compliance, certification or audit readiness. Give actions owners and dates, and keep names, systems and ticket IDs consistent across files.

Add one text source in the appropriate folder and one object to the `files` array in `manifest.json`. Keep each source at or below 40 KB (40,000 bytes) and the entire `demo-content` tree at or below 2 MB (2,000,000 bytes). The builder refuses missing or oversized sources, unsupported renders and invalid entries. Output names and keys must be unique; use lowercase letters, numbers, hyphens and underscores in keys, and add an extension to an output name. A key is permanent: it determines the example upload's request ID.

Each entry has:

- `key`: stable lowercase identifier, at most 40 characters.
- `title`: document title, at most 160 characters.
- `source`: relative path under this directory.
- `output`: a simple lowercase file name and extension, without a directory.
- `render`: `pdf`, `docx`, `pptx`, `xlsx`, or `copy`.
- `classification`: `internal`, `confidential`, or `restricted`.
- `ownerRole`: `operator`, the example's active document owner.
- `kind`: `policy`, `procedure`, `evidence`, `report`, `register`, or `deck`.
- `starterEntry` and `libraryItemId`: optional starter control and evidence-item identifiers. When `libraryItemId` is present the loader pins the file to that adopted item; if both are given, the first component of `libraryItemId` must match `starterEntry`.

Use Markdown sources for `pdf`, `docx` and `pptx`, and CSV sources for `xlsx`. Presentations must not contain linked, online or embedded video; the builder inspects the rendered PPTX packages and refuses video or linked media. `copy` outputs only `.csv` and `.txt`: CSV is copied as CSV; plain text, Markdown and JSON sources may be copied to `.txt`. Markdown and JSON are never uploaded with `.md` or `.json` extensions. The JSON manifest describes the pack and is read by the loader; it is not uploaded.

Rendered spreadsheets use content-based column widths capped at 48 characters and wrapped cells. The first full-width row is bold and frozen, along with any preceding notes. If a named starter evidence item or its control has been retired, the example still uploads the document and logs that its pin was skipped; an unknown item remains an error.

Run the builder from the repository root with Docker available:

```sh
scripts/build-demo-pack.sh 1.2.3
```

It uses versioned containers for Pandoc, its PDF engine and Python, writes `dist/open-compliance-demo-pack-1.2.3.tar.zst` and the matching `.sha256`, and leaves rendered files out of Git. It fixes archive and document timestamps and sorts entries so identical inputs have the same checksum. The release still publishes its other assets if building or retrieving the pack fails; the pack is attached when it is available. The app reads the unpacked directory only when `OPEN_COMPLIANCE_DEMO_PACK_DIRECTORY` is set in example mode. Without it, the example uses its original seed. Existing keys keep their original documents and pins on later starts; new keys are added, while changed files or titles under an existing key do not overwrite the saved record.
