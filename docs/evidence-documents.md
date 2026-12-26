# Private evidence documents

Operators upload evidence files under **Evidence > Documents**. The server stores the original bytes, computes their SHA-256 hash, and records the title, classification, owner, original file name, media type, size, uploader, and time. A new upload to a document adds an immutable version; earlier versions stay downloadable with their original hash.

Documents need the private evidence directory. Start the app with `-f compose.evidence-store.yaml` (it sets `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY`). Without it, the Documents page says that document storage is not set up, offers no upload to operators, and nothing is stored. The approval example always has the directory: its Compose file sets it on its own volume, and without the setting it uses `open-compliance/evidence` under the working directory.

## Upload limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES` | `8388608` (8 MiB, the evidence store's object limit) | Largest accepted file, from 1 byte up to the store limit. |
| `OPEN_COMPLIANCE_MALWARE_SCANNER` | Unset (no scan) | Address of a malware scanner you run ([Malware scan](#malware-scan)). |
| `OPEN_COMPLIANCE_DOCUMENT_CONTENT_TYPES` | PDF, PNG, JPEG, plain text, CSV, DOCX, PPTX and XLSX | Comma-separated media types accepted for upload, chosen from the default list. To disable Office uploads, set it to `application/pdf,image/png,image/jpeg,text/plain,text/csv` and restart the app. |

The app reads these settings at startup and refuses to start with an invalid value. The HTTPS ingress in `compose.https.yaml` accepts request bodies up to the evidence store's object limit, the largest value `OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES` allows, so the configured limit is the one that applies and the upload form shows it. A proxy of your own must accept bodies at least as large as the configured limit. The server refuses a file before storing anything when it is empty, larger than the limit, not on the allow-list, or when the SHA-256 the client declares differs from the hash of the bytes it received. Each refusal returns its reason.

Office packages may contain at most 2,000 ZIP entries, with at most 32 MiB per expanded entry, 96 MiB in total, and a 200:1 expansion ratio per entry. The content-types part is limited to 2 MiB. Ambiguous or unsafe entry names and encrypted, corrupt, or unsupported ZIP entries are refused.

Office packages are checked for macros, ActiveX parts and external relationships. Hyperlinks, the path on a Windows drive (`C:\`) of the template a Word document was made from, and Excel's placeholder for a lost workbook link are accepted. Any other external relationship is refused: a template on a network or web address, a link to another workbook, and pictures, objects or videos that load from outside the file. Break the link or embed the content, then upload the file again. Hyperlink addresses, embedded OLE objects, embedded HTML or RTF parts, DDE fields and links, and Excel data connections are not inspected. These checks are not malware scanning, which is a [setting of its own](#malware-scan); treat files from untrusted sources with care.

The declared media type alone never decides what is stored. The file name must end in an extension of that type (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.csv`, `.docx`, `.pptx` or `.xlsx`), and the contents must match. For Office files the server verifies the ZIP package, its content types and the main part for the declared format, rejects macro-enabled packages and `vbaProject.bin`, and bounds the number of entries, their expanded sizes and compression ratios. The compressed upload still obeys the configured size limit. PDF, PNG and JPEG need their signatures; plain text and CSV need valid UTF-8 without NUL bytes and must not open with HTML, XML or SVG markup. An HTML page labelled `text/plain` and a program named `invoice.pdf.exe` are both refused. File names with control characters or Unicode bidirectional controls (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are refused, because they can make a name display differently from what is saved. The size limit applies while the body is read, after the session and role checks.

## Malware scan

Uploaded files are not scanned for malware unless you run a scanner and give the app its address. The app speaks to `clamd`, the free daemon of [ClamAV](https://docs.clamav.net/). Files go to your own scanner only.

| `OPEN_COMPLIANCE_MALWARE_SCANNER` | Meaning |
| --- | --- |
| unset | No scan. Nothing in the app says that a file was scanned. |
| `clamav:3310` | Host and port of `clamd` |
| `/run/clamav/clamd.sock` | Its socket on the same machine |

With Docker Compose, `deploy/compose/malware-scan.yaml` runs ClamAV next to the app and sets the address:

```sh
docker compose -f compose.yaml -f compose.evidence-store.yaml -f deploy/compose/malware-scan.yaml up -d
```

ClamAV keeps its signatures in memory: plan [3 to 4 GB](https://docs.clamav.net/manual/Installing/Docker.html#memory-ram-requirements) for it. It downloads them at its first start, which can take some minutes, and updates them every day, so its container needs a way out to `database.clamav.net`.

**A file is kept only after the scanner said that it found nothing.** In every other case nothing is stored, and the person reads why:

| The scanner | The upload | API answer |
| --- | --- | --- |
| found something | is refused, and **Activity** records who sent which file and what was found | `422` `file_malware_found` |
| could not look into the whole file: a password, too many layers or too much content | is refused | `422` `file_not_scannable` |
| does not answer within 45 seconds, or answers something else | is refused; try again once the scanner is back | `503` `malware_scanner_unavailable` |

So while the scanner is down, nobody can upload, and no file waits unscanned or looks clean. The rest of the app works. **Setup check** under **Settings > Server health** shows whether the scanner answers and the date of its signatures, and warns when they are more than a week old. The app starts without it, and logs a warning; only with `APPROVAL_EXAMPLE` and content still to add, it waits up to ten minutes for the scanner, because the example's files are scanned too, and then starts without that content. An address that cannot be one stops the start.

Scanned are documents and their new versions, evidence sent for a control or a request, files on comments, training material and proof, report files, redacted copies, policies imported as Word or Markdown, signed and own agreements, customer questionnaires (also from visitors of the Trust Center), Prowler reports, evidence files in an imported archive, the workspace logo and the Trust Center icon. A file that a Trust Center visitor sends is refused in the same way, but only the server's log records it.

An imported archive is scanned four files at a time within one request, so one with many evidence files takes longer than an import without a scanner; the proxy in `compose.https.yaml` waits 210 seconds for it, so give one of your own a similar read timeout. When the scanner refuses a file, nothing of the archive is imported and an archive uploaded in parts is deleted. When the scanner does not answer, such an archive stays for another try until its session [expires](migrations.md).

Not scanned are:

- files stored before you set the scanner. Nothing in the app says that they are clean. Run `clamscan -r` over the evidence directory to check them;
- files the app reads once and does not keep, such as CSV lists, framework packs and answers imported from an old questionnaire;
- files that the app makes itself or collects from a connector.

A scanner finds what its signatures know. A file that passed is not proven harmless.

If you run `clamd` yourself, set `AlertExceedsMax yes`, `AlertEncryptedDoc yes` and `AlertEncryptedArchive yes` in `clamd.conf`; without them ClamAV calls a file clean when it could not look into all of it. They do not cover a file inside the upload that unpacks to more than `MaxFileSize`: ClamAV leaves it out and can still call the upload clean. So set `MaxFileSize` to the same value as `MaxScanSize`, as the Compose file does with 400 MB; then what is larger is refused. Keep `StreamMaxLength` above your upload limit. `clamd` has no sign-in and no encryption, so let only the app reach it, over a private network or a socket.

## Access

Operators of the workspace upload, read, and download documents. Reviewers, testers, and participants receive `403` in the document library, and each refused attempt is recorded in Activity. A reviewer opens the document versions shared with their audit engagement from the engagement, during its access window. The classification does not limit who can open a document: a **Restricted** document is never sent to an AI model, and everyone who can open **Documents** can open it. A document of another workspace answers exactly like a missing one (`404`). Uploads, downloads, and refused attempts appear in Activity.

Downloads are always served as attachments with `X-Content-Type-Options: nosniff` and a sandboxing `Content-Security-Policy`, so a browser never renders or runs a stored file inline.

Each document has a page of its own (`/evidence?section=document&document=<id>`), opened with "Open full record" in the side panel. It lists every control and evidence item the document is evidence for, with the state of each today, judged as the control itself judges it. A document accepted through an evidence request counts; one that waits for review does not yet. The list comes from `GET /api/documents/{id}/uses`, which passes the same access check as the document.

The starter control for risk assessment asks for a Statement of Applicability, unless every active framework is one that needs none, such as SOC 2. ISO/IEC 27001, 27701, 42001, HDS and a framework you added may need one. An item you changed or linked evidence to stays, and so does one in a workspace that has started a statement.

An evidence item that asks for a policy, or for the Statement of Applicability, needs no upload. It can rest on the approved policy or statement itself: published policies made from the template the item asks for are linked on their own, and **Use policy** or **Link approved policy** on the control links any other. The item always counts the version in force and is missing again once the policy is retired. A policy never covers a period of a control with recurring evidence: that still needs its own record, such as the scan or the backup log.

The document panel, the document's page and the full-screen view preview a stored file inside the app (PDF, PNG, JPEG, TXT, CSV, xlsx, docx, pptx). The preview reads the same download route, so each read passes the same access check, and draws the file itself: PDF pages on a canvas through PDF.js (scripts inside PDFs never run), pictures from a `blob:` address, and spreadsheet, Word and PowerPoint content as plain text. A stored file never becomes a page or a frame of the app's origin. The panel and the page read the file once the reader has stayed on a document for 400 ms, and that read is recorded in Activity as `document_viewed`, under Viewed and All, not among the changes shown first. A saved copy appears as `document_downloaded`. The entry records what the app asked for (`purpose=preview` on the route), so it tells the two uses of the app apart; a person who can preview a file can also save it.

The PDF preview uses PDF.js's build for older browsers. The oldest versions tried are Chromium 120 (the base of Chrome and Edge) and Firefox 134; Safari itself has not been tried. Where a PDF does not open, **Download** still saves the file.

## Training material files

A program manager can upload a training's material instead of linking to it (**People > Trainings**). It uses the same private evidence directory and size limit (`OPEN_COMPLIANCE_DOCUMENT_MAX_BYTES`), and its own fixed list of types: PDF, PowerPoint (`.pptx`), Word (`.docx`), MP4 video, PNG and JPEG. Office files pass the same package validation as evidence documents. `OPEN_COMPLIANCE_DOCUMENT_CONTENT_TYPES` does not change the training list. Longer videos stay hosted elsewhere and are added as a video address. Each person a training is assigned to downloads the file from My work; program managers download it from the training. A stored file is kept when its training moves to other material, and backups include it.

## Storage and encryption at rest

Document bytes live in the private evidence directory next to connector artifacts, as content-addressed files readable only by the app user (`0600` files in `0700` directories). Every read checks the bytes against their recorded SHA-256 hash. Document metadata lives in PostgreSQL.

The application does not encrypt document bytes or metadata itself. Encryption at rest depends on the storage under the evidence volume and the PostgreSQL volume: use an encrypted disk or encrypted volumes for both. Backups (`evidence.tar` and `database.dump`) contain the document bytes and metadata in readable form; keep them in private encrypted storage. Use an HTTPS origin so uploads and downloads are encrypted in transit.

## Backup and restore

`scripts/workspace-recovery.sh` includes every stored document version and external report file in `evidence.tar` and refuses a backup or restore whose archive lacks one the database references. Restore checks each archived file against its hash, and `verify-recovery` reads and hashes every stored document version and report file before the restored app starts. See [Backup, restore, and upgrade](workspace-recovery.md).

## Earlier manual evidence

Manual evidence recorded before documents existed stays valid. It records a custodian reference and a SHA-256 typed by the submitter; the product never received the file. Screens label it **Reference only, no stored file**.
