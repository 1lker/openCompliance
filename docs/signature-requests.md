# Signature requests

Configure the private evidence store and point `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` at the installation's existing encryption secret file. Back up that secret separately from the database and evidence store. The server generates the workspace's Ed25519 key on first completion and encrypts its private part under a dedicated key derived from the server secret. The workspace and public key are authenticated with the ciphertext.

In Policies, open a published revision and choose **Request signatures**, or choose **Signature requests** and **Upload agreement**. Select up to 20 current members. Use a static PDF of at most 6 MiB and 200 pages. Export a flattened copy with traditional cross-reference tables, without object streams or interactive features. Decoded page instructions are limited to 512 KiB per page and 8 MiB in total. The server rewrites validated uploads and freezes the resulting PDF. The hash on the completion certificate identifies the exact PDF presented to signers, which can differ from the original upload.

Each signer opens the PDF, reviews it, types their name and confirms from their own session. The confirmation stores the member, typed name, timestamp, session reference and document digest. It omits IP addresses and browser details. Refusal or cancellation ends the request without a sealed file. Start a new request to collect fresh signatures. Existing policy acknowledgements and publication sign-offs remain separate.

The PDF and its certificate have to show the title, the text and every name. A request is refused when a policy's text or an agreement's title contains [characters a PDF cannot show](policies.md#characters-a-pdf-cannot-show), and a signer whose name contains them is asked to write it in Latin letters. A name or title stored before this check appears in the certificate as "Written in characters this file cannot show", next to the member ID.

## Verify a completed PDF offline

Download **Signed PDF** and **Download verification data** from the same completed request. Keep the files together as `signed.pdf` and `proof.json`. The proof contains only the final file digest, algorithm, public key, key identifier and detached signature. The signature covers the 32 raw SHA-256 digest bytes of the entire PDF including its completion certificate.

Obtain the expected key identifier through an independently trusted channel. An administrator with read access can retrieve the pinned identifier from the installation database, substituting the workspace and numeric request ID.

```sql
SELECT key_id FROM signing_outcomes
WHERE workspace_id = 'example' AND request_id = 123 AND state = 'completed';
```

Retain this identifier separately at completion. It is the lowercase SHA-256 of the raw public key. After key rotation, use the identifier from the original completion. Using only the identifier inside a supplied proof would allow someone to replace both files and supply their own key.

On the offline computer, run the following with Python 3 and OpenSSL 3. Paste the independently obtained identifier at the prompt.

```sh
python3 - <<'PY'
import hashlib, json, subprocess, tempfile
from pathlib import Path

proof = json.loads(Path("proof.json").read_text())
public = bytes.fromhex(proof["publicKey"])
signature = bytes.fromhex(proof["signature"])
digest = hashlib.sha256(Path("signed.pdf").read_bytes()).digest()
with open("/dev/tty") as terminal:
    print("Trusted key identifier?", flush=True)
    expected = terminal.readline().strip()
if (proof["algorithm"] != "Ed25519" or len(public) != 32 or len(signature) != 64
        or digest.hex() != proof["sha256"] or proof["keyId"] != expected
        or hashlib.sha256(public).hexdigest() != expected):
    raise SystemExit("File digest or key mismatch")
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    # DER SubjectPublicKeyInfo header for a raw Ed25519 public key.
    (root / "key.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
    (root / "digest").write_bytes(digest)
    (root / "signature").write_bytes(signature)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                    "-inkey", "key.der", "-rawin", "-in", "digest", "-sigfile", "signature"],
                   cwd=root, check=True)
PY
```

Accept only a successful exit and `Signature Verified Successfully`. A failure means integrity or key provenance could not be established. Retrieve the files again from the installation and investigate any discrepancy. Verification establishes that the server sealed these bytes under the pinned key. The typed names and times are the server's record of the in-app confirmations.
