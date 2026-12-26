# Scheduled security scans

Besides the checks every pull request runs (`checks.yml`, `contribution-checks.yml`), these workflows run on a schedule against `main`. Only `codeql.yml` also runs for pull requests, and only for those of outside contributors, before they merge; pull requests of the owner, members, collaborators and bots are scanned once they reach `main`. Scheduled runs happen only on the public upstream repository, where standard GitHub-hosted runners are free; a maintainer can start any of them by hand from the Actions tab.

GitHub has been starting this repository's scheduled runs six to eight hours late (December 2026), so the times below are set for the evening in Türkiye (UTC+3): late, they fall in the night there, and on time they still come after the working day. A night takes two to three hours on at most seven standard runners at once; a job may run for six.

| Workflow | When (UTC) | What it checks | Where results go |
|---|---|---|---|
| `codeql.yml` | Mon 04:19, every push to `main`, and outside contributors' pull requests | CodeQL `security-extended` for Rust, TypeScript and the workflows | Code scanning, tool "CodeQL" |
| `security-daily.yml` | Daily 17:41 | Runs `dast.yml` and `fuzz.yml` below, and osv-scanner on the four lockfiles (Rust, `apps/web`, `website`, `deploy/docker/corepack`); cargo-deny advisories, licenses, bans and sources; Trivy on the published `ghcr.io/1lker/opencompliance:main` and `:latest` images, each for AMD64 and ARM64 (OS packages, libraries, secrets baked into layers) and a CycloneDX SBOM of each | Code scanning ("osv-scanner", "trivy-image-main", "trivy-image-latest", and each with "-arm64"); SBOM as a run artifact; cargo-deny fails the run |
| `scorecard.yml` | Tue 05:25 | OpenSSF Scorecard: branch protection, pinned actions, token permissions, signed releases, fuzzing, SAST and more | Code scanning ("Scorecard") and [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/1lker/openCompliance) |
| `security-weekly.yml` | Tue 17:56 | gitleaks over every commit on every branch; Trivy misconfiguration scan of the Dockerfile, Terraform and CloudFormation; hadolint; Semgrep security rules (open-source rules, no login, no metrics; Playwright specs excluded); zizmor with online audits | Code scanning ("gitleaks-history", "trivy-config", "hadolint", "semgrep", "zizmor"); a secret fails the run |
| `fuzz.yml` | Every night, from `security-daily.yml` | cargo-fuzz with AddressSanitizer, 30 minutes on each target in `scripts/security-scan/fuzz` (five when started by hand), continuing from the inputs earlier nights found | Code scanning ("Parser fuzzing") with the crashing input; a crash fails the run |
| `dast.yml` | Every night, from `security-daily.yml` | Builds this commit, starts the seeded approval example on loopback, cuts it off from the outside and runs what "Attacks on a running instance" lists | Code scanning ("Running app scan"); a finding, or a scan that did not run as intended, fails the run |

Dependabot (`.github/dependabot.yml`) opens update pull requests every Monday for Cargo, npm, GitHub Actions and the Docker base images.

## Attacks on a running instance

- `dynamic_check.py`: every API operation without a session and with every role that may not call it; session, cookie and one-time code handling; upload and download hardening; CSRF; CORS.
- `attack_check.py`: fills the example with records, then a second workspace's administrator calls every route that takes an id with the first workspace's ids and with made-up ones (the answers must match byte for byte), and sends every write with a body that names the first workspace or its records. The first workspace's rows must stay the same in every table, compared from the moment the app's background jobs have settled, which the script waits for, and a marker in its texts must not turn up in any answer. Narrower roles open by id each record their own lists leave out.
- OWASP ZAP: passive rules, signed out and as each example role. It takes some digits inside a SHA-256 digest for a card number; `zap_scan.py` drops such an alert only when the digits stand nowhere else in the answer.
- `api_input.sh`: Schemathesis sends malformed and random input to every operation in `apps/web/openapi.json`. A server error counts, except a 503, with which the app says that a feature is not set up, and a 502 or 504 on an operation whose contract states it: the scanned app is cut off, so no outside service answers it. The session length setting gets a few fixed malformed values instead, because a random one can end the session the scan runs in. A request that Schemathesis could not carry through, for example because no answer came in time, turns the run red too: the summary says so without naming it, and a private alert for each operation holds the request; when very many fail, one alert lists the operations.
- The app's own log: any panic during all of this.

`dynamic_gate.py` turns the results into findings. It also fails when a script left no report, when the app gave no answers or mostly 503, when too few random requests were judged by their content, as after a lost role or session, and when far fewer attacks reached a record than usual: the second workspace must be able to read its own lists before and after, so that its refusals mean something. A scan that tried nothing finds nothing. When one script breaks off, the others still run. The routes `attack_check.py` has no example record for are counted in the run summary.

To see and repeat a finding, start the approval example on your own machine, set the environment variables the script's header names, run that script against it, and run `dynamic_gate.py` without `--sarif`, which lists the findings. For malformed input, pass the seed from the alert as `SEED` and the limits from `dast.yml`.

## Where to look

- **Security tab → Code scanning**: every SARIF result above, filterable by tool. Dismiss a false positive there with a reason; it stays dismissed on later runs.
- **When an alert closes**: an alert of `dynamic_check.py`, `attack_check.py` or ZAP closes by itself once that script has run to its end without finding it again. A fuzz crash, a panic, a server error or a failed request from random input and anything found on a night when its script did not finish stay open until a person closes them, because a later night without them proves nothing. Close one only when its fix is on `main`. A closed alert stays closed if the same fault comes back, but the run is red again.
- **Security tab → Dependabot alerts** and **Secret scanning**: GitHub's own alerts, free on a public repository (turn them on under Settings → Code security).
- **Actions tab**: a red "Security (daily)" run means that cargo-deny, the attacks or the fuzz targets found something, or could not run; its summary says which, and the job log repeats that summary. It is one run and so one email a night, which GitHub sends to the person who last changed that workflow's schedule.
- **Never in public**: logs, run summaries and artifacts of a public repository are readable by anyone, and a finding may be an unfixed hole. The scans therefore print counts, and the rule, route, file and input stand only in code scanning. `findings.py` sends them there itself, because the `upload-sarif` action can print a finding's file and line into the job log. After a night with a crash, `fuzz.yml` neither prints how many inputs ran nor saves the corpus, since both would point at the parser. Discuss a real hole in a [private advisory](https://github.com/1lker/openCompliance/security/advisories), not in an issue or a pull request, until its fix is out.
- **No scheduled run at all**: the Actions tab lists every run with its event; a workflow whose list shows only "Manually run" a day after its time has no schedule registered. GitHub registers a schedule when a commit on `main` changes the workflow's `cron` line, so move the time by a minute in a pull request and check again after the new time.
- **Run summary** of every scan above: a short verdict per scanner (🟢 nothing to review, 🟡 to review, 🔴 serious), how much is still open in the Security tab and what to do; for Scorecard, the score and one row per check with what it means and how to raise it. `scripts/security-summary.py` writes them.

## Accepting a finding

Every exception lives next to the tool's config with a `Reason:` and a review date, so the scheduled runs stay quiet only for reviewed findings:

- `deny.toml` (cargo-deny) and `osv-scanner.toml` (osv-scanner; `effectiveUntil` forces a re-review)
- `.trivyignore`, `.hadolint.yaml`, `.semgrepignore`
- a `nosemgrep` comment with the reason on the finding's line; the weekly workflow leaves those findings out of the upload, because code scanning would open them as alerts anyway
- `.gitleaks.toml` (regex allowlists) and `.gitleaksignore` (fingerprints of reviewed findings in old commits)

The same tools, and more, run locally and offline with `scripts/security-scan.sh`; see [scripts/security-scan.md](../scripts/security-scan.md). Parser fuzzing (Area 6) also runs here every night (`fuzz.yml`), in 16 codegen units so that the build fits a standard runner. To reproduce a crash, copy the input from its alert (`base64 --decode | gunzip > crash`) and run the target's binary from a local Area 6 build with that file as its argument.
