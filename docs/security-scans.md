# Scheduled security scans

Besides the checks every pull request runs (`checks.yml`, `codeql.yml`, `contribution-checks.yml`), these workflows run on a schedule against `main`. None of them runs for pull requests, so a fork can never start one or reach a token. Scheduled runs happen only on the public upstream repository, where standard GitHub-hosted runners are free; a maintainer can start any of them by hand from the Actions tab.

| Workflow | When (UTC) | What it checks | Where results go |
|---|---|---|---|
| `codeql.yml` | Mon 04:19 (and every PR) | CodeQL `security-extended` for Rust, TypeScript and the workflows | Code scanning, tool "CodeQL" |
| `security-daily.yml` | Daily 02:39 | osv-scanner on `Cargo.lock` and `apps/web/pnpm-lock.yaml`; cargo-deny advisories, licenses, bans and sources; Trivy on the published `ghcr.io/1lker/opencompliance:main` and `:latest` images (OS packages, libraries, secrets baked into layers) and a CycloneDX SBOM of each | Code scanning ("osv-scanner", "trivy-image-main", "trivy-image-latest"); SBOM as a run artifact; cargo-deny fails the run |
| `scorecard.yml` | Tue 05:25 | OpenSSF Scorecard: branch protection, pinned actions, token permissions, signed releases, fuzzing, SAST and more | Code scanning ("Scorecard") and [scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/1lker/openCompliance) |
| `security-weekly.yml` | Wed 03:15 | gitleaks over every commit on every branch; Trivy misconfiguration scan of the Dockerfile, Terraform and CloudFormation; hadolint; Semgrep security rules (open-source rules, no login, no metrics; Playwright specs excluded); zizmor with online audits | Code scanning ("gitleaks-history", "trivy-config", "hadolint", "semgrep", "zizmor"); a secret fails the run |
| `fuzz.yml` | Sat 04:47 | cargo-fuzz with AddressSanitizer, five minutes on each import parser target in `scripts/security-scan/fuzz` (Prowler JSON, uploaded evidence, CSV redaction, change record CSV fields, migration archives, register import CSV) | Run summary with each target's final stats; a crash fails the run and its input and logs are the `fuzz-crashes` artifact |
| `dast.yml` | Thu 02:49 | Builds this commit, starts the seeded approval example on loopback, runs `scripts/security-scan/dynamic_check.py` (sign-in, session revocation, the role matrix on every route, one-time code replay, upload and download hardening, CSRF, CORS) and an OWASP ZAP passive scan signed out and as each example role | Run summary and the `dynamic-scan` artifact; any regression or a High ZAP alert fails the run |

Dependabot (`.github/dependabot.yml`) opens update pull requests every Monday for Cargo, npm, GitHub Actions and the Docker base images.

## Where to look

- **Security tab → Code scanning**: every SARIF result above, filterable by tool. Dismiss a false positive there with a reason; it stays dismissed on later runs.
- **Security tab → Dependabot alerts** and **Secret scanning**: GitHub's own alerts, free on a public repository (turn them on under Settings → Code security).
- **Actions tab**: a red scheduled run means cargo-deny, gitleaks or the dynamic checks found something. GitHub emails the person who last changed that workflow's schedule.
- **No scheduled run at all**: the Actions tab lists every run with its event; a workflow whose list shows only "Manually run" a day after its time has no schedule registered. GitHub registers a schedule when a commit on `main` changes the workflow's `cron` line, so move the time by a minute in a pull request and check again after the new time.
- **Run summary** of every scan above: a short verdict per scanner (🟢 nothing to review, 🟡 to review, 🔴 serious), what is still open in the Security tab and what to do; for Scorecard, the score and one row per check with what it means and how to raise it. `scripts/security-summary.py` writes them.

## Accepting a finding

Every exception lives next to the tool's config with a `Reason:` and a review date, so the scheduled runs stay quiet only for reviewed findings:

- `deny.toml` (cargo-deny) and `osv-scanner.toml` (osv-scanner; `effectiveUntil` forces a re-review)
- `.trivyignore`, `.hadolint.yaml`, `.semgrepignore`
- a `nosemgrep` comment with the reason on the finding's line; the weekly workflow leaves those findings out of the upload, because code scanning would open them as alerts anyway
- `.gitleaks.toml` (regex allowlists) and `.gitleaksignore` (fingerprints of reviewed findings in old commits)

The same tools, and more, run locally and offline with `scripts/security-scan.sh`; see [scripts/security-scan.md](../scripts/security-scan.md). Parser fuzzing (Area 6) also runs here weekly (`fuzz.yml`). Its targets link the controls crate and with it the AWS SDK, and a fuzz-instrumented build of `aws-sdk-ec2` alone needs more memory than a standard runner has, so the workflow builds in 16 codegen units, one compiler at a time, and `scripts/security-scan/fuzz/prepare.py` builds every `aws-sdk-*` crate unoptimized and without debug info; the fuzz targets never run connector code. To reproduce a crash, download the `fuzz-crashes` artifact and run the target's binary from a local Area 6 build with the crash file as its argument.
