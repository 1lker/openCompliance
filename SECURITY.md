# Security policy

Open Compliance stores compliance evidence, connector credentials and audit records, so we treat security reports as our top priority.

## Report a vulnerability

Please do not open a public issue, discussion or pull request for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/1lker/openCompliance/security/advisories/new)). Only the maintainers can read the report.

Include what you can of:

- the affected version, commit or image digest;
- the component (API, web app, a connector, Compose or a deployment package);
- steps to reproduce, or a proof of concept;
- the impact you expect, for example which role can read or change what it should not.

## What happens next

- We acknowledge the report within 3 working days.
- We confirm the problem, or explain why we do not consider it a vulnerability, within 10 working days.
- We fix confirmed problems in `main` first, publish a release and a GitHub security advisory, and credit you unless you ask us not to.
- We ask that you keep the details private until the advisory is published, or until 90 days after your report, whichever comes first.

## Thanks

[Valiente Technologies](https://valiente.com.tr/) and [otuva](https://github.com/otuva) contribute security research to Open Compliance. Thank you for your work and your care.

## Supported versions

Open Compliance is self-hosted. We fix security problems in the latest release and in `main`. Update to the latest release to receive fixes. To hear about one, choose **Watch > Custom** on the repository and tick **Releases** and **Security alerts**. The [hardening checklist](docs/hardening.md) lists what to set on your own server.

## Scope

In scope: this repository's code, the container image published from it, and the Compose and deployment files in it.

Out of scope: a deployment's own configuration (for example a weak password or an exposed database port), denial of service by volume, findings from automated scanners without a demonstrated impact, and problems in third-party services that a connector reads.

## Verify what you run

Release images are built by GitHub Actions from this repository and carry a signed build provenance attestation. See [docs/maintainers.md](docs/maintainers.md#verify-a-release) to check an image before you run it.

## How we scan

Every pull request runs a secret scan, dependency review and a workflow audit. CodeQL scans outside contributors' pull requests before they merge, and everything else once it is on `main`. Every night, scheduled workflows check the dependencies and the published images, attack a running instance and fuzz the parsers; every week they run Scorecard, a full-history secret scan and Semgrep. See [docs/security-scans.md](docs/security-scans.md).

## Cryptography

See the [cryptography inventory and post-quantum status](docs/cryptography.md) for algorithms, TLS key exchange and operator settings.
