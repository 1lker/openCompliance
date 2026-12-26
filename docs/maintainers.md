# Maintainers

How the repository is protected, how a release is made, and how anyone can check that an image came from this repository. Contributors start with [CONTRIBUTING.md](../CONTRIBUTING.md).

## Who can merge

[`.github/CODEOWNERS`](../.github/CODEOWNERS) names the code owners: [@1lker](https://github.com/1lker) and [@canerkosem](https://github.com/canerkosem). Either one's approval lets a pull request merge, but nobody can approve their own, so @canerkosem's pull requests need @1lker's approval. @1lker is the repository admin and may merge his own pull requests without an approval or before the hosted checks finish (tick **Merge without waiting for requirements to be met**). Everyone else contributes through a fork and a pull request.

## Rulesets

The rulesets live in [`.github/rulesets`](../.github/rulesets) so changes to them are reviewed like code. Rulesets need a public repository (or GitHub Pro). Apply them once, and again after editing a file:

```sh
for f in .github/rulesets/*.json; do
  gh api --method POST repos/1lker/openCompliance/rulesets --input "$f"
done
```

To update an existing ruleset, find its ID with `gh api repos/1lker/openCompliance/rulesets` and `PUT` the file to `repos/1lker/openCompliance/rulesets/<id>`. You can also import a file under **Settings → Rules → Rulesets → New ruleset → Import a ruleset**.

| Ruleset | What it enforces | Who can bypass |
|---|---|---|
| `main-checks.json` | No deletion, no force push, linear history, changes only by pull request, squash merge only, conversations resolved, required checks green (`verify`, `DCO`, `Secret scan`, `Workflow security`, `Dependency review`) and no new high CodeQL alert | Repository admins, by merging a pull request (they run the same checks locally) |
| `main-review.json` | One approving review from a code owner, on the latest push, by someone other than the last pusher | Repository admins, by merging a pull request (never by pushing) |
| `release-tags.json` | Only admins create `v*` tags; tags cannot be moved or deleted | Repository admins |

The `verify` job runs the full suite (Rust tests, database tests, contract check, web build and the Playwright matrix against Compose). While the repository is private it only runs when started by hand, so a required check reports as skipped.

## Repository settings

Set these under **Settings** once the repository is public:

- **General → Pull requests:** allow squash merging only; enable *Always suggest updating pull request branches* and *Automatically delete head branches*.
- **Actions → General:** *Fork pull request workflows from outside collaborators* → **Require approval for all external contributors**. *Workflow permissions* → **Read repository contents and packages permissions**; leave *Allow GitHub Actions to create and approve pull requests* off.
- **Advanced Security:** enable *Private vulnerability reporting*, *Dependency graph*, *Dependabot alerts* and *security updates*, *Secret scanning* with *Push protection*, and *Code scanning* (the [CodeQL workflow](../.github/workflows/codeql.yml) is already set up; do not also enable default setup).
- **General → Releases:** enable *immutable releases*, so a published release's assets and tag cannot change.
- **Environments:** if a workflow ever deploys with a secret, put that secret in an environment limited to the `main` branch, with a required reviewer. Never give a secret to a workflow that a pull request can start.

## Make a release

1. Pick the version from the commits since the last release (`v0.y.z` while the API may still change). A release with new features raises the middle number, one with only fixes the last; what a user sees decides, not how much was merged. Rename `## Unreleased` in [CHANGELOG.md](../CHANGELOG.md) to the version and date, check that its upgrade notes list every new migration (`git diff --name-only <last tag> -- apps/api/migrations`) and any setting an operator must change. In the same pull request, pin the README quick start and [docs/install.md](install.md) to the new version (`--branch vX.Y.Z`) and update the connector count in `website/lib/facts.mjs`; the website check fails when the README pins another release. Run `node scripts/update-vulnerability-lists.mjs`, which renews the list of known exploited vulnerabilities and, when they are over four weeks old, the EPSS scores for servers without internet access; it stops without writing when a list is damaged or shrank by over a tenth. Servers take the shipped lists whatever their size, so find out why one shrank before you run it again with `--accept-smaller`. Merge that first.

   Before that pull request, merge one that names up to three new features for **What's new** in the Help menu: a line each in `apps/web/src/about/highlights.ts` with the version, the day and the page, and its name under `help.news` in `shell-home.json` in all nine languages. It changes the app, so it has to be in the image the release takes from `main`.

   Every few releases, look through AWS's [list of managed policies](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/policy-list.html) for a new one that allows everything, all but a few things or all of IAM, and add it to `KNOWN_POLICIES` in `apps/api/crates/aws/src/aws_connector/collect/identity_center.rs`. Until then, a permission set with a policy of one of the first two kinds can pass the test of approved administrators when nobody in the connected account has it.
2. Right after that merge, create an annotated tag on a commit of `main` and push it: the website already installs the new version, so the tag and its image must follow at once. Only repository admins can create `v*` tags. Sign it (`git tag -s`) if you have a signing key on your GitHub account.

   ```sh
   git fetch origin main
   git tag -a v0.4.0 -m "v0.4.0" origin/main
   git push origin v0.4.0
   ```

3. The [Release workflow](../.github/workflows/release.yml) refuses the tag unless it is annotated and points at a commit whose signature GitHub verified (every squash merge made on github.com is), on `main` or on the branch of its own line, then publishes the GitHub release with generated notes, the installable files, a list of the app's dependencies (`open-compliance-X.Y.Z-sbom.cdx.json`, CycloneDX) and a signed build provenance attestation for every file. It creates the release as a draft, attaches every file to it, and only then publishes it, because nothing can be added afterwards. When a file cannot be built, for example because a download server is down, it stops and publishes nothing. Run the failed jobs again within a week; the tag stays as it is:

   ```sh
   gh run list --workflow release.yml --limit 5
   gh run rerun RUN_ID --failed
   ```

   After a week use `gh run rerun RUN_ID`, which builds every file again. If the run stopped while it attached the files, first delete the draft it may have left on the releases page, never the tag. A run uses the files of the tag, so a mistake in the code needs the next patch version.
4. The image workflow makes the same check before it names an image, then pushes the tagged image to GitHub Container Registry and attaches its attestation. When `main` already published an image of the same code, the release takes that image instead of compiling it again: `scripts/find-main-image.sh` goes back over commits that changed only `website/`, `docs/`, the changelog, the README or the roadmap, and accepts an image only when its attestation says the image workflow built it on `main` from exactly that commit. The release then has the same files, with its own changelog, name, labels, digest and attestation. So wait for the image of the last code change before you tag (`gh run list --workflow image.yml --branch main --limit 3`): the release image is then ready in minutes. Without such an image, or on a release branch, the tag builds its own. `latest` and `X.Y` move only when the tag is the newest release, or the newest of its line, so a fix for an older line never moves servers back. For a release that holds only fixes, branch `release-X.Y` from the last release tag of that line and bring the fixes there by pull request: `v0.3.1` may be tagged on `main` or `release-0.3`, and on no other branch. A tag runs the workflows of its own commit, so a branch made from `v0.3.0` or earlier first needs `scripts/check-release-tag.sh`, `release.yml` and `image.yml` from `main`, before any tag. Before you tag, check that every commit on the branch came in by a reviewed pull request. Images come only from `main` and release tags; a run started on another branch publishes nothing.
5. Check the published release. GitHub locks its files and its tag; the title, the notes and the *latest* mark can still be changed.
   - The page comes up before the image. Until the image workflow is done, keep the previous release as the latest (`gh release edit vPREVIOUS --latest`), so that nobody is offered an image that is not there yet. Then mark the new one: `gh release edit vX.Y.Z --latest`.
   - The page has 14 files: the Helm chart, the two cloud templates, the dependency list, the `oc` command for four platforms, the two API clients and the example documents, the last three each with a checksum file. The Action in `actions/check-plan` downloads the `oc` command of the newest version named in the changelog, so nothing has to be changed there.
   - A missing or wrong file cannot be repaired, and the version number cannot be used again, even if the release is deleted. Fix the cause and release the next patch version.

### Release cadence

Releases go out often, so each one stays small: about one a day while a lot merges, about one a week when less does. Every day at 06:00 UTC the [Release draft workflow](../.github/workflows/release-draft.yml) reads what merged to `main` since the last release tag and posts the draft notes, with the new migrations, as a comment on the issue `Release vX.Y.Z`. It opens that issue when there is none, rewrites its own comment each day until the release is tagged, and posts nothing while `main` has no change since the last release. A draft does not mean that a release is due that day. It never tags and never publishes: a maintainer reads the draft, then follows the five steps above and closes the issue. The draft suggests the next patch number; raise the middle number by hand when it lists new features.

- Read the same draft at any time with `scripts/release-draft.sh` (after `git fetch origin main --tags`), or start the workflow by hand from the Actions tab.
- A security fix does not wait for the next planned release. Merge it, add its line to the changelog and tag the next patch version the same day.
- A pull request that is not merged when the release is cut waits for the next one.

## Release stages

The stage is decided by what is true, not by a date.

| Stage | What it needs | What it means |
| --- | --- | --- |
| Alpha (now) | Screens and features still change quickly | Usable, but expect changes between releases. Keep backups |
| Beta | The design has settled, teams use it with real data, upgrades pass without losing data, and the Google Workspace, Okta and AWS connectors have been tried against real accounts | Changes that break an install are rare and called out |
| 1.0 | A month of beta without a serious fault, an outside security review, and a real audit completed with it | Stable |

## Verify a release

Every image built by this repository's workflows carries a build provenance attestation signed through GitHub's Sigstore instance. It records the repository, workflow, commit and tag the image was built from. To check an image before you run it, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify oci://ghcr.io/1lker/opencompliance:0.4.0 --repo 1lker/openCompliance \
  --cert-identity https://github.com/1lker/openCompliance/.github/workflows/image.yml@refs/tags/v0.4.0
```

Image tags have no `v`; the Git tag in the second line has one. The command fails if the image was not built by the image workflow for that release. When the release took over an image of `main`, the label `org.opencontainers.image.base.digest` names it, and that image has an attestation of its own with `image.yml@refs/heads/main`. Pin the digest it prints (`ghcr.io/1lker/opencompliance@sha256:…`) in your Compose file to run exactly that image.

Files on the releases page after 0.3.0 are signed the same way. For example, to check the dependency list you downloaded:

```sh
gh attestation verify open-compliance-0.4.0-sbom.cdx.json --repo 1lker/openCompliance \
  --cert-identity https://github.com/1lker/openCompliance/.github/workflows/release.yml@refs/tags/v0.4.0
```

That list names the server's Rust crates and the web app's packages, from the lockfiles the image is built from. For the Debian packages below them, scan the image itself, for example with `trivy image --format cyclonedx ghcr.io/1lker/opencompliance:0.4.0`.
