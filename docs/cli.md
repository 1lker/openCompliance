# Use oc in scripts and CI

Releases after 0.5.0 hold the `oc` command for Linux and macOS as `open-compliance-cli-X.Y.Z-PLATFORM.tar.gz`, each with a signed [build provenance](maintainers.md#verify-a-release). To build it yourself, run `cargo install --locked --path apps/cli` from the repository root. Set `OPEN_COMPLIANCE_URL` to your deployment origin, for example `https://compliance.example.org`. Supply a personal API token or service account token in `OPEN_COMPLIANCE_API_TOKEN` through your CI secret store. Never pass credentials on the command line. The client accepts HTTP only on loopback and never follows redirects. It does not store credentials.

Check the file you downloaded before you unpack it, with the [GitHub CLI](https://cli.github.com). `PLATFORM` is `linux-x86_64`, `linux-aarch64`, `macos-aarch64` or `macos-x86_64`:

```sh
gh attestation verify open-compliance-cli-X.Y.Z-PLATFORM.tar.gz --repo 1lker/openCompliance \
  --cert-identity https://github.com/1lker/openCompliance/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

The macOS files carry no Apple signature, so macOS may refuse `oc` when a browser downloaded it. Only after the check above has passed, allow this one file with `xattr -d com.apple.quarantine oc`. Leave Gatekeeper itself on.

Create a **new** token in **Settings → API tokens** and select only the scopes your job needs. Deselect **Read status** if unused. Old tokens keep their grants. To change grants, issue a replacement, update the secret and revoke the old token. Assistant tokens and OAuth grants are separate.

| Command | Required scope | REST operation |
| --- | --- | --- |
| `list`, `show`, `get` | `read_records` | `GET /api/v1/records?kind=controls` with optional `id` |
| `create` with a register | `write_controls`, `write_risks`, `write_policies`, `write_vendors` or `write_tasks` | `POST /api/v1/{register}` |
| `create evidence`, `create-evidence` | `create_evidence` | `POST /api/v1/evidence` |
| `upload` | `upload_evidence` for the target | `POST /api/v1/controls/{id}/files` or `POST /api/v1/evidence-requests/{id}/files` |
| `run` | `run_connector_check` | `POST /api/v1/connector-runs` with `{"connector":"github"}` |
| `export` | `export_audit_handoff` | `POST /api/v1/audit-handoffs` with `{"engagementId":"d71a3302-e213-489c-af6d-4260d53f401a"}` |

A personal token depends on its creator’s current access. A service account retains its granted permissions independently of its creator. Manual evidence requires contribution access to the control. Export requires program management and access to the engagement. Activity identifies the token that requested the operation. Include reads to see record requests. A request entry alone does not indicate success.

## Check a Terraform plan

`oc check plan` reads the JSON of a Terraform or OpenTofu plan and says which framework requirements the change would break, before it is applied. It needs no server and no token, sends nothing, and never runs Terraform.

```sh
terraform plan -out=tf.plan
terraform show -json tf.plan > plan.json
oc check plan plan.json
oc check plan plan.json --framework iso-iec-27001 --framework tr-kvkk
oc --json check plan plan.json | jq '.findings[] | select(.result == "broken")'
```

To see an answer without Terraform or an account, run it on the [example](../actions/check-plan/example/main.tf) in a checkout of this repository, from its root. It needs an `oc` newer than 0.5.0, or one you build with `cargo install --locked --path apps/cli`:

```sh
oc check plan actions/check-plan/example/plan.json --source actions/check-plan/example
```

The example holds a new fault, an old one, one the change repairs, and an SSH rule that cannot be decided, which counts twice because two tests ask about it. It ends with status 1 on purpose, because of the two faults.

It asks 15 of the [tests the AWS connector runs](connectors/aws-account-setup.md) on an account, and judges the settings the same way:

- no S3 bucket allows public read or write access
- no security group opens SSH or RDP, or another high-risk port, to the internet
- no database instance is publicly accessible
- databases are encrypted at rest
- databases keep automated backups for at least 7 days
- no custom IAM policy allows every action on every resource
- no SQS queue or SNS topic policy lets everyone in
- EC2 instances and launch templates require IMDSv2
- EBS volumes and EFS file systems are encrypted
- KMS keys that AWS can rotate have automatic rotation on
- CloudFront distributions do not answer over plain HTTP
- Lambda function URLs require a sign-in

Each result is one of three. **Breaks a requirement**: the code sets something the requirement does not allow. **Cannot be decided**: the plan does not hold the value yet, the value is marked as sensitive, or the code leaves it to AWS. **In order**: the plan settles it. The number of undecided results is always printed.

Under each broken requirement stands how to fix it. Where one text is right for everybody, that is the code to write, such as `publicly_accessible = false`. What only you can know, such as who needs an open port, it says in words.

- If the resource comes from a module, or the value from a variable, change it there. A public access block belongs in the module that makes the bucket.
- A setting that stands in a block is shown with that block. If the code already has the block, set the value in it.
- Encryption cannot be switched on for storage that exists already: Terraform destroys the database, disk or file system and makes an empty one. `oc` says so beside the code, as it does for other fixes that interrupt what is running. Copy the data first.
- Plan again after the fix. The answer covers what the plan holds, not what the fix does to your users.

The plan also holds how each resource is before the change, so `oc` asks the same tests about that. A broken requirement is **new with this change**, or it was **already so before**; one that is gone after the change is listed as **repaired**. A fault counts as already there only when the test found it before too and the change touches nothing the test read for it, on the resource or on what protects it, such as a public access block. It stays old when something new starts to use it: an old policy with full access attached to a new user, or an old open security group put on a running server. A fault that was already there is still broken. With `--only-new` it does not fail the command, so a team with old faults can start at once:

```sh
oc check plan plan.json --only-new
```

So a change next to an old fault can make it count as new although nothing got worse. Three changes that only close something stay old: fewer of the same open ports, a policy that loses statements that allow something, and more days of backups.

| Exit status | Meaning |
| --- | --- |
| 0 | No requirement is broken. Some results may be undecided. |
| 1 | A requirement is broken. With `--strict`, also when a result is undecided. With `--only-new`, only when this change brings it. |
| 2 | Nothing was checked: the file is not a plan, the plan failed or covers only some resources, as with `-target`, or no test supports a requirement of a chosen framework. |

- `--framework KEY` limits the answer to a framework, and can be repeated. A test that no chosen framework asks for is left out, and the number left out is printed.
- `--source DIR` is the folder the plan was made in, the current one by default. It must hold the same commit the plan was made from: `oc` leaves the code unread and says so when its resources or their references differ from the plan, but it cannot notice a changed `locals` value. Where a `.tofu` file stands beside a `.tf` file, it reads the ones the plan fits. The plan names what an expression refers to but not how it is written, so `oc` reads the `.tf` and `.tofu` files there, and those of the modules, to see which bucket a policy or an access block belongs to. It follows plain references through variables, locals, outputs and `for_each`. A link it cannot follow, such as a name built from another bucket's name, leaves the result undecided. Without the code, buckets that do not exist yet are often undecided. Files outside the Git repository are never read. File names in the answer start at the top of the repository.
- With `--strict`, tell the two causes of status 1 apart with `broken` and `undecided` in the JSON.
- Where the code sets nothing, `oc` uses what AWS does with a new resource: a new Aurora cluster is encrypted, a new database without `backup_retention_period` has no backups or only one day. What depends on the account, such as the encryption of a disk the code does not mention, is undecided unless the same code holds `aws_ebs_encryption_by_default` and it was on before the change. That default never encrypts a disk that already exists.
- A policy that names a resource which does not exist yet has no text in the plan. `oc` then reads it from an `aws_iam_policy_document`, or from the code when it is written out there with `jsonencode({…})` or as a heredoc. It evaluates nothing: a principal that comes from a variable, or a statement put together by a function, stays undecided.
- The test of IAM policies looks for every action (`*`) on every resource (`*` or `arn:aws:*`), as the connector does. A statement that allows all but the actions (`NotAction`) or resources (`NotResource`) it names is broken too when the policy as a whole leaves IAM open: whoever can use IAM can get the rest. Where a condition or a part of the IAM resources decides that, it is undecided, and so is a policy that only lets its holder take over the permissions of somebody else, for example with a new access key. ARNs are read as those of the standard AWS partition, not of AWS China or GovCloud. Each policy is judged by itself, as in the connector's test of the same name: rights that two policies of one role add up to are not found, nor is `iam:*` alone or `iam:PassRole` on every role. For IAM users and permission sets, the connector's administrator tests weigh all policies together.
- Only the newest version of a launch template is judged. A change that repairs a template is undecided, because whatever names an older version, or the default one, goes on with that.
- An instance with a launch template is undecided for disk encryption, unless the account's default covers it: the disks its template adds are judged at the template. A machine image can add disks too, which the plan does not show.
- What the running resource has but the code does not set, such as a rule added by hand to a security group, is undecided. A change that removes a public policy or an open rule reads as repaired. Taking an `aws_s3_bucket_acl` out of the code does not: the provider leaves the ACL on the bucket, so set it to `private` first. Neither does a `removed` block with `destroy = false`, or taking an `aws_default_security_group` out of the code: what was open before is then undecided, because it goes on running.
- Moving a public access block to another name without a `moved` block is undecided: Terraform may destroy the old one after it makes the new one, and that opens the bucket.
- A new backup period of a database that is running already takes effect in its next maintenance window, unless the code sets `apply_immediately`.
- A security group rule that lets in a prefix list is undecided, because the entries of the list are not read. Ranges that hold every public address only together, such as `0.0.0.0/1` and `128.0.0.0/1`, count as open to the internet when one security group or rule holds them all, not when they stand in separate rule resources.
- Terraform before 1.8 and OpenTofu do not write whether a plan is complete. `oc` then compares the plan with the code, and says that it cannot be sure.
- A public bucket counts as a broken requirement when neither the bucket nor the account settings in the same plan block it. Block Public Access that is set on the account outside this code is not seen, and the result says so. A public access block counts only when the plan shows it in the Region of its bucket; otherwise the bucket is undecided.
- A plan file can hold passwords. `oc` never reads a value the plan marks as sensitive, but treat `plan.json` as a secret: do not keep it as a job artifact.

### Show the answer in a pull request

On GitHub, use the Action. It downloads the `oc` command of its own release, checks the signature, and shows the findings beside the code and in the summary of the job. It posts no comment and needs no permission beyond reading the code:

```yaml
name: Infrastructure
on: pull_request
permissions:
  contents: read
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Sign in to your cloud here, with a role that can only read.
      - uses: hashicorp/setup-terraform@v4
        with:
          terraform_wrapper: false
      - run: |
          terraform init -input=false
          terraform plan -input=false -out=tf.plan
          terraform show -json tf.plan > plan.json
        working-directory: infra
      - uses: 1lker/openCompliance/actions/check-plan@vX.Y.Z
        with:
          plan: infra/plan.json
          source: infra
          frameworks: aicpa-soc2-security iso-iec-27001
          # Start with old faults: only what this change brings fails the job.
          only-new: true
```

- Put the newest release in place of `vX.Y.Z`, the first one after 0.5.0. Better still, name the commit of that release, `check-plan@COMMIT # vX.Y.Z`: GitHub then runs the same Action even if somebody moves the tag. `git rev-parse 'vX.Y.Z^{commit}'` prints it. The first line of `git ls-remote` is the hash of the tag itself, which is another one.
- Run it on `pull_request`, never on `pull_request_target`: a plan runs code of the pull request, and that event hands it your secrets.
- `strict: true` fails also when something cannot be decided. `strict` and `only-new` take `true` or `false` and nothing else. `settings` names a settings file. `oc` names a command that is already on the runner, for one without internet access.
- To keep the findings in code scanning, pass the output `sarif` to `github/codeql-action/upload-sarif`, with the permission `security-events: write`. Add `if: always()`, because the check ends with an error when it finds one. The upload warns about an "inconsistent fingerprint value" for each finding. That is expected: the check sets its own from the test and the address, so that GitHub keeps apart the resources of one `for_each`, which share a line.
- If you check the same code for two environments, such as dev and prod, give each upload its own `category`. Code scanning still shows one alert for a finding that both have. It closes when both are fixed, and dismissing it dismisses it for both. The summary and the status of each job stay apart.
- The Action runs on Linux and macOS.

Elsewhere, call `oc` yourself. Three options write the same answer for GitHub, or for a tool that reads SARIF. They need no token and post nothing.

```sh
oc check plan plan.json --only-new --annotations --summary "$GITHUB_STEP_SUMMARY" --sarif oc.sarif
```

- `--annotations` prints workflow commands behind the text, so GitHub shows each finding beside its line of code: an error for one that fails the check, a warning for another one, a notice for one with an exception. GitHub shows ten of each for a step, so what is broken comes before what cannot be decided, and new faults before old ones.
- `--summary FILE` adds the findings to a Markdown file, with the requirements each one breaks. It names up to 100 in each table.
- `--sarif FILE` writes SARIF 2.1.0 for GitHub code scanning. Results that are in order are not in it. What cannot be decided has a rule of its own there, the ID of the test with `/undecided` behind it, so dismissing the question does not dismiss a later fault. When a broken finding can no longer be decided, code scanning therefore shows the fault as fixed and opens the question beside it. A finding whose line is not known, because the code is not at hand or does not match the plan, stands at line 1 of `plan.json` and says so.

Names from the plan are escaped in each format, because a pull request can hold code nobody has read yet.

### Settings and exceptions

`oc` reads `open-compliance.toml` from the folder of the plan, or from the nearest folder above it in the same repository. `--settings FILE` names another file. If a second one lies further up, nothing is checked until the nearer file says `root = true`, so a new file cannot switch off the settings of the whole repository unnoticed. The answer then names the file that is not used. It always ends with the settings in force. Everything in the file is optional:

```toml
# Ask only the tests these frameworks need. --framework on the command line replaces the list.
frameworks = ["aicpa-soc2-security", "iso-iec-27001"]
# This file replaces one in a folder further up.
root = false
# The same as --strict and --only-new.
strict = false
only-new = true

[limits]
# Your own limit, from 7 to 35 days.
backup-days = 14

[[exception]]
test = "aws-s3-buckets-not-public"
resource = "aws_s3_bucket.website"
owner = "Platform team"
reason = "Public website without personal data"
ends = 2027-03-31
```

- An exception covers one test on one resource, by the address the plan writes, with its key: `aws_s3_bucket.site["eu"]`. A wildcard is refused. The answer shows the ID of the test beside its name. An exception needs an owner, a reason and a last day at most one year ahead, in UTC. After that day the result counts again. A second exception for the same test and resource is refused, also when the first one has ended.
- An excepted result still says that a requirement is broken. It only stops failing the command, and the answer names the owner, the reason and the last day. It covers whatever that test finds on the resource, so the answer marks it when the change brings the fault or makes it worse.
- An exception that covers nothing any more is listed, so you can delete it. One whose address is not in the plan is listed as well: it may be misspelt, or belong to another plan of the repository.
- A file with an unknown word or a wrong date ends with status 2. A typing error never loosens the check.
- Whoever changes the code can change this file in the same pull request. Ask for a second pair of eyes with this line in `CODEOWNERS`, which matches the file in every folder: `open-compliance.toml @your-org/security`. Or pass the file of your main branch with `--settings`.

The answer is about the code. It is not evidence about the running account, which the connector checks.

## Read a register or record

```sh
oc list controls --limit 10
oc show controls 42
oc list risks --all
oc --json show risks 17
oc list policies --after 35
oc show policies 31
oc list vendors
oc show vendors 8
oc --json get controls 42 | jq '.revisions[0]'
oc --json list checks --limit 25
oc --json get checks "$check_id"
```

Use `controls`, `checks`, `risks`, `policies`, `vendors`, `incidents`, `vulnerabilities`, `access-reviews`, `corrective-actions`, `audits`, `tasks`, `evidence`, `evidence-requests` or `documents`. A control returns its revisions, newest first. The read scope may expose sensitive evidence. Protect job output accordingly.

Tasks, manual evidence, evidence requests and documents read a little differently:

```sh
oc list tasks --scope everyone
oc show tasks 12
oc list evidence --control 42 --all
oc list evidence-requests --page 2
oc list evidence-requests --control 42
oc show evidence-requests 42 9
oc list documents --all
oc show documents 5
```

- `list tasks` returns every open task in one `tasks` array, each with its due date `group`. It reads the tasks owned by the token's member unless you pass `--scope everyone` or `--scope no_owner`, which need program management. A service account owns no task, so pass `--scope everyone` with one. `--limit N` stops after N tasks. Completed tasks are not listed. Use `show tasks ID` for one.
- `list evidence` needs `--control ID` and returns the manual evidence recorded on that control. There is no `show evidence`.
- `list evidence-requests` returns the workspace's requests, 30 a page, earliest due first, and needs program management. Continue with `--page N` or `--all`. A `--limit` that stops inside a page leaves no cursor. With `--control ID` it returns that control's requests and continues with `--after`. `show evidence-requests CONTROL_ID ID` returns one request with its submissions and reviews.
- `list documents` and `show documents ID` return a document's title, classification, owner and versions, never the file. They follow the same access as the document library, which records a refused attempt.

By default, a list returns one page. Use `--all` to follow the cursors to the end. For registers, `--limit N` caps the total number of records, even with `--all`. The client fetches additional pages as needed and sets the continuation to the last ID displayed when it stops inside a page. For checks only, `--limit` sets the API page size, so `--all --limit 25` reads all checks in batches of 25.

The default budget is 60 requests per minute per token, shared with other jobs using that token. Each page costs one request. On HTTP 429, `list` waits the number of seconds in `Retry-After` and retries the same page, up to three attempts total. It stops immediately if the delay is missing, invalid or over 60 seconds. If a later page fails, stdout stays empty and stderr includes the cursor for the failed page. Use those flags to read the remaining records, or rerun from the beginning for a complete list.

`show` and `get` accept the same kinds and IDs. Pass `nextBefore` to `--after` for the next page, or `nextAfter` for audits. For checks, pass both `--after "$id"` and `--checked-at "$checkedAt"` from `nextCursor`. Controls, risks, vendors, incidents and vulnerabilities also accept `--page 2` instead of a cursor.

## Create a record

Pass a JSON file (up to 2 MiB) or `-` for standard input and a unique `--idempotency-key` of 1–64 lowercase ASCII letters, digits, hyphens or underscores. These synthetic examples use a service account. Replace `alex` with an eligible workspace member. For a personal token omit `ownerMemberId` on policies only.

```sh
oc create controls - --idempotency-key access-1 <<'JSON'
{"title":"Review access","objective":"Remove unused accounts","scope":"Production","ownerMemberId":"alex","applicability":"applicable","nextReviewOn":"2030-03-01"}
JSON
oc create risks - --idempotency-key restore-1 <<'JSON'
{"title":"Restore failure","riskStatement":"Backups may be unreadable","ownerMemberId":"alex","impact":"high","likelihood":"low"}
JSON
oc create policies - --idempotency-key backup-1 <<'JSON'
{"title":"Backups","content":"Test restores quarterly.","ownerMemberId":"alex"}
JSON
oc create vendors - --idempotency-key hosting-1 <<'JSON'
{"name":"Example Hosting","service":"Static hosting","ownerMemberId":"alex","country":"US","dataShared":"none","processingRole":"none"}
JSON
oc --json create tasks - --idempotency-key accounts-1 <<'JSON'
{"title":"Review accounts","ownerMemberId":"alex","dueOn":"2030-03-01","repeat":"none"}
JSON
```

The receipt contains `id` and `version`. Retry the same payload with the same key within 30 days. See [record writes](api.md#create-and-update-records) for key format and permissions. When a field does not fit, the error on stderr names it: `"error":"invalid_request","field":"nextReviewOn","problem":"invalid"`. The token API creates no evidence request and no standalone document. You can upload to an existing control or request.

## Submit evidence

Use a stable request ID of up to 64 lowercase letters, digits, hyphens or underscores. Use the current control revision. The JSON file or standard input contains the same fields as the REST body. The server supplies the workspace and member.

```sh
oc create evidence review.json
# Equivalent input using the original command
oc --json create-evidence - <<'JSON'
{
  "controlId": "42",
  "expectedRevision": 3,
  "requestId": "access-review-2026-12",
  "title": "December access review",
  "documentReference": "reviews/2026-12",
  "evidenceOn": "2026-12-01"
}
JSON
```

Optional fields are `documentDigest` (prefixed with `sha256:`), `coversFrom` and `coversTo` together, and `validUntil`. Repeating the same submission returns the existing evidence. Resolve a stale revision or conflicting request ID before retrying.

To upload bytes, pass the target, ID, file, evidence date, title, idempotency key and classification. For a request without its own period, append both coverage dates.

```sh
oc --json upload controls 42 review.pdf 2026-12-01 'Access review' review-42 internal
oc --json upload evidence-requests 9 review.pdf 2026-12-01 'Access review' request-9 internal 2026-12-01 2026-12-31
```

The client hashes the actual bytes. It can send PDF, PNG, JPEG, TXT, CSV, DOCX, PPTX and XLSX files; the server checks the file and applies its configured size and type limits. The [upload rules](api.md#evidence-files-uploaded-through-a-token) apply.

## Run checks and export an audit

```sh
oc --json run github
oc --json export "$engagement_uuid" handoff.zip
```

Choose a configured GitHub, AWS, Azure or Slack connection using `github`, `aws`, `azure` or `slack`. Acknowledgement means the run was requested. Read check outcomes separately with `read_records`.

Export requires handoff signing to be configured. The client saves the signed ZIP to a new file only after the download completes. Standard output contains the path and byte count.

Use `oc --help` for syntax. Output defaults to indented JSON. Use `oc --table list controls` for a readable table. `--json` emits one compact JSON value. Failures exit nonzero and write to standard error. HTTP errors include the status, error code, any server message and a retry delay in seconds when supplied. A 403 with `scope_not_granted` includes `requiredScope`. For uploads also check the target grant. Avoid automatically repeating connector runs after a timeout.
