# Check infrastructure code before it goes live

`oc check plan` reads the plan of a Terraform or OpenTofu change and says which framework requirements it would break, before it is applied. It needs no server and no token, sends nothing about the plan unless you ask for it, and never runs Terraform. A GitHub Action shows the answer in the pull request.

It asks 15 of the tests that the [AWS connector](connectors/aws-account-setup.md) runs on an account, and judges the settings the same way. AWS is the only cloud it reads today. The connector for [HCP Terraform](connectors/terraform-setup.md) is something else: it checks who may apply changes there.

## Try it on the example

You need `oc` 0.6.0 or newer. [Download it and check its signature](cli.md), or build it from a checkout with `cargo install --locked --path apps/cli`. The [example](../actions/check-plan/example/main.tf) needs no Terraform and no AWS account. Run this from the root of a checkout of the repository:

```sh
oc check plan actions/check-plan/example/plan.json --source actions/check-plan/example
```

The answer starts like this:

```text
Breaks a requirement: 2. Cannot be decided: 2. In order: 6.
Of the broken ones, new with this change: 1, already there: 1. Repaired by this change: 1.

Breaks a requirement, new with this change

  aws_db_instance.orders (actions/check-plan/example/main.tf:18)
    publicly_accessible is true.
    Test: No publicly accessible RDS instance (aws-rds-not-public)
    SOC 2 CC6.6; ISO 27001 A.8.20; GDPR ART-32; and 12 more frameworks
    To fix it:
      publicly_accessible = false
```

The example holds a new fault, an old one, one the change repairs, and an SSH rule that cannot be decided, which counts twice because two tests ask about it. It ends with status 1 on purpose, because of the two faults.

## Check your own plan

```sh
terraform plan -out=tf.plan
terraform show -json tf.plan > plan.json
oc check plan plan.json
```

Run it in the folder the plan was made in, at the same commit. A plan file can hold passwords. `oc` never reads a value the plan marks as sensitive, but treat `plan.json` as a secret: do not keep it as a job artifact.

To ask only for the frameworks you follow, name them. For a script, take the JSON:

```sh
oc check plan plan.json --framework iso-iec-27001 --framework tr-kvkk
oc --json check plan plan.json | jq '.findings[] | select(.result == "broken")'
```

A test that no chosen framework asks for is left out, and the number left out is printed.

## What it checks

The 15 tests ask that:

- no S3 bucket allows public read or write access
- no security group opens SSH or RDP, or another high-risk port, to the internet
- no database instance is publicly accessible
- databases are encrypted at rest
- databases keep automated backups for at least 7 days, or [your own limit](#settings-and-exceptions)
- no custom IAM policy allows every action on every resource
- no SQS queue or SNS topic policy lets everyone in
- EC2 instances and launch templates require IMDSv2
- EBS volumes and EFS file systems are encrypted
- KMS keys that AWS can rotate have automatic rotation on
- CloudFront distributions do not answer over plain HTTP
- Lambda function URLs require a sign-in

## Read the answer

Each result is one of three:

- **Breaks a requirement:** the code sets something the requirement does not allow.
- **Cannot be decided:** the plan does not hold the value yet, the value is marked as sensitive, or the code leaves it to AWS. The number of these results is always printed.
- **In order:** the plan settles it.

| Exit status | Meaning |
| --- | --- |
| 0 | No requirement is broken. Some results may be undecided. |
| 1 | A requirement is broken. With `--strict`, also when a result is undecided. With `--only-new`, only when this change brings it. |
| 2 | Nothing was checked: the file is not a plan, the plan failed or covers only some resources, as with `-target`, or no test supports a requirement of a chosen framework, or the server did not answer with `--server`. Also when the answer did not reach the server with `--report`. |

With `--strict`, tell the two causes of status 1 apart with `broken` and `undecided` in the JSON.

The answer is about the code. It is not evidence about the running account, which the connector checks.

### Fix what is broken

Under each broken requirement stands how to fix it. Where one text is right for everybody, that is the code to write, such as `publicly_accessible = false`. What only you can know, such as who needs an open port, it says in words.

- If the resource comes from a module, or the value from a variable, change it there. A public access block belongs in the module that makes the bucket.
- A setting that stands in a block is shown with that block. If the code already has the block, set the value in it.
- Encryption cannot be switched on for storage that exists already: Terraform destroys the database, disk or file system and makes an empty one. `oc` says so beside the code, as it does for other fixes that interrupt what is running. Copy the data first.
- Plan again after the fix. The answer covers what the plan holds, not what the fix does to your users.

### Start with old faults in the code

The plan also holds how each resource is before the change, so `oc` asks the same tests about that. A broken requirement is **new with this change**, or it was **already so before**; one that is gone after the change is listed as **repaired**. A fault counts as already there only when the test found it before too and the change touches nothing the test read for it, on the resource or on what protects it, such as a public access block. It stays old when something new starts to use it: an old policy with full access attached to a new user, or an old open security group put on a running server. A fault that was already there is still broken. With `--only-new` it does not fail the command, so a team with old faults can start at once:

```sh
oc check plan plan.json --only-new
```

So a change next to an old fault can make it count as new although nothing got worse. Three changes that only close something stay old: fewer of the same open ports, a policy that loses statements that allow something, and more days of backups.

## Show the answer in a pull request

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

- Put the newest release in place of `vX.Y.Z`, `v0.6.0` or later. Better still, name the commit of that release, `check-plan@COMMIT # vX.Y.Z`: GitHub then runs the same Action even if somebody moves the tag. `git rev-parse 'vX.Y.Z^{commit}'` prints it. The first line of `git ls-remote` is the hash of the tag itself, which is another one.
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

## Settings and exceptions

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

## Use the settings of your workspace

If you run Open Compliance, the check can use what your workspace has decided already. This needs a server and an `oc` newer than 0.6.0. `--server` reads two things:

- **The backup limit** of the test "RDS databases have automated backups". If the settings file asks for more days, the file wins.
- **The approved exceptions** in force for the tests of the AWS connector. A result they cover still says that a requirement is broken, does not fail the check, and names the exception by its number.

In **Settings → API tokens**, create a token that has only **Read code check settings** (`read_code_check_settings`). It takes an administrator who may manage the program. The token reads no results, evidence or other records.

```sh
export OPEN_COMPLIANCE_URL=https://compliance.example.com
export OPEN_COMPLIANCE_API_TOKEN=oct_…
oc check plan plan.json --server
```

In the Action:

```yaml
        with:
          plan: infra/plan.json
          source: infra
          server: ${{ github.event.pull_request.head.repo.fork == false && 'https://compliance.example.com' || '' }}
          token: ${{ secrets.OPEN_COMPLIANCE_CHECK_TOKEN }}
```

- `--server` alone sends the token and nothing else: no plan, no code and no result.
- An exception was approved for something that runs, so it covers only a resource that exists already and that this change does not replace. A new resource counts as broken, also when the exception accepts the whole test.
- The account must be the same. `oc` reads the account and the ID of a resource from its ARN in the plan. S3 buckets do not state their account: an exception that names the bucket covers it, one for the whole test does not. A resource that `oc` cannot recognize, such as an `aws_security_group_rule`, stays broken. So does a server when the plan changes one of its disks, unless the exception covers the whole test.
- An exception that has ended, or whose fault was fixed on the account since, is no longer read.
- The answer does not show the owner and the reason, because the log of a public repository is public. Look them up on the test's page. The account ID is not shown either.
- If the server does not answer or refuses the token, nothing is checked and the status is 2. A pull request from a fork gets no secrets, so the example asks no server there: your own limit and exceptions then do not count.
- Frameworks are not read from the server; name them with `--framework` or in the settings file. Resources that somebody left out of the tests on the server are not left out here.

## Show the result on the test's page

With `--report` a pull request's job also sends its answer to your workspace. The page of each AWS test then lists, under **In pull requests**, which pull requests would leave the test failed, before they are merged. This needs a server and an `oc` newer than 0.6.0.

The token needs **Send code check results** (`push_code_check_results`), beside **Read code check settings** when you use both. In the Action, add a name for the plan:

```yaml
          report: production
```

Outside the Action, give the name to the command: `oc check plan plan.json --report production`. It takes the pull request from the variables GitHub Actions sets.

- **What is sent:** the address of the pull request, the number of the run, your name for the plan, and for each test the result, whether it is new, whether an exception covers it, how many resources do not pass and the addresses of the first three. No plan, no code, no value of a setting.
- **It is not evidence.** A pull request can change the job that sends the result. It never changes the result of the test, and auditors do not see it. A row that leads to another host than github.com names the host.
- Each plan of a pull request needs its own name, such as `staging` and `production`. A new run replaces the result of the same name.
- The page shows the last 90 days, also for pull requests that are merged or closed by now. A workspace keeps the newest 1,000 results.
- A job that runs for no pull request, as after a merge, sends nothing and says so. If the server does not take the result, the status is 2, or 1 when a requirement is broken.
- A pull request from a fork gets no secrets, so nothing is sent for it.

## What it can and cannot see

`oc` calls something in order only when the plan settles it. What it cannot see is undecided, or is named here.

### The code beside the plan

- `--source DIR` is the folder the plan was made in, the current one by default. It must hold the same commit the plan was made from: `oc` leaves the code unread and says so when its resources or their references differ from the plan, but it cannot notice a changed `locals` value. Where a `.tofu` file stands beside a `.tf` file, it reads the ones the plan fits. The plan names what an expression refers to but not how it is written, so `oc` reads the `.tf` and `.tofu` files there, and those of the modules, to see which bucket a policy or an access block belongs to. It follows plain references through variables, locals, outputs and `for_each`. A link it cannot follow, such as a name built from another bucket's name, leaves the result undecided. Without the code, buckets that do not exist yet are often undecided. Files outside the Git repository are never read. File names in the answer start at the top of the repository.
- Terraform before 1.8 and OpenTofu do not write whether a plan is complete. `oc` then compares the plan with the code, and says that it cannot be sure.

### Defaults of AWS

- Where the code sets nothing, `oc` uses what AWS does with a new resource: a new Aurora cluster is encrypted, a new database without `backup_retention_period` has no backups or only one day. What depends on the account, such as the encryption of a disk the code does not mention, is undecided unless the same code holds `aws_ebs_encryption_by_default` and it was on before the change. That default never encrypts a disk that already exists.
- An instance with a launch template is undecided for disk encryption, unless the account's default covers it: the disks its template adds are judged at the template. A machine image can add disks too, which the plan does not show.
- Only the newest version of a launch template is judged. A change that repairs a template is undecided, because whatever names an older version, or the default one, goes on with that.
- A new backup period of a database that is running already takes effect in its next maintenance window, unless the code sets `apply_immediately`.

### Public buckets

- A public bucket counts as a broken requirement when neither the bucket nor the account settings in the same plan block it. Block Public Access that is set on the account outside this code is not seen, and the result says so. A public access block counts only when the plan shows it in the Region of its bucket; otherwise the bucket is undecided.
- Moving a public access block to another name without a `moved` block is undecided: Terraform may destroy the old one after it makes the new one, and that opens the bucket.

### Open ports

- A security group rule that lets in a prefix list is undecided, because the entries of the list are not read. Ranges that hold every public address only together, such as `0.0.0.0/1` and `128.0.0.0/1`, count as open to the internet when one security group or rule holds them all, not when they stand in separate rule resources.

### Policies

- A policy that names a resource which does not exist yet has no text in the plan. `oc` then reads it from an `aws_iam_policy_document`, or from the code when it is written out there with `jsonencode({…})` or as a heredoc. It evaluates nothing: a principal that comes from a variable, or a statement put together by a function, stays undecided.
- The test of IAM policies looks for every action (`*`) on every resource (`*` or `arn:aws:*`), as the connector does. A statement that allows all but the actions (`NotAction`) or resources (`NotResource`) it names is broken too when the policy as a whole leaves IAM open: whoever can use IAM can get the rest. Where a condition or a part of the IAM resources decides that, it is undecided, and so is a policy that only lets its holder take over the permissions of somebody else, for example with a new access key. ARNs are read as those of the standard AWS partition, not of AWS China or GovCloud. Each policy is judged by itself, as in the connector's test of the same name: rights that two policies of one role add up to are not found, nor is `iam:*` alone or `iam:PassRole` on every role. For IAM users and permission sets, the connector's administrator tests weigh all policies together.

### Resources that leave the code

- What the running resource has but the code does not set, such as a rule added by hand to a security group, is undecided. A change that removes a public policy or an open rule reads as repaired. Taking an `aws_s3_bucket_acl` out of the code does not: the provider leaves the ACL on the bucket, so set it to `private` first. Neither does a `removed` block with `destroy = false`, or taking an `aws_default_security_group` out of the code: what was open before is then undecided, because it goes on running.
