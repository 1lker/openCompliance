# Terraform setup

This connector reads one organization of HCP Terraform (formerly Terraform Cloud) or Terraform Enterprise. It shows whether production changes wait for a person before Terraform applies them, whether everyone needs two-factor sign-in, and who owns or administers the organization. Open Compliance sends only GET requests and follows no redirects. It never reads state, variables, runs or plan output, because they can hold secrets, and it refuses a token that can read the state or variables of a workspace.

You need a plan with team management: HCP Terraform Essentials, Standard or Premium, or Terraform Enterprise. The free plan has only the **owners** team, whose token can change everything, so it cannot be connected.

## Connect Terraform step by step

1. Sign in as an organization owner. Under **Settings** > **Teams**, create a team such as `open-compliance`. Give it no organization access and add no people.
2. Open each project whose workspaces you want to check, choose **Settings** > **Team access** > **Add team and permissions**, and pick the team. Choose **Custom** permissions: project access **Read**, runs **Read**, variables **No access**, state **No access**, and nothing else. The ready-made **Read** permission also shows state and variables, so Open Compliance refuses it.
3. Still under **Settings** > **Teams**, open the **owners** team and set its visibility to **Visible**. Do the same for other teams with organization access. Without this the token cannot see who administers the organization.
4. Under **Settings** > **API tokens** > **Team Tokens**, create a token for the team and copy it. Choose an expiration you can keep track of.
5. In Open Compliance, open **Connectors** > **Terraform** > **Connect Terraform** as an administrator. Leave **Terraform address** empty for `app.terraform.io`, or enter `https://app.eu.terraform.io` or your Terraform Enterprise address. Enter the organization name and the token, and choose **Save and connect**.
6. In **Tests** > **Settings**, name your production workspaces or projects under **Terraform production applies need approval**, and set **Maximum owners and admins** under **Terraform owners and admins within the limit**.
7. Choose **Run now**. The server then reads Terraform every 24 hours: change or turn that off on the connector's page.

HCP Terraform in Europe has [groups instead of teams](https://developer.hashicorp.com/terraform/cloud-docs/europe). Create a group there for Open Compliance without the **Viewer** role, because that role also shows variables and state and Open Compliance refuses such a token. Give the group the custom permissions of step 2 in HCP Terraform, and create its token under **Settings** > **API tokens** > **Group Tokens**. This has not been tried with an organization in Europe. Only the approval test can give a result there: HashiCorp Cloud Platform, not Terraform, holds the second factor and the administrators.

If your Terraform Enterprise certificate comes from a private authority, add that authority's PEM certificate as **Private certificate authority**.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Terraform organization with its own token, and no other workspace can see or use them. **Terraform address** takes only `https://app.terraform.io` and `https://app.eu.terraform.io` there, not a Terraform Enterprise server, and **Private certificate authority** stays empty.

## Terraform settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_TERRAFORM_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_TERRAFORM_URL` | Optional. The `https://` address of HCP Terraform Europe or Terraform Enterprise, with a DNS name and no path. Unset reads `https://app.terraform.io` |
| `OPEN_COMPLIANCE_TERRAFORM_ORGANIZATION` | Organization name, as in the address of its Terraform pages |
| `OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE` | Path to a regular file containing the team token, at most 64 KiB |
| `OPEN_COMPLIANCE_TERRAFORM_CA_FILE` | Optional. Path to a regular file with the PEM certificate of a private authority, at most 64 KiB |

With Docker Compose, include `deploy/compose/terraform.yaml` to mount the token at `/run/secrets/terraform_token`, and `deploy/compose/terraform-ca.yaml` as well for a private certificate authority. The server reads both files on each run.

## Terraform Enterprise on your own network

The address must use HTTPS and a DNS name. Private network addresses work, so the server can stay on your internal network as long as Open Compliance can reach it. An address that leads to Open Compliance's own server, a link-local address or a cloud metadata service is refused, also when a DNS name points there. The address is checked at every connection, unless the server reaches the internet through a proxy (`HTTPS_PROXY`), which then looks up the name itself. Certificates are always verified. A saved token goes only to the address it was entered for, so **Edit connection** asks for the token again when you change the address or replace the certificate. A new token on its own is tried before it is saved, and refused when it cannot read the organization or could change something. After any other change, the run that follows the save shows whether it works. When you change the address or the organization, earlier results stay as history and no longer count.

## What the checks read

**Terraform production applies need approval** (`terraform.apply-approval@1`) lists the [workspaces](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspaces) and [projects](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/projects) the token can see. You say which are production, by workspace name (`*` stands for any text, such as `*-prod`) or by project. A production workspace fails when it applies plans, or runs started by a run trigger, automatically. It also fails when [automatic destroy](https://developer.hashicorp.com/terraform/cloud-docs/workspaces/settings/deletion) is set for it or its project, because Terraform then destroys the resources without asking. The result stays undecided when a name matches nothing the token sees, when Terraform names another way of running than remote or agent, when a project that can hold a production workspace has more workspaces than the token sees, or when a workspace uses local execution, because its applies then happen on people's own computers. The connector does not see a workspace its team has no access to, so name production workspaces in full where you can. A project you name must be visible in full, and with a `*` every project the token sees must be, because a hidden workspace could fit the name. If workspaces are created or deleted while the list is read, the result stays undecided until the next run, unless a workspace that was read already fails. The connector page lists the names that match nothing.

The test reads settings, not runs, because a run can carry variables. Two things follow. Someone who may apply can still confirm on the command line with `-auto-approve`, and the test does not see it. It also does not show whether the person who confirmed is someone other than the author.

**Terraform two-factor sign-in required** (`terraform.two-factor-required@1`) reads the sign-in policy of the [organization](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/organizations). It passes when Terraform requires two-factor authentication. With single sign-on and no such policy, or in HCP Europe, another system holds the second factor, so the test reports missing evidence. Check it in your identity provider or in HashiCorp Cloud Platform.

**Terraform owners and admins within the limit** (`terraform.admin-count@1`) lists the [teams](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/teams) the token can see with their members. It counts each person once who is in the owners team or in a team that may manage all workspaces, all projects, membership, teams or organization access. Accounts behind team tokens are shown but not counted. Terraform makes a new team **Secret** by default, and shows a secret team only to owners and its own members. The connector cannot see such a team or tell that it exists, so its members are not counted, and a pass covers visible teams only. That is why step 3 asks you to make every team with organization access visible.

Receipts keep workspace and project names, their apply settings, and the user names and teams of owners and admins for offline replay.
