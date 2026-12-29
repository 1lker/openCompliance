# Hetzner setup

This connector reads your Hetzner Cloud projects and checks five things: SSH and RDP are closed to the internet, public servers have a firewall, servers have backups, public load balancers use HTTPS, and certificates are valid. Open Compliance sends only GET requests to `https://api.hetzner.cloud` and follows no redirects.

## Connect Hetzner step by step

1. Sign in to [Hetzner Console](https://console.hetzner.com/projects) as an **Owner** or **Admin** of the project you want to read, and open it. [Other roles](https://docs.hetzner.com/cloud/general/faq/) cannot manage API tokens.
2. Open **Security** > **API tokens** and choose [**Generate API token**](https://docs.hetzner.com/cloud/api/getting-started/generating-api-token/). Enter a description, choose **Read** as the permission and copy the token. Hetzner shows it only once.
3. Open **Connectors** > **Hetzner** > **Connect Hetzner** as an administrator. Enter the project's name and paste the token. Alternatively, configure the server settings below.
4. If you have more projects, choose **Add another project** in the same form and enter its name and its own token. You can connect up to five.
5. Choose **Save and connect**, then **Run now**. Check each result and its coverage separately from connection health. Connected in the app, the server then reads Hetzner every 24 hours: change or turn that off on the connector's page. Connected with server settings, nothing runs on a schedule until an operator enables it there.

Choose **Read**, not **Read & Write**. Hetzner does not tell Open Compliance which of the two a token has, so the connection cannot warn you about a token that may change things.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Hetzner Cloud projects with their own tokens, and no other workspace can see or use them.

## Several Hetzner projects

A Hetzner token belongs to one project, and Hetzner sends neither the project's name nor its ID. That is why you enter the name yourself, and results show it beside each server, load balancer and certificate.

One run reads every connected project, and each test covers them all. If one project cannot be read, the tests still report a failure they found in the others, but they never pass. Projects you did not connect are not checked, so connect every project that is in the scope of your program.

To change the projects later, open **Edit connection** in the connection's menu. You can add a project, take out any project but the first, or replace a token without entering the others again. To stop reading the first project, enter another project's name and token in its place. A new token is tried before it is saved. If you enter a token of a project that is already connected, the run says so.

## Hetzner settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_HETZNER_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_HETZNER_PROJECT` | Name of the first project, as you want results to show it, at most 100 characters |
| `OPEN_COMPLIANCE_HETZNER_TOKEN_FILE` | Path to a regular file containing the first project's API token, at most 64 KiB |
| `OPEN_COMPLIANCE_HETZNER_PROJECT_2` to `OPEN_COMPLIANCE_HETZNER_PROJECT_5` | Optional. Names of further projects |
| `OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE` to `OPEN_COMPLIANCE_HETZNER_TOKEN_5_FILE` | Optional. Path to the API token of the project with the same number. Set the name and the token together |

With Docker Compose, include `deploy/compose/hetzner.yaml` to mount the first token at `/run/secrets/hetzner_token`, and one file for each further project: `deploy/compose/hetzner-project-2.yaml`, `deploy/compose/hetzner-project-3.yaml`, `deploy/compose/hetzner-project-4.yaml` and `deploy/compose/hetzner-project-5.yaml`. The server reads the files on each run.

## What the Hetzner checks read

**SSH and RDP closed to the internet** (`hetzner.server-admin-ports@1`) reads [servers](https://docs.hetzner.cloud/reference/cloud#servers) and [firewalls](https://docs.hetzner.cloud/reference/cloud#firewalls). A server with a public address fails when its firewalls together let every IPv4 or every IPv6 address reach port 22 or 3389, also when several ranges only add up to that. Only the kinds of address the server has count: a rule for every IPv4 address does not fail a server that has only an IPv6 address. A Floating IP counts as either kind, because Hetzner does not say which it is, so such a rule can leave the test undecided. A server without a firewall fails. Hetzner's documentation says a firewall blocks incoming traffic that no rule allows. It does not describe a server without one, and Open Compliance takes that to mean that Hetzner blocks nothing.

**Servers behind a firewall** (`hetzner.server-firewall@1`) fails a server with a public address and no Hetzner Cloud Firewall. A firewall that runs inside the server, such as `ufw`, is not visible to Hetzner. Record an exception if you rely on one.

**Server backups** (`hetzner.server-backups@1`) fails a server without automatic daily backups. To leave out servers that hold no data, such as Kubernetes nodes, enter their Hetzner label in the test's settings as `key` or `key=value`. Hetzner's server backups do not include attached Volumes: back those up another way. The test reads whether backups are on, not whether one can be restored.

**Load balancer HTTPS** (`hetzner.load-balancer-https@1`) fails a public [Load Balancer](https://docs.hetzner.cloud/reference/cloud#load-balancers) with an HTTP service. The HTTP redirect of an HTTPS service is fine. A Load Balancer that only forwards TCP is left out, because Hetzner does not know what runs inside.

**Certificates valid** (`hetzner.certificates-valid@1`) fails a [certificate](https://docs.hetzner.cloud/reference/cloud#certificates) in use that has expired, or that Hetzner could not issue or renew. In the test's settings you can also fail certificates that expire within a number of days.

An unfinished read, a missing page or an unknown value never produces a pass. A test with nothing to judge, such as no Load Balancers, does not apply. Records keep names, IDs, results, the kinds of public address a server has, and the ports and source ranges of firewall rules, so that a result can be judged again later. Of a server's labels they keep only those you entered in the setting of the backup test. They never hold a token, the address of a server or a certificate's content.

## What Hetzner does not show

- **Members and two-factor authentication.** The Hetzner Cloud API has no list of the people who can sign in, their roles or their two-factor authentication. Review them in Hetzner Console under the project's **Security** > **Members**, and add what you see as evidence.
- **Dedicated servers.** Servers you rent through Hetzner Robot, and Storage Boxes, are not part of these checks.
