# Okta setup

The Okta connector collects administrator multi-factor evidence for the administrator roster an operator confirms: for each administrator, whether a factor that proves possession of a device or key is enrolled, and whether the Okta Admin Console authentication policy requires two factors for them. Enrollment and enforcement are reported as separate results and never merged. The same run also checks the org's password policies, session limits, the second factor for every user, unused accounts, the number of super administrators and the accounts of people who left. It reads one Okta org through an API service app that signs in with a private key; it uses no user token and writes nothing to Okta.

## Connect Okta step by step

The **Connect Okta** form asks for **Org address**, **Service app client ID**, **Private key** and, when the app has more than one key, **Key ID**. You need an Okta super administrator. This takes about ten minutes.

1. **Org address:** your Okta address without the `-admin` part, such as `https://example.okta.com`. It may be in your private network. A name that leads to a loopback or link-local address is refused. Behind an outbound proxy, the proxy looks the name up, so the name is not checked here.
2. In the Okta Admin Console, go to **Applications and Resources** > **Applications** > **Create App Integration**. Unless you use the Integrator Free Plan, choose **Classic experience**. Choose **API Services** > **Next**, name the app (for example, `Open Compliance`) and choose **Save**.
3. On **General**, copy the **Client ID**. Under **Client Credentials** choose **Edit**, set **Client authentication** to **Public key/Private key**, keep **Save keys in Okta**, choose **Add key** > **Generate new key**, and choose **PEM**. Copy the private key now: Okta shows it once. Choose **Done**, then **Save** and confirm with **Save**. If selected, clear **Require Demonstrating Proof of Possession (DPoP) header in token requests**. Choose **Save**.
4. On **Okta API Scopes**, choose **Grant** for `okta.users.read`, `okta.roles.read`, `okta.groups.read` and `okta.policies.read`. Add `okta.logStreams.read` for the log streaming check. `okta.apps.read` is optional and only [suggests vendors](#vendor-suggestions).
5. On **Admin Roles**, choose **Edit assignments** and add **Read-only Administrator**. Also add a custom admin role with the permission **View roles, resources, and admin assignments** ([Create the API service app](#create-the-api-service-app), step 4, says why). Choose **Save Changes**.
6. In Open Compliance, open **Connectors** > **Okta**, choose **Connect Okta**, fill the values and paste the whole PEM key, from `-----BEGIN` to `END … KEY-----`, or choose **Choose file** under **Private key** and pick the saved key file. Choose **Save and connect**.
7. On the **Okta** page choose **Run now**, then confirm or exclude each administrator under the roster, and run again.

Connected looks like this: the page reads **Connected** with the last run. A scope the app lacks is named on the page and in the run, and the tests that need it read insufficient evidence.

## Create the API service app

A super administrator does these steps once. Okta allows only a super administrator to grant API scopes to an app and to rotate its keys after grants are in place.

1. In the Okta Admin Console, go to **Applications and Resources** > **Applications** > **Create App Integration**. Unless you use the Integrator Free Plan, choose **Classic experience**. Choose **API Services** > **Next**, name the app (for example, `Open Compliance`) and choose **Save**.
2. On the app's **General** tab, set **Client authentication** to **Public key/Private key** and add a key. Either let Okta generate the key pair and copy the private key in PEM format, or create your own RSA or P-256 key pair and paste the public key. Note the key's **KID**. If **Require Demonstrating Proof of Possession (DPoP) header in token requests** is selected, clear it: the connector does not send DPoP proofs.
3. On the **Okta API Scopes** tab, grant the four read-only administrator scopes below (and optionally `okta.logStreams.read` for the Log Streaming check and `okta.apps.read` for vendor suggestions) and nothing broader:

   | Scope | What it lets the check read |
   | --- | --- |
   | `okta.users.read` | Every account's status, login, email and last sign-in (`/api/v1/users`), and each administrator's enrolled factors, authenticator enrollments (Identity Engine only) and groups (`/api/v1/users/{id}`, `/factors`, `/authenticator-enrollments`, `/groups`). |
   | `okta.users.read` (people) | Every account's name, email, department, title and status (`/api/v1/users`), only while Okta is chosen as the [source of people](people-joins-setup.md#people-from-an-identity-provider). |
   | `okta.roles.read` | Who holds an admin role, and the roles each user and group holds (`/api/v1/iam/assignees/users`, `/api/v1/users/{id}/roles`, `/api/v1/groups/{id}/roles`). |
   | `okta.groups.read` | Every group and its members, to find roles held through a group, and the built-in Everyone group, to tell which policies cover everyone (`/api/v1/groups`, `/api/v1/groups/{id}/users`). |
   | `okta.policies.read` | The password policies, global session policies and app sign-in policies with their rules, the Okta Admin Console policy included (`/api/v1/policies?type=PASSWORD`, `?type=OKTA_SIGN_ON` and `?type=ACCESS_POLICY`, `/api/v1/policies/{id}/app`, `/api/v1/policies/{id}/rules`). |
   | `okta.logStreams.read` | Optional: lists configured Okta Log Streams (`GET /api/v1/logStreams`) for `okta.log-streaming-enabled` (AWS EventBridge or Splunk Cloud). Non-secret destination metadata only; Splunk HEC tokens are never read, stored, or logged. Omitting this scope degrades only `okta.log-streaming-enabled` without affecting `okta.admin-mfa`. |
   | `okta.apps.read` | Optional: the name and status of each app in the org (`GET /api/v1/apps`), only to [suggest vendors](#vendor-suggestions). No check reads it, and leaving it out changes no result. |

4. On the **Admin Roles** tab, choose **Edit assignments** and assign the app the **Read-only Administrator** role. Okta's role comparison does not list viewing administrators for that role, so also assign a custom admin role with the permission **View roles, resources, and admin assignments** (`okta.iam.read`). Choose **Save Changes**. A service app is limited to the admin roles assigned to it, whatever its scopes allow.

A run asks Okta for a token with all four administrator scopes. When the app lacks one, Okta refuses the whole request, so the connector asks for each scope on its own, reads every part the granted scopes allow, and names each missing scope on the Okta screen and in the run's receipt. A run that misses an administrator scope never passes `okta.admin-mfa`. The optional `okta.logStreams.read` scope is requested in a separate token call so omitting it affects only `okta.log-streaming-enabled` and leaves `okta.admin-mfa` and connection health unaffected.

## Connect the server

The connector refuses to start in public demo mode. Put only the private key in a file readable by the app container's UID 10001 and mount it read-only. The key is read from the file when each run starts, so replacing the file needs no restart. The key, the signed client assertion and the access token stay in memory: they are never stored, returned, logged or written to a receipt. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_OKTA_WORKSPACE` | The workspace that owns the connector. |
| `OPEN_COMPLIANCE_OKTA_ORG_URL` | The org's address, for example `https://northwind.okta.com`, with no path. |
| `OPEN_COMPLIANCE_OKTA_CLIENT_ID` | The service app's client ID. |
| `OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE` | The container path of the private key file (PEM, RSA or P-256). With Docker Compose and `deploy/compose/okta.yaml`, set this in `.env` to the host path; the overlay mounts it read-only at `/run/secrets/okta_private_key`. |
| `OPEN_COMPLIANCE_OKTA_KEY_ID` | Optional: the key's KID, which Okta needs when the app has more than one key. |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the private key file outside the checkout, readable by UID 10001). `compose.yaml` forwards all five settings, and `deploy/compose/okta.yaml` mounts the private key file read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `okta: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable key file without printing the key):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/okta.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/okta.yaml up -d
```

The schedule is not a setting: an operator sets it on the Okta screen. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator chooses **Enable schedule** and saves an interval of 1 to 168 hours (the form offers 24 hours) (`POST /api/connectors/okta/schedule`). The first scheduled run starts at the next poll and the check then runs at that interval, in UTC. Once the schedule is on, **Edit schedule** and **Disable schedule** in the screen's menu change the interval or turn it off. **Run now** runs the check on demand whether or not a schedule is on. While the connector is disconnected under **Connectors**, neither Run now nor the schedule reads the org, and the schedule cannot be turned on. Every schedule change is an Activity entry.

The Connectors screen lists Okta with its connection health, last run, next run (only while the schedule is on) and the private key file as its secret reference. Its name there opens the Okta screen.

## Rotate the key

1. On the app's **General** tab, add a second key and download its private key (or paste a new public key).
2. Write the new private key to the server, either over the same file or to a new file named in `OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE`, and set `OPEN_COMPLIANCE_OKTA_KEY_ID` to the new KID. A changed setting needs a restart; a replaced file does not.
3. Choose **Run now** on the Okta screen and confirm the run signed in and connection health is healthy.
4. Deactivate the old key in Okta, then delete it.

An expired, deactivated or deleted key makes Okta refuse the token request: the run reads nothing, connection health turns failing and the result is insufficient evidence.

## Administrator roster

Each run reads who holds an admin role: users with a role assigned directly (`/api/v1/iam/assignees/users` and each user's roles) and every member of every group that holds a role. Every listing is read until Okta returns no `next` link, whether the link comes in the `Link` header (absolute or relative to the page) or in the body's `_links`. A later page that fails and a `next` link that cannot be read are a pagination gap, and a link to another host or back to a page already read is refused as an invalid answer; either way the run is insufficient evidence, never a pass on the accounts already read. When Okta answers that the rate limit is reached, the connector waits until the window in `x-rate-limit-reset` has passed and asks again, as long as that is before the run's time is up; a reset it cannot read, one in the past or one past the end of the run stops the listing as rate limited, which is insufficient evidence too. The administrators found are compared with the roster an operator confirmed on the Okta screen (`POST /api/connectors/okta/roster/{userId}`):

- **Add to roster** puts an administrator in the roster; the check then evaluates the account.
- **Exclude** accepts an administrator outside the roster, with a reason and an expiry date. The exclusion covers the account until the end of that day, UTC. Every exclusion in force is listed in every receipt with its reason and expiry, even when the role listings did not finish, and the account is not evaluated; after the expiry it is a difference again.
- **Remove from roster** takes an account out of the roster, or ends an exclusion.

An administrator outside the roster with no exclusion in force, and a roster account that no longer holds a role, are differences: coverage stays incomplete and the run is insufficient evidence until an operator decides. Every decision is an Activity entry.

## Administrators as an audit population

In an audit, **Samples** > **Generate population** offers **Administrator accounts in Okta**. The population is the list of one run, frozen, and its rule names the org and when the run finished. The audit team sees it after you choose **Share with audit team**.

- **Which run:** the last run in the audit period that read every administrator and their account. If there is none, the first such run after the period ended. When there is neither, the list is refused instead of shortened: the **Okta** page shows what is missing. Once it is granted, choose **Run now** and generate again.
- **Who is listed:** every user with a standard or custom administrator role, assigned directly or through a group. The download gives each role, the ID of the group it comes through, and the status of the account. Suspended and deactivated accounts are listed. Applications that hold a role are not.
- **What it does not show:** who held a role at other times in the period. The population therefore reads **Incomplete**, with the period named as a gap.

It needs no scope beyond the four above.

## What a run decides

For each active roster account:

- **Enrollment** is met when the account has an active factor that proves possession of a device or key: Okta Verify push (`push`) or FastPass (`signed_nonce`), a software or hardware one-time password (`token:software:totp`, `token:hotp`, `token:hardware`, `token`), a security key or biometric authenticator (`webauthn`, `u2f`), a Duo factor (`web`), or SMS or a voice call (`sms`, `call`). A security question, email and a password never count, and neither does a factor type this release does not list. The check does not require a phishing-resistant factor. An account whose only counted factors are SMS or voice calls is enrolled and passes; the Okta screen and the receipt say `SMS or voice only` for it, so the operator can see the weaker accounts without the check calling them unprotected.
- **Engine.** The factor list shows only the factors the user's enrollment policy allows, so on an Okta Identity Engine org the connector also reads the account's authenticator enrollments when no factor counts. Authenticator enrollments are an Identity Engine API. Before it reads any account, each run asks the org which engine it runs, with one request to `/.well-known/okta-organization` that needs no token: its `pipeline` is `idx` for Identity Engine and `v1` for Classic Engine, and the receipt records the answer.
  - **Classic Engine:** the connector does not call authenticator enrollments. The factor list is the whole record there, so an account with no counted factor is not enrolled.
  - **Identity Engine:** an active phone enrollment (SMS or voice call) decides enrolled, marked `SMS or voice only`; an active enrollment of another kind than password, security question, email or phone leaves enrollment not decided, which is insufficient evidence for that account; otherwise the account is not enrolled. A 404 from authenticator enrollments is insufficient evidence for the run, not "no enrollments".
  - **Engine not known:** when the org does not answer or names a pipeline this release does not know, the connector asks for the enrollments as on Identity Engine, and a 404 stops the account reads the same way. A 404 is never read as "no enrollments" without knowing the engine.
- **Enforcement** is met when every active rule of the Okta Admin Console authentication policy that allows access and admits the account (its people condition names the account or one of its groups, or names nobody) requires two factors (`ASSURANCE` with `2FA`). A rule that admits the account with one factor means not enforced. A rule that uses another verification method, a policy that could not be read, or no rule that admits the account means enforcement is not decided. The receipt and the account's observation name the rule that decided: the first rule by priority that allows one factor, otherwise the first that uses another method, otherwise the first rule that admits the account.

The run passes when every active roster account is enrolled and enforced, every listing was read in full, every scope was granted and the roster has no open difference. It fails when any active roster account is not enrolled or not enforced, even if another part was incomplete. Otherwise it is insufficient evidence; an empty roster is insufficient evidence too. Deactivated and suspended roster accounts are listed on their own and left out of the pass condition.

Each run is recorded as an Evidence check through the shared connector contract (rule `okta.admin-mfa`), with health recorded on its own. The check is mapped to the starter controls **Administrator two-step verification** and **Privileged access restricted**.

Each run also records the optional **Okta Log Streaming** check (`okta.log-streaming-enabled@1`) by reading `GET /api/v1/logStreams` (paginated with `limit=200` and RFC 5988 `Link` `next` cursors). It passes when at least one log stream has `status == "ACTIVE"` and matches any optional operator Settings configured on the test's page (`required_stream_type`: `aws_eventbridge` or `splunk_cloud_logstreaming`; `allowed_stream_names`: case-insensitive allowlist of stream names). It fails when zero log streams exist, every stream is `INACTIVE`, or no active stream matches the configured filters. It records insufficient evidence (without affecting `okta.admin-mfa`) when `okta.logStreams.read` is not granted (HTTP 403 / `invalid_scope`), HTTP 429 rate-limit retries exceed the run deadline, or `Link` pagination truncates or returns malformed data. Only non-secret destination metadata (`accountId`/`region`/`eventSourceName` for AWS EventBridge; `host`/`edition` for Splunk Cloud) is recorded; Splunk HEC tokens are never stored, logged, or exported. This check provides partial automated evidence for Essential Eight `ISM-1815` (exports events before Okta's 90-day System Log expiry; destination-side immutability is verified separately) and `ISM-1228` (exports identity events; downstream SIEM analysis is verified separately), and is mapped to the starter controls **Logging and monitoring** and **Records protection and retention**.

### Checks on the whole org

Every run records six more checks with the same four scopes. Each reads its own part of the org, so a part that was refused or stopped early leaves only the checks that need it as insufficient evidence. They do not change connection health or the result of `okta.admin-mfa`. Change a limit on the test's page under **Settings**.

| Check | Passes when | Settings and their defaults |
| --- | --- | --- |
| Okta password policies are strong enough (`okta.password-policy`) | Every password policy in use asks for the minimum length, refuses common passwords and locks an account after the set number of failed attempts. | Minimum length 8 (NIST SP 800-63B-4, for a password used with a second factor; use 15 when the password is the only factor). At most 10 failed attempts (PCI DSS v4.0.1, 8.3.4). For accounts from Active Directory or LDAP, the shortest password your directory allows: no default, see below. |
| Okta sessions end on time (`okta.session-limits`) | Every global session rule that lets a user in ends an idle session and any session within the limits. No limit fails. | 60 idle minutes and 24 hours in all (NIST SP 800-63B-4, AAL2). |
| Multi-factor authentication required for every Okta user (`okta.users-mfa-required`) | Every global session rule that lets a user in requires multi-factor authentication or, on Identity Engine, every rule of the app sign-in policies in use requires two factors. | None. |
| No unused Okta accounts (`okta.inactive-accounts`) | Every account that can sign in has signed in to Okta within the set number of days. An account that never signed in, or was activated again since, counts from its activation. | 45 days (CIS Controls v8, Safeguard 5.3). |
| Number of Okta super administrators (`okta.super-admin-count`) | The number of people who hold the super administrator role, directly or through a group, is within the range. An account that cannot sign in now, such as a locked one or one waiting for a password reset, counts towards the most allowed, not towards the fewest. | No default, because Okta publishes no number. The check is insufficient evidence until you set a range. |
| Okta accounts of people who left are closed (`okta.leavers-deactivated`) | Every person your [people list](people-joins-setup.md) records as having left has no Okta account, or a deactivated or suspended one, once the grace days after their end date have passed. | Leaver grace days: no default. While it is not set, a person whose account is still open is not judged. |

How the check on people who left decides:

- It matches a person's work email with the email and the username of every account Okta lists, without regard to case. Okta leaves deactivated accounts out of that list, so a deactivated account reads as **No account**.
- An account that is locked, waits for a password or was never activated is still open, because it can be used again. Deactivate it.
- A person with no work email, with conflicting records, with an open account that someone else on the list also reaches, or with several open accounts is not decided. Neither is anyone while the people list is missing, incomplete or too old. None of these ever passes.
- An account whose status this release does not know leaves the whole check as insufficient evidence. So does an open account without an address or without an email, unless the check fails.
- The result is also shown per person under **People** > **Offboarding**.

How they read policies:

- Okta takes policies, and the rules in each, by priority, and the first rule whose conditions hold decides. A rule with no condition, in a policy for the **Everyone** group, therefore hides every rule after it, and the checks leave those hidden rules out. A condition this release does not know, or a policy or rule whose status or priority Okta did not state, never hides another.
- Okta always ends with a default that covers everyone. When the answers hold no such policy and rule, or an app sign-in policy in use lists none, the check cannot pass.
- For accounts from Active Directory or LDAP the directory sets the password length, whatever the Okta policy says. In an org with a password policy for such accounts the password check is therefore insufficient evidence until you enter **Shortest password your directory allows** in the test's **Settings**. With several directories or directory policies, enter the shortest. Open Compliance compares this number with the minimum length but does not check that it is true: a pass that rests on it says so in the result, on the Tests and Okta screens and in the exported record (`enteredSettings`). Keep the directory's own policy as evidence. The common password check and the lockout are judged from Okta, which applies both to these accounts.
- "Requires multi-factor authentication" in a global session rule may mean once per device or once in a set time. The check does not judge how often Okta asks.
- Okta's help does not list the session lifetime among the settings you can change in the default rule. Add a rule above it that applies to every user.
- An app sign-in policy with no active app is left out. Which factors each user has enrolled is not part of the second factor check, and neither are the sign-on rules of single apps on Classic Engine.
- A rule or policy that does not state a value the check needs, and an app sign-in rule that uses another verification method than Okta's assurance settings, is never read as a pass.

For an account that must stay without signing in, such as an emergency account, record an exception on the test with a reason and an end date.

## Vendor suggestions

Grant `okta.apps.read` on the app's **Okta API Scopes** tab to have **Vendors** > **Suggested** offer the apps your org uses that the vendor register does not hold. It is off until you grant it, and nothing else uses it.

Each run then asks for this scope in a token request of its own and reads the name and status of every active app. It never asks who is assigned to an app or who signed in to it. Only the app's name, its key and the day it was first seen are stored. When you take the scope away, the next run deletes the stored apps, and disconnecting deletes them at once. A suggestion never becomes a vendor by itself: see [Vendor suggestions](../vendor-register.md#vendor-suggestions).

## Replay a run

Each run keeps a receipt with everything the rule read: the roster and exclusions, the engine the org published, the administrators and how each holds a role, each account's status, factors and groups, the Admin Console policy rules, the missing scopes and the errors that stopped a listing. The receipt names its rule version and replays offline to the same outcome. The check itself is exported and verified like any connector check (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)).

## Check it works

1. With a consenting Okta test org, set up the app as above, start the server and open **Setup check** as a workspace operator. The **Okta connection** line confirms the settings are present and the private key file is readable without printing the key (or names any missing setting or unreadable file), and **Okta connector workspace** confirms the configured workspace exists.
2. Open **Okta** from **Connectors**. The screen lists the four scopes.
3. Choose **Run again** (or **Run now**). Every administrator found appears outside the roster; add each one to the roster or exclude it, then run again.
4. Expect a pass only when every roster administrator has an enrolled factor that counts and the Admin Console policy requires two factors. Take one scope away from the app and run again: the screen names the missing scope and the result is insufficient evidence.
