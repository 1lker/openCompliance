# Sign-in, members and access

## Members and evidence access

The first administrator comes from the setup link (see [Run locally](self-hosting.md#run-locally)). In preview mode, an administrator adds people under **Settings > Members** and sends each the invitation link the app shows once. The link carries a single-use sign-in code after `#`, so the code never reaches server logs; it lasts seven days until the person first signs in, and a new link for someone who has signed in before lasts 15 minutes. On the deployment host, an operator can also issue a 15-minute, single-use sign-in code. A session ends after 24 hours without use and at the latest 7 days after sign-in; see [How long a session lasts](#how-long-a-session-lasts). Switching authentication modes invalidates earlier preview sessions and unused codes. Send links and codes through a private channel. When [email is set up](notifications.md#set-up-email-in-settings), in Settings or on the server, the link dialog also offers to email the link to the person's contact email; the server sends it at once and keeps neither the link nor a delivery record.

An administrator with the **Administrator** permissions manages every member and gives every role. An administrator by a custom role manages the members whose permissions they hold themselves, and gives only permissions they hold: for the others, Members offers no actions. Only a member with the Administrator permissions gives those permissions or changes somebody who has them.

How the workspace signs in and provisions its members also needs the Administrator permissions themselves: the SAML connection, the sign-in providers, new SCIM tokens and the email settings. An administrator by a custom role reads these settings. What is already set up keeps working.

If the only administrator can no longer sign in, get a code for them on the deployment host. The command finds the administrator, or lists them when there are several so you can name one, and never makes a new member:

```sh
docker compose exec -T app open-compliance-api sign-in-code
```

`issue-access` gives a role to the member ID you name. An ID it does not know becomes a new member, so never use it to get an administrator back in. An ID whose membership ended is let in again, and People shows that person as working here. The command refuses this while another member has the same email address:

```sh
docker compose exec -T app open-compliance-api issue-access default external-reviewer reviewer CHECK_ID
docker compose exec -T app open-compliance-api revoke-access default external-reviewer
```

The server audits reads and exports and checks workspace and reviewer permissions on each request. Open evidence views recheck the session every 15 seconds and when the tab returns to focus. An operator can see their workspace's checks. A reviewer can see and export only specifically shared checks. Use the `tester` role for an external tester who can work with assigned findings through the API. Earlier evidence is migrated to the protected `default` workspace when the schema upgrades.

Omit `CHECK_ID` when provisioning a reviewer for an audit engagement. Assign the reviewer and select the evidence through the audit engagements API.

An engagement has an audit team of one or more reviewers, one of them the lead. The team sees the engagement only after the operator releases it, and only from its first to its last access date (UTC, both included). Access to an engagement ends after its last access date, when it is completed or revoked, or when the operator removes the reviewer; a reviewer with no engagement left is told why at sign-in. Completion also locks the team until the operator reopens the engagement. Extending the access window and reopening each record a reason, which Activity shows.

Set `OPEN_COMPLIANCE_AUDIT_ACCESS_MAX_DAYS` to the longest access window the server accepts, as a whole number of days greater than zero, counting the first and the last day. When it is unset, the operator chooses any last access date. A workspace can set a shorter limit of its own under **Periods** on **Settings > Workspace**. A longer window or extension is refused with `422 access_window_too_long`. An invalid value stops the server at startup.

Reissuing a code replaces unused codes for that membership. A change of a member's role, permissions or custom role ends their unused sign-in link too, unless whoever issued it may still issue one for the member as they are now. The unused links somebody made for others end in the same way when their own role changes or they leave. Make a new link when the person has not used it yet. The member's password, authenticator app and passkeys stay, and so do the API keys they made and the AI assistants they connected. Revocation removes its sessions, codes, reviewer grants, active finding assignments, and engagement access. Dated reports and their recorded authors remain in history.

Compose defaults to an HTTP loopback origin. Set `OPEN_COMPLIANCE_ORIGIN` to the exact browser-facing origin when using a different local hostname, the Vite dev server, or an HTTPS reverse proxy. Operator-issued codes are available in preview mode. An unset authentication mode selects preview only for an HTTP loopback origin and a database that has never used OIDC. Set `OPEN_COMPLIANCE_AUTH_MODE=preview` to opt in to codes on an HTTPS private preview. HTTPS origins use a Secure session cookie. Keep bundled PostgreSQL credentials confined to the internal Compose `backend` network and supply a unique `OPEN_COMPLIANCE_POSTGRES_PASSWORD` (or use `deploy/compose/external-postgres.yaml`). Only `deploy/compose/approval-example.yaml` embeds a local synthetic password.

Run `scripts/test-evidence-access.sh` to verify both roles in Chromium and WebKit against a fresh, isolated Docker database with synthetic records.

## When somebody leaves

**Mark left**, in the person's panel, on their page and under **People > Groups & exclusions**, records a departure and asks, already ticked, whether the person's app membership ends too. The form names the account it closes. Closing it ends their sessions and takes them off audits, assigned reviews, risks and remediation tasks, like removing them under **Settings > Members**. Leaving the box unticked keeps the account open, and Activity shows who decided that. Four cases differ:

- Only an administrator can close a membership. When somebody else records the departure, or a connected directory reports it, the administrators find it in **My work**.
- The last administrator, the SAML recovery account and the person recording the departure are never closed this way.
- When several accounts share the person's email, the form closes none of them. End the right one under **Settings > Members**.
- A departure recorded before the app could close memberships reaches **My work** only when the person is linked to a member.

**Undo departure**, on the person's page, in their menu under **People > Groups & exclusions** and on their offboarding record, puts back somebody who was marked by mistake. Their open policies return with the due date they had, and the membership that closed with the departure opens again with its old role, risks and remediation tasks. A role that came from directory groups follows what those groups give now. API tokens, assistant connections, audit places, assigned reviews and notification choices do not come back, and the person needs a new sign-in link.

The membership stays closed when it was ended separately under **Settings > Members** or by the directory, or when its custom role no longer exists. When the departure closed no membership, undoing it changes none. The membership also stays closed when a person returns through **Still works here** in the source of people: whoever answers there may not manage members, so an administrator adds the account again.

## Sign in with a password

On a server without an identity provider (preview mode), a member can sign in with their email and a password instead of asking an administrator for a new link each time. A password alone never opens a session: every password sign-in also needs a six-digit code from an authenticator app (any app that reads the standard QR code, such as 1Password, Google Authenticator or Aegis), or one of the member's recovery codes. A server that uses shared sign-in with OIDC or SAML does not offer passwords; there the identity provider holds them. A server that hosts several companies does not offer them yet either, and a member whose company requires SAML has no password unless they are its recovery member.

A member sets it up once, while signed in, under **Settings**, **Account**, **Password**. The member record needs an email, and no other member may have the same one when the password is set, because the email is what says who is signing in. The email is given when the member is added, and an administrator adds or changes it later under **Settings > Members**, in the member's menu (**Edit email**). A sign-in through the server's OIDC provider also fills a missing one, and SCIM keeps those of the members it manages:

1. Choose a password of at least 12 characters. Any characters; length is what counts.
2. Scan the QR code with the authenticator app and enter the code it shows. Until this step the password signs nobody in.
3. Keep the ten recovery codes the app shows once. Each works one time in place of the authenticator code.

When an administrator replaces a member's email with another address, the member's sessions end, except the one the administrator makes the change in, and so do their unused sign-in link, invitation and password reset link, because somebody else may read the old mailbox. An account of a [connected provider](#sign-in-with-google-or-another-provider) is unlinked from the member too, and the one with the new address is linked at its next sign-in; with [shared sign-in](#shared-sign-in-with-oidc) the member's account stays linked. The password, authenticator app and passkeys stay and work with the new email, and so do the API keys the member made and the AI assistants they connected; revoke those apart when they should end too. When somebody else may have set one of those, or the shared sign-in account linked to the member is not theirs, deactivate the member instead. No other current member may have the new address, and one for a member with a password passes the same check as when the password was set. When SAML is required, an administrator who moves their own email to a covered domain is signed out as well. A member your identity provider provisions through SCIM is changed there, and another address from there ends the same things, with every session of theirs. An administrator by a custom role cannot change the email of a member who has permissions that role lacks. Activity records who changed whose email, without the addresses. When the server can send email, the old and the new address each get a short email that the account's address was changed; neither names the other address.

The sign-in page then opens on the email and password fields, with **Use a sign-in link** beside them for a link or code from an administrator; a page opened from an invitation link starts on the link. The same **Password** row changes the password, makes new recovery codes and removes the password. Changing the password asks for the current one and ends the member's other sessions. Removing it removes the authenticator app and the recovery codes too and also ends the other sessions, and the member goes back to sign-in links. Activity records each of these, and each use of a recovery code.

An administrator's link or a host-issued code still signs anyone in, so a member who loses the app and the recovery codes, or forgets the password, is not locked out: within ten minutes of signing in by a link the row's menu offers **Set a new password** (`canReplace` in the member's state), which removes the old one with its app and its codes and ends every other session of theirs. That is also how to take back an account on which somebody else set a password. Removing a member removes their password.

The server keeps none of it as given: the password as an Argon2id hash with its own salt, the recovery codes as SHA-256 digests, and the authenticator secret sealed under the server's encryption secret when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is set (see [Cryptography](cryptography.md) and [a server without an encryption secret](#a-server-without-an-encryption-secret)). An email nobody has answers exactly like a wrong password. Wrong passwords are limited per email and address, and wrong codes per member, with the same numbers as every other sign-in attempt (`OPEN_COMPLIANCE_SIGN_IN_MEMBER_MAX_ATTEMPTS`), and wrong passwords for an email from all addresses together with the number for one address (`OPEN_COMPLIANCE_SIGN_IN_SOURCE_MAX_ATTEMPTS`; see [the settings](operations.md#throttling-settings-and-defaults)). They are counted apart from sign-in links and from each other, so somebody who only knows a member's email cannot keep them from signing in by link, and somebody who has the password but not the app cannot keep the member from changing it. Five wrong codes end a password step, which lasts five minutes. The server checks one password at a time for an email, at most four at once for sign-ins from one address and in all, and two more for signed-in members; a second check for the same email is answered 429 with `Retry-After` at once, and a check that has waited ten seconds for its turn is answered the same. A password check that is given up before its answer arrives counts as a wrong password, so giving up is no way around the limits.

Passwords stay in the database when the server moves to shared sign-in, where nobody can use them, and work again if it moves back.

### Reset a forgotten password by email

Where the server has [outgoing email](notifications.md), the sign-in page shows **Forgot password?** beside the password form (`passwordReset` in `GET /api/sign-in`). The member enters their email and is sent a link that works once, for 30 minutes. The page says the same whether a member signs in with that email or not, and answers before it looks the email up, so it tells nobody who is a member. Without outgoing email the page does not offer it, and an administrator's link is the way back in, as above.

The link alone changes nothing. The page it opens asks for the new password and for the member's second step: a code from their authenticator app or one of their recovery codes. So a mailbox somebody else reads is not enough to take the account, and a reset never skips the second step. With both, the password changes, every other session of the member ends, and the member is signed in. The authenticator app, the remaining recovery codes and the passkeys stay. A member who has lost the app and the recovery codes as well asks an administrator for a sign-in link, which replaces all of it.

- One link per member: a newer one takes the place of the one before. A link stops working once it is used, after five wrong second steps, and when the password it was made for is changed, removed or replaced. It does not work while the member's email is another than the one it went to, while the member is deactivated, or while their company requires SAML.
- Wrong second steps on reset links are limited per member with the same number as every other sign-in attempt (`OPEN_COMPLIANCE_SIGN_IN_MEMBER_MAX_ATTEMPTS`), across links, and counted apart from the second steps of the member's sign-ins. So somebody who reads a member's mailbox but does not know the password cannot use up the member's own sign-in, and gets no more guesses at the code than somebody who knows the password. Somebody with both the password and the mailbox gets at most five more guesses for each link.
- One address (an IPv6 /64 counts as one) asks for at most eight links in fifteen minutes; past that the answer is 429 with `Retry-After`, for every email alike. A member is sent at most three links in a fifteen-minute window and ten in a day-long one, whoever asks; each window starts with its first link, and a link counts once it is about to be made, also when keeping or mailing it then fails. Past that the page answers as it always does, nothing more is sent, and the last link sent keeps working for its thirty minutes. Somebody who knows a member's email can therefore use up the member's links, a day at a time; an administrator's link always signs the member in.
- Only the link's digest is kept. Links not yet used (`password_resets`) are left out of backups. The email greets the member by name, names the workspace, and has the link and how long it works.
- Activity records each link made for a member and each password reset. A request past the member's limit makes no link and is not recorded. A successful reset also clears the count of wrong passwords tried for that email.

### Passkeys

Where the server offers passwords and its address is an HTTPS host name (or `localhost`), a member can also add passkeys under **Settings**, **Account**, **Passkeys**, and then sign in with **Use a passkey** on the sign-in page: the device finds the passkey for this site and checks the member with a fingerprint, a face or the screen lock, and no email, password or code is typed. A browser makes no passkey for a bare IP address, so a server reached by one offers none. A passkey needs no password first, and a password needs no passkey.

- The device must check who is holding it (user verification) on every sign-in; a passkey that only proves the device is present signs nobody in. That check is the second step, so no authenticator code is asked for.
- A member keeps at most ten passkeys, each with a name of their choosing; the list shows when each was added and last used.
- A member who already signs in with a password or a passkey adds another passkey only within ten minutes of signing in, and the device's answer must arrive within those ten minutes too. Adding a password beside a passkey, up to the code that confirms it, needs a sign-in within ten minutes too. A sign-in with a password, a passkey, a link or a code counts; one through Google or another provider does not. The first of the two needs no more than the member's own session.
- Removing a passkey needs a sign-in within ten minutes too, and ends the member's other sessions. Where the member signs in another way, such as SAML, and can add no passkey or password, their own session is enough. Replacing a forgotten password after an administrator's link removes every passkey too, so an account with a password that is taken back that way is taken back whole. Changing the password leaves the passkeys, and a member without a password removes passkeys one by one, so a member who thinks somebody else got in looks at the passkey list as well.
- The server keeps the passkey's public key and use counter, never a secret, and passes a counter that goes backwards as a refused sign-in. A sign-in challenge lasts five minutes, is bound to the browser that asked for it, and is used up by the first answer, right or wrong. Wrong answers count against the address they come from, with every other sign-in attempt, and one address (an IPv6 /64 counts as one) keeps at most twenty sign-ins open at a time: a twenty-first takes the place of its oldest, and past 2,000 on the whole server a new one takes the place of the server's oldest, so nobody is kept from starting by what others left open. A member whose sign-in was replaced that way, which takes a flood from many addresses or from their own, is refused once and starts again. Behind a reverse proxy, set `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` as [Operations](operations.md) says, or every member counts as the proxy's one address.
- Activity records each passkey added and each removal (one entry when a replaced password removes them all). The answers still open while a backup is taken (`passkey_registrations`, `passkey_sign_ins`) are left out of it.

The passkey must be made for the address members use: the relying party ID is the host name of `OPEN_COMPLIANCE_ORIGIN`, so passkeys stop working if the server moves to another host name, and members add new ones after signing in another way.

These are the routes.

| Route | What it does |
|---|---|
| `GET /api/sign-in` | Whether this server offers password sign-in, passkeys and a password reset by email, and which [providers](#sign-in-with-google-or-another-provider) |
| `POST /api/sign-in/password` | First step: email and password. Answers `{"step":"code"}` and no session |
| `POST /api/sign-in/code` | Second step: `code` or `recoveryCode`. Opens the session |
| `GET /api/account/sign-in` | The member's own state: email, when the password changed, recovery codes left, whether a new password may replace it now, their passkeys and whether one may be added now |
| `POST /api/account/password`, `POST /api/account/password/confirm` | Set a password, then confirm it with a first authenticator code |
| `PUT /api/account/password`, `POST /api/account/password/remove` | Change or remove it, with the current password |
| `POST /api/account/recovery-codes` | Replace the recovery codes, with the current password |
| `POST /api/sign-in/reset` | Ask for a reset link at an email. Answers 202 for every email |
| `POST /api/sign-in/reset/password` | The link's `token`, the new `password`, and `code` or `recoveryCode`. Sets the password and opens the session |
| `POST /api/sign-in/passkey`, `POST /api/sign-in/passkey/finish` | Passkey sign-in: the challenge for the device, then its signed answer, which opens the session |
| `POST /api/account/passkeys`, `POST /api/account/passkeys/confirm` | Add a passkey: the options for the device, then the new public key with its name |
| `POST /api/account/passkeys/remove` | Remove one of the member's own passkeys |

## Sign in with Google or another provider

On a server without shared sign-in, a member with the Administrator permissions can connect Google, another OpenID Connect provider (Keycloak, Okta, Auth0 and the like), or both, under **Settings > Workspace**. The sign-in page then shows **Continue with Google**, or the name the administrator gave the other provider, beside the other ways to sign in. This is apart from [shared sign-in with OIDC](#shared-sign-in-with-oidc), which sets one provider for the whole deployment in the server's environment and replaces every other way in; a provider connected here adds a way in and takes none away.

To connect one, create an OAuth client of the type "web application" at the provider (a confidential client with the authorization code flow), register the redirect address the drawer shows (`<OPEN_COMPLIANCE_ORIGIN>/api/sign-in/provider/callback`), and enter the client ID and client secret. Another provider than Google also needs its issuer address, exactly as the provider states it (for Keycloak, `https://<host>/realms/<realm>`), and the name for its button. The server reads the provider's description at the issuer before it saves, so a connection that is kept has answered once.

- **Who gets in.** Only people who are already members. An account is matched to a member the first time by its email: the provider must say the email is verified, and it must be the contact email of exactly one active member. For Google that statement counts only where Google itself runs the mailbox, which is a `gmail.com` address or an address in the Google Workspace domain that manages the account (the `hd` claim): Google checks any other address once, when the account is made, and the address may belong to somebody else by now. A Google Workspace account whose email is in another domain than the one that manages it (a secondary domain) is therefore matched to nobody either. From then on that account belongs to that member, until an administrator [replaces the member's email](#sign-in-with-a-password); a change of the account's own email changes nothing. Nobody becomes a member by signing in, a member's link never moves to another account of the same provider, and a member whose company requires SAML signs in there. Everybody else is sent back to the sign-in page, which says the account belongs to no member.
- **No code from this server.** A password here always needs an authenticator code; a provider sign-in does not, as with SAML. Whoever can sign in to the provider as a member's email address signs in as that member, so require two-step sign-in at the provider, and connect only a provider whose statement that an email is verified you trust. Microsoft Entra ID does not state that an email is verified, so a connection to it saves but matches nobody; use [SAML](saml.md) for it. A member's link to an account is removed with the member; otherwise only replacing the member's email with another address unlinks it, so a provider that gives its accounts new identifiers (a realm that was imported again, for example) needs the members added again, or each email replaced and then set back.
- **The issuer** must be a public HTTPS address, and so must every address the provider's own description names (its token, key and user information addresses). Names are checked each time the server connects, not only when the connection is saved, so a name that is later pointed at a private address is not followed there. The one exception is a loopback HTTP issuer on a server that itself runs on plain HTTP on the same machine (a local try-out); the addresses that provider's description names are not checked there either.
- **The client secret** is sealed with the server's encryption secret where one is set ([otherwise](#a-server-without-an-encryption-secret) it is kept as it is), bound to its workspace, kind and issuer, is never read back, and is kept when a connection is saved again without it, but only for the same issuer.
- **Changing or removing.** Changing the issuer or the client ID, or removing the connection, ends the sessions that were opened through a provider (with two providers connected, those of both). Which account belongs to which member is kept, so connecting the same provider again signs the same members in. A password or passkey a member set up stays theirs after the connection is removed, and a member who already has a password or a passkey adds another passkey only after signing in with a link, a code, a password or a passkey, never right after a provider sign-in. Activity records each change.
- **One workspace per kind.** A sign-in starts before anybody says which workspace they mean, so the page offers a kind of provider only while exactly one workspace on the server has connected it: when a second workspace connects the same kind, the button leaves the page for both. It is not offered with shared sign-in, on a server that hosts several companies, or on the public example.
- A sign-in at the provider lasts five minutes, is bound to the browser that started it and is used up by the first answer. One public address (an IPv6 /64 counts as one) starts at most 300 in fifteen minutes (429 with `Retry-After` past that) and keeps at most 100 open at a time, and the server keeps 2,000. Neither limit per address counts a private one, which may be a proxy or an office network everybody comes through; to count visitors behind a reverse proxy, set `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` as [Operations](operations.md) says. Past either of the last two, a new one takes the place of the oldest. A provider that does not answer is asked again at most every thirty seconds. Sign-ins still open while a backup is taken (`provider_sign_ins`) are left out of it.

| Route | What it does |
|---|---|
| `GET /api/sign-in` | Also lists the providers the sign-in page offers (`providers`) |
| `POST /api/sign-in/provider` | Starts a sign-in at a provider of a `kind` (`google` or `oidc`). Answers the provider's address for the browser to open |
| `GET /api/sign-in/provider/callback` | Where the provider sends the browser back. Opens the session, or returns to the sign-in page with the reason |
| `GET /api/workspace/sign-in-providers` | The connections of the workspace and the redirect address to register. Administrators only |
| `PUT /api/workspace/sign-in-providers` | Connect a provider or change its connection |
| `DELETE /api/workspace/sign-in-providers/{kind}` | Remove a connection |

## A server without an encryption secret

A server that has no [encryption secret](server-encryption.md), neither a file (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`) nor a key service, keeps members' authenticator secrets and a connected provider's client secret in the database without encryption, and **Settings > Workspace** says so to administrators where the server signs members in itself or a provider is connected. `scripts/setup.sh`, the cloud installer and the Helm chart all set one.

- **Setting one later.** [Set the secret](install.md#add-storage-to-a-server-you-already-have) and restart. The server encrypts both when it starts. Members keep their authenticator app and the provider stays connected; nobody has to do anything. A start that is cut short, or several instances starting together, does no harm: the next start encrypts what is left. Give every instance the same secret. Backups taken before that, and the copy of the database [the app keeps from before an update](workspace-recovery.md#undo-an-update), still hold the values without encryption, so keep them safe and remove them once you no longer need them.
- **Going back to an earlier version.** [Undo the update](workspace-recovery.md#undo-an-update) or [restore the backup](workspace-recovery.md#restore-without-duplicate-collection) taken before it: members' authenticator apps and the provider work there as they did. Leave the encryption secret set: everything encrypted while it was set needs it, also in a backup or copy. The next update encrypts again what is not encrypted there.
- **A wrong or missing secret.** When the secret in use does not open the sign-in secrets encrypted earlier, the server leaves what is not encrypted yet as it is, and its log says to put the earlier secret back. It does the same when the secret opens none of the other values encrypted earlier, such as connector credentials; sign-in then works as before. While sign-in secrets do not open, a member's authenticator codes are not accepted; the sign-in page tells the member to use a recovery code or a sign-in link from an administrator, and both keep working, as passkeys do. A connected provider signs nobody in either, and the page says to sign in another way. If the earlier secret is lost, members set their password and app up again after a sign-in link, and an administrator enters the provider's client secret again.

## How long a session lasts

A session ends after a time without use, and at the latest a fixed time after sign-in, however it was started (a sign-in link, the identity provider, SAML or an embedded sign-in). Out of the box that is 24 hours without use and 7 days in all. A workspace administrator changes both under **Settings > Workspace**: **Sign out after no use for** (1 hour to 7 days) and **Sign in again at least every** (1 day to 30 days). Through the API (`PUT /api/workspace/session-settings`) the time without use can be anything from 15 minutes and the longest session anything from 1 hour, both up to 30 days. A shorter limit applies to open sessions at once; a longer one applies to an open session from its next use. Activity records the change.

Only a press, a key or a scroll counts as use. Opening the app, or a tab left open, does not keep a session alive. Five minutes before a session ends the app says when; before the idle limit, **Stay signed in** or any use of the page keeps it.

If the session ends while a form holds something you typed, the app hides the whole page and keeps the text in the open tab. Choose **Sign in**, sign in as the same person in the new tab and come back: the form is as you left it. The text is never written to the browser's storage, and it is dropped when someone else signs in or when you sign out yourself. A form that holds a password, a token, a key, a webhook address or a sign-in code is not kept.

## Shared sign-in with OIDC

This section sets one OpenID Connect provider for the whole deployment. To let one workspace trust its own identity provider instead, see [SAML single sign-on](saml.md). To create, update and deactivate members from the identity provider, see [SCIM 2.0 provisioning](api.md#scim-20-provisioning).

Use a confidential OpenID Connect client with S256 PKCE. Keycloak is the self-hosted reference. Register the exact browser-facing callback `<OPEN_COMPLIANCE_ORIGIN>/api/oidc/callback` and configure an authentication flow that verifies MFA and emits the required ACR value.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AUTH_MODE` | Set to `oidc` explicitly when using shared sign-in |
| `OPEN_COMPLIANCE_ORIGIN` | The app's HTTPS origin on a shared deployment |
| `OPEN_COMPLIANCE_OIDC_ISSUER` | The exact OIDC issuer advertised by the provider |
| `OPEN_COMPLIANCE_OIDC_CLIENT_ID` | The provider's confidential client ID |
| `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET` or `OPEN_COMPLIANCE_OIDC_CLIENT_SECRET_FILE` | The server-only client secret or a mounted file containing it |
| `OPEN_COMPLIANCE_OIDC_REQUIRED_ACR` | The exact ACR value emitted by the approved MFA flow |
| `OPEN_COMPLIANCE_OIDC_ALLOW_LOOPBACK_HTTP` | Set to `true` for an isolated local fixture with an HTTP loopback issuer and app |

Start or recreate the app after setting these values. Startup requires all provider settings in OIDC mode. Restart after changing provider metadata or signing keys. Changing the issuer, client ID, or required ACR retires existing app sessions. Returning to an earlier configuration still requires users to sign in again. A Docker deployment needs an issuer URL reachable from both the browser and the app container. Keep the demonstration stack separate from the identity provider configuration. [OIDC and Keycloak decision](decisions/0002-authentication.md)

The usual way in is an invitation. An administrator adds the person in **Members** and sends the invitation link; their first sign-in through the provider links that account to the member and ends the invitation. When someone signs in without the link, their account is linked only if the provider marks its email as verified and that email is the contact email of exactly one invited member, so check the contact email before you invite, above all with a provider shared by many organizations. An account that is already linked never moves to another member.

An operator can also grant access to the exact immutable subject from the configured issuer. Use the provider's administrator view to identify the subject. For a default Keycloak realm this is the user's ID.

```sh
docker compose exec -T app open-compliance-api link-oidc-identity default owner PROVIDER_SUBJECT operator
docker compose exec -T app open-compliance-api link-oidc-identity default reviewer PROVIDER_SUBJECT reviewer CHECK_ID
docker compose exec -T app open-compliance-api link-oidc-identity default external-tester TESTER_SUBJECT tester
```

OIDC mode accepts only sessions established through the configured issuer and assurance policy. Sign out ends the Open Compliance session. The identity provider controls reauthentication at its own end. Workspace membership and evidence grants remain in Open Compliance. The existing `revoke-access` command removes workspace access and its linked identity, grants, and sessions. [Keycloak OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers) · [Keycloak authentication flows](https://www.keycloak.org/docs/latest/server_admin/)

For a disposable local Keycloak and PostgreSQL regression, build both app bundles and run the opt-in browser test:

```sh
cargo build --locked --workspace
pnpm --dir apps/web build
python3 scripts/test-oidc.py
```
