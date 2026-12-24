# SAML single sign-on

Each workspace can trust one SAML identity provider when the deployment uses sign-in links. A deployment OIDC policy takes precedence over workspace settings. While OIDC is active, members must use the deployment provider and meet its assurance requirements. Administrators can inspect or delete existing SAML settings, but cannot save a connection, test it or start a SAML session. Changing the deployment policy generation invalidates earlier SAML requests and sessions, even if the server later returns to sign-in links.

Set the external HTTPS origin before exchanging metadata. A cross-site HTTP POST needs the secure sign-in cookie.

## Connect a workspace

1. In **Settings → Workspace**, choose **Set up SAML**. Copy the entity ID and assertion consumer service (ACS) URL. The entity ID is also the URL for downloading the service provider metadata.
2. In your provider, create a SAML 2.0 application with those exact values. Use HTTP Redirect for requests and HTTP POST for responses. Require a signature on the assertion itself. An additional response signature is supported. Configure MFA at the provider if required.
3. Import the provider's metadata from a public HTTPS URL or upload its XML. The document must describe one provider and include a signing certificate. The server imports a snapshot. The server itself opens the URL you give here, so upload the XML when your provider is reachable only inside your network. Its sign-in page may stand on an internal name or private address, because only the member's browser opens it. It must use HTTPS. Reimport metadata when rotating certificates.
4. Map the email and name attributes by their SAML names. Send one value for each. Use an email address the provider verifies and controls. It must match exactly one active member's contact email in this workspace. A sign-in can fill an empty display name. It cannot create members or change their permissions.
5. Enter the exact email domains, including any subdomains you intend to cover. Choose a break-glass administrator who can obtain a fresh sign-in link.
6. To allow provider launches, select **Allow sign-in from the identity provider**. This is off by default for each workspace. Save, then choose **SAML actions → Test connection**. Use your own administrator account with an email on a listed domain. A successful test returns you to Workspace without replacing your session. The SAML option is now available to members on those domains.
7. Verify the recovery path, then choose **Manage SAML**, continue to **Identity and access**, and select **Required**. Members without a contact email will be blocked unless they are the recovery administrator. Check contact emails first; [they are set when a member is added](sign-in-and-access.md#sign-in-with-a-password). Saving ends existing SAML sessions and closes other sessions subject to enforcement. Changing metadata, mappings or domains requires another test before enforcement.

Members can choose **Continue with SAML** or, if enabled, launch the app from their provider. For a provider launch, confirm the displayed email before continuing. A response to a browser request must reach the same browser within five minutes. Assertions must be current and expire within an hour. The server allows two minutes of clock skew and retains the replay record through that tolerance. Sign-in starts and ACS posts use separate counters with the configured per-source IP limits. An ACS post including form encoding can be up to 256 KiB. A source over its limit receives HTTP 429. If the verifier is busy for more than 500 ms, the server returns HTTP 503 with a one-second retry delay.

## Recovery

On servers using sign-in links, the designated administrator can use a fresh administrator link. This exception never bypasses deployment OIDC. Only a sign-in that bypasses enforcement counts as recovery. Up to three such sign-ins per administrator are allowed in a rolling 15-minute window. A successful recovery starts an ordinary session, which ends by the workspace's [session limits](sign-in-and-access.md#how-long-a-session-lasts). Each use creates an activity entry and an in-app notification for every other workspace administrator. Assign a different recovery administrator before demoting or removing the current one.

To suspend enforcement, use the recovery path and change **Required** to **Optional**. Optional mode still accepts SAML from the tested provider. Replacing its metadata resets the connection test and ends sessions issued under the old settings.

To remove trust completely, choose **SAML actions → Delete connection** and confirm. This cancels pending requests, ends all SAML sessions, and restores ordinary sign-in. Consumed assertions remain blocked through their expiry even if the provider is added again.
