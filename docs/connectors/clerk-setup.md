# Clerk setup

**Clerk has no read-only instance secret key.** The key also permits writes. Open Compliance sends only GET requests to `https://api.clerk.com/v1` and follows no redirects. Use a dedicated key so you can revoke it separately.

## Connect Clerk step by step

1. In Clerk Dashboard, choose the application and environment you want to check. Use the [workspace Owner role or, on Business, Admin](https://clerk.com/docs/guides/dashboard/manage-team-access). The application must use [Organizations](https://clerk.com/docs/guides/organizations/configure) and have at least one user with the built-in `org:admin` role for a passing result.
2. Under **Configure** > **API keys**, add a secret key for Open Compliance. [Copy it when shown](https://clerk.com/changelog/2026-10-19-secret-keys-visible-only-on-creation) and store it securely. There are no read scopes to select.
3. On a trusted server, call [GET /v1/instance](https://clerk.com/docs/reference/backend/instance/get) using the key as a bearer credential. Copy the returned `id` starting with `ins_`. Keep the key out of command history and logs.
4. Open **Connectors** > **Clerk** > **Connect Clerk** as an administrator. Enter the instance ID and secret key, then choose **Save and connect**. Alternatively, configure the server settings below.
5. Open the test's **Settings** and set **Staff organizations**: the IDs (`org_…`) of the Clerk organizations whose administrators are your own staff, such as an internal admin organization. Clerk Dashboard > **Organizations** lists them. If this Clerk instance signs in only your customers, choose **Confirm none**: the test then reads Not applicable, because your customers' organization administrators are not your staff. Until you choose, the test records insufficient evidence.
6. Choose **Run now** and open **Clerk organization administrator MFA**. Check the result and coverage separately from connection health. Connected in the app, the server then reads Clerk every 24 hours: change or turn that off on the connector's page. Connected with server settings, nothing runs on a schedule until an operator turns it on there.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Clerk instance with its own secret key, and no other workspace can see or use them.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Clerk instance with its own secret key, and no other workspace can see or use them.

## Clerk settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CLERK_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_CLERK_INSTANCE_ID` | Expected instance ID, checked before each collection |
| `OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE` | Path to a regular file containing the secret key, at most 64 KiB |

With Docker Compose, include `deploy/compose/clerk.yaml` to mount the file at `/run/secrets/clerk_secret_key`. The server reads it on each run.

The check (`clerk.admin-mfa@2`) pages through the memberships of each staff organization (`GET /v1/organizations/{id}/memberships`) and reads each distinct administrator once, in batches of 100 (`GET /v1/users`). The first version (`clerk.admin-mfa@1`) read every organization of the instance, which counts customers' administrators on an instance that signs in customers. A reported `two_factor_enabled: false` fails the check. A pass requires complete evidence and MFA enabled for every administrator. Missing users, missing MFA status, an empty administrator list or interrupted reads cannot produce a pass. Receipts retain administrator IDs, display names when available and MFA status for offline replay.

This measures enrollment for the [built-in organization administrator role](https://clerk.com/docs/guides/organizations/control-access/role-sets). It excludes custom roles and Clerk Dashboard staff. The [Backend API](https://clerk.com/docs/reference/backend-api/2026-08-20) instance read does not expose instance-wide MFA enforcement, password policy or maximum session lifetime. Review those settings separately in Clerk Dashboard.
