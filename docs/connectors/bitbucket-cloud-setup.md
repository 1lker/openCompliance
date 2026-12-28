# Bitbucket Cloud setup

The Bitbucket Cloud connector reads one workspace (`https://api.bitbucket.org/2.0`) over HTTPS and records nine checks: six automated checks (merged PR approvals, workspace member 2SV, workspace administrators, accounts linked to current people, repository visibility, and in-scope repository coverage) plus three manual-evidence checks for admin-only settings (production branch restrictions, merge approval checks, and workspace 2SV enforcement). It is unavailable in public demo or approval example modes.

## Connect Bitbucket Cloud step by step

The **Connect Bitbucket Cloud** form asks for one value: **Scoped API token**. Bitbucket no longer offers app passwords.

1. Use a dedicated Atlassian account that is a **workspace administrator** of your Bitbucket workspace. Without that role the two-step verification and administrator checks read insufficient evidence.
2. Signed in as that account, open [id.atlassian.com](https://id.atlassian.com) > **Account settings** > **Security** > **Create and manage API tokens** > **Create API token with scopes**.
3. Name it, set an expiry and select **Next**. Choose **Bitbucket** as the app and select **Next**. Restrict the token to the intended workspace where available. Select only `read:pullrequest:bitbucket`, `read:repository:bitbucket` and `read:workspace:bitbucket`.
4. Select **Next**, review the scopes and choose **Create token**. Copy the token (shown once).
5. In Open Compliance, open **Connectors** > **Bitbucket Cloud**, choose **Connect Bitbucket Cloud**, paste the token and choose **Save and connect**.
6. On the **Bitbucket Cloud** page, choose **Connect workspace**. Enter the workspace slug (the part after `bitbucket.org/`) and the Atlassian account email of the token's owner.

Connected looks like this: the **Bitbucket Cloud** row on **Connectors** reads **Connected** and the checks show results.

## Deployment settings and authentication (scoped API token only)

Atlassian ended app password creation on 9 September 2025 and app passwords were permanently removed on 28 July 2026. Open Compliance **does not support app passwords** and never takes the token in the JSON `connect` request: it uses the one saved in the form above or the server file below. Because Bitbucket Cloud has no native service-account object for user-based API tokens, create a dedicated Atlassian user account. For server configuration instead of the form, open **Account settings** > **Security** > **Create and manage API tokens** > **Create API token with scopes**, give the token a name and mandatory **expiry date**, choose **Bitbucket** as the app, select only the three scopes below, place the token in an operator-managed regular file on the server, and configure:

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_BITBUCKET_WORKSPACE` | Private workspace ID that owns the Bitbucket Cloud connector |
| `OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding the scoped API token (validated at startup and read when connecting). With Docker Compose, add `deploy/compose/bitbucket.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/bitbucket_token` |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Readable file with at least 32 bytes used to seal the API token at rest in PostgreSQL; wiped on disconnect, with the settings typed in the app |

Connect the workspace via `POST /api/connectors/bitbucket/connect` with the Bitbucket Cloud workspace slug (`bbWorkspace`) and optional Atlassian account email (`accountEmail`) for HTTP Basic authentication. To switch Bitbucket workspaces, disconnect first (on **Connectors** or via `POST /api/connectors/bitbucket/disconnect`), then connect the new workspace.

## Bitbucket Cloud permissions and scopes

Never grant `admin:repository:bitbucket` or any repository or workspace write scope; Open Compliance issues `GET` requests only.

| Scope (legacy name) | Access | Used by |
| --- | --- | --- |
| `read:pullrequest:bitbucket` (`pullrequest`) | Read + PR comments (GET only) | Merged pull requests, participants, and activity logs (`bitbucket-merged-pr-approved`, using `pagelen=50` on pull request and activity endpoints). Atlassian's `read:pullrequest:bitbucket` scope also permits commenting on pull requests; Open Compliance issues `GET` requests only |
| `read:repository:bitbucket` (`repository`) | Read-only | Workspace repositories, visibility (`is_private`), whether the production branch exists (`/refs/branches`), and effective repository permissions (`/permissions/repositories`, legacy OAuth `account`) (`bitbucket-repository-visibility-approved`, `bitbucket-in-scope-repositories-covered`, `bitbucket-members-2fa`) |
| `read:workspace:bitbucket` (`account`) | Read-only | Workspace verification, workspace members (batched `q=user.email IN (...)` with `fields=+values.user.email`), and workspace permissions (`/permissions`) (`bitbucket-workspace-admins-approved`, `bitbucket-accounts-linked-to-current-people`, `bitbucket-members-2fa`) |

## Workspace administrator role, manual evidence, and limits

- **Workspace administrator role for 2SV and permissions checks:** Bitbucket Cloud returns HTTP 403 on `GET /2.0/workspaces/{workspace}/permissions/repositories` (and gates `fields=+values.user.email` and `/permissions`) unless the connector's dedicated Atlassian account is a **workspace administrator**. Without that role, `bitbucket-members-2fa` and `bitbucket-workspace-admins-approved` record `insufficient_evidence` explaining that workspace administrator access is required; PR approval, repository visibility, and coverage checks continue normally without degrading connector health.
- **Manual evidence for three admin-only settings:** Branch restrictions require `admin:repository:bitbucket` (excluded), and workspace 2SV enforcement has no public Bitbucket Cloud API endpoint (enforced merge checks and required 2SV also require Bitbucket Premium). Upload a PNG or JPEG settings screenshot (or PDF, plain text, or CSV export) to Open Compliance Evidence documents and record it for `bitbucket-production-branch-restricted`, `bitbucket-approvals-required-to-merge`, or `bitbucket-workspace-2fa-required` via `POST /api/connectors/bitbucket/manual-evidence` (digests must be `sha256:<64 lowercase hex>`, and linked Evidence documents pin their exact version and verify/derive `content_digest`).
- **Emergency PR markers and retrospective approvals:** Bitbucket Cloud pull requests do not support labels (`BCLOUD-11976`). Configure `emergency_title_marker` on `bitbucket-merged-pr-approved` so emergency PRs are identified by title (recorded verbatim in the run receipt). Retrospective approvals require a well-formed Bitbucket user UUID (`{...}`) read for the connected workspace that is not the PR author, can be replaced by a later valid approval, and fail `bitbucket-merged-pr-approved` (`failed`) if still missing when `retrospective_approval_window_days` passes. The evidence names the approver and the member who recorded the approval; Open Compliance does not ask the approver to confirm.
- **Rate limits:** Authenticated requests share a one-hour rolling window per user (`X-RateLimit-Limit`, `X-RateLimit-Resource`, `X-RateLimit-NearLimit`, `Retry-After`). On HTTP 429 or mid-run HTTP 401, Open Compliance stops the read immediately and records `insufficient_evidence` with rate-limit coverage details (never passing partial listings).
- **Operator parameters:** All organisation-specific parameters (`emergency_title_marker`, `retrospective_approval_window_days`, `manual_evidence_period_days`, `approved_workspace_admins`, `approved_service_accounts`, `approved_public_repositories`) start unset with no defaults. `approved_workspace_admins` and `approved_service_accounts` match strictly on immutable identifiers (`uuid`, `account_id`, or verified work email), never mutable display names; email entries configured in either list are resolved via batched `q=user.email IN (...)` lookups even when no HR roster is present.
