# People and access reviews

## Choose the account source

Start in **People** to check who works on the team. For an access decision, compare that roster with the accounts on the system itself. A former employee can disappear from the roster while their account remains active.

In **Program → Access reviews**, choose **Start review**. Name the review and choose the **Account source**.

- **Members** covers access to Open Compliance: everyone who can sign in to this workspace.
- **Systems** captures access when the review starts. Google Workspace, Okta, Microsoft Entra ID, GitHub, AWS, Azure DevOps, GitLab and Slack read accounts at that point. For other supported systems, the picker shows the collection date and expiry of the stored list. The latest collection must be complete and less than seven days old. If it is missing, incomplete or expired, run the connector again. The review never substitutes an older successful list. The approval example shows the original collection date for synthetic lists. These lists are seeded once and do not expire. The same seven-day limit applies to any real connector configured in that workspace. Employee rosters from BambooHR, Deel and Rippling remain available in People.
- **Import** covers a service without a connector. Upload a CSV or paste the account list, and record where the list came from and when it was taken. Leave passwords and tokens out.

## Review and remove access

Assign a reviewer and set the due date in UTC. Nobody decides on their own account. The reviewer checks each account against current responsibilities and chooses **Keep access** or **Revoke access**. For a revocation, arrange removal in the source system and record when it happened. Check a fresh export to confirm removal.

An open review is in the reviewer's **My work** with the number of accounts left, and in their work digest as it comes due and after its due date. They are also told when a review is assigned to them and once when it is overdue. When the reviewer can finish no more accounts (only their own is left, or they left the workspace), the review moves to the program managers' work, and once every account is finished, to those who may sign it off.

Someone other than the reviewer signs the review off. After sign-off, choose **Export evidence** to download the accounts and decisions.

For changes to workspace roles, see [permissions](permissions.md). To create and deactivate members from your identity provider, see [SCIM provisioning](api.md#scim-20-provisioning).
