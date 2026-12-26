# Access reviews

## Choose the account source

Start in [**People**](people.md) to check who works on the team. For an access decision, compare that roster with the accounts on the system itself. A former employee can disappear from the roster while their account remains active.

In **Program → Access reviews**, choose **Start review**. Name the review and choose the **Account source**.

- **Members** covers access to Open Compliance: everyone who can sign in to this workspace.
- **Systems** captures access when the review starts. Google Workspace, Okta, Microsoft Entra ID, GitHub, AWS, Google Cloud, Azure, Azure DevOps, GitLab and Slack read accounts at that point. For other supported systems, the picker shows the collection date and expiry of the stored list. The latest collection must be complete and less than seven days old. If it is missing, incomplete or expired, run the connector again. The review never substitutes an older successful list. The approval example shows the original collection date for synthetic lists. These lists are seeded once and do not expire. The same seven-day limit applies to any real connector configured in that workspace. For Google Cloud and Azure, **About this review** names the roles that are not read ([People](people.md#see-every-account-in-one-list)). Employee rosters from BambooHR, Deel and Rippling remain available in People.
- For **Sentry, Notion, Zendesk, Anthropic and Doppler** the review uses the list of the latest run, without open invitations, bots and suspended accounts:

  | System | Role | Second factor |
  | --- | --- | --- |
  | Sentry | Organization role | Unknown for a member who signs in through single sign-on without Sentry's own |
  | Notion | Not reported | Not reported |
  | Zendesk | `admin` or `agent`. Customers are never listed | Zendesk's own, which can be off for someone who signs in through single sign-on |
  | Anthropic | Organization role | Not reported |
  | Doppler | Workplace role | Unknown for a member who signs in with SAML, Google or GitHub without Doppler's own |

  Whatever a system does not report shows as unknown, never as off or as usual access. Notion does not list guests, and the review does not list Doppler service accounts: check those in the system itself. The page of such a review names them as well.

  For Anthropic and Doppler, a run counts as complete here when it read every member, even if another part of that run could not be read.
- **Import** covers a service without a connector. Upload a CSV or paste the account list, and record where the list came from and when it was taken. Leave passwords and tokens out. The first row of a CSV names its columns: `account` or `email` (`username` or `login` also work), and optionally `name` and `role`. Commas, semicolons and tabs separate columns, and other columns are left out. A file that cannot be read starts no review, and the message says what is wrong and in which row. **Download sample file** saves a CSV to fill in.

## Review and remove access

Assign a reviewer and set the due date in UTC. Nobody decides on their own account. Such an account says who decides on it instead: its reviewer, or another program manager when it is the reviewer's own or the reviewer left the workspace. The reviewer checks each account against current responsibilities and chooses **Keep access** or **Revoke access**. For a revocation, arrange removal in the source system and record when it happened. Check a fresh export to confirm removal.

Accounts without a warning and without high access can be selected and decided together, with one decision and one reason. Each account keeps its own record of the decision, the reason and who decided. Accounts under **Look at these first** and **High access** are decided one by one. So are service accounts, members with a custom role, and an account whose role or group the app does not know but whose name reads like high access, such as an AWS group "admins".

When a review covers more than one connected system, each system can have a reviewer of its own. They read and decide only that system's accounts. The review's main reviewer has the rest and never signs the review off. The reviewer of a system can sign it only when no other program manager is left who took no part.

To repeat a review of connected systems or workspace members, choose an interval under **Repeat**. The next review starts on that day of the month (UTC) with the same systems and reviewers, and is due as many days after its start as the first. A pasted or uploaded list cannot repeat, because the next review would show the old accounts. If the accounts of a system cannot be read, no review starts. **Repeating** shows which system failed, program managers are told once, and the server tries again every hour. The same happens when a review cannot start for any other reason. **Repeating** is also where a program manager stops a review from repeating.

An open review is in the reviewer's **My work** with the number of accounts left, and in their work digest as it comes due and after its due date. They are also told when a review is assigned to them and once when it is overdue. When the reviewer can finish no more accounts (only their own is left, or they left the workspace), the review moves to the program managers' work, and once every account is finished, to those who may sign it off. When nobody may, for example because the only program manager is its reviewer, they see that another manager is needed.

Someone other than the reviewer signs the review off: a member with program management who decided none of its accounts, also none that somebody else decided again later. When a small team has nobody like that, another program manager who took part can sign, as long as somebody else decided at least one account. Once every account is finished, the page names who may sign to anyone who reads the whole review. The page says to everyone before the sign-off when a participant signs, and the finished review, its evidence, Activity and the workspace export show that the signer took part. The finished review and its evidence also name each program manager who had taken no part but lost that role or left the workspace while the review was open, with the day. Members who read only one system of the review don't see these names. The workspace export keeps every role change made while a review was open. Role changes from before an installation was updated to a version that keeps them are not on record for a review that was already open then. An account that matches no member could be anybody's own, so when the signer kept one or only changed its access, somebody else decides on it too. It waits under **To decide** for that person again, and in their **My work**, and nothing else starts over. When one person decided every account, somebody else decides at least one again in the same way, or an administrator adds a program manager. A new program manager is also needed when nobody else can decide those accounts, because they review other systems. A removal or change that would leave nobody to sign can only be recorded after somebody else decided on that account. The review's own reviewer never signs, and nobody decides on their own access. For who took part and who may sign, members with the same email address count as one person, for example somebody who left and was added again. After sign-off, choose **Export evidence** to download the accounts and decisions.

A signed-off review can also be evidence for a control. Signing off opens **Add as evidence** with a control already chosen: the one an earlier review was added to, or the only control with "access review" in its title. A program manager can also add it later under **Evidence for** on the review, and to more than one control. The review is stored once, as a restricted CSV document with every account, decision, reviewer and removal, and where the list of accounts came from, dated by the day it was signed off (UTC). This needs [document storage](self-hosting.md).

For changes to workspace roles, see [permissions](permissions.md). To create and deactivate members from your identity provider, see [SCIM provisioning](api.md#scim-20-provisioning).
