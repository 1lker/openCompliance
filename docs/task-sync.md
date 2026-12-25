# Sync tasks and use Slack commands

This optional integration uses one private workspace. An administrator links existing free-form tasks and corrective actions to existing Linear issues or Asana tasks. Only the owner and completion state travel to the tracker. No policy body, finding details or evidence is sent. The evidence collectors and notification webhooks keep their existing credentials and permissions.

## Set it up in the app

An administrator opens **Connectors**, then **Task sync**. Linear, Asana and Slack commands each have a tab. Nothing needs a server file or a restart.

1. Choose **Connect** on the provider's tab. Enter the credential that may update the linked records and the signing secret (Linear also needs its two workflow state IDs, Slack its team ID). The server encrypts both secrets with its encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, see [connector setup](connector-setup.md)) and never shows them again. To change one later, choose **Edit connection** and enter the new value; an empty field keeps the saved one.
2. Under **People**, map each provider user ID to exactly one member. Use immutable provider IDs, including Linear UUIDs and Asana GIDs. Each member may appear once per provider. Never map a bot to a manager to make a change succeed. Sync starts once the first person is mapped. Only the Administrator role can map every member. An administrator by custom role can map members who have no more permissions than they have, and the server checks this again at every delivery, for whoever saved the set-up and whoever entered its signing secret. When a mapped member gains more permissions than one of them, or one of them loses theirs or leaves, that person's commands and changes are refused as a sync conflict, and the page says so. An administrator with at least that person's permissions then edits the connection and enters the signing secret again. What a holder of the Administrator role set up keeps working after they leave.
3. Under **Linked records**, pair an open task or corrective action with one remote record. Give the pair the same owner and status in both systems before you link it. A recurring task's next occurrence is a new task and needs its own link.

The page shows the address to register with the provider and, for each pair, whether it is waiting for its first sync, in sync or in conflict. The public demo and approval example never run the integration.

## Configure the server with a file instead

A server may still name one JSON file. While `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` is set, the file is the only source: the Task sync page shows its people and links read-only, and what was saved in the app is not used. Remove the setting and restart to manage task sync in the app.

1. Make a JSON file readable only by the application user, outside the checkout. Keep only the integrations you need. The example uses placeholders.
2. Map users and pair records by the same rules as in the app. Use `task` for a free-form task and `action` for a nonconformity ID.
3. Set `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` to the absolute path on the server and restart the app. For Compose, mount the file read-only in the app service and use the container path.

```json
{
  "workspace": "acme",
  "linear": {
    "token": "<Linear Authorization header>",
    "secret": "<Linear webhook signing secret>",
    "open": "<open workflow state UUID>",
    "done": "<completed workflow state UUID>",
    "users": { "<Linear user UUID>": "alex" },
    "links": [{ "kind": "action", "id": 12, "remote": "<issue UUID>" }]
  },
  "asana": {
    "token": "<Asana access token>",
    "secret": "<Asana webhook secret>",
    "users": { "<Asana user GID>": "alex" },
    "links": [{ "kind": "task", "id": 41, "remote": "<task GID>" }]
  },
  "slack": {
    "team": "<Slack team ID>",
    "secret": "<Slack signing secret>",
    "users": { "<Slack user ID>": "alex" }
  }
}
```

## Register deliveries

Use HTTPS and preserve the raw request body and signature headers through your reverse proxy. Keep server clocks synchronized. Incoming requests are checked against a five-minute window. Use dedicated secrets for each integration.

- **Linear** — Give the credential access to read and update the linked issues. Register an [Issue webhook](https://linear.app/developers/webhooks) for the team at `/api/task-sync/linear`. Configure the two workflow state UUIDs for that team. Other states or a missing assignee require reconciliation.
- **Asana** — Use a credential limited to reading and updating linked tasks. [Register a webhook](https://developers.asana.com/docs/webhooks-guide) for the project at `/api/task-sync/asana`. Include task changes and added stories. During registration, start with a random temporary secret of at least 32 characters. The endpoint echoes the handshake without changing the configured key. Replace the temporary value with the X-Hook-Secret from registration (in the app, **Edit connection**; with a file, restart afterwards). Task changes supply the new assignee. Completion and reopening use the signed marked_complete and marked_incomplete story events.
- **Slack** — Create the `/compliance` slash command with the `commands` scope and the request URL `/api/task-sync/slack`. Install the app in the configured team. Use the app signing secret. Replies are visible only to the sender.

## Use the integration

Run `/compliance what is due for me` or `/compliance due`. Slack shows up to six open tasks and corrective actions, plus up to six outstanding policy assignments. Follow the link for the complete queue. Only the owner can use `/compliance complete 41`. Read the policy in Assigned policies before using the supplied `/compliance ack` command. Its digest pins the exact revision. A changed revision requires a fresh command.

For a linked pair, wait for the first sync cycle before making edits. The worker checks local changes every minute after the previous pass. A webhook can apply a change only when its actor maps to a member allowed to make that change in the app. Completing an action sets `action_completed`. Independent effectiveness review still controls closure. A completed free-form task cannot be reopened from the tracker.

In **Activity**, filter by Linear, Asana or Slack to see the source, actor and record. An unmapped actor appears as System with a sync conflict. A conflict pauses writes for that pair. Check the member mapping, permission, workflow state and assignee. Restore agreement in the two systems using authorized accounts. The next pass resumes sync automatically. A skipped or expired delivery can be reconciled manually the same way. Removing a link stops sync and keeps its history in Activity. A link removed in the app forgets what the pair last agreed on, so linking the record again starts from a fresh comparison. With a file, do not reuse a paired remote ID for a different record.

## Open a ticket from a failed test

A member who manages the program can open one Linear issue or Jira issue from a failed test. This goes one way and is separate from the sync above: it has its own key, needs no webhook, and never changes a read-only connector.

An administrator connects it under **Connectors**, **Task sync**, **Tickets**: enter the account, then choose the one team or project every ticket goes to. The server needs its encryption secret, seals the key with it and never shows the key again. Give the key only what it needs:

- **Linear** — Create a personal API key with **Read** and **Create issues** only, and limit it to the one team.
- **Jira Cloud** — Create an [API token with scopes](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/) `read:jira-work` and `write:jira-work` only, for an account that can reach just the one project. Jira Data Center is not supported.

On a failed test or custom test, **Open ticket** shows the title and description first. The text names the test, how many resources fail, those that are not people (buckets, repositories, servers) and how to fix it. Names of people, accounts and devices, lists of IP addresses, and anything else that may identify a person, are left out: the text says so and links to the test, where someone with access can see them. A checkbox, off by default, adds them. Edit the text as needed. Only the text shown is sent, after the member confirms, and only to the team or project shown above it: if an administrator changed the connection meanwhile, nothing is sent and the form has to be opened again. Activity records who sent a ticket and from which test, without its text.

The test then shows the ticket's link and status. If the status could not be read for an hour, the line says when it was last read. The server reads the status about every 15 minutes, and once more before another ticket is opened. While the ticket is open, no second one can be opened from the same test. Closing the ticket never passes the test: only a new collection that shows the fix does.

Sometimes nobody here can know whether the last ticket is still open. **Open ticket** then asks you to confirm that you want another one:

- **Not visible to the saved key** — The tracker does not show the ticket. It may be deleted, moved or hidden from the key's account. The server keeps reading it, so it shows as open again if it comes back.
- **May exist in the tracker** — The tracker never answered when the ticket was created, or the server stopped while sending it. The server looks a Linear ticket up again and adds the link when it finds it. Jira offers no way to do that, so check the project yourself.
- **Status no longer read** — Tickets now go to another team, project or account.

Disconnecting deletes the key. Tickets already opened stay in the tracker and keep their link here, and their status is no longer read. Choosing another team, project or account does the same for the earlier tickets.

Keys end. An Atlassian API token lasts at most one year. When the tracker refuses the saved key, or the key can no longer create issues in the chosen place, the **Tickets** tab says so, and the status of the tickets stays as it was last read. Edit the connection and enter a new key.

Example, demo and `multi` servers do not open tickets.
