# Sync tasks and use Slack commands

This optional integration uses one private workspace. An operator links existing free-form tasks and corrective actions to existing Linear issues or Asana tasks. Only the owner and completion state travel to the tracker. No policy body, finding details or evidence is sent. The evidence collectors and notification webhooks keep their existing credentials and permissions.

## Configure the server

1. Make a JSON file readable only by the application user, outside the checkout. Keep only the integrations you need. The example uses placeholders.
2. Map each provider user ID to exactly one current member ID. Use immutable provider IDs, including Linear UUIDs and Asana GIDs. Each member may appear once per provider. Never map a bot to a manager to make a change succeed.
3. Pair each local ID with one remote ID per provider. Use `task` for a free-form task and `action` for a nonconformity ID. Give the pair the same owner and status in both systems before enabling it. A recurring task's next occurrence has its own ID and needs its own link.
4. Set `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` to the absolute path on the server and restart the app. For Compose, mount the file read-only in the app service and use the container path. Omit the setting to turn the integration off. The public demo and approval example never run it.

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
- **Asana** — Use a credential limited to reading and updating linked tasks. [Register a webhook](https://developers.asana.com/docs/webhooks-guide) for the project at `/api/task-sync/asana`. Include task changes and added stories. During registration, start with a random temporary secret of at least 32 characters. The endpoint echoes the handshake without changing the configured key. Replace the temporary value with the X-Hook-Secret from registration and restart. Task changes supply the new assignee. Completion and reopening use the signed marked_complete and marked_incomplete story events.
- **Slack** — Create the `/compliance` slash command with the `commands` scope and the request URL `/api/task-sync/slack`. Install the app in the configured team. Use the app signing secret. Replies are visible only to the sender.

## Use the integration

Run `/compliance what is due for me` or `/compliance due`. Slack shows up to six open tasks and corrective actions, plus up to six outstanding policy assignments. Follow the link for the complete queue. Only the owner can use `/compliance complete 41`. Read the policy in Assigned policies before using the supplied `/compliance ack` command. Its digest pins the exact revision. A changed revision requires a fresh command.

For a linked pair, wait for the first sync cycle before making edits. The worker checks local changes every minute after the previous pass. A webhook can apply a change only when its actor maps to a member allowed to make that change in the app. Completing an action sets `action_completed`. Independent effectiveness review still controls closure. A completed free-form task cannot be reopened from the tracker.

In **Activity**, filter by Linear, Asana or Slack to see the source, actor and record. An unmapped actor appears as System with a sync conflict. A conflict pauses writes for that pair. Check the member mapping, permission, workflow state and assignee. Restore agreement in the two systems using authorized accounts. The next pass resumes sync automatically. A skipped or expired delivery can be reconciled manually the same way. Removing a link stops sync and keeps its history. Do not reuse a paired remote ID for a different record.
