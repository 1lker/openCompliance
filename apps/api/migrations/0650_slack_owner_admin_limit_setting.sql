-- The limit on Slack owners and admins becomes a setting of its test, beside every other test's
-- settings, instead of a field of the Slack connection's schedule. A limit already set carries
-- over, under the member who connected Slack.
INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
SELECT workspace_id, 'slack.owner-admin-count', 'max_owners_and_admins',
       jsonb_build_object('kind', 'count', 'count', max_owners_and_admins), connected_by_member_id
FROM slack_connections
WHERE max_owners_and_admins IS NOT NULL
ON CONFLICT (workspace_id, rule_id, parameter) DO NOTHING;

ALTER TABLE slack_connections DROP COLUMN max_owners_and_admins;
ALTER TABLE slack_install_states DROP COLUMN max_owners_and_admins;
