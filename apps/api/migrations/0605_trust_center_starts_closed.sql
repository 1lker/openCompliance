-- Whether the Trust Center is open to the public while its settings were never saved. A new
-- workspace starts closed: the page opens when somebody turns it on. Every workspace in use when
-- this runs keeps the state it has, so an update closes no page that customers can read. One
-- without a member is a new installation's own, which an earlier migration made moments ago.
ALTER TABLE workspaces ADD COLUMN trust_center_open_by_default boolean NOT NULL DEFAULT false;
UPDATE workspaces SET trust_center_open_by_default = true
WHERE EXISTS (SELECT 1 FROM workspace_members member WHERE member.workspace_id = workspaces.id);
