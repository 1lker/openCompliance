-- Removing a member now ends the API tokens and assistant connections they made. End those of the
-- members removed before, too. A service account outlives the person who made it.
UPDATE api_tokens token
SET revoked_at = statement_timestamp(), revoked_by_member_id = token.created_by_member_id
WHERE token.revoked_at IS NULL AND token.service_account_id IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM workspace_members member
      WHERE (member.workspace_id, member.member_id)
          = (token.workspace_id, token.created_by_member_id));
