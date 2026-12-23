-- Erasing a former member now also clears their entry in People. Finish that for members whose
-- details were erased before: the entry keeps its place in policy rounds and trainings under the
-- member ID. It cannot be undone, so it leaves alone anyone who is a member or works here again, who
-- left again after the erasure, whose entry a people source still lists as working here, and whom an
-- open legal hold covers.
UPDATE policy_directory_people person
SET display_name = left(person.member_id, 160), email = NULL, department = NULL,
    updated_at = statement_timestamp()
FROM workspace_member_profiles profile
WHERE (profile.workspace_id, profile.member_id) = (person.workspace_id, person.member_id)
  AND profile.tombstoned_at IS NOT NULL
  AND profile.deactivated_at IS NOT NULL
  AND NOT person.active
  AND person.left_at <= profile.tombstoned_at
  AND NOT EXISTS (
      SELECT 1 FROM workspace_members member
      WHERE (member.workspace_id, member.member_id) = (person.workspace_id, person.member_id)
  )
  AND NOT EXISTS (
      SELECT 1 FROM evidence_legal_holds hold
      WHERE hold.workspace_id = person.workspace_id
        AND hold.evidence_class = 'people_records'
        AND hold.released_at IS NULL
        AND (hold.record_id IS NULL OR hold.record_id = 'member:' || person.member_id)
  )
  AND NOT EXISTS (
      SELECT 1 FROM people_source_accounts account
      WHERE account.workspace_id = person.workspace_id
        AND account.state = 'active'
        AND (person.external_ref = account.provider || ':' || account.account_id
             OR lower(btrim(person.email)) = lower(btrim(account.email)))
  )
  AND NOT EXISTS (
      SELECT 1
      FROM hr_rosters source
      CROSS JOIN LATERAL jsonb_array_elements(
          CASE WHEN jsonb_typeof(source.roster -> 'people') = 'array'
               THEN source.roster -> 'people' ELSE '[]'::jsonb END
      ) AS listed(person)
      WHERE source.workspace_id = person.workspace_id
        AND listed.person ->> 'status' = 'active'
        AND (person.external_ref = source.provider || ':' || (listed.person ->> 'id')
             OR lower(btrim(person.email)) = lower(btrim(listed.person ->> 'workEmail')))
  );
