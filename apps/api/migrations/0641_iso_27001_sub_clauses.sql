-- ISO/IEC 27001:2022 clauses 4 to 10 are divided into their sub-clauses, the level an auditor works
-- at. Workspaces that activated the framework before hold a copy with the seven clauses only. This
-- divides every unchanged shipped copy and keeps what the team linked to a clause:
--   * a mapping the starter library made moves to the sub-clauses the library names for the control;
--   * a mapping the team made, of a starter control too, stays on the clause, for the team to choose
--     its sub-clauses;
--   * days before this migration keep the seven clauses and their mappings, so an audit whose
--     period has ended reads as it did.

-- NULL on a requirement recorded with its pack. A requirement a later release divided out of
-- another carries the time, and does not exist for the days before.
ALTER TABLE framework_pack_requirements ADD COLUMN IF NOT EXISTS added_at timestamptz;

-- An ended mapping without a member was moved by a release, not removed by a person.
ALTER TABLE framework_requirement_mappings
    DROP CONSTRAINT framework_requirement_mappings_unmap_pair_check,
    ADD CONSTRAINT framework_requirement_mappings_unmap_pair_check
        CHECK (unmapped_at IS NOT NULL OR unmapped_by_member_id IS NULL);

-- Make room for the sub-clauses. Positions are unique at every moment, so step out of the way first.
UPDATE framework_pack_requirements AS req
SET position = req.position + 1000
FROM framework_packs AS pack
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d';

UPDATE framework_pack_requirements AS req
SET position = CASE req.position - 1000
        WHEN 0 THEN 0
        WHEN 1 THEN 5
        WHEN 2 THEN 9
        WHEN 3 THEN 16
        WHEN 4 THEN 22
        WHEN 5 THEN 26
        WHEN 6 THEN 30
        ELSE req.position - 1000 + 26
    END
FROM framework_packs AS pack
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d';

UPDATE framework_pack_requirements AS req
SET title = 'Context of the organization'
FROM framework_packs AS pack
WHERE (req.workspace_id, req.pack_id) = (pack.workspace_id, pack.id)
  AND req.identifier = '4'
  AND pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d';

INSERT INTO framework_pack_requirements
    (workspace_id, pack_id, position, identifier, title, parent_identifier, description, added_at)
SELECT pack.workspace_id, pack.id, added.position, added.identifier, added.title, added.parent,
       added.description, now()
FROM framework_packs AS pack
CROSS JOIN (
    VALUES
        (1, '4.1', 'Understanding the organization and its context', '4',
         'List the issues inside and outside the organisation that can affect what the ISMS is meant to achieve, such as laws, market, technology and culture. Decide whether climate change is one of them, and keep the list current.'),
        (2, '4.2', 'Understanding the needs and expectations of interested parties', '4',
         'Name the parties with a stake in your security, such as customers, regulators, staff and suppliers, note what each expects, and decide which of those expectations the ISMS will meet.'),
        (3, '4.3', 'Determining the scope of the information security management system', '4',
         'Set the boundaries of the ISMS in writing: which parts of the business, locations, systems and services are in, and where they meet what others do for you.'),
        (4, '4.4', 'Information security management system', '4',
         'Set up the ISMS with the processes it needs and how they work together, then keep it running and improving instead of treating it as a one-off project.'),
        (6, '5.1', 'Leadership and commitment', '5',
         'Top management shows that it stands behind the ISMS: security goals fit the business strategy, security is part of everyday processes, and people get the resources and support they need.'),
        (7, '5.2', 'Policy', '5',
         'Top management sets a written security policy that suits the organisation, gives direction for objectives and commits to meeting requirements and improving. Staff know it, and outside parties can get it where that makes sense.'),
        (8, '5.3', 'Organizational roles, responsibilities and authorities', '5',
         'Give named people the responsibility and authority to keep the ISMS in line with the standard and to report to top management on how it performs.'),
        (10, '6.1', 'Actions to address risks and opportunities', '6',
         'Everything about planning for risk: how the ISMS deals with risks and opportunities in general, how information security risks are assessed, and how they are treated.'),
        (11, '6.1.1', 'General', '6.1',
         'Use the issues and expectations you found under clause 4 to decide which risks and opportunities the ISMS has to deal with, plan the actions, build them into daily work and check later whether they helped.'),
        (12, '6.1.2', 'Information security risk assessment', '6.1',
         'Define a written method with criteria for accepting risk, so that repeated assessments give comparable results. Use it to find risks to confidentiality, integrity and availability, name an owner for each, rate them and put them in order.'),
        (13, '6.1.3', 'Information security risk treatment', '6.1',
         'Choose how to treat each risk and which controls that takes, compare them with Annex A so none is overlooked, write the Statement of Applicability and a treatment plan, and have the risk owners approve the plan and what risk remains.'),
        (14, '6.2', 'Information security objectives and planning to achieve them', '6',
         'Set security objectives that fit the policy and can be measured where possible. For each, write down what will be done, by whom, by when, with what resources and how the result is judged, and follow it up.'),
        (15, '6.3', 'Planning of changes', '6',
         'When the ISMS itself needs to change, plan the change before carrying it out.'),
        (17, '7.1', 'Resources', '7',
         'Work out which people, budget and tools the ISMS needs to be set up, run and improved, and provide them.'),
        (18, '7.2', 'Competence', '7',
         'Decide what people whose work affects security must be able to do, make sure they can through education, training or experience, close gaps, and keep records that prove it.'),
        (19, '7.3', 'Awareness', '7',
         'People working for you know the security policy, how their own work contributes to security and what happens when the rules are not followed.'),
        (20, '7.4', 'Communication', '7',
         'Decide what is communicated about the ISMS inside and outside the organisation, when, with whom and how.'),
        (21, '7.5', 'Documented information', '7',
         'Keep the documents and records that the standard and your ISMS need. Identify, review and approve them, make them available where needed, protect them, track versions and decide how long they are kept.'),
        (23, '8.1', 'Operational planning and control', '8',
         'Set criteria for the processes that carry out your plans and run them that way, with records that show it. Control planned changes, deal with the effects of unplanned ones, and keep relevant outside processes, products and services under control.'),
        (24, '8.2', 'Information security risk assessment', '8',
         'Repeat the risk assessment at planned intervals and when a significant change is proposed or happens, using the method you defined, and keep the results.'),
        (25, '8.3', 'Information security risk treatment', '8',
         'Put the risk treatment plan into practice and keep records of the results.'),
        (27, '9.1', 'Monitoring, measurement, analysis and evaluation', '9',
         'Decide what to monitor and measure, how, when and by whom, and who judges the results. Keep the evidence and use it to assess how well security and the ISMS work.'),
        (28, '9.2', 'Internal audit', '9',
         'Audit the ISMS at planned intervals against your own rules and the standard. Run a programme with frequency, methods and scope, use auditors who are objective and impartial, report to the managers concerned and keep the records.'),
        (29, '9.3', 'Management review', '9',
         'Top management reviews the ISMS at planned intervals. It looks at earlier actions, changes in context and expectations, performance, audit results, risks and ideas for improvement, and records its decisions.'),
        (31, '10.1', 'Continual improvement', '10',
         'Keep making the ISMS more suitable, adequate and effective over time.'),
        (32, '10.2', 'Nonconformity and corrective action', '10',
         'When something does not meet the requirements, contain it and deal with the effects, find the cause and check for similar cases, fix what is needed, confirm that the fix worked and keep records.')
) AS added(position, identifier, title, parent, description)
WHERE pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d';

WITH moves(entry, clause, target) AS (
    VALUES
        ('program-scope-and-context', '4', '4.1'),
        ('program-scope-and-context', '4', '4.2'),
        ('program-scope-and-context', '4', '4.3'),
        ('leadership-oversight', '5', '5.1'),
        ('leadership-oversight', '9', '9.3'),
        ('risk-assessment', '6', '6.1.2'),
        ('risk-assessment', '6', '6.1.3'),
        ('risk-assessment', '8', '8.2'),
        ('risk-assessment', '8', '8.3'),
        ('corrective-action', '10', '10.2'),
        ('internal-audit', '9', '9.2'),
        ('security-policy', '5', '5.2'),
        ('roles-and-responsibilities', '5', '5.3'),
        ('awareness-training', '7', '7.3'),
        ('customer-communication', '7', '7.4'),
        ('risk-management-policy', '6', '6.1.2'),
        ('risk-management-policy', '6', '6.1.3'),
        ('risk-management-policy', '8', '8.2'),
        ('risk-management-policy', '8', '8.3'),
        ('documented-information-control', '7', '7.5')
),
moved AS (
    SELECT DISTINCT mapping.workspace_id, mapping.id, mapping.control_id, mapping.control_revision,
           mapping.mapped_by_member_id, mapping.request_id, target.id AS target_id,
           target.identifier AS target
    FROM framework_packs AS pack
    JOIN framework_pack_requirements AS clause
      ON (clause.workspace_id, clause.pack_id) = (pack.workspace_id, pack.id)
    JOIN framework_requirement_mappings AS mapping
      ON (mapping.workspace_id, mapping.requirement_id) = (clause.workspace_id, clause.id)
     AND mapping.unmapped_at IS NULL
     -- The starter library ends the request ID of each mapping it makes with the clause. The editor,
     -- Prowler suggestions and an import from another tool end theirs with a number too, but those are
     -- a person's choice.
     AND mapping.request_id LIKE '%:' || clause.identifier
     AND mapping.request_id NOT LIKE 'editor:%'
     AND mapping.request_id NOT LIKE 'prowler-suggestion:%'
     AND mapping.request_id NOT LIKE '%:reqmap:%'
    JOIN control_adoption_entries AS entry
      ON (entry.workspace_id, entry.control_id) = (mapping.workspace_id, mapping.control_id)
    JOIN moves ON (moves.entry, moves.clause) = (entry.library_entry_id, clause.identifier)
    JOIN framework_pack_requirements AS target
      ON (target.workspace_id, target.pack_id, target.identifier)
       = (pack.workspace_id, pack.id, moves.target)
    WHERE pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d'
),
mapped AS (
    INSERT INTO framework_requirement_mappings
        (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, mapped_at,
         request_id)
    SELECT workspace_id, target_id, control_id, control_revision, mapped_by_member_id, now(),
           request_id || ':' || target
    FROM moved
),
-- A clause the team declined for a starter control stays declined as its sub-clauses.
declined AS (
    UPDATE starter_control_updates AS decision
    SET declined_requirements = decision.declined_requirements || (
            SELECT jsonb_agg(jsonb_build_object(
                       'framework', 'iso-iec-27001', 'edition', '2022', 'identifier', moves.target)
                       ORDER BY moves.target)
            FROM moves
            WHERE moves.entry = decision.library_entry->>'id'
              AND decision.declined_requirements @> jsonb_build_array(jsonb_build_object(
                      'framework', 'iso-iec-27001', 'edition', '2022', 'identifier', moves.clause)))
    WHERE EXISTS (
        SELECT 1 FROM moves
        WHERE moves.entry = decision.library_entry->>'id'
          AND decision.declined_requirements @> jsonb_build_array(jsonb_build_object(
                  'framework', 'iso-iec-27001', 'edition', '2022', 'identifier', moves.clause)))
)
UPDATE framework_requirement_mappings AS mapping
SET unmapped_at = now()
FROM (SELECT DISTINCT workspace_id, id FROM moved) AS done
WHERE (mapping.workspace_id, mapping.id) = (done.workspace_id, done.id);

UPDATE framework_packs AS pack
SET source_note =
        'Identifiers and headings follow ISO/IEC 27001:2022 (sub-clauses of the management system clauses 4 to 10, with the climate action change of Amendment 1:2024 noted at 4.1, and Annex A). Clauses 4 to 10 and the group 6.1 are headings; their sub-clauses are the requirements. Each description is a short plain-language summary written for this project to help people find their way; it is not the text of the standard and does not replace it. Consult the official source for the requirement wording.',
    content_digest = 'efc309407348e1ab9db66e7d5ca8b0a2e7470503bf7eda314d0350b95ada1884'
WHERE pack.origin = 'shipped' AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
  AND pack.content_digest = 'aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d';
