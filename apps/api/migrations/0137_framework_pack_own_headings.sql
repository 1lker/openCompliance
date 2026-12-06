-- Workspaces that activated ISO/IEC 27001 or SOC 2 Security before the 48 publisher headings
-- were rewritten hold their own stored copy of those packs. Rewrite each of those 48 titles
-- wherever the stored text still matches the old shipped title (leaving any workspace-edited
-- title and all custom packs alone), and advance the stored content digest to the new shipped
-- digest wherever the pack's digest matched the old shipped digest and every rewritten entry
-- matches the new shipped title.
WITH rewrites(framework, edition, identifier, old_title, new_title) AS (
    VALUES
        -- ISO/IEC 27001 (41 titles)
        ('iso-iec-27001', '2022', '5', 'Leadership', 'Management commitment and roles'),
        ('iso-iec-27001', '2022', '6', 'Planning', 'Risks, opportunities and objectives'),
        ('iso-iec-27001', '2022', '7', 'Support', 'Resources, skills and documentation'),
        ('iso-iec-27001', '2022', '8', 'Operation', 'Carrying out plans and risk treatment'),
        ('iso-iec-27001', '2022', '9', 'Performance evaluation', 'Monitoring, audit and management review'),
        ('iso-iec-27001', '2022', '10', 'Improvement', 'Fixing problems and improving over time'),
        ('iso-iec-27001', '2022', 'A.5', 'Organizational controls', 'Governance and process controls'),
        ('iso-iec-27001', '2022', 'A.6', 'People controls', 'Controls for staff and contractors'),
        ('iso-iec-27001', '2022', 'A.7', 'Physical controls', 'Premises and equipment controls'),
        ('iso-iec-27001', '2022', 'A.8', 'Technological controls', 'Systems, networks and software controls'),
        ('iso-iec-27001', '2022', 'A.5.5', 'Contact with authorities', 'Links with regulators and emergency services'),
        ('iso-iec-27001', '2022', 'A.5.7', 'Threat intelligence', 'Tracking emerging threats'),
        ('iso-iec-27001', '2022', 'A.5.11', 'Return of assets', 'Handing back assets on leaving'),
        ('iso-iec-27001', '2022', 'A.5.14', 'Information transfer', 'Rules for sending and sharing information'),
        ('iso-iec-27001', '2022', 'A.5.16', 'Identity management', 'Managing user identities through their life'),
        ('iso-iec-27001', '2022', 'A.5.18', 'Access rights', 'Granting, reviewing and removing access'),
        ('iso-iec-27001', '2022', 'A.5.37', 'Documented operating procedures', 'Written instructions for running systems'),
        ('iso-iec-27001', '2022', 'A.6.4', 'Disciplinary process', 'Action when staff break security rules'),
        ('iso-iec-27001', '2022', 'A.6.7', 'Remote working', 'Security when working away from the office'),
        ('iso-iec-27001', '2022', 'A.7.2', 'Physical entry', 'Controlling entry to premises'),
        ('iso-iec-27001', '2022', 'A.7.6', 'Working in secure areas', 'Rules for people inside secure areas'),
        ('iso-iec-27001', '2022', 'A.7.10', 'Storage media', 'Looking after drives, discs and tapes'),
        ('iso-iec-27001', '2022', 'A.7.11', 'Supporting utilities', 'Power, cooling and other site services'),
        ('iso-iec-27001', '2022', 'A.7.12', 'Cabling security', 'Protecting power and network cables'),
        ('iso-iec-27001', '2022', 'A.7.13', 'Equipment maintenance', 'Servicing and repairing equipment'),
        ('iso-iec-27001', '2022', 'A.7.14', 'Secure disposal or reuse of equipment', 'Wiping data from retired or reassigned equipment'),
        ('iso-iec-27001', '2022', 'A.8.5', 'Secure authentication', 'Verifying users at sign-in'),
        ('iso-iec-27001', '2022', 'A.8.6', 'Capacity management', 'Keeping resources in line with demand'),
        ('iso-iec-27001', '2022', 'A.8.9', 'Configuration management', 'Setting, recording and reviewing configurations'),
        ('iso-iec-27001', '2022', 'A.8.10', 'Information deletion', 'Deleting data once it is no longer needed'),
        ('iso-iec-27001', '2022', 'A.8.11', 'Data masking', 'Hiding sensitive values in data'),
        ('iso-iec-27001', '2022', 'A.8.12', 'Data leakage prevention', 'Stopping sensitive data leaving unchecked'),
        ('iso-iec-27001', '2022', 'A.8.15', 'Logging', 'Recording and protecting event logs'),
        ('iso-iec-27001', '2022', 'A.8.17', 'Clock synchronisation', 'Keeping system clocks in step'),
        ('iso-iec-27001', '2022', 'A.8.20', 'Network security', 'Protecting networks and the devices on them'),
        ('iso-iec-27001', '2022', 'A.8.23', 'Web filtering', 'Blocking risky websites'),
        ('iso-iec-27001', '2022', 'A.8.25', 'Secure development lifecycle', 'Building security into software development'),
        ('iso-iec-27001', '2022', 'A.8.26', 'Application security requirements', 'Defining security needs for applications'),
        ('iso-iec-27001', '2022', 'A.8.28', 'Secure coding', 'Writing software with security in mind'),
        ('iso-iec-27001', '2022', 'A.8.30', 'Outsourced development', 'Supervising development done by others'),
        ('iso-iec-27001', '2022', 'A.8.32', 'Change management', 'Controlling changes to systems and processes'),
        -- SOC 2 Security (7 titles)
        ('aicpa-soc2-security', '2017', 'CC1', 'Control environment', 'Governance, ethics and accountability'),
        ('aicpa-soc2-security', '2017', 'CC3', 'Risk assessment', 'Spotting and weighing risks to objectives'),
        ('aicpa-soc2-security', '2017', 'CC4', 'Monitoring activities', 'Checking controls keep working and reporting gaps'),
        ('aicpa-soc2-security', '2017', 'CC5', 'Control activities', 'Putting controls and policies in place'),
        ('aicpa-soc2-security', '2017', 'CC7', 'System operations', 'Monitoring systems and handling incidents'),
        ('aicpa-soc2-security', '2017', 'CC8', 'Change management', 'Changes to infrastructure, software and procedures'),
        ('aicpa-soc2-security', '2017', 'CC9', 'Risk mitigation', 'Limiting disruption and third-party risk')
), digests(framework, edition, old_digest, new_digest) AS (
    VALUES
        (
            'iso-iec-27001',
            '2022',
            '679b9b2cb6a58a03fa9cf6f10f67f8a18d598bcfe6c46849b1b2c827a2d21fc9',
            '6c1d0e45bcba97aa2481583dfbbba87871dfcd7a32010091d6b9ed957745026f'
        ),
        (
            'aicpa-soc2-security',
            '2017',
            'bb6dcae493a0b76e7e3c79037ac38bafd32455458607b944632f334b7447f68c',
            'a7a45d8803dfc71391b515f3f663070c8058c50af34b5af86885fd8e59621ff9'
        )
), rewritten AS (
    UPDATE framework_pack_requirements r
    SET title = rw.new_title
    FROM framework_packs p
    JOIN rewrites rw
      ON rw.framework = p.framework
     AND rw.edition = p.edition
    WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
      AND p.origin = 'shipped'
      AND r.identifier = rw.identifier
      AND r.title = rw.old_title
    RETURNING r.workspace_id, r.pack_id
)
UPDATE framework_packs p
SET content_digest = d.new_digest
FROM digests d
WHERE p.origin = 'shipped'
  AND p.framework = d.framework
  AND p.edition = d.edition
  AND p.content_digest = d.old_digest
  AND (
      SELECT count(*)
      FROM rewrites rw
      WHERE rw.framework = p.framework
        AND rw.edition = p.edition
  ) = (
      SELECT count(*)
      FROM framework_pack_requirements r
      JOIN rewrites rw
        ON rw.framework = p.framework
       AND rw.edition = p.edition
       AND rw.identifier = r.identifier
      WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
        AND r.title IN (rw.old_title, rw.new_title)
  );
