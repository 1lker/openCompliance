-- Workspaces that activated the ISO/IEC 27001, SOC 2 or GDPR shipped packs before the notes
-- dropped the project-written titles claim still hold the earlier copy of those notes and their
-- digest. Update only unchanged shipped copies; leave edited copies and custom packs alone.
UPDATE framework_packs AS pack
SET source_note = updated.new_source_note,
    licence_note = updated.new_licence_note,
    content_digest = updated.new_digest
FROM (
    VALUES
        (
            'aicpa-soc2-security',
            '2017',
            'Identifiers follow the Common Criteria CC1.1 to CC9.2 of the AICPA 2017 Trust Services Criteria. Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.',
            'The Trust Services Criteria are copyrighted by the AICPA. This pack contains identifiers and project-written titles only.',
            'bb6dcae493a0b76e7e3c79037ac38bafd32455458607b944632f334b7447f68c',
            'Identifiers follow the Common Criteria CC1.1 to CC9.2 of the AICPA 2017 Trust Services Criteria. Consult the official source for the requirement wording.',
            'The Trust Services Criteria are copyrighted by the AICPA.',
            '72f1001b82241c57c5d7ef15a6fafa615a9eac5ddf8e17b134d3b478afcd1b67'
        ),
        (
            'iso-iec-27001',
            '2022',
            'Identifiers follow ISO/IEC 27001:2022 (management system clauses 4 to 10 and Annex A). Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.',
            'The standard is copyrighted by ISO and IEC. This pack contains identifiers and project-written titles only.',
            '679b9b2cb6a58a03fa9cf6f10f67f8a18d598bcfe6c46849b1b2c827a2d21fc9',
            'Identifiers follow ISO/IEC 27001:2022 (management system clauses 4 to 10 and Annex A). Consult the official source for the requirement wording.',
            'The standard is copyrighted by ISO and IEC.',
            'b252fd82e167bd1d69f334d86b4eeb29f4faaee20349471f7085b4ed78870bab'
        ),
        (
            'eu-gdpr',
            '2016-679',
            'Identifiers are article numbers of Regulation (EU) 2016/679, grouped into project-defined sections. Titles are short paraphrases written for this project and are not the official text. Consult the official source for the requirement wording.',
            'The regulation text is published by the European Union. This pack contains article numbers and project-written titles only.',
            'e04530b4ae08f408080b22e6bd95c36ab3326f704b4ccd288ac058cb533dd819',
            'Identifiers are article numbers of Regulation (EU) 2016/679, grouped into project-defined sections. Consult the official source for the requirement wording.',
            'The regulation text is published by the European Union.',
            'd9fb9053f3600298250df5c88dd15f9c61591c807555397f55bd7aacfd5c027f'
        )
) AS updated(
    framework,
    edition,
    old_source_note,
    old_licence_note,
    old_digest,
    new_source_note,
    new_licence_note,
    new_digest
)
WHERE pack.origin = 'shipped'
  AND pack.framework = updated.framework
  AND pack.edition = updated.edition
  AND pack.source_note = updated.old_source_note
  AND pack.licence_note = updated.old_licence_note
  AND pack.content_digest = updated.old_digest;
