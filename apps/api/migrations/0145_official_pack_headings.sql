-- Workspaces that activated any of the eight shipped framework packs moved to their
-- publishers' official headings (KVKK, Essential Eight, NIS2, DORA, EU AI Act, Cyber
-- Resilience Act, UK GDPR, UK Cyber Essentials) before this release still hold the
-- earlier project-written titles, notes and content digest. Update only unchanged
-- shipped copies (matching origin, notes, digest and every stored requirement title);
-- leave workspace-edited copies and custom packs untouched.
WITH pack_updates(
    framework,
    edition,
    old_source_note,
    old_licence_note,
    old_digest,
    new_source_note,
    new_licence_note,
    new_digest
) AS (
    VALUES
        (
            'uk-gdpr',
            '2016-679-uk-2026-09-30',
            'Identifiers are the Article and Annex numbers of the UK GDPR (retained Regulation (EU) 2016/679 as amended to 30 September 2026, https://www.legislation.gov.uk/eur/2016/679/contents) and section 164A of the Data Protection Act 2018 on complaints to controllers (https://www.legislation.gov.uk/ukpga/2018/12/section/164A), grouped into project-defined sections that follow the EU GDPR pack. Titles are written for this project. Consult https://www.legislation.gov.uk for the authentic wording.',
            'Contains public sector information licensed under the Open Government Licence v3.0 (https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/), taken from https://www.legislation.gov.uk. The base text of the retained regulation comes from EUR-Lex and is reused under Commission Decision 2011/833/EU (© European Union, https://eur-lex.europa.eu). This pack contains statutory identifiers and titles written for this project; the titles summarise the law in this project''s own words, keeping only its defined terms, and are not its wording.',
            'a77c74d247e9ee25d8d74466de48ed2a7e3607a00910c628acc9a577dfa2090d',
            'Identifiers and article, Annex and section headings are taken from the UK GDPR as published on legislation.gov.uk (retained Regulation (EU) 2016/679 as amended to 30 September 2026, including amendments under the Data (Use and Access) Act 2025 and the Children’s Wellbeing and Schools Act 2026, https://www.legislation.gov.uk/eur/2016/679/contents/2026-09-30) and section 164A of the Data Protection Act 2018 (https://www.legislation.gov.uk/ukpga/2018/12/section/164A), grouped into project-defined sections that follow the EU GDPR pack. Consult https://www.legislation.gov.uk for the authentic wording.',
            'Contains public sector information licensed under the Open Government Licence v3.0 (https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/), taken from https://www.legislation.gov.uk. The base text of the retained regulation comes from EUR-Lex and is reused under Commission Decision 2011/833/EU (© European Union, https://eur-lex.europa.eu).',
            '62711f84db90388ac2c63d7a62decd2cfd5b30d4ca9b175755ff4c6c2601ceb1'
        ),
        (
            'uk-cyber-essentials',
            'v3.3',
            'Identifiers are assigned by this project, because the two NCSC documents named in the source edition number their control themes and Plus test cases but not their individual requirements: each scoping rule and requirement has a code of its own, grouped under its theme, and each test case keeps the NCSC''s number. The documents are Cyber Essentials: Requirements for IT Infrastructure v3.3 (https://www.ncsc.gov.uk/sites/default/files/2026-11/Cyber-Essentials-Requirements-for-IT-Infrastructure-v3-3.pdf) and the Cyber Essentials Plus Test Specification v3.2 (https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf). The question set that IASME publishes under a different licence is not used. Titles are written for this project. Consult the NCSC documents for the authentic wording.',
            'Contains public sector information licensed under the Open Government Licence v3.0 (https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/), published by the National Cyber Security Centre (UK Crown copyright, https://www.ncsc.gov.uk/cyberessentials/overview). Logos and trade marks are not covered by that licence and are not included. The Cyber Essentials name only identifies the scheme: this pack is not endorsed by the National Cyber Security Centre or IASME. Titles are written for this project and summarise the requirements in this project''s own words.',
            'a03c7b82cbe11943f657fd616f11cbaac53a5cd3bba2a4cf3b5c35cab5b4fda7',
            'Identifiers are assigned by this project, because the two NCSC documents named in the source edition number their control themes and Plus test cases but not their individual requirements: each scoping rule and requirement has a code of its own, grouped under its theme, and each test case keeps the NCSC''s number. Headings and requirement titles are taken from Cyber Essentials: Requirements for IT Infrastructure v3.3 (April 2026, https://www.ncsc.gov.uk/sites/default/files/2026-11/Cyber-Essentials-Requirements-for-IT-Infrastructure-v3-3.pdf) and Cyber Essentials Plus Test Specification v3.2 (April 2025, https://www.ncsc.gov.uk/files/cyber-essentials-plus-test-specification-v3-2.pdf). The question set that IASME publishes under a different licence is not used. Consult the NCSC documents for the authentic wording.',
            'Contains public sector information licensed under the Open Government Licence v3.0 (https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/), published by the National Cyber Security Centre (UK Crown copyright, https://www.ncsc.gov.uk/cyberessentials/overview). Logos and trade marks are not covered by that licence and are not included. The Cyber Essentials name only identifies the scheme: this pack is not endorsed by the National Cyber Security Centre or IASME.',
            'a053a6ef539de5fcc21fe79bed030d799ea4d25c1eb75dc6a57e9d614e6d6a76'
        )
),
expected_titles(
    framework,
    edition,
    identifier,
    old_title,
    new_title
) AS (
    VALUES
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'S1', 'Principles, lawful basis and purpose limitation', 'Principles, lawful basis and purpose limitation'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-5', 'The principles that govern handling personal data', 'Principles relating to processing of personal data'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-6', 'Lawfulness of processing (including recognised legitimate interests)', 'Lawfulness of processing'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ANNEX-1', 'Recognised legitimate interests conditions (Art. 6(1)(ea))', 'Lawfulness of processing: recognised legitimate interests'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-7', 'When consent is valid', 'Conditions for consent'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-8', 'Child''s consent for information society services (age 13)', 'Conditions applicable to child''s consent in relation to information society services'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-8ZA', 'Child''s consent: age verification regulations', 'Child’s consent in relation to information society services: age verification'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-8A', 'Purpose limitation: further processing compatibility', 'Purpose limitation: further processing'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ANNEX-2', 'Further processing deemed to fit the original purpose (Art. 8A)', 'Purpose limitation: processing to be treated as compatible with original purpose'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-9', 'Special category data and when it may be processed', 'Processing of special categories of personal data'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-10', 'Criminal convictions and offences data', 'Processing of personal data relating to criminal convictions and offences'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-11', 'Processing not requiring identification', 'Processing which does not require identification'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-11A', 'More rules on special category data', 'Further provision about processing of special categories of personal data'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'S2', 'Data subject rights, automated decisions and complaints', 'Data subject rights, automated decisions and complaints'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-12', 'Clear information, and how data subjects exercise their rights', 'Transparent information, communication and modalities for the exercise of the rights of the data subject'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-12A', 'Applicable time period and stop-the-clock rules', 'Meaning of “applicable time period”'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-13', 'What to tell people when collecting their data from them', 'Information to be provided where personal data are collected from the data subject'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-14', 'What to tell people when their data comes from someone else', 'Information to be provided where personal data have not been obtained from the data subject'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-15', 'Right of access (including reasonable and proportionate search)', 'Right of access by the data subject'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-16', 'Correcting inaccurate data on request', 'Right to rectification'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-17', 'Right to erasure (including unfounded malicious allegations)', 'Right to erasure (‘right to be forgotten’)'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-18', 'Restricting processing on request', 'Right to restriction of processing'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-19', 'Notification obligation on rectification, erasure or restriction', 'Notification obligation regarding rectification or erasure of personal data or restriction of processing'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-20', 'Receiving and moving one''s own data (portability)', 'Right to data portability'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-21', 'Objecting to processing', 'Right to object'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-22A', 'What counts as a decision taken solely by automated means, and as a significant decision', 'Automated processing and significant decisions'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-22B', 'Restrictions on automated decisions using special category data', 'Restrictions on automated decision-making'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-22C', 'Safeguards for solely automated significant decisions', 'Safeguards for automated decision-making'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-22D', 'More rules on automated decision-making', 'Further provision about automated decision-making'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-23', 'Statutory restrictions on rights and obligations', 'Restrictions'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'DPA-164A', 'Data subject complaints to controllers (DPA 2018 s. 164A)', 'Complaints by data subjects to controllers'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'S3', 'Controller and processor duties', 'Controller and processor duties'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-24', 'The controller''s responsibility', 'Responsibility of the controller'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-25', 'Building data protection into design and default settings, with higher protection for children', 'Data protection by design and by default'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-26', 'Joint controllers', 'Joint controllers'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-27', 'UK representatives of non-UK controllers or processors', 'Representatives of controllers or processors not established in the United Kingdom'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-28', 'Processors and processor contracts', 'Processor'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-29', 'Processing under authority of controller or processor', 'Processing under the authority of the controller or processor'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-30', 'Keeping a record of processing', 'Records of processing activities'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-31', 'Cooperation with the Information Commission', 'Cooperation with the Commission'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-32', 'Securing the processing', 'Security of processing'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-33', 'Personal data breach notification to the Information Commission', 'Notification of a personal data breach to the Commission'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-34', 'Personal data breach communication to data subjects', 'Communication of a personal data breach to the data subject'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-35', 'Assessing the impact on data protection', 'Data protection impact assessment'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-36', 'Prior consultation with the Information Commission', 'Prior consultation'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-37', 'Designation of a data protection officer', 'Designation of the data protection officer'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-38', 'The data protection officer''s position', 'Position of the data protection officer'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-39', 'What a data protection officer must do', 'Tasks of the data protection officer'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-40', 'Codes of conduct and their approval', 'Codes of conduct'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-42', 'Certification mechanisms', 'Certification'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'S4', 'International transfers', 'International transfers'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-44A', 'General principles for international transfers', 'General principles for transfers'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-45A', 'Transfers approved by Secretary of State regulations', 'Transfers approved by regulations'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-45B', 'The data protection test (not materially lower standard)', 'The data protection test'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-45C', 'Monitoring of approved countries and international organisations', 'Transfers approved by regulations: monitoring'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-46', 'Transfers with appropriate safeguards', 'Transfers subject to appropriate safeguards'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-47', 'Binding corporate rules for transfers', 'Transfers subject to appropriate safeguards: Binding corporate rules'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-47A', 'Standard data protection clauses and further safeguards provision', 'Transfers subject to appropriate safeguards: further provision'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-49', 'Exceptions for particular transfer situations', 'Derogations for specific situations'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-49A', 'Restriction on transfers in the public interest', 'Restriction in the public interest'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'S5', 'Research, archiving and statistical safeguards', 'Research, archiving and statistical safeguards'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-84A', 'Research, archiving and statistical (RAS) purposes', 'Research, archives and statistics'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-84B', 'Additional requirements for RAS processing', 'Additional requirements when processing for RAS purposes'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-84C', 'Appropriate safeguards for RAS processing', 'Appropriate safeguards'),
        ('uk-gdpr', '2016-679-uk-2026-09-30', 'ART-84D', 'Further provision on RAS safeguards', 'Appropriate safeguards: further provision'),
        ('uk-cyber-essentials', 'v3.3', 'CE-SCOPE', 'Scope and shared responsibility (Section D)', 'D. Scope'),
        ('uk-cyber-essentials', 'v3.3', 'CE-SCOPE.1', 'Define and agree scope boundary covering whole organisation or justified segregated sub-set including end-user devices', 'Cyber Essentials scope overview'),
        ('uk-cyber-essentials', 'v3.3', 'CE-SCOPE.2', 'Include all cloud services storing or processing organisational data and confirm provider-implemented controls via contractual or referenced security statements', '(iv) Cloud services'),
        ('uk-cyber-essentials', 'v3.3', 'CE-SCOPE.3', 'Devices and accounts in scope beyond company-owned hardware', 'Bring your own device (BYOD), Home and remote working, Accounts used by third parties and managed infrastructure, Devices used by third parties'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1', '1. Firewalls', '1. Firewalls'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.1', 'Every in-scope device is protected by a properly set up firewall or by a network device that acts as one', 'Protect every device in scope with a correctly configured firewall (or network device with firewall functionality)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.2', 'Replace default firewall admin passwords with strong, unique ones, or turn off remote admin access', 'Change default administrative passwords to a strong and unique password – or disable remote administrative access entirely'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.3', 'Firewall admin interface closed to the internet, unless a documented business need exists and MFA or an IP allow list with managed credentials protects it', 'Prevent access to the administrative interface (used to manage firewall configuration) from the internet, unless there is a clear and documented business need'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.4', 'Refuse inbound connections that are not authenticated, by default', 'Block unauthenticated inbound connections by default'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.5', 'Approve and document inbound firewall rules with their business need by an authorised person', 'Ensure inbound firewall rules are approved and documented by an authorised person, and include the business need in the documentation'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.6', 'Take out or switch off firewall rules once their need has passed', 'Remove or disable unnecessary firewall rules, when they are no longer needed'),
        ('uk-cyber-essentials', 'v3.3', 'CE-1.7', 'Devices used on untrusted networks, public Wi-Fi for example, run their own software firewall', 'Use a software firewall on devices which are used on untrusted networks, such as public wifi hotspots'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2', '2. Configuring devices securely', '2. Secure Configuration'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.1', 'Delete or disable user accounts not needed, for example guest accounts and unused admin accounts', 'Remove and disable unnecessary user accounts (such as guest accounts and administrative accounts that won’t be used)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.2', 'Change default or easily guessed passwords on computers and network devices', 'Change any default or guessable account passwords'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.3', 'Remove or disable software that is not needed, such as network services, system utilities and applications', 'Remove or disable unnecessary software (including applications, system utilities and network services)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.4', 'Turn off auto-run so that files cannot run without the user''s approval', 'Disable any auto-run feature which allows file execution without user authorisation (such as when they are downloaded)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.5', 'Users authenticate before they reach organisational data or services', 'Ensure users are authenticated before allowing them access to organisational data or services'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.6', 'Device unlock credentials where someone is physically present', 'Device unlocking credentials'),
        ('uk-cyber-essentials', 'v3.3', 'CE-2.7', 'Protection of unlock credentials against guessing', 'Protect your chosen authentication method (which can be biometric authentication, password or PIN) against brute-force attacks'),
        ('uk-cyber-essentials', 'v3.3', 'CE-3', '3. Keeping software updated', '3. Security Update Management'),
        ('uk-cyber-essentials', 'v3.3', 'CE-3.1', 'Licensed, vendor-supported software that receives fixes', 'Be licensed and supported'),
        ('uk-cyber-essentials', 'v3.3', 'CE-3.2', 'Remove unsupported software from devices or isolate it out of scope in a defined sub-set preventing all internet traffic', 'Be removed from devices when it becomes unsupported, or removed from scope by using a defined sub-set that prevents all traffic to or from the internet'),
        ('uk-cyber-essentials', 'v3.3', 'CE-3.3', 'Enable automatic software updates where possible', 'Have automatic updates enabled where possible'),
        ('uk-cyber-essentials', 'v3.3', 'CE-3.4', 'Install updates no more than 14 days after release if any one applies: vendor says critical or high risk, CVSS v3 is 7 or above, or no severity given', 'Be updated, including vulnerability fixes, within 14 days of release'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4', '4. Controlling user access', '4. User Access Control'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.1', 'A process for creating and approving user accounts, third-party and support accounts included', 'Have in place a process to create and approve user accounts'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.2', 'Users sign in with their own unique credentials before reaching applications or devices', 'Authenticate users with unique credentials before granting access to applications or devices'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.3', 'Remove or disable accounts no longer needed, for leavers or after a set period of inactivity', 'Remove or disable user accounts when they’re no longer required'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.4', 'Multi-factor authentication where available, always for cloud services', 'Implement MFA, where available – authentication to cloud services must always use MFA'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.5', 'Use separate accounts for administrative activities only, without standard user activities such as email or web browsing', 'Use separate accounts to perform administrative activities only'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.6', 'Withdraw special access rights once no longer needed, for example on a change of role', 'Remove or disable special access privileges when no longer required (when a member of staff changes role, for example)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.7', 'Protection of passwords against brute-force guessing', 'Passwords are protected against brute-force password guessing'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.8', 'Password quality through technical controls', 'Use technical controls to manage the quality of passwords'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.9', 'Helping users choose unique work passwords', 'Support users to choose unique passwords for their work accounts'),
        ('uk-cyber-essentials', 'v3.3', 'CE-4.10', 'Maintain an established process to change passwords promptly when password or account compromise is known or suspected', 'Make sure there is an established process in place to change passwords promptly if you know or suspect a password or account has been compromised'),
        ('uk-cyber-essentials', 'v3.3', 'CE-5', '5. Protecting against malware', '5. Malware Protection'),
        ('uk-cyber-essentials', 'v3.3', 'CE-5.1', 'Every in-scope device runs active malware protection kept updated by its vendor, through anti-malware software or an allow list of applications', 'Make sure that a malware protection mechanism is active on all devices in scope'),
        ('uk-cyber-essentials', 'v3.3', 'CE-5.2', 'Anti-malware option on Windows and macOS devices', 'Anti-malware software (option for in scope devices running Windows or MacOS including servers, desktop computers, laptops)'),
        ('uk-cyber-essentials', 'v3.3', 'CE-5.3', 'Protection by allowing only approved applications', 'Application allow listing (option for all in scope devices)'),
        ('uk-cyber-essentials', 'v3.3', 'CEP', 'Cyber Essentials Plus Technical Verification (NCSC Test Specification v3.2)', 'Cyber Essentials Plus Test Specification v3.2'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-PRE', 'Pre-test checks and sampling for the Plus assessment', 'Before you begin, General prerequisites for testing, and Sample testing'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-TC1', 'Test Case 1: remote scan for vulnerabilities on every internet-facing IP address, IaaS included', 'Test case 1: Remote vulnerability assessment'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-TC2', 'Test Case 2: authenticated vulnerability scan of the sampled devices', 'Test case 2: Check patching, by authenticated vulnerability scan of devices'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-TC3', 'Test Case 3: checking that malware protection works', 'Test case 3: Check malware protection'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-TC4', 'Test Case 4: checking MFA is set up for user and admin accounts on every cloud service in scope', 'Test case 4: Check multi-factor authentication configuration'),
        ('uk-cyber-essentials', 'v3.3', 'CEP-TC5', 'Test Case 5: checking standard accounts cannot run admin processes without further credentials', 'Test case 5: Check account separation')
),
unchanged_packs AS (
    SELECT
        pack.workspace_id,
        pack.id AS pack_id,
        pack.framework,
        pack.edition,
        updated.new_source_note,
        updated.new_licence_note,
        updated.new_digest
    FROM framework_packs AS pack
    JOIN pack_updates AS updated
      ON pack.origin = 'shipped'
     AND pack.framework = updated.framework
     AND pack.edition = updated.edition
     AND pack.source_note = updated.old_source_note
     AND pack.licence_note = updated.old_licence_note
     AND pack.content_digest = updated.old_digest
    WHERE NOT EXISTS (
        SELECT 1
        FROM framework_pack_requirements AS req
        LEFT JOIN expected_titles AS expected
          ON expected.framework = pack.framework
         AND expected.edition = pack.edition
         AND expected.identifier = req.identifier
        WHERE req.workspace_id = pack.workspace_id
          AND req.pack_id = pack.id
          AND (expected.identifier IS NULL OR req.title IS DISTINCT FROM expected.old_title)
    )
),
updated_requirements AS (
    UPDATE framework_pack_requirements AS req
    SET title = expected.new_title
    FROM unchanged_packs AS target
    JOIN expected_titles AS expected
      ON expected.framework = target.framework
     AND expected.edition = target.edition
    WHERE req.workspace_id = target.workspace_id
      AND req.pack_id = target.pack_id
      AND req.identifier = expected.identifier
      AND req.title = expected.old_title
      AND expected.old_title IS DISTINCT FROM expected.new_title
    RETURNING req.workspace_id, req.pack_id
)
UPDATE framework_packs AS pack
SET source_note = target.new_source_note,
    licence_note = target.new_licence_note,
    content_digest = target.new_digest
FROM unchanged_packs AS target
WHERE pack.workspace_id = target.workspace_id
  AND pack.id = target.pack_id;
