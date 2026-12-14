-- The public demo's checks: change approval on three real pull requests of the Open Compliance
-- repository (1lker/opencompliance), as the GitHub connector recorded them. The demo holds no
-- personal data beyond the maintainers' public GitHub logins.
INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
VALUES
    (
        'demo', 'demo-change-720', 'Change approval #720',
        'Pull request #720 head commit f62443e was approved before merge by independent reviewer 1lker.',
        '1lker/opencompliance', '2026-12-14T13:25:00Z', 'passed',
        'The latest effective decision by an independent reviewer must approve the final pull request head before merge.'
    ),
    (
        'demo', 'demo-change-712', 'Change approval #712',
        'Pull request #712 was merged without an approval from an independent reviewer.',
        '1lker/opencompliance', '2026-12-14T13:24:00Z', 'failed',
        'The latest effective decision by an independent reviewer must approve the final pull request head before merge.'
    ),
    (
        'demo', 'demo-change-532', 'Change approval #532',
        'Review dismissal history for pull request #532 could not be read completely, so approval validity before merge cannot be verified.',
        '1lker/opencompliance', '2026-12-11T20:25:00Z', 'insufficient_evidence',
        'The latest effective decision by an independent reviewer must approve the final pull request head before merge.'
    )
ON CONFLICT (workspace_id, id) DO NOTHING;

INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
VALUES
    (
        'demo', 'demo-change-720-review', 'demo-change-720', 'Pull request review',
        'Code owner 1lker approved the change by canerkosem. Reviewed commit f62443e64f9ff71c9b8b073855d895982c400e2b.',
        '2026-12-14T13:08:57Z', 'GitHub REST pull request reviews'
    ),
    (
        'demo', 'demo-change-720-merge', 'demo-change-720', 'Pull request merged',
        'Pull request #720 was merged into main. Final head commit f62443e64f9ff71c9b8b073855d895982c400e2b.',
        '2026-12-14T13:20:19Z', 'GitHub REST pull request'
    ),
    (
        'demo', 'demo-change-712-merge', 'demo-change-712', 'Pull request merged',
        'The Dependabot bump of base64 (pull request #712) was merged into main with no review. Final head commit 26af4e2107ede43d74bc8f9f18dbcfcd2e5b4097.',
        '2026-12-14T13:20:39Z', 'GitHub REST pull request'
    ),
    (
        'demo', 'demo-change-532-review', 'demo-change-532', 'Pull request review',
        'Code owner 1lker approved the change by canerkosem after an earlier review was dismissed. Reviewed commit cbc482857f8d4727f43f92447d4e6e4765c280bb.',
        '2026-12-11T19:58:43Z', 'GitHub REST pull request reviews'
    ),
    (
        'demo', 'demo-change-532-merge', 'demo-change-532', 'Pull request merged',
        'Pull request #532 was merged into main. The dismissal history was not collected, so the dismissed review cannot be checked.',
        '2026-12-11T20:19:01Z', 'GitHub REST pull request'
    )
ON CONFLICT (workspace_id, id) DO NOTHING;
