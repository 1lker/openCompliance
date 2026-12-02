INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
VALUES
    (
        'demo', 'demo-change-104', 'Change approval', 'Require a peer review before merging a change to the default branch.',
        'harbor/example-api', '2026-11-26T14:32:00Z', 'passed',
        'At least one review from someone other than the author must approve the change before merge.'
    ),
    (
        'demo', 'demo-change-63', 'Change approval', 'Require a peer review before merging a change to the default branch.',
        'harbor/example-web', '2026-11-25T10:17:00Z', 'failed',
        'At least one review from someone other than the author must approve the change before merge.'
    ),
    (
        'demo', 'demo-change-28', 'Change approval', 'Require a peer review before merging a change to the default branch.',
        'harbor/example-infra', '2026-11-24T09:18:00Z', 'insufficient_evidence',
        'At least one review from someone other than the author must approve the change before merge.'
    )
ON CONFLICT (workspace_id, id) DO NOTHING;

INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
VALUES
    (
        'demo', 'demo-change-104-review', 'demo-change-104', 'Peer review',
        'A reviewer other than the author approved the change.',
        '2026-11-26T14:08:00Z', 'Review on pull request #104'
    ),
    (
        'demo', 'demo-change-104-merge', 'demo-change-104', 'Merge recorded',
        'The change was merged into the default branch after approval.',
        '2026-11-26T14:28:00Z', 'Merge event on pull request #104'
    ),
    (
        'demo', 'demo-change-63-review', 'demo-change-63', 'Review record',
        'The only approval was submitted by the change author.',
        '2026-11-25T10:04:00Z', 'Review on pull request #63'
    ),
    (
        'demo', 'demo-change-63-merge', 'demo-change-63', 'Merge recorded',
        'The change was merged into the default branch without peer approval.',
        '2026-11-25T10:15:00Z', 'Merge event on pull request #63'
    ),
    (
        'demo', 'demo-change-28-merge', 'demo-change-28', 'Merge recorded',
        'The change was merged into the default branch. The source snapshot contains no review history.',
        '2026-11-24T09:13:00Z', 'Merge event on pull request #28'
    )
ON CONFLICT (workspace_id, id) DO NOTHING;
