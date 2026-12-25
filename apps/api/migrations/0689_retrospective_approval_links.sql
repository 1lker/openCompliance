-- Where the approver of an emergency change gave the approval, such as a comment or a ticket. The
-- member who records the approval may add it.
ALTER TABLE github_retrospective_approvals
    ADD COLUMN approval_url text CHECK (length(approval_url) BETWEEN 1 AND 2048);
ALTER TABLE gitlab_retrospective_approvals
    ADD COLUMN approval_url text CHECK (length(approval_url) BETWEEN 1 AND 2048);
