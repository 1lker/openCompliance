# Change approval example

The example runs the same versioned approval check used by the GitHub connector. It uses a dedicated Compose project and database volume, local sign-in, and bundled snapshots of real pull requests in this repository. It starts without a GitHub App or identity provider.

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f deploy/compose/approval-example.yaml up --build -d
```

The example stores its documents in the private evidence directory on its own volume (`approval-example-evidence`). Started outside Compose with `APPROVAL_EXAMPLE=true` and without `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY`, it creates `open-compliance/evidence` under the working directory, readable only by the app user, and uses it on every later start, so start it from the same directory every time. `archive-evidence`, `restore-evidence`, `verify-recovery` and `check-deployment` find the same directory when `APPROVAL_EXAMPLE=true` is set for them and they run from that directory. If the directory cannot be used, the error names its full path.

Open [the example on port 3002](http://127.0.0.1:3002/). The sign-in page lists the example roster, one member per role. Choose a role to enter the workspace as that member. The account area shows the member's name:

- **Operator**, ilker (`example-operator`) opens on Home. The example workspace is called Open Compliance: it is this project's own compliance program. Choose Evidence in the navigation to inspect three real pull requests of `1lker/opencompliance`, bundled as snapshots of what the GitHub connector collects. #720 (by canerkosem) passes because code owner 1lker approved its final commit. #712 (a Dependabot bump) fails because it was merged without a review. #532 has insufficient evidence: its snapshot leaves out the review dismissal history, so the dismissed earlier review cannot be checked. The evidence view and its downloads label these records as bundled example snapshots. The program around them: SOC 2 (Security, Availability and Confidentiality), ISO/IEC 27001 and GDPR are active with their starter controls adopted, and the Trust Center, which carries the project's name and two example documents, says that each is in progress; Program scope holds the repository, the API and web app, the public demo and the project; the Risk register holds five treated risks (unreviewed merges, leftover access, supply chain, two maintainers, real data in the demo); Vendors holds GitHub, Oracle Cloud, Vercel and Linear; Policies holds the code review policy (from CONTRIBUTING.md), the vulnerability disclosure policy (from SECURITY.md), and two policies started from the shipped starter templates: the incident response policy, filled in for the project and in force, and the access control policy, a draft that still has two placeholders, so submitting it lists them. Evidence > Documents holds the repository access review, pinned to the access review control. Audits > Security questionnaires holds an Excel file from an invented customer, Fernhollow Insurance, with some answers approved, one drafted, two suggested and the rest open; it can be downloaded with the approved answers filled in. The connector pages show synthetic results: on Google Workspace two tests fail, because one organizational unit is outside the 2-Step Verification policy. My work starts with an overdue access review and an evidence request due on the example's first day, which is overdue from the next day.
- **Reviewer**, External auditor (`example-reviewer`) opens on Audit engagements with an engagement that pins the three records, with dispositions and a follow-up that the operator has answered.
- **Tester**, Penetration tester (`example-tester`) opens on External findings with an assigned example finding and its original report.
- **Participant**, Caner (`example-participant`) opens on Assigned policies with the code review policy awaiting acknowledgement.

The audits, reviews, findings and data subject requests are example records built on the project's real setup; they did not happen. The names ilker and Caner and the GitHub logins 1lker and canerkosem are the project's maintainers; the requesters in the data subject requests are made up.

Use **Switch role** in the account area at the bottom of the sidebar to change role. Each switch ends the current session, starts a session for the chosen roster member and is recorded in Activity. The switch can enter only these four members. It exists only when `APPROVAL_EXAMPLE=true`, which refuses to start with OIDC or other provider settings, and `check-deployment` reports such a deployment as not ready for production.

The four roster members belong to the example: Members shows them without actions, and the API refuses to change their role, reissue their code or deactivate them (409 `example_roster_member`). Members you add yourself can be changed and removed as usual. Each start restores the roster's names and roles and leaves the members you added or removed as they are. The example content is created once, through the same routes the workspace uses, with dates counted from the day the example first started; later starts add nothing, except the parts a newer version brings that the example does not have yet. An example you already used keeps your work: a framework you activated, controls you adopted or revised, a report you recorded or a follow-up you resolved stay as they are, and the rest of the program is added around them. If something you changed makes an addition impossible, the server logs the error, starts without what is still missing and tries again at the next start.

The example does not check which address it listens on inside the container, and anyone who can reach its port can enter as the operator. The compose file publishes the port on 127.0.0.1 only; keep it that way and never publish the example port on another interface.

To sign in with an access code instead, issue one inside the container:

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f deploy/compose/approval-example.yaml exec -T app \
  open-compliance-api issue-access approval-example owner operator
```

Run `scripts/test-approval-example.sh` to verify the example, including all four roles, in Chromium and WebKit with a fresh Docker database.

## Public example

`PUBLIC_EXAMPLE=true`, with `APPROVAL_EXAMPLE=true`, serves the same example to the public, as the
cloud installs' demo option does through `compose.public-example.yaml`. It may answer on an HTTPS
`APP_ORIGIN`, and it is read-only: once its content is seeded, every request that would change
something answers `403` with `example_read_only`, except a role switch and sign-out. When its
connector results are over three days old, a start records a new run of each test, so its passed
tests keep counting. The sign-in page and the account area say the workspace is read-only, and a
refused change shows a notice. It refuses to start with `DEMO_DATA`, `PUBLIC_DEMO` or a Trust Center
site.
