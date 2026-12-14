# Change approval example

The example runs the same versioned approval check used by the GitHub connector. It uses a dedicated Compose project and database volume, local sign-in, and bundled synthetic snapshots. It starts without a GitHub App or identity provider.

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f deploy/compose/approval-example.yaml up --build -d
```

The example stores its documents in the private evidence directory on its own volume (`approval-example-evidence`). Started outside Compose with `APPROVAL_EXAMPLE=true` and without `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY`, it creates `open-compliance/evidence` under the working directory, readable only by the app user, and uses it on every later start, so start it from the same directory every time. `archive-evidence`, `restore-evidence`, `verify-recovery` and `check-deployment` find the same directory when `APPROVAL_EXAMPLE=true` is set for them and they run from that directory. If the directory cannot be used, the error names its full path.

Open [the example on port 3002](http://127.0.0.1:3002/). The sign-in page lists the synthetic example roster, one member per role. Choose a role to enter the workspace as that member. The account area shows the member's name; the roster names are synthetic:

- **Operator**, Priya Shah (`example-operator`) opens on Overview. Choose Evidence in the navigation to inspect the three synthetic records. Pull request #101 passes because the independent approval covers the final commit. #102 fails because the approval covers an older commit. #103 has insufficient evidence because the dismissal history is missing. The evidence view and its downloads label these records as synthetic. The workspace runs a small synthetic program: SOC 2 is active with the starter controls adopted, the change approval control holds the three records and three program scope entries, and Program scope, Risk register, Policies and Applicability each have entries. Evidence > Documents holds a synthetic access review register, pinned to the access review control. My work starts with an overdue access review and an evidence request due on the example's first day, which is overdue from the next day.
- **Reviewer**, Daniel Okafor (`example-reviewer`) opens on Audit engagements with an engagement that pins the three records, dispositions on #101 and #103, and a follow-up on #102 that the operator has answered.
- **Tester**, Lena Fischer (`example-tester`) opens on External findings with an assigned synthetic finding and its original report.
- **Participant**, Marco Alvarez (`example-participant`) opens on Assigned policies with a published policy awaiting acknowledgement.

Use **Switch role** in the account area at the bottom of the sidebar to change role. Each switch ends the current session, starts a session for the chosen roster member and is recorded in Activity. The switch can enter only these four members. It exists only when `APPROVAL_EXAMPLE=true`, which refuses to start with OIDC or other provider settings, and `check-deployment` reports such a deployment as not ready for production.

The four roster members belong to the example: Members shows them without actions, and the API refuses to change their role, reissue their code or deactivate them (409 `example_roster_member`). Members you add yourself can be changed and removed as usual. Each start restores the roster's names and roles and leaves the members you added or removed as they are. The example content is created once, through the same routes the workspace uses, with dates counted from the day the example first started; later starts add nothing. An example you already used keeps your work: a framework you activated, controls you adopted or revised, a report you recorded or a follow-up you resolved stay as they are, and the rest of the program is added around them.

The example does not check which address it listens on inside the container, and anyone who can reach its port can enter as the operator. The compose file publishes the port on 127.0.0.1 only; keep it that way and never publish the example port on another interface.

To sign in with an access code instead, issue one inside the container:

```sh
docker compose -p open-compliance-approval-example \
  -f compose.yaml -f deploy/compose/approval-example.yaml exec -T app \
  open-compliance-api issue-access approval-example owner operator
```

Run `scripts/test-approval-example.sh` to verify the example, including all four roles, in Chromium and WebKit with a fresh Docker database.
