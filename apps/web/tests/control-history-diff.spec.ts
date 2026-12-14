import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ControlRevision } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { person } from "./support/people";

type Link = components["schemas"]["EvidenceLink"];

const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah", true);
const daniel = person("daniel-okafor", "Daniel Okafor", true);

const rev1: ControlRevision = {
  id: "12",
  title: "Approve production deployments",
  objective: "Capture an independent review before every production deployment.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  owner: priya,
  ownerActive: true,
  applicability: "excluded",
  applicabilityRationale: "Managed by the hosting partner during migration.",
  nextReviewOn: "2027-02-01",
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  evidenceGraceDays: 10,
  evidenceAssigneeMemberId: daniel.id,
  evidenceAssignee: daniel,
  automatedRule: null,
  createdByMemberId: priya.id,
  createdAt: "2026-11-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
  changes: [],
};

const rev2: ControlRevision = {
  ...rev1,
  ownerMemberId: daniel.id,
  owner: daniel,
  applicability: "applicable",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-12-03T10:00:00Z",
  changes: [
    { field: "owner", before: priya, after: daniel },
    { field: "applicability", before: "excluded", after: "applicable" },
  ],
};

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    return `{${entries.map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function receiptDigest(workspaceId: string, evidence: Check, captureDigest: string | null = null): string {
  const tuple = `[${JSON.stringify(workspaceId)},${canonicalJson(evidence)},${JSON.stringify(captureDigest)}]`;
  return `sha256:${createHash("sha256").update(`oc-check-revision-v1\0${tuple}`).digest("hex")}`;
}

async function mockControlRecord(
  page: Page,
  revisions: ControlRevision[],
  nextBefore: string | null = null,
  catalogEntries: components["schemas"]["TestCatalogEntry"][] = [],
) {
  const latest = revisions[0]!;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/test-catalog", (route) =>
    route.fulfill({ json: { access: operator, entries: catalogEntries, unknown: [] } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [latest], nextBefore: null, hasMore: false, owners: [priya, daniel] } }),
  );
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }),
  );
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/*/evidence-periods*", (route) =>
    route.fulfill({ json: { access: operator, revision: latest.revision, periods: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, configuredAccountId: "111122223333", evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        schedule: { intervalMonths: null, dueOn: latest.nextReviewOn, state: null, revision: latest.revision, intervalMonthsMax: 60 },
        reviews: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [] } }),
  );
  await page.route("**/api/controls/*/scope*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions, nextBefore } }),
  );
}

test("a revision changing owner and applicability lists exactly those two fields with old and new values, with full revision behind Show full revision", async ({ page }) => {
  await mockControlRecord(page, [rev2, rev1]);

  await page.goto("/controls/12?tab=history");
  const history = page.getByRole("region", { name: "Revision history", exact: true });
  await expect(history).toBeVisible();

  const entries = history.getByRole("list", { name: "Control revisions", exact: true }).getByRole("listitem");
  await expect(entries).toHaveCount(2);

  const second = entries.nth(0);
  await expect(second).toContainText("Revision 2");
  await expect(second).toContainText(priya.displayName);
  await expect(second).not.toContainText(priya.id);
  await expect(second.locator(`time[datetime="${rev2.revisedAt}"]`)).toHaveText("3 Dec 2026, 10:00 UTC");

  const diff = second.getByLabel("Changed fields");
  await expect(diff.locator("dt")).toHaveText(["Owner", "Applicability"]);
  await expect(diff).toContainText(priya.displayName);
  await expect(diff).toContainText(daniel.displayName);
  await expect(diff).toContainText("Excluded");
  await expect(diff).toContainText("Applicable");

  // Full revision stays collapsed behind "Show full revision".
  await expect(second.getByLabel("Full revision")).toBeHidden();
  await second.getByRole("button", { name: "Show full revision", exact: true }).click();
  const full = second.getByLabel("Full revision");
  await expect(full).toBeVisible();
  await expect(full).toContainText(rev2.objective);
  await expect(full).toContainText(rev2.scope);
  await expect(full.locator(`time[datetime="${rev2.nextReviewOn}"]`)).toHaveText("1 Feb 2027");
  await expect(full).toContainText("Recurring evidence");
  await expect(full).toContainText("Every quarter");
});

test("a revision a member handover wrote says so and shows the reason beside the owner change", async ({ page }) => {
  const handedOver: ControlRevision = {
    ...rev2,
    changes: [{ field: "owner", before: priya, after: daniel }],
    handover: { reason: "Priya Shah is leaving the company; Daniel Okafor takes over her controls." },
  };
  await mockControlRecord(page, [handedOver, rev1]);

  await page.goto("/controls/12?tab=history");
  const entries = page
    .getByRole("region", { name: "Revision history", exact: true })
    .getByRole("list", { name: "Control revisions", exact: true })
    .getByRole("listitem");
  await expect(entries).toHaveCount(2);

  await expect(entries.nth(0)).toContainText("Handed over");
  await expect(entries.nth(0).getByLabel("Changed fields").locator("dt")).toHaveText(["Owner"]);
  await expect(entries.nth(0)).toContainText("Priya Shah is leaving the company; Daniel Okafor takes over her controls.");
  await expect(entries.nth(1)).not.toContainText("Handed over");
});

test("lists newer evidence schedule and automated rule diffs without server changes and preserves diffs at page boundaries", async ({ page }) => {
  const rev3NoServerChanges: ControlRevision = {
    ...rev2,
    changes: undefined,
    revision: 3,
    nextReviewOn: "2027-06-01",
    evidenceCadence: "continuous_automated",
    evidenceInterval: null,
    evidenceGraceDays: null,
    evidenceAssigneeMemberId: null,
    evidenceAssignee: null,
    automatedRule: "github.change-approval@1",
    revisedAt: "2026-12-04T11:30:00Z",
  };
  await mockControlRecord(page, [rev3NoServerChanges, rev2], "2");

  await page.goto("/controls/12?tab=history");
  const history = page.getByRole("region", { name: "Revision history", exact: true });
  const entries = history.getByRole("list", { name: "Control revisions", exact: true }).getByRole("listitem");

  // Revision 3 omits server `changes` and diffs client-side against rev 2.
  const third = entries.nth(0);
  const thirdDiff = third.getByLabel("Changed fields");
  await expect(thirdDiff.locator("dt")).toHaveText([
    "Next review",
    "Evidence type",
    "Collection interval",
    "Grace window",
    "Evidence assignee",
    "Automated test",
  ]);
  await expect(thirdDiff.locator('time[datetime="2027-02-01"]')).toHaveText("1 Feb 2027");
  await expect(thirdDiff.locator('time[datetime="2027-06-01"]')).toHaveText("1 Jun 2027");
  await expect(thirdDiff).toContainText("Recurring evidence");
  await expect(thirdDiff).toContainText("Automated test");
  await expect(thirdDiff).toContainText("Every quarter");
  await expect(thirdDiff).toContainText("10 days");
  await expect(thirdDiff).toContainText(daniel.displayName);
  await expect(thirdDiff).toContainText("github.change-approval@1");

  // Revision 2 is at the page boundary (rev 1 is not loaded yet) and still shows server-computed changes.
  const second = entries.nth(1);
  await expect(second.getByLabel("Changed fields").locator("dt")).toHaveText(["Owner", "Applicability"]);
});

test("shows the catalog display title for known automated rules in history diffs and falls back to the raw key only when unknown", async ({ page }) => {
  const catalogEntries: components["schemas"]["TestCatalogEntry"][] = [
    {
      ruleId: "github.change-approval",
      title: "Change approval",
      provider: "github",
      version: "github.change-approval@1",
      permissions: [],
      resourceScope: "Merged pull requests.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Connect GitHub and run the test.",
      versions: [{ version: "github.change-approval@1", checks: "Checks.", passesWhen: "Passes.", failsWhen: "Fails.", insufficientWhen: "Insufficient." }],
      connectorHealth: "configured",
      state: "never_run",
      scopes: [],
    },
    {
      ruleId: "google-workspace.selected-super-admin-2sv",
      title: "Super admin 2-Step Verification",
      provider: "google_workspace",
      version: "google-workspace.selected-super-admin-2sv@1",
      permissions: [],
      resourceScope: "Super admins.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Connect Google Workspace and run the test.",
      versions: [{ version: "google-workspace.selected-super-admin-2sv@1", checks: "Checks.", passesWhen: "Passes.", failsWhen: "Fails.", insufficientWhen: "Insufficient." }],
      connectorHealth: "configured",
      state: "never_run",
      scopes: [],
    },
  ];
  const revWithKnownRule: ControlRevision = {
    ...rev2,
    revision: 3,
    evidenceCadence: "continuous_automated",
    automatedRule: "google-workspace.selected-super-admin-2sv@1",
    revisedAt: "2026-12-04T11:30:00Z",
    changes: [
      {
        field: "automated_rule",
        before: "github.change-approval@1",
        after: "google-workspace.selected-super-admin-2sv@1",
      },
    ],
  };
  const revWithUnknownRule: ControlRevision = {
    ...revWithKnownRule,
    revision: 4,
    automatedRule: "legacy.retired-check@1",
    revisedAt: "2026-12-05T11:30:00Z",
    changes: [
      {
        field: "automated_rule",
        before: "google-workspace.selected-super-admin-2sv@1",
        after: "legacy.retired-check@1",
      },
    ],
  };

  await mockControlRecord(page, [revWithUnknownRule, revWithKnownRule, rev2], null, catalogEntries);

  await page.goto("/controls/12?tab=history");
  const history = page.getByRole("region", { name: "Revision history", exact: true });
  const entries = history.getByRole("list", { name: "Control revisions", exact: true }).getByRole("listitem");
  await expect(entries).toHaveCount(3);

  // Known tests show catalog display titles rather than raw rule keys.
  const knownDiff = entries.nth(1).getByLabel("Changed fields");
  await expect(knownDiff.locator("dt")).toHaveText(["Automated test"]);
  await expect(knownDiff).toContainText("Change approval");
  await expect(knownDiff).toContainText("Super admin 2-Step Verification");
  await expect(knownDiff).not.toContainText("github.change-approval@1");
  await expect(knownDiff).not.toContainText("google-workspace.selected-super-admin-2sv@1");

  await entries.nth(1).getByRole("button", { name: "Show full revision", exact: true }).click();
  const knownFull = entries.nth(1).getByLabel("Full revision");
  await expect(knownFull).toContainText("Super admin 2-Step Verification");
  await expect(knownFull).not.toContainText("google-workspace.selected-super-admin-2sv@1");

  // Unknown test keys fall back to the raw key while known keys still resolve.
  const mixedDiff = entries.nth(0).getByLabel("Changed fields");
  await expect(mixedDiff.locator("dt")).toHaveText(["Automated test"]);
  await expect(mixedDiff).toContainText("Super admin 2-Step Verification");
  await expect(mixedDiff).not.toContainText("google-workspace.selected-super-admin-2sv@1");
  await expect(mixedDiff).toContainText("legacy.retired-check@1");

  await entries.nth(0).getByRole("button", { name: "Show full revision", exact: true }).click();
  const unknownFull = entries.nth(0).getByLabel("Full revision");
  await expect(unknownFull).toContainText("legacy.retired-check@1");
});

test("opens Request evidence, Record manual evidence, Attach Prowler report in FormDrawers and receipt peek with shortened copyable Identifiers", async ({ page }) => {
  await page.addInitScript(() => {
    const copied: string[] = [];
    (window as unknown as { __copied: string[] }).__copied = copied;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          copied.push(text);
        },
      },
    });
  });

  const longCheckId = "check-production-deployment-approval-2026";
  const captureDigest = `sha256:${"d".repeat(64)}`;
  const pinnedCheck: Check = {
    id: longCheckId,
    title: "Deployment review",
    description: "Compare review and deployment times across production branches.",
    repository: "example/dispatch-production-service",
    checkedAt: "2026-12-01T01:16:55.123456Z",
    status: "failed",
    rule: "An independent approval must precede every production deployment.",
    observations: [],
  };
  const pinnedDigest = receiptDigest(operator.workspaceId, pinnedCheck, captureDigest);
  const pinnedLink: Link = {
    id: "3",
    controlRevision: 2,
    checkId: pinnedCheck.id,
    checkTitle: pinnedCheck.title,
    result: pinnedCheck.status,
    checkedAt: pinnedCheck.checkedAt,
    evidenceRevisionDigest: pinnedDigest,
    linkedAt: "2026-12-01T01:18:00Z",
    linkedByMemberId: priya.id,
    linkedBy: priya,
  };

  await mockControlRecord(page, [rev2, rev1]);
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [pinnedLink], nextBefore: null } }),
  );
  await page.route(`**/api/checks/${encodeURIComponent(longCheckId)}/review/revisions/${encodeURIComponent(pinnedDigest)}`, (route) =>
    route.fulfill({ json: { evidenceRevisionDigest: pinnedDigest, evidence: pinnedCheck, captureDigest } }),
  );

  await page.goto("/controls/12");

  // No inline forms are mounted on the control page.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByLabel("Evidence requested")).toHaveCount(0);
  await expect(page.getByLabel("Document reference")).toHaveCount(0);

  // Request evidence opens a FormDrawer.
  const requestsRegion = page.getByRole("region", { name: "Evidence requests", exact: true });
  await requestsRegion.getByRole("button", { name: "Request evidence", exact: true }).click();
  const requestDrawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(requestDrawer).toBeVisible();
  await expect(requestDrawer.getByRole("button", { name: "Send request", exact: true })).toBeVisible();
  await requestDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(requestDrawer).toHaveCount(0);

  // Record manual evidence opens a FormDrawer with dirty-close discard protection.
  const itemsRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  await itemsRegion.getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Record manual evidence", exact: true }).click();
  const manualDrawer = page.getByRole("dialog", { name: "Record manual evidence", exact: true });
  await expect(manualDrawer).toBeVisible();
  await expect(manualDrawer.getByRole("button", { name: "Save manual evidence", exact: true })).toBeVisible();
  await manualDrawer.getByLabel("Evidence title").fill("Draft title");
  await page.keyboard.press("Escape");
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(manualDrawer).toHaveCount(0);

  // Attach Prowler report opens a FormDrawer.
  const prowlerRegion = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  await prowlerRegion.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const prowlerDrawer = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  await expect(prowlerDrawer).toBeVisible();
  await prowlerDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(prowlerDrawer).toHaveCount(0);

  // Clicking a linked check row opens the receipt peek InfoDrawer with shortened Identifiers and full-value copy buttons.
  const linkedRegion = page.getByRole("region", { name: "Linked checks", exact: true });
  const inspectButton = linkedRegion.getByRole("button", { name: /Inspect receipt/ });
  await inspectButton.click();

  const receiptPeek = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(receiptPeek).toBeVisible();
  await expect(receiptPeek).toContainText(truncateMiddle(longCheckId));
  await expect(receiptPeek).toContainText(truncateMiddle(pinnedDigest));
  await expect(receiptPeek).toContainText(truncateMiddle(captureDigest));
  await expect(receiptPeek).not.toContainText(longCheckId);
  await expect(receiptPeek).not.toContainText(pinnedDigest);
  await expect(receiptPeek).not.toContainText(captureDigest);

  await receiptPeek.getByRole("button", { name: "Copy check", exact: true }).click();
  await receiptPeek.getByRole("button", { name: "Copy revision fingerprint", exact: true }).click();
  await receiptPeek.getByRole("button", { name: "Copy capture fingerprint", exact: true }).click();
  const copied = await page.evaluate(() => (window as unknown as { __copied: string[] }).__copied);
  expect(copied).toEqual([longCheckId, pinnedDigest, captureDigest]);

  await page.keyboard.press("Escape");
  await expect(receiptPeek).toHaveCount(0);
  await expect(inspectButton).toBeFocused();
});

test("changing a control's review interval records a revision whose history entry names the old and new values while legacy revisions show no false interval change", async ({ page }) => {
  const rev1Legacy: Record<string, unknown> = {
    ...rev1,
    reviewIntervalMonths: null,
    changes: [],
  };
  const rev2WithInterval: Record<string, unknown> = {
    ...rev2,
    reviewIntervalMonths: 12,
    changes: [
      { field: "owner", before: priya, after: daniel },
    ],
  };
  let revisions: Record<string, unknown>[] = [rev2WithInterval, rev1Legacy];
  let schedule = {
    intervalMonths: 12 as number | null,
    dueOn: rev2.nextReviewOn,
    state: null as string | null,
    revision: 2,
    intervalMonthsMax: 60,
  };
  const sentIntervals: unknown[] = [];

  await mockControlRecord(page, [rev2, rev1]);
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions, nextBefore: null } }),
  );
  await page.unroute("**/api/controls/*/reviews*");
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({ json: { access: operator, schedule, reviews: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/12/review-interval", (route) => {
    const body = route.request().postDataJSON() as { intervalMonths: number | null };
    sentIntervals.push(body);
    const previousMonths = schedule.intervalMonths;
    schedule = { ...schedule, intervalMonths: body.intervalMonths, revision: 3 };
    const rev3: Record<string, unknown> = {
      ...rev2WithInterval,
      revision: 3,
      reviewIntervalMonths: body.intervalMonths,
      revisedAt: "2026-12-05T14:00:00Z",
      changes: [
        { field: "review_interval_months", before: previousMonths, after: body.intervalMonths },
      ],
    };
    revisions = [rev3, rev2WithInterval, rev1Legacy];
    return route.fulfill({ json: { access: operator, schedule } });
  });

  await page.goto("/controls/12?tab=details");
  const reviews = page.getByRole("region", { name: "Reviews", exact: true });
  await expect(reviews).toBeVisible();
  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Change review interval", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Set review interval" });
  await dialog.getByRole("spinbutton", { name: /Review every/ }).fill("6");
  await dialog.getByRole("button", { name: "Save interval" }).click();

  await expect.poll(() => sentIntervals.length).toBe(1);
  expect(sentIntervals[0]).toEqual({ workspaceId: "alpha", memberId: "priya-shah", intervalMonths: 6 });
  const facts = page.getByLabel("Control facts");
  await expect(facts).toContainText("Revision 3");

  await page.getByRole("region", { name: rev2.title, exact: true }).getByRole("button", { name: "History", exact: true }).click();
  const history = page.getByRole("region", { name: "Revision history", exact: true });
  const entries = history.getByRole("list", { name: "Control revisions", exact: true }).getByRole("listitem");
  await expect(entries).toHaveCount(3);

  const third = entries.nth(0);
  await expect(third).toContainText("Revision 3");
  const thirdDiff = third.getByLabel("Changed fields");
  await expect(thirdDiff.locator("dt")).toHaveText(["Review interval"]);
  await expect(thirdDiff).toContainText("Every 12 months");
  await expect(thirdDiff).toContainText("Every 6 months");
  await third.getByRole("button", { name: "Show full revision", exact: true }).click();
  await expect(third.getByLabel("Full revision")).toContainText("Every 6 months");

  // Legacy revision 1 -> 2 shows only its real owner change and no false review interval change.
  const second = entries.nth(1);
  await expect(second.getByLabel("Changed fields").locator("dt")).toHaveText(["Owner"]);
  await second.getByRole("button", { name: "Show full revision", exact: true }).click();
  await expect(second.getByLabel("Full revision")).toContainText("Every 12 months");
});

test("history shows setting and clearing a review interval with No interval for the absent side and avoids false diffs on legacy revisions", async ({ page }) => {
  const rev1Plain: Record<string, unknown> = {
    ...rev1,
    reviewIntervalMonths: null,
    changes: [],
  };
  const rev2LegacyFallback: Record<string, unknown> = {
    ...rev1,
    title: "Approve production deployments safely",
    revision: 2,
    reviewIntervalMonths: 6,
    revisedAt: "2026-12-02T10:00:00Z",
  };
  delete rev2LegacyFallback.changes;
  const rev3SetInterval: Record<string, unknown> = {
    ...rev2LegacyFallback,
    revision: 3,
    reviewIntervalMonths: 6,
    revisedAt: "2026-12-03T10:00:00Z",
    changes: [
      { field: "review_interval_months", before: null, after: 6 },
    ],
  };
  const rev4ClearInterval: Record<string, unknown> = {
    ...rev3SetInterval,
    revision: 4,
    reviewIntervalMonths: null,
    revisedAt: "2026-12-04T10:00:00Z",
    changes: [
      { field: "review_interval_months", before: 6, after: null },
    ],
  };

  await mockControlRecord(page, [rev2, rev1]);
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [rev4ClearInterval, rev3SetInterval, rev2LegacyFallback, rev1Plain],
        nextBefore: null,
      },
    }),
  );

  await page.goto("/controls/12?tab=history");
  const history = page.getByRole("region", { name: "Revision history", exact: true });
  const entries = history.getByRole("list", { name: "Control revisions", exact: true }).getByRole("listitem");
  await expect(entries).toHaveCount(4);

  // Revision 4 clears interval: Every 6 months -> No interval.
  const fourthDiff = entries.nth(0).getByLabel("Changed fields");
  await expect(fourthDiff.locator("dt")).toHaveText(["Review interval"]);
  await expect(fourthDiff).toContainText("Every 6 months");
  await expect(fourthDiff).toContainText("No interval");

  // Revision 3 sets interval: No interval -> Every 6 months.
  const thirdDiff = entries.nth(1).getByLabel("Changed fields");
  await expect(thirdDiff.locator("dt")).toHaveText(["Review interval"]);
  await expect(thirdDiff).toContainText("No interval");
  await expect(thirdDiff).toContainText("Every 6 months");

  // Revision 2 (client-side fallback against legacy rev 1 with null interval) shows only Title.
  const secondDiff = entries.nth(2).getByLabel("Changed fields");
  await expect(secondDiff.locator("dt")).toHaveText(["Title"]);
});
