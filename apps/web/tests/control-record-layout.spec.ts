import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { expectSelectedTabPanel } from "./support/tabs";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");

const automatedControl: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Production changes are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewIntervalMonths: 12,
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-02" },
  evidenceCadence: "continuous_automated",
  automatedRule: "github.change-approval@1",
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  revisedAt: "2026-06-01T09:00:00Z",
};

const excludedControl: Control = {
  ...automatedControl,
  id: "14",
  title: "Physical data center access",
  applicability: "excluded",
  applicabilityRationale: "Infrastructure runs in managed cloud regions with no company-operated data centers.",
  nextReviewOn: "2027-03-01",
  reviewDueOn: "2027-03-01",
  reviewState: "upcoming",
  evidenceCadence: null,
  automatedRule: null,
};

const catalog: components["schemas"]["TestCatalog"] = {
  access: operator,
  entries: [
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
  ],
  unknown: [],
};

async function mockControlRecord(page: Page, getControl: () => Control = () => automatedControl) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [["priya-shah", "Priya Shah"]]) }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: catalog }));
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operator, revisions: [getControl()], nextBefore: null } })
    : route.fallback());
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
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
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({ json: {
      access: operator,
      reviews: [],
      nextBefore: null,
      schedule: { intervalMonths: 12, dueOn: getControl().reviewDueOn ?? null, state: null, revision: getControl().revision, intervalMonthsMax: 95_676 },
    } }));
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/*/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/workspace/activity*", (route) =>
    route.fulfill({ json: {
      access: operator,
      events: [
        {
          id: "501",
          recordedAt: "2026-12-03T10:00:00Z",
          kind: "control_revised",
          memberId: "priya-shah",
          member: priya,
          controlId: getControl().id,
          controlRevision: getControl().revision,
          controlTitle: getControl().title,
          checkId: null,
          externalFindingId: null,
          auditEngagementId: null,
          auditItemId: null,
          applicabilityStatementId: null,
          policyId: null,
          policyRevision: null,
          documentId: null,
          documentVersion: null,
          previousMemberId: null,
          actorMemberId: null,
        },
        {
          id: "500",
          recordedAt: "2026-12-02T10:00:00Z",
          kind: "control_created",
          memberId: "priya-shah",
          member: priya,
          controlId: "999",
          controlRevision: 1,
          controlTitle: "Unrelated control",
          checkId: null,
          externalFindingId: null,
          auditEngagementId: null,
          auditItemId: null,
          applicabilityStatementId: null,
          policyId: null,
          policyRevision: null,
          documentId: null,
          documentVersion: null,
          previousMemberId: null,
          actorMemberId: null,
        },
      ],
      nextBefore: null,
    } }));
  await page.route("**/api/documents*", (route) =>
    route.fulfill({ json: { access: operator, documents: [], total: 0, nextBefore: null, limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } } }));
}

test("shows a companion loading skeleton instead of the Controls header and spinner while loading", async ({ page }) => {
  await mockControlRecord(page);
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.unroute(/\/api\/controls\/\d+\/revisions(?:\?|$)/);
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, async (route) => {
    await held;
    return route.fulfill({ json: { access: operator, revisions: [automatedControl], nextBefore: null } });
  });

  await page.goto("/controls/12");
  const pending = page.locator('[aria-busy="true"]');
  await expect(pending).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: /Loading control/ })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Control navigation" })).toHaveCount(0);
  await expect(page.getByRole("progressbar")).toHaveCount(0);

  release();
  await expect(page.getByRole("heading", { level: 1, name: automatedControl.title, exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Control navigation" })).toBeVisible();
});

test("renders breadcrumbs preserving register filters, one facts strip of at most five items, five URL-backed tabs and zero View toggles", { tag: "@narrow" }, async ({ page }) => {
  await mockControlRecord(page);
  await page.goto("/controls/12?from=q%3Dapproval%26applicability%3Dapplicable");

  // One level-1 heading (the control's title, not a duplicate Controls module title) and preserved breadcrumb href.
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(automatedControl.title);
  const crumbs = page.getByRole("navigation", { name: "Control navigation" });
  await expect(crumbs.getByRole("link", { name: "Controls", exact: true }))
    .toHaveAttribute("href", "/controls?q=approval&applicability=applicable");

  // Facts strip: one MetadataList of at most 5 facts (omitting constant Applicability: Applicable).
  const detail = page.getByRole("region", { name: automatedControl.title, exact: true });
  const facts = detail.locator("dl");
  await expect(facts).toHaveCount(1);
  await expect(facts.locator("dt")).toHaveCount(4);
  await expect(facts).toContainText("Priya Shah");
  await expect(facts).not.toContainText("Applicable");
  await expect(facts).toContainText("Overdue");
  await expect(facts.locator('time[datetime="2026-11-20"]')).toBeVisible();
  await expect(facts).toContainText("Current");
  await expect(facts).toContainText("Revision 2");

  // Five tabs in Pattern 1 order, no legacy View/Hide toggle buttons.
  const tab = (name: string) => detail.getByRole("tab", { name, exact: true });
  for (const label of ["Evidence", "Details", "Mappings", "History", "Activity"]) {
    await expect(tab(label)).toBeVisible();
  }
  await expect(page.getByRole("button", { name: /^(View|Hide) / })).toHaveCount(0);
  await expectSelectedTabPanel(page, "Control sections", "Evidence");

  // Evidence tab leads with Evidence items and hides empty legacy secondary sections.
  await expect(page.getByRole("region", { name: "Evidence items", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Evidence requests", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Linked checks", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Manual evidence", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Pinned documents", exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Prowler scanner results", exact: true })).toHaveCount(0);

  // Details tab: URL updates, shows Definition, Automated test and Reviews.
  await tab("Details").click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=details&from=/);
  await expectSelectedTabPanel(page, "Control sections", "Details");
  await expect(page.getByRole("region", { name: "Definition", exact: true })).toContainText(automatedControl.scope);
  const autoRule = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(autoRule.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(autoRule).toContainText("Connected");
  await expect(page.getByRole("region", { name: "Reviews", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^(View|Hide) / })).toHaveCount(0);

  // Mappings tab: shows Framework requirements, Policies, Scope assignments; Add external reference opens FormDrawer.
  await tab("Mappings").click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=mappings&from=/);
  const references = page.getByRole("region", { name: "Framework requirements", exact: true });
  await expect(references).toBeVisible();
  await expect(page.getByRole("region", { name: "Policies", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Scope assignments", exact: true })).toBeVisible();
  await references.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add external reference", exact: true }).click();
  const refDrawer = page.getByRole("dialog", { name: "Add external reference", exact: true });
  await expect(refDrawer).toBeVisible();
  await expect(refDrawer.getByRole("button", { name: "Save external reference" })).toBeVisible();
  await refDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(refDrawer).toHaveCount(0);

  // History tab: shows Revision history.
  await tab("History").click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=history&from=/);
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Activity tab: shows control-scoped activity table excluding unrelated controls.
  await tab("Activity").click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=activity&from=/);
  const activity = page.getByRole("region", { name: "Control activity", exact: true });
  await expect(activity.getByRole("table")).toContainText("Control revised");
  await expect(activity).not.toContainText("Unrelated control");

  // Reload keeps the active tab and preserved breadcrumb params.
  await page.reload();
  await expect(page.getByRole("region", { name: "Control activity", exact: true }).getByRole("table")).toContainText("Control revised");
  await expect(page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }))
    .toHaveAttribute("href", "/controls?q=approval&applicability=applicable");

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
});

test("the tab row runs from the page title's left edge to the content's right edge", { tag: "@narrow" }, async ({ page }) => {
  await mockControlRecord(page);
  await page.goto("/controls/12");

  const firstTab = page
    .getByRole("region", { name: automatedControl.title, exact: true })
    .getByRole("tab", { name: "Evidence", exact: true });
  await expect(firstTab).toBeVisible();
  const titleLeft = await page.getByRole("heading", { level: 1 }).evaluate((heading) => heading.getBoundingClientRect().left);
  const labelLeft = await firstTab.evaluate((tab) => {
    const text = document.createTreeWalker(tab, NodeFilter.SHOW_TEXT);
    for (let node = text.nextNode(); node; node = text.nextNode()) {
      if (!node.textContent?.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      return range.getBoundingClientRect().left;
    }
    return -1;
  });
  expect(Math.abs(labelLeft - titleLeft)).toBeLessThan(2);

  const { rowRight, contentRight } = await firstTab.evaluate((tab) => {
    const row = tab.closest(".oc-page-tabs");
    return {
      rowRight: row?.getBoundingClientRect().right ?? -1,
      contentRight: row?.parentElement?.getBoundingClientRect().right ?? -2,
    };
  });
  expect(Math.abs(rowRight - contentRight)).toBeLessThan(1);
});

test("under forced colors the current rail item is marked by a border", async ({ page }) => {
  await page.emulateMedia({ forcedColors: "active" });
  await mockControlRecord(page);
  await page.goto("/controls/12");

  const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const current = rail.locator('a[aria-current="page"]');
  await expect(current).toHaveCount(1);
  const borderOf = (locator: Locator) =>
    locator.first().evaluate((element) => {
      const { borderTopStyle, borderTopWidth } = getComputedStyle(element);
      return `${borderTopWidth} ${borderTopStyle}`;
    });
  expect(await borderOf(current)).toBe("1px solid");
  // Every other link carries no border: its width is zero, whatever style the reset leaves behind it.
  for (const other of await rail.locator('a:not([aria-current="page"])').all()) {
    expect(await borderOf(other)).toMatch(/^0px /);
  }
});

test("under forced colors the current record tab keeps its underline as a border", async ({ page }) => {
  await page.emulateMedia({ forcedColors: "active" });
  await mockControlRecord(page);
  await page.goto("/controls/12");

  const region = page.getByRole("region", { name: automatedControl.title, exact: true });
  const current = region.locator('.astryx-tab-indicator[data-selected="selected"]');
  await expect(current).toHaveCount(1);
  const underlineOf = (locator: Locator) =>
    locator.first().evaluate((element) => {
      const { borderBottomStyle, borderBottomWidth } = getComputedStyle(element);
      return `${borderBottomWidth} ${borderBottomStyle}`;
    });
  expect(await underlineOf(current)).toBe("2px solid");
  expect(await underlineOf(region.locator('.astryx-tab-indicator:not([data-selected="selected"])'))).toMatch(/^0px /);
});

test("edit drawer names the next revision, uses formatted DateField, and shows Applicability rationale only when Excluded", async ({ page }) => {
  let current: Control = { ...automatedControl, nextReviewOn: "2027-03-01", reviewDueOn: "2027-03-01", reviewState: "upcoming" };
  await mockControlRecord(page, () => current);
  const writes: components["schemas"]["ReviseControl"][] = [];
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    writes.push(body);
    current = {
      ...current,
      title: body.title,
      objective: body.objective,
      scope: body.scope,
      applicability: body.applicability,
      applicabilityRationale: body.applicabilityRationale ?? null,
      nextReviewOn: body.nextReviewOn,
      revision: body.expectedRevision + 1,
    };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });

  await page.goto("/controls/12");
  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control", exact: true });
  await expect(form).toContainText(automatedControl.title);
  // DateField formats ISO dates with the shared product date format instead of raw ISO.
  await expect(form.getByLabel("Next review date")).toHaveValue("1 Mar 2027");
  // IAN-325: Applicable control hides Applicability rationale.
  await expect(form.getByLabel("Applicability rationale")).toHaveCount(0);

  // Switching to Excluded reveals Applicability rationale and still requires it to save.
  await form.getByRole("radio", { name: "Excluded", exact: true }).check();
  await expect(form.getByLabel("Applicability rationale")).toBeVisible();
  await form.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(fieldError(form, "Enter a rationale for excluding this control.")).toBeVisible();
  expect(writes).toHaveLength(0);

  // Filling rationale allows saving as Excluded; switching back to Applicable hides it and submits null.
  await form.getByLabel("Applicability rationale").fill("Managed by external cloud provider.");
  await form.getByRole("radio", { name: "Applicable", exact: true }).check();
  await expect(form.getByLabel("Applicability rationale")).toHaveCount(0);
  await form.getByLabel("Next review date").fill("2027-06-15");
  await form.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(notifications(page).getByText("Control revision saved.")).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    expectedRevision: 2,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-06-15",
  });
});

test("edit drawer shows Applicability rationale immediately for an excluded control and requires it before saving", async ({ page }) => {
  await mockControlRecord(page, () => excludedControl);
  const writes: unknown[] = [];
  await page.route(/\/api\/controls\/14\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: operator, control: { ...excludedControl, revision: 3 } } });
  });

  await page.goto("/controls/14");
  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control", exact: true });
  const rationale = form.getByLabel("Applicability rationale");
  await expect(rationale).toBeVisible();
  await expect(rationale).toHaveValue(excludedControl.applicabilityRationale!);
  await rationale.fill("");
  await form.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(fieldError(form, "Enter a rationale for excluding this control.")).toBeVisible();
  expect(writes).toHaveLength(0);
});
