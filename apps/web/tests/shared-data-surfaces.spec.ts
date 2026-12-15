import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

// Shared data surfaces (IAN-842): the facts strip of a record and of a drawer.

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};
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

/** How many lines a box's text takes: text rects that start below the previous line's bottom open a new line. */
async function textLines(element: Locator): Promise<number> {
  return element.evaluate((node) => {
    const range = document.createRange();
    const rects: DOMRect[] = [];
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
    for (let text = walker.nextNode(); text; text = walker.nextNode()) {
      if (!text.textContent?.trim()) continue;
      range.selectNodeContents(text);
      for (const rect of range.getClientRects()) if (rect.width > 1 && rect.height > 1) rects.push(rect);
    }
    rects.sort((a, b) => a.top - b.top);
    let lines = 0;
    let bottom = Number.NEGATIVE_INFINITY;
    for (const rect of rects) {
      if (rect.top >= bottom - 1) {
        lines += 1;
        bottom = rect.bottom;
      } else {
        bottom = Math.max(bottom, rect.bottom);
      }
    }
    return lines;
  });
}

async function expectFactValuesOnOneLine(facts: Locator, label: string) {
  for (const value of await facts.locator("dd").all()) {
    const text = ((await value.textContent()) ?? "").trim();
    expect(await textLines(value), `${label}: "${text}" stays on one line`).toBe(1);
  }
}

const csvSourceName = "Jira Service Management change requests for the production sites";

async function mockChangeRegister(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/changes(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      changes: [],
      total: 0,
      nextAfter: null,
      settings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
    },
  }));
  await page.route(/\/api\/changes\/systems(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, systems: [], nextAfter: null } }));
  await page.route("**/api/changes/imports/preview", (route) => route.fulfill({
    json: {
      access: operator,
      sourceName: csvSourceName,
      summary: { totalRows: 1, newCount: 1, duplicateCount: 0, invalidCount: 0 },
      rows: [{
        rowNumber: 2,
        status: "new",
        title: "Update SSO session timeout",
        category: "idp-and-sso-policies",
        changeType: "normal",
        externalRef: "CHG-1001",
        systemName: null,
        existingChangeId: null,
        error: null,
      }],
    },
  }));
}

test("a record's facts line up in even columns when a value stacks a supporting line under it", async ({ page }) => {
  await mockControlRecord(page);
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto("/controls/12");
  const detail = page.getByRole("region", { name: automatedControl.title, exact: true });
  const facts = detail.locator(".oc-facts").first();
  await expect(facts.locator("dt").first()).toBeVisible();
  expect(await facts.locator("dt").count()).toBeGreaterThan(1);

  // Every fact starts at one of the first row's columns, its label over its value: a status over its own supporting
  // line keeps its column instead of turning the facts into one label and value pair per line.
  const misaligned = async () => {
    const pairs = await Promise.all((await facts.locator("dt").all()).map(async (term) => ({
      term: (await term.boundingBox())!,
      value: (await term.locator("xpath=following-sibling::dd[1]").boundingBox())!,
    })));
    const firstTop = Math.min(...pairs.map(({ term }) => term.y));
    const columns = pairs.filter(({ term }) => Math.abs(term.y - firstTop) <= 1).map(({ term }) => term.x);
    return pairs.filter(({ term, value }) =>
      columns.length < 2 || !columns.some((x) => Math.abs(x - term.x) <= 1) || value.y < term.y + term.height - 1).length;
  };
  expect(await misaligned(), "at 1440 the facts line up in columns").toBe(0);

  await page.setViewportSize({ width: 1024, height: 768 });
  await expect.poll(misaligned).toBe(0);
});

test("a drawer's facts keep a long value on one line by turning into label and value pairs when the row does not fit", async ({ page }) => {
  await mockChangeRegister(page);
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.goto("/changes");
  await page.getByRole("button", { name: "Import CSV", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import changes from CSV" });
  await drawer.getByRole("textbox", { name: /^Source name/ }).fill(csvSourceName);
  await drawer.getByRole("radio", { name: "Paste CSV text" }).click();
  await drawer.getByRole("textbox", { name: /^CSV content/ }).fill("title,category,change_type\nUpdate SSO session timeout,idp-and-sso-policies,normal");
  await drawer.getByRole("button", { name: "Preview import", exact: true }).click();
  const facts = drawer.locator(".oc-facts").first();
  await expect(facts.locator("dt")).toHaveCount(5);

  // The source name and the four counts cannot share one row in the drawer: one fact per line, no value wrapped.
  const labelTops = async () => Promise.all((await facts.locator("dt").all()).map(async (term) => Math.round((await term.boundingBox())!.y)));
  await expect.poll(async () => new Set(await labelTops()).size).toBe(5);
  await expectFactValuesOnOneLine(facts, "1024");
});
