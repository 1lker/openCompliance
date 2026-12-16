import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { controlHealth } from "./support/controlHealth";
import { memberPage } from "./support/personPicker";
import { person } from "./support/people";

type FrameworkRef = { id: string; name: string };
type ControlFixture = Record<string, unknown> & { id: string; title: string };

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");
const soc2: FrameworkRef = { id: "101", name: "SOC 2" };
const iso27001: FrameworkRef = { id: "202", name: "ISO/IEC 27001:2022" };

const overdueControl: ControlFixture = {
  id: "16",
  title: "Access review for privileged accounts",
  objective: "Review privileged workspace and cloud access every quarter.",
  scope: "Production identity providers",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-15",
  reviewDueOn: "2026-11-15",
  reviewState: "overdue",
  freshness: { state: "stale", date: "2026-08-01" },
  health: controlHealth("stale", { evidenceDate: "2026-08-01" }),
  latestCheck: null,
  frameworks: [soc2, iso27001],
  sectionCounts: {
    evidenceItems: 3,
    openEvidenceRequests: 1,
    frameworkRequirements: 4,
    policies: 1,
    scopeEntries: 2,
    reviews: 2,
    activityEvents: 6,
  },
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  createdByMemberId: priya.id,
  createdAt: "2026-01-10T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

function makeFillerControl(index: number, frameworks: FrameworkRef[]): ControlFixture {
  return {
    id: String(100 + index),
    title: `Scheduled control ${index}`,
    objective: "Keep operational evidence current.",
    scope: "Production systems",
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-06-01",
    reviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    health: controlHealth("current", { evidenceDate: "2026-12-01" }),
    latestCheck: null,
    frameworks,
    sectionCounts: {
      evidenceItems: 1,
      openEvidenceRequests: 0,
      frameworkRequirements: frameworks.length,
      policies: 0,
      scopeEntries: 0,
      reviews: 0,
      activityEvents: 1,
    },
    evidenceCadence: "event_driven",
    createdByMemberId: priya.id,
    createdAt: "2026-02-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-02-01T09:00:00Z",
  };
}

const pageOneAll = [
  overdueControl,
  ...Array.from({ length: 29 }, (_, idx) => makeFillerControl(idx + 1, idx % 2 === 0 ? [soc2] : [iso27001])),
];

async function mockControlRecordEndpoints(page: Page, control: ControlFixture) {
  await page.route(`**/api/controls/${control.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-items*`, (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-items/library-changes*`, (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route(`**/api/controls/${control.id}/evidence-links*`, (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-requests*`, (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/document-pins*`, (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/prowler-evidence*`, (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/prowler-findings*`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
}

test("filters the controls register by framework, shows the total, and opens an overdue control from page 1", async ({ page }) => {
  const requests: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const allRegister = [
    overdueControl,
    ...Array.from({ length: 81 }, (_, idx) => makeFillerControl(idx + 1, idx % 2 === 0 ? [soc2] : [iso27001])),
  ];
  const isoRegister = [overdueControl, ...Array.from({ length: 37 }, (_, idx) => makeFillerControl(idx + 1, [iso27001]))];
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const framework = params.get("framework");
    const register = framework === iso27001.id ? isoRegister : allRegister;
    const pageNumber = Number(params.get("page") ?? "1");
    return route.fulfill({
      json: {
        access: operator,
        controls: register.slice((pageNumber - 1) * 30, pageNumber * 30),
        nextBefore: null,
        hasMore: pageNumber * 30 < register.length,
        totalCount: register.length,
        owners: [priya],
        frameworks: [iso27001, soc2],
      },
    });
  });
  await mockControlRecordEndpoints(page, overdueControl);

  await page.goto("/controls");
  // The register is grouped by health over all its pages; the stale control is in the first group.
  const table = page.getByRole("table", { name: "Needs attention", exact: true });
  await expect(table).toBeVisible();

  // Default order sends next_review_asc and reports the server total.
  expect(requests.at(-1)?.get("sort")).toBe("next_review_asc");
  await expect(page.getByText("82 controls", { exact: true })).toBeVisible();

  // Filter by ISO/IEC 27001:2022, verify reload persistence, and see the overdue control first on page 1.
  const frameworkFilter = page.getByRole("combobox", { name: "Framework", exact: true });
  await expect(frameworkFilter).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Owner", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Review", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Filters/ }), "the remaining filters fold behind Filters beside the scope tabs").toBeVisible();
  await frameworkFilter.click();
  await page.getByRole("option", { name: iso27001.name, exact: true }).click();

  await expect(page).toHaveURL(/[?&]framework=202(?:&|$)/);
  await expect(page.getByText("38 controls", { exact: true })).toBeVisible();
  expect(requests.at(-1)?.get("framework")).toBe(iso27001.id);

  await page.reload();
  await expect(page).toHaveURL(/[?&]framework=202(?:&|$)/);
  await expect(page.getByText("38 controls", { exact: true })).toBeVisible();
  expect(requests.at(-1)?.get("framework")).toBe(iso27001.id);

  const firstBodyRow = table.getByRole("row").nth(1);
  await expect(firstBodyRow.getByRole("link", { name: overdueControl.title })).toBeVisible();
  await expect(firstBodyRow).toContainText("Review overdue");
  await expect(firstBodyRow).toContainText("Stale");
  await expect(firstBodyRow).not.toContainText(iso27001.name);

  // Open the overdue control from page 1 into its peek, verify facts + header menu + single footer link, then navigate.
  await firstBodyRow.getByRole("link", { name: overdueControl.title }).click();
  const peek = page.getByRole("dialog", { name: overdueControl.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText(`${soc2.name}, ${iso27001.name}`);
  await expect(peek).toContainText("Stale");
  await expect(peek.locator('time[datetime="2026-08-01"]')).toBeVisible();
  await expect(peek.getByRole("heading", { name: "Record sections" })).toBeVisible();
  await peek.getByRole("button", { name: `Actions for ${overdueControl.title}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Edit control", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Request evidence", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL("/controls/16?from=framework%3D202");
  await expect(page.getByRole("heading", { level: 1, name: overdueControl.title })).toBeVisible();
});

test("keeps each row's actions button inside the page's content inset on a phone", { tag: "@narrow" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controls: pageOneAll,
        nextBefore: null,
        hasMore: true,
        totalCount: 82,
        owners: [priya],
        frameworks: [iso27001, soc2],
      },
    }));

  await page.goto("/controls");
  const table = page.getByRole("table", { name: "Needs attention", exact: true });
  await expect(table).toBeVisible();
  const actions = table.getByRole("row").nth(1).getByRole("button", { name: `Actions for ${overdueControl.title}`, exact: true });
  await expect(actions).toBeVisible();

  // The page's content inset is the heading's distance from the viewport's left edge; the row's
  // trailing control keeps the same distance from the right edge instead of being cut off by it.
  const heading = await page.getByRole("heading", { level: 1, name: "Controls", exact: true }).boundingBox();
  const button = await actions.boundingBox();
  expect(heading).not.toBeNull();
  expect(button).not.toBeNull();
  expect(button!.x + button!.width).toBeLessThanOrEqual(360 - heading!.x);
});

test("keeps the bulk request evidence draft open on 403 and 401 until retried and reloads session on scope mismatch", async ({ page }) => {
  let sessionStatus: 200 | 401 = 200;
  let sessionReads = 0;
  let postMode: "403" | "401" | "scope" | "201" = "403";
  const submittedPayloads: Array<Record<string, unknown>> = [];

  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    if (sessionStatus === 401) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName!]]) }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({
      json: {
        access: operator,
        controls: pageOneAll.slice(0, 2),
        nextBefore: null,
        hasMore: false,
        totalCount: 2,
        owners: [priya],
        frameworks: [iso27001, soc2],
      },
    });
  });
  await page.route("**/api/controls/evidence-requests", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as {
      controlIds: string[];
      assigneeMemberId: string;
      prompt: string;
      dueOn: string;
    };
    submittedPayloads.push(body);
    if (postMode === "403") {
      return route.fulfill({ status: 403, json: { error: "forbidden" } });
    }
    if (postMode === "401") {
      return route.fulfill({ status: 401, json: { error: "unauthenticated" } });
    }
    if (postMode === "scope") {
      return route.fulfill({
        status: 201,
        json: {
          access: { ...operator, workspaceId: "other-workspace" },
          requests: [],
        },
      });
    }
    const created = body.controlIds.map((controlId, index) => {
      const control = pageOneAll.find((item) => item.id === controlId)!;
      return {
        id: String(900 + index),
        controlId,
        controlRevision: control.revision,
        controlTitle: control.title,
        prompt: body.prompt,
        assigneeMemberId: body.assigneeMemberId,
        assigneeActive: true,
        assignee: priya,
        dueOn: body.dueOn,
        requestedAt: "2026-12-12T12:00:00Z",
        requestedByMemberId: operator.memberId,
        requestedBy: priya,
        overdue: false,
        status: "open",
        submission: null,
      };
    });
    return route.fulfill({ status: 201, json: { access: operator, requests: created } });
  });

  await page.goto("/controls");
  // The stale control needs attention; the current one is in the folded Current group.
  const table = page.getByRole("main");
  await page.getByRole("button", { name: "Current 1", exact: true }).click();

  await table.getByRole("checkbox", { name: overdueControl.title }).check();
  await table.getByRole("checkbox", { name: pageOneAll[1]!.title }).check();
  await page.getByRole("button", { name: "Request evidence", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await drawer.getByLabel("Evidence requested").fill("Provide Q4 privileged access export.");
  await drawer.getByLabel("Due date (UTC)").fill("2030-01-20");

  const formAlert = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });

  // 1. 403 keeps the drawer open with typed input intact.
  await drawer.getByRole("button", { name: "Send 2 requests", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(formAlert).toBeVisible();
  await expect(drawer.getByLabel("Evidence requested")).toHaveValue("Provide Q4 privileged access export.");
  await expect(drawer.getByLabel("Due date (UTC)")).toHaveValue("20 Jan 2030");

  // 2. 401 keeps the drawer open with typed input intact without leaving for sign-in.
  sessionStatus = 401;
  postMode = "401";
  await drawer.getByRole("button", { name: "Send 2 requests", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(formAlert).toBeVisible();
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);
  await expect(drawer.getByLabel("Evidence requested")).toHaveValue("Provide Q4 privileged access export.");
  await expect(drawer.getByLabel("Due date (UTC)")).toHaveValue("20 Jan 2030");

  // 3. Retrying once access is valid sends the preserved draft cleanly.
  sessionStatus = 200;
  postMode = "201";
  await drawer.getByRole("button", { name: "Send 2 requests", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(submittedPayloads.at(-1)).toMatchObject({
    controlIds: [overdueControl.id, pageOneAll[1]!.id],
    assigneeMemberId: priya.id,
    prompt: "Provide Q4 privileged access export.",
    dueOn: "2030-01-20",
  });

  // 4. A mismatched workspace scope refreshes the session scope cleanly without closing into stale data.
  await table.getByRole("checkbox", { name: overdueControl.title }).check();
  await page.getByRole("button", { name: "Request evidence", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await drawer.getByLabel("Evidence requested").fill("Verify cross-workspace scope reset.");
  await drawer.getByLabel("Due date (UTC)").fill("2030-01-20");
  const readsBeforeScope = sessionReads;
  postMode = "scope";
  await drawer.getByRole("button", { name: "Send 1 request", exact: true }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeScope);
  await expect(drawer).toHaveCount(0);
});
