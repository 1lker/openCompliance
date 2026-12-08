import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

type Checklist = components["schemas"]["SetupChecklist"];
type ReassignRequest = {
  workspaceId: string;
  memberId: string;
  requestId: string;
  controlIds: string[];
  ownerMemberId: string;
};

const controlsPath = /\/api\/controls(?:\?|$)/;
const reassignPath = "**/api/controls/reassign-owner";

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const administratorOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "alex",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "auditor",
  role: "reviewer",
};

const priya = person("priya", "Priya Shah");
const omar = person("omar", "Omar Haddad");
const former = person("former-owner", "Marco Alvarez", false);

function makeControl(overrides: Partial<Control> & Pick<Control, "id" | "title">): Control {
  return {
    objective: "Verify changes are reviewed before production release.",
    scope: "Production services",
    ownerMemberId: omar.id,
    ownerActive: true,
    owner: omar,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-02-12",
    reviewState: "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    createdByMemberId: complianceManager.memberId,
    createdAt: "2026-12-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: complianceManager.memberId,
    revisedAt: "2026-12-01T09:00:00Z",
    ...overrides,
  };
}

const initialControls: Control[] = [
  makeControl({ id: "12", title: "Approve production releases", ownerMemberId: omar.id, owner: omar }),
  makeControl({
    id: "11",
    title: "Enforce workstation encryption",
    ownerMemberId: former.id,
    ownerActive: false,
    owner: former,
  }),
  makeControl({ id: "10", title: "Review privileged access", ownerMemberId: priya.id, owner: priya }),
];

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function emptyWork(access: WorkspaceAccess): MyWork {
  return {
    access,
    asOf: "2026-12-06T09:00:00Z",
    dueSoonDays: 7,
    asked: ["control_review", "control_owner"],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

function emptyOverview(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
  };
}

function minimalChecklist(access: WorkspaceAccess): Checklist {
  return {
    access,
    asOf: "2026-12-06T09:00:00Z",
    complete: false,
    stages: [
      {
        key: "frameworks_and_scope",
        steps: [
          { key: "frameworks_active", state: "to_do", counts: [{ done: 0, total: 3 }] },
          { key: "scope_recorded", state: "to_do", counts: [{ done: 0, total: 3 }] },
          { key: "applicability_recorded", state: "to_do", counts: [{ done: 0, total: 0 }] },
        ],
      },
      {
        key: "controls_and_owners",
        steps: [
          { key: "requirements_mapped", state: "to_do", counts: [] },
          { key: "owners_assigned", state: "to_do", counts: [{ done: 2, total: 3 }] },
          { key: "reviews_scheduled", state: "to_do", counts: [{ done: 3, total: 3 }] },
        ],
      },
      { key: "policies", steps: [{ key: "policies_in_force", state: "to_do", counts: [] }] },
      { key: "evidence", steps: [{ key: "evidence_collected", state: "to_do", counts: [] }] },
      {
        key: "people",
        steps: [
          { key: "policies_acknowledged", state: "to_do", counts: [{ done: 0, total: 0 }] },
          { key: "training_completed", state: "not_available", counts: [] },
        ],
      },
      { key: "systems", steps: [{ key: "connectors_working", state: "to_do", counts: [{ done: 0, total: 0 }] }] },
      { key: "vendors", steps: [{ key: "vendors_tiered", state: "to_do", counts: [{ done: 0, total: 0 }] }] },
      {
        key: "risks",
        steps: [
          { key: "risks_assessed", state: "to_do", counts: [{ done: 0, total: 0 }] },
          { key: "risks_approved", state: "not_available", counts: [] },
        ],
      },
      {
        key: "audit",
        steps: [
          { key: "auditor_invited", state: "to_do", counts: [{ done: 0, total: 0 }] },
          { key: "auditor_request_list_ready", state: "not_available", counts: [] },
        ],
      },
    ],
  };
}

function controlsTable(page: Page): Locator {
  return page.getByRole("table", { name: "Control definitions" });
}

async function openNavigation(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    return page.getByRole("dialog", { name: "Navigation", exact: true });
  }
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

async function mockBaseWorkspace(
  page: Page,
  getAccess: () => WorkspaceAccess | undefined,
  getControls: () => Control[],
  counters?: { myWork?: () => void; checklist?: () => void; controls?: () => void },
) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/overview", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: emptyOverview(access) }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, (route) => {
    const access = getAccess();
    return route.fulfill({ json: { access, checks: [] } });
  });
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: getAccess(), packs: [] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access: getAccess(), scope: "mine", asOf: "2026-12-06", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    counters?.myWork?.();
    const access = getAccess()!;
    return route.fulfill({ json: emptyWork(access) });
  });
  await page.route("**/api/workspace/setup-checklist", (route) => {
    counters?.checklist?.();
    const access = getAccess()!;
    return route.fulfill({ json: minimalChecklist(access) });
  });
  await page.route(controlsPath, (route) => {
    counters?.controls?.();
    const access = getAccess()!;
    const controls = getControls();
    return route.fulfill({
      json: {
        access,
        controls,
        nextBefore: null,
        hasMore: false,
        owners: [priya, omar],
      },
    });
  });
  await page.route("**/api/workspace/members?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("role")).toBe("operator");
    return route.fulfill({
      json: memberPage(getAccess()!, [[priya.id, priya.displayName], [omar.id, omar.displayName]]),
    });
  });
}

test("program management reassigns multiple controls, retries with the same requestId, refreshes list and peek, and invalidates My work and Setup checklist", { tag: "@matrix" }, async ({ page }) => {
  let controls = initialControls.map((entry) => ({ ...entry }));
  let myWorkReads = 0;
  let checklistReads = 0;
  let controlsReads = 0;
  const writes: ReassignRequest[] = [];

  await mockBaseWorkspace(page, () => complianceManager, () => controls, {
    myWork: () => { myWorkReads += 1; },
    checklist: () => { checklistReads += 1; },
    controls: () => { controlsReads += 1; },
  });
  await page.route(reassignPath, (route) => {
    const body = route.request().postDataJSON() as ReassignRequest;
    writes.push(body);
    if (writes.length === 1) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    controls = controls.map((entry) => (
      body.controlIds.includes(entry.id)
        ? { ...entry, ownerMemberId: priya.id, ownerActive: true, owner: priya, revision: entry.revision + 1 }
        : entry
    ));
    return route.fulfill({
      status: 201,
      json: {
        access: complianceManager,
        updated: body.controlIds.map((id) => ({ id, revision: 2 })),
        skipped: [],
      },
    });
  });

  // Prime Home caches for My work and Setup checklist, then navigate in-app to Controls.
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Setup checklist", exact: true })).toBeVisible();
  const myWorkBefore = myWorkReads;
  const checklistBefore = checklistReads;

  await (await openNavigation(page)).getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page).toHaveURL("/controls");
  const list = controlsTable(page);
  await expect(list.getByRole("link", { name: initialControls[0]!.title })).toBeVisible();

  // Open peek on control 12 to confirm cached owner before reassignment, then close it.
  await list.getByRole("link", { name: initialControls[0]!.title }).click();
  const initialPeek = page.getByRole("dialog", { name: initialControls[0]!.title });
  await expect(initialPeek.getByText("Omar Haddad")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(initialPeek).toHaveCount(0);

  // Select two controls (including one whose current owner left the workspace).
  await list.getByRole("checkbox", { name: initialControls[0]!.title }).check();
  await list.getByRole("checkbox", { name: initialControls[1]!.title }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected controls" });
  await expect(toolbar).toBeVisible();
  await expect(toolbar.getByText("2 selected")).toBeVisible();
  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();

  // First attempt fails with 500; retry sends the exact same requestId.
  const submit = dialog.getByRole("button", { name: "Reassign 2 controls", exact: true });
  await submit.click();
  await expect(dialog.getByRole("alert").filter({ hasText: "Nothing was changed" })).toBeVisible();

  const readsBeforeSuccess = controlsReads;
  await submit.click();
  await expect(dialog).toHaveCount(0);
  await expect(toolbar).toHaveCount(0);
  await expect(list).toBeFocused();
  await expect(notifications(page).getByText("2 controls reassigned.")).toBeVisible();

  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId: complianceManager.workspaceId,
    memberId: complianceManager.memberId,
    requestId: expect.stringMatching(/^ctrl-owner/),
    controlIds: ["12", "11"],
    ownerMemberId: priya.id,
  });
  expect(writes[1]).toEqual(writes[0]);

  // Register relists and refreshed peek reflects the new owner.
  await expect.poll(() => controlsReads).toBeGreaterThan(readsBeforeSuccess);
  await expect(list.getByRole("row").filter({ hasText: initialControls[0]!.title })).toContainText("Priya Shah");
  await expect(list.getByRole("row").filter({ hasText: initialControls[1]!.title })).toContainText("Priya Shah");
  await list.getByRole("link", { name: initialControls[0]!.title }).click();
  const refreshedPeek = page.getByRole("dialog", { name: initialControls[0]!.title });
  await expect(refreshedPeek.getByText("Priya Shah")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(refreshedPeek).toHaveCount(0);

  // Returning to Home re-reads invalidated My work and Setup checklist queries.
  await (await openNavigation(page)).getByRole("link", { name: "Home", exact: true }).click();
  await expect(page).toHaveURL("/");
  await expect.poll(() => myWorkReads).toBeGreaterThan(myWorkBefore);
  await expect.poll(() => checklistReads).toBeGreaterThan(checklistBefore);
});

test("reports partial and all-skipped bulk reassignments with a dismissible status banner", async ({ page }) => {
  let controls = initialControls.map((entry) => ({ ...entry }));
  await mockBaseWorkspace(page, () => complianceManager, () => controls);
  await page.route(reassignPath, (route) => {
    const body = route.request().postDataJSON() as ReassignRequest;
    const updated: Array<{ id: string; revision: number }> = [];
    const skipped: Array<{ id: string; reason: "unchanged" }> = [];
    for (const id of body.controlIds) {
      const existing = controls.find((entry) => entry.id === id);
      if (existing?.ownerMemberId === body.ownerMemberId) {
        skipped.push({ id, reason: "unchanged" });
      } else {
        updated.push({ id, revision: (existing?.revision ?? 1) + 1 });
      }
    }
    controls = controls.map((entry) => (
      updated.some((item) => item.id === entry.id)
        ? { ...entry, ownerMemberId: priya.id, ownerActive: true, owner: priya, revision: entry.revision + 1 }
        : entry
    ));
    return route.fulfill({ status: 201, json: { access: complianceManager, updated, skipped } });
  });

  await page.goto("/controls");
  const list = controlsTable(page);

  // Partial skip: control 12 changes to Priya, control 10 already belongs to Priya.
  await list.getByRole("checkbox", { name: initialControls[0]!.title }).check();
  await list.getByRole("checkbox", { name: initialControls[2]!.title }).check();
  await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const partialDialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await partialDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await partialDialog.getByRole("button", { name: "Reassign 2 controls", exact: true }).click();

  await expect(partialDialog).toHaveCount(0);
  await expect(notifications(page).getByText("1 control reassigned.")).toBeVisible();
  const partialBanner = page.getByRole("status").filter({ hasText: initialControls[2]!.title });
  await expect(partialBanner).toBeVisible();
  await expect(partialBanner).toContainText(/\b1\b/);
  await partialBanner.getByRole("button").click();
  await expect(partialBanner).toHaveCount(0);

  // All skipped: control 10 already belongs to Priya, so no reassigned toast is shown.
  await notifications(page).getByRole("button", { name: "Dismiss notification" }).click();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
  await list.getByRole("checkbox", { name: initialControls[2]!.title }).check();
  await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const allSkippedDialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await allSkippedDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await allSkippedDialog.getByRole("button", { name: "Reassign 1 control", exact: true }).click();

  await expect(allSkippedDialog).toHaveCount(0);
  const allSkippedBanner = page.getByRole("status").filter({ hasText: initialControls[2]!.title });
  await expect(allSkippedBanner).toBeVisible();
  await expect(allSkippedBanner).toContainText(/\b1\b/);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);

  // Many skipped: banner names the first 5 controls and summarizes the remainder.
  const manyPriya = Array.from({ length: 6 }, (_, i) => makeControl({
    id: String(20 + i),
    title: `Priya control ${i + 1}`,
    ownerMemberId: priya.id,
    owner: priya,
  }));
  controls = manyPriya;
  await page.reload();
  await expect(list.getByRole("link", { name: manyPriya[0]!.title })).toBeVisible();
  await list.getByRole("checkbox").first().check();
  await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const manySkippedDialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await manySkippedDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await manySkippedDialog.getByRole("button", { name: "Reassign 6 controls", exact: true }).click();

  await expect(manySkippedDialog).toHaveCount(0);
  const manySkippedBanner = page.getByRole("status").filter({ hasText: manyPriya[0]!.title });
  await expect(manySkippedBanner).toBeVisible();
  await expect(manySkippedBanner).toContainText(/\b6\b/);
  for (const skipped of manyPriya.slice(0, 5)) {
    await expect(manySkippedBanner).toContainText(skipped.title);
  }
  await expect(manySkippedBanner).toContainText(/\b1 more\b/);
  await expect(manySkippedBanner).not.toContainText(manyPriya[5]!.title);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

test("handles validation and 400, 404, 409 request_id_reused, 403, and 401 failures from bulk reassignment", async ({ page }) => {
  let activeAccess: WorkspaceAccess | undefined = complianceManager;
  let response: { status: number; json: Record<string, unknown> } = { status: 400, json: { error: "invalid_request" } };
  let postCount = 0;

  await mockBaseWorkspace(page, () => activeAccess, () => initialControls);
  await page.route(reassignPath, (route) => {
    postCount += 1;
    return route.fulfill(response);
  });

  await page.goto("/controls");
  const list = controlsTable(page);
  await list.getByRole("checkbox", { name: initialControls[0]!.title }).check();
  await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign control owner" });

  // Submitting without choosing an owner stays client-side and sends no POST.
  const submit = dialog.getByRole("button", { name: "Reassign 1 control", exact: true });
  await submit.click();
  await expect(fieldError(dialog, /\S/)).toBeVisible();
  await expect(dialog.getByRole("combobox", { name: /^New owner\b/ })).toHaveAttribute("aria-invalid", "true");
  expect(postCount).toBe(0);

  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();

  // 400 invalid request
  await submit.click();
  await expect(dialog.getByRole("alert").filter({ hasText: /\b30\b/ })).toBeVisible();

  // 404 unknown control or ineligible target owner
  response = { status: 404, json: { error: "not_found" } };
  await submit.click();
  await expect(dialog.getByRole("alert").filter({ hasText: "no longer available" })).toBeVisible();

  // 409 request_id_reused
  response = { status: 409, json: { error: "request_id_reused" } };
  await submit.click();
  await expect(dialog.getByRole("alert").filter({ hasText: "already used for another reassignment" })).toBeVisible();

  // 403 triggers session revalidation and drops bulk selection when capabilities narrowed.
  response = { status: 403, json: { error: "forbidden" } };
  activeAccess = controlOwner;
  await submit.click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("checkbox")).toHaveCount(0);

  // 401 triggers session revalidation and prompts sign-in.
  activeAccess = complianceManager;
  await page.goto("/controls");
  await controlsTable(page).getByRole("checkbox", { name: initialControls[0]!.title }).check();
  await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialogAfterReload = page.getByRole("dialog", { name: "Reassign control owner" });
  await dialogAfterReload.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  response = { status: 401, json: { error: "sign_in_required" } };
  activeAccess = undefined;
  await dialogAfterReload.getByRole("button", { name: "Reassign 1 control", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
});

test("hides selection checkboxes and bulk reassign actions for control owners, administrators without program management, and reviewers", async ({ page }) => {
  await mockBaseWorkspace(page, () => controlOwner, () => [initialControls[0]!]);
  await page.goto("/controls");
  await expect(controlsTable(page).getByRole("link", { name: initialControls[0]!.title })).toBeVisible();
  await expect(page.getByRole("checkbox")).toHaveCount(0);
  await expect(page.getByRole("toolbar", { name: "Selected controls" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reassign owner", exact: true })).toHaveCount(0);

  for (const denied of [administratorOnly, reviewer]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockBaseWorkspace(page, () => denied, () => initialControls);
    await page.goto("/controls");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true }), denied.memberId).toBeVisible();
    await expect(page.getByRole("checkbox"), denied.memberId).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Reassign owner", exact: true }), denied.memberId).toHaveCount(0);
  }
});

test("selection toolbar and bulk reassign dialog stay accessible with no horizontal overflow across viewports", { tag: "@matrix" }, async ({ page }) => {
  await mockBaseWorkspace(page, () => complianceManager, () => initialControls);
  await page.goto("/controls");
  const list = controlsTable(page);
  await list.getByRole("checkbox", { name: initialControls[0]!.title }).check();
  await list.getByRole("checkbox", { name: initialControls[1]!.title }).check();

  const toolbar = page.getByRole("toolbar", { name: "Selected controls" });
  await expect(toolbar).toBeVisible();
  const isWide = (page.viewportSize()?.width ?? 1440) >= 640;
  if (isWide) {
    await expect(page.getByRole("searchbox", { name: "Search controls" })).toHaveCount(0);
  } else {
    await expect(page.getByRole("region", { name: "Bulk control actions" }).or(page.locator('[aria-label="Bulk control actions"]'))).toBeVisible();
  }

  const widthCheck = () => page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  const beforeDialog = await widthCheck();
  expect(beforeDialog.scrollWidth).toBeLessThanOrEqual(beforeDialog.clientWidth);
  const toolbarScan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(toolbarScan.violations.map(({ id }) => id)).toEqual([]);

  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await expect(dialog).toBeVisible();
  const withDialog = await widthCheck();
  expect(withDialog.scrollWidth).toBeLessThanOrEqual(withDialog.clientWidth);
  const dialogScan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(dialogScan.violations.map(({ id }) => id)).toEqual([]);
});
