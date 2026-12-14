import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";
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
    groups: { overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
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

function openNavigation(page: Page): Locator {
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

test("program management reassigns multiple controls, retries with the same requestId, refreshes list and peek, and invalidates My work and Setup checklist", async ({ page }) => {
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

  await openNavigation(page).getByRole("link", { name: "Controls", exact: true }).click();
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
  await expect(page.getByRole("searchbox", { name: "Search controls" })).toHaveCount(0);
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
  await openNavigation(page).getByRole("link", { name: "Home", exact: true }).click();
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

  // Submit stays disabled until an owner is chosen and sends no POST.
  const submit = dialog.getByRole("button", { name: "Reassign 1 control", exact: true });
  await expect(submit).toBeDisabled();
  await expect(dialog.getByText("Choose a new owner.")).toBeVisible();
  expect(postCount).toBe(0);

  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Priya Shah/ }).click();
  await expect(submit).toBeEnabled();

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

// One bulk action takes 1 to 30 controls (`batch_ids` in `control_register/revisions.rs`).
const BULK_ACTION_LIMIT = 30;

function numberedControls(prefix: string, count: number, firstId: number): Control[] {
  return Array.from({ length: count }, (_, index) => makeControl({
    id: String(firstId - index),
    title: `${prefix} ${index + 1}`,
    ownerMemberId: priya.id,
    owner: priya,
  }));
}

function bulkToolbar(page: Page): Locator {
  return page.getByRole("toolbar", { name: "Selected controls" });
}

/** A row's checkbox by its whole name, so `Page one control 1` is not also `Page one control 10`. */
function rowBox(list: Locator, title: string, number: number): Locator {
  return list.getByRole("checkbox", { name: `Select ${title} ${number}`, exact: true });
}

function pager(page: Page): Locator {
  return page.getByRole("navigation", { name: "Controls pages" });
}

/** The register answers page 1 and page 2 of a list that runs longer than one page. */
async function routeTwoPages(page: Page, pageOne: Control[], pageTwo: Control[]) {
  await page.route(controlsPath, (route) => {
    const onPageTwo = new URL(route.request().url()).searchParams.get("page") === "2";
    return route.fulfill({
      json: { access: complianceManager, controls: onPageTwo ? pageTwo : pageOne, nextBefore: null, hasMore: !onPageTwo, owners: [priya, omar] },
    });
  });
}

async function reassignTo(page: Page, ownerName: RegExp) {
  await bulkToolbar(page).getByRole("button", { name: "Reassign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Reassign control owner" });
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: ownerName }).click();
  return dialog;
}

test("Select all takes no more controls than one bulk action does when a new control makes the page longer", async ({ page }) => {
  const page30 = numberedControls("Quarterly control", BULK_ACTION_LIMIT, 100);
  const created = makeControl({ id: "101", title: "Rotate break-glass credentials", ownerMemberId: priya.id, owner: priya });
  const writes: ReassignRequest[] = [];
  let createdWritten = false;
  let readsAfterCreate = 0;
  let releaseRelist = () => {};
  const relistHeld = new Promise<void>((resolve) => { releaseRelist = resolve; });

  await mockBaseWorkspace(page, () => complianceManager, () => page30);
  // The server reads the page again after a create; until that answer arrives the new control sits above the 30 listed ones.
  await page.route(controlsPath, async (route) => {
    if (route.request().method() === "POST") {
      createdWritten = true;
      return route.fulfill({ status: 201, json: { access: complianceManager, control: created } });
    }
    if (createdWritten) {
      readsAfterCreate += 1;
      if (readsAfterCreate === 1) await relistHeld;
    }
    return route.fulfill({
      json: { access: complianceManager, controls: createdWritten ? [created, ...page30.slice(0, -1)] : page30, nextBefore: null, hasMore: false, owners: [priya, omar] },
    });
  });
  await page.route("**/api/controls/*/revisions*", (route) => route.fulfill({
    json: { access: complianceManager, revisions: [created], nextBefore: null },
  }));
  await page.route(reassignPath, (route) => {
    const body = route.request().postDataJSON() as ReassignRequest;
    writes.push(body);
    if (body.controlIds.length > BULK_ACTION_LIMIT) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    return route.fulfill({
      status: 201,
      json: { access: complianceManager, updated: body.controlIds.map((id) => ({ id, revision: 2 })), skipped: [] },
    });
  });

  await page.goto("/controls");
  const list = controlsTable(page);
  await expect(list.getByRole("link", { name: "Quarterly control 1", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel("Title").fill(created.title);
  await form.getByLabel("Objective").fill(created.objective);
  await form.getByLabel("Scope").fill(created.scope);
  await form.getByLabel("Next review date").fill(created.nextReviewOn!);
  await form.getByRole("button", { name: "Save control" }).click();
  await expect(notifications(page).getByText("Control saved.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(list.getByRole("link", { name: created.title, exact: true })).toBeVisible();
  await expect(list.getByRole("link", { name: "Quarterly control 30", exact: true })).toBeVisible();

  // The page holds one control more than the limit, so select-all takes all but one and reads mixed.
  const header = list.getByRole("checkbox", { name: "Select all rows" });
  await header.click();
  await expect(bulkToolbar(page).getByText(`${BULK_ACTION_LIMIT} selected, the most at once`)).toBeVisible();
  await expect(list.getByRole("checkbox", { name: "Select Quarterly control 30" })).toBeDisabled();
  await expect(list.getByRole("checkbox", { name: "Select Quarterly control 30" })).not.toBeChecked();
  await expect(header).toBeChecked({ indeterminate: true });
  await expect(header).toBeDisabled();

  const dialog = await reassignTo(page, /^Omar Haddad/);
  await dialog.getByRole("button", { name: `Reassign ${BULK_ACTION_LIMIT} controls`, exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText(`${BULK_ACTION_LIMIT} controls reassigned.`)).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]!.controlIds).toHaveLength(BULK_ACTION_LIMIT);
  expect(writes[0]!.controlIds).not.toContain("71");
  releaseRelist();
});

test("a bulk change that leaves controls unchanged shows its notice where the user is", async ({ page }) => {
  const rows = numberedControls("Quarterly control", BULK_ACTION_LIMIT, 100);
  await mockBaseWorkspace(page, () => complianceManager, () => rows);
  await page.route(reassignPath, (route) => {
    const body = route.request().postDataJSON() as ReassignRequest;
    return route.fulfill({
      status: 201,
      json: { access: complianceManager, updated: [], skipped: body.controlIds.map((id) => ({ id, reason: "unchanged" })) },
    });
  });

  await page.goto("/controls");
  const list = controlsTable(page);
  const lastRow = list.getByRole("checkbox", { name: "Select Quarterly control 30" });
  await lastRow.scrollIntoViewIfNeeded();
  await lastRow.check();
  const dialog = await reassignTo(page, /^Priya Shah/);
  await dialog.getByRole("button", { name: "Reassign 1 control", exact: true }).click();
  await expect(dialog).toHaveCount(0);

  const notice = page.getByRole("status").filter({ hasText: "Quarterly control 30" });
  await expect(notice).toBeVisible();
  await expect(notice).toBeInViewport();
});

test("Shift-click selects every control between two checkboxes without selecting text", { tag: ["@webkit"] }, async ({ page }) => {
  const rows = numberedControls("Page one control", 6, 60);
  await mockBaseWorkspace(page, () => complianceManager, () => rows);

  await page.goto("/controls");
  const list = controlsTable(page);
  await list.getByRole("checkbox", { name: "Select Page one control 2" }).check();
  await list.getByRole("checkbox", { name: "Select Page one control 5" }).click({ modifiers: ["Shift"] });

  for (const [index, selected] of [false, true, true, true, true, false].entries()) {
    const box = list.getByRole("checkbox", { name: `Select Page one control ${index + 1}` });
    await (selected ? expect(box).toBeChecked() : expect(box).not.toBeChecked());
  }
  await expect(bulkToolbar(page).getByText("4 selected")).toBeVisible();
  expect(await page.evaluate(() => window.getSelection()?.toString() ?? "")).toBe("");

  // Shift-clicking a checked box clears the rows from the one last clicked to it.
  await list.getByRole("checkbox", { name: "Select Page one control 3" }).click({ modifiers: ["Shift"] });
  await expect(bulkToolbar(page).getByText("1 selected")).toBeVisible();
  await expect(list.getByRole("checkbox", { name: "Select Page one control 2" })).toBeChecked();
  for (const number of [3, 4, 5]) {
    await expect(list.getByRole("checkbox", { name: `Select Page one control ${number}` })).not.toBeChecked();
  }
});

test("the selection follows the user across pages and searches until it is cleared or used", async ({ page }) => {
  const pageOne = numberedControls("Page one control", 3, 60);
  const pageTwo = numberedControls("Page two control", 2, 50);
  const writes: ReassignRequest[] = [];
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await page.route(controlsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const onPageTwo = params.get("page") === "2";
    const searching = params.has("q");
    return route.fulfill({
      json: {
        access: complianceManager,
        controls: searching ? pageTwo : onPageTwo ? pageTwo : pageOne,
        nextBefore: null,
        hasMore: !onPageTwo && !searching,
        owners: [priya, omar],
      },
    });
  });
  await page.route(reassignPath, (route) => {
    const body = route.request().postDataJSON() as ReassignRequest;
    writes.push(body);
    return route.fulfill({
      status: 201,
      json: { access: complianceManager, updated: body.controlIds.map((id) => ({ id, revision: 2 })), skipped: [] },
    });
  });

  await page.goto("/controls");
  const list = controlsTable(page);
  await list.getByRole("checkbox", { name: "Select Page one control 2" }).check();
  await expect(bulkToolbar(page).getByText("1 selected")).toBeVisible();

  await page.getByRole("navigation", { name: "Controls pages" }).getByRole("link", { name: /next/i }).click();
  await expect(list.getByRole("link", { name: "Page two control 1", exact: true })).toBeVisible();
  await expect(bulkToolbar(page).getByText("1 selected")).toBeVisible();
  await list.getByRole("checkbox", { name: "Select Page two control 1" }).check();
  await expect(bulkToolbar(page).getByText("2 selected")).toBeVisible();

  // On a short, zoomed screen the filters stay beside the bulk bar, so the search can change under a selection.
  await page.setViewportSize({ width: 720, height: 450 });
  await page.getByRole("searchbox", { name: "Search controls" }).fill("Page two");
  await expect(page).toHaveURL(/[?&]q=Page(?:\+|%20)two(?:&|$)/);
  await expect(bulkToolbar(page).getByText("2 selected")).toBeVisible();
  await expect(list.getByRole("checkbox", { name: "Select Page two control 1" })).toBeChecked();
  await expect(list.getByRole("checkbox", { name: "Select Page two control 2" })).not.toBeChecked();

  const dialog = await reassignTo(page, /^Omar Haddad/);
  await expect(dialog.getByText("Choose a new owner for 2 selected controls.")).toBeVisible();
  await dialog.getByRole("button", { name: "Reassign 2 controls", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect([...writes[0]!.controlIds].sort()).toEqual(["50", "59"]);
  await expect(bulkToolbar(page)).toHaveCount(0);
});

test("Unselect all clears a selection that spans pages", async ({ page }) => {
  const pageOne = numberedControls("Page one control", 3, 60);
  const pageTwo = numberedControls("Page two control", 2, 50);
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await page.route(controlsPath, (route) => {
    const onPageTwo = new URL(route.request().url()).searchParams.get("page") === "2";
    return route.fulfill({
      json: { access: complianceManager, controls: onPageTwo ? pageTwo : pageOne, nextBefore: null, hasMore: !onPageTwo, owners: [priya, omar] },
    });
  });

  await page.goto("/controls");
  const list = controlsTable(page);
  await list.getByRole("checkbox", { name: "Select Page one control 1" }).check();
  await page.getByRole("navigation", { name: "Controls pages" }).getByRole("link", { name: /next/i }).click();
  await list.getByRole("checkbox", { name: "Select Page two control 2" }).check();
  await expect(bulkToolbar(page).getByText("2 selected")).toBeVisible();

  await bulkToolbar(page).getByRole("button", { name: "Unselect all" }).click();
  await expect(bulkToolbar(page)).toHaveCount(0);
  await page.getByRole("navigation", { name: "Controls pages" }).getByRole("link", { name: /previous/i }).click();
  await expect(list.getByRole("link", { name: "Page one control 1", exact: true })).toBeVisible();
  await expect(list.getByRole("checkbox", { name: "Select Page one control 1" })).not.toBeChecked();
});

test("select-all in the header is unchecked and disabled over a page the limit leaves no room on", async ({ page }) => {
  const pageOne = numberedControls("Page one control", BULK_ACTION_LIMIT, 200);
  const pageTwo = numberedControls("Page two control", 5, 100);
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await routeTwoPages(page, pageOne, pageTwo);

  await page.goto("/controls");
  const list = controlsTable(page);
  const header = list.getByRole("checkbox", { name: "Select all rows" });
  await expect(list.getByRole("link", { name: "Page one control 1", exact: true })).toBeVisible();
  await expect(header).not.toBeChecked();
  await expect(header).toBeEnabled();

  await header.check();
  await expect(bulkToolbar(page).getByText(`${BULK_ACTION_LIMIT} selected, the most at once`)).toBeVisible();
  await expect(header).toBeChecked();
  await expect(header).toBeEnabled();
  // The header stays where the keyboard is while its state changes.
  await expect(header).toBeFocused();
  await page.keyboard.press("Space");
  await expect(bulkToolbar(page)).toHaveCount(0);
  await expect(header).not.toBeChecked();
  await page.keyboard.press("Space");
  await expect(header).toBeChecked();

  await pager(page).getByRole("link", { name: /next/i }).click();
  await expect(list.getByRole("link", { name: "Page two control 1", exact: true })).toBeVisible();
  await expect(bulkToolbar(page).getByText(`${BULK_ACTION_LIMIT} selected, the most at once`)).toBeVisible();
  await expect(rowBox(list, "Page two control", 1)).toBeDisabled();
  await expect(header).not.toBeChecked();
  await expect(header).not.toBeChecked({ indeterminate: true });
  await expect(header).toBeDisabled();

  // Back where the selection is, the header clears it.
  await pager(page).getByRole("link", { name: /previous/i }).click();
  await expect(list.getByRole("link", { name: "Page one control 1", exact: true })).toBeVisible();
  await expect(header).toBeChecked();
  await header.uncheck();
  await expect(bulkToolbar(page)).toHaveCount(0);
  await expect(header).not.toBeChecked();
  await expect(header).toBeEnabled();
});

test("select-all in the header reads mixed over a page the selection only partly fills, and is disabled at the limit", { tag: ["@webkit"] }, async ({ page }) => {
  const pageOne = numberedControls("Page one control", BULK_ACTION_LIMIT, 200);
  const pageTwo = numberedControls("Page two control", BULK_ACTION_LIMIT, 100);
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await routeTwoPages(page, pageOne, pageTwo);

  await page.goto("/controls");
  const list = controlsTable(page);
  const header = list.getByRole("checkbox", { name: "Select all rows" });
  await rowBox(list, "Page one control", 1).check();
  await rowBox(list, "Page one control", 20).click({ modifiers: ["Shift"] });
  await expect(bulkToolbar(page).getByText("20 selected", { exact: true })).toBeVisible();
  await expect(header).toBeChecked({ indeterminate: true });
  await expect(header).toBeEnabled();

  // The header takes the 10 rows the limit leaves; the other 20 on the page stay unchecked and disabled.
  await pager(page).getByRole("link", { name: /next/i }).click();
  await expect(list.getByRole("link", { name: "Page two control 1", exact: true })).toBeVisible();
  await expect(header).not.toBeChecked();
  await expect(header).not.toBeChecked({ indeterminate: true });
  await expect(header).toBeEnabled();
  await header.click();
  await expect(bulkToolbar(page).getByText(`${BULK_ACTION_LIMIT} selected, the most at once`)).toBeVisible();
  await expect(rowBox(list, "Page two control", 10)).toBeChecked();
  await expect(rowBox(list, "Page two control", 11)).not.toBeChecked();
  await expect(rowBox(list, "Page two control", 11)).toBeDisabled();
  await expect(header).toBeChecked({ indeterminate: true });
  await expect(header).toBeDisabled();

  await pager(page).getByRole("link", { name: /previous/i }).click();
  await expect(list.getByRole("link", { name: "Page one control 1", exact: true })).toBeVisible();
  await expect(header).toBeChecked({ indeterminate: true });
  await expect(header).toBeDisabled();

  // One row below the limit and the header can add again.
  await rowBox(list, "Page one control", 20).uncheck();
  await expect(bulkToolbar(page).getByText("29 selected", { exact: true })).toBeVisible();
  await expect(header).toBeChecked({ indeterminate: true });
  await expect(header).toBeEnabled();
});

test("a Shift-click range selects only as many controls as the limit leaves", { tag: ["@webkit"] }, async ({ page }) => {
  const pageOne = numberedControls("Page one control", BULK_ACTION_LIMIT, 200);
  const pageTwo = numberedControls("Page two control", BULK_ACTION_LIMIT, 100);
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await routeTwoPages(page, pageOne, pageTwo);

  await page.goto("/controls");
  const list = controlsTable(page);
  await rowBox(list, "Page one control", 1).check();
  await rowBox(list, "Page one control", 20).click({ modifiers: ["Shift"] });
  await expect(bulkToolbar(page).getByText("20 selected", { exact: true })).toBeVisible();

  await pager(page).getByRole("link", { name: /next/i }).click();
  await expect(list.getByRole("link", { name: "Page two control 1", exact: true })).toBeVisible();
  await rowBox(list, "Page two control", 1).check();
  await rowBox(list, "Page two control", 20).click({ modifiers: ["Shift"] });

  await expect(bulkToolbar(page).getByText(`${BULK_ACTION_LIMIT} selected, the most at once`)).toBeVisible();
  for (const number of [1, 2, 10]) {
    await expect(rowBox(list, "Page two control", number)).toBeChecked();
  }
  for (const number of [11, 15, 20]) {
    const box = rowBox(list, "Page two control", number);
    await expect(box).not.toBeChecked();
    await expect(box).toBeDisabled();
  }
});

test("Shift+Space selects, and clears, every control between two checkboxes", { tag: ["@webkit"] }, async ({ page }) => {
  const rows = numberedControls("Page one control", 6, 60);
  await mockBaseWorkspace(page, () => complianceManager, () => rows);

  await page.goto("/controls");
  const list = controlsTable(page);
  const row = (number: number) => rowBox(list, "Page one control", number);
  await expect(row(1)).toBeVisible();

  await row(2).focus();
  await page.keyboard.press("Space");
  await expect(row(2)).toBeChecked();
  await row(5).focus();
  await page.keyboard.press("Shift+Space");
  for (const [index, selected] of [false, true, true, true, true, false].entries()) {
    await (selected ? expect(row(index + 1)).toBeChecked() : expect(row(index + 1)).not.toBeChecked());
  }
  await expect(bulkToolbar(page).getByText("4 selected")).toBeVisible();

  // Shift+Space on a checked checkbox clears the rows from the one last toggled to it.
  await row(3).focus();
  await page.keyboard.press("Shift+Space");
  await expect(bulkToolbar(page).getByText("1 selected")).toBeVisible();
  await expect(row(2)).toBeChecked();
  for (const number of [3, 4, 5]) await expect(row(number)).not.toBeChecked();
});

test("a key typed as the search sends the register back to page 1 is kept", async ({ page }) => {
  const pageOne = numberedControls("Alpha control", 3, 60);
  const pageTwo = numberedControls("Beta control", 2, 50);
  const queries: string[] = [];
  await mockBaseWorkspace(page, () => complianceManager, () => pageOne);
  await page.route(controlsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const query = params.get("q");
    if (query) queries.push(query);
    const onPageTwo = !query && params.get("page") === "2";
    return route.fulfill({
      json: { access: complianceManager, controls: onPageTwo ? pageTwo : pageOne, nextBefore: null, hasMore: !query && !onPageTwo, owners: [priya, omar] },
    });
  });
  // The second key arrives in the moment the address changes to page 1, before the register has taken the new page.
  await page.addInitScript(() => {
    const replaceState = history.replaceState;
    let typed = false;
    history.replaceState = function (this: History, ...args: Parameters<History["replaceState"]>) {
      replaceState.apply(this, args);
      const box = document.activeElement;
      if (typed || !(box instanceof HTMLInputElement) || new URL(location.href).searchParams.get("q") !== "a") return;
      typed = true;
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(box, `${box.value}b`);
      box.dispatchEvent(new Event("input", { bubbles: true }));
    };
  });

  await page.goto("/controls");
  await pager(page).getByRole("link", { name: /next/i }).click();
  await expect(controlsTable(page).getByRole("link", { name: "Beta control 1", exact: true })).toBeVisible();
  const search = page.getByRole("searchbox", { name: "Search controls" });
  await search.press("a");

  await expect(page).toHaveURL(/[?&]q=ab(?:&|$)/);
  await expect(search).toHaveValue("ab");
  await expect.poll(() => queries).toContain("ab");
});

test("the selection is dropped when the session changes to another member", async ({ page }) => {
  const rows = numberedControls("Page one control", 3, 60);
  const dana: WorkspaceAccess = { ...complianceManager, memberId: "dana" };
  let active: WorkspaceAccess = complianceManager;
  await mockBaseWorkspace(page, () => active, () => rows);
  await page.route(reassignPath, (route) => route.fulfill({ status: 403, json: { error: "forbidden" } }));

  await page.goto("/controls");
  const list = controlsTable(page);
  await rowBox(list, "Page one control", 1).check();
  await rowBox(list, "Page one control", 2).check();
  await expect(bulkToolbar(page).getByText("2 selected")).toBeVisible();

  // The refusal makes the app read the session again, and another member answers.
  const dialog = await reassignTo(page, /^Omar Haddad/);
  active = dana;
  await dialog.getByRole("button", { name: "Reassign 2 controls", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(bulkToolbar(page)).toHaveCount(0);
  await expect(rowBox(list, "Page one control", 1)).not.toBeChecked();
  await expect(rowBox(list, "Page one control", 2)).not.toBeChecked();
});
