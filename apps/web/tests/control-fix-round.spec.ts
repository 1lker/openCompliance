import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { EvidenceRequest } from "../src/controls/evidenceRequestTransport";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");
const asha = person("asha-assigned", "Asha Assigned");

function makeControl(overrides: Partial<Control> & Pick<Control, "id" | "title">): Control {
  return {
    objective: "Every production change receives independent peer review.",
    scope: "Production repositories",
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-03-01",
    reviewDueOn: "2027-03-01",
    reviewState: "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    evidenceCadence: "continuous_automated",
    createdByMemberId: priya.id,
    createdAt: "2026-06-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-11-01T09:00:00Z",
    ...overrides,
  };
}

function makeActivityEvent(overrides: {
  id: string;
  controlId: string;
  controlTitle: string;
  controlRevision: number;
  kind: string;
  recordedAt: string;
}) {
  return {
    id: overrides.id,
    recordedAt: overrides.recordedAt,
    kind: overrides.kind,
    memberId: priya.id,
    member: priya,
    controlId: overrides.controlId,
    controlRevision: overrides.controlRevision,
    controlTitle: overrides.controlTitle,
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
  };
}

async function mockControlRecordSubroutes(page: Page) {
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
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: 1, intervalMonthsMax: 95_676 },
      },
    }));
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/*/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/documents*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [],
        total: 0,
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      },
    }));
}

test("keeps the Controls register mounted across in-register URL updates without redundant session checks and gates cross-record navigation reads on session verification", async ({ page }) => {
  const first = makeControl({ id: "12", title: "Approve production releases" });
  const second = makeControl({
    id: "14",
    title: "Quarterly access review",
    applicability: "excluded",
    applicabilityRationale: "Covered by parent identity controls.",
  });
  const offPage = makeControl({ id: "99", title: "Off-page backup drill" });

  let sessionCalls = 0;
  let holdSession = false;
  let sessionRole: WorkspaceAccess["role"] = "operator";
  let releaseSession!: () => void;
  let heldSession = new Promise<void>((resolve) => { releaseSession = resolve; });
  let markSessionStarted!: () => void;
  let sessionStarted = new Promise<void>((resolve) => { markSessionStarted = resolve; });

  await page.route("**/api/session", async (route) => {
    sessionCalls += 1;
    if (holdSession) {
      markSessionStarted();
      await heldSession;
    }
    return route.fulfill({ json: { ...operator, role: sessionRole } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockControlRecordSubroutes(page);

  let controlListCalls = 0;
  let revisionCalls = 0;
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    controlListCalls += 1;
    const params = new URL(route.request().url()).searchParams;
    const q = params.get("q")?.trim().toLowerCase() ?? "";
    const applicability = params.get("applicability");
    const sort = params.get("sort");
    let controls = [first, second].filter((control) => {
      if (q && !control.title.toLowerCase().includes(q)) return false;
      if (applicability && control.applicability !== applicability) return false;
      return true;
    });
    if (sort === "title_asc") controls = [...controls].sort((a, b) => a.title.localeCompare(b.title));
    return route.fulfill({ json: { access: operator, controls, nextBefore: null, hasMore: false, owners: [priya] } });
  });
  await page.route("**/api/controls/*/revisions*", (route) => {
    revisionCalls += 1;
    const id = /\/api\/controls\/(\d+)\/revisions/.exec(route.request().url())?.[1];
    const target = id === offPage.id ? offPage : id === second.id ? second : first;
    return route.fulfill({ json: { access: operator, revisions: [target], nextBefore: null } });
  });

  try {
    await page.goto("/controls");
    await expect(page.getByRole("link", { name: first.title })).toBeVisible();
    const newControlButton = page.getByRole("button", { name: "New control", exact: true });
    await expect(newControlButton).toBeVisible();

    // Tag the New control DOM node so any unmount/remount clears the marker.
    await page.evaluate(() => {
      const button = document.getElementById("new-control") as (HTMLElement & { __stableNewControl?: boolean }) | null;
      if (button) button.__stableNewControl = true;
    });
    const sessionCallsAfterLoad = sessionCalls;

    // Search, filter, clear, and sort updates stay in-register without re-verifying the session or remounting New control.
    await page.getByRole("searchbox", { name: "Search controls" }).fill("access");
    await expect(page).toHaveURL(/[?&]q=access(?:&|$)/);
    await expect(page.getByRole("link", { name: second.title })).toBeVisible();

    await (await revealFilterCombobox(page, "Applicability")).click();
    await page.getByRole("option", { name: "Excluded", exact: true }).click();
    await expect(page).toHaveURL(/[?&]applicability=excluded(?:&|$)/);
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: "Clear filters", exact: true }).click();
    await expect(page).toHaveURL(/\/controls$/);

    await page.getByRole("button", { name: /^Sort: / }).click();
    await page.getByRole("menuitemradio", { name: "Title A–Z", exact: true }).click();
    await expect(page).toHaveURL(/[?&]sort=title_asc(?:&|$)/);

    expect(sessionCalls).toBe(sessionCallsAfterLoad);
    const stillMountedAfterFilters = await page.evaluate(() => {
      const button = document.getElementById("new-control") as (HTMLElement & { __stableNewControl?: boolean }) | null;
      return button?.__stableNewControl === true;
    });
    expect(stillMountedAfterFilters).toBe(true);

    // Stepping Next/Previous and closing the peek stay settled without redundant /api/session checks. The excluded
    // control's group starts folded; opened, the peek steps into it.
    await page.getByRole("button", { name: "Excluded and retired 1", exact: true }).click();
    await page.getByRole("link", { name: first.title }).click();
    await expect(page.getByRole("dialog", { name: first.title })).toBeVisible();
    await page.evaluate(() => {
      const button = document.getElementById("new-control") as (HTMLElement & { __stableNewControl?: boolean }) | null;
      if (button) button.__stableNewControl = true;
    });
    const sessionCallsAfterPeekOpen = sessionCalls;

    await page.getByRole("dialog", { name: first.title }).getByRole("button", { name: "Next", exact: true }).click();
    await expect(page.getByRole("dialog", { name: second.title })).toBeVisible();
    await page.getByRole("dialog", { name: second.title }).getByRole("button", { name: "Previous", exact: true }).click();
    await expect(page.getByRole("dialog", { name: first.title })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    expect(sessionCalls).toBe(sessionCallsAfterPeekOpen);
    const stillMountedAfterPeekStep = await page.evaluate(() => {
      const button = document.getElementById("new-control") as (HTMLElement & { __stableNewControl?: boolean }) | null;
      return button?.__stableNewControl === true;
    });
    expect(stillMountedAfterPeekStep).toBe(true);

    // Cross-record navigation back to /controls?peek=control:99 must wait for session verification before reading APIs.
    await page.goto("/controls?peek=control%3A99");
    const offPagePeek = page.getByRole("dialog", { name: offPage.title });
    await expect(offPagePeek).toBeVisible();
    await offPagePeek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL("/controls/99");
    await expect(page.getByRole("heading", { level: 1, name: offPage.title })).toBeVisible();

    controlListCalls = 0;
    revisionCalls = 0;
    holdSession = true;
    sessionRole = "reviewer";
    heldSession = new Promise<void>((resolve) => { releaseSession = resolve; });
    sessionStarted = new Promise<void>((resolve) => { markSessionStarted = resolve; });

    await page.goBack();
    await sessionStarted;
    await page.evaluate(() => new Promise((resolve) =>
      requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 0)))));
    expect(controlListCalls).toBe(0);
    expect(revisionCalls).toBe(0);

    holdSession = false;
    releaseSession();
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(controlListCalls).toBe(0);
    expect(revisionCalls).toBe(0);
  } finally {
    holdSession = false;
    releaseSession();
  }
});

test("keeps a just-saved revision visible during relist, adopts exact server order and page length with off-page peek retained, and merges newly assigned owners", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName], [omar.id, omar.displayName]]) }));

  // Part A: editing "Gamma" -> "Alpha" on sort=title_asc stays visible while relist is in flight, then adopts server order.
  const beta = makeControl({ id: "21", title: "Beta access review" });
  let gamma = makeControl({ id: "22", title: "Gamma key rotation" });
  let mode: "sorted-edit" | "thirty-row-create" | "owner-merge" = "sorted-edit";
  let holdRelist = false;
  let releaseRelist!: () => void;
  let heldRelist = new Promise<void>((resolve) => { releaseRelist = resolve; });
  let markRelistStarted!: () => void;
  let relistStarted = new Promise<void>((resolve) => { markRelistStarted = resolve; });

  const thirtyControls: Control[] = Array.from({ length: 30 }, (_, index) => {
    const num = String(index + 1).padStart(2, "0");
    return makeControl({ id: String(100 + index + 1), title: `Control ${num}` });
  });
  let thirtyListReads = 0;
  let offPageRevisionReads = 0;
  const unfilteredSeed = makeControl({ id: "41", title: "Change approval baseline", ownerMemberId: priya.id, owner: priya });

  await page.route(controlsPath, async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["CreateControl"];
      const { requestId: _r, workspaceId: _w, memberId: _m, ...definition } = body;
      const assignedOwner = definition.ownerMemberId === omar.id ? omar : priya;
      const created = makeControl({
        ...definition,
        id: mode === "thirty-row-create" ? "301" : "42",
        ownerMemberId: assignedOwner.id,
        owner: assignedOwner,
        revision: 1,
      });
      return route.fulfill({ status: 201, json: { access: operator, control: created } });
    }
    if (mode === "sorted-edit") {
      if (holdRelist) {
        markRelistStarted();
        await heldRelist;
      }
      const sorted = [beta, gamma].sort((a, b) => a.title.localeCompare(b.title));
      return route.fulfill({ json: { access: operator, controls: sorted, nextBefore: null, hasMore: false, owners: [priya] } });
    }
    if (mode === "thirty-row-create") {
      // Counts the reads of the first page; the later pages are read to group the register by health.
      if (!new URL(route.request().url()).searchParams.has("page")) thirtyListReads += 1;
      return route.fulfill({
        json: { access: operator, controls: thirtyControls, nextBefore: "130", hasMore: true, owners: [priya] },
      });
    }
    return route.fulfill({
      json: { access: operator, controls: [unfilteredSeed], nextBefore: null, hasMore: false, owners: [priya] },
    });
  });

  await page.route("**/api/controls/*/revisions*", (route) => {
    if (route.request().method() === "GET") {
      offPageRevisionReads += 1;
      return route.fulfill({ json: { access: operator, revisions: [gamma], nextBefore: null } });
    }
    const body = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    const { requestId: _r, workspaceId: _w, memberId: _m, expectedRevision, ...definition } = body;
    gamma = { ...gamma, ...definition, revision: expectedRevision + 1 };
    return route.fulfill({ status: 201, json: { access: operator, control: gamma } });
  });

  try {
    await page.goto("/controls?sort=title_asc");
    const table = page.getByRole("table", { name: "Control definitions" });
    await expect(table.getByRole("link")).toHaveText(["Beta access review", "Gamma key rotation"]);

    await table.getByRole("link", { name: "Gamma key rotation" }).click();
    await page.getByRole("dialog", { name: "Gamma key rotation" }).getByRole("button", { name: "Actions for Gamma key rotation", exact: true }).click();
    await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
    const editForm = page.getByRole("dialog", { name: "Edit control" });
    await editForm.getByLabel("Title").fill("Alpha key rotation");

    holdRelist = true;
    heldRelist = new Promise<void>((resolve) => { releaseRelist = resolve; });
    relistStarted = new Promise<void>((resolve) => { markRelistStarted = resolve; });
    await editForm.getByRole("button", { name: "Save changes", exact: true }).click();
    await relistStarted;
    await expect(editForm).toHaveCount(0);

    // Just-saved revision must remain visible in the table while relist is still in flight.
    await expect(table.getByRole("link", { name: "Alpha key rotation" })).toBeVisible();

    // Once relist succeeds, the table adopts the server's exact sorted order.
    holdRelist = false;
    releaseRelist();
    await expect(table.getByRole("link")).toHaveText(["Alpha key rotation", "Beta access review"]);

    // Part B: creating a control on a full 30-row sorted view keeps exactly 30 rows while retaining the off-page peek.
    mode = "thirty-row-create";
    thirtyListReads = 0;
    offPageRevisionReads = 0;
    await page.goto("/controls?sort=title_asc");
    await expect(table.getByRole("link")).toHaveCount(30);

    await page.getByRole("button", { name: "New control", exact: true }).click();
    const createForm = page.getByRole("dialog", { name: "New control" });
    await createForm.getByLabel("Title").fill("Zebra fallback control");
    await createForm.getByLabel("Objective").fill("Verify fallback recovery drills.");
    await createForm.getByLabel("Scope").fill("Production backup clusters");
    await expect(chosenPerson(createForm, "Control owner")).toHaveText(priya.displayName);
    await createForm.getByLabel("Next review date").fill("2027-04-01");
    await createForm.getByRole("button", { name: "Save control", exact: true }).click();

    await expect(notifications(page).getByText("Control saved.")).toBeVisible();
    await expect.poll(() => thirtyListReads).toBe(2);
    await expect(page.getByRole("dialog", { name: "Zebra fallback control" })).toBeVisible();
    await expect(table.getByRole("link")).toHaveCount(30);
    await expect(table.getByRole("link", { name: "Zebra fallback control" })).toHaveCount(0);
    expect(offPageRevisionReads).toBe(0);

    // Part C: creating a control assigned to a member not previously in owners merges them into the Owner filter.
    mode = "owner-merge";
    await page.goto("/controls");
    await expect(table.getByRole("link", { name: unfilteredSeed.title })).toBeVisible();

    const ownerFilter = page.getByRole("combobox", { name: "Owner" });
    await ownerFilter.click();
    await expect(page.getByRole("option", { name: priya.displayName, exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: omar.displayName, exact: true })).toHaveCount(0);
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: "New control", exact: true }).click();
    const ownerForm = page.getByRole("dialog", { name: "New control" });
    await ownerForm.getByLabel("Title").fill("Database encryption rotation");
    await ownerForm.getByLabel("Objective").fill("Rotate encryption keys annually.");
    await ownerForm.getByLabel("Scope").fill("Primary databases");
    await expect(chosenPerson(ownerForm, "Control owner")).toHaveText(priya.displayName);
    await ownerForm.getByRole("button", { name: "Clear selection" }).click();
    const newOwnerField = ownerForm.getByRole("combobox", { name: "Control owner" });
    await newOwnerField.click();
    await page.getByRole("option", { name: /^Omar Haddad/ }).click();
    await expect(chosenPerson(ownerForm, "Control owner")).toHaveText(omar.displayName);
    await ownerForm.getByLabel("Next review date").fill("2027-05-01");
    await ownerForm.getByRole("button", { name: "Save control", exact: true }).click();

    await expect(page.getByRole("dialog", { name: "Database encryption rotation" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await ownerFilter.click();
    await expect(page.getByRole("option", { name: omar.displayName, exact: true })).toBeVisible();
  } finally {
    holdRelist = false;
    releaseRelist();
  }
});

test("pages through server-filtered control activity and keeps loaded rows under Retry on a failed page turn", async ({ page }) => {
  const control = makeControl({ id: "12", title: "Approve production releases", revision: 2 });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockControlRecordSubroutes(page);
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));

  let failPageThree = true;
  await page.route("**/api/workspace/activity*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) {
      return route.fulfill({
        json: {
          access: operator,
          events: [
            makeActivityEvent({
              id: "501",
              controlId: control.id,
              controlTitle: control.title,
              controlRevision: 2,
              kind: "control_revised",
              recordedAt: "2026-12-03T10:00:00Z",
            }),
          ],
          nextBefore: "501",
        },
      });
    }
    if (before === "501") {
      return route.fulfill({
        json: {
          access: operator,
          events: [
            makeActivityEvent({
              id: "450",
              controlId: control.id,
              controlTitle: control.title,
              controlRevision: 2,
              kind: "control_revised",
              recordedAt: "2026-12-02T10:00:00Z",
            }),
          ],
          nextBefore: "450",
        },
      });
    }
    if (before === "450") {
      if (failPageThree) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({
        json: {
          access: operator,
          events: [
            makeActivityEvent({
              id: "350",
              controlId: control.id,
              controlTitle: control.title,
              controlRevision: 1,
              kind: "control_created",
              recordedAt: "2026-12-01T10:00:00Z",
            }),
          ],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
  });

  await page.goto("/controls/12?tab=activity");
  const activity = page.getByRole("region", { name: "Control activity", exact: true });
  await expect(activity).toBeVisible();

  // Page 1 holds this control's newest event and the server says older pages exist.
  const table = activity.getByRole("table");
  await expect(table).toContainText("3 Dec 2026");
  const pagination = activity.getByRole("navigation", { name: "Control activity pages" });
  const nextButton = pagination.getByRole("button", { name: /next/i });
  await expect(nextButton).toBeEnabled();

  // Page 2 replaces page 1's rows.
  await nextButton.click();
  await expect(table).toContainText("2 Dec 2026");
  await expect(table).not.toContainText("3 Dec 2026");

  // Page 3 fails: page 2's loaded rows remain visible under a banner with Retry.
  await nextButton.click();
  const retryButton = activity.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(table).toContainText("2 Dec 2026");

  // Retrying loads page 3 and clears the failure banner.
  failPageThree = false;
  await retryButton.click();
  await expect(table).toContainText("1 Dec 2026");
  await expect(retryButton).toHaveCount(0);
});

test("reloads a stale control revision from the peek Request evidence drawer and retries in place", async ({ page }) => {
  const rev1 = makeControl({ id: "12", title: "Approve production releases", revision: 1 });
  const rev2 = makeControl({
    id: "12",
    title: "Approve production changes",
    revision: 2,
    revisedAt: "2026-12-03T11:00:00Z",
  });
  let current = rev1;
  let revisionReads = 0;
  const requestWrites: components["schemas"]["CreateEvidenceRequest"][] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[asha.id, asha.displayName]]) }));
  await page.route(controlsPath, (route) =>
    route.fulfill({ json: { access: operator, controls: [current], nextBefore: null, hasMore: false, owners: [priya] } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    revisionReads += 1;
    const revisions = current.revision > rev1.revision ? [current, rev1] : [rev1];
    return route.fulfill({ json: { access: operator, revisions, nextBefore: null } });
  });
  await page.route("**/api/controls/12/evidence-requests*", (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { access: operator, requests: [], nextBefore: null } });
    }
    const body = route.request().postDataJSON() as components["schemas"]["CreateEvidenceRequest"];
    requestWrites.push(body);
    if (body.expectedRevision === 1) {
      current = rev2;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    const created: EvidenceRequest = {
      id: "77",
      controlId: rev2.id,
      controlRevision: rev2.revision,
      controlTitle: rev2.title,
      prompt: body.prompt,
      assigneeMemberId: body.assigneeMemberId,
      assigneeActive: true,
      assignee: asha,
      dueOn: body.dueOn,
      requestedAt: "2026-12-04T09:00:00Z",
      requestedByMemberId: operator.memberId,
      requestedBy: priya,
      status: "open",
      overdue: false,
      submission: null,
    };
    return route.fulfill({ status: 201, json: { access: operator, request: created } });
  });

  await page.goto("/controls");
  const table = page.getByRole("table", { name: "Control definitions" });
  await table.getByRole("link", { name: rev1.title }).click();
  const peek = page.getByRole("dialog", { name: rev1.title });
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: `Actions for ${rev1.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Request evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(drawer).toContainText("Revision 1");

  const assigneeField = drawer.getByRole("combobox", { name: /^Assignee\b/ });
  await assigneeField.click();
  await page.getByRole("option", { name: /^Asha Assigned/ }).click();
  await expect(chosenPerson(drawer, "Assignee")).toHaveText(asha.displayName);
  const promptText = "Attach signed change approval ticket.";
  await drawer.getByLabel("Evidence requested").fill(promptText);
  await drawer.getByLabel("Due date (UTC)").fill("2027-02-15");

  const sendButton = drawer.getByRole("button", { name: "Send request", exact: true });
  await sendButton.click();

  // 409 revision_changed exposes an in-place reload action and keeps the operator's draft intact.
  const reloadButton = drawer.getByRole("button", { name: /reload/i });
  await expect(reloadButton).toBeVisible();
  await expect(sendButton).toBeDisabled();
  await expect(drawer.getByLabel("Evidence requested")).toHaveValue(promptText);
  expect(revisionReads).toBe(0);

  // Reloading updates the drawer in place to revision 2 while preserving the entered request fields.
  await reloadButton.click();
  await expect.poll(() => revisionReads).toBe(1);
  await expect(drawer).toContainText(rev2.title);
  await expect(drawer).toContainText("Revision 2");
  await expect(drawer.getByLabel("Evidence requested")).toHaveValue(promptText);
  await expect(sendButton).toBeEnabled();

  // Retrying sends expectedRevision: 2 and updates both the peek and register row without reloading the tab.
  await sendButton.click();
  await expect(notifications(page).getByText("Evidence request sent.", { exact: true })).toBeVisible();
  await expect(drawer).toHaveCount(0);
  expect(requestWrites.map(({ expectedRevision }) => expectedRevision)).toEqual([1, 2]);

  const updatedPeek = page.getByRole("dialog", { name: rev2.title });
  await expect(updatedPeek).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(updatedPeek).toHaveCount(0);
  await expect(table.getByRole("link", { name: rev2.title })).toBeVisible();
});
