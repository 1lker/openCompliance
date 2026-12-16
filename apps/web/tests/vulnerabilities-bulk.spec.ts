import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Vulnerability, VulnerabilityDetail, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { expectOneToastOnly } from "./support/toast";

type OwnerRequest = {
  workspaceId: string;
  memberId: string;
  requestId: string;
  vulnerabilityIds: string[];
  ownerMemberId: string;
};
type StatusRequest = Omit<OwnerRequest, "ownerMemberId"> & { status: string };

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

function makeVulnerability(overrides: Partial<Vulnerability> & Pick<Vulnerability, "id" | "title">): Vulnerability {
  return {
    source: "manual",
    description: "",
    affectedScopeId: null,
    affectedScope: null,
    severity: "high",
    severityScale: "qualitative",
    cvssScore: null,
    cvssVector: null,
    foundAt: "2026-11-01",
    dueDate: "2027-02-01",
    policyDaysAtRecording: 90,
    ownerMemberId: priya.id,
    owner: priya,
    ownerActive: true,
    status: "open",
    timeliness: "within_deadline",
    closedTimeliness: null,
    everClosedLate: false,
    closedAt: null,
    closedByMemberId: null,
    closedBy: null,
    closureEvidenceNote: null,
    closureEvidenceReference: null,
    closureEvidenceDocumentId: null,
    closureEvidenceDocumentTitle: null,
    closureScanBatchId: null,
    references: [],
    scannerName: null,
    externalKey: null,
    importBatchId: null,
    acceptance: null,
    acceptanceExpired: false,
    falsePositiveProposal: null,
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: priya.id,
    createdBy: priya,
    updatedAt: "2026-11-01T09:00:00Z",
    updatedByMemberId: priya.id,
    updatedBy: priya,
    ...overrides,
  };
}

const gateway = makeVulnerability({ id: "104", title: "Outdated TLS library on the payments gateway" });
const billing = makeVulnerability({ id: "103", title: "Missing CSRF token on billing settings", status: "in_progress" });
const staging = makeVulnerability({
  id: "102",
  title: "Legacy cipher suite on the staging load balancer",
  ownerMemberId: omar.id,
  owner: omar,
});
const patched = makeVulnerability({
  id: "101",
  title: "Weak password rule on the support portal",
  status: "fixed",
  timeliness: "on_time",
  closedTimeliness: "on_time",
  closedAt: "2026-11-20T10:00:00Z",
  closedByMemberId: priya.id,
  closedBy: priya,
  closureEvidenceNote: "Rule tightened and verified.",
});

const summary: VulnerabilitySummary = {
  total: 4,
  open: 2,
  inProgress: 1,
  openPastDue: 0,
  fixedOnTime: 1,
  fixedLate: 0,
  accepted: 0,
  falsePositive: 0,
};

async function mockWorkspace(page: Page, access: WorkspaceAccess, getList: () => Vulnerability[]) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, vulnerabilities: getList(), nextBefore: null, hasMore: false, summary } }),
  );
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(access, [[priya.id, priya.displayName], [omar.id, omar.displayName]]) }),
  );
}

/** The Open section, the first section these lists open: none of their vulnerabilities is past due. */
function table(page: Page): Locator {
  return page.getByRole("table", { name: "Open" });
}

/** A row in whichever open section holds it. */
function row(page: Page, vulnerability: Vulnerability): Locator {
  return page.getByRole("main").getByRole("row").filter({ hasText: vulnerability.title });
}

async function select(page: Page, ...vulnerabilities: Vulnerability[]) {
  for (const vulnerability of vulnerabilities) {
    await page.getByRole("main").getByRole("checkbox", { name: vulnerability.title }).check();
  }
}

/** Opens the folded Fixed section, so its rows can be selected beside the open ones. */
async function openFixed(page: Page) {
  await page.getByRole("button", { name: "Fixed 1", exact: true }).click();
  await expect(row(page, patched)).toBeVisible();
}

test("an operator reassigns the selected vulnerabilities, retries a failed attempt with the same request, and is told which were left unchanged", async ({ page }) => {
  let list = [gateway, billing, staging, patched];
  const writes: OwnerRequest[] = [];
  await mockWorkspace(page, operator, () => list);
  await page.route("**/api/vulnerabilities/reassign-owner", (route) => {
    const body = route.request().postDataJSON() as OwnerRequest;
    writes.push(body);
    if (writes.length === 1) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    const changed = [gateway, billing].map((item) => ({ ...item, ownerMemberId: omar.id, owner: omar }));
    list = list.map((item) => changed.find((next) => next.id === item.id) ?? item);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        updated: changed,
        skipped: [
          { id: staging.id, reason: "unchanged" },
          { id: patched.id, reason: "closed" },
        ],
      },
    });
  });

  await page.goto("/vulnerabilities");
  await expect(table(page)).toContainText(gateway.title);
  await openFixed(page);
  await select(page, gateway, billing, staging, patched);

  const toolbar = page.getByRole("toolbar", { name: "Selected vulnerabilities" });
  await expect(toolbar.getByText("4 selected")).toBeVisible();
  await toolbar.getByRole("button", { name: "Reassign owner", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Reassign vulnerability owner" });
  await expect(dialog.getByRole("button", { name: "Reassign 4 vulnerabilities", exact: true })).toBeDisabled();
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();

  const submit = dialog.getByRole("button", { name: "Reassign 4 vulnerabilities", exact: true });
  await submit.click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(toolbar).toBeVisible();

  await submit.click();
  await expect(dialog).toHaveCount(0);
  await expect(toolbar).toHaveCount(0);
  await expect(table(page)).toBeFocused();
  await expectOneToastOnly(page);

  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vuln-owner/),
    vulnerabilityIds: [gateway.id, billing.id, staging.id, patched.id],
    ownerMemberId: omar.id,
  });
  expect(writes[1]).toEqual(writes[0]);

  // The list shows the new owner of what changed, and the notice names what was left as it was, not what changed.
  await expect(row(page, gateway)).toContainText("Omar Haddad");
  await expect(row(page, billing)).toContainText("Omar Haddad");
  const notice = page.getByRole("status").filter({ hasText: staging.title });
  await expect(notice).toContainText(patched.title);
  await expect(notice).not.toContainText(gateway.title);
  await expect(notice).not.toContainText(billing.title);
  await notice.getByRole("button", { name: /dismiss/i }).click();
  await expect(notice).toHaveCount(0);
});

test("an operator moves the selected vulnerabilities between open and in progress and sees which were already there or closed", async ({ page }) => {
  let list = [gateway, billing, staging, patched];
  const writes: StatusRequest[] = [];
  await mockWorkspace(page, operator, () => list);
  await page.route("**/api/vulnerabilities/change-status", (route) => {
    const body = route.request().postDataJSON() as StatusRequest;
    writes.push(body);
    const changed = [{ ...gateway, status: "in_progress" as const }];
    list = list.map((item) => changed.find((next) => next.id === item.id) ?? item);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        updated: changed,
        skipped: [
          { id: billing.id, reason: "unchanged" },
          { id: patched.id, reason: "closed" },
        ],
      },
    });
  });

  await page.goto("/vulnerabilities");
  await expect(table(page)).toContainText(gateway.title);
  await openFixed(page);
  await select(page, gateway, billing, patched);
  await page.getByRole("toolbar", { name: "Selected vulnerabilities" })
    .getByRole("button", { name: "Change status", exact: true }).click();

  // Fixing, accepting and closing as a false positive need evidence or a reason, so they stay on each vulnerability.
  const dialog = page.getByRole("dialog", { name: "Change vulnerability status" });
  await expect(dialog.getByRole("radio")).toHaveCount(2);
  const submit = dialog.getByRole("button", { name: "Change status of 3 vulnerabilities", exact: true });
  await expect(submit).toBeDisabled();
  await dialog.getByRole("radio", { name: "In progress" }).check();
  await submit.click();

  await expect(dialog).toHaveCount(0);
  await expectOneToastOnly(page);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vuln-status/),
    vulnerabilityIds: [gateway.id, billing.id, patched.id],
    status: "in_progress",
  }]);
  await expect(row(page, gateway)).toContainText("In progress");
  const notice = page.getByRole("status").filter({ hasText: billing.title });
  await expect(notice).toContainText(patched.title);
  await expect(notice).not.toContainText(gateway.title);
});

test("a vulnerability whose owner has left moves to in progress on its own and in a bulk change, and keeps that owner", async ({ page }) => {
  const leaver = person("dana-okafor", "Dana Okafor", false);
  const single = makeVulnerability({
    id: "301",
    title: "Expired certificate on the VPN concentrator",
    ownerMemberId: leaver.id,
    owner: leaver,
    ownerActive: false,
  });
  const batched = makeVulnerability({
    id: "302",
    title: "Open SMB share on the file server",
    ownerMemberId: leaver.id,
    owner: leaver,
    ownerActive: false,
  });
  const alsoBatched = makeVulnerability({
    id: "303",
    title: "Default credentials on the badge reader",
    ownerMemberId: leaver.id,
    owner: leaver,
    ownerActive: false,
  });
  let list = [single, batched, alsoBatched];
  const edits: Record<string, unknown>[] = [];
  const batches: StatusRequest[] = [];
  const detail = (vulnerability: Vulnerability): VulnerabilityDetail => ({
    access: operator,
    vulnerability,
    acceptances: [],
    falsePositiveProposals: [],
    history: [],
    historyNextBefore: null,
    reviewerSelections: [],
  });
  await mockWorkspace(page, operator, () => list);
  await page.route(/\/api\/vulnerabilities\/301(?:\?|$)/, (route) => {
    const current = list.find((item) => item.id === single.id)!;
    if (route.request().method() !== "POST") return route.fulfill({ json: detail(current) });
    edits.push(route.request().postDataJSON() as Record<string, unknown>);
    const changed = { ...current, status: "in_progress" as const, updatedAt: "2026-12-14T09:00:00Z" };
    list = list.map((item) => (item.id === changed.id ? changed : item));
    return route.fulfill({ json: { access: operator, vulnerability: changed } });
  });
  await page.route("**/api/vulnerabilities/change-status", (route) => {
    batches.push(route.request().postDataJSON() as StatusRequest);
    const changed = [batched, alsoBatched].map((item) => ({ ...item, status: "in_progress" as const }));
    list = list.map((item) => changed.find((next) => next.id === item.id) ?? item);
    return route.fulfill({ status: 201, json: { access: operator, updated: changed, skipped: [] } });
  });

  // On its own: the edit carries the owner the vulnerability already has, never someone else.
  await page.goto("/vulnerabilities");
  await page.getByRole("main").getByRole("link", { name: single.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: single.title });
  await peek.getByRole("button", { name: `More actions for ${single.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Mark in progress", exact: true }).click();
  await expect.poll(() => edits.length).toBe(1);
  expect(edits[0]).toMatchObject({ ownerMemberId: leaver.id, status: "in_progress" });
  await expect(peek).toContainText("In progress");
  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toHaveCount(0);
  await expect(row(page, single)).toContainText("In progress");
  await expect(row(page, single)).toContainText(leaver.displayName);

  // In a bulk change: the request names no owner, and every selected vulnerability moves.
  await select(page, batched, alsoBatched);
  await page.getByRole("toolbar", { name: "Selected vulnerabilities" })
    .getByRole("button", { name: "Change status", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change vulnerability status" });
  await dialog.getByRole("radio", { name: "In progress" }).check();
  await dialog.getByRole("button", { name: "Change status of 2 vulnerabilities", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(batches).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vuln-status/),
    vulnerabilityIds: [batched.id, alsoBatched.id],
    status: "in_progress",
  }]);
  for (const moved of [batched, alsoBatched]) {
    await expect(row(page, moved)).toContainText("In progress");
    await expect(row(page, moved)).toContainText(leaver.displayName);
  }
});

test("a bulk change the server refuses leaves the selection and the list as they were", async ({ page }) => {
  await mockWorkspace(page, operator, () => [gateway, billing]);
  await page.route("**/api/vulnerabilities/change-status", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  await page.goto("/vulnerabilities");
  await select(page, gateway, billing);
  await page.getByRole("toolbar", { name: "Selected vulnerabilities" })
    .getByRole("button", { name: "Change status", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change vulnerability status" });
  await dialog.getByRole("radio", { name: "Open" }).check();
  await dialog.getByRole("button", { name: "Change status of 2 vulnerabilities", exact: true }).click();

  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog).toBeVisible();
  await expect(page.getByRole("toolbar", { name: "Selected vulnerabilities" }).getByText("2 selected")).toBeVisible();
  await expect(row(page, gateway)).toContainText("Open");
});

test("a reviewer, who reads the list, and a narrow list have no way to select vulnerabilities", async ({ page }) => {
  await mockWorkspace(page, reviewer, () => [gateway, billing]);
  await page.goto("/vulnerabilities");
  await expect(table(page)).toContainText(gateway.title);
  await expect(table(page).getByRole("checkbox")).toHaveCount(0);

  const narrowPage = await page.context().newPage();
  await mockWorkspace(narrowPage, operator, () => [gateway, billing]);
  await narrowPage.setViewportSize({ width: 360, height: 800 });
  await narrowPage.goto("/vulnerabilities");
  await expect(table(narrowPage)).toContainText(gateway.title);
  await expect(table(narrowPage).getByRole("checkbox")).toHaveCount(0);
});

test("collected Tenable VM and Qualys VMDR findings support bulk owner reassignment and bulk status changes like every other vulnerability row", async ({ page }) => {
  const tenableFinding = makeVulnerability({
    id: "201",
    title: "OpenSSL buffer overflow on prod-web-01",
    source: "scanner_import",
    severity: "critical",
    scannerName: "Tenable VM",
    externalKey: "tenable_vm:cloud:asset-1:19506",
    references: ["CVE-2026-1234"],
  });
  const qualysFinding = makeVulnerability({
    id: "202",
    title: "Outdated OpenSSH server on prod-db-01",
    source: "scanner_import",
    severity: "high",
    scannerName: "Qualys VMDR",
    externalKey: "qualys_vmdr:US1:1001:9001",
    references: ["QID-38173"],
  });
  let list = [tenableFinding, qualysFinding];
  const ownerWrites: OwnerRequest[] = [];
  const statusWrites: StatusRequest[] = [];
  await mockWorkspace(page, operator, () => list);
  await page.route("**/api/vulnerabilities/reassign-owner", (route) => {
    const body = route.request().postDataJSON() as OwnerRequest;
    ownerWrites.push(body);
    list = list.map((item) => ({ ...item, ownerMemberId: omar.id, owner: omar }));
    return route.fulfill({
      status: 201,
      json: { access: operator, updated: list, skipped: [] },
    });
  });
  await page.route("**/api/vulnerabilities/change-status", (route) => {
    const body = route.request().postDataJSON() as StatusRequest;
    statusWrites.push(body);
    list = list.map((item) => ({ ...item, status: "in_progress" as const }));
    return route.fulfill({
      status: 201,
      json: { access: operator, updated: list, skipped: [] },
    });
  });

  await page.goto("/vulnerabilities");
  await expect(row(page, tenableFinding)).toContainText("Tenable VM");
  await expect(row(page, qualysFinding)).toContainText("Qualys VMDR");

  await select(page, tenableFinding, qualysFinding);
  await page.getByRole("toolbar", { name: "Selected vulnerabilities" })
    .getByRole("button", { name: "Reassign owner", exact: true }).click();
  const ownerDialog = page.getByRole("dialog", { name: "Reassign vulnerability owner" });
  await ownerDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await ownerDialog.getByRole("button", { name: "Reassign 2 vulnerabilities", exact: true }).click();
  await expect(ownerDialog).toHaveCount(0);
  expect(ownerWrites).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vuln-owner/),
    vulnerabilityIds: [tenableFinding.id, qualysFinding.id],
    ownerMemberId: omar.id,
  }]);
  await expect(row(page, tenableFinding)).toContainText("Omar Haddad");
  await expect(row(page, qualysFinding)).toContainText("Omar Haddad");

  await select(page, tenableFinding, qualysFinding);
  await page.getByRole("toolbar", { name: "Selected vulnerabilities" })
    .getByRole("button", { name: "Change status", exact: true }).click();
  const statusDialog = page.getByRole("dialog", { name: "Change vulnerability status" });
  await statusDialog.getByRole("radio", { name: "In progress" }).check();
  await statusDialog.getByRole("button", { name: "Change status of 2 vulnerabilities", exact: true }).click();
  await expect(statusDialog).toHaveCount(0);
  expect(statusWrites).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^vuln-status/),
    vulnerabilityIds: [tenableFinding.id, qualysFinding.id],
    status: "in_progress",
  }]);
  await expect(row(page, tenableFinding)).toContainText("In progress");
  await expect(row(page, qualysFinding)).toContainText("In progress");
});
