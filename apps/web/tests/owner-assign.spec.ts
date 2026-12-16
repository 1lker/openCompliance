import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DataSubjectRequestPage, DataSubjectRequestSummary } from "../src/data-subject-requests/types";
import type { Vulnerability, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");
const dan = person("dan-lee", "Dan Lee");

const privacyOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
  ],
};
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: priya.id, role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" };

const people = [priya, omar, dan] as const;

async function routeSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/workspace/members*", (route) => {
    const prefix = (new URL(route.request().url()).searchParams.get("prefix") ?? "").toLowerCase();
    const found = people.filter((one) => one.id.startsWith(prefix) || one.displayName.toLowerCase().startsWith(prefix));
    return route.fulfill({ json: memberPage(access, found.map((one) => [one.id, one.displayName] as const)) });
  });
}

function notifications(page: Page) {
  return page.getByRole("region", { name: "Notifications" });
}

function dsrRow(owner = priya): DataSubjectRequestSummary {
  return {
    id: "101",
    requesterRef: "DSR-2026-001",
    receivedOn: "2026-11-01",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["access"],
    summary: "Copy of account profile and billing history.",
    ownerMemberId: owner.id,
    owner,
    identityVerificationStatus: "verified",
    initialDueOn: "2026-12-01",
    effectiveDueOn: "2026-12-01",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "overdue",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-11-01T09:00:00Z",
    updatedAt: "2026-11-02T10:00:00Z",
  };
}

function dsrPage(access: WorkspaceAccess, row: DataSubjectRequestSummary, canManage: boolean): DataSubjectRequestPage {
  return {
    access,
    canReadRequesterDetails: canManage,
    canManage,
    settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
    counts: {
      total: 1, open: 1, onTrack: 0, dueSoon: 0, overdue: 1, closedOnTime: 0, closedLate: 0, eligibleForRetention: 0,
    },
    requests: [row],
    total: 1,
    nextBefore: null,
  };
}

function dsrDetail(access: WorkspaceAccess, row: DataSubjectRequestSummary) {
  return {
    access,
    canReadRequesterDetails: true,
    canManage: true,
    settings: { dueSoonDays: 7, retentionDays: 365, updatedAt: null },
    request: {
      ...row,
      identityVerificationMethod: "Authenticated account session",
      identityVerifiedOn: "2026-11-02",
      extensionReason: null,
      extensionNotifiedOn: null,
      extendedDueOn: null,
      extensionNoticeDueOn: row.initialDueOn,
      deadlineRuleSummary: "One calendar month from receipt under GDPR Art. 12(3).",
      pauses: [],
      activePause: null,
      steps: { intakeDone: true, verificationDone: true, assessmentDone: true, executionDone: false, deliveryDone: false },
      art19RecipientsNote: null,
      art19NotifiedOn: null,
      thirdPartyRightsRedacted: false,
      refusalReason: null,
      refusalLegalBasis: null,
      responseEvidenceRef: null,
      effectiveDueOnAtClose: null,
      closedBy: null,
      anonymisedBy: null,
      createdBy: priya,
      updatedBy: priya,
      affectedSystems: [],
      selectedEngagementIds: [],
      events: [],
      eventsTotal: 0,
      eventsNextBefore: null,
    },
  };
}

function vulnerability(owner = priya): Vulnerability {
  return {
    id: "101",
    source: "manual",
    title: "OpenSSL TLS heap overflow in payments gateway",
    description: "Unpatched OpenSSL library on the payments gateway image.",
    affectedScopeId: null,
    affectedScope: null,
    severity: "high",
    severityScale: "cvss_v3",
    cvssScore: 8.1,
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    foundAt: "2026-11-01",
    dueDate: "2026-12-01",
    policyDaysAtRecording: 30,
    ownerMemberId: owner.id,
    owner,
    ownerActive: true,
    status: "in_progress",
    timeliness: "open_past_due",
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
    references: ["CVE-2026-41001"],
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
  };
}

const vulnerabilitySummary: VulnerabilitySummary = {
  total: 1, open: 0, inProgress: 1, openPastDue: 1, fixedOnTime: 0, fixedLate: 0, accepted: 0, falsePositive: 0,
};

async function routeVulnerabilities(page: Page, access: WorkspaceAccess, current: () => Vulnerability) {
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, vulnerabilities: [current()], nextBefore: null, summary: vulnerabilitySummary } }),
  );
}

test("@narrow a privacy request's owner is assigned by clicking it in the peek, and the choice survives a reload", async ({ page }) => {
  await routeSession(page, privacyOperator);
  let row = dsrRow();
  const ownerPosts: unknown[] = [];
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: dsrPage(privacyOperator, row, true) }),
  );
  await page.route("**/api/data-subject-requests/101", (route) =>
    route.fulfill({ json: dsrDetail(privacyOperator, row) }),
  );
  await page.route("**/api/data-subject-requests/101/owner", (route) => {
    const body = route.request().postDataJSON() as { ownerMemberId: string };
    ownerPosts.push(body);
    row = { ...row, ownerMemberId: body.ownerMemberId, owner: body.ownerMemberId === omar.id ? omar : priya };
    return route.fulfill({ json: dsrDetail(privacyOperator, row) });
  });

  // The register shows the owner as text; the owner is assigned in the request's peek.
  await page.goto("/data-subject-requests?peek=dsr:101");
  const table = page.getByRole("table", { name: "Data subject requests" });
  await expect(table.getByRole("combobox")).toHaveCount(0);
  const owner = page.getByRole("combobox", { name: "Owner: Priya Shah" });
  await expect(owner).toBeVisible();

  // Escape closes the picker and gives focus back to the owner.
  await owner.focus();
  await page.keyboard.press("Enter");
  const picker = page.getByRole("dialog", { name: "Owner" });
  await expect(picker).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(picker).toBeHidden();
  await expect(owner).toBeFocused();

  // Typing filters the people, and choosing one with the keyboard saves at once.
  await page.keyboard.press("Enter");
  await expect(picker).toBeVisible();
  await page.keyboard.type("Omar");
  await expect(page.getByRole("option", { name: /Priya Shah/ })).toHaveCount(0);
  await expect(page.getByRole("option", { name: /Omar Haddad/ })).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(picker).toBeHidden();
  await expect(notifications(page).getByText("Owner updated.")).toBeVisible();
  expect(ownerPosts).toEqual([
    { workspaceId: privacyOperator.workspaceId, memberId: privacyOperator.memberId, ownerMemberId: omar.id },
  ]);
  const reassigned = page.getByRole("combobox", { name: "Owner: Omar Haddad" });
  await expect(reassigned).toBeVisible();
  await expect(reassigned).toBeFocused();

  await page.reload();
  await expect(page.getByRole("combobox", { name: "Owner: Omar Haddad" })).toBeVisible();
});

test("at 1024 px a privacy request's owner chosen in the peek keeps focus while the register behind it stays stacked", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await routeSession(page, privacyOperator);
  // One long unbroken word in the request reference does not fit the wide Request column, so the register stacks.
  let row = { ...dsrRow(), requesterRef: "DSR-2026-customer_workspace_billing_history_export_archive" };
  await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
    route.fulfill({ json: dsrPage(privacyOperator, row, true) }),
  );
  await page.route("**/api/data-subject-requests/101", (route) =>
    route.fulfill({ json: dsrDetail(privacyOperator, row) }),
  );
  await page.route("**/api/data-subject-requests/101/owner", (route) => {
    const body = route.request().postDataJSON() as { ownerMemberId: string };
    row = { ...row, ownerMemberId: body.ownerMemberId, owner: body.ownerMemberId === omar.id ? omar : priya };
    return route.fulfill({ json: dsrDetail(privacyOperator, row) });
  });

  await page.goto("/data-subject-requests");
  const table = page.getByRole("table", { name: "Data subject requests" });
  const layout = () => table.evaluate((element) => ({
    columns: [...(element.querySelector(":scope > tbody > tr")?.children ?? [])]
      .filter((cell) => cell.getClientRects().length > 0).length,
  }));
  await expect.poll(layout).toEqual({ columns: 1 });
  await expect(table.getByRole("combobox")).toHaveCount(0);

  await page.goto("/data-subject-requests?peek=dsr:101");
  const owner = page.getByRole("combobox", { name: "Owner: Priya Shah" });
  await owner.focus();
  await page.keyboard.press("Enter");
  const picker = page.getByRole("dialog", { name: "Owner" });
  await expect(picker).toBeVisible();
  await page.keyboard.type("Omar");
  await expect(page.getByRole("option", { name: /Omar Haddad/ })).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(picker).toBeHidden();
  await expect(notifications(page).getByText("Owner updated.")).toBeVisible();

  const reassigned = page.getByRole("combobox", { name: "Owner: Omar Haddad" });
  await expect(reassigned).toBeVisible();
  await expect(reassigned).toBeFocused();
  // The keyboard carries on from the owner: the next Enter opens the same picker again.
  await page.keyboard.press("Enter");
  await expect(picker).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(picker).toBeHidden();
  await expect(reassigned).toBeFocused();
  await expect.poll(layout).toEqual({ columns: 1 });
});

function vulnerabilityDetail(access: WorkspaceAccess, item: Vulnerability) {
  return {
    access,
    vulnerability: item,
    acceptances: [],
    falsePositiveProposals: [],
    history: [],
    historyNextBefore: null,
    reviewerSelections: [],
  };
}

async function chooseOwner(page: Page, owner: Locator, name: string) {
  await owner.click();
  await page.getByRole("dialog", { name: "Owner" }).getByRole("combobox").fill(name.split(" ")[0]!);
  await page.getByRole("option", { name: new RegExp(name) }).click();
}

test("a vulnerability's owner is assigned by clicking it; a Retry sends the same request and never undoes a newer owner", async ({ page }) => {
  await routeSession(page, operator);
  let current = vulnerability();
  const writes: Array<Record<string, unknown>> = [];
  let failNext = true;
  let hold: Promise<void> | null = null;
  await routeVulnerabilities(page, operator, () => current);
  await page.route(/\/api\/vulnerabilities\/101$/, (route: Route) =>
    route.fulfill({ json: vulnerabilityDetail(operator, current) }),
  );
  await page.route(/\/api\/vulnerabilities\/101\/owner$/, async (route: Route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    await hold;
    if (failNext) {
      failNext = false;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    const next = people.find((one) => one.id === body.ownerMemberId)!;
    current = { ...current, ownerMemberId: next.id, owner: next };
    return route.fulfill({ json: { access: operator, vulnerability: current } });
  });

  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Past due" });
  const owner = table.getByRole("combobox", { name: "Owner: Priya Shah" });
  await expect(owner).toBeVisible();

  await chooseOwner(page, owner, "Omar Haddad");
  const retry = notifications(page).getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(notifications(page).getByRole("button", { name: "Reload" })).toHaveCount(0);
  await expect(owner).toBeVisible();

  // While the retry runs, the field takes no second choice.
  let release = () => {};
  hold = new Promise<void>((resolve) => { release = resolve; });
  await retry.click();
  await expect(owner).toBeDisabled();
  await owner.focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("dialog", { name: "Owner" })).toHaveCount(0);
  hold = null;
  release();
  await expect(table.getByRole("combobox", { name: "Owner: Omar Haddad" })).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.any(String),
    ownerMemberId: omar.id,
  });

  // A Retry left from a failed choice does nothing once another field has saved a newer owner.
  failNext = true;
  await chooseOwner(page, table.getByRole("combobox", { name: "Owner: Omar Haddad" }), "Priya Shah");
  const stale = notifications(page).getByRole("button", { name: "Retry" });
  await expect(stale).toBeVisible();
  expect(writes).toHaveLength(3);
  await table.getByRole("link", { name: current.title }).click();
  const peek = page.getByRole("dialog", { name: current.title });
  await chooseOwner(page, peek.getByRole("combobox", { name: "Owner: Omar Haddad" }), "Dan Lee");
  await expect(peek.getByRole("combobox", { name: "Owner: Dan Lee" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await stale.click();
  await expect(stale).toBeHidden();

  await page.reload();
  await expect(table.getByRole("combobox", { name: "Owner: Dan Lee" })).toBeVisible();
  expect(writes).toHaveLength(4);
});

test("an owner change on a vulnerability closed since the list loaded offers to reload it, not to retry", async ({ page }) => {
  await routeSession(page, operator);
  let current = vulnerability();
  let writes = 0;
  await routeVulnerabilities(page, operator, () => current);
  await page.route(/\/api\/vulnerabilities\/101\/owner$/, (route: Route) => {
    if (route.request().method() !== "POST") return route.fallback();
    writes += 1;
    // Another member marked it fixed after this list loaded.
    current = {
      ...current,
      status: "fixed",
      timeliness: "late",
      closedTimeliness: "late",
      everClosedLate: true,
      closedAt: "2026-12-02T10:00:00Z",
      closedByMemberId: omar.id,
      closedBy: omar,
      closureEvidenceNote: "Patched the gateway image.",
    };
    return route.fulfill({ status: 409, json: { error: "vulnerability_not_open" } });
  });

  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Past due" });
  const owner = table.getByRole("combobox", { name: "Owner: Priya Shah" });
  await chooseOwner(page, owner, "Omar Haddad");

  const reload = notifications(page).getByRole("button", { name: "Reload" });
  await expect(reload).toBeVisible();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
  await reload.click();

  // The reloaded row is the closed vulnerability, in the Fixed section: its owner is text, and nothing was sent again.
  const fixed = page.getByRole("table", { name: "Fixed" });
  await expect(fixed.getByRole("combobox", { name: /^Owner:/ })).toHaveCount(0);
  await expect(fixed.getByText("Priya Shah")).toBeVisible();
  expect(writes).toBe(1);
});

test("an owner field shows the record's owner once another field on screen changes it back", async ({ page }) => {
  await routeSession(page, operator);
  let current = vulnerability();
  await routeVulnerabilities(page, operator, () => current);
  await page.route(/\/api\/vulnerabilities\/101$/, (route: Route) =>
    route.fulfill({ json: vulnerabilityDetail(operator, current) }),
  );
  await page.route(/\/api\/vulnerabilities\/101\/owner$/, (route: Route) => {
    const body = route.request().postDataJSON() as { ownerMemberId: string };
    const next = body.ownerMemberId === omar.id ? omar : priya;
    current = { ...current, ownerMemberId: next.id, owner: next };
    return route.fulfill({ json: { access: operator, vulnerability: current } });
  });

  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Past due" });
  await chooseOwner(page, table.getByRole("combobox", { name: "Owner: Priya Shah" }), "Omar Haddad");
  await expect(table.getByRole("combobox", { name: "Owner: Omar Haddad" })).toBeVisible();

  // The peek gives the vulnerability back to Priya; the row follows the record.
  await table.getByRole("link", { name: current.title }).click();
  const peek = page.getByRole("dialog", { name: current.title });
  await chooseOwner(page, peek.getByRole("combobox", { name: "Owner: Omar Haddad" }), "Priya Shah");
  await expect(peek.getByRole("combobox", { name: "Owner: Priya Shah" })).toBeVisible();
  await expect(table.getByRole("combobox", { name: "Owner: Priya Shah" })).toBeVisible();
});

test("viewers who may not change the owner read it as text", async ({ page }) => {
  await routeSession(page, reviewer);
  await routeVulnerabilities(page, reviewer, () => vulnerability());
  await page.goto("/vulnerabilities");
  const table = page.getByRole("table", { name: "Past due" });
  await expect(table.getByText("Priya Shah")).toBeVisible();
  await expect(table.getByRole("combobox", { name: /^Owner:/ })).toHaveCount(0);
});
