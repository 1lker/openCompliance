import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import { oktaRosterDecisionLabels, type OktaRosterDecisionRecord } from "../src/activity/transport";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { riskAcceptanceReasons } from "../src/risk-register/acceptance";
import { truncateMiddle } from "../src/ui/truncate";
import { person } from "./support/people";

type ActivityEvent = components["schemas"]["ActivityEvent"];
/** An event from a release that sent neither control targets nor people by name. */
type LegacyEvent = Omit<ActivityEvent, "controlId" | "controlRevision" | "member" | "actor" | "previousMember" | "reviewer">;
const activityPath = /\/api\/workspace\/activity(?:\?|$)/;
const operator = { workspaceId: "activity-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const first = {
  id: "9007199254740995",
  kind: "access_revoked",
  memberId: "former-reviewer",
  recordedAt: "2026-12-02T01:23:45.123456Z",
  checkId: null,
  externalFindingId: null,
  auditEngagementId: null,
  auditItemId: null,
} satisfies LegacyEvent;
const reportFileDownload = "external_report_file_downloaded";
const longCheckId = `check-${"a".repeat(250)}`;
const older = {
  ...first,
  id: "9007199254740994",
  kind: "audit_check_read",
  memberId: "assigned-reviewer",
  checkId: longCheckId,
  checkTitle: "Production change approval",
  auditEngagementId: "engagement-fixture",
  auditItemId: `sha256:${"b".repeat(64)}`,
} satisfies LegacyEvent;

const testSetting = { testRuleId: "google-workspace.super-admin-count", testTitle: "Super admin count" };

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined | Promise<WorkspaceAccess | undefined>) {
  await page.route("**/api/session", async (route) => {
    const access = await getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function workspaceNavigation(page: Page) {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) await navigationToggle(page).press("Enter");
  const navigation = compact
    ? page.getByRole("dialog", { name: "Navigation" })
    : page.getByRole("navigation", { name: "Workspace navigation" });
  await expect(navigation).toBeVisible();
  return navigation;
}

function activityTable(page: Page) {
  return page.getByRole("table", { name: "Activity events", exact: true });
}

/** The peek's "Filter the log" menu holds the quick filters; its items render in a portal outside the dialog. */
async function filterMenuItem(page: Page, peek: Locator, name: string | RegExp) {
  await peek.getByRole("button", { name: "Filter the log", exact: true }).click();
  const item = page.getByRole("menuitem", { name });
  await expect(item).toBeVisible();
  return item;
}

async function expectFilterMenuItem(page: Page, peek: Locator, name: string | RegExp) {
  await filterMenuItem(page, peek, name);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(peek).toBeVisible();
}

function activityRows(page: Page) {
  return activityTable(page).getByRole("row").filter({ has: page.getByRole("cell") });
}

function nextActivityPage(page: Page) {
  return page.getByRole("navigation", { name: "Activity pages", exact: true })
    .getByRole("button", { name: "Go to next page" });
}

function activityAlert(page: Page) {
  return page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
}

test("reads activity only after authorization and retries history by exact cursor", { tag: "@narrow" }, async ({ page }) => {
  const session = deferred();
  await mockSession(page, async () => { await session.promise; return operator; });
  let initialUnavailable = true;
  let olderUnavailable = true;
  const cursors: Array<string | null> = [];
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    if (before === null) {
      if (initialUnavailable) return route.fulfill({ status: 500, json: { error: "unavailable" } });
      return route.fulfill({ json: { access: operator, events: [first], nextBefore: first.id } });
    }
    if (olderUnavailable) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, events: [
      older,
      {
        ...first, id: "9007199254740993", kind: "internal_unrecognized_event",
        externalFindingId: "finding-fixture", payload: "private event payload",
      },
    ], nextBefore: null } });
  });

  const sessionRequest = page.waitForRequest("**/api/session");
  try {
    await page.goto("/?view=activity");
    await sessionRequest;
    await expect(activityTable(page)).toHaveCount(0);
    expect(cursors).toEqual([]);
  } finally {
    session.resolve();
  }
  await expect(activityAlert(page)).toBeVisible();
  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("href", "/settings");
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.keyboard.press("Escape");
    await expect(navigation).toBeHidden();
    await expect(navigationToggle(page)).toBeFocused();
  }
  const failedInitialReads = cursors.length;
  initialUnavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();

  const rows = activityRows(page);
  const row = rows.filter({ hasText: "Access revoked" });
  await expect(row).toContainText("Unknown member");
  await expect(row).not.toContainText("former-reviewer");
  await expect(row).toContainText("01:23 UTC");
  await expect(row).not.toContainText("01:23:45");
  await expect(row.locator("time")).toHaveAttribute("datetime", first.recordedAt);
  await nextActivityPage(page).press("Enter");
  await expect(activityAlert(page)).toBeVisible();
  await expect(row).toBeVisible();
  olderUnavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).press("Enter");

  await expect(rows).toHaveCount(2);
  const pinned = rows.filter({ hasText: "Pinned check viewed" });
  // The check is named by its title; an engagement the server could not name is an identifier, shortened, as plain
  // monospace text in the row (its copy button is in the peek).
  await expect(pinned).toContainText("Check: Production change approval");
  await expect(pinned).not.toContainText(longCheckId);
  await expect(pinned).toContainText("Audit engagement");
  await expect(pinned).toContainText(truncateMiddle("engagement-fixture"));
  await expect(pinned.getByRole("button", { name: "Copy audit engagement" })).toHaveCount(0);
  await expect(pinned.locator(".oc-machine-text", { hasText: truncateMiddle("engagement-fixture") })).toBeVisible();
  await expect(pinned).not.toContainText("sha256:");
  const unnamed = rows.filter({ hasText: "Recorded activity" });
  await expect(unnamed).toContainText("External finding");
  await expect(unnamed).toContainText("finding-fixture");
  await expect(pinned.getByRole("link", { name: "Production change approval" })).toHaveAttribute(
    "href",
    `/evidence?check=${encodeURIComponent(longCheckId)}`,
  );
  await expect(pinned).toContainText("No longer exists");
  await expect(unnamed).toContainText("No longer exists");
  await expect(page.getByText("internal_unrecognized_event")).toHaveCount(0);
  await expect(page.getByText("private event payload")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load older activity", exact: true })).toHaveCount(0);
  await expect(nextActivityPage(page)).toBeDisabled();
  expect(cursors.slice(failedInitialReads)).toEqual([null, first.id, first.id]);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  if (page.viewportSize()?.width === 360) {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.addStyleTag({ content: "html { font-size: 200%; }" });
    await expect(pinned).toContainText("Production change approval");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  }
});

test("shows control and policy revision targets alongside legacy activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const kinds = [
    ["control_evidence_submission_reviewed", "Control evidence submission reviewed", 1],
    ["control_evidence_submitted", "Evidence submitted for control", 1],
    ["control_evidence_requested", "Evidence requested for control", 1],
    ["control_manual_evidence_recorded", "Manual evidence recorded for control", 2],
    ["control_evidence_attached", "Evidence linked to control", 2],
    ["control_revised", "Control revised", 2],
    ["control_created", "Control created", 1],
  ] as const;
  const controlId = "9007199254740993";
  const privateFields = {
    documentDigest: `sha256:${"f".repeat(64)}`,
    documentReference: "fixture-private-reference",
    payload: "fixture-private-payload",
  };
  const events = kinds.map(([kind, , controlRevision], index) => ({
    ...first, id: String(60 - index), kind, memberId: operator.memberId, controlId, controlRevision,
    ...privateFields,
  }));
  const policyKinds = [
    ["policy_acknowledged", "Policy acknowledged"],
    ["policy_acknowledgement_assigned", "Policy acknowledgement assigned"],
    ["policy_revision_published", "Policy revision published"],
    ["policy_revision_reviewed", "Policy revision reviewed"],
    ["policy_revision_recorded", "Policy revision recorded"],
  ] as const;
  const policyId = "9223372036854775807";
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    ...policyKinds.map(([kind], index) => ({ ...first, id: String(72 - index), kind, policyId, policyRevision: 3,
      memberId: operator.memberId, title: "private policy title", content: "private policy text" })),
    ...events,
    { ...first, id: "6" },
    { ...older, id: "5", controlId: null, controlRevision: null },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(14);
  for (const [, label, revision] of kinds) {
    const row = rows.filter({ hasText: label });
    await expect(row).toContainText("Control");
    await expect(row).toContainText(controlId);
    await expect(row).toContainText(`Revision: ${revision}`);
    await expect(row).toContainText("Unknown member");
    await expect(row).not.toContainText(operator.memberId);
    for (const value of Object.values(privateFields)) await expect(row).not.toContainText(value);
  }
  for (const [, label] of policyKinds) {
    const row = rows.filter({ hasText: label });
    await expect(row).toContainText("Policy");
    await expect(row).toContainText(truncateMiddle(policyId));
    await expect(row).toContainText("Revision: 3");
    await expect(row).not.toContainText("Control:");
    await expect(row).not.toContainText("private policy");
  }
  const legacy = rows.filter({ hasText: /Access revoked|Pinned check viewed/ });
  await expect(legacy).toHaveCount(2);
  await expect(legacy.filter({ hasText: /Control:|Revision:/ })).toHaveCount(0);
  await expect(rows.filter({ hasText: "Control created" })).toContainText("No longer exists");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("names the records an event is about by title, without their IDs", async ({ page }) => {
  await mockSession(page, () => operator);
  const policyId = "9223372036854775807";
  const events = [
    { ...first, id: "30", kind: "control_revised", controlId: "9007199254740993", controlRevision: 2, controlTitle: "Access reviews" },
    { ...first, id: "29", kind: "policy_revision_published", policyId, policyRevision: 3, policyTitle: "Access control policy" },
    { ...first, id: "28", kind: "document_downloaded", documentId: "9007199254740992", documentVersion: 4, documentTitle: "Pen test report" },
    { ...first, id: "27", kind: "review_read", checkId: longCheckId, checkTitle: "Production change approval", auditItemId: `sha256:${"b".repeat(64)}` },
    { ...first, id: "26", kind: "external_finding_read", externalFindingId: "finding-with-a-long-identifier", externalFindingTitle: "TLS 1.1 on legacy ingress" },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const table = activityTable(page);
  await expect(activityRows(page)).toHaveCount(5);
  await expect(table).toContainText("Control: Access reviews, revision 2");
  await expect(table).toContainText("Policy: Access control policy, revision 3");
  await expect(table).toContainText("Document: Pen test report, version 4");
  await expect(table).toContainText("Check: Production change approval");
  await expect(table).toContainText("External finding: TLS 1.1 on legacy ingress");
  for (const id of ["9007199254740993", policyId, "9007199254740992", longCheckId, "finding-with-a-long-identifier", "sha256:"]) {
    await expect(table).not.toContainText(id);
  }
  await expect(table.getByRole("button", { name: /^Copy (check|control|policy|document|external finding|audit item|audit engagement)/ })).toHaveCount(0);
});

test("names the test, the setting and its value before and after a test setting changed", async ({ page }) => {
  await mockSession(page, () => operator);
  const cisa = { source: "CISA SCuBA Google Workspace baseline", version: "GWS.COMMONCONTROLS.6.2v1" };
  const events = [
    { ...first, id: "41", kind: "test_setting_changed", ...testSetting, testSetting: "super_admin_range", testSettingLabel: "Super admins allowed",
      testSettingBefore: { state: "default", value: { kind: "range", min: 2, max: 8 }, ...cisa },
      testSettingAfter: { state: "operator", value: { kind: "range", min: 3, max: 5 } } },
    { ...first, id: "40", kind: "test_setting_changed", ...testSetting, testSetting: "break_glass_accounts", testSettingLabel: "Break-glass accounts",
      testSettingBefore: { state: "unset" }, testSettingAfter: { state: "none" } },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const items = activityRows(page);
  await expect(items).toHaveCount(2);
  await expect(items.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(items.filter({ hasText: "Test setting changed" })).toHaveCount(2);
  await expect(items.nth(0)).toContainText("Super admin count");
  await expect(items.nth(0)).toContainText("Super admins allowed");
  await expect(items.nth(0)).toContainText(/2 to 8.*3 to 5/);
  await expect(items.nth(1)).toContainText("Break-glass accounts");
  await expect(items.nth(1)).toContainText(/Not set.*None/);
  await expect(activityTable(page)).not.toContainText("super_admin_range");
});

test("rejects a test setting change whose state before or after is malformed", async ({ page }) => {
  await mockSession(page, () => operator);
  const change = {
    ...first, id: "3", kind: "test_setting_changed", memberId: "invalid-event-member", ...testSetting,
    testSetting: "super_admin_range", testSettingLabel: "Super admins allowed",
    testSettingBefore: { state: "unset" }, testSettingAfter: { state: "operator", value: { kind: "range", min: 3, max: 5 } },
  };
  const malformed = [
    { testSettingBefore: { state: "operator" } },
    { testSettingBefore: { state: "changed" } },
    { testSettingAfter: { state: "default", value: { kind: "range", min: 2, max: 8 } } },
    { testSettingAfter: { state: "operator", value: { kind: "days", days: -1 } } },
    { testSettingAfter: { state: "operator", value: { kind: "names", names: [7] } } },
    { testSettingAfter: "None" },
  ];
  let detail: (typeof malformed)[number] = malformed[0]!;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === first.id
      ? { access: operator, events: [{ ...change, ...detail }], nextBefore: null }
      : { access: operator, events: [first], nextBefore: first.id } });
  });

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(rows).toHaveCount(1);
  for (const [index, invalid] of malformed.entries()) {
    detail = invalid;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page), JSON.stringify(invalid)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-event-member");
  }
});

test("names each control a policy was linked to or unlinked from", async ({ page }) => {
  await mockSession(page, () => operator);
  const policy = { policyId: "41", policyRevision: 1, policyTitle: "Change management policy" };
  const events = [
    { ...first, id: "33", kind: "policy_control_unlinked", ...policy, controlId: "12", controlRevision: 2, controlTitle: "Access control rules" },
    { ...first, id: "32", kind: "policy_control_linked", ...policy, controlId: "12", controlRevision: 1, controlTitle: "Access control rules" },
    { ...first, id: "31", kind: "policy_control_linked", ...policy, controlId: "13", controlRevision: 3, controlTitle: "Change approval" },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(3);
  for (const [index, control] of [[0, "Access control rules, revision 2"], [1, "Access control rules, revision 1"], [2, "Change approval, revision 3"]] as const) {
    await expect(rows.nth(index)).toContainText(`Control: ${control}`);
    await expect(rows.nth(index)).toContainText("Policy: Change management policy, revision 1");
  }
});

test("names the policy and the risk a bulk owner change was recorded for", async ({ page }) => {
  await mockSession(page, () => operator);
  const events = [
    { ...first, id: "35", kind: "policy_owner_changed", policyId: "41", policyRevision: 2, policyTitle: "Change management policy" },
    { ...first, id: "34", kind: "risk_revised", riskId: "29", riskTitle: "Legacy batch signing" },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Change management policy");
  await expect(rows.nth(1)).toContainText("Legacy batch signing");
});

test("renders risk close, reopen, and treatment item cancellation activity events with reasons and titles", async ({ page }) => {
  await mockSession(page, () => operator);
  const events = [
    {
      ...first,
      id: "43",
      kind: "risk_reopened",
      riskId: "29",
      riskTitle: "Legacy SSH bastion",
      riskLifecycleReason: "Staging jump box still uses static keys.",
    },
    {
      ...first,
      id: "42",
      kind: "risk_closed",
      riskId: "29",
      riskTitle: "Legacy SSH bastion",
      riskLifecycleReason: "Bastion host retired after SSM cutover.",
    },
    {
      ...first,
      id: "41",
      kind: "risk_treatment_item_cancelled",
      riskId: "29",
      riskTitle: "Legacy SSH bastion",
      auditItemId: "77",
      riskTreatmentItemTitle: "Rotate bastion host keys",
    },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Risk reopened");
  await expect(rows.nth(0)).toContainText("Legacy SSH bastion");
  await expect(rows.nth(0)).toContainText("Staging jump box still uses static keys.");
  await expect(rows.nth(1)).toContainText("Risk closed");
  await expect(rows.nth(1)).toContainText("Bastion host retired after SSM cutover.");
  await expect(rows.nth(2)).toContainText("Risk treatment plan item cancelled");
  await expect(rows.nth(2)).toContainText("Rotate bastion host keys");
});

test("names who acted and the member each event concerns", async ({ page }) => {
  await mockSession(page, () => operator);
  const named = {
    ...first, id: "9007199254740997", kind: "member_added", memberId: "lena-fischer", actorMemberId: operator.memberId,
    member: person("lena-fischer", "Lena Fischer"), actor: person(operator.memberId, "Priya Shah"), previousMember: null,
  };
  const departed = {
    ...first, id: "9007199254740996", memberId: "marco-alvarez", member: person("marco-alvarez", "Marco Alvarez", false),
    actor: null, previousMember: null,
  };
  const unnamed = { ...first, id: "9007199254740995", kind: "signed_in", memberId: "unnamed-member",
    member: person("unnamed-member", ""), actor: null, previousMember: null };
  // An event the response sent no person for: it names no one by ID, it says the member is unknown.
  const unknown = { ...first, id: "9007199254740994", kind: "evidence_exported", memberId: "removed-reviewer" };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [named, departed, unnamed, unknown], nextBefore: null } }));

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  const added = rows.filter({ hasText: "Member added" });
  await expect(added).toContainText("Priya Shah");
  await expect(added).toContainText("You");
  await expect(added).toContainText("Lena Fischer");
  const revoked = rows.filter({ hasText: "Access revoked" });
  await expect(revoked).toContainText("Marco Alvarez");
  await expect(revoked).toContainText("Left the workspace");
  const signedIn = rows.filter({ hasText: "Signed in" });
  await expect(signedIn).toContainText("Name not set");
  await expect(signedIn).toContainText("unnamed-member");
  const exported = rows.filter({ hasText: "Evidence exported" });
  await expect(exported).toContainText("Unknown member");
  for (const memberId of [operator.memberId, "lena-fischer", "marco-alvarez", unknown.memberId]) {
    await expect(table).not.toContainText(memberId);
  }
});

test("labels initial example sign-ins as Signed in and keeps role switches as Example role switched", async ({ page }) => {
  await mockSession(page, () => operator);
  const initialSignIn = {
    ...first,
    id: "9007199254741002",
    kind: "example_role_switched",
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMemberId: null,
    previousMember: null,
  };
  const roleSwitch = {
    ...first,
    id: "9007199254741001",
    kind: "example_role_switched",
    memberId: "daniel-okafor",
    member: person("daniel-okafor", "Daniel Okafor"),
    actor: null,
    previousMemberId: operator.memberId,
    previousMember: person(operator.memberId, "Priya Shah"),
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [initialSignIn, roleSwitch], nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);

  const initialRow = rows.nth(0);
  await expect(initialRow).toContainText("Priya Shah");
  await expect(initialRow).toContainText("Signed in");
  await expect(initialRow).not.toContainText("Example role switched");

  await initialRow.getByRole("link", { name: "Signed in" }).click();
  await expect(page.getByRole("dialog", { name: "Signed in" })).toBeVisible();
  await page.keyboard.press("Escape");

  const switchRow = rows.nth(1);
  await expect(switchRow).toContainText("Daniel Okafor");
  await expect(switchRow).toContainText("Example role switched");
  await expect(switchRow).toContainText("Switched from");
  await expect(switchRow).toContainText("Priya Shah");
});

test("lists a report file download with its finding, report and file, and rejects a page with one bad download", async ({ page }) => {
  await mockSession(page, () => operator);
  const privateFields = {
    fileName: "Northwind external pentest 2026.pdf",
    documentDigest: `sha256:${"4".repeat(64)}`,
  };
  const throughFinding = {
    ...first, ...privateFields, id: "40", kind: reportFileDownload, memberId: "aisha-khan",
    externalFindingId: "finding-101", auditItemId: "report-1", reportFileId: "41",
  };
  const throughEngagement = { ...throughFinding, id: "39", memberId: "marta-ruiz", auditEngagementId: "eng-q4" };
  const olderDownload = { ...throughFinding, id: "38", reportFileId: "42" };
  const withoutFile = { ...olderDownload, id: "37", reportFileId: undefined };
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === null
      ? { access: operator, events: [throughFinding, throughEngagement], nextBefore: throughEngagement.id }
      : { access: operator, events: [olderDownload, withoutFile], nextBefore: withoutFile.id } });
  });

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  const downloads = rows.filter({ hasText: "External report file downloaded" });
  await expect(downloads).toHaveCount(2);

  await expect(table).not.toContainText("aisha-khan");
  await expect(table).not.toContainText("marta-ruiz");
  const finding = downloads.filter({ hasNotText: "eng-q4" });
  await expect(finding).toContainText("External finding");
  await expect(finding).toContainText("finding-101");
  await expect(finding).toContainText("Audit item");
  await expect(finding).toContainText("report-1");
  await expect(finding).toContainText("Report file");
  await expect(finding.getByText("41", { exact: true })).toBeVisible();
  await expect(finding).not.toContainText("Audit engagement");
  await expect(finding.locator("time")).toHaveAttribute("datetime", first.recordedAt);

  const reviewer = downloads.filter({ hasText: "eng-q4" });
  await expect(reviewer).toContainText("Audit engagement");
  await expect(reviewer).toContainText("eng-q4");
  await expect(reviewer).toContainText("finding-101");
  await expect(reviewer).toContainText("report-1");
  await expect(reviewer.getByText("41", { exact: true })).toBeVisible();
  for (const value of Object.values(privateFields)) await expect(table).not.toContainText(value);
  await expect(reviewer).toContainText("No longer exists");
  await expect(finding).toContainText("No longer exists");

  // The page is decoded as a whole: one download without its file refuses its valid neighbour too.
  await nextActivityPage(page).click();
  await expect(activityAlert(page)).toBeVisible();
  await expect(rows).toHaveCount(2);
  await expect(table.getByText("42", { exact: true })).toHaveCount(0);
});

test("rejects incomplete, invalid and unexpected control, policy or report file targets", async ({ page }) => {
  await mockSession(page, () => operator);
  const invalid = { ...first, id: "9007199254740994", kind: "control_created", memberId: "invalid-event-member" };
  const invalidTargets = [
    { controlId: "12" },
    { controlId: "9223372036854775808", controlRevision: 1 },
    { controlId: "12", controlRevision: "1" },
    { controlId: "12", controlRevision: 2147483648 },
    { controlId: "12", controlRevision: 1, checkId: "unexpected-check" },
    { controlId: "12", controlRevision: 1, kind: "signed_in" },
    { policyId: "12", kind: "policy_revision_reviewed" },
    { policyId: "12", policyRevision: 2147483648, kind: "policy_revision_published" },
    { policyId: "12", policyRevision: 1, kind: "signed_in" },
    { policyId: "12", policyRevision: 1, kind: "policy_revision_recorded", checkId: "unexpected-check" },
    { policyId: "12", policyRevision: 1, kind: "policy_revision_reviewed", applicabilityStatementId: "7" },
    { kind: reportFileDownload, externalFindingId: "finding-101", auditItemId: "report-1" },
    { kind: reportFileDownload, externalFindingId: "finding-101", auditItemId: "report-1", reportFileId: "0" },
    { kind: reportFileDownload, externalFindingId: null, auditItemId: "report-1", reportFileId: "41" },
    { kind: reportFileDownload, externalFindingId: "finding-101", auditItemId: null, reportFileId: "41" },
    { kind: "signed_in", externalFindingId: "finding-101", auditItemId: "report-1", reportFileId: "41" },
  ] as const;
  let target: (typeof invalidTargets)[number] = invalidTargets[0];
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === first.id
      ? { access: operator, events: [{ ...invalid, ...target }], nextBefore: null }
      : { access: operator, events: [first], nextBefore: first.id } });
  });

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidTarget] of invalidTargets.entries()) {
    target = invalidTarget;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText(invalid.memberId);
  }
});

const vendorRead = {
  ...first, id: "9007199254740999", kind: "audit_vendor_read", memberId: "assigned-reviewer",
  auditEngagementId: "engagement-fixture", auditItemId: "12",
} satisfies LegacyEvent;

test("lists an audit reviewer's vendor reads with the reviewer, the engagement and the vendor by name", async ({ page }) => {
  await mockSession(page, () => operator);
  const named = {
    auditEngagementTitle: "2026 SOC 2 audit", vendorName: "Payments processor",
    member: person("assigned-reviewer", "Anna Berg"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    { ...vendorRead, ...named },
    { ...vendorRead, ...named, id: "9007199254740998", kind: "audit_vendor_revisions_read" },
    first,
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(3);
  for (const [index, label] of [[0, "Vendor viewed"], [1, "Vendor history viewed"]] as const) {
    await expect(rows.nth(index)).toContainText(label);
    await expect(rows.nth(index)).toContainText("Anna Berg");
    await expect(rows.nth(index)).not.toContainText("assigned-reviewer");
    await expect(rows.nth(index)).toContainText("Audit engagement: 2026 SOC 2 audit");
    await expect(rows.nth(index)).toContainText("Vendor: Payments processor");
    await expect(rows.nth(index)).not.toContainText("Audit item");
    await expect(rows.nth(index).getByRole("link", { name: "2026 SOC 2 audit" })).toHaveAttribute(
      "href",
      "/audits/engagements?engagement=engagement-fixture",
    );
    await expect(rows.nth(index).getByRole("link", { name: "Payments processor" })).toHaveAttribute(
      "href",
      "/vendors?vendor=12",
    );
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("rejects a vendor read that does not name its engagement and vendor", async ({ page }) => {
  await mockSession(page, () => operator);
  const invalidTargets = [
    { auditEngagementId: null },
    { auditItemId: null },
    { auditItemId: "0" },
    { auditItemId: "vendor-fixture" },
    { checkId: "unexpected-check" },
    { externalFindingId: "unexpected-finding" },
  ] as const;
  let target: (typeof invalidTargets)[number] = invalidTargets[0];
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === first.id
      ? { access: operator, events: [{ ...vendorRead, id: "3", memberId: "invalid-event-member", ...target }], nextBefore: null }
      : { access: operator, events: [first], nextBefore: first.id } });
  });

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidTarget] of invalidTargets.entries()) {
    target = invalidTarget;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-event-member");
  }
});

test("hides Activity navigation and blocks direct reads for anonymous, demo and restricted roles", { tag: "@narrow" }, async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  let activityReads = 0;
  await mockSession(page, () => access);
  await page.route(activityPath, (route) => { activityReads += 1; return route.abort(); });

  await page.goto("/?view=activity");
  await expect(page.getByRole("heading", { name: "Sign in to view the activity log" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Settings", exact: true })).toHaveCount(0);

  const restricted: WorkspaceAccess[] = [
    { ...operator, role: "reviewer" },
    { ...operator, role: "tester" },
    { ...operator, workspaceId: "demo" },
  ];
  for (const current of restricted) {
    access = current;
    await page.goto("/?view=activity");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    // Settings holds every member's own AI assistants, so only the demo workspace leaves it out.
    await expect((await workspaceNavigation(page)).getByRole("link", { name: "Settings", exact: true }))
      .toHaveCount(current.workspaceId === "demo" ? 0 : 1);
  }
  expect(activityReads).toBe(0);
});

test("aborts a held page on actor change and clears history on a mismatched response", async ({ page }) => {
  const other = { ...operator, workspaceId: "other-workspace", memberId: "other-operator" } satisfies WorkspaceAccess;
  const reviewer = { ...operator, memberId: "audit-reviewer", role: "reviewer" } satisfies WorkspaceAccess;
  const deepLinkBefore = "9007199254740999";
  const held = deferred();
  const settled = deferred();
  let access: WorkspaceAccess = operator;
  let omitAccess = false;
  let nextStartsEmpty = false;
  await mockSession(page, () => access);
  await page.route("**/api/overview", (route) => route.fulfill({ json: {
    access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0,
    latestCheckedAt: null, recentChecks: [],
  } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: {
    access,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    asked: [],
    groups: {
      overdue: { total: 0, items: [], nextCursor: null },
      dueSoon: { total: 0, items: [], nextCursor: null },
      upcoming: { total: 0, items: [], nextCursor: null },
      waiting: { total: 0, items: [], nextCursor: null },
      noDate: { total: 0, items: [], nextCursor: null },
    },
  } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route(activityPath, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === first.id) {
      try {
        await held.promise;
        await route.fulfill({ json: { access: operator, events: [older], nextBefore: null } });
      } catch {
        // Navigation may have cancelled the old request.
      } finally {
        settled.resolve();
      }
      return;
    }
    if (before === "3") {
      if (omitAccess) return route.fulfill({ json: { events: null, nextBefore: null } });
      return route.fulfill({ json: {
        access: { ...other, memberId: "different-operator" },
        events: [{ ...first, id: "2", memberId: "mismatched-member" }],
        nextBefore: null,
      } });
    }
    if (access === operator) {
      return route.fulfill({ json: { access, events: [first], nextBefore: first.id } });
    }
    return route.fulfill({ json: {
      access,
      events: nextStartsEmpty ? [] : [{ ...first, id: "3", kind: "signed_in", memberId: "new-member" }],
      nextBefore: nextStartsEmpty ? null : "3",
    } });
  });

  await page.goto("/?view=activity");
  await expect(activityTable(page)).toContainText("Access revoked");
  const oldRequest = page.waitForRequest((request) => new URL(request.url()).searchParams.get("before") === first.id);
  await nextActivityPage(page).click();
  await oldRequest;
  // Open peek while `before` is also in the URL so the in-place workspace switch proves both are stripped.
  await activityTable(page).getByRole("link", { name: "Access revoked" }).click();
  await expect(page).toHaveURL(new RegExp(`before=${first.id}`));
  await expect(page).toHaveURL(new RegExp(`peek=${first.id}`));
  await expect(page.getByRole("dialog", { name: "Access revoked" })).toBeVisible();
  try {
    access = other;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(activityTable(page)).toContainText("Signed in");
    await expect(activityTable(page)).not.toContainText("Access revoked");
    await expect(page).not.toHaveURL(/[?&]before=/);
    await expect(page).not.toHaveURL(/[?&]peek=/);
    await expect(page.getByRole("dialog")).toHaveCount(0);
  } finally {
    held.resolve();
    await settled.promise;
  }
  await expect(page.getByText("Pinned check viewed")).toHaveCount(0);

  await nextActivityPage(page).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(activityTable(page)).toHaveCount(0);
  await expect(page.getByText("mismatched-member", { exact: true })).toHaveCount(0);

  omitAccess = true;
  await page.getByRole("button", { name: "Recheck access", exact: true }).click();
  await expect(activityTable(page)).toContainText("Signed in");
  await nextActivityPage(page).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(activityTable(page)).toHaveCount(0);

  nextStartsEmpty = true;
  await page.getByRole("button", { name: "Recheck access", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No activity yet", exact: true })).toBeVisible();

  // Leaving `/activity`, switching workspace elsewhere, and opening a fresh `?before=&peek=` deep link keeps both.
  await (await workspaceNavigation(page)).getByRole("link", { name: "Home", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  const switchedOverview = page.waitForResponse("**/api/overview");
  access = operator;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await switchedOverview;
  await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  const deepLinkHref = `/activity?before=${deepLinkBefore}&peek=${first.id}`;
  await page.getByRole("main").evaluate((main, href) => {
    const link = document.createElement("a");
    link.href = href;
    link.textContent = "Open activity deep link";
    main.appendChild(link);
  }, deepLinkHref);
  await page.getByRole("link", { name: "Open activity deep link", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`before=${deepLinkBefore}`));
  await expect(page).toHaveURL(new RegExp(`peek=${first.id}`));
  await expect(page.getByRole("dialog", { name: "Access revoked" })).toBeVisible();

  // Unmounting ActivityScreen on `/activity` (role downgrade -> ViewUnavailable), then leaving `/activity`
  // while unmounted, clears the active `/activity` session tracker so a fresh deep link in another workspace keeps both params.
  access = reviewer;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`before=${deepLinkBefore}`));
  await (await workspaceNavigation(page)).getByRole("link", { name: "My work", exact: true }).click();
  await expect(page.getByRole("heading", { name: "My work", level: 1, exact: true })).toBeVisible();
  const otherWork = page.waitForResponse("**/api/my-work");
  nextStartsEmpty = false;
  access = other;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await otherWork;
  await expect(page.getByRole("heading", { name: "My work", level: 1, exact: true })).toBeVisible();
  const otherDeepLinkHref = `/activity?before=${deepLinkBefore}&peek=3`;
  await page.getByRole("main").evaluate((main, href) => {
    const link = document.createElement("a");
    link.href = href;
    link.textContent = "Open other workspace activity deep link";
    main.appendChild(link);
  }, otherDeepLinkHref);
  await page.getByRole("link", { name: "Open other workspace activity deep link", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`before=${deepLinkBefore}`));
  await expect(page).toHaveURL(/peek=3/);
  await expect(page.getByRole("dialog", { name: "Signed in" })).toBeVisible();
});

test("clears recorded activity when the next successful response is unreadable", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return before === first.id
      ? route.fulfill({ status: 200, contentType: "text/html", body: "<p>Unexpected response</p>" })
      : route.fulfill({ json: { access: operator, events: [first], nextBefore: first.id } });
  });

  await page.goto("/?view=activity");
  await expect(activityTable(page)).toContainText("Access revoked");
  await nextActivityPage(page).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(activityTable(page)).toHaveCount(0);
  await expect(page.getByText("Access revoked")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Recheck access", exact: true })).toBeVisible();
});

test("opens Activity through workspace navigation and ignores an older page after leaving", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/overview", (route) => route.fulfill({ json: {
    access: operator, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0,
    latestCheckedAt: null, recentChecks: [],
  } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  const held = deferred();
  const settled = deferred();
  let olderReads = 0;
  await page.route(activityPath, async (route) => {
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, events: [first], nextBefore: first.id } });
    }
    olderReads += 1;
    try {
      await held.promise;
      await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    } catch {
      // The Activity view has already left the workspace shell.
    } finally {
      settled.resolve();
    }
  });

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toBeVisible();
  expect(olderReads).toBe(0);
  await (await workspaceNavigation(page)).getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("navigation", { name: "Settings sections", exact: true }).getByRole("link", { name: "Activity log", exact: true }).click();
  await expect(page).toHaveURL("/settings/activity");
  await expect(activityTable(page)).toContainText("Access revoked");
  const olderRequest = page.waitForRequest((request) => new URL(request.url()).searchParams.has("before"));
  await nextActivityPage(page).click();
  await olderRequest;
  await expect.poll(() => olderReads).toBe(1);
  try {
    await (await workspaceNavigation(page)).getByRole("link", { name: "Home", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  } finally {
    held.resolve();
    await settled.promise;
  }
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  await expect(activityTable(page)).toHaveCount(0);
});

test("names the GitHub repository each repository decision is about", async ({ page }) => {
  await mockSession(page, () => operator);
  const decision = {
    ...first, kind: "github_repository_out_of_scope", memberId: "fixture-operator",
    member: person("fixture-operator", "Priya Shah"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    { ...decision, githubRepositoryName: "northwind/archive-2019" },
    { ...decision, id: "9007199254740994", kind: "github_repository_selected", githubRepositoryName: "northwind/payments-api" },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).locator("code")).toHaveText("northwind/archive-2019");
  await expect(rows.nth(1).locator("code")).toHaveText("northwind/payments-api");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("names the API token each token event is about, and why a token was refused", async ({ page }) => {
  await mockSession(page, () => operator);
  const tokenEvent = {
    ...first, kind: "api_token_status_read", memberId: "fixture-operator",
    member: person("fixture-operator", "Priya Shah"), actor: null, previousMember: null, apiTokenName: "Status dashboard",
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    { ...tokenEvent, kind: "api_token_refused", apiTokenRefusal: "expired" },
    { ...tokenEvent, id: "9007199254740994" },
    { ...tokenEvent, id: "9007199254740993", kind: "api_token_created" },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("API token refused");
  await expect(rows.nth(0)).toContainText(/expired/i);
  await expect(rows.nth(1)).toContainText("Status read with an API token");
  await expect(rows.nth(1)).not.toContainText("Reason");
  await expect(rows.nth(2)).toContainText("API token created");
  for (const index of [0, 1, 2]) await expect(rows.nth(index)).toContainText("API token: Status dashboard");
});

test("a defined custom rule and a pushed result name the rule and the token once", async ({ page }) => {
  await mockSession(page, () => operator);
  const rule = "Backup restore tested";
  const base = {
    ...first, memberId: "fixture-operator", member: person("fixture-operator", "Priya Shah"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    {
      ...base, id: "9007199254740994", kind: "api_token_result_pushed", checkId: "custom-1", checkTitle: rule,
      customRuleTitle: rule, apiTokenName: "Backup script",
    },
    { ...base, id: "9007199254740993", kind: "custom_rule_created", customRuleTitle: rule },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).getByText(rule)).toHaveCount(1);
  await expect(rows.nth(0).getByText("Backup script")).toHaveCount(1);
  await expect(rows.nth(1).getByText(rule)).toHaveCount(1);
});

test("a file, document or evidence event a token caused names the token, and a member's event does not", async ({ page }) => {
  await mockSession(page, () => operator);
  const base = {
    ...first, memberId: "fixture-operator", member: person("fixture-operator", "Priya Shah"), actor: null, previousMember: null,
  };
  const controlTarget = { controlId: "9007199254740993", controlTitle: "Quarterly access review", controlRevision: 2 };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    { ...base, id: "9007199254740997", kind: "document_uploaded", documentId: "7", documentTitle: "Access register", documentVersion: 1,
      apiTokenName: "Backup script" },
    { ...base, id: "9007199254740996", kind: "control_evidence_attached", ...controlTarget, apiTokenName: "Backup script" },
    { ...base, id: "9007199254740995", kind: "control_evidence_submitted", ...controlTarget, apiTokenName: "Backup script" },
    { ...base, id: "9007199254740994", kind: "document_uploaded", documentId: "7", documentTitle: "Access register", documentVersion: 2 },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);
  for (const index of [0, 1, 2]) await expect(rows.nth(index)).toContainText("API token: Backup script");
  await expect(rows.nth(0)).toContainText("Document uploaded");
  await expect(rows.nth(1)).toContainText("Evidence linked to control");
  await expect(rows.nth(2)).toContainText("Evidence submitted for control");
  await expect(rows.nth(3)).toContainText("Document uploaded");
  await expect(rows.nth(3)).not.toContainText("API token");
});

test("names the Google administrator, the roster decision and its reason", async ({ page }) => {
  await mockSession(page, () => operator);
  const decision = {
    ...first, kind: "google_roster_changed", memberId: "fixture-operator", auditItemId: "41",
    member: person("fixture-operator", "Priya Shah"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    { ...decision, googleAdministrator: "it-helpdesk@northwind.example", googleRosterDecision: "excluded",
      googleRosterReason: "Break-glass account kept offline" },
    { ...decision, id: "9007199254740994", googleAdministrator: "marcus.chen@northwind.example",
      googleRosterDecision: "added" },
  ], nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("it-helpdesk@northwind.example");
  await expect(rows.nth(0).getByText("Break-glass account kept offline")).toBeVisible();
  await expect(rows.nth(1)).toContainText("marcus.chen@northwind.example");
  await expect(rows.nth(1)).not.toContainText("Break-glass account kept offline");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("an Azure schedule change reads as its own event, not as unnamed activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const changed = {
    ...first, id: "9007199254740998", kind: "azure_schedule_configured", memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [changed], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(1);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
});

test("a Microsoft Entra ID schedule change reads as its own event, not as unnamed activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const changed = {
    ...first, id: "9007199254740999", kind: "entra_schedule_configured", memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [changed], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("Microsoft Entra ID schedule updated");
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
});

test("an Okta run, roster decision and schedule change read as their own events, not as unnamed activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const okta = (id: string, kind: string) => ({
    ...first, id, kind, memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  });
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    okta("9007199254740997", "okta_collected"), okta("9007199254740996", "okta_roster_changed"),
    okta("9007199254740995", "okta_schedule_configured"),
  ], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(3);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
});

test("JumpCloud connect, disconnect, collection and schedule events read as their own labels", async ({ page }) => {
  await mockSession(page, () => operator);
  const jumpcloud = (id: string, kind: string) => ({
    ...first, id, kind, memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  });
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    jumpcloud("9007199254741004", "jumpcloud_connected"),
    jumpcloud("9007199254741003", "jumpcloud_disconnected"),
    jumpcloud("9007199254741002", "jumpcloud_collected"),
    jumpcloud("9007199254741001", "jumpcloud_schedule_configured"),
  ], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
});

test("Microsoft Intune, Jamf Pro and Kandji (Iru) runs and schedule changes read as their own events, not as unnamed activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const event = (id: string, kind: string) => ({
    ...first, id, kind, memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  });
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    event("9007199254741006", "intune_collected"),
    event("9007199254741005", "intune_schedule_configured"),
    event("9007199254741004", "jamf_pro_collected"),
    event("9007199254741003", "jamf_pro_schedule_configured"),
    event("9007199254741002", "kandji_collected"),
    event("9007199254741001", "kandji_schedule_configured"),
  ], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(6);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.nth(0)).toContainText("Microsoft Intune check run");
  await expect(rows.nth(1)).toContainText("Microsoft Intune schedule updated");
  await expect(rows.nth(2)).toContainText("Jamf Pro check run");
  await expect(rows.nth(3)).toContainText("Jamf Pro schedule updated");
  await expect(rows.nth(4)).toContainText("Kandji (Iru) check run");
  await expect(rows.nth(5)).toContainText("Kandji (Iru) schedule updated");
});

test("every Azure DevOps, Bitbucket Cloud and GitLab activity event reads as its own action, not as unnamed activity", async ({ page }) => {
  await mockSession(page, () => operator);
  const kinds = [
    "azure_devops_connected",
    "azure_devops_disconnected",
    "azure_devops_collected",
    "azure_devops_schedule_configured",
    "azure_devops_repository_decided",
    "azure_devops_retrospective_approved",
    "bitbucket_connected",
    "bitbucket_disconnected",
    "bitbucket_collected",
    "bitbucket_schedule_configured",
    "bitbucket_repository_decided",
    "bitbucket_retrospective_approved",
    "bitbucket_manual_evidence_recorded",
    "gitlab_connected",
    "gitlab_disconnected",
    "gitlab_collected",
    "gitlab_schedule_configured",
    "gitlab_project_decided",
    "gitlab_retrospective_approved",
  ] as const;
  const events = kinds.map((kind, index) => ({
    ...first,
    id: String(9007199254740999n - BigInt(index)),
    kind,
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
  }));
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(kinds.length);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  const actionTexts = await rows.evaluateAll((items) =>
    items.map((item) => item.querySelector("td a")?.textContent?.trim() ?? ""),
  );
  expect(actionTexts.every((text) => text.length > 0)).toBe(true);
  expect(new Set(actionTexts).size).toBe(kinds.length);
  expect(actionTexts).toContain("Azure DevOps connected");
  expect(actionTexts).toContain("Bitbucket Cloud manual evidence recorded");
  expect(actionTexts).toContain("GitLab retrospective approval recorded");
});

test("CrowdStrike Falcon, Microsoft Defender for Endpoint, Datadog, 1Password, PagerDuty, BambooHR, Deel, Jira Cloud, Linear, Snyk and People joins events read as their own events with connector links", async ({ page }) => {
  await mockSession(page, () => operator);
  const event = (id: string, kind: string) => ({
    ...first, id, kind, memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null,
  });
  const events = [
    event("9007199254741018", "crowdstrike_falcon_collected"),
    event("9007199254741017", "crowdstrike_falcon_schedule_configured"),
    event("9007199254741016", "microsoft_defender_endpoint_collected"),
    event("9007199254741015", "microsoft_defender_endpoint_schedule_configured"),
    event("9007199254741014", "datadog_collected"),
    event("9007199254741013", "datadog_schedule_configured"),
    event("9007199254741012", "onepassword_collected"),
    event("9007199254741011", "onepassword_schedule_configured"),
    event("9007199254741010", "pagerduty_collected"),
    event("9007199254741009", "pagerduty_schedule_configured"),
    event("9007199254741008", "bamboohr_collected"),
    event("9007199254741007", "bamboohr_schedule_configured"),
    event("9007199254741006", "deel_collected"),
    event("9007199254741005", "deel_schedule_configured"),
    event("9007199254741004", "jira_collected"),
    event("9007199254741003", "jira_schedule_configured"),
    event("9007199254741002", "linear_collected"),
    event("9007199254741001", "linear_schedule_configured"),
    event("9007199254741000", "snyk_collected"),
    event("9007199254740999", "snyk_schedule_configured"),
    event("9007199254740998", "snowflake_collected"),
    event("9007199254740997", "snowflake_schedule_configured"),
    event("9007199254740996", "tenable_vm_collected"),
    event("9007199254740995", "tenable_vm_schedule_configured"),
    event("9007199254740994", "qualys_vmdr_collected"),
    event("9007199254740993", "qualys_vmdr_schedule_configured"),
    event("9007199254740992", "people_joins_collected"),
    event("9007199254740991", "people_joins_training_imported"),
    event("9007199254740990", "people_joins_screening_imported"),
  ];
  const requestedKinds: Array<string | null> = [];
  await page.route(activityPath, (route) => {
    const kind = new URL(route.request().url()).searchParams.get("kind");
    requestedKinds.push(kind);
    const wanted = kind ? new Set(kind.split(",")) : null;
    const matched = wanted ? events.filter((item) => wanted.has(item.kind)) : events;
    return route.fulfill({ json: { access: operator, events: matched, nextBefore: null } });
  });
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(29);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.nth(0)).toContainText("CrowdStrike Falcon check run");
  await expect(rows.nth(1)).toContainText("CrowdStrike Falcon schedule updated");
  await expect(rows.nth(2)).toContainText("Microsoft Defender for Endpoint check run");
  await expect(rows.nth(3)).toContainText("Microsoft Defender for Endpoint schedule updated");
  await expect(rows.nth(4)).toContainText("Datadog check run");
  await expect(rows.nth(5)).toContainText("Datadog schedule updated");
  await expect(rows.nth(8)).toContainText("PagerDuty check run");
  await expect(rows.nth(9)).toContainText("PagerDuty schedule updated");
  await expect(rows.nth(10)).toContainText("BambooHR check run");
  await expect(rows.nth(11)).toContainText("BambooHR schedule updated");
  await expect(rows.nth(12)).toContainText("Deel check run");
  await expect(rows.nth(13)).toContainText("Deel schedule updated");
  await expect(rows.nth(14)).toContainText("Jira Cloud check run");
  await expect(rows.nth(15)).toContainText("Jira Cloud schedule updated");
  await expect(rows.nth(16)).toContainText("Linear check run");
  await expect(rows.nth(17)).toContainText("Linear schedule updated");
  await expect(rows.nth(18)).toContainText("Snyk check run");
  await expect(rows.nth(19)).toContainText("Snyk schedule updated");
  await expect(rows.nth(20)).toContainText("Snowflake check run");
  await expect(rows.nth(21)).toContainText("Snowflake schedule updated");
  await expect(rows.nth(22)).toContainText("Tenable VM check run");
  await expect(rows.nth(23)).toContainText("Tenable VM schedule updated");
  await expect(rows.nth(24)).toContainText("Qualys VMDR check run");
  await expect(rows.nth(25)).toContainText("Qualys VMDR schedule updated");
  await expect(rows.nth(26)).toContainText("People joins check run");
  await expect(rows.nth(27)).toContainText("Training completion import recorded");
  await expect(rows.nth(28)).toContainText("Pre-employment screening import recorded");

  // Datadog, PagerDuty, BambooHR, Deel and People joins activity events link to Connectors in the peek drawer (CONNECTOR_KIND_PREFIXES).
  await rows.nth(4).getByRole("link", { name: "Datadog check run" }).click();
  const datadogPeek = page.getByRole("dialog", { name: "Datadog check run" });
  await expect(datadogPeek).toBeVisible();
  await expect(datadogPeek.getByRole("link", { name: "Open connectors" })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "PagerDuty schedule updated" }).click();
  const pagerdutyPeek = page.getByRole("dialog", { name: "PagerDuty schedule updated" });
  await expect(pagerdutyPeek).toBeVisible();
  await expect(pagerdutyPeek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "BambooHR schedule updated" }).click();
  const bambooPeek = page.getByRole("dialog", { name: "BambooHR schedule updated" });
  await expect(bambooPeek).toBeVisible();
  await expectFilterMenuItem(page, bambooPeek, /Filter by connectors/i);
  await expect(bambooPeek.getByRole("link", { name: "Open connectors" })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Deel schedule updated" }).click();
  const deelPeek = page.getByRole("dialog", { name: "Deel schedule updated" });
  await expect(deelPeek).toBeVisible();
  await expectFilterMenuItem(page, deelPeek, /Filter by connectors/i);
  await expect(deelPeek.getByRole("link", { name: "Open connectors" })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Snyk schedule updated" }).click();
  const snykPeek = page.getByRole("dialog", { name: "Snyk schedule updated" });
  await expect(snykPeek).toBeVisible();
  await expectFilterMenuItem(page, snykPeek, /Filter by connectors/i);
  await expect(snykPeek.getByRole("link", { name: "Open connectors" })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Snowflake schedule updated" }).click();
  const snowflakePeek = page.getByRole("dialog", { name: "Snowflake schedule updated" });
  await expect(snowflakePeek).toBeVisible();
  await expectFilterMenuItem(page, snowflakePeek, /Filter by connectors/i);
  await expect(snowflakePeek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Tenable VM schedule updated" }).click();
  const tenablePeek = page.getByRole("dialog", { name: "Tenable VM schedule updated" });
  await expect(tenablePeek).toBeVisible();
  await expectFilterMenuItem(page, tenablePeek, /Filter by connectors/i);
  await expect(tenablePeek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Qualys VMDR schedule updated" }).click();
  const qualysPeek = page.getByRole("dialog", { name: "Qualys VMDR schedule updated" });
  await expect(qualysPeek).toBeVisible();
  await expectFilterMenuItem(page, qualysPeek, /Filter by connectors/i);
  await expect(qualysPeek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await activityTable(page).getByRole("link", { name: "Pre-employment screening import recorded" }).click();
  const peopleJoinsPeek = page.getByRole("dialog", { name: "Pre-employment screening import recorded" });
  await expect(peopleJoinsPeek).toBeVisible();
  await expectFilterMenuItem(page, peopleJoinsPeek, "Filter by connectors");
  await expect(peopleJoinsPeek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await page.keyboard.press("Escape");

  await page.goto("/activity?kind=onepassword_collected,onepassword_schedule_configured");
  await expect(rows).toHaveCount(2);
  expect(requestedKinds).toContain("onepassword_collected,onepassword_schedule_configured");
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.filter({ hasText: /onepassword_/ })).toHaveCount(0);
  const actionTexts = await rows.evaluateAll((items) =>
    items.map((item) => item.querySelector("td a")?.textContent?.trim() ?? ""),
  );
  expect(actionTexts).toHaveLength(2);
  expect(actionTexts.every((text) => text.includes("1Password"))).toBe(true);
  expect(new Set(actionTexts).size).toBe(2);

  await rows.nth(1).locator("td").first().getByRole("link").click();
  await expect(page).toHaveURL(/peek=9007199254741011/);
  const peek = page.getByRole("dialog", { name: /1Password/ });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await expectFilterMenuItem(page, peek, "Filter by connectors");
});

test("KnowBe4 runs and schedule changes read as their own events and link to the check or connectors", async ({ page }) => {
  await mockSession(page, () => operator);
  const base = {
    ...first,
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [
    {
      ...base,
      id: "9007199254741022",
      kind: "knowbe4_collected",
      checkId: "chk-knowbe4-1",
      checkTitle: "Every active person completed security awareness training in the window",
    },
    {
      ...base,
      id: "9007199254741021",
      kind: "knowbe4_schedule_configured",
    },
  ], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.nth(0)).toContainText("KnowBe4 check run");
  await expect(rows.nth(1)).toContainText("KnowBe4 schedule updated");

  await activityTable(page).getByRole("link", { name: "KnowBe4 check run" }).click();
  const runPeek = page.getByRole("dialog", { name: "KnowBe4 check run" });
  await expect(runPeek.getByRole("link", { name: "Open check", exact: true }))
    .toHaveAttribute("href", "/evidence?check=chk-knowbe4-1");
  await page.keyboard.press("Escape");
  await expect(runPeek).toBeHidden();

  await activityTable(page).getByRole("link", { name: "KnowBe4 schedule updated" }).click();
  const schedulePeek = page.getByRole("dialog", { name: "KnowBe4 schedule updated" });
  await expect(schedulePeek.getByRole("link", { name: "Open connectors", exact: true }))
    .toHaveAttribute("href", "/connectors");
});

test("a due date change names the request, both due dates, the reason and who changed it", async ({ page }) => {
  await mockSession(page, () => operator);
  const changed = {
    ...first, id: "9007199254740999", kind: "control_evidence_request_due_date_changed", memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"), actor: null, previousMember: null, auditItemId: "17",
    controlId: "12", controlRevision: 2, controlTitle: "Access reviews",
    evidenceRequestPrompt: "Export the quarterly access review", previousDueOn: "2026-12-07", dueOn: "2026-12-21",
    dueChangeReason: "The reviewer is away until the 18th",
  };
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [changed], nextBefore: null } }));
  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(1);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.getByText("Priya Shah")).toBeVisible();
  await expect(rows.getByText("Export the quarterly access review")).toBeVisible();
  await expect(rows.getByText("The reviewer is away until the 18th")).toBeVisible();
  await expect(rows.locator("time[datetime^='2026-12-07']")).toHaveCount(1);
  await expect(rows.locator("time[datetime^='2026-12-21']")).toHaveCount(1);
  await expect(rows.getByRole("button", { name: /^Copy audit item/ })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

const daysFromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
const proposer = person("risk-proposer", "Priya Shah");
const approver = person("risk-approver", "Omar Haddad");
const riskProposed = {
  ...first, id: "9007199254741010", kind: "risk_acceptance_proposed", memberId: proposer.id,
  member: proposer, actor: null, previousMember: null, reviewer: null,
  auditItemId: null, riskId: "41", riskTitle: "Unpatched edge routers",
  riskAcceptance: {
    proposedBy: proposer, reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE", reviewOn: daysFromNow(90), singleOperator: false,
  },
};

test("a risk acceptance proposal and its decisions name the risk, the proposer and the rule", async ({ page }) => {
  await mockSession(page, () => operator);
  const decided = { ...riskProposed, memberId: approver.id, member: approver };
  const events = [
    { ...riskProposed, id: "9007199254741015", kind: "risk_acceptance_withdrawn", riskTitle: "Withdrawn exposure",
      riskAcceptance: { ...riskProposed.riskAcceptance, reasonCode: "PROPORTIONALITY_COST_VS_IMPACT" } },
    { ...decided, id: "9007199254741014", kind: "risk_acceptance_rejected", riskTitle: "Rejected exposure" },
    { ...riskProposed, id: "9007199254741013", kind: "risk_acceptance_approved", riskTitle: "Self approved exposure",
      riskAcceptance: { ...riskProposed.riskAcceptance, singleOperator: true } },
    { ...decided, id: "9007199254741012", kind: "risk_acceptance_approved", riskTitle: "Independently approved exposure" },
    { ...riskProposed, id: "9007199254741011", riskTitle: "Proposed exposure",
      riskAcceptance: { ...riskProposed.riskAcceptance, reasonCode: "INSURED_OR_CONTRACTUALLY_CAPPED" } },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(5);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  const withdrawn = rows.filter({ hasText: "Withdrawn exposure" });
  await expect(withdrawn).toContainText("Risk acceptance withdrawn");
  await expect(withdrawn).toContainText("Priya Shah");
  await expect(withdrawn).toContainText(riskAcceptanceReasons.PROPORTIONALITY_COST_VS_IMPACT.label);
  await expect(withdrawn).not.toContainText(/Proposed by/);
  await expect(withdrawn).not.toContainText(/Independent approver/);
  await expect(withdrawn).not.toContainText(/No independent approver/);
  await expect(withdrawn.locator(`time[datetime="${riskProposed.riskAcceptance.reviewOn}"]`)).toHaveCount(0);

  const proposal = rows.filter({ hasText: "Risk acceptance proposed" });
  await expect(proposal).toContainText("Priya Shah");
  await expect(proposal).toContainText("Proposed exposure");
  await expect(proposal).toContainText(riskAcceptanceReasons.INSURED_OR_CONTRACTUALLY_CAPPED.label);
  await expect(proposal.locator(`time[datetime="${riskProposed.riskAcceptance.reviewOn}"]`)).toHaveCount(1);
  await expect(proposal).not.toContainText(/Proposed by/);

  const independent = rows.filter({ hasText: "Independently approved exposure" });
  await expect(independent).toContainText("Risk acceptance approved");
  await expect(independent).toContainText("Omar Haddad");
  await expect(independent).toContainText(/Proposed by.*Priya Shah/);
  await expect(independent).toContainText(/Independent approver/);
  await expect(independent).not.toContainText(/No independent approver/);
  await expect(independent.locator(`time[datetime="${riskProposed.riskAcceptance.reviewOn}"]`)).toHaveCount(1);

  const single = rows.filter({ hasText: "Self approved exposure" });
  await expect(single).toContainText("Risk acceptance approved");
  await expect(single).toContainText(/Proposed by.*Priya Shah/);
  await expect(single).toContainText(/No independent approver/);

  const rejected = rows.filter({ hasText: "Rejected exposure" });
  await expect(rejected).toContainText("Risk acceptance rejected");
  await expect(rejected).toContainText("Omar Haddad");
  await expect(rejected).toContainText(/Proposed by.*Priya Shah/);
  await expect(rejected).toContainText(/Independent approver/);
  await expect(rejected).not.toContainText(/No independent approver/);
  await expect(rejected.locator(`time[datetime="${riskProposed.riskAcceptance.reviewOn}"]`)).toHaveCount(0);

  const table = activityTable(page);
  await expect(table).not.toContainText(proposer.id);
  await expect(table).not.toContainText(approver.id);
  await expect(table.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
  await expect(table.getByText("Audit item")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("rejects a risk acceptance event that contradicts itself", async ({ page }) => {
  await mockSession(page, () => operator);
  const accepted = riskProposed.riskAcceptance;
  const invalidEvents = [
    { kind: "risk_acceptance_withdrawn", riskAcceptance: { ...accepted, singleOperator: true } },
    { kind: "risk_acceptance_withdrawn", riskAcceptance: { ...accepted, proposedBy: person("another-proposer", "Anna Berg") } },
    { kind: "risk_acceptance_rejected", riskAcceptance: { ...accepted, singleOperator: true } },
    { kind: "risk_acceptance_rejected", riskAcceptance: { ...accepted, singleOperator: false } },
    { kind: "risk_acceptance_approved", riskAcceptance: { ...accepted, singleOperator: false } },
    { riskAcceptance: { ...accepted, singleOperator: true } },
    { riskAcceptance: { ...accepted, proposedBy: person("another-proposer", "Anna Berg") } },
    { riskAcceptance: { ...accepted, reasonCode: "NOT_A_REASON" } },
    { riskAcceptance: { ...accepted, reviewOn: "next quarter" } },
    { riskAcceptance: { ...accepted, reviewOn: "2026-13-01" } },
    { riskAcceptance: { ...accepted, reviewOn: "0000-01-01" } },
    { riskAcceptance: { ...accepted, singleOperator: "no" } },
    { riskAcceptance: null },
    { riskTitle: null },
    { riskId: null },
    { riskId: "0" },
    { checkId: "unexpected-check" },
    { auditItemId: "55" },
    { auditItemId: "report-1" },
    { kind: "signed_in" },
    { kind: "signed_in", riskId: null, riskTitle: null },
  ] as const;
  let target: Record<string, unknown> = invalidEvents[0];
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({ json: before === first.id
      ? { access: operator, events: [{ ...riskProposed, id: "3", memberId: proposer.id, ...target }], nextBefore: null }
      : { access: operator, events: [first], nextBefore: first.id } });
  });

  await page.goto("/?view=activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidEvent] of invalidEvents.entries()) {
    target = invalidEvent;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("Unpatched edge routers");
  }
});

test("labels Heroku, Render, DigitalOcean and MongoDB Atlas activity events without falling back to generic copy", async ({ page }) => {
  await mockSession(page, () => operator);
  const platformKinds = [
    ["heroku_connected", "Heroku connected"],
    ["heroku_disconnected", "Heroku disconnected"],
    ["heroku_collected", "Heroku check run"],
    ["heroku_schedule_configured", "Heroku schedule updated"],
    ["render_connected", "Render connected"],
    ["render_disconnected", "Render disconnected"],
    ["render_collected", "Render check run"],
    ["render_schedule_configured", "Render schedule updated"],
    ["digitalocean_connected", "DigitalOcean connected"],
    ["digitalocean_disconnected", "DigitalOcean disconnected"],
    ["digitalocean_collected", "DigitalOcean check run"],
    ["digitalocean_schedule_configured", "DigitalOcean schedule updated"],
    ["mongodb_atlas_connected", "MongoDB Atlas connected"],
    ["mongodb_atlas_disconnected", "MongoDB Atlas disconnected"],
    ["mongodb_atlas_collected", "MongoDB Atlas check run"],
    ["mongodb_atlas_schedule_configured", "MongoDB Atlas schedule updated"],
  ] as const;
  const events = platformKinds.map(([kind], index) => ({
    ...first,
    id: String(200 - index),
    kind,
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
  }));
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/?view=activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(platformKinds.length);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  for (const [, label] of platformKinds) {
    await expect(rows.filter({ hasText: label })).toHaveCount(1);
  }
});

test("renders policy distribution and audit policy activity events without exposing raw audit item IDs", async ({ page }) => {
  await mockSession(page, () => operator);
  const actor = {
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
  };
  const reviewerActor = {
    memberId: "assigned-reviewer",
    member: person("assigned-reviewer", "Anna Berg"),
    actor: null,
    previousMember: null,
  };
  const policyTarget = {
    policyId: "49",
    policyRevision: 2,
    policyTitle: "Acceptable use policy",
  };
  const engagementTarget = {
    auditEngagementId: "eng-soc2",
    auditEngagementTitle: "2026 SOC 2 audit",
  };
  const events = [
    { ...first, ...actor, id: "310", kind: "policy_audience_group_updated" },
    { ...first, ...actor, id: "309", kind: "policy_distribution_settings_updated", policyId: "49", policyRevision: null, policyTitle: "Acceptable use policy" },
    { ...first, ...actor, id: "308", kind: "policy_distribution_round_created", ...policyTarget },
    { ...first, ...actor, id: "307", kind: "policy_acknowledgement_reassigned", ...policyTarget },
    { ...first, ...actor, id: "306", kind: "policy_acknowledgement_reminded", ...policyTarget },
    { ...first, ...actor, id: "305", kind: "policy_directory_exclusion_recorded", policyId: "49", policyRevision: null, policyTitle: "Acceptable use policy" },
    { ...first, ...actor, id: "304", kind: "policy_directory_exclusion_recorded", policyId: null, policyRevision: null },
    { ...first, ...reviewerActor, id: "303", kind: "audit_policy_read", ...engagementTarget, ...policyTarget },
    { ...first, ...reviewerActor, id: "302", kind: "audit_policy_roster_read", ...engagementTarget, auditItemId: "15", ...policyTarget },
    { ...first, ...reviewerActor, id: "301", kind: "audit_policy_access_denied", ...engagementTarget, policyId: null, policyRevision: null },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(rows).toHaveCount(events.length);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);

  const expectedLabels = [
    "Policy audience group updated",
    "Policy distribution settings updated",
    "Policy distribution round created",
    "Policy acknowledgement reassigned",
    "Policy acknowledgement reminder sent",
    "Policy directory exclusion recorded",
    "Pinned policy viewed",
    "Pinned policy roster viewed",
    "Audit policy access refused",
  ] as const;
  for (const label of expectedLabels) {
    await expect(rows.filter({ hasText: label }).first()).toBeVisible();
  }

  const settingsRow = rows.filter({ hasText: "Policy distribution settings updated" });
  await expect(settingsRow).toContainText("Policy: Acceptable use policy");
  await expect(settingsRow).not.toContainText("revision");

  const roundRow = rows.filter({ hasText: "Policy distribution round created" });
  await expect(roundRow).toContainText("Policy: Acceptable use policy, revision 2");

  const rosterReadRow = rows.filter({ hasText: "Pinned policy roster viewed" });
  await expect(rosterReadRow).toContainText("Anna Berg");
  await expect(rosterReadRow).toContainText("Audit engagement: 2026 SOC 2 audit");
  await expect(rosterReadRow).toContainText("Policy: Acceptable use policy, revision 2");
  await expect(rosterReadRow).not.toContainText("Audit item");
  await expect(rosterReadRow).not.toContainText("15");

  const deniedRow = rows.filter({ hasText: "Audit policy access refused" });
  await expect(deniedRow).toContainText("Audit engagement: 2026 SOC 2 audit");
  await expect(deniedRow).not.toContainText("Audit item");
  await expect(table.getByRole("button", { name: /^Copy (policy|audit item|audit engagement)/ })).toHaveCount(0);

  // Filtering by audit policy viewed kinds with default reads=exclude reports viewed events in Export scope.
  for (const kind of ["audit_policy_read", "audit_policy_roster_read"] as const) {
    await page.goto(`/activity?kind=${kind}`);
    const exportButton = page.getByRole("button", { name: "Export", exact: true });
    await expect(exportButton).toBeEnabled();
    await exportButton.click();
    const exportDialog = page.getByRole("dialog", { name: "Export activity" });
    await expect(exportDialog).toBeVisible();
    await expect(exportDialog).toContainText("Selected event types (includes viewed)");
    await page.keyboard.press("Escape");
    await expect(exportDialog).toHaveCount(0);
  }
});

test("rejects invalid targets on policy distribution and audit policy activity events", async ({ page }) => {
  await mockSession(page, () => operator);
  const base = { ...first, id: "9007199254740994", memberId: "invalid-policy-event-member" };
  const invalidTargets: readonly Record<string, unknown>[] = [
    { kind: "policy_distribution_settings_updated", policyId: "49", policyRevision: 2 },
    { kind: "policy_directory_exclusion_recorded", policyId: "49", policyRevision: 1 },
    { kind: "policy_directory_exclusion_recorded", policyId: null, auditEngagementId: "eng-soc2" },
    { kind: "policy_distribution_round_created", policyId: "49", policyRevision: null },
    { kind: "policy_acknowledgement_reassigned", policyId: null, policyRevision: 2 },
    { kind: "policy_audience_group_updated", policyId: "49", policyRevision: 1 },
    { kind: "audit_policy_read", auditEngagementId: null, policyId: "49", policyRevision: 2 },
    { kind: "audit_policy_read", auditEngagementId: "eng-soc2", policyId: "49", policyRevision: null },
    { kind: "audit_policy_read", auditEngagementId: "eng-soc2", auditItemId: "15", policyId: "49", policyRevision: 2 },
    { kind: "audit_policy_roster_read", auditEngagementId: "eng-soc2", auditItemId: "0", policyId: "49", policyRevision: 2 },
    { kind: "audit_policy_roster_read", auditEngagementId: "eng-soc2", auditItemId: "roster-1", policyId: "49", policyRevision: 2 },
    { kind: "audit_policy_access_denied", auditEngagementId: "eng-soc2", auditItemId: "15" },
    { kind: "audit_policy_access_denied", auditEngagementId: `sha256:${"a".repeat(64)}` },
  ];
  let target: Record<string, unknown> = invalidTargets[0]!;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === first.id
        ? { access: operator, events: [{ ...base, ...target }], nextBefore: null }
        : { access: operator, events: [first], nextBefore: first.id },
    });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidTarget] of invalidTargets.entries()) {
    target = invalidTarget;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page), JSON.stringify(invalidTarget)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-policy-event-member");
  }
});

test("a scope first-day correction names the entry, both dates, the reason, and links to the entry", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  const corrected = {
    ...first,
    id: "9007199254741020",
    kind: "scope_entry_first_day_corrected",
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
    scopeEntryId: "22",
    scopeEntryName: "Payments API",
    previousInScopeFrom: "2026-12-01",
    inScopeFrom: "2025-01-01",
    scopeFirstDayReason: "Recorded after FY25 audit period started.",
  };
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [corrected], nextBefore: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [{ id: "22", name: "Payments API" }], nextBefore: null },
  }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(1);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  await expect(rows.getByText("scope_entry_first_day_corrected", { exact: true })).toHaveCount(0);
  await expect(rows.getByText("Scope entry first day corrected")).toBeVisible();
  await expect(rows.getByText("Priya Shah")).toBeVisible();
  await expect(rows.getByRole("link", { name: "Payments API", exact: true })).toHaveAttribute(
    "href",
    "/settings/program-scope?entry=22",
  );
  await expect(rows.locator('time[datetime="2026-12-01"]')).toHaveCount(1);
  await expect(rows.locator('time[datetime="2025-01-01"]')).toHaveCount(1);
  await expect(rows).toContainText("Recorded after FY25 audit period started.");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

  // Open the event peek and check both the deep link and the record filter action.
  await rows.getByRole("link", { name: "Scope entry first day corrected" }).click();
  const peek = page.getByRole("dialog", { name: "Scope entry first day corrected" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open scope entry", exact: true })).toHaveAttribute(
    "href",
    "/settings/program-scope?entry=22",
  );
  await (await filterMenuItem(page, peek, "Filter by this scope entry")).click();
  await expect(page).toHaveURL(/recordType=scope_entry/);
  await expect(page).toHaveURL(/recordId=22/);
});

test("shows a check exception's reason code beside its free text in Activity rows and peek", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  const checkBase = {
    ...first,
    checkId: "check-exception-reason-1",
    checkTitle: "Production change approval",
    memberId: proposer.id,
    member: proposer,
    actor: null,
    previousMember: null,
    reviewer: null,
  };
  const decisionDetail = { proposedBy: proposer, decidedAs: "operator", singleOperator: false };
  const events = [
    {
      ...checkBase,
      id: "9007199254741024",
      kind: "check_exception_approved",
      memberId: approver.id,
      member: approver,
      auditItemId: "42",
      exceptionDecision: decisionDetail,
      exceptionReasonCode: "PROPORTIONALITY_COST_VS_IMPACT",
      exceptionReason: "Compensating weekly review documented.",
    },
    {
      ...checkBase,
      id: "9007199254741023",
      kind: "check_exception_rejected",
      memberId: approver.id,
      member: approver,
      auditItemId: "41",
      exceptionDecision: decisionDetail,
      exceptionReasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION",
      exceptionReason: "Confirm compensating control before renewal.",
    },
    {
      ...checkBase,
      id: "9007199254741022",
      kind: "check_exception_proposed",
      exceptionReasonCode: "PROPORTIONALITY_COST_VS_IMPACT",
      exceptionReason: "Hardware rollout costs outweigh single-account impact.",
    },
    {
      ...checkBase,
      id: "9007199254741021",
      kind: "check_exception_proposed",
      checkId: "check-exception-reason-legacy",
      checkTitle: "Legacy branch check",
      exceptionReasonCode: null,
      exceptionReason: "Legacy proposal written before reason codes.",
    },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);

  const approvedRow = rows.filter({ hasText: "Check exception approved" });
  await expect(approvedRow).toContainText(riskAcceptanceReasons.PROPORTIONALITY_COST_VS_IMPACT.label);
  await expect(approvedRow).toContainText("Compensating weekly review documented.");

  const rejectedRow = rows.filter({ hasText: "Check exception rejected" });
  await expect(rejectedRow).toContainText(riskAcceptanceReasons.SHARED_CLOUD_PLATFORM_LIMITATION.label);
  await expect(rejectedRow).toContainText("Confirm compensating control before renewal.");

  const proposedRow = rows.filter({ hasText: "Check exception proposed" }).filter({ hasText: "Production change approval" });
  await expect(proposedRow).toContainText(riskAcceptanceReasons.PROPORTIONALITY_COST_VS_IMPACT.label);
  await expect(proposedRow).toContainText("Hardware rollout costs outweigh single-account impact.");

  const legacyRow = rows.filter({ hasText: "Legacy branch check" });
  await expect(legacyRow).toContainText("Legacy proposal written before reason codes.");
  await expect(activityAlert(page)).toHaveCount(0);

  // Event peek also displays the reason code beside the free text for proposed and decided events.
  await proposedRow.getByRole("link", { name: "Check exception proposed", exact: true }).click();
  const proposedPeek = page.getByRole("dialog", { name: "Check exception proposed" });
  await expect(proposedPeek).toBeVisible();
  await expect(proposedPeek).toContainText(riskAcceptanceReasons.PROPORTIONALITY_COST_VS_IMPACT.label);
  await expect(proposedPeek).toContainText("Hardware rollout costs outweigh single-account impact.");
  await page.keyboard.press("Escape");
  await expect(proposedPeek).toHaveCount(0);

  await approvedRow.getByRole("link", { name: "Check exception approved", exact: true }).click();
  const approvedPeek = page.getByRole("dialog", { name: "Check exception approved" });
  await expect(approvedPeek).toBeVisible();
  await expect(approvedPeek).toContainText(riskAcceptanceReasons.PROPORTIONALITY_COST_VS_IMPACT.label);
  await expect(approvedPeek).toContainText("Compensating weekly review documented.");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("rejects check exception activity events with an unknown or misplaced reason code", async ({ page }) => {
  await mockSession(page, () => operator);
  const base = {
    ...first,
    id: "9007199254740994",
    kind: "check_exception_proposed",
    memberId: "invalid-exception-reason-member",
    checkId: "check-invalid-reason",
  };
  const invalidEvents: readonly Record<string, unknown>[] = [
    { exceptionReasonCode: "NOT_A_REASON" },
    { exceptionReason: "   " },
    { kind: "signed_in", checkId: null, exceptionReasonCode: "RESIDUAL_RISK_WITHIN_APPETITE" },
    { kind: "signed_in", checkId: null, exceptionReason: "Unexpected reason on sign-in" },
  ];
  let target: Record<string, unknown> = invalidEvents[0]!;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === first.id
        ? { access: operator, events: [{ ...base, ...target }], nextBefore: null }
        : { access: operator, events: [first], nextBefore: first.id },
    });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidEvent] of invalidEvents.entries()) {
    target = invalidEvent;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page), JSON.stringify(invalidEvent)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-exception-reason-member");
  }
});

/** The row or peek reads its own roster decision and none of the other two. */
async function expectOktaDecision(scope: Locator, decision: OktaRosterDecisionRecord) {
  await expect(scope).toContainText(oktaRosterDecisionLabels[decision]);
  for (const [other, label] of Object.entries(oktaRosterDecisionLabels)) {
    if (other !== decision) await expect(scope).not.toContainText(label);
  }
}

test("shows account, decision, reason and expiry on Okta roster events after change and removal", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  const priya = person("fixture-operator", "Priya Shah");
  const omar = person("other-operator", "Omar Patel");
  const oktaBase = {
    ...first,
    kind: "okta_roster_changed",
    memberId: priya.id,
    member: priya,
    actor: null,
    previousMember: null,
    reviewer: null,
  };
  const events = [
    {
      ...oktaBase,
      id: "9007199254741033",
      memberId: omar.id,
      member: omar,
      auditItemId: "73",
      oktaAdministrator: "lena.novak@northwind.example",
      oktaRosterDecision: "removed",
      oktaRosterReason: "Support handover finished",
    },
    {
      ...oktaBase,
      id: "9007199254741032",
      memberId: omar.id,
      member: omar,
      auditItemId: "72",
      oktaAdministrator: "lena.novak@northwind.example",
      oktaRosterDecision: "excluded",
      oktaRosterReason: "Extended while onboarding finishes",
      oktaRosterExpiresOn: "2999-03-15",
    },
    {
      ...oktaBase,
      id: "9007199254741031",
      auditItemId: "71",
      oktaAdministrator: "lena.novak@northwind.example",
      oktaRosterDecision: "excluded",
      oktaRosterReason: "Covers support until the new hire starts",
      oktaRosterExpiresOn: "2999-01-31",
    },
    {
      ...oktaBase,
      id: "9007199254741030",
      auditItemId: "70",
      oktaAdministrator: "priya.shah@northwind.example",
      oktaRosterDecision: "expected",
    },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);

  // Newest first: removed, changed exclusion, initial exclusion, expected.
  await expectOktaDecision(rows.nth(0), "removed");
  await expect(rows.nth(0)).toContainText("lena.novak@northwind.example");
  await expect(rows.nth(0)).toContainText("Omar Patel");
  await expect(rows.nth(0)).toContainText("Support handover finished");
  await expect(rows.nth(0)).not.toContainText("Audit item");

  await expectOktaDecision(rows.nth(1), "excluded");
  await expect(rows.nth(1)).toContainText("lena.novak@northwind.example");
  await expect(rows.nth(1)).toContainText("Omar Patel");
  await expect(rows.nth(1)).toContainText("Extended while onboarding finishes");
  await expect(rows.nth(1)).toContainText("15 Mar 2999");
  await expect(rows.nth(1)).not.toContainText("2999-03-15");
  await expect(rows.nth(1)).not.toContainText("Audit item");

  await expectOktaDecision(rows.nth(2), "excluded");
  await expect(rows.nth(2)).toContainText("lena.novak@northwind.example");
  await expect(rows.nth(2)).toContainText("Priya Shah");
  await expect(rows.nth(2)).toContainText("Covers support until the new hire starts");
  await expect(rows.nth(2)).toContainText("31 Jan 2999");
  await expect(rows.nth(2)).not.toContainText("2999-01-31");
  await expect(rows.nth(2)).not.toContainText("Audit item");

  await expectOktaDecision(rows.nth(3), "expected");
  await expect(rows.nth(3)).toContainText("priya.shah@northwind.example");
  await expect(rows.nth(3)).not.toContainText("Audit item");
  await expect(activityAlert(page)).toHaveCount(0);

  // Opening an earlier replaced exclusion in Activity peek shows its own reason and formatted expiry.
  await rows.nth(2).getByRole("link", { name: "Okta roster decision recorded", exact: true }).click();
  const initialPeek = page.getByRole("dialog", { name: "Okta roster decision recorded" });
  await expect(initialPeek).toBeVisible();
  await expectOktaDecision(initialPeek, "excluded");
  await expect(initialPeek).toContainText("lena.novak@northwind.example");
  await expect(initialPeek).toContainText("Covers support until the new hire starts");
  await expect(initialPeek).toContainText("31 Jan 2999");
  await expect(initialPeek).not.toContainText("2999-01-31");
  await expect(initialPeek).not.toContainText("Audit item");
  await page.keyboard.press("Escape");
  await expect(initialPeek).toHaveCount(0);

  // Opening the removal event in Activity peek shows the account and removal reason.
  await rows.nth(0).getByRole("link", { name: "Okta roster decision recorded", exact: true }).click();
  const removedPeek = page.getByRole("dialog", { name: "Okta roster decision recorded" });
  await expect(removedPeek).toBeVisible();
  await expectOktaDecision(removedPeek, "removed");
  await expect(removedPeek).toContainText("lena.novak@northwind.example");
  await expect(removedPeek).toContainText("Support handover finished");
  await expect(removedPeek).not.toContainText("Audit item");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("rejects Okta roster activity events with invalid decision, expiry or misplaced fields", async ({ page }) => {
  await mockSession(page, () => operator);
  const base = {
    ...first,
    id: "9007199254740994",
    kind: "okta_roster_changed",
    memberId: "invalid-okta-roster-member",
    auditItemId: "71",
  };
  const invalidEvents: readonly Record<string, unknown>[] = [
    { oktaAdministrator: "lena.novak@northwind.example", oktaRosterDecision: "unknown" },
    { oktaAdministrator: "lena.novak@northwind.example", oktaRosterDecision: "excluded", oktaRosterExpiresOn: "not-a-date" },
    { oktaAdministrator: "lena.novak@northwind.example", oktaRosterDecision: "excluded", oktaRosterReason: "   " },
    { oktaAdministrator: "lena.novak@northwind.example", oktaRosterDecision: "removed", oktaRosterExpiresOn: "2999-01-31" },
    { kind: "signed_in", auditItemId: null, oktaAdministrator: "lena.novak@northwind.example" },
  ];
  let target: Record<string, unknown> = invalidEvents[0]!;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === first.id
        ? { access: operator, events: [{ ...base, ...target }], nextBefore: null }
        : { access: operator, events: [first], nextBefore: first.id },
    });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(table).toContainText("Access revoked");
  for (const [index, invalidEvent] of invalidEvents.entries()) {
    target = invalidEvent;
    const response = page.waitForResponse((item) => new URL(item.url()).searchParams.get("before") === first.id);
    await (index === 0 ? nextActivityPage(page) : page.getByRole("button", { name: "Retry", exact: true })).click();
    expect((await response).status()).toBe(200);
    await expect(activityAlert(page), JSON.stringify(invalidEvent)).toBeVisible();
    await expect(rows).toHaveCount(1);
    await expect(table).not.toContainText("invalid-okta-roster-member");
  }
});

test("names events from all six registers without raw IDs or dead links, and hides duplicate Audit item on gone incident reads", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  const base = {
    ...first,
    memberId: operator.memberId,
    member: person(operator.memberId, "Priya Shah"),
    actor: null,
    previousMember: null,
    reviewer: null,
  };
  const events = [
    { ...base, id: "512", kind: "processing_activity_created", auditItemId: "11" },
    {
      ...base,
      id: "511",
      kind: "processing_activity_revised",
      auditItemId: "999",
      retentionDueAt: "2027-12-03T09:10:00Z",
    },
    { ...base, id: "510", kind: "processing_register_exported", auditItemId: "7" },
    { ...base, id: "509", kind: "dsr_created", auditItemId: "22", dsrRef: "DSR-2026-041" },
    {
      ...base,
      id: "508",
      kind: "vulnerability_created",
      vulnerabilityId: "33",
      vulnerabilityTitle: "Upgrade OpenSSL on billing gateway",
    },
    { ...base, id: "507", kind: "change_record_implemented" },
    { ...base, id: "506", kind: "incident_created", incidentId: "55", incidentTitle: "Export leak" },
    {
      ...base,
      id: "505",
      kind: "audit_incident_read",
      incidentId: "55",
      incidentTitle: "Export leak",
      auditEngagementId: "eng-1",
      auditEngagementTitle: "2026 SOC 2",
      auditItemId: "55",
    },
    {
      ...base,
      id: "504",
      kind: "audit_incident_read",
      incidentId: "55",
      incidentTitle: null,
      auditEngagementId: "eng-1",
      auditEngagementTitle: "2026 SOC 2",
      auditItemId: "55",
    },
    {
      ...base,
      id: "503",
      kind: "internal_audit_created",
      auditItemId: "61",
      internalAuditTitle: "Q4 internal ISMS audit",
    },
    {
      ...base,
      id: "502",
      kind: "management_review_completed",
      auditItemId: "62",
      managementReviewTitle: "Q4 management review",
    },
    {
      ...base,
      id: "501",
      kind: "nonconformity_created",
      auditItemId: "63",
      nonconformityTitle: "Missing MFA on staging bastion",
    },
    {
      ...base,
      id: "500",
      kind: "audit_processing_export_read",
      auditEngagementId: "eng-gone",
      auditEngagementTitle: null,
      auditItemId: "7",
    },
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity?reads=include");

  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(rows).toHaveCount(events.length);

  // Every event renders a plain label and never exposes raw slugs, generic Audit item, or raw numeric IDs.
  await expect(table.getByText("Recorded activity")).toHaveCount(0);
  await expect(table.getByText(/\bAudit item\b/)).toHaveCount(0);
  for (const event of events) {
    await expect(table.getByText(event.kind, { exact: true })).toHaveCount(0);
  }
  for (const rawIdText of [
    "Processing activity 11",
    "Processing activity 999",
    "Processing register export 7",
    "Audit item 11",
    "Audit item 999",
    "Audit item 7",
  ]) {
    await expect(table).not.toContainText(rawIdText);
  }
  await expect(table.locator('a[href="/privacy/processing-activities/11"]')).toHaveCount(0);
  await expect(table.locator('a[href="/privacy/processing-activities/999"]')).toHaveCount(0);

  const rowById = (id: string) => rows.filter({ has: page.locator(`a[href*="peek=${id}"]`) });

  // Processing activities and exports link to /privacy/processing-activities (including with retentionDueAt set).
  for (const id of ["512", "511", "510"] as const) {
    await expect(rowById(id).getByRole("link", { name: "Processing activities", exact: true }))
      .toHaveAttribute("href", "/privacy/processing-activities");
  }
  await expect(rowById("511").locator('time[datetime="2027-12-03T09:10:00Z"]')).toBeVisible();

  // Change records link to /changes, and live named records link to their exact routes.
  await expect(rowById("507").getByRole("link", { name: "Change records", exact: true }))
    .toHaveAttribute("href", "/changes");
  await expect(rowById("509").locator('a[href="/privacy/requests?request=22"]')).toBeVisible();
  await expect(rowById("508").locator('a[href="/vulnerabilities/33"]')).toBeVisible();
  await expect(rowById("506").locator('a[href="/incidents/55"]')).toBeVisible();
  await expect(rowById("505").locator('a[href="/incidents/55"]')).toBeVisible();
  await expect(rowById("505").locator('a[href="/audits/engagements?engagement=eng-1"]')).toBeVisible();
  await expect(rowById("505")).not.toContainText("Audit item");
  await expect(rowById("503").locator('a[href="/audits/internal?section=audits&audit=61"]')).toBeVisible();
  await expect(rowById("502").locator('a[href="/audits/internal?section=reviews&review=62"]')).toBeVisible();
  await expect(rowById("501").locator('a[href="/audits/internal?section=corrective-actions&nonconformity=63"]'))
    .toBeVisible();

  // Gone-incident audit_incident_read renders unlinked Incident ID + No longer exists, zero Audit item, zero dead link.
  const goneIncidentRow = rowById("504");
  await expect(goneIncidentRow).toContainText("Audit engagement: 2026 SOC 2");
  await expect(goneIncidentRow.locator('a[href="/audits/engagements?engagement=eng-1"]')).toBeVisible();
  await expect(goneIncidentRow).toContainText("Incident");
  await expect(goneIncidentRow).toContainText("55");
  await expect(goneIncidentRow).toContainText("No longer exists");
  await expect(goneIncidentRow.getByRole("button", { name: "Copy incident", exact: true })).toHaveCount(0);
  await expect(goneIncidentRow.locator('a[href="/incidents/55"]')).toHaveCount(0);
  await expect(goneIncidentRow).not.toContainText("Audit item");

  // audit_processing_export_read with a deleted engagement renders unlinked Audit engagement + No longer exists,
  // zero Audit item, zero duplicate Processing activities fallback, and no Open footer link in Peek.
  const goneExportRow = rowById("500");
  await expect(goneExportRow).toContainText("Audit engagement");
  await expect(goneExportRow).toContainText("eng-gone");
  await expect(goneExportRow).toContainText("No longer exists");
  await expect(goneExportRow.getByRole("button", { name: "Copy audit engagement", exact: true })).toHaveCount(0);
  // The peek is the details view: there the identifier keeps its copy button.
  await table.locator('a[href*="peek=500"]').click();
  const goneExportRowPeek = page.getByRole("dialog").filter({ hasText: "eng-gone" });
  await expect(goneExportRowPeek.getByRole("button", { name: "Copy audit engagement", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(goneExportRowPeek).toHaveCount(0);
  await expect(goneExportRow.locator('a[href="/audits/engagements?engagement=eng-gone"]')).toHaveCount(0);
  await expect(goneExportRow.getByRole("link", { name: "Processing activities" })).toHaveCount(0);
  await expect(goneExportRow).not.toContainText("Audit item");
  await expect(goneExportRow).not.toContainText("Processing register export 7");

  // Peek on processing_activity_created opens /privacy/processing-activities with zero raw ID or unverified record link.
  await table.locator('a[href*="peek=512"]').click();
  const createdPeek = page.getByRole("dialog", { name: "Processing activity created" });
  await expect(createdPeek).toBeVisible();
  await expect(createdPeek).toContainText("Processing activities");
  await expect(createdPeek.getByRole("link", { name: "Processing activities", exact: true })).toHaveCount(0);
  await expect(createdPeek.getByRole("link", { name: "Open processing activities", exact: true }))
    .toHaveAttribute("href", "/privacy/processing-activities");
  await expect(createdPeek.locator('a[href="/privacy/processing-activities/11"]')).toHaveCount(0);
  await expect(createdPeek).not.toContainText("Processing activity 11");
  await expect(createdPeek).not.toContainText("Audit item");
  await page.keyboard.press("Escape");
  await expect(createdPeek).toHaveCount(0);

  // Peek on processing_activity_revised (missing/unverified ID 999 + retentionDueAt) opens /privacy/processing-activities only.
  await table.locator('a[href*="peek=511"]').click();
  const revisedPeek = page.getByRole("dialog", { name: "Processing activity revised" });
  await expect(revisedPeek).toBeVisible();
  await expect(revisedPeek).toContainText("Processing activities");
  await expect(revisedPeek.getByRole("link", { name: "Processing activities", exact: true })).toHaveCount(0);
  await expect(revisedPeek.getByRole("link", { name: "Open processing activities", exact: true }))
    .toHaveAttribute("href", "/privacy/processing-activities");
  await expect(revisedPeek.locator('a[href="/privacy/processing-activities/999"]')).toHaveCount(0);
  await expect(revisedPeek).not.toContainText("Processing activity 999");
  await expect(revisedPeek).not.toContainText("Audit item");
  await page.keyboard.press("Escape");
  await expect(revisedPeek).toHaveCount(0);

  // Peek on change_record_implemented opens /changes.
  await table.locator('a[href*="peek=507"]').click();
  const changePeek = page.getByRole("dialog", { name: "Change record implemented" });
  await expect(changePeek).toBeVisible();
  await expect(changePeek).toContainText("Change records");
  await expect(changePeek.getByRole("link", { name: "Change records", exact: true })).toHaveCount(0);
  await expect(changePeek.getByRole("link", { name: "Open change records", exact: true }))
    .toHaveAttribute("href", "/changes");
  await page.keyboard.press("Escape");
  await expect(changePeek).toHaveCount(0);

  // Peek on gone-incident audit_incident_read renders unlinked gone incident, zero Audit item, and no Open incident link.
  await table.locator('a[href*="peek=504"]').click();
  const goneIncidentPeek = page.getByRole("dialog", { name: "Incident viewed" });
  await expect(goneIncidentPeek).toBeVisible();
  await expect(goneIncidentPeek).toContainText("Audit engagement: 2026 SOC 2");
  await expect(goneIncidentPeek).toContainText("Incident");
  await expect(goneIncidentPeek).toContainText("55");
  await expect(goneIncidentPeek).toContainText("No longer exists");
  await expect(goneIncidentPeek).not.toContainText("Audit item");
  await expect(goneIncidentPeek.locator('a[href="/incidents/55"]')).toHaveCount(0);
  await expect(goneIncidentPeek.getByRole("link", { name: "Open incident" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(goneIncidentPeek).toHaveCount(0);

  // Peek on audit_processing_export_read for a deleted engagement has no Open footer link and no duplicate fallback.
  await table.locator('a[href*="peek=500"]').click();
  const goneExportPeek = page.getByRole("dialog", { name: "Processing register export viewed" });
  await expect(goneExportPeek).toBeVisible();
  await expect(goneExportPeek).toContainText("Audit engagement");
  await expect(goneExportPeek).toContainText("eng-gone");
  await expect(goneExportPeek).toContainText("No longer exists");
  await expect(goneExportPeek).not.toContainText("Audit item");
  await expect(goneExportPeek.getByRole("link", { name: "Processing activities" })).toHaveCount(0);
  await expect(goneExportPeek.getByRole("link", { name: /^Open / })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(goneExportPeek).toHaveCount(0);

  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("Export stays a visible header button at every width and is disabled while the log is empty", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events: [], nextBefore: null } }));
  await page.goto("/?view=activity");
  await expect(page.getByRole("heading", { name: "No activity yet", exact: true })).toBeVisible();

  const exportButton = page.getByRole("button", { name: "Export", exact: true });
  await expect(exportButton).toBeVisible();
  await expect(exportButton).toBeDisabled();
  // A menu that held only Export would hide it, and the reason it is disabled, behind a "...".
  await expect(page.getByRole("button", { name: "More actions", exact: true })).toHaveCount(0);
});
