import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { Finding, FindingDetails, Report } from "../src/external-findings/transport";
import { routeChecks } from "./support/checkRoutes";
import { chosenPerson, memberPage } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";

const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "operator-1", role: "operator" };
const tester: WorkspaceAccess = { workspaceId: "alpha", memberId: "tester-1", role: "tester" };
const olga = { id: "operator-1", displayName: "Olga One", active: true };
const oskar = { id: "operator-2", displayName: "Oskar Two", active: true };

const awaiting: Finding = {
  id: "finding-edit",
  workspaceId: "alpha",
  title: "Session cookie lacks SameSite attribute",
  scope: "Inspect auth cookie flags returned after OIDC callback.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-1",
  createdAt: "2026-10-12T12:00:00Z",
  latestOutcome: null,
};

const report: Report = {
  id: "report-1",
  findingId: awaiting.id,
  revisionNumber: 1,
  recordedByMemberId: "tester-1",
  assessedOn: "2026-10-15",
  recordedAt: "2026-10-15T14:20:00Z",
  documentReference: "CUSTODIAN-RPT-2026-001.pdf",
  documentDigest: `sha256:${"a".repeat(64)}`,
  summary: "Confirmed the session cookie is sent cross-site.",
  outcome: "finding_confirmed",
};

function details(finding: Finding, reports: Report[]): FindingDetails {
  return { ...finding, reports, nextBeforeRevision: null, reportFileLimits: null };
}

function task(overrides: Record<string, unknown> = {}) {
  return {
    id: "rem-edit",
    sourceKind: "external_finding",
    sourceId: awaiting.id,
    title: awaiting.title,
    failedAt: "2026-10-15T14:20:00Z",
    owner: oskar,
    unowned: false,
    severity: "high",
    defaultDueOn: "2026-10-29",
    dueOn: "2026-10-29",
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: true,
    verifiedAt: null,
    verifiedBy: null,
    history: [{ kind: "assigned", actor: olga, owner: oskar, recordedAt: "2026-10-15T15:00:00Z", severity: "high", dueOn: "2026-10-29" }],
    ...overrides,
  };
}

async function signIn(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const people: Array<[string, string]> = role === "tester"
      ? [["tester-1", "Tessa One"], ["tester-2", "Tomas Two"]]
      : role === "operator"
        ? [["operator-1", "Olga One"], ["operator-2", "Oskar Two"]]
        : [];
    return route.fulfill({ json: memberPage(access, people) });
  });
}

/** Serves one finding, its list and its remediation tasks; returns the PUT bodies the screen sent. */
async function serveFinding(
  page: Page,
  state: { finding: Finding; reports: Report[]; tasks: unknown[]; putStatuses?: number[] },
) {
  const edits: Array<Record<string, unknown>> = [];
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [state.finding], nextAfter: null } });
      return;
    }
    if (request.method() === "PUT") {
      const body = request.postDataJSON() as Record<string, unknown>;
      edits.push(body);
      const status = state.putStatuses?.shift() ?? 200;
      if (status !== 200) {
        await route.fulfill({ status, json: { error: status === 409 ? "original_report_already_recorded" : "unavailable" } });
        return;
      }
      state.finding = {
        ...state.finding,
        ...(typeof body.title === "string" ? { title: body.title } : {}),
        ...(typeof body.scope === "string" ? { scope: body.scope } : {}),
        ...(typeof body.testerMemberId === "string" ? { testerMemberId: body.testerMemberId } : {}),
        ...(typeof body.remediationOwnerMemberId === "string"
          ? { remediationOwnerMemberId: body.remediationOwnerMemberId, remediationOwner: oskar }
          : {}),
      };
      await route.fulfill({ json: state.finding });
      return;
    }
    await route.fulfill({ json: details(state.finding, state.reports) });
  });
  await page.route(/\/api\/remediations(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/remediations/due-dates") {
      await route.fulfill({ json: {
        discoveredOn: report.assessedOn, today: "2026-10-20",
        defaults: [
          { severity: "critical", dueOn: "2026-10-29" }, { severity: "high", dueOn: "2026-10-29" },
          { severity: "medium", dueOn: "2026-12-28" }, { severity: "low", dueOn: "2027-03-28" },
        ],
      } });
      return;
    }
    await route.fulfill({ json: { tasks: state.tasks } });
  });
  return edits;
}

test("an operator edits a finding's title, scope and tester before its first report, and a retry reuses the request", async ({ page }) => {
  await signIn(page, operator);
  const edits = await serveFinding(page, { finding: awaiting, reports: [], tasks: [], putStatuses: [502] });

  await page.goto(`/audits/findings?finding=${awaiting.id}`);
  await page.getByRole("button", { name: "Edit finding", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Edit finding" });
  const save = drawer.getByRole("button", { name: "Save finding", exact: true });
  // Nothing changed yet: the footer says so and nothing can be sent.
  await expectBlockedWithReason(drawer, save);

  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Session cookie sent cross-site");
  await drawer.getByRole("textbox", { name: /^Scope/ }).fill("Inspect auth cookies on every sign-in path.");
  await chosenPerson(drawer, "Tester").click();
  await page.keyboard.type("Tomas");
  await page.getByRole("option", { name: /^Tomas Two/ }).click();

  await save.click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await save.click();
  await expect(drawer).toHaveCount(0);

  expect(edits).toHaveLength(2);
  expect(edits[0]?.requestId).toBe(edits[1]?.requestId);
  const { requestId, ...sent } = edits[1]!;
  expect(requestId).toBeTruthy();
  // Only the fields that changed are sent; the remediation owner stays as it was.
  expect(sent).toEqual({
    workspaceId: "alpha",
    memberId: "operator-1",
    title: "Session cookie sent cross-site",
    scope: "Inspect auth cookies on every sign-in path.",
    testerMemberId: "tester-2",
  });
  await expect(page.getByRole("heading", { level: 1, name: "Session cookie sent cross-site" })).toBeVisible();
});

test("after the original report only the tester and remediation owner change, and a tester cannot edit", async ({ page, browser }) => {
  await signIn(page, operator);
  const confirmed = { ...awaiting, latestOutcome: "finding_confirmed" as const };
  const edits = await serveFinding(page, { finding: confirmed, reports: [report], tasks: [] });

  await page.goto(`/audits/findings?finding=${awaiting.id}`);
  await page.getByRole("button", { name: "Edit finding", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Edit finding" });
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toBeDisabled();
  await expect(drawer.getByRole("textbox", { name: /^Scope/ })).toBeDisabled();

  await chosenPerson(drawer, "Remediation owner").click();
  await page.keyboard.type("Oskar");
  await page.getByRole("option", { name: /^Oskar Two/ }).click();
  await drawer.getByRole("button", { name: "Save finding", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(edits).toHaveLength(1);
  const { requestId: _requestId, ...sent } = edits[0]!;
  expect(sent).toEqual({ workspaceId: "alpha", memberId: "operator-1", remediationOwnerMemberId: "operator-2" });
  // The recorded report is untouched.
  await expect(page.getByRole("region", { name: "Report history", exact: true }).getByText(report.summary)).toBeVisible();

  const testerContext = await browser.newContext();
  const testerPage = await testerContext.newPage();
  await signIn(testerPage, tester);
  await serveFinding(testerPage, { finding: confirmed, reports: [report], tasks: [] });
  await testerPage.goto(`/audits/findings?finding=${awaiting.id}`);
  await expect(testerPage.getByRole("button", { name: "Record retest", exact: true })).toBeVisible();
  await expect(testerPage.getByRole("button", { name: "Edit finding" })).toHaveCount(0);
  await testerContext.close();
});

test("the finding header and peek lead with the remediation step its state needs", async ({ page }) => {
  await signIn(page, operator);
  const confirmed = { ...awaiting, latestOutcome: "finding_confirmed" as const };
  const state = { finding: confirmed, reports: [report], tasks: [] as unknown[] };
  await serveFinding(page, state);

  // No task yet: Assign remediation leads the record's header on every tab.
  await page.goto(`/audits/findings?finding=${awaiting.id}`);
  await expect(page.getByRole("region", { name: "Report history", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Assign remediation", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Assign remediation" })).toBeVisible();
  await page.getByRole("dialog", { name: "Assign remediation" }).getByRole("button", { name: "Cancel", exact: true }).click();

  // In the peek the same step sits beside Open full record; its drawer takes the peek's place and gives it back.
  await page.goto(`/audits/findings?peek=${awaiting.id}`);
  const peek = page.getByRole("dialog", { name: awaiting.title });
  await peek.getByRole("button", { name: "Assign remediation", exact: true }).click();
  const assign = page.getByRole("dialog", { name: "Assign remediation" });
  await expect(assign).toBeVisible();
  await expect(peek).toBeHidden();
  await assign.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(peek).toBeVisible();

  // A recorded fix: the peek names the remediation state and owner, and Verify fix leads both views, once.
  state.tasks = [task({
    status: "fixed",
    fixDocument: { id: "81", version: 1, title: "Cookie flag patch" },
    fixedAt: "2026-10-22T14:00:00Z",
    fixedBy: oskar,
  })];
  await page.reload();
  await expect(peek.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(peek.getByText("Oskar Two").first()).toBeVisible();
  await expect(peek.getByRole("button", { name: "Verify fix", exact: true })).toBeVisible();

  await page.goto(`/audits/findings?finding=${awaiting.id}&tab=remediation`);
  await expect(page.getByRole("region", { name: "Remediation", exact: true }).getByText("Cookie flag patch").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Send back", exact: true })).toHaveCount(1);
});

test("a saved change of remediation owner shows the remediation task as the server now holds it", async ({ page }) => {
  await signIn(page, operator);
  const confirmed = { ...awaiting, latestOutcome: "finding_confirmed" as const };
  const assignedToOlga = { kind: "assigned", actor: olga, owner: olga, recordedAt: "2026-10-15T15:00:00Z", severity: "high", dueOn: "2026-10-29" };
  const state = { finding: confirmed, reports: [report], tasks: [task({ owner: olga, history: [assignedToOlga] })] as unknown[] };
  await serveFinding(page, state);

  const tasksRead = page.waitForResponse((response) => response.url().includes("/api/remediations?"));
  await page.goto(`/audits/findings?finding=${awaiting.id}&tab=remediation`);
  await tasksRead;
  await page.getByRole("button", { name: "Edit finding", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Edit finding" });
  await chosenPerson(drawer, "Remediation owner").click();
  await page.keyboard.type("Oskar");
  await page.getByRole("option", { name: /^Oskar Two/ }).click();
  // The server moves the open task the previous owner held to the new owner.
  state.tasks = [task({ history: [assignedToOlga, { kind: "assigned", actor: olga, owner: oskar, recordedAt: "2026-10-20T09:00:00Z" }] })];
  await drawer.getByRole("button", { name: "Save finding", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  await expect(page.getByRole("region", { name: "Remediation", exact: true }).getByText("Oskar Two").first()).toBeVisible();
});

test("recording a regression starts with fresh assignments and links back to the resolved record", { tag: "@matrix" }, async ({ page }) => {
  await signIn(page, operator);
  const resolved = { ...awaiting, latestOutcome: "resolved" as const };
  await serveFinding(page, { finding: resolved, reports: [{ ...report, outcome: "resolved" }], tasks: [] });
  const child = { ...awaiting, id: "later", title: "Recurring finding", remediationOwnerMemberId: oskar.id };
  let sent;
  await page.route("**/api/external-findings", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    sent = route.request().postDataJSON();
    return route.fulfill({ status: 201, json: child });
  });
  await page.route("**/api/external-findings/later*", (route) => route.fulfill({
    json: { ...details(child, []), recurrences: [{ id: resolved.id, title: resolved.title, earlier: true, recordedAt: child.createdAt }] },
  }));
  await page.goto(`/audits/findings?finding=${resolved.id}`);
  const open = page.getByRole("button", { name: "Record regression", exact: true });
  await open.click();
  const drawer = page.getByRole("dialog", { name: "Record regression" });
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toHaveCount(0);
  await open.click();
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue(resolved.title);
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(child.title);
  await drawer.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Tessa One/ }).click();
  await drawer.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: /^Oskar Two/ }).click();
  await drawer.getByRole("button", { name: "Record regression" }).click();
  if (page.viewportSize()!.width >= 640) {
    await expect(page).toHaveURL(/peek=later/);
    await page.getByRole("link", { name: "Open full record" }).click();
  }
  await expect(page).toHaveURL(/finding=later/);
  expect(sent).toMatchObject({ regressionOf: resolved.id, title: child.title, scope: resolved.scope, testerMemberId: "tester-1", remediationOwnerMemberId: oskar.id });
  await page.getByRole("region", { name: "Related findings" }).getByRole("link", { name: resolved.title }).click();
  await expect(page).toHaveURL(/finding=finding-edit/);
});
