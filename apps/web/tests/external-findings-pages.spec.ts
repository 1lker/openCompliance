import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { Finding, FindingDetails, Report } from "../src/external-findings/transport";
import { TITLE_MAX } from "../src/shared/limits";
import { routeChecks } from "./support/checkRoutes";
import { chosenPerson, memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

const authPath = "**/api/authentication";
const sessionPath = "**/api/session";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "operator-1",
  role: "operator",
};

const testerAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "tester-1",
  role: "tester",
};

const validDigest1 = `sha256:${"a".repeat(64)}`;
const validDigest2 = `sha256:${"b".repeat(64)}`;
const validDigest3 = `sha256:${"c".repeat(64)}`;

const olga = { id: "operator-1", displayName: "Olga One", active: true };
const oskar = { id: "operator-2", displayName: "Oskar Two", active: true };

const findingPaged: Finding = {
  id: "finding-paged",
  workspaceId: "alpha",
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on api-legacy.example.com:443.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-2",
  createdAt: "2026-10-10T09:00:00Z",
  latestOutcome: "resolved",
};

const findingBeta: Finding = {
  id: "finding-beta",
  workspaceId: "alpha",
  title: "Missing HSTS preload header",
  scope: "Assess Strict-Transport-Security response headers across edge endpoints.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-2",
  createdAt: "2026-10-11T10:30:00Z",
  latestOutcome: "finding_confirmed",
};

const findingGamma: Finding = {
  id: "finding-gamma",
  workspaceId: "alpha",
  title: "Session cookie lacks SameSite attribute",
  scope: "Inspect auth cookie flags returned after OIDC callback.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-1",
  createdAt: "2026-10-12T12:00:00Z",
  latestOutcome: null,
};

const reportRev1: Report = {
  id: "report-1",
  findingId: findingPaged.id,
  revisionNumber: 1,
  recordedByMemberId: "tester-1",
  assessedOn: "2026-10-15",
  recordedAt: "2026-10-15T14:20:00Z",
  documentReference: "CUSTODIAN-RPT-2026-001.pdf",
  documentDigest: validDigest1,
  summary: "Confirmed TLS 1.1 handshake succeeds with CBC cipher suite.",
  outcome: "finding_confirmed",
};

const reportRev2: Report = {
  id: "report-2",
  findingId: findingPaged.id,
  revisionNumber: 2,
  recordedByMemberId: "tester-1",
  assessedOn: "2026-10-20",
  recordedAt: "2026-10-20T16:45:00Z",
  documentReference: "CUSTODIAN-RPT-2026-002.pdf",
  documentDigest: validDigest2,
  summary: "Retest confirms TLS 1.1 is disabled on all edge POPs.",
  outcome: "resolved",
};

interface MockFixDoc {
  id: string;
  version: number;
  title: string;
}

interface MockHistoryEntry {
  kind: "assigned" | "fixed" | "returned" | "verified";
  actor: typeof olga | null;
  owner: typeof olga | null;
  recordedAt: string;
  severity?: "high";
  dueOn?: string;
  dueReason?: string;
  note?: string;
  fixDocument?: MockFixDoc | null;
}

interface MockRemediationTask {
  id: string;
  sourceKind: string;
  sourceId: string;
  title: string;
  failedAt: string;
  owner: typeof olga | null;
  unowned: boolean;
  severity: "high";
  defaultDueOn: string | null;
  dueOn: string | null;
  dueReason: string | null;
  overdue: boolean;
  status: "open" | "fixed" | "verified";
  closedBy: "evidence" | null;
  fixDocument: MockFixDoc | null;
  fixedAt: string | null;
  fixedBy: typeof olga | null;
  selfVerified: boolean;
  fixerMayVerify: boolean;
  verifiedAt: string | null;
  verifiedBy: typeof olga | null;
  history: MockHistoryEntry[];
}

function makeTask(overrides: Partial<MockRemediationTask> = {}): MockRemediationTask {
  return {
    id: "rem-alpha",
    sourceKind: "external_finding",
    sourceId: findingPaged.id,
    title: findingPaged.title,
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
    history: [
      {
        kind: "assigned",
        actor: olga,
        owner: oskar,
        recordedAt: "2026-10-15T15:00:00Z",
        severity: "high",
        dueOn: "2026-10-29",
      },
    ],
    ...overrides,
  };
}

async function setupCommonRoutes(page: Page, access: WorkspaceAccess) {
  await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(sessionPath, (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const people: Array<[string, string]> = role === "tester"
      ? [["tester-1", "Tessa One"]]
      : role === "operator"
        ? [["operator-1", "Olga One"], ["operator-2", "Oskar Two"]]
        : [];
    return route.fulfill({ json: memberPage(access, people) });
  });
}

test("report history page 2 keeps header status, anchors retest checks to page 1 latest report, avoids slice-as-total counts, and resets to page 1 on submit", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);

  let latestOutcome: Finding["latestOutcome"] = "resolved";
  let page1Reports: Report[] = [reportRev2];
  const detailCursors: Array<string | null> = [];
  const submittedReports: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());

    if (url.pathname === "/api/external-findings" && request.method() === "GET") {
      await route.fulfill({
        json: { findings: [{ ...findingPaged, latestOutcome }], nextAfter: null },
      });
      return;
    }

    if (url.pathname === `/api/external-findings/${findingPaged.id}` && request.method() === "GET") {
      const beforeRevision = url.searchParams.get("beforeRevision");
      detailCursors.push(beforeRevision);
      if (beforeRevision === "2") {
        const page2: FindingDetails = {
          ...findingPaged,
          latestOutcome,
          reports: [reportRev1],
          nextBeforeRevision: null,
          reportFileLimits: null,
        };
        await route.fulfill({ json: page2 });
        return;
      }
      const page1: FindingDetails = {
        ...findingPaged,
        latestOutcome,
        reports: page1Reports,
        nextBeforeRevision: 2,
        reportFileLimits: null,
      };
      await route.fulfill({ json: page1 });
      return;
    }

    if (url.pathname === `/api/external-findings/${findingPaged.id}/reports` && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      submittedReports.push(body);
      const rev3: Report = {
        id: "report-3",
        findingId: findingPaged.id,
        revisionNumber: 3,
        recordedByMemberId: testerAccess.memberId,
        assessedOn: String(body.assessedOn),
        recordedAt: "2026-10-25T10:00:00Z",
        documentReference: String(body.documentReference),
        documentDigest: String(body.documentDigest),
        summary: String(body.summary),
        outcome: body.outcome as Report["outcome"],
      };
      latestOutcome = rev3.outcome;
      page1Reports = [rev3, reportRev2];
      await route.fulfill({ status: 201, json: rev3 });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/external-findings?finding=${findingPaged.id}`);

  const headerFacts = page.locator("#finding-detail header").first();
  await expect(headerFacts).toContainText("Resolved");

  // When additional report pages exist, neither the Reports tab nor Report history meta presents the 1-row slice as total.
  const reportsTab = page.getByRole("button", { name: /^Reports\b/ });
  await expect(reportsTab).toHaveAccessibleName("Reports");
  const reportHistory = page.getByRole("region", { name: "Report history", exact: true });
  await expect(reportHistory.getByText("1 revision", { exact: true })).toHaveCount(0);

  // Advance to report page 2 (which contains revision 1, outcome Finding confirmed).
  const reportPages = reportHistory.getByRole("navigation", { name: "Report history pages" });
  await reportPages.getByRole("button", { name: /next/i }).click();
  await expect(reportHistory.getByText("Revision 1", { exact: true })).toBeVisible();

  // Header status stays anchored to the newest report (Resolved), never flipping to Finding confirmed.
  await expect(headerFacts).toContainText("Resolved");
  await expect(headerFacts).not.toContainText("Finding confirmed");
  await expect(reportsTab).toHaveAccessibleName("Reports");
  await expect(reportHistory.getByText("1 revision", { exact: true })).toHaveCount(0);

  // Record retest opened from page 2 anchors next revision number (3) and date check (20 Oct 2026) to page 1's newest report.
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const retestDrawer = page.getByRole("dialog", { name: "Record retest" });
  await expect(retestDrawer).toContainText(/revision 3/i);

  // 2026-10-18 is after rev 1 (2026-10-15) but before rev 2 (2026-10-20), so client validation must reject it.
  await retestDrawer.getByRole("radio", { name: /^Still open/ }).check();
  await retestDrawer.getByLabel(/Assessed on/i).fill("2026-10-18");
  await retestDrawer.getByLabel(/Document reference/i).fill("CUSTODIAN-RPT-2026-003.pdf");
  await retestDrawer.getByLabel(/Revision fingerprint/i).fill(validDigest3);
  await retestDrawer.getByLabel(/Report summary/i).fill("Regression observed after ingress failover.");
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer.getByText(/20 Oct 2026/).first()).toBeVisible();
  expect(submittedReports).toHaveLength(0);

  // Submitting a valid retest date from page 2 records revision 3 and resets report pagination to page 1.
  await retestDrawer.getByLabel(/Assessed on/i).fill("2026-10-25");
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer).toBeHidden();
  expect(submittedReports).toHaveLength(1);

  await expect(reportHistory.getByText("Revision 3", { exact: true })).toBeVisible();
  await expect(reportHistory.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(headerFacts).toContainText("Still open");
  await expect(reportPages.getByRole("button", { name: /previous/i })).toBeDisabled();
  expect(detailCursors.at(-1)).toBeNull();
});

test("report history page-2 503 keeps active page anchored and recovers cleanly via Retry", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  let failPage2 = true;
  const detailCursors: Array<string | null> = [];

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());

    if (url.pathname === "/api/external-findings" && request.method() === "GET") {
      await route.fulfill({ json: { findings: [findingPaged], nextAfter: null } });
      return;
    }

    if (url.pathname === `/api/external-findings/${findingPaged.id}` && request.method() === "GET") {
      const beforeRevision = url.searchParams.get("beforeRevision");
      detailCursors.push(beforeRevision);
      if (beforeRevision === "2") {
        if (failPage2) {
          await route.fulfill({ status: 503, json: { error: "unavailable" } });
          return;
        }
        const page2: FindingDetails = {
          ...findingPaged,
          reports: [reportRev1],
          nextBeforeRevision: null,
          reportFileLimits: null,
        };
        await route.fulfill({ json: page2 });
        return;
      }
      const page1: FindingDetails = {
        ...findingPaged,
        reports: [reportRev2],
        nextBeforeRevision: 2,
        reportFileLimits: null,
      };
      await route.fulfill({ json: page1 });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/external-findings?finding=${findingPaged.id}`);

  const reportHistory = page.getByRole("region", { name: "Report history", exact: true });
  const reportPages = reportHistory.getByRole("navigation", { name: "Report history pages" });
  const prevButton = reportPages.getByRole("button", { name: /previous/i });
  const nextButton = reportPages.getByRole("button", { name: /next/i });

  await expect(reportHistory.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(nextButton).toBeEnabled();

  // Page 2 returns 503: page 1 stays visible and active, error Banner offers Retry, and Next never jumps to page 3.
  await nextButton.click();
  const errorBanner = reportHistory.getByRole("alert");
  await expect(errorBanner).toBeVisible();
  const retryButton = reportHistory.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(reportHistory.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(prevButton).toBeDisabled();

  // Clicking Next again still requests beforeRevision=2 (never an undefined page-3 cursor).
  await nextButton.click();
  await expect.poll(() => detailCursors.length).toBe(3);
  expect(detailCursors).toEqual([null, "2", "2"]);
  await expect(prevButton).toBeDisabled();

  // Clicking Retry on the error Banner recovers page 2 and advances pagination cleanly.
  failPage2 = false;
  await retryButton.click();
  await expect(reportHistory.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(reportHistory.getByRole("alert")).toHaveCount(0);
  await expect(prevButton).toBeEnabled();
  await expect(nextButton).toBeDisabled();
  expect(detailCursors.at(-1)).toBe("2");
});

test("remediation tab keeps finding A task hidden while finding B loads and orders same-timestamp history newest first", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  const taskA = makeTask({
    id: "rem-alpha",
    sourceId: findingPaged.id,
    title: findingPaged.title,
    status: "fixed",
    fixDocument: { id: "81", version: 1, title: "Alpha patch document" },
    fixedAt: "2026-10-22T14:00:00Z",
    fixedBy: oskar,
    history: [
      {
        kind: "assigned",
        actor: olga,
        owner: oskar,
        recordedAt: "2026-10-15T15:00:00Z",
        severity: "high",
        dueOn: "2026-10-29",
      },
      {
        kind: "fixed",
        actor: oskar,
        owner: null,
        recordedAt: "2026-10-22T14:00:00Z",
        fixDocument: { id: "80", version: 1, title: "First alpha attempt" },
      },
      {
        kind: "returned",
        actor: olga,
        owner: null,
        recordedAt: "2026-10-22T14:00:00Z",
        fixDocument: { id: "80", version: 1, title: "First alpha attempt" },
        note: "Missing edge probe log.",
      },
      {
        kind: "fixed",
        actor: oskar,
        owner: null,
        recordedAt: "2026-10-22T14:00:00Z",
        fixDocument: { id: "81", version: 1, title: "Alpha patch document" },
      },
    ],
  });

  const taskB = makeTask({
    id: "rem-beta",
    sourceId: findingBeta.id,
    title: findingBeta.title,
    status: "open",
    dueReason: "Scheduled with quarterly edge rollout.",
    defaultDueOn: "2026-10-25",
    dueOn: "2026-11-05",
    history: [
      {
        kind: "assigned",
        actor: olga,
        owner: oskar,
        recordedAt: "2026-10-16T09:00:00Z",
        severity: "high",
        dueOn: "2026-11-05",
        dueReason: "Scheduled with quarterly edge rollout.",
      },
    ],
  });

  let releaseBetaRemediation!: () => void;
  const betaRemediationGate = new Promise<void>((resolve) => {
    releaseBetaRemediation = resolve;
  });
  let betaRemediationRequested = false;

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [findingPaged, findingBeta], nextAfter: null } });
      return;
    }
    if (url.pathname === `/api/external-findings/${findingPaged.id}`) {
      await route.fulfill({
        json: { ...findingPaged, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null },
      });
      return;
    }
    if (url.pathname === `/api/external-findings/${findingBeta.id}`) {
      await route.fulfill({
        json: {
          ...findingBeta,
          reports: [{ ...reportRev1, id: "report-b-1", findingId: findingBeta.id }],
          nextBeforeRevision: null,
          reportFileLimits: null,
        },
      });
      return;
    }
    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.route(/\/api\/remediations(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    const sourceId = url.searchParams.get("sourceId");
    if (sourceId === findingBeta.id) {
      betaRemediationRequested = true;
      await betaRemediationGate;
      await route.fulfill({ json: { tasks: [taskB] } });
      return;
    }
    await route.fulfill({ json: { tasks: [taskA] } });
  });

  // Load finding A on the Remediation tab.
  await page.goto(`/external-findings?finding=${findingPaged.id}&tab=remediation`);
  const section = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(section.getByText("Alpha patch document", { exact: true }).first()).toBeVisible();

  // Same-timestamp history entries stay reversed from server (recorded_at, id) order: newest first.
  const historyItems = section.getByRole("list", { name: "Task history" }).getByRole("listitem");
  await expect(historyItems).toHaveCount(4);
  await expect(historyItems.nth(0)).toContainText("Alpha patch document");
  await expect(historyItems.nth(1)).toContainText("Fix sent back");
  await expect(historyItems.nth(1)).toContainText("Missing edge probe log.");
  await expect(historyItems.nth(2)).toContainText("First alpha attempt");
  await expect(historyItems.nth(3)).toContainText("Remediation assigned");

  // Switch to finding B's Remediation tab while finding B's GET /api/remediations fetch is held.
  await page.getByRole("navigation", { name: "Finding navigation" }).getByRole("link", { name: "External findings", exact: true }).click();
  const table = page.getByRole("table", { name: "Findings", exact: true });
  await table.getByRole("link", { name: findingBeta.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: findingBeta.title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("button", { name: "Remediation", exact: true }).click();

  await expect(page.getByRole("heading", { name: findingBeta.title, level: 1, exact: true })).toBeVisible();
  await expect.poll(() => betaRemediationRequested).toBe(true);

  // While finding B's remediation task is loading, finding A's task must not appear or stay interactive.
  await expect(section.getByText("Alpha patch document")).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Verify fix" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Send back" })).toHaveCount(0);

  // Releasing finding B's remediation fetch renders finding B's task cleanly.
  releaseBetaRemediation();
  await expect(section.getByText("Open", { exact: true })).toBeVisible();
  await expect(section.getByText(/Scheduled with quarterly edge rollout/).first()).toBeVisible();
  await expect(section.getByText("Alpha patch document")).toHaveCount(0);
});

test("remediation tab resets send-back dialog state on 409 conflict and aborts in-flight mutations on unmount", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  let task = makeTask({
    id: "rem-alpha",
    sourceId: findingPaged.id,
    owner: olga,
    status: "fixed",
    fixDocument: { id: "81", version: 1, title: "Alpha patch document" },
    fixedAt: "2026-10-22T14:00:00Z",
    fixedBy: olga,
    fixerMayVerify: true,
  });

  let verifyAborted = false;
  page.on("requestfailed", (request) => {
    if (request.url().includes(`/api/remediations/${task.id}/verify`)) {
      verifyAborted = true;
    }
  });

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [findingPaged], nextAfter: null } });
      return;
    }
    await route.fulfill({
      json: { ...findingPaged, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null },
    });
  });

  await page.route(/\/api\/remediations(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());

    if (url.pathname === "/api/remediations" && request.method() === "GET") {
      await route.fulfill({ json: { tasks: [task] } });
      return;
    }

    if (url.pathname === `/api/remediations/${task.id}/send-back` && request.method() === "POST") {
      // Simulate another manager sending the fix back first: task becomes open and POST returns 409.
      task = {
        ...task,
        status: "open",
        fixDocument: null,
        fixedAt: null,
        fixedBy: null,
      };
      await route.fulfill({ status: 409, json: { error: "remediation_conflict" } });
      return;
    }

    if (url.pathname === `/api/remediations/${task.id}/documents` && request.method() === "POST") {
      await route.fulfill({
        status: 201,
        json: { document: { id: "82", title: "Replacement patch" }, version: { version: 1 } },
      });
      return;
    }

    if (url.pathname === `/api/remediations/${task.id}/fix` && request.method() === "POST") {
      const fixDocument: MockFixDoc = { id: "82", version: 1, title: "Replacement patch" };
      task = {
        ...task,
        status: "fixed",
        fixDocument,
        fixedAt: "2026-10-23T09:00:00Z",
        fixedBy: olga,
        fixerMayVerify: true,
        history: [...task.history, { kind: "fixed", actor: olga, owner: null, recordedAt: "2026-10-23T09:00:00Z", fixDocument }],
      };
      await route.fulfill({ json: task });
      return;
    }

    if (url.pathname === `/api/remediations/${task.id}/verify` && request.method() === "POST") {
      // Never answer so only unmount abort ends the in-flight mutation.
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto(`/external-findings?finding=${findingPaged.id}&tab=remediation`);
  const section = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(section.getByRole("button", { name: "Send back", exact: true })).toBeVisible();

  // Trigger HTTP 409 on Send back, which transitions task to open and unmounts the Send fix back dialog.
  await section.getByRole("button", { name: "Send back", exact: true }).click();
  const sendBackDialog = page.getByRole("dialog", { name: "Send fix back" });
  await sendBackDialog.getByLabel(/Reason/i).fill("Missing verification trace.");
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();

  await expect(sendBackDialog).toHaveCount(0);
  await expect(section.getByText("Open", { exact: true })).toBeVisible();

  // Record a new fix so the task re-enters the fixed state; Send fix back must NOT pop open unprompted.
  await section.getByRole("button", { name: "Record fix", exact: true }).click();
  const fixDrawer = page.getByRole("dialog", { name: "Record fix" });
  await fixDrawer.locator("input[type=file]").setInputFiles({
    name: "replacement.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 replacement"),
  });
  await fixDrawer.getByLabel("Document title").fill("Replacement patch");
  await fixDrawer.getByRole("button", { name: "Record fix", exact: true }).click();
  await expect(fixDrawer).toHaveCount(0);
  await expect(section.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Send fix back" })).toHaveCount(0);

  // Start Verify fix, then switch to Reports tab mid-request; unmount must abort the in-flight POST.
  const verifyRequest = page.waitForRequest(`**/api/remediations/${task.id}/verify`);
  await section.getByRole("button", { name: "Verify fix", exact: true }).click();
  await verifyRequest;
  await page.getByRole("button", { name: /^Reports\b/ }).click();
  await expect(page.getByRole("region", { name: "Report history", exact: true })).toBeVisible();
  await expect.poll(() => verifyAborted, { timeout: 2_000 }).toBe(true);
  await expect(notifications(page)).not.toContainText("Fix verified");
});

test("finding record page suppresses the list PageHeader during loading, 500 error, and 404 unavailable states", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  let releaseLoadingDetail!: () => void;
  const loadingDetailGate = new Promise<void>((resolve) => {
    releaseLoadingDetail = resolve;
  });

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [findingPaged], nextAfter: null } });
      return;
    }
    if (url.pathname === "/api/external-findings/finding-loading") {
      await loadingDetailGate;
      await route.fulfill({ status: 500, json: { error: "internal_error" } });
      return;
    }
    if (url.pathname === "/api/external-findings/finding-missing") {
      await route.fulfill({ status: 404, json: { error: "not_found" } });
      return;
    }
    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // Loading state: record breadcrumbs are mounted and the list PageHeader is NOT rendered above them.
  await page.goto("/external-findings?finding=finding-loading");
  await expect(page.getByRole("navigation", { name: "Finding navigation" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "External findings", level: 1 })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);

  // 500 error state: still no list PageHeader above record breadcrumbs.
  releaseLoadingDetail();
  await expect(page.getByRole("heading", { name: "Could not load finding details", level: 2 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "External findings", level: 1 })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);

  // 404 unavailable state: still no list PageHeader above record breadcrumbs.
  await page.goto("/external-findings?finding=finding-missing");
  await expect(page.getByRole("heading", { name: "Finding unavailable", level: 2 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "External findings", level: 1 })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);

  // Returning to the list restores the External findings PageHeader cleanly.
  await page.getByRole("link", { name: "Back to findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "External findings", level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New finding", exact: true })).toBeVisible();
});

test("list pagination keeps page number and hrefs anchored on ?after= 503 and recovers cleanly on Retry", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  let failPage2 = true;

  await page.route(/\/api\/external-findings(\?|$)/, async (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "cursor-1") {
      if (failPage2) {
        await route.fulfill({ status: 503, json: { error: "unavailable" } });
        return;
      }
      await route.fulfill({ json: { findings: [findingBeta], nextAfter: "cursor-2" } });
      return;
    }
    if (after === "cursor-2") {
      await route.fulfill({ json: { findings: [findingGamma], nextAfter: null } });
      return;
    }
    await route.fulfill({ json: { findings: [findingPaged], nextAfter: "cursor-1" } });
  });

  await page.goto("/external-findings");

  const table = page.getByRole("table", { name: "Findings", exact: true });
  const listPages = page.getByRole("navigation", { name: "External findings pages" });
  await expect(table.getByRole("link", { name: findingPaged.title, exact: true })).toBeVisible();
  await expect(listPages.getByRole("link", { name: /previous/i })).toHaveCount(0);
  await expect(listPages.getByRole("link", { name: /next/i })).toHaveAttribute("href", /after=cursor-1/);

  // Clicking Next triggers ?after=cursor-1 which returns 503: page 1 rows stay visible and Pagination stays anchored on page 1.
  await listPages.getByRole("link", { name: /next/i }).click();
  const retryButton = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(table.getByRole("link", { name: findingPaged.title, exact: true })).toBeVisible();
  await expect(listPages.getByRole("link", { name: /previous/i })).toHaveCount(0);
  await expect(listPages.getByRole("link", { name: /next/i })).toHaveAttribute("href", /after=cursor-1/);

  // Retrying recovers page 2 cleanly, updating Previous (page 1) and Next (cursor-2).
  failPage2 = false;
  await retryButton.click();
  await expect(retryButton).toHaveCount(0);
  await expect(table.getByRole("link", { name: findingBeta.title, exact: true })).toBeVisible();
  await expect(listPages.getByRole("link", { name: /previous/i })).toHaveCount(1);
  await expect(listPages.getByRole("link", { name: /previous/i })).not.toHaveAttribute("href", /after=/);
  await expect(listPages.getByRole("link", { name: /next/i })).toHaveAttribute("href", /after=cursor-2/);

  // Advancing to page 3 links Previous back to page 2 (cursor-1).
  await listPages.getByRole("link", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: findingGamma.title, exact: true })).toBeVisible();
  await expect(listPages.getByRole("link", { name: /previous/i })).toHaveAttribute("href", /after=cursor-1/);
});

test("search and status filters query the server across pages so a page-2 match is found (IAN-686)", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  const page2Finding: Finding = {
    ...findingPaged,
    id: "finding-page-2",
    title: "Critical SSRF in webhook relay",
    scope: "Verify outbound webhook egress allow-listing.",
    latestOutcome: "resolved",
  };
  const allFindings = [findingBeta, findingGamma, page2Finding];
  const requestedParams: Array<{ after: string | null; q: string | null; status: string | null }> = [];
  let holdUnfiltered = false;
  let releaseUnfiltered!: () => void;
  const unfilteredGate = new Promise<void>((resolve) => {
    releaseUnfiltered = resolve;
  });
  let markUnfilteredSeen!: () => void;
  const unfilteredSeen = new Promise<void>((resolve) => {
    markUnfilteredSeen = resolve;
  });
  let failUnfilteredOnce = false;

  await page.route(/\/api\/external-findings(\?|$)/, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    const after = params.get("after");
    const q = params.get("q");
    const status = params.get("status");
    requestedParams.push({ after, q, status });

    if (q !== null && (q.includes("\0") || [...q.trim()].length > TITLE_MAX)) {
      await route.fulfill({
        status: 400,
        json: { error: "invalid_request", message: "Invalid request" },
      });
      return;
    }

    const needle = (q ?? "").trim().toLowerCase();
    const statuses = (status ?? "").split(",").filter(Boolean);
    const filtered = allFindings.filter((finding) => {
      const effectiveStatus = finding.latestOutcome ?? "awaiting_report";
      if (statuses.length > 0 && !statuses.includes(effectiveStatus)) return false;
      if (needle.length > 0 && !`${finding.title}\n${finding.scope}`.toLowerCase().includes(needle)) return false;
      return true;
    });

    if (!needle && statuses.length === 0) {
      if (after === "cursor-page-2") {
        await route.fulfill({ json: { findings: [page2Finding], total: allFindings.length, nextAfter: null } });
        return;
      }
      if (holdUnfiltered) {
        markUnfilteredSeen();
        await unfilteredGate;
      }
      if (failUnfilteredOnce) {
        failUnfilteredOnce = false;
        await route.fulfill({
          status: 503,
          json: { error: "database_unavailable", message: "Unavailable" },
        });
        return;
      }
      await route.fulfill({
        json: { findings: [findingBeta, findingGamma], total: allFindings.length, nextAfter: "cursor-page-2" },
      });
      return;
    }

    await route.fulfill({ json: { findings: filtered, total: filtered.length, nextAfter: null } });
  });

  await page.goto("/audits/findings");
  const table = page.getByRole("table", { name: "Findings", exact: true });
  const listPages = page.getByRole("navigation", { name: "External findings pages" });
  const searchBox = page.getByRole("searchbox", { name: "Search findings" });
  await expect(table.getByRole("link", { name: findingBeta.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: page2Finding.title, exact: true })).toHaveCount(0);
  await expect(listPages.getByRole("link", { name: /next/i })).toBeVisible();

  // Searching from page 1 queries the server with ?q= and returns the page-2 match directly.
  await searchBox.fill("SSRF");
  await expect(table.getByRole("link", { name: page2Finding.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: findingBeta.title, exact: true })).toHaveCount(0);
  await expect(listPages).toHaveCount(0);
  expect(requestedParams.at(-1)).toEqual({ after: null, q: "SSRF", status: null });

  // Clearing a zero-match search keeps the filter bar mounted and search focus in place
  // while the unfiltered response is in-flight or fails with 503.
  await searchBox.fill("zzz");
  await expect(page.getByRole("heading", { name: "No findings match", exact: true })).toBeVisible();
  holdUnfiltered = true;
  failUnfilteredOnce = true;
  await searchBox.focus();
  await searchBox.press("ControlOrMeta+a");
  await searchBox.press("Backspace");
  await unfilteredSeen;
  await expect(searchBox).toBeVisible();
  await expect(searchBox).toBeFocused();
  await expect(page.getByRole("heading", { name: "No external findings yet", exact: true })).toHaveCount(0);

  holdUnfiltered = false;
  releaseUnfiltered();
  const retryButton = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retryButton).toBeVisible();
  await expect(searchBox).toBeVisible();
  await expect(page.getByRole("heading", { name: "No external findings yet", exact: true })).toHaveCount(0);

  await retryButton.click();
  await expect(retryButton).toHaveCount(0);
  await expect(listPages.getByRole("link", { name: /next/i })).toBeVisible();
  await listPages.getByRole("link", { name: /next/i }).click();
  await expect(table.getByRole("link", { name: page2Finding.title, exact: true })).toBeVisible();

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Resolved", exact: true }).click();
  await page.keyboard.press("Escape");

  await expect(table.getByRole("link", { name: page2Finding.title, exact: true })).toBeVisible();
  await expect(listPages).toHaveCount(0);
  expect(requestedParams.at(-1)).toEqual({ after: null, q: null, status: "resolved" });

  // Over-long or NUL-bearing ?q= URLs are normalized to TITLE_MAX without NUL instead of looping on 400.
  const rawUrlQuery = `a\0${"b".repeat(TITLE_MAX + 5)}`;
  const expectedNormalized = `a${"b".repeat(TITLE_MAX - 1)}`;
  await page.goto(`/audits/findings?q=${encodeURIComponent(rawUrlQuery)}`);
  await expect(searchBox).toBeVisible();
  await expect(searchBox).toHaveValue(expectedNormalized);
  expect(requestedParams.at(-1)).toEqual({ after: null, q: expectedNormalized, status: null });
});

test("an operator assigns a confirmed finding's remediation from its record with the finding's owner filled in", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  const confirmed: Finding = { ...findingBeta, remediationOwner: oskar };
  const report: Report = { ...reportRev1, findingId: confirmed.id };
  let tasks: MockRemediationTask[] = [];
  const writes: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [confirmed], nextAfter: null } });
      return;
    }
    await route.fulfill({ json: { ...confirmed, reports: [report], nextBeforeRevision: null, reportFileLimits: null } });
  });
  await page.route(/\/api\/remediations(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/remediations/due-dates") {
      expect([url.searchParams.get("sourceKind"), url.searchParams.get("sourceId")]).toEqual(["external_finding", confirmed.id]);
      await route.fulfill({ json: {
        discoveredOn: report.assessedOn, today: "2026-10-20",
        defaults: [
          { severity: "critical", dueOn: "2026-10-29" }, { severity: "high", dueOn: "2026-10-29" },
          { severity: "medium", dueOn: "2026-12-28" }, { severity: "low", dueOn: "2027-03-28" },
        ],
      } });
      return;
    }
    if (url.pathname === "/api/remediations" && request.method() === "POST") {
      writes.push(request.postDataJSON() as Record<string, unknown>);
      const saved = makeTask({ id: "rem-beta", sourceId: confirmed.id, title: confirmed.title, owner: oskar });
      tasks = [saved];
      await route.fulfill({ json: saved });
      return;
    }
    await route.fulfill({ json: { tasks } });
  });

  await page.goto(`/audits/findings?finding=${confirmed.id}&tab=remediation`);
  const section = page.getByRole("region", { name: "Remediation", exact: true });
  await section.getByRole("button", { name: "Assign remediation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign remediation" });
  await expect(drawer).toContainText(confirmed.title);
  await expect(chosenPerson(drawer, "Owner")).toHaveAccessibleName(/Oskar Two/);

  await drawer.getByRole("radio", { name: /^High/ }).check();
  await drawer.getByRole("button", { name: "Assign remediation", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    sourceKind: "external_finding", sourceId: confirmed.id, ownerMemberId: "operator-2", severity: "high", dueOn: "2026-10-29",
  });
  await expect(notifications(page).getByText("Remediation assigned.")).toBeVisible();
});

test("Assign remediation leaves the owner to choose when the finding's remediation owner has left", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  const confirmed: Finding = { ...findingBeta, remediationOwner: { ...oskar, active: false } };
  const report: Report = { ...reportRev1, findingId: confirmed.id };
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [confirmed], nextAfter: null } });
      return;
    }
    await route.fulfill({ json: { ...confirmed, reports: [report], nextBeforeRevision: null, reportFileLimits: null } });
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
    await route.fulfill({ json: { tasks: [] } });
  });

  await page.goto(`/audits/findings?finding=${confirmed.id}&tab=remediation`);
  await page.getByRole("region", { name: "Remediation", exact: true }).getByRole("button", { name: "Assign remediation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign remediation" });
  await drawer.getByRole("radio", { name: /^High/ }).check();
  await expect(chosenPerson(drawer, "Owner")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Assign remediation", exact: true })).toBeDisabled();
});
