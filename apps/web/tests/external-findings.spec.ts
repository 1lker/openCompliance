import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { RemediationTaskRecord } from "../src/remediation/remediationTransport";
import type { Finding, FindingDetails, Report } from "../src/external-findings/transport";
import { routeChecks } from "./support/checkRoutes";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { chosenPerson, memberPage } from "./support/personPicker";
import { expectBlockedWithReason } from "./support/submitReason";
import { overlayExitSeen, watchOverlayExit } from "./support/overlayExit";
import { expectSelectedTabPanel } from "./support/tabs";

const sessionPath = "**/api/session";
const authPath = "**/api/authentication";

const operatorAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "operator-1",
  role: "operator",
};

const assigneeAccess: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "operator-2",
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

const sampleFinding1: Finding = {
  id: "finding-101",
  workspaceId: "alpha",
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on api-legacy.example.com:443.\nConfirm deprecated ciphers are disabled.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-2",
  createdAt: "2026-10-10T09:00:00Z",
  latestOutcome: "still_open",
};

const sampleFinding2: Finding = {
  id: "finding-102",
  workspaceId: "alpha",
  title: "Missing HSTS preload header",
  scope: "Assess Strict-Transport-Security response headers across public edge endpoints.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-2",
  remediationOwnerMemberId: "operator-1",
  createdAt: "2026-10-11T10:30:00Z",
  latestOutcome: "resolved",
};

const sampleFinding3: Finding = {
  id: "finding-103",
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
  findingId: "finding-101",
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
  findingId: "finding-101",
  revisionNumber: 2,
  recordedByMemberId: "tester-1",
  assessedOn: "2026-10-20",
  recordedAt: "2026-10-20T16:45:00Z",
  documentReference: "CUSTODIAN-RPT-2026-002.pdf",
  documentDigest: validDigest2,
  summary: "Retest confirms TLS 1.1 is still accepted on secondary POP.",
  outcome: "still_open",
};

async function setupCommonRoutes(page: Page, access: WorkspaceAccess) {
  await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(sessionPath, (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const people: Array<[string, string]> = role === "tester"
      ? [["tester-1", "Tessa One"], ["tester-2", "Toby Two"], ["tester-missing", "Milo Missing"]]
      : role === "operator"
        ? [["operator-1", "Olga One"], ["operator-2", "Oskar Two"]]
        : [];
    return route.fulfill({ json: memberPage(access, people) });
  });
}

/** Opens a finding's full record page from the register via its peek dialog. */
async function openFindingRecord(page: Page, title: string) {
  await page.getByRole("table", { name: "Findings", exact: true }).getByRole("link", { name: title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { name: title, level: 1, exact: true })).toBeVisible();
}

async function returnToFindingsList(
  page: Page,
  expectedHeading: "Audits" | "External findings" = "Audits",
) {
  await page.getByRole("navigation", { name: "Finding navigation" }).getByRole("link", { name: "External findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: expectedHeading, level: 1, exact: true })).toBeVisible();
}

test("operator lists findings with cursor pagination, creates with stable requestId retries and immediate retirement, and reads older reports", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  const createdFinding: Finding = {
    id: "finding-104",
    workspaceId: "alpha",
    title: "Verbose error banner on healthcheck",
    scope: "Confirm stack traces are omitted from public /healthz responses.",
    createdByMemberId: "operator-1",
    testerMemberId: "tester-1",
    remediationOwnerMemberId: "operator-2",
    createdAt: "2026-10-21T08:00:00Z",
    latestOutcome: null,
  };

  let createRequests: Array<Record<string, unknown>> = [];
  let createAttempts = 0;
  let listRefreshesAfterCreate = 0;
  let releasePostCreateList!: () => void;
  const postCreateListGate = new Promise<void>((resolve) => {
    releasePostCreateList = resolve;
  });

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = url.pathname;

    if (pathname === "/api/external-findings" && request.method() === "GET") {
      const after = url.searchParams.get("after");
      if (after === "finding-101") {
        await route.fulfill({
          json: {
            findings: [sampleFinding2],
            nextAfter: null,
          },
        });
        return;
      }
      if (createRequests.length > 0 && createAttempts >= 3) {
        listRefreshesAfterCreate += 1;
        if (listRefreshesAfterCreate === 1) {
          await postCreateListGate;
          await route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
          return;
        }
        await route.fulfill({
          json: {
            findings: [createdFinding, sampleFinding1, sampleFinding2],
            nextAfter: null,
          },
        });
        return;
      }
      await route.fulfill({
        json: {
          findings: [sampleFinding1],
          nextAfter: "finding-101",
        },
      });
      return;
    }

    if (pathname === "/api/external-findings" && request.method() === "POST") {
      createAttempts += 1;
      const body = request.postDataJSON() as Record<string, unknown>;
      createRequests.push(body);
      if (createAttempts === 1) {
        await route.fulfill({ status: 503, json: { error: "unavailable" } });
        return;
      }
      if (createAttempts === 2) {
        await route.fulfill({ status: 404, json: { error: "not_found" } });
        return;
      }
      await route.fulfill({ status: 201, json: createdFinding });
      return;
    }

    if (pathname === `/api/external-findings/${sampleFinding1.id}` && request.method() === "GET") {
      const beforeRevision = url.searchParams.get("beforeRevision");
      if (beforeRevision === "2") {
        const olderDetails: FindingDetails = {
          ...sampleFinding1,
          reports: [reportRev1],
          nextBeforeRevision: null,
          reportFileLimits: null,
        };
        await route.fulfill({ json: olderDetails });
        return;
      }
      const initialDetails: FindingDetails = {
        ...sampleFinding1,
        reports: [reportRev2],
        nextBeforeRevision: 2,
        reportFileLimits: null,
      };
      await route.fulfill({ json: initialDetails });
      return;
    }

    if (pathname === `/api/external-findings/${createdFinding.id}` && request.method() === "GET") {
      const details: FindingDetails = {
        ...createdFinding,
        reports: [],
        nextBeforeRevision: null,
        reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=findings");

  await expect(page.getByRole("heading", { name: "Audits", exact: true, level: 1 })).toBeVisible();
  const list = page.getByRole("table", { name: "Findings", exact: true });
  await expect(list.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();
  // No inline detail panel or peek opens automatically on load.
  await expect(page.locator("#finding-detail")).toHaveCount(0);

  // Cursor pagination for findings list via Pagination.
  const listPages = page.getByRole("navigation", { name: "External findings pages" });
  const nextFindingsLink = listPages.getByRole("link", { name: /next/i });
  await expect(nextFindingsLink).toHaveAttribute("href", /after=finding-101/);
  await nextFindingsLink.click();
  await expect(list.getByRole("link", { name: sampleFinding2.title, exact: true })).toBeVisible();
  await listPages.getByRole("link", { name: /previous/i }).click();
  await expect(list.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Open full finding record page and verify operator sees no tester actions and can paginate older reports.
  await openFindingRecord(page, sampleFinding1.title);
  await expect(page.getByRole("button", { name: "Record original report" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record retest" })).toHaveCount(0);

  const reportHistory = page.getByRole("region", { name: "Report history", exact: true });
  await expect(reportHistory.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(reportHistory.getByText("Still open", { exact: true })).toBeVisible();
  const reportPages = reportHistory.getByRole("navigation", { name: "Report history pages" });
  await reportPages.getByRole("button", { name: /next/i }).click();
  await expect(reportHistory.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(reportHistory.getByText("Finding confirmed", { exact: true })).toBeVisible();

  // Return to register and open New finding FormDrawer.
  await returnToFindingsList(page);
  await page.getByRole("button", { name: "New finding", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "New finding" });
  await expect(createDrawer).toBeVisible();

  // Nothing entered yet: the footer says what is missing and Create finding waits for it.
  await expectBlockedWithReason(createDrawer, createDrawer.getByRole("button", { name: "Create finding", exact: true }));

  await createDrawer.getByLabel(/Title/i).fill("Verbose error banner");
  await createDrawer.getByRole("textbox", { name: /Scope/i }).fill(createdFinding.scope);
  await createDrawer.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Milo Missing/ }).click();
  await createDrawer.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: /^Oskar Two/ }).click();

  // First attempt fails 503 -> retry with identical inputs reuses requestId.
  await createDrawer.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(createDrawer.getByRole("alert").filter({ hasText: "Could not create finding. Try again." })).toBeVisible();
  await createDrawer.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(createDrawer.getByRole("alert").filter({
    hasText: "The tester or remediation owner ID was not found with the required role in this workspace.",
  })).toBeVisible();
  expect(createRequests).toHaveLength(2);
  expect(createRequests[0]?.requestId).toBe(createRequests[1]?.requestId);

  // Editing inputs rotates requestId.
  await createDrawer.getByLabel(/Title/i).fill(createdFinding.title);
  await chosenPerson(createDrawer, "Tester").click();
  await page.keyboard.type("Tessa");
  await page.getByRole("option", { name: /^Tessa One/ }).click();
  await createDrawer.getByRole("button", { name: "Create finding", exact: true }).click();

  // FormDrawer retires immediately on 201 BEFORE GET refresh settles.
  await expect(createDrawer).toHaveCount(0);
  expect(createRequests).toHaveLength(3);
  expect(createRequests[2]?.requestId).not.toBe(createRequests[1]?.requestId);

  const peek = page.getByRole("dialog", { name: createdFinding.title });
  await expect(peek).toBeVisible();
  // Let transient GET refresh fail; created finding and stale banner remain visible.
  releasePostCreateList();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();

  await expect(page.getByText("Findings could not be refreshed")).toBeVisible();
  await expect(list.getByRole("link", { name: createdFinding.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByText("Findings could not be refreshed")).toHaveCount(0);
});

test("tester records original report then retest with validation, requestId stability, immediate retirement, and 409 conflict handling", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);

  let reports: Report[] = [];
  let finding3Reports: Report[] = [];
  let reportSubmissions: Array<Record<string, unknown>> = [];
  let postBehavior: "502" | "ok" | "409_already" | "409_precedes" | "409_reused" = "ok";
  let holdDetailRefresh = false;
  let releaseDetailRefresh!: () => void;
  let detailRefreshGate = new Promise<void>((resolve) => {
    releaseDetailRefresh = resolve;
  });

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = url.pathname;

    if (pathname === "/api/external-findings" && request.method() === "GET") {
      await route.fulfill({
        json: {
          findings: [
            { ...sampleFinding1, latestOutcome: reports[0]?.outcome ?? null },
            { ...sampleFinding3, latestOutcome: finding3Reports[0]?.outcome ?? null },
          ],
          nextAfter: null,
        },
      });
      return;
    }

    if (pathname === `/api/external-findings/${sampleFinding1.id}` && request.method() === "GET") {
      if (holdDetailRefresh) {
        await detailRefreshGate;
      }
      const details: FindingDetails = {
        ...sampleFinding1,
        latestOutcome: reports[0]?.outcome ?? null,
        reports: [...reports].sort((a, b) => b.revisionNumber - a.revisionNumber),
        nextBeforeRevision: null,
        reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }

    if (pathname === `/api/external-findings/${sampleFinding3.id}` && request.method() === "GET") {
      const details: FindingDetails = {
        ...sampleFinding3,
        latestOutcome: finding3Reports[0]?.outcome ?? null,
        reports: finding3Reports,
        nextBeforeRevision: null,
        reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }

    if (
      (pathname === `/api/external-findings/${sampleFinding1.id}/reports`
        || pathname === `/api/external-findings/${sampleFinding3.id}/reports`)
      && request.method() === "POST"
    ) {
      const body = request.postDataJSON() as Record<string, unknown>;
      reportSubmissions.push(body);

      if (postBehavior === "502") {
        await route.fulfill({ status: 502, json: { error: "upstream_error" } });
        return;
      }
      if (postBehavior === "409_already") {
        finding3Reports = [{ ...reportRev1, id: "report-3-1", findingId: sampleFinding3.id }];
        await route.fulfill({ status: 409, json: { error: "original_report_already_recorded" } });
        return;
      }
      if (postBehavior === "409_precedes") {
        await route.fulfill({ status: 409, json: { error: "retest_precedes_prior_assessment" } });
        return;
      }
      if (postBehavior === "409_reused") {
        await route.fulfill({ status: 409, json: { error: "request_id_reused" } });
        return;
      }

      const nextRev = reports.length + 1;
      const saved: Report = {
        id: `report-${nextRev}`,
        findingId: sampleFinding1.id,
        revisionNumber: nextRev,
        recordedByMemberId: testerAccess.memberId,
        assessedOn: String(body.assessedOn),
        recordedAt: "2026-10-22T11:00:00Z",
        documentReference: String(body.documentReference),
        documentDigest: String(body.documentDigest),
        summary: String(body.summary),
        outcome: body.outcome as Report["outcome"],
      };
      reports = [saved, ...reports];
      await route.fulfill({ status: 201, json: saved });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=findings");

  // The shell's account names the Tester role; tester cannot create findings.
  await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("button", { name: /\bTester\b/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);

  await openFindingRecord(page, sampleFinding1.title);

  // Original report drawer offered when reports.length === 0; the report stays with the custodian here.
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const originalDrawer = page.getByRole("dialog", { name: "Record original report" });
  await expect(originalDrawer).toBeVisible();

  // Client-side validation for reference and revision fingerprint.
  await originalDrawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await originalDrawer.getByLabel(/Document reference/i).fill("bad ref with spaces!");
  await originalDrawer.getByLabel(/Revision fingerprint/i).fill("sha256:nothex");
  await originalDrawer.getByLabel(/Report summary/i).fill("Confirmed legacy TLS.");
  await originalDrawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(originalDrawer.getByText(/Use up to 160 letters, digits/).first()).toBeVisible();
  await expect(originalDrawer.getByLabel(/Revision fingerprint/i)).toHaveAttribute("aria-invalid", "true");
  expect(reportSubmissions).toHaveLength(0);

  // Fix inputs and verify 502 retry reuses requestId, then 201 retires form immediately before GET refresh.
  await originalDrawer.getByLabel(/Document reference/i).fill("CUSTODIAN-RPT-2026-001.pdf");
  await originalDrawer.getByLabel(/Revision fingerprint/i).fill(validDigest1);
  postBehavior = "502";
  await originalDrawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(originalDrawer.getByRole("alert").filter({ hasText: "Could not record report. Try again." })).toBeVisible();

  postBehavior = "ok";
  holdDetailRefresh = true;
  await originalDrawer.getByRole("button", { name: "Record original report", exact: true }).click();

  expect(reportSubmissions).toHaveLength(2);
  expect(reportSubmissions[0]?.requestId).toBe(reportSubmissions[1]?.requestId);
  expect(reportSubmissions[0]?.outcome).toBe("finding_confirmed");

  // Form retired immediately and transitioned to Retest even while GET refresh is pending.
  await expect(originalDrawer).toBeHidden();
  await expect(page.getByText("Revision 1", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const retestDrawer = page.getByRole("dialog", { name: "Record retest" });
  await expect(retestDrawer.getByLabel(/Document reference/i)).toHaveValue("");
  // The retest opens with no outcome picked.
  for (const outcome of [/^Resolved/, /^Still open/, /^Inconclusive/]) {
    await expect(retestDrawer.getByRole("radio", { name: outcome })).not.toBeChecked();
  }

  holdDetailRefresh = false;
  releaseDetailRefresh();

  // With every field filled but no outcome chosen, nothing can be sent and the footer says what to choose.
  await retestDrawer.getByLabel(/Assessed on/i).fill("2026-10-10");
  await retestDrawer.getByLabel(/Document reference/i).fill("CUSTODIAN-RPT-2026-002.pdf");
  await retestDrawer.getByLabel(/Revision fingerprint/i).fill(validDigest2);
  await retestDrawer.getByLabel(/Report summary/i).fill("Retest passed.");
  const submissionsBeforeOutcome = reportSubmissions.length;
  await expectBlockedWithReason(retestDrawer, retestDrawer.getByRole("button", { name: "Record retest", exact: true }));
  expect(reportSubmissions).toHaveLength(submissionsBeforeOutcome);

  // Client-side check: retest assessedOn < latest.assessedOn rejected.
  await retestDrawer.getByRole("radio", { name: /Resolved/i }).check();
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer.getByText(/Retest date must be on or after 15 Oct 2026/).first()).toBeVisible();
  expect(reportSubmissions).toHaveLength(submissionsBeforeOutcome);

  // Server 409 retest_precedes_prior_assessment handled cleanly.
  await retestDrawer.getByLabel(/Assessed on/i).fill("2026-10-18");
  postBehavior = "409_precedes";
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer.getByRole("alert").filter({
    hasText: "The retest assessment date cannot precede the latest recorded report. Refreshing report history.",
  })).toBeVisible();

  // Server 409 request_id_reused rotates requestId on subsequent submit.
  postBehavior = "409_reused";
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer.getByRole("alert").filter({
    hasText: "This request ID was already used for different report inputs. Review and submit again.",
  })).toBeVisible();
  const reusedRequestId = reportSubmissions.at(-1)?.requestId;

  // Successful retest with "resolved".
  postBehavior = "ok";
  await retestDrawer.getByRole("radio", { name: /Resolved/i }).check();
  await retestDrawer.getByLabel(/Revision fingerprint/i).fill(validDigest3);
  await retestDrawer.getByRole("button", { name: "Record retest", exact: true }).click();

  const finalRequestId = reportSubmissions.at(-1)?.requestId;
  expect(finalRequestId).toBeTruthy();
  expect(finalRequestId).not.toBe(reusedRequestId);
  await expect(page.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(retestDrawer).toHaveCount(0);
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(retestDrawer.getByLabel(/Report summary/i)).toHaveValue("");

  // Switching findings clears report form cleanly, and 409 original_report_already_recorded refreshes into retest state.
  await retestDrawer.getByLabel(/Report summary/i).fill("Unsaved draft");
  await retestDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();

  await returnToFindingsList(page, "External findings");
  await openFindingRecord(page, sampleFinding3.title);
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(originalDrawer.getByLabel(/Report summary/i)).toHaveValue("");
  await originalDrawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await originalDrawer.getByLabel(/Document reference/i).fill("CUSTODIAN-RPT-CONFLICT");
  await originalDrawer.getByLabel(/Revision fingerprint/i).fill(validDigest1);
  await originalDrawer.getByLabel(/Report summary/i).fill("Concurrent original report.");
  postBehavior = "409_already";
  await originalDrawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(page.getByRole("dialog", { name: /^Record (original report|retest)$/ }).getByRole("alert").filter({
    hasText: "The original report was already recorded. Refreshing report history so you can submit a retest.",
  })).toBeVisible();
});

test("handles direct-URL 404 after session revalidation, revocation while open, and empty/error states", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);

  let sessionRevalidated = 0;
  let revokeOpenFinding = false;
  let releaseRevokedList!: () => void;
  const revokedListGate = new Promise<void>((resolve) => { releaseRevokedList = resolve; });

  await page.route(sessionPath, (route) => {
    sessionRevalidated += 1;
    return route.fulfill({ json: testerAccess });
  });

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = url.pathname;

    if (pathname === "/api/external-findings" && request.method() === "GET") {
      if (revokeOpenFinding) await revokedListGate;
      await route.fulfill({
        json: {
          findings: revokeOpenFinding ? [] : [sampleFinding1],
          nextAfter: null,
        },
      });
      return;
    }

    if (pathname === "/api/external-findings/foreign-999" && request.method() === "GET") {
      await route.fulfill({ status: 404, json: { error: "not_found" } });
      return;
    }

    if (pathname === `/api/external-findings/${sampleFinding1.id}` && request.method() === "GET") {
      if (revokeOpenFinding) {
        await route.fulfill({ status: 404, json: { error: "not_found" } });
        return;
      }
      await route.fulfill({
        json: {
          ...sampleFinding1,
          latestOutcome: null,
          reports: [],
          nextBeforeRevision: null,
          reportFileLimits: null,
        },
      });
      return;
    }

    if (
      (pathname === `/api/external-findings/${sampleFinding1.id}/reports`
        || pathname === `/api/external-findings/${sampleFinding3.id}/reports`)
      && request.method() === "POST"
    ) {
      revokeOpenFinding = true;
      await route.fulfill({ status: 404, json: { error: "not_found" } });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // Direct URL to unassigned/foreign finding -> 404 -> session revalidation -> clean EmptyState.
  await page.goto("/?view=findings&finding=foreign-999");
  await expect(page.getByRole("heading", { name: "Finding unavailable", exact: true })).toBeVisible();
  expect(sessionRevalidated).toBeGreaterThanOrEqual(1);

  await page.getByRole("link", { name: "Back to findings", exact: true }).click();
  await expect(page.getByRole("table", { name: "Findings", exact: true }).getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Revocation while open on report submit -> clears form and shows unavailable state.
  await openFindingRecord(page, sampleFinding1.title);
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record original report" });
  await drawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await drawer.getByLabel(/Document reference/i).fill("CUSTODIAN-RPT-REVOKED");
  await drawer.getByLabel(/Revision fingerprint/i).fill(validDigest1);
  await drawer.getByLabel(/Report summary/i).fill("Report during revocation");
  await drawer.getByRole("button", { name: "Record original report", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Finding unavailable", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Back to findings", exact: true }).click();
  releaseRevokedList();
  await expect(page.getByRole("heading", { name: "No assigned findings", exact: true })).toBeVisible();
});

test("keeps previous tester assignments hidden until the scoped findings list refreshes on navigation", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);

  let narrowedAssignments = false;
  let releaseList!: () => void;
  const listGate = new Promise<void>((resolve) => { releaseList = resolve; });

  await page.route("**/api/external-findings", async (route) => {
    if (narrowedAssignments) await listGate;
    await route.fulfill({
      json: { findings: narrowedAssignments ? [sampleFinding3] : [sampleFinding1, sampleFinding3], nextAfter: null },
    });
  });
  await page.route(`**/api/external-findings/${sampleFinding1.id}`, (route) =>
    route.fulfill({ json: { ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null } }),
  );
  await page.route(`**/api/external-findings/${sampleFinding3.id}`, (route) =>
    route.fulfill({ json: { ...sampleFinding3, reports: [], nextBeforeRevision: null, reportFileLimits: null } }),
  );

  await page.goto("/?view=findings");
  const table = page.getByRole("table", { name: "Findings", exact: true });
  await expect(table.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();
  const retainedFinding = table.getByRole("link", { name: sampleFinding3.title, exact: true });
  await expect(retainedFinding).toBeVisible();

  const leakWatch = await page.evaluateHandle(({ nextFinding, previousTitle }) => {
    let leaked = false;
    const observer = new MutationObserver(() => {
      const params = new URLSearchParams(location.search);
      if ((params.get("peek") === nextFinding || params.get("finding") === nextFinding)
        && document.querySelector("main")?.textContent?.includes(previousTitle)) {
        leaked = true;
      }
    });
    observer.observe(document.body, { subtree: true, childList: true, characterData: true });
    return { stop() { observer.disconnect(); return leaked; } };
  }, { nextFinding: sampleFinding3.id, previousTitle: sampleFinding1.title });

  narrowedAssignments = true;
  const listRequested = page.waitForRequest("**/api/external-findings");
  try {
    await retainedFinding.click();
    await listRequested;
    await expect(page.getByRole("status").filter({ hasText: "Loading external findings" })).toHaveCount(1);
    await expect(page.getByRole("table", { name: "Findings", exact: true })).toHaveCount(0);
    await expect(page.getByText(sampleFinding1.title, { exact: true })).toHaveCount(0);
  } finally {
    releaseList();
  }

  await expect(page.getByRole("dialog", { name: sampleFinding3.title })).toBeVisible();
  await expect(table.getByRole("link", { name: sampleFinding3.title, exact: true })).toBeVisible();
  await expect(page.getByText(sampleFinding1.title, { exact: true })).toHaveCount(0);
  expect(await leakWatch.evaluate((watch) => watch.stop())).toBe(false);
});

test("settles operator Browser Back from a finding peek and restores tester focus after post-close verification remounts the list", async ({ page }) => {
  // 1. Operator Browser Back from a peek keeps the list mounted without re-fetching /api/external-findings (348-2a).
  await setupCommonRoutes(page, operatorAccess);
  let operatorListCalls = 0;
  await page.route("**/api/external-findings", (route) => {
    operatorListCalls += 1;
    return route.fulfill({ json: { findings: [sampleFinding1, sampleFinding2], nextAfter: null } });
  });
  await page.route(`**/api/external-findings/${sampleFinding1.id}`, (route) =>
    route.fulfill({ json: { ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null } }),
  );

  await page.goto("/external-findings");
  const table = page.getByRole("table", { name: "Findings", exact: true });
  const opFirstLink = table.getByRole("link", { name: sampleFinding1.title, exact: true });
  await expect(opFirstLink).toBeVisible();
  await table.evaluate((el) => {
    (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken = "op-findings-table";
  });
  const callsBeforeOpen = operatorListCalls;

  await opFirstLink.click();
  await expect(page.getByRole("dialog", { name: sampleFinding1.title })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/findings$/);
  await expect.poll(() =>
    table.evaluate((el) => (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken),
  ).toBe("op-findings-table");
  expect(operatorListCalls).toBe(callsBeforeOpen);
  await expect(opFirstLink).toBeFocused();

  // 2. Tester Escape/Close refreshes assignments and returns focus to the opening row, or first remaining row if removed (348-2b).
  await page.unrouteAll();
  await setupCommonRoutes(page, testerAccess);
  let testerFindings = [sampleFinding1, sampleFinding3];
  await page.route("**/api/external-findings", (route) =>
    route.fulfill({ json: { findings: testerFindings, nextAfter: null } }),
  );
  await page.route(`**/api/external-findings/${sampleFinding1.id}`, (route) =>
    route.fulfill({ json: { ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null } }),
  );
  await page.route(`**/api/external-findings/${sampleFinding3.id}`, (route) =>
    route.fulfill({ json: { ...sampleFinding3, reports: [], nextBeforeRevision: null, reportFileLimits: null } }),
  );

  await page.goto("/external-findings");
  const testerFirstLink = table.getByRole("link", { name: sampleFinding1.title, exact: true });
  const testerSecondLink = table.getByRole("link", { name: sampleFinding3.title, exact: true });
  await expect(testerFirstLink).toBeVisible();

  // When the opening finding remains assigned after post-close refresh, focus returns to it.
  await testerFirstLink.click();
  const finding1Peek = page.getByRole("dialog", { name: sampleFinding1.title });
  const finding3Peek = page.getByRole("dialog", { name: sampleFinding3.title });
  await expect(finding1Peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(testerFirstLink).toBeVisible();
  await expect(testerFirstLink).toBeFocused();

  // Stepping via J (and Previous/Next) updates the last-shown finding so post-close verification
  // returns focus to the last-shown row rather than snapping back to row 1.
  await testerFirstLink.click();
  await expect(finding1Peek).toBeVisible();
  await expect(finding1Peek.getByRole("heading", { level: 2, name: sampleFinding1.title })).toBeFocused();
  await page.keyboard.press("j");
  await expect(finding3Peek).toBeVisible();
  await expect(finding3Peek.getByRole("heading", { level: 2, name: sampleFinding3.title })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(testerSecondLink).toBeVisible();
  await expect(testerSecondLink).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(finding3Peek).toBeVisible();
  await expect(finding3Peek.getByRole("heading", { level: 2, name: sampleFinding3.title })).toBeFocused();
  await finding3Peek.getByRole("button", { name: "Previous", exact: true }).click();
  await page.mouse.move(0, 0);
  await expect(finding1Peek).toBeVisible();
  await expect(finding1Peek.getByRole("heading", { level: 2, name: sampleFinding1.title })).toBeFocused();
  await finding1Peek.getByRole("button", { name: "Next", exact: true }).click();
  await page.mouse.move(0, 0);
  await expect(finding3Peek).toBeVisible();
  await expect(finding3Peek.getByRole("heading", { level: 2, name: sampleFinding3.title })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(testerSecondLink).toBeVisible();
  await expect(testerSecondLink).toBeFocused();

  // When the opening finding was revoked before close, post-close refresh drops it and focuses the first remaining row.
  await testerFirstLink.click();
  await expect(finding1Peek).toBeVisible();
  testerFindings = [sampleFinding3];
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(testerFirstLink).toHaveCount(0);
  await expect(testerSecondLink).toBeVisible();
  await expect(testerSecondLink).toBeFocused();

  // When all remaining assignments are revoked before close, post-close refresh renders the empty
  // state and moves focus to the page heading instead of leaving it on `document.body`.
  await testerSecondLink.click();
  await expect(finding3Peek).toBeVisible();
  testerFindings = [];
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "No assigned findings" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
});

test("opens a finding peek on wide screens and navigates directly to the full record on narrow screens", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);

  const narrowCreated: Finding = {
    id: "finding-104",
    workspaceId: "alpha",
    title: "Narrow-viewport created finding",
    scope: "Confirm creating a finding below 640 px opens its full record page directly.",
    createdByMemberId: "operator-1",
    testerMemberId: "tester-1",
    remediationOwnerMemberId: "operator-2",
    createdAt: "2026-10-21T08:00:00Z",
    latestOutcome: null,
  };
  let findings = [sampleFinding1, sampleFinding2];

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings" && request.method() === "GET") {
      await route.fulfill({ json: { findings, nextAfter: null } });
      return;
    }
    if (url.pathname === "/api/external-findings" && request.method() === "POST") {
      findings = [narrowCreated, ...findings];
      await route.fulfill({ status: 201, json: narrowCreated });
      return;
    }
    if (url.pathname === `/api/external-findings/${sampleFinding1.id}`) {
      await route.fulfill({ json: { ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null } });
      return;
    }
    if (url.pathname === `/api/external-findings/${sampleFinding2.id}`) {
      await route.fulfill({ json: { ...sampleFinding2, reports: [reportRev2], nextBeforeRevision: null, reportFileLimits: null } });
      return;
    }
    if (url.pathname === `/api/external-findings/${narrowCreated.id}`) {
      await route.fulfill({ json: { ...narrowCreated, reports: [], nextBeforeRevision: null, reportFileLimits: null } });
      return;
    }
    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=findings");
  const table = page.getByRole("table", { name: "Findings", exact: true });
  await expect(table.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // At 640 px and wider, row titles open the peek beside the list and Escape closes it.
  await table.getByRole("link", { name: sampleFinding2.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: sampleFinding2.title });
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();

  // Below 640 px, row titles link straight to the full record page and move focus to the heading.
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(table.getByRole("columnheader")).toHaveCount(1);
  const secondLink = table.getByRole("link", { name: sampleFinding2.title, exact: true });
  await expect(secondLink).toHaveAttribute("href", /finding=finding-102/);
  await secondLink.click();
  const detailHeading = page.getByRole("heading", { name: sampleFinding2.title, level: 1, exact: true });
  await expect(detailHeading).toBeVisible();
  await expect(detailHeading).toBeFocused();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await returnToFindingsList(page);
  await expect(table.getByRole("link", { name: sampleFinding2.title, exact: true })).toBeVisible();

  // Below 640 px, creating a finding navigates directly to its full record page rather than opening a peek.
  await page.getByRole("button", { name: "New finding", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "New finding" });
  await createDrawer.getByLabel(/Title/i).fill(narrowCreated.title);
  await createDrawer.getByRole("textbox", { name: /Scope/i }).fill(narrowCreated.scope);
  await createDrawer.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Tessa One/ }).click();
  await createDrawer.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: /^Oskar Two/ }).click();
  await createDrawer.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(createDrawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: narrowCreated.title, level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/finding=finding-104/);
  await expect(page).not.toHaveURL(/peek=/);
});

/** Opens a tester's finding record with one recorded report, so it offers a retest. */
async function openTesterFindingWithReport(page: Page) {
  await setupCommonRoutes(page, testerAccess);
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1, sampleFinding3], nextAfter: null } });
    }
    const finding = [sampleFinding1, sampleFinding3].find((candidate) => pathname === `/api/external-findings/${candidate.id}`);
    if (!finding) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const details: FindingDetails = {
      ...finding,
      latestOutcome: "finding_confirmed",
      reports: [{ ...reportRev1, findingId: finding.id }],
      nextBeforeRevision: null,
      reportFileLimits: null,
    };
    return route.fulfill({ json: details });
  });
  await page.goto(`/?view=findings&finding=${sampleFinding1.id}`);
  await expect(page.getByRole("heading", { name: sampleFinding1.title, level: 1, exact: true })).toBeVisible();
}

async function openRetest(page: Page) {
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record retest", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("closing a retest whose outcome was changed asks first, and an untouched retest closes at once", async ({ page }) => {
  await openTesterFindingWithReport(page);
  const open = () => openRetest(page);
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(page, open,
    (drawer) => drawer.getByRole("radio", { name: /^Still open/ }).check(),
    (drawer) => expect(drawer.getByRole("radio", { name: /^Still open/ })).toBeChecked());
});

test("register opens without an inline detail panel, shows finding statuses, and persists search and status filters in the URL", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  await page.route(/\/api\/external-findings(\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const after = params.get("after");
    if (after === "stale-cursor") {
      return route.fulfill({ json: { findings: [], total: 3, nextAfter: null } });
    }
    const q = (params.get("q") ?? "").trim().toLowerCase();
    const statuses = (params.get("status") ?? "").split(",").filter(Boolean);
    const matched = [sampleFinding1, sampleFinding2, sampleFinding3].filter((finding) => {
      const effectiveStatus = finding.latestOutcome ?? "awaiting_report";
      if (statuses.length > 0 && !statuses.includes(effectiveStatus)) return false;
      if (q.length > 0 && !`${finding.title}\n${finding.scope}`.toLowerCase().includes(q)) return false;
      return true;
    });
    return route.fulfill({
      json: { findings: matched, total: matched.length, nextAfter: null },
    });
  });

  await page.goto("/?view=findings");

  // Full-width register on load: no split detail or peek dialog.
  await expect(page.locator("#finding-detail")).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);

  const table = page.getByRole("table", { name: "Findings", exact: true });
  await expect(table.getByRole("columnheader")).toHaveCount(1);
  await expect(table.getByRole("row", { name: new RegExp(sampleFinding1.title) })).toContainText("Still open");
  await expect(table.getByRole("row", { name: new RegExp(sampleFinding2.title) })).toContainText("Resolved");
  await expect(table.getByRole("row", { name: new RegExp(sampleFinding3.title) })).toContainText("Awaiting original report");

  // Filter by status and search query; verify URL persistence across reload.
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Still open", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/status=still_open/);
  await expect(table.getByRole("row")).toHaveCount(2);

  await page.getByRole("searchbox", { name: "Search findings" }).fill("ingress");
  await expect(page).toHaveURL(/q=ingress/);
  await expect(table.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();

  await page.reload();
  await expect(page).toHaveURL(/status=still_open/);
  await expect(page).toHaveURL(/q=ingress/);
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Empty match offers Clear filters and restores every finding.
  await page.getByRole("searchbox", { name: "Search findings" }).fill("nonexistent-finding-query");
  await expect(page.getByRole("heading", { name: "No findings match", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/[?&](q|status)=/);
  await expect(table.getByRole("row")).toHaveCount(4);

  // An empty later cursor page offers a link back to the first page.
  await page.goto("/?view=findings&after=stale-cursor");
  await expect(page.getByRole("heading", { name: "No findings on this page", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to the first page", exact: true })).not.toHaveAttribute("href", /after=/);
});

test("clicking a finding opens a peek beside the list with a link to the full record page, and closing keeps active filters", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1, sampleFinding2], nextAfter: null } });
    }
    return route.fulfill({
      json: { ...sampleFinding1, reports: [reportRev2, reportRev1], nextBeforeRevision: null, reportFileLimits: null },
    });
  });

  await page.goto("/?view=findings&q=TLS&status=still_open");
  const table = page.getByRole("table", { name: "Findings", exact: true });
  await table.getByRole("link", { name: sampleFinding1.title, exact: true }).click();

  await expect(page).toHaveURL(/peek=finding-101/);
  await expect(page).toHaveURL(/q=TLS/);
  await expect(page).toHaveURL(/status=still_open/);

  const peek = page.getByRole("dialog", { name: sampleFinding1.title });
  await expect(peek).toBeVisible();
  const fullRecordLink = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(fullRecordLink).toHaveAttribute("href", /finding=finding-101/);
  await expect(peek.getByText("Reports", { exact: true })).toBeVisible();
  await expect(peek.getByText("2 revisions", { exact: true })).toBeVisible();

  // Closing the peek plays the shared exit: the presence wrapper keeps the closing finding's peek mounted until its
  // slide-out ends, then drops peek= while keeping filters intact.
  await watchOverlayExit(peek);
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  expect(await overlayExitSeen(page), "the finding peek played its exit").toBe(true);
  await expect(page).not.toHaveURL(/peek=/);
  await expect(page).toHaveURL(/q=TLS/);
  await expect(page).toHaveURL(/status=still_open/);

  // Re-opening and following Open full record lands on the heavy record page with breadcrumbs and tabs.
  await table.getByRole("link", { name: sampleFinding1.title, exact: true }).click();
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();

  await expect(page).toHaveURL(/finding=finding-101/);
  await expect(page.getByRole("navigation", { name: "Finding navigation" })).toBeVisible();
  await expect(page.getByRole("heading", { name: sampleFinding1.title, level: 1, exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Reports\b/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Remediation", exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Details", exact: true })).toBeVisible();
});

test("New finding opens in a FormDrawer, keeps the toolbar button label, orders Cancel before Create finding, and guards unsaved edits", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  await page.route(/\/api\/external-findings(\?|$)/, (route) =>
    route.fulfill({ json: { findings: [sampleFinding1], nextAfter: null } }),
  );

  await page.goto("/?view=findings");
  const openDrawer = async () => {
    const trigger = page.getByRole("button", { name: "New finding", exact: true });
    await trigger.click();
    const drawer = page.getByRole("dialog", { name: "New finding" });
    await expect(drawer).toBeVisible();
    return drawer;
  };

  // Untouched drawer closes immediately without prompting.
  await expectUntouchedClosesAtOnce(page, openDrawer);

  // Toolbar button keeps its label while the drawer is open, and footer orders Cancel before Create finding.
  const drawer = await openDrawer();
  await expect(page.locator("header button", { hasText: "New finding" })).toHaveCount(1);
  await expect(page.locator("header button", { hasText: "Close assignment form" })).toHaveCount(0);

  const drawerButtons = await drawer.getByRole("button").evaluateAll((buttons) =>
    buttons.map((button) => button.textContent?.trim() ?? ""),
  );
  const cancelIndex = drawerButtons.indexOf("Cancel");
  const createIndex = drawerButtons.indexOf("Create finding");
  expect(cancelIndex).toBeGreaterThanOrEqual(0);
  expect(createIndex).toBeGreaterThan(cancelIndex);

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("button", { name: "New finding", exact: true })).toBeFocused();

  // Dirty drawer asks before discarding unsaved input.
  await expectChangedAsksFirst(
    page,
    openDrawer,
    (active) => active.getByLabel(/Title/i).fill("Draft finding title"),
    (active) => expect(active.getByLabel(/Title/i)).toHaveValue("Draft finding title"),
  );
});

test("report history omits report IDs and fingerprints while Details holds receipts, and the report drawer names the action by state", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);
  let reports: Report[] = [];

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1], nextAfter: null } });
    }
    if (pathname === `/api/external-findings/${sampleFinding1.id}/reports` && request.method() === "POST") {
      reports = [reportRev1];
      return route.fulfill({ status: 201, json: reportRev1 });
    }
    return route.fulfill({
      json: {
        ...sampleFinding1,
        latestOutcome: reports[0]?.outcome ?? null,
        reports,
        nextBeforeRevision: null,
        reportFileLimits: null,
      },
    });
  });

  await page.goto(`/?view=findings&finding=${sampleFinding1.id}`);

  // Before revision 1: drawer primary button reads "Record original report" and uses "Revision fingerprint".
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const originalDrawer = page.getByRole("dialog", { name: "Record original report" });
  await expect(originalDrawer.getByRole("button", { name: "Record original report", exact: true })).toBeVisible();
  await expect(originalDrawer.getByRole("button", { name: "Record evidence" })).toHaveCount(0);
  await expect(originalDrawer.getByLabel(/Revision fingerprint/i)).toBeVisible();
  await expect(originalDrawer.getByText(/digest/i)).toHaveCount(0);

  await originalDrawer.getByLabel(/Assessed on/i).fill(reportRev1.assessedOn);
  await originalDrawer.getByLabel(/Document reference/i).fill(reportRev1.documentReference ?? "");
  await originalDrawer.getByLabel(/Revision fingerprint/i).fill(reportRev1.documentDigest);
  await originalDrawer.getByLabel(/Report summary/i).fill(reportRev1.summary);
  await originalDrawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(originalDrawer).toBeHidden();

  // Report history displays outcome, supporting line, and summary without report ID or fingerprint chip.
  const history = page.getByRole("region", { name: "Report history", exact: true });
  await expect(history.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(history.getByText("Finding confirmed", { exact: true })).toBeVisible();
  await expect(history.getByText(reportRev1.summary, { exact: true })).toBeVisible();
  await expect(history.getByText(reportRev1.id)).toHaveCount(0);
  await expect(history.getByText(/sha256:/i)).toHaveCount(0);
  await expect(history.getByRole("button", { name: /Copy/i })).toHaveCount(0);

  // After revision 1: drawer primary button reads "Record retest" (never "Record evidence").
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const retestDrawer = page.getByRole("dialog", { name: "Record retest" });
  await expect(retestDrawer.getByRole("button", { name: "Record retest", exact: true })).toBeVisible();
  await expect(retestDrawer.getByRole("button", { name: "Record evidence" })).toHaveCount(0);
  await retestDrawer.getByRole("button", { name: "Cancel", exact: true }).click();

  // Technical receipts (revision fingerprint and report ID) live in the Details tab.
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expectSelectedTabPanel(page, "Finding sections", "Details");
  await expect(page).toHaveURL(/tab=details/);
  const receipts = page.getByRole("region", { name: "Report receipts", exact: true });
  await expect(receipts.getByRole("button", { name: "Copy revision fingerprint", exact: true })).toBeVisible();
  await expect(receipts.getByRole("button", { name: "Copy report ID", exact: true })).toBeVisible();
});

function makeFindingTask(overrides: Partial<RemediationTaskRecord> = {}): RemediationTaskRecord {
  return {
    id: "rem-501",
    sourceKind: "external_finding",
    sourceId: sampleFinding1.id,
    checkId: null,
    title: sampleFinding1.title,
    failedAt: "2026-10-15T14:20:00Z",
    owner: { id: "operator-2", displayName: "Oskar Two", active: true },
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
    fixerMayVerify: false,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: null,
    history: [
      {
        kind: "assigned",
        actor: { id: "operator-1", displayName: "Olga One", active: true },
        owner: { id: "operator-2", displayName: "Oskar Two", active: true },
        recordedAt: "2026-10-15T15:00:00Z",
        severity: "high",
        dueOn: "2026-10-29",
        note: null,
        fixDocument: null,
      },
    ],
    ...overrides,
  };
}

test("external finding remediation tab supports recording, replacing, sending back with a reason, preserving history, and verifying a fix", async ({ page }) => {
  let activeAccess: WorkspaceAccess = assigneeAccess;
  let task: RemediationTaskRecord = makeFindingTask();
  let uploadVersion = 0;
  const sendBackPayloads: Array<Record<string, unknown>> = [];
  const verifyPayloads: Array<Record<string, unknown>> = [];

  await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(sessionPath, (route) => route.fulfill({ json: activeAccess }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: activeAccess, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(activeAccess, [["operator-1", "Olga One"], ["operator-2", "Oskar Two"]]) }),
  );
  await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1], nextAfter: null } });
    }
    return route.fulfill({
      json: {
        ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null,
        reportFileLimits: { maxBytes: 1024, contentTypes: ["application/pdf"] },
      },
    });
  });

  await page.route(/\/api\/remediations(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const pathname = url.pathname;

    if (pathname === "/api/remediations" && request.method() === "GET") {
      return route.fulfill({ json: { tasks: [task] } });
    }

    if (pathname === `/api/remediations/${task.id}/documents` && request.method() === "POST") {
      uploadVersion += 1;
      const docTitle = url.searchParams.get("title") ?? `Fix v${uploadVersion}`;
      return route.fulfill({
        status: 201,
        json: {
          document: { id: String(70 + uploadVersion), title: docTitle },
          version: { version: uploadVersion },
        },
      });
    }

    if (pathname === `/api/remediations/${task.id}/fix` && request.method() === "POST") {
      const body = request.postDataJSON() as { documentId: string; documentVersion: number };
      const title = body.documentVersion === 1
        ? "TLS ingress config diff"
        : body.documentVersion === 2
          ? "TLS ingress config and curl check"
          : "TLS ingress config with probe logs";
      const fixDocument = { id: body.documentId, version: body.documentVersion, title };
      const fixedAt = `2026-10-2${body.documentVersion}T10:00:00Z`;
      const actor = { id: activeAccess.memberId, displayName: "Oskar Two", active: true };
      task = {
        ...task,
        status: "fixed",
        fixDocument,
        fixedAt,
        fixedBy: actor,
        history: [
          ...task.history,
          { kind: "fixed", actor, owner: null, recordedAt: fixedAt, note: null, fixDocument },
        ],
      };
      return route.fulfill({ status: 200, json: task });
    }

    if (pathname === `/api/remediations/${task.id}/send-back` && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      sendBackPayloads.push(body);
      const returnedDoc = task.fixDocument;
      task = {
        ...task,
        status: "open",
        fixDocument: null,
        fixedAt: null,
        fixedBy: null,
        history: [
          ...task.history,
          {
            kind: "returned",
            actor: { id: "operator-1", displayName: "Olga One", active: true },
            owner: null,
            recordedAt: "2026-10-22T14:00:00Z",
            fixDocument: returnedDoc,
            note: String(body.reason),
          },
        ],
      };
      return route.fulfill({ status: 200, json: task });
    }

    if (pathname === `/api/remediations/${task.id}/verify` && request.method() === "POST") {
      verifyPayloads.push(request.postDataJSON() as Record<string, unknown>);
      task = {
        ...task,
        status: "verified",
        closedBy: "evidence",
        verifiedAt: "2026-10-24T09:00:00Z",
        verifiedBy: { id: "operator-1", displayName: "Olga One", active: true },
        history: [
          ...task.history,
          {
            kind: "verified",
            actor: { id: "operator-1", displayName: "Olga One", active: true },
            owner: null,
            recordedAt: "2026-10-24T09:00:00Z",
            note: null,
            fixDocument: task.fixDocument,
          },
        ],
      };
      return route.fulfill({ status: 200, json: task });
    }

    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // Deep link directly to the Remediation tab (matching My Work's Open finding link).
  await page.goto(`/external-findings?finding=${sampleFinding1.id}&tab=remediation`);
  const section = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(section).toBeVisible();

  // 1. Assignee records initial fix document. An empty or oversized file is refused in the drawer, before any upload.
  await page.getByRole("button", { name: "Record fix", exact: true }).click();
  const fixDrawer = page.getByRole("dialog", { name: "Record fix" });
  const fileInput = fixDrawer.locator("input[type=file]");
  for (const [buffer, problem] of [
    [Buffer.alloc(0), /empty/],
    [Buffer.alloc(2048, 1), /limit/],
  ] as const) {
    await fileInput.setInputFiles({ name: "tls-fix.pdf", mimeType: "application/pdf", buffer });
    await fixDrawer.getByLabel("Document title").fill("TLS ingress config diff");
    await fixDrawer.getByRole("button", { name: "Record fix", exact: true }).click();
    await expect(fixDrawer.locator('[data-type="error"]').filter({ hasText: problem })).toBeVisible();
    expect(uploadVersion).toBe(0);
  }
  await fixDrawer.locator("input[type=file]").setInputFiles({
    name: "tls-fix.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 fix evidence v1"),
  });
  await fixDrawer.getByLabel("Document title").fill("TLS ingress config diff");
  await fixDrawer.getByRole("button", { name: "Record fix", exact: true }).click();
  await expect(fixDrawer).toBeHidden();
  await expect(section.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(section.getByText("TLS ingress config diff", { exact: true }).first()).toBeVisible();

  // 2. Assignee replaces unverified fix before verification.
  await section.getByRole("button", { name: "Replace fix", exact: true }).click();
  const replaceDrawer = page.getByRole("dialog", { name: "Replace fix" });
  await replaceDrawer.locator("input[type=file]").setInputFiles({
    name: "tls-fix-v2.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 fix evidence v2"),
  });
  await replaceDrawer.getByLabel("Document title").fill("TLS ingress config and curl check");
  await replaceDrawer.getByRole("button", { name: "Replace fix", exact: true }).click();
  await expect(replaceDrawer).toBeHidden();
  await expect(section.getByText("TLS ingress config and curl check", { exact: true }).first()).toBeVisible();

  // 3. Another program-management operator opens the finding and sends the fix back with a required reason.
  activeAccess = operatorAccess;
  await page.reload();
  await expect(page.getByRole("button", { name: "Verify fix", exact: true })).toBeVisible();
  await section.getByRole("button", { name: "Send back", exact: true }).click();

  const sendBackDialog = page.getByRole("dialog", { name: "Send fix back" });
  await expect(sendBackDialog).toBeVisible();
  // Empty reason is rejected and sends no request.
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(sendBackDialog.getByLabel(/Reason/i)).toHaveAttribute("aria-invalid", "true");
  expect(sendBackPayloads).toHaveLength(0);

  const sendBackReason = "Include load-balancer probe output confirming TLS 1.1 is refused.";
  await sendBackDialog.getByLabel(/Reason/i).fill(sendBackReason);
  await sendBackDialog.getByRole("button", { name: "Send back", exact: true }).click();
  await expect(sendBackDialog).toBeHidden();

  expect(sendBackPayloads).toEqual([
    { workspaceId: operatorAccess.workspaceId, memberId: operatorAccess.memberId, reason: sendBackReason },
  ]);
  await expect(section.getByText("Open", { exact: true })).toBeVisible();
  // The region dates the send-back while the task waits for a new fix.
  await expect(section.getByText(/^Fix sent back \d/)).toBeVisible();
  // Owned open task keeps Change owner in MoreMenu rather than a visible button (DESIGN-GATE check 3).
  await expect(section.getByRole("button", { name: "Change owner" })).toHaveCount(0);
  await section.getByRole("button", { name: "More actions for remediation", exact: true }).click();
  await page.getByRole("menuitem", { name: "Change owner", exact: true }).click();
  // The drawer starts with the task's owner and only saves another one.
  const changeOwner = page.getByRole("dialog", { name: "Change owner" });
  await expect(chosenPerson(changeOwner, "Owner")).toHaveAccessibleName(/Oskar Two/);
  await expectBlockedWithReason(changeOwner, changeOwner.getByRole("button", { name: "Change owner", exact: true }));
  await changeOwner.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(changeOwner).toHaveCount(0);
  const history = section.getByRole("region", { name: "Task history", exact: true });
  await expect(history.getByText("Fix sent back", { exact: true })).toBeVisible();
  await expect(history.getByText(sendBackReason, { exact: true })).toBeVisible();
  await expect(history).toContainText("TLS ingress config and curl check (v2)");
  await expect(history.getByRole("link", { name: "TLS ingress config and curl check" }).first()).toHaveAttribute("href", /document=72/);

  // 4. Assignee records a new fix after send-back.
  activeAccess = assigneeAccess;
  await page.reload();
  await page.getByRole("button", { name: "Record fix", exact: true }).click();
  await fixDrawer.locator("input[type=file]").setInputFiles({
    name: "tls-fix-v3.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("%PDF-1.7 fix evidence v3"),
  });
  await fixDrawer.getByLabel("Document title").fill("TLS ingress config with probe logs");
  await fixDrawer.getByRole("button", { name: "Record fix", exact: true }).click();
  await expect(fixDrawer).toBeHidden();
  await expect(section.getByText("Awaiting verification", { exact: true })).toBeVisible();

  // 5. Program management verifies the replacement fix.
  activeAccess = operatorAccess;
  await page.reload();
  await page.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect.poll(() => verifyPayloads.length).toBe(1);
  await expect(section.getByText("Verified", { exact: true })).toBeVisible();
  await expect(history.getByText("Fix verified", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify fix" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Send back" })).toHaveCount(0);
});

test("external finding remediation enforces separation of duties while allowing sole program management to self-verify", async ({ page }) => {
  let task: RemediationTaskRecord = makeFindingTask({
    owner: { id: "operator-1", displayName: "Olga One", active: true },
    status: "fixed",
    fixDocument: { id: "71", version: 1, title: "TLS ingress patch" },
    fixedAt: "2026-10-21T10:00:00Z",
    fixedBy: { id: "operator-1", displayName: "Olga One", active: true },
    fixerMayVerify: false,
  });

  await setupCommonRoutes(page, operatorAccess);
  await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1], nextAfter: null } });
    }
    return route.fulfill({
      json: { ...sampleFinding1, reports: [reportRev1], nextBeforeRevision: null, reportFileLimits: null },
    });
  });
  await page.route(/\/api\/remediations(\/|\?|$)/, (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    if (pathname === "/api/remediations" && request.method() === "GET") {
      return route.fulfill({ json: { tasks: [task] } });
    }
    if (pathname === `/api/remediations/${task.id}/verify` && request.method() === "POST") {
      task = {
        ...task,
        status: "verified",
        closedBy: "evidence",
        selfVerified: true,
        verifiedAt: "2026-10-22T09:00:00Z",
        verifiedBy: { id: "operator-1", displayName: "Olga One", active: true },
      };
      return route.fulfill({ status: 200, json: task });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // When another program-management member exists (fixerMayVerify: false), the fixer cannot verify.
  await page.goto(`/external-findings?finding=${sampleFinding1.id}&tab=remediation`);
  const section = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(section.getByText("Awaiting verification", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify fix" })).toHaveCount(0);
  await expect(section.getByText(/another member with program management/i)).toBeVisible();
  await expect(section.getByRole("button", { name: "Send back", exact: true })).toBeVisible();
  await expect(section.getByRole("button", { name: "Replace fix", exact: true })).toBeVisible();

  // When the fixer is the sole program-management member (fixerMayVerify: true), self-verification is allowed.
  task = { ...task, fixerMayVerify: true };
  await page.reload();
  await page.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(section.getByText("Verified", { exact: true })).toBeVisible();
  await expect(section.getByText(/Self-verified/)).toBeVisible();
});

test("offers Recheck access on denied findings view and reloads session and findings on click", async ({ page }) => {
  await setupCommonRoutes(page, operatorAccess);
  let sessionCalls = 0;
  let listCalls = 0;
  let allowAccess = false;

  await page.route(sessionPath, (route) => {
    sessionCalls += 1;
    return route.fulfill({ json: operatorAccess });
  });
  await page.route(/\/api\/external-findings(\/|\?|$)/, (route) => {
    listCalls += 1;
    if (!allowAccess) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: { findings: [sampleFinding1], nextAfter: null },
    });
  });

  await page.goto("/external-findings");
  const main = page.getByRole("main");
  const deniedAlert = main.getByRole("alert").filter({
    has: page.getByRole("heading", { name: "View unavailable", level: 2, exact: true }),
  });
  await expect(deniedAlert).toBeVisible();
  await expect(page.getByRole("button", { name: "New finding", exact: true })).toHaveCount(0);
  await expect(main.getByRole("table", { name: "Findings", exact: true })).toHaveCount(0);
  const recheck = main.getByRole("button", { name: "Recheck access", exact: true });
  await expect(recheck).toBeVisible();

  const sessionCallsBefore = sessionCalls;
  const listCallsBefore = listCalls;
  allowAccess = true;
  await recheck.click();

  await expect(main.getByRole("table", { name: "Findings", exact: true }).getByRole("link", { name: sampleFinding1.title, exact: true })).toBeVisible();
  await expect(deniedAlert).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New finding", exact: true })).toBeVisible();
  expect(sessionCalls).toBeGreaterThan(sessionCallsBefore);
  expect(listCalls).toBeGreaterThan(listCallsBefore);
});
