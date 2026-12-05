import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { Finding, FindingDetails, Report } from "../src/external-findings/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { discardDialog, expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";

const sessionPath = "**/api/session";
const authPath = "**/api/authentication";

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

const sampleFinding1: Finding = {
  id: "finding-101",
  workspaceId: "alpha",
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on api-legacy.example.com:443.\nConfirm deprecated ciphers are disabled.",
  createdByMemberId: "operator-1",
  testerMemberId: "tester-1",
  remediationOwnerMemberId: "operator-2",
  createdAt: "2026-10-10T09:00:00Z",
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
    const memberIds = role === "tester"
      ? ["tester-1", "tester-2", "tester-missing"]
      : role === "operator"
        ? ["operator-1", "operator-2"]
        : [];
    return route.fulfill({ json: { access, memberIds, nextAfter: null } });
  });
}

async function expectAccessible(page: Page) {
  await page.mouse.move(1, 1);
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const viewport = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  expect(viewport.document).toBeLessThanOrEqual(viewport.available);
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
          nextBeforeRevision: null, reportFileLimits: null,
        };
        await route.fulfill({ json: olderDetails });
        return;
      }
      const initialDetails: FindingDetails = {
        ...sampleFinding1,
        reports: [reportRev2],
        nextBeforeRevision: 2, reportFileLimits: null,
      };
      await route.fulfill({ json: initialDetails });
      return;
    }

    if (pathname === `/api/external-findings/${createdFinding.id}` && request.method() === "GET") {
      const details: FindingDetails = {
        ...createdFinding,
        reports: [],
        nextBeforeRevision: null, reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }

    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=findings");

  await expect(page.getByRole("heading", { name: "External findings", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Operator must never see tester report submission forms.
  await expect(page.getByRole("button", { name: "Record original report" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record retest" })).toHaveCount(0);

  // Cursor pagination for findings list.
  const loadMoreBtn = page.getByRole("button", { name: "Load more findings", exact: true });
  await expect(loadMoreBtn).toBeVisible();
  await loadMoreBtn.click();
  await expect(page.getByRole("button", { name: `${sampleFinding2.title} ${sampleFinding2.id}`, exact: true })).toBeVisible();
  await expect(loadMoreBtn).toHaveCount(0);

  // Cursor pagination for reports history (newest revision first -> Load older reports).
  const reportHistory = page.getByRole("region", { name: "Report history", exact: true });
  await expect(reportHistory.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(reportHistory.getByText("Still open", { exact: true })).toBeVisible();
  const loadOlderBtn = reportHistory.getByRole("button", { name: "Load older reports", exact: true });
  await expect(loadOlderBtn).toBeVisible();
  await loadOlderBtn.click();
  await expect(reportHistory.getByText("Revision 1", { exact: true })).toBeVisible();
  await expect(reportHistory.getByText("Finding confirmed", { exact: true })).toBeVisible();
  await expect(loadOlderBtn).toHaveCount(0);

  // Open assignment form and verify validation + requestId stability/rotation + immediate retirement.
  await page.getByRole("button", { name: "New finding", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByText("Enter a finding title.").first()).toBeVisible();

  await page.getByLabel(/Title/i).fill("Verbose error banner");
  await page.getByRole("textbox", { name: /Scope/i }).fill(createdFinding.scope);
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: "tester-missing · Tester", exact: true }).click();
  await page.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: "operator-2 · Operator", exact: true }).click();

  // First attempt fails 503 -> retry with identical inputs reuses requestId.
  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not create finding. Try again." })).toBeVisible();
  await page.getByRole("button", { name: "Create finding", exact: true }).click();
  await expect(page.getByRole("alert").filter({
    hasText: "The tester or remediation owner ID was not found with the required role in this workspace.",
  })).toBeVisible();
  expect(createRequests).toHaveLength(2);
  expect(createRequests[0]?.requestId).toBe(createRequests[1]?.requestId);

  // Editing inputs rotates requestId.
  await page.getByLabel(/Title/i).fill(createdFinding.title);
  await page.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: "tester-1 · Tester", exact: true }).click();
  await page.getByRole("button", { name: "Create finding", exact: true }).click();

  // Form must retire immediately on 201 BEFORE GET refresh settles!
  await expect(page.getByRole("heading", { name: "Assign external finding", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: createdFinding.title, exact: true })).toBeVisible();
  expect(createRequests).toHaveLength(3);
  expect(createRequests[2]?.requestId).not.toBe(createRequests[1]?.requestId);

  // Let transient GET refresh fail; created finding and stale banner remain visible.
  releasePostCreateList();
  await expect(page.getByText("Findings could not be refreshed")).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByText("Findings could not be refreshed")).toHaveCount(0);

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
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
          findings: [sampleFinding1, sampleFinding3],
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
        reports: [...reports].sort((a, b) => b.revisionNumber - a.revisionNumber),
        nextBeforeRevision: null, reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }

    if (pathname === `/api/external-findings/${sampleFinding3.id}` && request.method() === "GET") {
      const details: FindingDetails = {
        ...sampleFinding3,
        reports: finding3Reports,
        nextBeforeRevision: null, reportFileLimits: null,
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

  // Tester badge visible in shell (or mobile drawer); tester cannot create findings.
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth >= 1024) {
    await expect(page.getByText("Tester", { exact: true })).toBeVisible();
  } else {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer.getByText("Tester", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
  }
  await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);

  // Original report drawer offered when reports.length === 0; the report stays with the custodian here.
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Record original report" })).toBeVisible();

  // Client-side validation for reference and digest.
  await page.getByLabel(/Assessed on/i).fill("2026-10-15");
  await page.getByLabel(/External document reference/i).fill("bad ref with spaces!");
  await page.getByLabel(/Document SHA-256 digest/i).fill("sha256:nothex");
  await page.getByLabel(/Report summary/i).fill("Confirmed legacy TLS.");
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByText(/Use 1 to 160 characters from A-Z/).first()).toBeVisible();
  await expect(page.getByText(/Enter sha256: followed by 64 lowercase hexadecimal characters/).first()).toBeVisible();
  expect(reportSubmissions).toHaveLength(0);

  // Fix inputs and verify 502 retry reuses requestId, then 201 retires form immediately before GET refresh.
  await page.getByLabel(/External document reference/i).fill("CUSTODIAN-RPT-2026-001.pdf");
  await page.getByLabel(/Document SHA-256 digest/i).fill(validDigest1);
  postBehavior = "502";
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not record report. Try again." })).toBeVisible();

  postBehavior = "ok";
  holdDetailRefresh = true;
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();

  expect(reportSubmissions).toHaveLength(2);
  expect(reportSubmissions[0]?.requestId).toBe(reportSubmissions[1]?.requestId);
  expect(reportSubmissions[0]?.outcome).toBe("finding_confirmed");

  // Form retired immediately and transitioned to Retest even while GET refresh is pending!
  await expect(page.getByRole("dialog", { name: "Record original report" })).toBeHidden();
  await expect(page.getByText("Revision 1", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(page.getByLabel(/External document reference/i)).toHaveValue("");

  holdDetailRefresh = false;
  releaseDetailRefresh();

  // Client-side check: retest assessedOn < latest.assessedOn rejected.
  await page.getByLabel(/Assessed on/i).fill("2026-10-10");
  await page.getByLabel(/External document reference/i).fill("CUSTODIAN-RPT-2026-002.pdf");
  await page.getByLabel(/Document SHA-256 digest/i).fill(validDigest2);
  await page.getByLabel(/Report summary/i).fill("Retest passed.");
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByText(/Retest date must be on or after 15 Oct 2026/).first()).toBeVisible();

  // Server 409 retest_precedes_prior_assessment handled cleanly.
  await page.getByLabel(/Assessed on/i).fill("2026-10-18");
  postBehavior = "409_precedes";
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByRole("alert").filter({
    hasText: "The retest assessment date cannot precede the latest recorded report. Refreshing report history.",
  })).toBeVisible();

  // Server 409 request_id_reused rotates requestId on subsequent submit.
  postBehavior = "409_reused";
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByRole("alert").filter({
    hasText: "This request ID was already used for different report inputs. Review and submit again.",
  })).toBeVisible();
  const reusedRequestId = reportSubmissions.at(-1)?.requestId;

  // Successful retest with "resolved".
  postBehavior = "ok";
  await page.getByRole("radio", { name: /Resolved/i }).check();
  await page.getByLabel(/Document SHA-256 digest/i).fill(validDigest3);
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();

  const finalRequestId = reportSubmissions.at(-1)?.requestId;
  expect(finalRequestId).toBeTruthy();
  expect(finalRequestId).not.toBe(reusedRequestId);
  await expect(page.getByText("Revision 2", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  await expect(page.getByLabel(/Report summary/i)).toHaveValue("");

  // Switching findings clears report form cleanly, and 409 original_report_already_recorded refreshes into retest state.
  await page.getByLabel(/Report summary/i).fill("Unsaved draft");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await page.getByRole("button", { name: `${sampleFinding3.title} ${sampleFinding3.id}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: sampleFinding3.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(page.getByLabel(/Report summary/i)).toHaveValue("");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();

  await page.getByRole("button", { name: `${sampleFinding1.title} ${sampleFinding1.id}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Verify 409 original_report_already_recorded on a fresh finding.
  await page.getByRole("button", { name: `${sampleFinding3.title} ${sampleFinding3.id}`, exact: true }).click();
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  await page.getByLabel(/Assessed on/i).fill("2026-10-15");
  await page.getByLabel(/External document reference/i).fill("CUSTODIAN-RPT-CONFLICT");
  await page.getByLabel(/Document SHA-256 digest/i).fill(validDigest1);
  await page.getByLabel(/Report summary/i).fill("Concurrent original report.");
  postBehavior = "409_already";
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();
  await expect(page.getByRole("alert").filter({
    hasText: "The original report was already recorded. Refreshing report history so you can submit a retest.",
  })).toBeVisible();

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("handles direct-URL 404 after session revalidation, revocation while open, and empty/error states", async ({ page }) => {
  await setupCommonRoutes(page, testerAccess);

  let sessionRevalidated = 0;
  let revokeOpenFinding = false;
  // Holds the list refresh after the revocation so the unavailable state is seen before the list empties.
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
          reports: [],
          nextBeforeRevision: null, reportFileLimits: null,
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

  await page.getByRole("button", { name: "Back to findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();

  // Revocation while open on report submit -> clears form and shows unavailable state.
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  await page.getByLabel(/Assessed on/i).fill("2026-10-15");
  await page.getByLabel(/External document reference/i).fill("CUSTODIAN-RPT-REVOKED");
  await page.getByLabel(/Document SHA-256 digest/i).fill(validDigest1);
  await page.getByLabel(/Report summary/i).fill("Report during revocation");
  await page.getByRole("button", { name: "Record evidence", exact: true }).click();

  await expect(page.getByRole("heading", { name: "Finding unavailable", exact: true })).toBeVisible();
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
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();
  const retainedFinding = page.getByRole("button", {
    name: `${sampleFinding3.title} ${sampleFinding3.id}`,
    exact: true,
  });
  await expect(retainedFinding).toBeVisible();

  const leakWatch = await page.evaluateHandle(({ nextFinding, previousTitle }) => {
    let leaked = false;
    const observer = new MutationObserver(() => {
      if (new URLSearchParams(location.search).get("finding") === nextFinding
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

  await expect(page.getByRole("heading", { name: sampleFinding3.title, exact: true })).toBeVisible();
  await expect(retainedFinding).toBeVisible();
  await expect(page.getByText(sampleFinding1.title, { exact: true })).toHaveCount(0);
  expect(await leakWatch.evaluate((watch) => watch.stop())).toBe(false);
});

test("supports narrow-viewport focus flow, 44px touch targets, dark/accent accessibility, and 320px 200% text scaling reflow", async ({ page }) => {
  await page.addInitScript(() => {
    window.localStorage.setItem(
      "open-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "blue" }),
    );
  });
  await setupCommonRoutes(page, operatorAccess);

  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      await route.fulfill({ json: { findings: [sampleFinding1, sampleFinding2], nextAfter: null } });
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
    await route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=findings");
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth < 768) {
    // Narrow viewport focus flow & >= 44px touch targets.
    const secondTrigger = page.getByRole("button", { name: `${sampleFinding2.title} ${sampleFinding2.id}`, exact: true });
    const box = await secondTrigger.boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);

    await secondTrigger.click();
    const detailHeading = page.getByRole("heading", { name: sampleFinding2.title, exact: true });
    await expect(detailHeading).toBeFocused();

    const backButton = page.getByRole("button", { name: "Back to findings", exact: true });
    const backBox = await backButton.boundingBox();
    expect(backBox?.height ?? 0).toBeGreaterThanOrEqual(44);

    await backButton.click();
    await expect(secondTrigger).toBeFocused();
  }

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  if (viewportWidth === 360) {
    // Verify 320px reflow at 200% text scaling.
    await page.setViewportSize({ width: 320, height: 800 });
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
  }
});

/** A tester's findings, each with one recorded report, so each offers a retest. */
async function openTesterFindings(page: Page) {
  await setupCommonRoutes(page, testerAccess);
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [sampleFinding1, sampleFinding3], nextAfter: null } });
    }
    const finding = [sampleFinding1, sampleFinding3].find((candidate) => pathname === `/api/external-findings/${candidate.id}`);
    if (!finding) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const details: FindingDetails = {
      ...finding, reports: [{ ...reportRev1, findingId: finding.id }], nextBeforeRevision: null, reportFileLimits: null,
    };
    return route.fulfill({ json: details });
  });
  await page.goto("/?view=findings");
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();
}

async function openRetest(page: Page) {
  await page.getByRole("button", { name: "Record retest", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record retest", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("closing a retest whose outcome was changed asks first, and an untouched retest closes at once", async ({ page }) => {
  await openTesterFindings(page);
  const open = () => openRetest(page);
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(page, open,
    (drawer) => drawer.getByRole("radio", { name: /^Still open/ }).check(),
    (drawer) => expect(drawer.getByRole("radio", { name: /^Still open/ })).toBeChecked());
});

test("a retest drawer the page closes while it asks to discard does not ask again when it opens clean", async ({ page }) => {
  await openTesterFindings(page);
  const drawer = await openRetest(page);
  await drawer.getByLabel(/Report summary/i).fill("A retest still being written.");
  await page.keyboard.press("Escape");
  await expect(discardDialog(page)).toBeVisible();
  // The list sits under the modal dialog, so the finding is changed underneath it directly.
  const other = page.getByRole("button", { name: `${sampleFinding3.title} ${sampleFinding3.id}`, exact: true });
  await other.dispatchEvent("click");
  await expect(page.getByRole("heading", { name: sampleFinding3.title, exact: true })).toBeVisible();
  await page.getByRole("button", { name: `${sampleFinding1.title} ${sampleFinding1.id}`, exact: true }).dispatchEvent("click");
  await expect(page.getByRole("heading", { name: sampleFinding1.title, exact: true })).toBeVisible();
  const reopened = await openRetest(page);
  await expect(reopened.getByLabel(/Report summary/i)).toHaveValue("");
  await expect(discardDialog(page)).toHaveCount(0);
});
