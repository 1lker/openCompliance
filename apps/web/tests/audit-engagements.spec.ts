import { expect, test } from "@playwright/test";
import { mockPeriodPreview } from "./periodPreviewMock";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType, routeContinuity } from "./support/engagementAssurance";
import {
  checkCandidate,
  chooseEvidenceTypes,
  reportCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  trayCount,
  continueToEvidence,
} from "./support/engagementPicker";
import { makeHandoffPreview, routeHandoffPreview } from "./support/handoffPreview";
import { notifications } from "./support/toast";

const scope = { workspaceId: "alpha", memberId: "operator" };
const reviewerScope = { workspaceId: "alpha", memberId: "auditor", role: "reviewer" as const };
const operatorAccess = { ...scope, role: "operator" as const };
const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;
const docDigest = `sha256:${"c".repeat(64)}`;
const captureDigest = `sha256:${"d".repeat(64)}`;

/** The engagement detail names each pinned record by title; the create request sends only the exact pin. */
const pinnedCheck = { kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA, title: "Production change approval" } as const;
const pinnedReport = {
  kind: "report", findingId: "finding-1", reportId: "report-1", title: "External API penetration test", revisionNumber: 1,
} as const;

const sampleCheck = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before production merge.",
  repository: "alpha/service",
  checkedAt: "2026-01-12T10:15:30Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [
    {
      id: "obs-1",
      label: "Independent review",
      detail: "Approved by peer reviewer before merge.",
      recordedAt: "2026-01-12T10:10:00Z",
      source: "GitHub review #101",
      identifiers: [{ label: "GitHub account", value: "4821907" }, { label: "Review", value: "9140233" }],
    },
  ],
} as const;

const outsideCheck = {
  ...sampleCheck,
  id: "check-outside",
  title: "Legacy change approval",
  checkedAt: "2026-01-25T10:15:30Z",
} as const;

const sampleFinding = {
  id: "finding-1",
  workspaceId: "alpha",
  title: "External API penetration test",
  scope: "Public REST endpoints and session boundaries.",
  createdByMemberId: "operator",
  testerMemberId: "tester",
  remediationOwnerMemberId: "operator",
  createdAt: "2026-01-05T09:00:00Z",
} as const;

const inPeriodReport = {
  id: "report-1",
  findingId: "finding-1",
  revisionNumber: 1,
  recordedByMemberId: "tester",
  assessedOn: "2026-01-14",
  recordedAt: "2026-01-14T16:00:00Z",
  documentReference: "pentest-jan-2026.pdf",
  documentDigest: docDigest,
  summary: "Confirmed session fixation edge case on legacy callback.",
  outcome: "finding_confirmed",
} as const;

const outOfPeriodReport = {
  ...inPeriodReport,
  id: "report-2",
  revisionNumber: 2,
  assessedOn: "2026-01-24",
  recordedAt: "2026-01-24T12:00:00Z",
  documentReference: "pentest-retest-jan-2026.pdf",
  summary: "Verified callback fix on staging.",
  outcome: "resolved",
} as const;

test("operator creates engagement with period checks, stable requestId retry, immediate retirement, pagination, and revocation", async ({ page }) => {
  const engagements: Array<Record<string, unknown>> = [
    {
      id: "eng-older",
      workspaceId: "alpha",
      title: "Prior Q4 engagement",
      ...releasedTeam,
      periodFrom: "2025-10-01",
      periodUntil: "2025-12-31",
      createdByMemberId: "operator",
      createdAt: "2025-12-15T08:00:00Z",
      periodState: "ended",
      revokedAt: null,
      revokedByMemberId: null,
    },
  ];
  const createdRequests: Array<Record<string, unknown>> = [];
  let failFirstCreate = true;
  let failRefreshAfterCreate = true;
  let listCalls = 0;

  await mockPeriodPreview(page, {
    "check-1": { date: "2026-01-12", kind: "checked" },
    "check-outside": { date: "2026-01-25", kind: "checked" },
    "report-1": { date: "2026-01-14", kind: "assessed" },
    "report-2": { date: "2026-01-24", kind: "assessed" },
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await routeContinuity(page, operatorAccess);
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    return route.fulfill({
      json: {
        access: operatorAccess,
        memberIds: role === "reviewer" ? ["auditor"] : [],
        nextAfter: null,
      },
    });
  });
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [sampleCheck, outsideCheck], access: operatorAccess },
  }));
  await routeEvidenceCandidates(page, operatorAccess, [
    checkCandidate(sampleCheck),
    checkCandidate(outsideCheck),
    reportCandidate({
      findingId: sampleFinding.id,
      reportId: inPeriodReport.id,
      findingTitle: sampleFinding.title,
      revisionNumber: inPeriodReport.revisionNumber,
      assessedOn: inPeriodReport.assessedOn,
      outcome: inPeriodReport.outcome,
      documentReference: inPeriodReport.documentReference,
      recordedAt: inPeriodReport.recordedAt,
    }),
    reportCandidate({
      findingId: sampleFinding.id,
      reportId: outOfPeriodReport.id,
      findingTitle: sampleFinding.title,
      revisionNumber: outOfPeriodReport.revisionNumber,
      assessedOn: outOfPeriodReport.assessedOn,
      outcome: outOfPeriodReport.outcome,
      documentReference: outOfPeriodReport.documentReference,
      recordedAt: outOfPeriodReport.recordedAt,
    }),
  ]);
  await page.route("**/api/checks/check-1/review", (route) => route.fulfill({
    json: {
      workspaceId: "alpha",
      memberId: "operator",
      role: "operator",
      checkId: "check-1",
      evidenceRevisionDigest: digestA,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: sampleCheck,
    },
  }));
  await page.route("**/api/external-findings", (route) => route.fulfill({
    json: { findings: [sampleFinding], nextAfter: null },
  }));
  await page.route("**/api/external-findings/finding-1*", (route) => route.fulfill({
    json: {
      ...sampleFinding,
      reports: [outOfPeriodReport, inPeriodReport],
      nextBeforeRevision: null,
    },
  }));

  await page.route("**/api/audit-engagements*", async (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      listCalls += 1;
      if (failRefreshAfterCreate && engagements.some((e) => e.id === "eng-new")) {
        failRefreshAfterCreate = false;
        return route.fulfill({ status: 500, json: { error: "transient_refresh_error" } });
      }
      return route.fulfill({
        json: {
          access: operatorAccess,
          engagements: engagements.slice(0, 1),
          nextAfter: engagements.length > 1 ? "eng-new" : null,
        },
      });
    }
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      createdRequests.push(body);
      if (failFirstCreate) {
        failFirstCreate = false;
        return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
      }
      const created = {
        id: "eng-new",
        workspaceId: "alpha",
        title: body.title,
        ...releasedTeam, accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn,
        periodFrom: body.periodFrom,
        periodUntil: body.periodUntil,
        createdByMemberId: "operator",
        createdAt: "2026-01-16T09:00:00Z",
        periodState: "in_progress",
        revokedAt: null,
        revokedByMemberId: null,
      };
      engagements.unshift(created);
      return route.fulfill({ status: 201, json: created });
    }
    return route.continue();
  });

  await page.route("**/api/audit-engagements?after=*", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      engagements: engagements.slice(1),
      nextAfter: null,
    },
  }));

  await page.route("**/api/audit-engagements/eng-*", async (route) => {
    const url = new URL(route.request().url());
    const id = url.pathname.split("/").pop()!;
    const found = engagements.find((e) => e.id === id);
    if (!found) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access: operatorAccess,
        engagement: found,
        selections: id === "eng-new"
          ? [pinnedCheck, pinnedReport]
          : [pinnedCheck],
      },
    });
  });

  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      evidenceRevisionDigest: digestA,
      captureDigest: null,
      evidence: sampleCheck,
      exception: null,
      coveredBy: null, basis: { ruleId: null, peopleList: null, applicability: null, leftOut: [] },
    },
  }));
  await page.route("**/api/audit-engagements/*/findings/*/reports/*", (route) => route.fulfill({
    json: { access: operatorAccess, report: inPeriodReport },
  }));
  await page.route("**/api/audit-engagements/*/feedback*", (route) => route.fulfill({
    json: { access: operatorAccess, entries: [], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements/eng-new/revoke", (route) => {
    expect(route.request().postDataJSON()).toEqual(scope);
    const target = engagements.find((e) => e.id === "eng-new")!;
    target.revokedAt = "2026-01-17T10:00:00Z";
    target.revokedByMemberId = "operator";
    return route.fulfill({ json: target });
  });
  const fingerprint = "9f86 d081 884c 7d65 9a2f eaa0 c55a d015 a3bf 4f1b 2b0b 822c d15d 6c15 b0f0 0a08";
  const mlDsaFingerprint = "c823 d366 cb45 126b d89c c27d 381f de1f 86a4 753a 14cd a6be 4d31 8311 a637 a00b";
  const exported: Array<Record<string, unknown>> = [];
  await page.route("**/api/audit-engagements/eng-new/exports", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      signingConfigured: true,
      signingFingerprint: exported.length ? fingerprint : null,
      mlDsaFingerprint: exported.length ? mlDsaFingerprint : null,
      exports: exported,
      nextAfter: null,
    },
  }));
  await routeHandoffPreview(
    page,
    "eng-new",
    makeHandoffPreview(operatorAccess, { sections: { checks: 1, reports: 1, auditTeam: 1 } }),
  );
  await page.route("**/api/audit-engagements/eng-new/export", (route) => {
    expect(route.request().postDataJSON()).toEqual(scope);
    exported.unshift({
      id: "1",
      exportedAt: "2026-01-17T09:30:00Z",
      exportedBy: { id: "operator", displayName: "Priya Shah" },
      packageDigest: digestB,
      packageSize: 4_096,
      keyFingerprint: fingerprint,
      mlDsaFingerprint,
      engagementState: "open",
    });
    return route.fulfill({
      status: 200,
      contentType: "application/zip",
      headers: { "x-package-digest": digestB },
      body: Buffer.from("PK\u0005\u0006"),
    });
  });

  await page.goto("/?view=engagements");
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toBeVisible();

  await page.getByLabel(/^Engagement title/i).fill("January sample");
  await chooseAuditType(page);
  await page.getByRole("combobox", { name: "Audit period start" }).fill("2026-01-10");
  await page.getByRole("combobox", { name: "Audit period end" }).fill("2026-01-20");
  await page.getByRole("combobox", { name: "Access starts" }).fill("2026-12-01");
  await page.getByRole("combobox", { name: "Access ends" }).fill("2027-12-31");
  await continueToEvidence(page);

  // Checks picker indicates period coverage and resolves exact digest from /api/checks/{id}/review
  await expect(page.getByText("Checked 12 Jan 2026 · in period")).toBeVisible();
  await expect(page.getByText("Checked 25 Jan 2026 · outside period")).toBeVisible();
  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await showTrayItems(page);
  await expect(page.getByLabel(/^Selected items/i).getByText("Production change approval", { exact: true })).toBeVisible();
  await expect(page.getByText(digestA)).toHaveCount(0);

  // External reports picker indicates assessedOn coverage
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await chooseEvidenceTypes(page, ["External report"], drawer);
  const reportRow = drawer.getByRole("table", { name: "Evidence records", exact: true })
    .getByRole("row")
    .filter({ hasText: "pentest-jan-2026.pdf" });
  await expect(reportRow).toContainText("Finding confirmed");
  await expect(reportRow).toContainText("Assessed 14 Jan 2026 · in period");
  await reportRow.getByRole("checkbox").check();
  await showTrayItems(page);
  await expect(page.getByLabel(/^Selected items/i).getByText("External report · External API penetration test, revision 1", { exact: true })).toBeVisible();

  // Manual exact-selection input also adds & deduplicates
  await drawer.getByRole("button", { name: "Add by exact ID", exact: true }).click();
  await drawer.getByLabel("Check", { exact: true }).fill("check-manual");
  await drawer.getByLabel(/^Evidence revision fingerprint/i).fill(digestB);
  await drawer.getByRole("button", { name: "Add exact selection" }).click();
  await expect(trayCount(page)).toHaveText("3 of 300 selected");
  await showTrayItems(page);
  await page.getByRole("button", { name: "Remove Check check-manual" }).click();
  await expect(trayCount(page)).toHaveText("2 of 300 selected");

  // First attempt fails -> retry sends identical requestId
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();
  await expect(page.getByText("Could not create the audit engagement. Try again.")).toBeVisible();
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();

  await expect.poll(() => createdRequests.length).toBe(2);
  expect(createdRequests[0]?.requestId).toBe(createdRequests[1]?.requestId);
  expect(String(createdRequests[0]?.requestId)).toMatch(/^[a-z0-9_-]{1,64}$/);

  // Create form retires immediately and opens the record page even if the list refresh later fails
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "January sample", level: 1 })).toBeVisible();

  // Export a signed handoff package from its panel, then revoke while retaining operator read-only inspection
  await page.getByRole("button", { name: "Export handoff" }).focus();
  await page.keyboard.press("Enter");
  const panel = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(panel.getByRole("heading", { name: "No package exported yet" })).toBeVisible();
  const exportButton = panel.getByRole("button", { name: "Export package" });
  await expect(exportButton).toBeEnabled();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    exportButton.click(),
  ]);
  expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");
  await expect(page.getByLabel(/^Notifications/i).getByText("Package exported")).toBeVisible();
  await expect(panel.getByRole("list", { name: "Past exports" }).getByText("Priya Shah")).toBeVisible();
  for (const algorithm of ["Ed25519", "ML-DSA-65"]) {
    await expect(panel.getByRole("button", { name: `Copy ${algorithm} key fingerprint` }).first()).toBeVisible();
  }
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Export handoff" })).toBeFocused();
  await page.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Revoke engagement" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Revoke January sample?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await dialog.getByRole("button", { name: "Revoke engagement" }).click();

  await expect(page.getByText("Engagement revoked")).toBeVisible();
  await expect(page.getByRole("button", { name: "More engagement actions" })).toHaveCount(0);

  // Return to the register via Breadcrumbs: handles list refresh failure, retries, and pages with Pagination
  await page.getByRole("navigation", { name: "Audit engagement navigation" }).getByRole("link", { name: "Audit engagements", exact: true }).click();
  await expect(page.getByText("Engagements list could not be refreshed")).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();
  await expect.poll(() => listCalls).toBeGreaterThanOrEqual(2);
  const pager = page.getByRole("navigation", { name: "Audit engagement pages" });
  await pager.getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("link", { name: "Prior Q4 engagement", exact: true })).toBeVisible();
});

test("reviewer inspects pinned evidence strictly via engagement routes, handles feedback retries, threads, 409 resolved, and revocation", async ({ page }) => {
  let forbiddenCalls = 0;
  let revoked = false;
  let threadResolved = false;
  const feedbackPosts: Array<Record<string, unknown>> = [];
  let failNextDisposition = true;
  let failFeedbackRefreshOnce = false;
  let triggerFollowUpResolvedConflict = false;

  const feedbackEntries: Array<Record<string, unknown>> = [
    {
      id: "10",
      kind: "follow_up",
      selection: { kind: "report", findingId: "finding-1", reportId: "report-1" },
      followUpId: null,
      disposition: null,
      message: "Confirm scope of external test.",
      authorMemberId: "auditor",
      authorRole: "reviewer",
      recordedAt: "2026-01-15T11:00:00Z",
    },
  ];
  const olderFeedbackEntry = {
    id: "5",
    kind: "disposition",
    selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA },
    followUpId: null,
    disposition: "exception_noted",
    message: "Initial observation note.",
    authorMemberId: "auditor",
    authorRole: "reviewer",
    recordedAt: "2026-01-15T09:00:00Z",
  };
  const threadReplies = [
    {
      id: "12",
      kind: "response",
      selection: { kind: "report", findingId: "finding-1", reportId: "report-1" },
      followUpId: "10",
      disposition: null,
      message: "Scope covered public API endpoints only.",
      authorMemberId: "operator",
      authorRole: "operator",
      recordedAt: "2026-01-15T12:00:00Z",
    },
  ];
  const olderThreadReply = {
    id: "11",
    kind: "response",
    selection: { kind: "report", findingId: "finding-1", reportId: "report-1" },
    followUpId: "10",
    disposition: null,
    message: "Checking test harness logs.",
    authorMemberId: "operator",
    authorRole: "operator",
    recordedAt: "2026-01-15T11:30:00Z",
  };

  await page.route("**/api/checks/*/review*", (route) => {
    forbiddenCalls += 1;
    return route.abort();
  });
  await page.route("**/api/external-findings*", (route) => {
    forbiddenCalls += 1;
    return route.abort();
  });

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await routeContinuity(page, reviewerScope);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: {
      access: reviewerScope,
      engagements: revoked
        ? []
        : [
            {
              id: "eng-1",
              workspaceId: "alpha",
              title: "January audit",
              ...releasedTeam,
              periodFrom: "2026-01-10",
              periodUntil: "2026-01-20",
              createdByMemberId: "operator",
              createdAt: "2026-01-15T08:00:00Z",
              periodState: "in_progress",
              revokedAt: null,
              revokedByMemberId: null,
            },
          ],
      nextAfter: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => {
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: reviewerScope,
        engagement: {
          id: "eng-1",
          workspaceId: "alpha",
          title: "January audit",
          ...releasedTeam,
          periodFrom: "2026-01-10",
          periodUntil: "2026-01-20",
          createdByMemberId: "operator",
          createdAt: "2026-01-15T08:00:00Z",
          periodState: "in_progress",
          revokedAt: null,
          revokedByMemberId: null,
        },
        selections: [pinnedCheck, pinnedReport],
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) => {
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: reviewerScope,
        evidenceRevisionDigest: digestA,
        captureDigest,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null, basis: { ruleId: null, peopleList: null, applicability: null, leftOut: [] },
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-1/findings/finding-1/reports/report-1", (route) => {
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: { access: reviewerScope, report: inPeriodReport },
    });
  });
  await page.route("**/api/audit-engagements/eng-1/feedback/10*", (route) => {
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "12") {
      return route.fulfill({
        json: {
          access: reviewerScope,
          followUp: feedbackEntries[0],
          resolved: threadResolved,
          entries: [olderThreadReply],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: reviewerScope,
        followUp: feedbackEntries[0],
        resolved: threadResolved,
        entries: threadReplies,
        nextBefore: "12",
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-1/feedback*", async (route) => {
    const req = route.request();
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (req.method() === "GET") {
      const before = new URL(req.url()).searchParams.get("before");
      if (failFeedbackRefreshOnce) {
        failFeedbackRefreshOnce = false;
        return route.fulfill({ status: 500, json: { error: "transient_feedback_error" } });
      }
      if (before === "10") {
        return route.fulfill({
          json: {
            access: reviewerScope,
            entries: [olderFeedbackEntry],
            nextBefore: null,
          },
        });
      }
      return route.fulfill({
        json: {
          access: reviewerScope,
          entries: feedbackEntries,
          nextBefore: "10",
        },
      });
    }
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      feedbackPosts.push(body);
      if (body.action === "disposition" && failNextDisposition) {
        failNextDisposition = false;
        return route.fulfill({ status: 500, json: { error: "transient_write_error" } });
      }
      if (body.action === "resolution" && triggerFollowUpResolvedConflict) {
        triggerFollowUpResolvedConflict = false;
        threadResolved = true;
        return route.fulfill({ status: 409, json: { error: "follow_up_resolved" } });
      }
      const event = {
        id: String(20 + feedbackPosts.length),
        kind: body.action,
        selection: body.selection ?? { kind: "report", findingId: "finding-1", reportId: "report-1" },
        followUpId: body.followUpId ?? null,
        disposition: body.disposition ?? null,
        message: body.rationale ?? body.prompt ?? body.note ?? null,
        authorMemberId: "auditor",
        authorRole: "reviewer",
        recordedAt: "2026-01-15T13:00:00Z",
      };
      feedbackEntries.unshift(event);
      if (body.action === "disposition") {
        failFeedbackRefreshOnce = true;
      }
      return route.fulfill({ status: 201, json: event });
    }
    return route.continue();
  });

  await page.goto("/?view=engagements");
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "January audit", exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Selected evidence/ }).click();
  await expect(page.getByRole("heading", { name: "Production change approval" })).toBeVisible();
  expect(forbiddenCalls).toBe(0);
  // The pinned evidence is listed by the title of each record: no check ID, finding ID, report ID or digest names an item.
  const selectedEvidence = page.getByRole("region", { name: "Selected evidence (2)", exact: true });
  await expect(selectedEvidence.getByRole("link", { name: "Production change approval", exact: true })).toBeVisible();
  await expect(selectedEvidence.getByRole("link", { name: "External report · External API penetration test, revision 1", exact: true })).toBeVisible();
  await expect(selectedEvidence.getByRole("link", { name: /check-1|finding-1|report-1|sha256:/ })).toHaveCount(0);
  // The receipt shows its digest the way the report panel does: shortened, with a copy button.
  await expect(page.getByText("sha256:aaaaaa…aaaa", { exact: true })).toBeVisible();
  await expect(page.getByText("sha256:dddddd…dddd", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy evidence revision digest" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy capture digest" })).toBeVisible();
  // The receipt keeps the GitHub account and the review number the check shows under Details.
  await expect(page.getByRole("heading", { name: "Details", exact: true })).toBeVisible();
  await expect(page.locator(".oc-identifier", { hasText: "4821907" })).toBeVisible();
  await expect(page.locator(".oc-identifier", { hasText: "9140233" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy GitHub account", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy review", exact: true })).toBeVisible();
  for (const digest of [digestA, captureDigest]) await expect(page.getByText(digest, { exact: true })).toHaveCount(0);

  // Switch to pinned external report and verify report metadata
  await selectedEvidence.getByRole("link", { name: "External report · External API penetration test, revision 1", exact: true }).click();
  await expect(page.getByRole("heading", { name: /External report · Revision 1/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy document digest" })).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("item") === "report");

  // Disposition retry keeps same requestId, rotates on input change, and retires drawer immediately before refresh
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await dispDrawer.getByRole("radio", { name: "Accepted", exact: true }).check();
  await dispDrawer.getByRole("textbox", { name: "Disposition rationale" }).fill("First rationale");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer.getByText("Could not record disposition. Try again.")).toBeVisible();
  await dispDrawer.getByRole("textbox", { name: "Disposition rationale" }).fill("Verified pinned external report.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  expect(feedbackPosts).toHaveLength(2);
  expect(feedbackPosts[0]?.requestId).not.toBe(feedbackPosts[1]?.requestId);

  // Committed disposition drawer closes immediately even though GET /feedback refresh failed
  await expect(dispDrawer).toHaveCount(0);
  await expect(notifications(page).getByText("Disposition recorded.")).toBeVisible();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Feedback/ }).click();
  await expect(page.getByText("Could not load reviewer feedback")).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();

  // Feedback pagination. Without the ledger's total in the detail (an older server), the Feedback tab counts the entries
  // the ledger lists, with "+" while older ones are unread.
  const feedbackTab = page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Feedback/ });
  await expect(feedbackTab).toHaveAccessibleName(new RegExp(`^Feedback\\s*${feedbackEntries.length}\\+$`));
  await page.getByRole("button", { name: "Load older feedback" }).click();
  await expect(page.getByText("Initial observation note.")).toBeVisible();
  await expect(feedbackTab).toHaveAccessibleName(new RegExp(`^Feedback\\s*${feedbackEntries.length + 1}$`));
  // The ledger names each item by the same title, with row actions in MoreMenu.
  const ledger = page.getByRole("region", { name: "Reviewer feedback", exact: true });
  await expect(ledger).toContainText("External report · External API penetration test, revision 1");
  await expect(ledger).toContainText("Production change approval");
  await expect(ledger).not.toContainText("check-1");
  await expect(ledger).not.toContainText("sha256:");

  // Thread pagination & 409 follow_up_resolved immediate control retirement
  await ledger.getByRole("button", { name: "View thread for External report · External API penetration test, revision 1" }).click();
  await expect(page.getByRole("heading", { name: "Follow-up thread" })).toBeVisible();
  await page.getByRole("button", { name: "Load earlier replies" }).click();
  await expect(page.getByText("Checking test harness logs.")).toBeVisible();

  triggerFollowUpResolvedConflict = true;
  await page.getByLabel(/^Resolution note/i).fill("Closing note");
  await page.getByRole("button", { name: "Resolve follow-up" }).click();
  await expect(page.getByText("This follow-up was already resolved.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Resolve follow-up" })).toHaveCount(0);
  await expect(page.getByText("Resolved", { exact: true }).first()).toBeVisible();

  // Revocation while open -> clears stale detail and displays clean unavailable state
  revoked = true;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
  await expect(page.getByText("Production change approval")).toHaveCount(0);
  expect(forbiddenCalls).toBe(0);
});
