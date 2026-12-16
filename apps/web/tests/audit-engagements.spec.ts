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
      coveredBy: null,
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
  const exported: Array<Record<string, unknown>> = [];
  await page.route("**/api/audit-engagements/eng-new/exports", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      signingConfigured: true,
      signingFingerprint: exported.length ? fingerprint : null,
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

  await page.getByLabel("Engagement title").fill("January sample");
  await chooseAuditType(page);
  await page.getByLabel("Audit period start").fill("2026-01-10");
  await page.getByLabel("Audit period end").fill("2026-01-20");
  await page.getByLabel("Access starts").fill("2026-12-01");
  await page.getByLabel("Access ends").fill("2027-12-31");
  await continueToEvidence(page);

  // Checks picker indicates period coverage and resolves exact digest from /api/checks/{id}/review
  await expect(page.getByText("Checked 12 Jan 2026 · in period")).toBeVisible();
  await expect(page.getByText("Checked 25 Jan 2026 · outside period")).toBeVisible();
  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await showTrayItems(page);
  await expect(page.getByLabel("Selected items").getByText("Production change approval", { exact: true })).toBeVisible();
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
  await expect(page.getByLabel("Selected items").getByText("External report · External API penetration test, revision 1", { exact: true })).toBeVisible();

  // Manual exact-selection input also adds & deduplicates
  await drawer.getByRole("button", { name: "Add by exact ID", exact: true }).click();
  await drawer.getByLabel("Check", { exact: true }).fill("check-manual");
  await drawer.getByLabel("Evidence revision fingerprint").fill(digestB);
  await drawer.getByRole("button", { name: "Add exact selection" }).click();
  await expect(trayCount(page)).toHaveText("3 of 50 selected");
  await showTrayItems(page);
  await page.getByRole("button", { name: "Remove Check check-manual" }).click();
  await expect(trayCount(page)).toHaveText("2 of 50 selected");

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
  await expect(page.getByLabel("Notifications").getByText("Package exported")).toBeVisible();
  await expect(panel.getByRole("list", { name: "Past exports" }).getByText("Priya Shah")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Copy signing key fingerprint" })).toBeVisible();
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
        coveredBy: null,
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
  await dispDrawer.getByLabel("Disposition rationale").fill("First rationale");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer.getByText("Could not record disposition. Try again.")).toBeVisible();
  await dispDrawer.getByLabel("Disposition rationale").fill("Verified pinned external report.");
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
  await page.getByLabel("Resolution note").fill("Closing note");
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

test("the Feedback tab carries the ledger's total from the engagement detail before the ledger answers", async ({ page }) => {
  const engagement = {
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
  };
  const newestEntries: Array<Record<string, unknown>> = [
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
  const olderEntries = [
    {
      id: "5",
      kind: "disposition",
      selection: { kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA },
      followUpId: null,
      disposition: "exception_noted",
      message: "Initial observation note.",
      authorMemberId: "auditor",
      authorRole: "reviewer",
      recordedAt: "2026-01-15T09:00:00Z",
    },
  ];
  let releaseLedger = () => {};
  const ledgerHeld = new Promise<void>((resolve) => { releaseLedger = resolve; });
  let ledgerReads = 0;

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await routeContinuity(page, reviewerScope);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: reviewerScope, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: reviewerScope,
      engagement,
      selections: [pinnedCheck, pinnedReport],
      hasFeedback: true,
      feedbackCount: newestEntries.length + olderEntries.length,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) => route.fulfill({
    json: { access: reviewerScope, evidenceRevisionDigest: digestA, captureDigest, evidence: sampleCheck, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/eng-1/findings/finding-1/reports/report-1", (route) => route.fulfill({
    json: { access: reviewerScope, report: inPeriodReport },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", async (route) => {
    const req = route.request();
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      const event = {
        id: "20",
        kind: body.action,
        selection: body.selection,
        followUpId: null,
        disposition: body.disposition,
        message: body.rationale,
        authorMemberId: "auditor",
        authorRole: "reviewer",
        recordedAt: "2026-01-15T13:00:00Z",
      };
      newestEntries.unshift(event);
      return route.fulfill({ status: 201, json: event });
    }
    ledgerReads += 1;
    if (ledgerReads === 1) await ledgerHeld;
    const older = new URL(req.url()).searchParams.get("before") === "10";
    return route.fulfill({
      json: { access: reviewerScope, entries: older ? olderEntries : newestEntries, nextBefore: older ? null : "10" },
    });
  });

  await page.goto("/?view=engagements");
  await page.getByRole("link", { name: "January audit", exact: true }).click();
  const sections = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  const feedbackTab = sections.getByRole("link", { name: /^Feedback/ });
  // While the ledger has not answered, the tab already carries the total the detail reports.
  await expect(feedbackTab).toHaveAccessibleName(/^Feedback\s*2$/);
  releaseLedger();

  // Reading the ledger's pages leaves the total as it is.
  await feedbackTab.click();
  await expect(page.getByText("Confirm scope of external test.")).toBeVisible();
  await expect(feedbackTab).toHaveAccessibleName(/^Feedback\s*2$/);
  await page.getByRole("button", { name: "Load older feedback" }).click();
  await expect(page.getByText("Initial observation note.")).toBeVisible();
  await expect(feedbackTab).toHaveAccessibleName(/^Feedback\s*2$/);

  // A recorded disposition reads the detail again, and the tab carries the new total.
  await sections.getByRole("link", { name: /^Selected evidence/ }).click();
  await expect(page.getByRole("heading", { name: "Production change approval" })).toBeVisible();
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record disposition" });
  await drawer.getByRole("radio", { name: "Accepted", exact: true }).check();
  await drawer.getByLabel("Disposition rationale").fill("Verified the approval record.");
  await drawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(feedbackTab).toHaveAccessibleName(/^Feedback\s*3$/);
});

test("clears stale engagement state on access mismatch and handles direct URL 404", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: {
      access: { workspaceId: "beta", memberId: "other-auditor", role: "reviewer" },
      engagements: [
        {
          id: "eng-foreign",
          workspaceId: "beta",
          title: "Foreign engagement",
          ...releasedTeam,
          periodFrom: "2026-01-01",
          periodUntil: "2026-01-31",
          createdByMemberId: "operator",
          createdAt: "2026-01-05T08:00:00Z",
          periodState: "in_progress",
          revokedAt: null,
          revokedByMemberId: null,
        },
      ],
      nextAfter: null,
    },
  }));

  await page.goto("/?view=engagements");
  await expect(page.getByText("Foreign engagement")).toHaveCount(0);

  // Verify direct URL 404 renders Engagement unavailable.
  await page.unroute("**/api/audit-engagements*");
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: reviewerScope, engagements: [], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/missing-id", (route) => route.fulfill({
    status: 404,
    json: { error: "not_found" },
  }));

  await page.goto("/?view=engagements&engagement=missing-id");

  await expect(page.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
});

test("shows a reviewer with nothing assigned one empty state and no empty list", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: reviewerScope, engagements: [], nextAfter: null },
  }));

  await page.goto("/?view=engagements");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByRole("main").getByRole("heading", { level: 2 })).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Engagements", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New engagement" })).toHaveCount(0);
});

test("withholds cached engagements until the new same-session scope is loaded", async ({ page }) => {
  const permitted = {
    id: "eng-permitted",
    workspaceId: reviewerScope.workspaceId,
    title: "Permitted engagement",
    ...releasedTeam,
    periodFrom: "2026-01-01",
    periodUntil: "2026-01-31",
    createdByMemberId: "operator",
    createdAt: "2026-01-05T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };
  const revoked = { ...permitted, id: "eng-revoked", title: "Revoked engagement" };
  let narrowedScope = false;
  let release = () => {};
  const holdRefresh = new Promise<void>((resolve) => { release = resolve; });

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await routeContinuity(page, reviewerScope);
  await page.route("**/api/audit-engagements*", async (route) => {
    if (narrowedScope) await holdRefresh;
    await route.fulfill({
      json: { access: reviewerScope, engagements: narrowedScope ? [permitted] : [permitted, revoked], nextAfter: null },
    });
  });
  await page.route("**/api/audit-engagements/eng-permitted", (route) => route.fulfill({
    json: { access: reviewerScope, engagement: permitted, selections: [] },
  }));
  await page.route("**/api/audit-engagements/eng-permitted/feedback*", (route) => route.fulfill({
    json: { access: reviewerScope, entries: [], nextBefore: null },
  }));

  await page.goto("/?view=engagements");
  await expect(page.getByRole("link", { name: "Revoked engagement", exact: true })).toBeVisible();
  narrowedScope = true;

  const detailRequest = page.waitForRequest((candidate) => new URL(candidate.url()).pathname === "/api/audit-engagements/eng-permitted");
  await page.getByRole("link", { name: "Permitted engagement", exact: true }).click();
  await detailRequest;
  await expect(page.getByRole("heading", { name: "Permitted engagement", exact: true })).toBeVisible();

  const listRefreshRequest = page.waitForRequest((candidate) => new URL(candidate.url()).pathname === "/api/audit-engagements");
  const listRefreshResponse = page.waitForResponse((candidate) => new URL(candidate.url()).pathname === "/api/audit-engagements");
  try {
    await page
      .getByRole("navigation", { name: "Audit engagement navigation" })
      .getByRole("link", { name: "Audit engagements", exact: true })
      .click();
    await listRefreshRequest;
    await expect(page.getByText("Revoked engagement", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("status").filter({ hasText: "Loading audit engagements" })).toHaveCount(1);
  } finally {
    release();
  }

  const refresh = await listRefreshResponse;
  expect(refresh.status()).toBe(200);
  await expect(page.getByRole("link", { name: "Permitted engagement", exact: true })).toBeVisible();
  await expect(page.getByText("Revoked engagement", { exact: true })).toHaveCount(0);
});

test("displays pinned evidence 404 error without infinite refetch loop when engagement detail remains 200", async ({ page }) => {
  await page.clock.install();
  let detailCalls = 0;
  let evidenceCalls = 0;
  const engagement = {
    id: "eng-404-evidence",
    workspaceId: "alpha",
    title: "Evidence 404 probe",
    ...releasedTeam,
    periodFrom: "2026-01-10",
    periodUntil: "2026-01-20",
    createdByMemberId: "operator",
    createdAt: "2026-01-15T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerScope }));
  await routeContinuity(page, reviewerScope);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: reviewerScope, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-404-evidence", (route) => {
    detailCalls += 1;
    return route.fulfill({
      json: {
        access: reviewerScope,
        engagement,
        selections: [pinnedCheck],
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-404-evidence/checks/check-1/revisions/*", (route) => {
    evidenceCalls += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/audit-engagements/eng-404-evidence/feedback*", (route) => route.fulfill({
    json: { access: reviewerScope, entries: [], nextBefore: null },
  }));

  await page.goto("/?view=engagements&engagement=eng-404-evidence&section=evidence");
  await expect(page.getByText("This pinned check revision is no longer available")).toBeVisible();
  // Allow one settle cycle to verify no repeated detail/evidence polling loop occurs
  // (vite dev StrictMode may double-invoke initial mount effect once, hence <= 3).
  await page.clock.fastForward(300);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(evidenceCalls).toBe(1);
  expect(detailCalls).toBeLessThanOrEqual(3);
  const settledDetailCalls = detailCalls;

  await page.getByRole("button", { name: "Retry" }).click();
  await expect.poll(() => evidenceCalls).toBe(2);
  await expect.poll(() => detailCalls).toBe(settledDetailCalls + 1);
  await expect(page.getByText("This pinned check revision is no longer available")).toBeVisible();
  await page.clock.fastForward(300);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(evidenceCalls).toBe(2);
  expect(detailCalls).toBe(settledDetailCalls + 1);
});

test("in-record evidence, GitHub sample, and follow-up navigation keeps the engagement mounted without header flash or detail refetch", async ({ page }) => {
  const engagement = {
    id: "eng-inrecord",
    workspaceId: operatorAccess.workspaceId,
    title: "Q1 SOC 2 audit",
    ...releasedTeam,
    periodFrom: "2026-01-10",
    periodUntil: "2026-01-20",
    createdByMemberId: operatorAccess.memberId,
    createdAt: "2026-01-15T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };
  const githubWindowSample = {
    window: {
      collectionRunId: "18",
      installationId: "991234",
      repositoryId: "770011",
      windowFrom: "2026-01-12T00:00:00Z",
      windowUntil: "2026-01-13T00:00:00Z",
      recordedAt: "2026-01-14T12:00:00Z",
      populationCount: 2,
      sourceCoverage: "complete",
    },
    samples: [{ checkId: "check-1", evidenceRevisionDigest: digestA }],
  };
  const followUp = {
    id: "10",
    kind: "follow_up",
    selection: { kind: "report", findingId: "finding-1", reportId: "report-1" },
    followUpId: null,
    disposition: null,
    message: "Confirm scope of external report.",
    authorMemberId: "auditor",
    authorDisplayName: "Daniel Okafor",
    authorRole: "reviewer",
    recordedAt: "2026-01-15T11:00:00Z",
  };

  let detailCalls = 0;
  let trackingNav = false;
  let sessionCallsAfterOpen = 0;

  await page.route("**/api/session", async (route) => {
    if (trackingNav) {
      sessionCallsAfterOpen += 1;
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    await route.fulfill({ json: operatorAccess });
  });
  await routeContinuity(page, operatorAccess);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: operatorAccess, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-inrecord", (route) => {
    detailCalls += 1;
    return route.fulfill({
      json: {
        access: operatorAccess,
        engagement,
        reviewers: [],
        selections: [pinnedCheck, pinnedReport],
        reviewSummary: { accepted: 0, waitingForReview: 2, flagged: 0 },
        githubWindowSample,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-inrecord/checks/check-1/revisions/*", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      evidenceRevisionDigest: digestA,
      captureDigest: null,
      evidence: sampleCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-inrecord/findings/finding-1/reports/report-1", (route) => route.fulfill({
    json: { access: operatorAccess, report: inPeriodReport },
  }));
  await page.route("**/api/audit-engagements/eng-inrecord/feedback/10*", (route) => route.fulfill({
    json: { access: operatorAccess, followUp, resolved: false, entries: [], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements/eng-inrecord/feedback*", (route) => route.fulfill({
    json: { access: operatorAccess, entries: [followUp], nextBefore: null },
  }));

  await page.goto("/audit-engagements?engagement=eng-inrecord&section=evidence");
  await expect(page.getByRole("heading", { name: engagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Production change approval" })).toBeVisible();

  const initialDetailCalls = detailCalls;
  trackingNav = true;

  await page.evaluate(() => {
    type FlashProbe = {
      registerHeader: boolean;
      newEngagement: boolean;
      listSkeleton: boolean;
      disconnect: () => void;
    };
    const probe: FlashProbe = {
      registerHeader: false,
      newEngagement: false,
      listSkeleton: false,
      disconnect: () => {},
    };
    const scan = () => {
      for (const h1 of document.querySelectorAll("h1")) {
        const text = h1.textContent?.trim();
        if (text === "Audit engagements" || text === "Audits") probe.registerHeader = true;
      }
      for (const button of document.querySelectorAll("button")) {
        if (button.textContent?.trim() === "New engagement") probe.newEngagement = true;
      }
      for (const status of document.querySelectorAll("[role='status']")) {
        if (status.textContent?.trim() === "Verifying workspace access") probe.listSkeleton = true;
      }
    };
    const observer = new MutationObserver(scan);
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    probe.disconnect = () => observer.disconnect();
    (globalThis as { __inrecordProbe?: FlashProbe }).__inrecordProbe = probe;
  });

  const engagementNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });

  // 1. Switch pinned items via Selected evidence link.
  const selectedEvidence = page.getByRole("region", { name: "Selected evidence (2)", exact: true });
  await selectedEvidence.getByRole("link", { name: "External report · External API penetration test, revision 1", exact: true }).click();
  await expect(page.getByRole("heading", { name: /External report · Revision 1/ })).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("item") === "report");
  expect(detailCalls).toBe(initialDetailCalls);
  expect(sessionCallsAfterOpen).toBe(0);

  // 2. Inspect sampled GitHub check from Pinned GitHub collection window (under Policies & scope) -> returns to Selected evidence with focus.
  await engagementNav.getByRole("link", { name: "Policies & scope", exact: true }).click();
  const ghWindow = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await ghWindow.getByRole("button", { name: "Collection identifiers" }).click();
  await expect(ghWindow.getByText("18", { exact: true })).toBeVisible();
  await ghWindow.getByRole("button", { name: "Inspect sample Production change approval", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Production change approval" })).toBeVisible();
  await expect(selectedEvidence.getByRole("heading", { name: "Selected evidence (2)", exact: true })).toBeFocused();
  await expect(page).toHaveURL((url) => url.searchParams.get("item") === "check" && url.searchParams.get("section") === "evidence");
  expect(detailCalls).toBe(initialDetailCalls);
  expect(sessionCallsAfterOpen).toBe(0);

  // 3. Browser Back between pinned items of the same open engagement.
  await selectedEvidence.getByRole("link", { name: "External report · External API penetration test, revision 1", exact: true }).click();
  await expect(page.getByRole("heading", { name: /External report · Revision 1/ })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("heading", { name: "Production change approval" })).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("item") === "check");
  expect(detailCalls).toBe(initialDetailCalls);
  expect(sessionCallsAfterOpen).toBe(0);

  // 4. Open follow-up thread from the feedback ledger.
  await engagementNav.getByRole("link", { name: /^Feedback/ }).click();
  const ledger = page.getByRole("region", { name: "Reviewer feedback", exact: true });
  await ledger.getByRole("button", { name: "View thread for External report · External API penetration test, revision 1" }).click();
  await expect(page.getByRole("heading", { name: "Follow-up thread" })).toBeVisible();
  await expect(page).toHaveURL((url) => url.searchParams.get("followUp") === "10");
  expect(detailCalls).toBe(initialDetailCalls);
  expect(sessionCallsAfterOpen).toBe(0);

  // 5. Return to feedback ledger from follow-up thread.
  await page.getByRole("button", { name: "Back to feedback", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Follow-up thread" })).toHaveCount(0);
  await expect(page).toHaveURL((url) => !url.searchParams.has("followUp"));
  expect(detailCalls).toBe(initialDetailCalls);
  expect(sessionCallsAfterOpen).toBe(0);

  const observed = await page.evaluate(() => {
    const probe = (globalThis as {
      __inrecordProbe?: {
        registerHeader: boolean;
        newEngagement: boolean;
        listSkeleton: boolean;
        disconnect: () => void;
      };
    }).__inrecordProbe;
    probe?.disconnect();
    return {
      registerHeader: probe?.registerHeader ?? false,
      newEngagement: probe?.newEngagement ?? false,
      listSkeleton: probe?.listSkeleton ?? false,
    };
  });
  expect(observed).toEqual({ registerHeader: false, newEngagement: false, listSkeleton: false });
});

test("shows a record-shaped loading skeleton without register header flash while verifying access into an engagement record", async ({ page }) => {
  const engagement = {
    id: "eng-record-skeleton",
    workspaceId: operatorAccess.workspaceId,
    title: "FY2026 SOC 2 Type II",
    ...releasedTeam,
    periodFrom: "2026-01-10",
    periodUntil: "2026-01-20",
    createdByMemberId: operatorAccess.memberId,
    createdAt: "2026-01-15T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };

  let holdSession = false;
  let markSessionStarted = () => {};
  const sessionStarted = new Promise<void>((resolve) => { markSessionStarted = resolve; });
  let releaseSession = () => {};
  const sessionGate = new Promise<void>((resolve) => { releaseSession = resolve; });

  await page.route("**/api/session", async (route) => {
    if (holdSession) {
      markSessionStarted();
      await sessionGate;
    }
    await route.fulfill({ json: operatorAccess });
  });
  await routeContinuity(page, operatorAccess);
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: operatorAccess, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-record-skeleton", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      engagement,
      reviewers: [],
      selections: [pinnedCheck],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-record-skeleton/checks/check-1/revisions/*", (route) => route.fulfill({
    json: {
      access: operatorAccess,
      evidenceRevisionDigest: digestA,
      captureDigest: null,
      evidence: sampleCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-record-skeleton/feedback*", (route) => route.fulfill({
    json: { access: operatorAccess, entries: [], nextBefore: null },
  }));

  await page.goto("/audit-engagements");
  await page.getByRole("table", { name: "Engagements" }).getByRole("link", { name: engagement.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: engagement.title });
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toBeVisible();

  holdSession = true;
  try {
    await peek.getByRole("link", { name: "Open full record", exact: true }).click();
    await sessionStarted;
    await expect(page.getByRole("navigation", { name: "Audit engagement navigation" })).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: "Verifying engagement access" })).toHaveCount(1);
    await expect(page.locator("[aria-busy='true']")).toHaveCount(1);
    await expect(page.getByRole("status").filter({ hasText: "Verifying workspace access" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Audit engagements", level: 1 })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "New engagement" })).toHaveCount(0);
  } finally {
    releaseSession();
  }

  await expect(page.getByRole("heading", { name: engagement.title, level: 1 })).toBeVisible();
});

test("hides New engagement on denied engagements view and recovers after Recheck access", async ({ page }) => {
  const engagement = {
    id: "eng-recovered",
    workspaceId: operatorAccess.workspaceId,
    title: "Q2 SOC 2 Type II",
    ...releasedTeam,
    periodFrom: "2026-04-01",
    periodUntil: "2026-06-30",
    createdByMemberId: operatorAccess.memberId,
    createdAt: "2026-04-02T09:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };
  let sessionCalls = 0;
  let listCalls = 0;
  let allowAccess = false;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    sessionCalls += 1;
    return route.fulfill({ json: operatorAccess });
  });
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    listCalls += 1;
    if (!allowAccess) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: { access: operatorAccess, engagements: [engagement], nextAfter: null },
    });
  });

  await page.goto("/audit-engagements");
  const main = page.getByRole("main");
  const deniedAlert = main.getByRole("alert").filter({
    has: page.getByRole("heading", { name: "View unavailable", level: 2, exact: true }),
  });
  await expect(deniedAlert).toBeVisible();
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toHaveCount(0);
  await expect(main.getByRole("table", { name: "Engagements" })).toHaveCount(0);
  const recheck = main.getByRole("button", { name: "Recheck access", exact: true });
  await expect(recheck).toBeVisible();

  const sessionCallsBefore = sessionCalls;
  const listCallsBefore = listCalls;
  allowAccess = true;
  await recheck.click();

  await expect(main.getByRole("table", { name: "Engagements" }).getByRole("link", { name: engagement.title, exact: true })).toBeVisible();
  await expect(deniedAlert).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toBeVisible();
  expect(sessionCalls).toBeGreaterThan(sessionCallsBefore);
  expect(listCalls).toBeGreaterThan(listCallsBefore);
});

test("keeps loaded engagements under a status refresh banner on pagination failure and recovers on Retry", async ({ page }) => {
  const firstEngagement = {
    id: "eng-page-1",
    workspaceId: operatorAccess.workspaceId,
    title: "Q1 SOC 2 Type II",
    ...releasedTeam,
    periodFrom: "2026-01-01",
    periodUntil: "2026-03-31",
    createdByMemberId: operatorAccess.memberId,
    createdAt: "2026-01-15T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };
  const secondEngagement = {
    ...firstEngagement,
    id: "eng-page-2",
    title: "Q4 ISO 27001 audit",
    periodFrom: "2025-10-01",
    periodUntil: "2025-12-31",
    createdAt: "2025-12-15T08:00:00Z",
    periodState: "ended",
  };
  let page2Calls = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "eng-page-1") {
      page2Calls += 1;
      if (page2Calls === 1) {
        return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
      }
      return route.fulfill({
        json: { access: operatorAccess, engagements: [secondEngagement], nextAfter: null },
      });
    }
    return route.fulfill({
      json: { access: operatorAccess, engagements: [firstEngagement], nextAfter: "eng-page-1" },
    });
  });

  await page.goto("/audit-engagements");
  const main = page.getByRole("main");
  const table = main.getByRole("table", { name: "Engagements" });
  await expect(table.getByRole("link", { name: firstEngagement.title, exact: true })).toBeVisible();

  const pager = main.getByRole("navigation", { name: "Audit engagement pages" });
  await pager.getByRole("button", { name: "Next" }).click();

  const refreshBanner = main.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshBanner).toBeVisible();
  await expect(refreshBanner.locator("time")).toHaveCount(1);
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(table.getByRole("link", { name: firstEngagement.title, exact: true })).toBeVisible();
  const retry = refreshBanner.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();

  await retry.click();
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: firstEngagement.title, exact: true })).toHaveCount(0);
  await expect(refreshBanner).toHaveCount(0);
  expect(page2Calls).toBe(2);
});
