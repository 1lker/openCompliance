import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewedEvidenceReceipt, ReviewResponse } from "../src/auditor-review/types";
import type { PersonRecord } from "../src/ui/Person";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks, unrouteChecks } from "./support/checkRoutes";
import { dismissToasts } from "./support/toast";

const sessionPath = "**/api/session";
const authPath = "**/api/authentication";
const reviewPath = "**/api/checks/check-42/review";
const dispositionPath = "**/api/checks/check-42/review/disposition";
const followUpsPath = "**/api/checks/check-42/review/follow-ups";

const recordedAtV1 = "2026-10-15T14:20:17.123456Z";
const checkedAtV1 = "2026-10-15T14:20:32.654321Z";
const recordedAtV2 = "2026-10-16T11:00:00.654321Z";
const checkedAtV2 = "2026-10-16T11:00:15.987654Z";
const digestV1 = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const digestV2 = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const captureDigestV1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const validIdPattern = /^[a-z0-9_-]{1,64}$/;

function reviewHeader(page: Page, reviewRegion: Locator) {
  return reviewRegion.locator(":scope > *").filter({
    has: page.getByRole("heading", { name: "Independent review", exact: true }),
  });
}

function rationaleBlock(reviewRegion: Locator) {
  return reviewRegion.getByText(/^Recorded rationale \(Revision \d+\)$/).locator("xpath=..");
}

function followUpThreads(reviewRegion: Locator) {
  return reviewRegion
    .getByRole("region", { name: "Follow-up requests", exact: true })
    .getByRole("list").first()
    .locator(":scope > li");
}

const evidenceV1: Check = {
  id: "check-42",
  title: "Production change approval",
  description: "Compare review and merge timestamps for a production change.",
  repository: "example/dispatch",
  checkedAt: checkedAtV1,
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [
    {
      id: "observation-1",
      label: "Independent review recorded",
      detail: "An independent reviewer approved the change before it was merged.",
      recordedAt: recordedAtV1,
      source: "GitHub review #42",
      identifiers: [{ label: "GitHub account", value: "4821907" }, { label: "Review", value: "9140233" }],
    },
  ],
};

const evidenceV2: Check = {
  ...evidenceV1,
  checkedAt: checkedAtV2,
  status: "insufficient_evidence",
  observations: [
    {
      id: "observation-2",
      label: "Amended merge head captured",
      detail: "Revised evidence for the final commit after force-push.",
      recordedAt: recordedAtV2,
      source: "GitHub pull request #42 (re-collected)",
    },
  ],
};

const reviewerAccess: WorkspaceAccess = {
  workspaceId: "approval-example",
  memberId: "auditor-external",
  role: "reviewer",
};

const operatorAccess: WorkspaceAccess = {
  workspaceId: "approval-example",
  memberId: "operator-primary",
  role: "operator",
};

/** The people as a reviewer reads them: by name, without their membership status. */
const reviewerPerson: PersonRecord = { id: reviewerAccess.memberId, displayName: "Marta Ruiz" };
const operatorPerson: PersonRecord = { id: operatorAccess.memberId, displayName: "Priya Shah" };

function emptyReview(
  access: WorkspaceAccess = reviewerAccess,
  digest = digestV1,
  evidence: Check = digest === digestV2 ? evidenceV2 : evidenceV1,
): ReviewResponse {
  return {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    role: access.role,
    checkId: evidence.id,
    evidenceRevisionDigest: digest,
    disposition: "pending_review",
    currentDisposition: null,
    dispositionHistory: [],
    followUps: [],
    evidence,
  };
}

function reviewForAccess(review: ReviewResponse, access: WorkspaceAccess): ReviewResponse {
  return {
    ...review,
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    role: access.role,
  };
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const metrics = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.clientWidth);
}

async function mockSession(page: Page, access: WorkspaceAccess, checks: Check[] = [evidenceV1]) {
  await page.route(sessionPath, (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks, access },
  }));
}

async function expectRoleScope(page: Page, role: "Operator" | "Reviewer") {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    await expect(sidebar.getByText("approval-example")).toHaveCount(0);
    await expect(sidebar.getByRole("button", { name: role, exact: true })).toBeVisible();
    await expect(sidebar.getByRole("link", { name: "GitHub connection", exact: true })).toHaveCount(0);
    await expect(sidebar.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
    if (role === "Reviewer") await expect(sidebar.getByRole("link", { name: "Connectors", exact: true })).toHaveCount(0);
    else await expect(sidebar.getByRole("link", { name: "Connectors", exact: true })).toBeVisible();
    return;
  }

  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("approval-example")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: role, exact: true })).toBeVisible();
  await expect(drawer.getByRole("link", { name: "GitHub connection", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("link", { name: "Google Workspace", exact: true })).toHaveCount(0);
  if (role === "Reviewer") await expect(drawer.getByRole("link", { name: "Connectors", exact: true })).toHaveCount(0);
  else await expect(drawer.getByRole("link", { name: "Connectors", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
}

async function switchAppearance(page: Page, mode: "Light" | "Dark", accent: "Monochrome" | "Blue") {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const accountTrigger = sidebar.getByRole("button", { name: /^(Operator|Reviewer|Tester|Participant)/ });
    await accountTrigger.click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: mode, exact: true }).click();
    await accountTrigger.click();
    await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
    await page.getByRole("menuitemradio", { name: accent, exact: true }).click();
    return;
  }

  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  const accountTrigger = drawer.getByRole("button", { name: /^(Operator|Reviewer|Tester|Participant)/ });
  await accountTrigger.click();
  await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: mode, exact: true }).click();
  await accountTrigger.click();
  await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: accent, exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
}

test("binds CheckDetail to same-response review evidence and records/revises dispositions in light and dark modes", { tag: "@matrix" }, async ({ page }) => {
  // Simulate /api/check-summaries returning an out-of-date observation while /review returns the authoritative snapshot.
  const staleListCheck: Check = {
    ...evidenceV1,
    observations: [
      {
        id: "stale-obs",
        label: "Stale list observation",
        detail: "Outdated check list observation that must be replaced by review.evidence.",
        recordedAt: "2026-10-14T00:00:00.000000Z",
        source: "Stale cache",
      },
    ],
  };

  let currentReview = emptyReview(reviewerAccess, digestV1, evidenceV1);
  const capturedPayloads: Array<Record<string, unknown>> = [];

  await mockSession(page, reviewerAccess, [staleListCheck]);
  await page.route(reviewPath, (route) => route.fulfill({ json: currentReview }));
  await page.route(dispositionPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    capturedPayloads.push(body);
    const nextNumber = currentReview.dispositionHistory.length + 1;
    const revision = {
      id: String(nextNumber),
      revisionNumber: nextNumber,
      disposition: body.disposition as "accepted" | "follow_up_requested" | "exception_noted",
      rationale: body.rationale as string,
      reviewerMemberId: reviewerAccess.memberId,
      reviewer: reviewerPerson,
      evidenceRevisionDigest: currentReview.evidenceRevisionDigest,
      recordedAt: nextNumber === 1 ? "2026-10-16T08:10:00.111111Z" : "2026-10-16T09:45:12.222222Z",
    };
    currentReview = {
      ...currentReview,
      disposition: revision.disposition,
      currentDisposition: revision,
      dispositionHistory: [revision, ...currentReview.dispositionHistory],
    };
    await route.fulfill({ json: currentReview });
  });

  await page.goto("/?view=evidence&check=check-42");

  await expectRoleScope(page, "Reviewer");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(reviewRegion).toBeVisible();
  await expect(reviewRegion.getByText("Pending review", { exact: true })).toBeVisible();
  // The decision card names nothing by fingerprint: the check and its revision are in the check's Details.
  await expect(reviewRegion.getByText(/sha256:/)).toHaveCount(0);
  const checkDetails = page.getByRole("region", { name: "Details", exact: true });
  await expect(checkDetails.getByText(truncateMiddle(digestV1), { exact: true })).toBeVisible();
  await expect(checkDetails.getByRole("button", { name: "Copy revision fingerprint", exact: true })).toBeVisible();
  await expect(checkDetails.getByRole("button", { name: "Copy check", exact: true })).toBeVisible();
  await expect(page.getByText(digestV1, { exact: true })).toHaveCount(0);

  // Same-response evidence binding: CheckDetail displays review.evidence, never stale /api/check-summaries evidence.
  const article = page.getByRole("article", { name: evidenceV1.title, exact: true });
  await expect(article.getByText("Passed", { exact: true })).toBeVisible();
  await expect(article.getByText(evidenceV1.observations[0]!.detail, { exact: true })).toBeVisible();
  await expect(article.getByText("Outdated check list observation", { exact: false })).toHaveCount(0);

  const recordButton = reviewRegion.getByRole("button", { name: "Record disposition", exact: true });
  const touchTargets = await page.evaluate(() => window.matchMedia("(width < 40rem), (pointer: coarse)").matches);
  if (touchTargets) {
    const box = await recordButton.boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
  }

  // Opening and cancelling restores focus cleanly to the trigger button.
  await recordButton.click();
  await reviewRegion.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(recordButton).toBeFocused();

  // Record initial disposition: Follow-up requested.
  await recordButton.click();
  await reviewRegion.getByRole("radio", { name: "Follow-up requested" }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill(
    "Need confirmation of the emergency change ticket prior to acceptance.",
  );
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();

  await expect(
    reviewHeader(page, reviewRegion).getByText("Follow-up requested", { exact: true }),
  ).toBeVisible();
  const metadata = reviewRegion.locator("dl").filter({ hasText: "Disposition recorded" }).first();
  const recorded = metadata.locator('time[datetime="2026-10-16T08:10:00.111111Z"]');
  await expect(recorded).toContainText("08:10 UTC");
  await expect(recorded).not.toContainText("08:10:00");
  // The reviewer's own disposition reads by name and marks them as the signed-in member.
  await expect(metadata).toContainText("Marta Ruiz");
  await expect(metadata).toContainText("You");
  await expect(reviewRegion).not.toContainText("Unknown member");
  expect(capturedPayloads[0]).toEqual({
    workspaceId: "approval-example",
    memberId: "auditor-external",
    requestId: expect.stringMatching(validIdPattern),
    evidenceRevisionDigest: digestV1,
    disposition: "follow_up_requested",
    rationale: "Need confirmation of the emergency change ticket prior to acceptance.",
  });

  // Revise disposition to Accepted and verify both revisions remain in audit history.
  await reviewRegion.getByRole("button", { name: "Revise disposition", exact: true }).click();
  await reviewRegion.getByRole("radio", { name: "Accepted" }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill(
    "Verified independent reviewer approval timestamp preceded merge on the final head commit.",
  );
  await reviewRegion.getByRole("button", { name: "Save revised disposition", exact: true }).click();

  await expect(
    reviewHeader(page, reviewRegion).getByText("Accepted", { exact: true }),
  ).toBeVisible();
  const revised = metadata.locator('time[datetime="2026-10-16T09:45:12.222222Z"]');
  await expect(revised).toContainText("09:45 UTC");
  await expect(revised).not.toContainText("09:45:12");
  expect(capturedPayloads[1]?.requestId).not.toBe(capturedPayloads[0]?.requestId);

  const historyToggle = reviewRegion.getByRole("button", { name: /Disposition history \(2 revisions\)/ });
  await expect(historyToggle).toHaveAttribute("aria-expanded", "false");
  await historyToggle.click();
  await expect(historyToggle).toHaveAttribute("aria-expanded", "true");
  await expect(reviewRegion.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText("Revision 1", { exact: true })).toBeVisible();

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  // A disposition is a finished outcome with no tone: never a badge, and its mark ignores the accent.
  const accepted = reviewRegion.locator('[data-status-form="done"]', { hasText: "Accepted" }).first();
  await expect(accepted).toBeVisible();
  await expect(reviewRegion.locator(".astryx-badge", { hasText: "Accepted" })).toHaveCount(0);
  const mark = accepted.locator('[role="img"]');
  await dismissToasts(page);
  await switchAppearance(page, "Dark", "Monochrome");
  await expect(page.getByRole("main")).toHaveCSS("color-scheme", "dark");
  const monochromeMark = await mark.evaluate((node) => getComputedStyle(node).backgroundColor);
  await switchAppearance(page, "Dark", "Blue");
  await expect(mark).toHaveCSS("background-color", monochromeMark);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("enforces follow-up role boundaries, renders superseded threads read-only, and inspects historical snapshots", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  let activeAccess: WorkspaceAccess = reviewerAccess;
  let reviewState = emptyReview(reviewerAccess, digestV1, evidenceV1);
  const createdFollowUpAttempts: Array<Record<string, unknown>> = [];
  const operatorResponseAttempts: Array<Record<string, unknown>> = [];
  const resolveAttempts: Array<Record<string, unknown>> = [];

  const receiptV1: ReviewedEvidenceReceipt = {
    evidenceRevisionDigest: digestV1,
    captureDigest: captureDigestV1,
    evidence: evidenceV1,
  };

  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(reviewPath, (route) => route.fulfill({ json: reviewForAccess(reviewState, activeAccess) }));
  await page.route(`**/api/checks/check-42/review/revisions/${encodeURIComponent(digestV1)}`, (route) =>
    route.fulfill({ json: receiptV1 }),
  );
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    if (route.request().url().includes(digestV1.slice(7))) {
      return route.fulfill({ json: receiptV1 });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(followUpsPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createdFollowUpAttempts.push(body);
    if (createdFollowUpAttempts.length === 1) {
      await route.fulfill({ status: 500, json: { error: "review_unavailable" } });
      return;
    }
    const nextId = String(reviewState.followUps.length + 1);
    reviewState = {
      ...reviewState,
      followUps: [
        {
          id: nextId,
          status: "open",
          observationId: (body.observationId as string | null) ?? null,
          prompt: body.prompt as string,
          requestedByMemberId: reviewerAccess.memberId,
          requestedBy: reviewerPerson,
          requestedAt: "2026-10-16T10:00:00.000000Z",
          evidenceRevisionDigest: reviewState.evidenceRevisionDigest,
          responses: [],
          resolvedByMemberId: null,
          resolvedBy: null,
          resolvedAt: null,
          resolutionNote: null,
        },
        ...reviewState.followUps,
      ],
    };
    await route.fulfill({ status: 201, json: reviewForAccess(reviewState, activeAccess) });
  });
  await page.route(`${followUpsPath}/1/responses`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    operatorResponseAttempts.push(body);
    if (body.sourceReference === "javascript:alert(1)") {
      await route.fulfill({ status: 400, json: { error: "invalid_source_reference" } });
      return;
    }
    reviewState = {
      ...reviewState,
      followUps: reviewState.followUps.map((item) =>
        item.id === "1"
          ? {
              ...item,
              status: "responded",
              responses: [
                ...item.responses,
                {
                  id: String(item.responses.length + 1),
                  authorMemberId: operatorAccess.memberId,
                  author: operatorPerson,
                  note: body.note as string,
                  sourceReference: (body.sourceReference as string | null) ?? null,
                  recordedAt: "2026-10-16T10:15:30.500000Z",
                },
              ],
            }
          : item,
      ),
    };
    await route.fulfill({ json: reviewForAccess(reviewState, activeAccess) });
  });
  await page.route(`${followUpsPath}/1/resolve`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    resolveAttempts.push(body);
    if (resolveAttempts.length === 1) {
      await route.fulfill({ status: 500, json: { error: "review_unavailable" } });
      return;
    }
    reviewState = {
      ...reviewState,
      followUps: reviewState.followUps.map((item) =>
        item.id === "1"
          ? {
              ...item,
              status: "resolved",
              resolvedByMemberId: reviewerAccess.memberId,
              resolvedBy: reviewerPerson,
              resolvedAt: "2026-10-16T10:30:00.250000Z",
              resolutionNote: (body.resolutionNote as string | null) ?? null,
            }
          : item,
      ),
    };
    await route.fulfill({ json: reviewForAccess(reviewState, activeAccess) });
  });

  // 1. Reviewer opens follow-up #1 pinned to observation-1 (retrying once after 500 with stable requestId).
  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await reviewRegion.getByRole("button", { name: "Request follow-up", exact: true }).click();
  await reviewRegion.getByRole("combobox", { name: "Scoped target" }).click();
  await page.getByRole("option", { name: /Independent review recorded/ }).click();
  await reviewRegion.getByLabel("Requested clarification or artifact").fill(
    "Provide the change approval ticket for PR #42.",
  );
  await reviewRegion.getByRole("button", { name: "Send follow-up request", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toContainText("Review update could not be saved");
  await reviewRegion.getByRole("button", { name: "Send follow-up request", exact: true }).click();

  expect(createdFollowUpAttempts).toHaveLength(2);
  expect(createdFollowUpAttempts[0]?.requestId).toEqual(expect.stringMatching(validIdPattern));
  expect(createdFollowUpAttempts[1]?.requestId).toBe(createdFollowUpAttempts[0]?.requestId);
  expect(createdFollowUpAttempts[1]).toEqual({
    workspaceId: "approval-example",
    memberId: "auditor-external",
    requestId: createdFollowUpAttempts[0]?.requestId,
    evidenceRevisionDigest: digestV1,
    observationId: "observation-1",
    prompt: "Provide the change approval ticket for PR #42.",
  });
  await expect(reviewRegion.getByText("Open", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByRole("button", { name: "Respond to follow-up" })).toHaveCount(0);
  await expect(followUpThreads(reviewRegion)).toContainText("Marta Ruiz");

  // 2. Switch to Operator: read-only disposition, posts response (reusing stable requestId across retry), rejects unsafe scheme.
  activeAccess = operatorAccess;
  await page.unroute(sessionPath);
  await unrouteChecks(page);
  await mockSession(page, operatorAccess, [evidenceV1]);
  await page.goto("/?view=evidence&check=check-42");

  await expectRoleScope(page, "Operator");
  await expect(reviewRegion.getByText(/Read-only for operators/)).toBeVisible();
  await expect(reviewRegion.getByRole("button", { name: "Record disposition" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Mark resolved" })).toHaveCount(0);

  await reviewRegion.getByRole("button", { name: "Respond to follow-up", exact: true }).click();
  await reviewRegion.getByLabel("Operator response").fill(
    "Change ticket CHG-8841 documents VP Engineering approval prior to merge.",
  );
  await reviewRegion.getByLabel("Source reference").fill("javascript:alert(1)");
  await reviewRegion.getByRole("button", { name: "Post response", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toContainText("HTTPS URL");

  await reviewRegion.getByLabel("Source reference").fill("https://tickets.example.internal/CHG-8841");
  await reviewRegion.getByRole("button", { name: "Post response", exact: true }).click();
  expect(operatorResponseAttempts).toHaveLength(2);
  expect(operatorResponseAttempts[0]?.memberId).toBe("operator-primary");
  expect(operatorResponseAttempts[1]?.requestId).toBe(operatorResponseAttempts[0]?.requestId);
  await expect(reviewRegion.getByText("Responded", { exact: true })).toBeVisible();
  await expect(followUpThreads(reviewRegion).getByRole("listitem")).toContainText("Priya Shah");
  const sourceLink = reviewRegion.getByRole("link", { name: "https://tickets.example.internal/CHG-8841" });
  await expect(sourceLink).toHaveAttribute("rel", "noopener noreferrer");

  // 3. Reviewer resolves follow-up #1 (retrying once after 500 with stable requestId), then evidence advances to digestV2.
  activeAccess = reviewerAccess;
  await page.unroute(sessionPath);
  await unrouteChecks(page);
  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.goto("/?view=evidence&check=check-42");

  await reviewRegion.getByRole("button", { name: "Mark resolved", exact: true }).click();
  await reviewRegion.getByLabel("Resolution note").fill("Verified CHG-8841 approval timestamp.");
  await reviewRegion.getByRole("button", { name: "Confirm resolution", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toContainText("Review update could not be saved");
  await reviewRegion.getByRole("button", { name: "Confirm resolution", exact: true }).click();
  expect(resolveAttempts).toHaveLength(2);
  expect(resolveAttempts[0]?.memberId).toBe("auditor-external");
  expect(resolveAttempts[1]?.requestId).toBe(resolveAttempts[0]?.requestId);
  await expect(reviewRegion.getByText("Resolved", { exact: true })).toBeVisible();
  await expect(
    followUpThreads(reviewRegion).getByText(/^Resolved .+ by$/).locator("xpath=.."),
  ).toContainText("Marta Ruiz");
  await expect(reviewRegion).not.toContainText("Unknown member");

  // Simulate check advancing to digestV2 with:
  // - a prior disposition on digestV1,
  // - a superseded observation-bound thread (observation-1 absent from evidenceV2.observations),
  // - a check-wide thread (observationId: null) on digestV2,
  // - and the earlier resolved thread.
  const priorDisposition = {
    id: "1",
    revisionNumber: 1,
    disposition: "accepted" as const,
    rationale: "Accepted initial commit review.",
    reviewerMemberId: reviewerAccess.memberId,
    reviewer: reviewerPerson,
    evidenceRevisionDigest: digestV1,
    recordedAt: "2026-10-16T10:35:00.000000Z",
  };
  reviewState = {
    ...reviewState,
    evidenceRevisionDigest: digestV2,
    disposition: "pending_review",
    currentDisposition: priorDisposition,
    dispositionHistory: [priorDisposition],
    evidence: evidenceV2,
    followUps: [
      {
        id: "3",
        status: "open",
        observationId: null,
        prompt: "Confirm overall merge window policy for the re-collected revision.",
        requestedByMemberId: reviewerAccess.memberId,
        requestedBy: reviewerPerson,
        requestedAt: "2026-10-16T11:02:00.000000Z",
        evidenceRevisionDigest: digestV2,
        responses: [],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
      {
        id: "2",
        status: "superseded",
        observationId: "observation-1",
        prompt: "Clarify branch rule on the superseded commit.",
        requestedByMemberId: reviewerAccess.memberId,
        requestedBy: reviewerPerson,
        requestedAt: "2026-10-16T10:40:00.000000Z",
        evidenceRevisionDigest: digestV1,
        responses: [],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
      ...reviewState.followUps,
    ],
  };

  await page.goto("/?view=evidence&check=check-42");
  // Current CheckDetail reflects evidenceV2, disposition resets to Pending review, and active follow-up count is 1 (only id "3").
  await expect(page.getByText(evidenceV2.observations[0]!.detail, { exact: true })).toBeVisible();
  await expect(reviewHeader(page, reviewRegion).getByText("Pending review", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText("1 active · 3 total", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText("Superseded", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText(/Superseded by a newer evidence revision/)).toBeVisible();

  const threads = followUpThreads(reviewRegion);
  const checkWideCard = threads
    .filter({ hasText: "Confirm overall merge window policy for the re-collected revision." });
  const supersededObsCard = threads
    .filter({ hasText: "Clarify branch rule on the superseded commit." });

  // ONLY observationId === null reads "Check-wide"; superseded observation-bound thread shows saved observationId with <Code> before snapshot loads.
  await expect(reviewRegion.getByText("Check-wide", { exact: true })).toHaveCount(1);
  await expect(checkWideCard.getByText("Check-wide", { exact: true })).toBeVisible();
  await expect(supersededObsCard.getByText("Check-wide", { exact: true })).toHaveCount(0);
  await expect(supersededObsCard.locator("code").filter({ hasText: "observation-1" })).toBeVisible();
  await expect(supersededObsCard).toContainText("Observation observation-1");

  // Superseded follow-up is strictly non-actionable (no Mark resolved / Respond button on that card).
  await expect(supersededObsCard.getByRole("button", { name: "Mark resolved" })).toHaveCount(0);
  await expect(supersededObsCard.getByRole("button", { name: "Respond to follow-up" })).toHaveCount(0);

  // Inspect historical snapshot via GET /api/checks/check-42/review/revisions/{digestV1}:
  // superseded thread upgrades to display the historical observation label alongside <Code>observation-1</Code>, and focus restores on close.
  const inspectPriorBtn = reviewRegion.getByRole("button", { name: "Inspect prior snapshot", exact: true });
  await inspectPriorBtn.click();
  const snapshotPanel = reviewRegion.getByRole("region", { name: "Historical evidence snapshot", exact: true });
  await expect(snapshotPanel).toBeVisible();
  await expect(snapshotPanel.getByText(truncateMiddle(captureDigestV1), { exact: true })).toBeVisible();
  await expect(snapshotPanel.getByText(evidenceV1.observations[0]!.detail, { exact: true })).toBeVisible();
  // The snapshot keeps the GitHub account and the review number the check shows under Details.
  await expect(snapshotPanel.getByText("Details", { exact: true })).toBeVisible();
  await expect(snapshotPanel.locator(".oc-identifier", { hasText: "4821907" })).toBeVisible();
  await expect(snapshotPanel.locator(".oc-identifier", { hasText: "9140233" })).toBeVisible();
  await expect(snapshotPanel.getByRole("button", { name: "Copy GitHub account", exact: true })).toBeVisible();
  await expect(snapshotPanel.getByRole("button", { name: "Copy review", exact: true })).toBeVisible();
  await expect(supersededObsCard).toContainText("Observation: Independent review recorded (observation-1)");
  await expect(reviewRegion.getByText("Check-wide", { exact: true })).toHaveCount(1);

  // Verify Dark mode + Blue accent accessibility; a superseded follow-up is a plain word that takes no accent.
  await switchAppearance(page, "Dark", "Blue");
  const supersededMark = supersededObsCard.locator('[data-status-form="plain"]').filter({ hasText: "Superseded" });
  await expect(supersededMark).toHaveCount(1);
  await expect(supersededObsCard.locator(".astryx-badge")).toHaveCount(0);
  const supColor = await supersededMark.evaluate((node) => getComputedStyle(node.lastElementChild ?? node).color);
  const [supR = 0, supG = 0, supB = 0] = (supColor.match(/\d+/g) ?? []).map(Number);
  expect(Math.abs(supR - supG)).toBeLessThanOrEqual(4);
  expect(Math.abs(supR - supB)).toBeLessThanOrEqual(4);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);

  await snapshotPanel.getByRole("button", { name: "Close snapshot", exact: true }).click();
  await expect(snapshotPanel).toHaveCount(0);
  await expect(inspectPriorBtn).toBeFocused();
});

test("refreshes live review context when a committed retry returns replay_acknowledged after revision change", async ({ page }) => {
  let reviewGetCalls = 0;
  let evidenceAdvanced = false;
  const dispositionAttempts: Array<Record<string, unknown>> = [];

  const committedV1Disposition = {
    id: "1",
    revisionNumber: 1,
    disposition: "accepted" as const,
    rationale: "Approved initial revision before network drop.",
    reviewerMemberId: reviewerAccess.memberId,
    reviewer: reviewerPerson,
    evidenceRevisionDigest: digestV1,
    recordedAt: "2026-10-16T11:00:00.000000Z",
  };

  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(reviewPath, (route) => {
    reviewGetCalls += 1;
    if (!evidenceAdvanced) {
      return route.fulfill({ json: emptyReview(reviewerAccess, digestV1, evidenceV1) });
    }
    return route.fulfill({
      json: {
        ...emptyReview(reviewerAccess, digestV2, evidenceV2),
        disposition: "pending_review",
        currentDisposition: committedV1Disposition,
        dispositionHistory: [committedV1Disposition],
      },
    });
  });

  await page.route(dispositionPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    dispositionAttempts.push(body);
    if (dispositionAttempts.length === 1) {
      // Simulate request committing server-side right before a 500 transport failure, followed by a new evidence revision.
      evidenceAdvanced = true;
      await route.fulfill({ status: 500, json: { error: "review_unavailable" } });
      return;
    }
    if (dispositionAttempts.length === 2) {
      // Exact retry with the same requestId returns 200 ReplayAcknowledgement for digestV1.
      await route.fulfill({
        status: 200,
        json: {
          kind: "replay_acknowledged",
          workspaceId: reviewerAccess.workspaceId,
          memberId: reviewerAccess.memberId,
          checkId: "check-42",
          evidenceRevisionDigest: digestV1,
          requestId: body.requestId,
        },
      });
      return;
    }
    // Third distinct submission is against the refreshed digestV2!
    const secondDisposition = {
      id: "2",
      revisionNumber: 2,
      disposition: body.disposition as "accepted" | "follow_up_requested" | "exception_noted",
      rationale: body.rationale as string,
      reviewerMemberId: reviewerAccess.memberId,
      reviewer: reviewerPerson,
      evidenceRevisionDigest: digestV2,
      recordedAt: "2026-10-16T11:15:00.000000Z",
    };
    await route.fulfill({
      status: 200,
      json: {
        ...emptyReview(reviewerAccess, digestV2, evidenceV2),
        disposition: secondDisposition.disposition,
        currentDisposition: secondDisposition,
        dispositionHistory: [secondDisposition, committedV1Disposition],
      },
    });
  });

  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(reviewHeader(page, reviewRegion).getByText("Pending review", { exact: true })).toBeVisible();

  // Attempt 1 fails with 500.
  await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Approved initial revision before network drop.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toContainText("Review update could not be saved");

  // Attempt 2 retries with the exact same requestId, receives replay_acknowledged, and immediately refreshes GET /review!
  const getsBeforeRetry = reviewGetCalls;
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  await expect(reviewRegion.getByText("Current evidence revision reloaded", { exact: true })).toBeVisible();
  expect(reviewGetCalls).toBe(getsBeforeRetry + 1);
  expect(dispositionAttempts[0]?.requestId).toEqual(expect.stringMatching(validIdPattern));
  expect(dispositionAttempts[1]?.requestId).toBe(dispositionAttempts[0]?.requestId);

  // CheckDetail and Independent review now show digestV2 + evidenceV2 before the reviewer makes another decision!
  await expect(page.getByText(evidenceV2.observations[0]!.detail, { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Details", exact: true }).getByText(truncateMiddle(digestV2), { exact: true })).toBeVisible();
  await expect(reviewHeader(page, reviewRegion).getByText("Pending review", { exact: true })).toBeVisible();

  // Subsequent distinct decision uses a rotated fresh requestId and binds to digestV2.
  await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
  await reviewRegion.getByRole("radio", { name: "Exception noted" }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Exception recorded on revised commit.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();

  await expect(reviewHeader(page, reviewRegion).getByText("Exception noted", { exact: true })).toBeVisible();
  expect(dispositionAttempts).toHaveLength(3);
  expect(dispositionAttempts[2]?.evidenceRevisionDigest).toBe(digestV2);
  expect(dispositionAttempts[2]?.requestId).toEqual(expect.stringMatching(validIdPattern));
  expect(dispositionAttempts[2]?.requestId).not.toBe(dispositionAttempts[0]?.requestId);
  // Fresh change applies the updated review card directly without another GET /review round-trip.
  expect(reviewGetCalls).toBe(getsBeforeRetry + 1);
});

test("handles 404, 500 retry, 409 conflicts, corrupted snapshot error, card validation, and 403/401 session drift", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));

  // 1. 404 unavailable degrades cleanly without hiding check observations.
  await page.route(reviewPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByRole("button", { name: /^Dismiss/ })).toHaveCount(0);
  await expect(page.getByText("GitHub review #42", { exact: true })).toBeVisible();
  await expectAccessible(page);

  // 2. 500 error followed by Retry recovery, plus 409 revision_changed reload.
  let unavailable = true;
  let revised = false;
  await page.unroute(reviewPath);
  await page.route(reviewPath, (route) => {
    if (unavailable) {
      return route.fulfill({ status: 500, json: { error: "review_unavailable" } });
    }
    const base = emptyReview(reviewerAccess, revised ? digestV2 : digestV1, revised ? evidenceV2 : evidenceV1);
    return route.fulfill({
      json: revised
        ? {
            ...base,
            dispositionHistory: [
              {
                id: "1",
                revisionNumber: 1,
                disposition: "accepted",
                rationale: "Prior revision.",
                reviewerMemberId: reviewerAccess.memberId,
                reviewer: reviewerPerson,
                evidenceRevisionDigest: digestV1,
                recordedAt: "2026-10-16T08:00:00.000000Z",
              },
            ],
          }
        : base,
    });
  });
  await page.goto("/?view=evidence&check=check-42");
  await expect(reviewRegion.getByText("Could not load independent review", { exact: true })).toBeVisible();
  unavailable = false;
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Details", exact: true }).getByText(truncateMiddle(digestV1), { exact: true })).toBeVisible();

  await page.route(dispositionPath, (route) => route.fulfill({
    status: 409,
    json: { error: "revision_changed", currentRevisionDigest: digestV2 },
  }));
  await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Approving stale revision.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).not.toContainText(digestV2);
  revised = true;
  await reviewRegion.getByRole("button", { name: "Reload latest revision", exact: true }).click();
  await expect(page.getByRole("region", { name: "Details", exact: true }).getByText(truncateMiddle(digestV2), { exact: true })).toBeVisible();
  await expect(page.getByText(evidenceV2.observations[0]!.detail, { exact: true })).toBeVisible();

  // 409 conflict without optional currentRevisionDigest (e.g. idempotency_conflict) surfaces Reload review cleanly.
  // Note: Reload latest revision preserves the open draft form so the reviewer does not lose typed rationale.
  await page.unroute(dispositionPath);
  await page.route(dispositionPath, (route) => route.fulfill({
    status: 409,
    json: { error: "idempotency_conflict" },
  }));
  await reviewRegion.getByLabel("Disposition rationale").fill("Conflicting request identifier.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toContainText("request identifier");
  await expect(reviewRegion.getByRole("button", { name: "Reload review", exact: true })).toBeVisible();

  // 3. Corrupted or mismatched-scope archived snapshot (wrong check ID in evidence or 500) surfaces retryable error.
  let snapshotCalls = 0;
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    snapshotCalls += 1;
    if (snapshotCalls === 1) {
      return route.fulfill({
        json: {
          evidenceRevisionDigest: digestV1,
          evidence: { ...evidenceV1, id: "other-check" },
          captureDigest: null,
        },
      });
    }
    return route.fulfill({ status: 500, json: { error: "review_unavailable" } });
  });
  await reviewRegion.getByRole("button", { name: /Disposition history/ }).click();
  await reviewRegion.getByRole("button", { name: "Inspect snapshot", exact: true }).click();
  await expect(reviewRegion.getByText("Could not load historical evidence snapshot", { exact: true })).toBeVisible();
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(reviewRegion.getByText("Could not load historical evidence snapshot", { exact: true })).toBeVisible();

  // 4. Mismatched checkId or missing memberId/role in card payload is rejected and never rendered.
  let missingActor = false;
  await page.unroute(reviewPath);
  await page.route(reviewPath, (route) => {
    if (!missingActor) {
      return route.fulfill({
        json: {
          ...emptyReview(reviewerAccess, digestV1, evidenceV1),
          checkId: "other-check",
          disposition: "accepted",
        },
      });
    }
    return route.fulfill({
      json: {
        workspaceId: "approval-example",
        checkId: "check-42",
        evidenceRevisionDigest: digestV1,
        disposition: "accepted",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        evidence: evidenceV1,
      },
    });
  });
  await page.goto("/?view=evidence&check=check-42");
  await expect(reviewRegion.getByText("Could not load independent review", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText("Accepted", { exact: true })).toHaveCount(0);
  missingActor = true;
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(reviewRegion.getByText("Could not load independent review", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText("Accepted", { exact: true })).toHaveCount(0);

  // 5. Session drift (403 session_changed on POST or mismatched card identity) revalidates /api/session and transitions cleanly.
  let switchedToOperator = false;
  await page.unroute(sessionPath);
  await unrouteChecks(page);
  await page.unroute(reviewPath);
  await page.unroute(dispositionPath);
  await page.route(sessionPath, (route) => route.fulfill({
    json: switchedToOperator ? operatorAccess : reviewerAccess,
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [evidenceV1], access: switchedToOperator ? operatorAccess : reviewerAccess },
  }));
  await page.route(reviewPath, (route) => route.fulfill({
    json: emptyReview(switchedToOperator ? operatorAccess : reviewerAccess, digestV1, evidenceV1),
  }));
  await page.route(dispositionPath, async (route) => {
    switchedToOperator = true;
    await route.fulfill({ status: 403, json: { error: "session_changed" } });
  });

  await page.goto("/?view=evidence&check=check-42");
  await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Submitting after cookie swap.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  await expect(reviewRegion.getByText(/Read-only for operators/)).toBeVisible();
  await expectRoleScope(page, "Operator");

  // 6. 401 revoked session transitions cleanly to sign-in.
  await page.unroute(sessionPath);
  await page.route(sessionPath, (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(reviewPath);
  await page.route(reviewPath, (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.goto("/?view=evidence&check=check-42");
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
});

test("a review that comes back after it was unavailable returns with the disposition form closed", async ({ page }) => {
  let unmounted = false;
  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(reviewPath, (route) => unmounted
    ? route.fulfill({ status: 404, json: { error: "route_unmounted" } })
    : route.fulfill({ json: emptyReview(reviewerAccess, digestV1, evidenceV1) }));
  await page.route(dispositionPath, (route) => route.fulfill({ status: 409, json: { error: "idempotency_conflict" } }));

  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Checking the conflicting request.");
  await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
  unmounted = true;
  await reviewRegion.getByRole("button", { name: "Reload review", exact: true }).click();
  await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();

  unmounted = false;
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(reviewRegion.getByRole("button", { name: "Record disposition", exact: true })).toBeVisible();
  await expect(reviewRegion.getByLabel("Disposition rationale")).toHaveCount(0);
});

test("retires replay_acknowledged submission immediately when follow-up GET fails and retries only GET /review", async ({ page }) => {
  let reviewGetCount = 0;
  let recovered = false;
  let startRefresh!: () => void;
  let releaseRefresh!: () => void;
  const refreshStarted = new Promise<void>((resolve) => { startRefresh = resolve; });
  const heldRefresh = new Promise<void>((resolve) => { releaseRefresh = resolve; });
  const postRequests: Array<Record<string, unknown>> = [];

  const committedDisposition = {
    id: "1",
    revisionNumber: 1,
    disposition: "accepted" as const,
    rationale: "Committed before follow-up GET 503 outage.",
    reviewerMemberId: reviewerAccess.memberId,
    reviewer: reviewerPerson,
    evidenceRevisionDigest: digestV1,
    recordedAt: "2026-10-16T12:00:00.000000Z",
  };

  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(reviewPath, async (route) => {
    reviewGetCount += 1;
    if (!postRequests.length) {
      return route.fulfill({ json: emptyReview(reviewerAccess, digestV1, evidenceV1) });
    }
    if (!recovered) {
      // Immediate follow-up GET after replay_acknowledged fails transiently!
      startRefresh();
      await heldRefresh;
      return route.fulfill({ status: 503, json: { error: "review_unavailable" } });
    }
    return route.fulfill({
      json: {
        ...emptyReview(reviewerAccess, digestV1, evidenceV1),
        disposition: "accepted",
        currentDisposition: committedDisposition,
        dispositionHistory: [committedDisposition],
      },
    });
  });

  await page.route(dispositionPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    postRequests.push(body);
    if (postRequests.length === 1) {
      await route.fulfill({
        status: 200,
        json: {
          kind: "replay_acknowledged",
          workspaceId: reviewerAccess.workspaceId,
          memberId: reviewerAccess.memberId,
          checkId: "check-42",
          evidenceRevisionDigest: digestV1,
          requestId: body.requestId,
        },
      });
      return;
    }
    const secondRevision = {
      id: "2",
      revisionNumber: 2,
      disposition: body.disposition as "accepted" | "follow_up_requested" | "exception_noted",
      rationale: body.rationale as string,
      reviewerMemberId: reviewerAccess.memberId,
      reviewer: reviewerPerson,
      evidenceRevisionDigest: digestV1,
      recordedAt: "2026-10-16T12:10:00.000000Z",
    };
    await route.fulfill({
      status: 200,
      json: {
        ...emptyReview(reviewerAccess, digestV1, evidenceV1),
        disposition: secondRevision.disposition,
        currentDisposition: secondRevision,
        dispositionHistory: [secondRevision, committedDisposition],
      },
    });
  });

  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(reviewHeader(page, reviewRegion).getByText("Pending review", { exact: true })).toBeVisible();
  const initialGets = reviewGetCount;

  try {
    await reviewRegion.getByRole("button", { name: "Record disposition", exact: true }).click();
    await reviewRegion.getByLabel("Disposition rationale").fill("Committed before follow-up GET 503 outage.");
    await reviewRegion.getByRole("button", { name: "Save disposition", exact: true }).click();
    await refreshStarted;
    await expect(reviewRegion.getByRole("button", { name: "Record disposition", exact: true })).toBeDisabled();
    await expect(reviewRegion.getByRole("button", { name: "Request follow-up", exact: true })).toBeDisabled();
  } finally {
    releaseRefresh();
  }

  // Follow-up GET failed with 503: submission is retired and ALL decision/mutation controls stay disabled/withheld.
  await expect(reviewRegion.getByText("Could not load independent review", { exact: true })).toBeVisible();
  await expect(reviewRegion.getByText(/already acknowledged and retired/)).toBeVisible();
  expect(postRequests).toHaveLength(1);
  expect(reviewGetCount).toBe(initialGets + 1);

  await expect(reviewRegion.getByLabel("Disposition rationale")).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Save disposition" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Record disposition" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Revise disposition" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Request follow-up" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Mark resolved" })).toHaveCount(0);
  await expect(reviewRegion.getByRole("button", { name: "Respond to follow-up" })).toHaveCount(0);

  // Clicking Retry ONLY refreshes GET /api/checks/check-42/review — ZERO duplicate POST requests!
  recovered = true;
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(reviewHeader(page, reviewRegion).getByText("Accepted", { exact: true })).toBeVisible();
  await expect(
    rationaleBlock(reviewRegion).getByText("Committed before follow-up GET 503 outage.", { exact: true }),
  ).toBeVisible();
  expect(postRequests).toHaveLength(1);
  expect(reviewGetCount).toBe(initialGets + 2);

  // Retired draft form stays closed, and decision controls re-enable cleanly with a fresh rotated requestId on next action.
  await expect(reviewRegion.getByLabel("Disposition rationale")).toHaveCount(0);
  const reviseButton = reviewRegion.getByRole("button", { name: "Revise disposition", exact: true });
  await expect(reviseButton).toBeEnabled();
  await expect(reviewRegion.getByRole("button", { name: "Request follow-up", exact: true })).toBeEnabled();

  await reviseButton.click();
  await reviewRegion.getByRole("radio", { name: "Exception noted" }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Subsequent distinct revision after recovery.");
  await reviewRegion.getByRole("button", { name: "Save revised disposition", exact: true }).click();
  await expect(reviewHeader(page, reviewRegion).getByText("Exception noted", { exact: true })).toBeVisible();
  expect(postRequests).toHaveLength(2);
  expect(postRequests[1]?.requestId).not.toBe(postRequests[0]?.requestId);

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("gates protected evidence behind WorkspacePending on review GET/POST 404 and prevents same-scope 404 loops", { tag: "@narrow" }, async ({ page }) => {
  await page.clock.install();
  const bundledCheck42: Check = {
    ...evidenceV1,
    bundleAvailable: true,
  };

  const otherAuthorizedCheck: Check = {
    id: "check-99",
    title: "Authorized backup verification",
    description: "Verify encrypted backup restoration logs.",
    repository: "example/backups",
    checkedAt: checkedAtV1,
    status: "passed",
    rule: "Monthly restore test must complete without errors.",
    observations: [
      {
        id: "obs-99",
        label: "Backup restore verified",
        detail: "Restore drill completed within target recovery window.",
        recordedAt: recordedAtV1,
        source: "Restore job #99",
      },
    ],
  };

  const sensitiveReviewedState: ReviewResponse = {
    ...emptyReview(reviewerAccess, digestV1, bundledCheck42),
    disposition: "accepted",
    currentDisposition: {
      id: "1",
      revisionNumber: 1,
      disposition: "accepted",
      rationale: "Confidential reviewer rationale before grant revocation.",
      reviewerMemberId: reviewerAccess.memberId,
      reviewer: reviewerPerson,
      evidenceRevisionDigest: digestV1,
      recordedAt: "2026-10-16T08:00:00.000000Z",
    },
    dispositionHistory: [
      {
        id: "1",
        revisionNumber: 1,
        disposition: "accepted",
        rationale: "Confidential reviewer rationale before grant revocation.",
        reviewerMemberId: reviewerAccess.memberId,
        reviewer: reviewerPerson,
        evidenceRevisionDigest: digestV1,
        recordedAt: "2026-10-16T08:00:00.000000Z",
      },
    ],
    followUps: [
      {
        id: "1",
        status: "open",
        observationId: "observation-1",
        prompt: "Confidential follow-up prompt before grant revocation.",
        requestedByMemberId: reviewerAccess.memberId,
        requestedBy: reviewerPerson,
        requestedAt: "2026-10-16T08:05:00.000000Z",
        evidenceRevisionDigest: digestV1,
        responses: [],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
    ],
  };

  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const navToggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  const downloadEvidence = page.getByRole("button", { name: "Download evidence", exact: true });
  const downloadBundle = page.getByRole("button", { name: "More evidence actions", exact: true });

  async function captureShellIdentity() {
    await page.evaluate(() => {
      (window as unknown as { __ocShellInstance?: string }).__ocShellInstance = "mounted";
    });
    const workspaceRoot = await page.locator(".signed-workspace").elementHandle();
    const navControl = compact ? await navToggle.elementHandle() : await sidebar.elementHandle();
    return { workspaceRoot, navControl };
  }

  async function expectPendingGateWhileShellMounted(
    original: Awaited<ReturnType<typeof captureShellIdentity>>,
  ) {
    await expect(page.getByRole("status").filter({ hasText: "Loading evidence" })).toBeVisible();
    await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByRole("article", { name: bundledCheck42.title })).toHaveCount(0);
    await expect(page.getByText(bundledCheck42.observations[0]!.detail)).toHaveCount(0);
    await expect(reviewRegion).toHaveCount(0);
    await expect(page.getByText("Confidential reviewer rationale before grant revocation.")).toHaveCount(0);
    await expect(page.getByText("Confidential follow-up prompt before grant revocation.")).toHaveCount(0);
    await expect(downloadEvidence).toHaveCount(0);
    await expect(downloadBundle).toHaveCount(0);
    expect(
      await page.evaluate(() => (window as unknown as { __ocShellInstance?: string }).__ocShellInstance),
    ).toBe("mounted");
    const currentWorkspaceRoot = await page.locator(".signed-workspace").elementHandle();
    expect(await page.evaluate(([a, b]) => a === b, [original.workspaceRoot, currentWorkspaceRoot])).toBe(true);
    if (compact) {
      await expect(navToggle).toBeVisible();
      const currentToggle = await navToggle.elementHandle();
      expect(await page.evaluate(([a, b]) => a === b, [original.navControl, currentToggle])).toBe(true);
    } else {
      await expect(sidebar).toBeVisible();
      const currentSidebar = await sidebar.elementHandle();
      expect(await page.evaluate(([a, b]) => a === b, [original.navControl, currentSidebar])).toBe(true);
    }
  }

  // 1. Same-scope 404 (initial GET /review, held POST /disposition 404, and snapshot 404) when GET /api/check-summaries confirms check-42 IS STILL LISTED — with ZERO loops.
  let checksGetCalls = 0;
  let reviewGetCalls = 0;
  let snapshotGetCalls = 0;
  let checksBeforeInitialReview: number | undefined;
  let reviewsBeforeScopeRecheck: number | undefined;
  let sameScopePhase: "get_404" | "ready_then_post_404" = "get_404";
  let holdSameScopeChecks = false;
  let notifySameScopeHeld: (() => void) | undefined;
  let releaseSameScopeHeld: (() => void) | undefined;
  const sameScopeHeldReady = new Promise<void>((resolve) => {
    notifySameScopeHeld = resolve;
  });
  const sameScopeHoldPromise = new Promise<void>((resolve) => {
    releaseSameScopeHeld = resolve;
  });

  await page.route(sessionPath, (route) => route.fulfill({ json: reviewerAccess }));
  await routeChecks(page, async (route) => {
    checksGetCalls += 1;
    if (sameScopePhase === "get_404" && reviewGetCalls > 0) reviewsBeforeScopeRecheck ??= reviewGetCalls;
    if (holdSameScopeChecks) {
      notifySameScopeHeld?.();
      await sameScopeHoldPromise;
    }
    await route.fulfill({ json: { checks: [bundledCheck42, otherAuthorizedCheck], access: reviewerAccess } });
  });
  await page.route("**/api/checks/check-99/review", (route) =>
    route.fulfill({ json: emptyReview(reviewerAccess, digestV1, otherAuthorizedCheck) }),
  );
  await page.route(reviewPath, (route) => {
    checksBeforeInitialReview ??= checksGetCalls;
    reviewGetCalls += 1;
    if (sameScopePhase === "get_404") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({ json: sensitiveReviewedState });
  });
  await page.route(dispositionPath, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    snapshotGetCalls += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // 1a. Initial GET /review 404 re-reads /api/check-summaries once, renders same-scope fallback, and does NOT loop.
  await page.goto("/?view=evidence&check=check-42");
  await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();
  await expect(page.getByRole("article", { name: bundledCheck42.title, exact: true })).toBeVisible();
  await expect(downloadEvidence).toBeVisible();
  await expect(downloadBundle).toBeVisible();
  expect(checksGetCalls).toBe((checksBeforeInitialReview ?? -1) + 1); // Exactly one scope re-read.
  expect(reviewGetCalls).toBe(reviewsBeforeScopeRecheck); // No new review request after scope confirmation.
  const settledChecks = checksGetCalls;
  const settledReviews = reviewGetCalls;
  await page.clock.fastForward(150);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(checksGetCalls).toBe(settledChecks);
  expect(reviewGetCalls).toBe(settledReviews);

  // Manual Retry on unavailable re-checks once and settles back cleanly without looping.
  await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();
  expect(reviewGetCalls).toBe(settledReviews + 1);
  expect(checksGetCalls).toBe(settledChecks + 1);
  await page.clock.fastForward(150);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(reviewGetCalls).toBe(settledReviews + 1);
  expect(checksGetCalls).toBe(settledChecks + 1);

  // 1b. Snapshot 404 when check-42 is still listed re-verifies /api/check-summaries and renders snapshot error without looping.
  sameScopePhase = "ready_then_post_404";
  await page.goto("/?view=evidence&check=check-42");
  await expect(
    rationaleBlock(reviewRegion).getByText("Confidential reviewer rationale before grant revocation.", { exact: true }),
  ).toBeVisible();
  await reviewRegion.getByRole("button", { name: /Disposition history/ }).click();
  const checksBeforeSnapshot404 = checksGetCalls;
  const snapshotsBefore404 = snapshotGetCalls;
  await reviewRegion.getByRole("button", { name: "Inspect snapshot", exact: true }).click();
  await expect(reviewRegion.getByText("Could not load historical evidence snapshot", { exact: true })).toBeVisible();
  expect(checksGetCalls).toBe(checksBeforeSnapshot404 + 1);
  expect(snapshotGetCalls).toBe(snapshotsBefore404 + 1);
  await page.clock.fastForward(150);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(checksGetCalls).toBe(checksBeforeSnapshot404 + 1);
  expect(snapshotGetCalls).toBe(snapshotsBefore404 + 1);

  // 1c. Held GET /api/check-summaries on POST 404 -> hides CheckTable, CheckDetail, review details, and exports behind WorkspacePending while WorkspaceShell stays mounted, then settles to same-scope 404 without looping!
  try {
    const shellIdentity = await captureShellIdentity();
    await expect(downloadEvidence).toBeVisible();
    await expect(downloadBundle).toBeVisible();

    holdSameScopeChecks = true;
    const checksBeforePost404 = checksGetCalls;
    const reviewBeforePost404 = reviewGetCalls;
    await reviewRegion.getByRole("button", { name: "Revise disposition", exact: true }).click();
    await reviewRegion.getByLabel("Disposition rationale").fill("Submitting when review route returns same-scope 404.");
    await reviewRegion.getByRole("button", { name: "Save revised disposition", exact: true }).click();

    await sameScopeHeldReady;
    await expectPendingGateWhileShellMounted(shellIdentity);

    holdSameScopeChecks = false;
    releaseSameScopeHeld?.();

    await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();
    await expect(reviewRegion.getByText("Confidential reviewer rationale before grant revocation.")).toHaveCount(0);
    await expect(page.getByRole("article", { name: bundledCheck42.title, exact: true })).toBeVisible();
    await expect(downloadEvidence).toBeVisible();
    await expect(downloadBundle).toBeVisible();
    expect(checksGetCalls).toBe(checksBeforePost404 + 1);
    expect(reviewGetCalls).toBe(reviewBeforePost404); // Zero automatic GET /review re-fires!
    await page.clock.fastForward(150);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(checksGetCalls).toBe(checksBeforePost404 + 1);
    expect(reviewGetCalls).toBe(reviewBeforePost404);
  } finally {
    holdSameScopeChecks = false;
    releaseSameScopeHeld?.();
  }

  // 2. Held GET /api/check-summaries on revoked-grant review GET 404 -> hides everything behind WorkspacePending while WorkspaceShell stays mounted, then keeps check-42 discarded when excluded!
  let grantRevoked = false;
  let revokedGetPhase: "ready" | "refresh_error" | "revoked" = "ready";
  let releaseHeldChecks: (() => void) | undefined;
  let notifyChecksHeld: (() => void) | undefined;
  const checksHeldReady = new Promise<void>((resolve) => {
    notifyChecksHeld = resolve;
  });
  const holdChecksResponse = new Promise<void>((resolve) => {
    releaseHeldChecks = resolve;
  });

  await unrouteChecks(page);
  await page.unroute(reviewPath);
  await routeChecks(page, async (route) => {
    checksGetCalls += 1;
    if (grantRevoked) {
      notifyChecksHeld?.();
      await holdChecksResponse;
      await route.fulfill({ json: { checks: [otherAuthorizedCheck], access: reviewerAccess } });
      return;
    }
    await route.fulfill({ json: { checks: [bundledCheck42, otherAuthorizedCheck], access: reviewerAccess } });
  });
  await page.route(reviewPath, (route) => {
    if (revokedGetPhase === "ready") {
      return route.fulfill({ json: sensitiveReviewedState });
    }
    if (revokedGetPhase === "refresh_error") {
      return route.fulfill({ status: 500, json: { error: "review_unavailable" } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  try {
    await page.goto("/?view=evidence&check=check-42");
    await expect(
      rationaleBlock(reviewRegion).getByText("Confidential reviewer rationale before grant revocation.", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText(bundledCheck42.observations[0]!.detail, { exact: true })).toBeVisible();
    await expect(downloadEvidence).toBeVisible();
    await expect(downloadBundle).toBeVisible();

    const shellIdentity = await captureShellIdentity();

    // Trigger a refresh error (attempt 2 -> 500) so Retry is exposed while prior review details & CheckDetail are mounted, then revoke grant for attempt 3 -> 404.
    await reviewRegion.getByRole("button", { name: "Revise disposition", exact: true }).click();
    await reviewRegion.getByLabel("Disposition rationale").fill("Trigger conflict reload.");
    await page.unroute(dispositionPath);
    await page.route(dispositionPath, (route) =>
      route.fulfill({ status: 409, json: { error: "revision_changed", currentRevisionDigest: digestV2 } }),
    );
    await reviewRegion.getByRole("button", { name: "Save revised disposition", exact: true }).click();
    revokedGetPhase = "refresh_error";
    await reviewRegion.getByRole("button", { name: "Reload latest revision", exact: true }).click();
    await expect(reviewRegion.getByText("Could not refresh independent review records.", { exact: true })).toBeVisible();

    grantRevoked = true;
    revokedGetPhase = "revoked";
    const checksBeforeRevokedGet = checksGetCalls;
    await reviewRegion.getByRole("button", { name: "Retry", exact: true }).click();

    // Immediately while GET /api/check-summaries is pending, cached CheckTable, cached CheckDetail, prior review details, Download evidence, and Download verification bundle are ALL hidden behind WorkspacePending while WorkspaceShell stays mounted!
    await checksHeldReady;
    await expectPendingGateWhileShellMounted(shellIdentity);

    releaseHeldChecks?.();

    // Once GET /api/check-summaries resolves without check-42, check-42 stays discarded!
    await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("article", { name: bundledCheck42.title })).toHaveCount(0);
    await expect(page.getByText(bundledCheck42.observations[0]!.detail)).toHaveCount(0);
    await expect(page.getByText("Confidential reviewer rationale before grant revocation.")).toHaveCount(0);
    await expect(page.getByText("Independent review unavailable")).toHaveCount(0);
    await expect(downloadEvidence).toHaveCount(0);
    await expect(downloadBundle).toHaveCount(0);
    expect(checksGetCalls).toBe(checksBeforeRevokedGet + 1);
  } finally {
    releaseHeldChecks?.();
  }

  // 3. Revoked-grant 404 on review POST with identical /api/session reviewer identity when GET /api/check-summaries excludes check-42.
  let postRevoked = false;
  await unrouteChecks(page);
  await page.unroute(reviewPath);
  await page.unroute(dispositionPath);
  await routeChecks(page, (route) => {
    checksGetCalls += 1;
    return route.fulfill({
      json: {
        checks: postRevoked ? [otherAuthorizedCheck] : [bundledCheck42, otherAuthorizedCheck],
        access: reviewerAccess,
      },
    });
  });
  await page.route(reviewPath, (route) => route.fulfill({ json: sensitiveReviewedState }));
  await page.route(dispositionPath, (route) => {
    postRevoked = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // Load /?view=evidence (check-42 initially selected alongside check-99), then revoke check-42 on POST 404.
  await page.goto("/?view=evidence");
  await expect(page.getByRole("article", { name: bundledCheck42.title, exact: true })).toBeVisible();
  await expect(
    rationaleBlock(reviewRegion).getByText("Confidential reviewer rationale before grant revocation.", { exact: true }),
  ).toBeVisible();

  const checksBeforeRevokedPost = checksGetCalls;
  await reviewRegion.getByRole("button", { name: "Revise disposition", exact: true }).click();
  await reviewRegion.getByLabel("Disposition rationale").fill("Saving right as check-42 grant is revoked.");
  await reviewRegion.getByRole("button", { name: "Save revised disposition", exact: true }).click();

  // Both check-42's review details AND check-42's CheckDetail (and its bundle export) are immediately discarded, switching to authorized check-99!
  await expect(page.getByRole("article", { name: otherAuthorizedCheck.title, exact: true })).toBeVisible();
  await expect(page.getByRole("article", { name: bundledCheck42.title })).toHaveCount(0);
  await expect(page.getByText(bundledCheck42.observations[0]!.detail)).toHaveCount(0);
  await expect(page.getByText("Confidential reviewer rationale before grant revocation.")).toHaveCount(0);
  await expect(page.getByText("Independent review unavailable")).toHaveCount(0);
  await expect(downloadBundle).toHaveCount(0);
  expect(checksGetCalls).toBe(checksBeforeRevokedPost + 1);

  // 4. Snapshot 404 -> first GET /api/check-summaries still authorizes check-42 -> fresh GET /review returns 404 (grant narrowed after first /api/check-summaries confirmation):
  //    (a) Hold the second GET /api/check-summaries -> verify CheckTable, CheckDetail, review details, and download buttons are hidden behind WorkspacePending while held, and revoked check stays discarded once excluded.
  //    (b) Also verify zero loop if that second GET /api/check-summaries still authorizes check-42.
  let snapshotRaceChecksCall = 0;
  let snapshotRaceReviewCall = 0;
  let snapshotRacePhase: "initial" | "snapshot_missing" | "snapshot_rechecked" | "review_missing" = "initial";
  let reviewsBeforeSecondRecheck: number | undefined;
  let snapshotRaceExcludeOnSecondRecheck = true;
  let notifySecondRecheckHeld: (() => void) | undefined;
  let releaseSecondRecheckHeld: (() => void) | undefined;
  let secondRecheckHeldReady = new Promise<void>((resolve) => {
    notifySecondRecheckHeld = resolve;
  });
  let secondRecheckHoldPromise = new Promise<void>((resolve) => {
    releaseSecondRecheckHeld = resolve;
  });

  await unrouteChecks(page);
  await page.unroute(reviewPath);
  await page.unroute("**/api/checks/check-42/review/revisions/*");

  await routeChecks(page, async (route) => {
    snapshotRaceChecksCall += 1;
    if (snapshotRacePhase === "review_missing") {
      reviewsBeforeSecondRecheck ??= snapshotRaceReviewCall;
      notifySecondRecheckHeld?.();
      await secondRecheckHoldPromise;
      await route.fulfill({
        json: {
          checks: snapshotRaceExcludeOnSecondRecheck
            ? [otherAuthorizedCheck]
            : [bundledCheck42, otherAuthorizedCheck],
          access: reviewerAccess,
        },
      });
      return;
    }
    if (snapshotRacePhase === "snapshot_missing") snapshotRacePhase = "snapshot_rechecked";
    await route.fulfill({ json: { checks: [bundledCheck42, otherAuthorizedCheck], access: reviewerAccess } });
  });
  await page.route(reviewPath, (route) => {
    snapshotRaceReviewCall += 1;
    if (snapshotRacePhase === "initial" || snapshotRacePhase === "snapshot_missing") {
      return route.fulfill({ json: sensitiveReviewedState });
    }
    snapshotRacePhase = "review_missing";
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/checks/check-42/review/revisions/*", (route) => {
    snapshotRacePhase = "snapshot_missing";
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  // 4a. Narrowed grant after first /api/check-summaries confirmation: hides behind WorkspacePending while held, then discards check-42!
  try {
    await page.goto("/?view=evidence&check=check-42");
    await expect(
      rationaleBlock(reviewRegion).getByText("Confidential reviewer rationale before grant revocation.", { exact: true }),
    ).toBeVisible();
    await expect(downloadEvidence).toBeVisible();
    await expect(downloadBundle).toBeVisible();
    const shellIdentity = await captureShellIdentity();

    await reviewRegion.getByRole("button", { name: /Disposition history/ }).click();
    const checksBeforeSnapshot = snapshotRaceChecksCall;
    const reviewsBeforeSnapshot = snapshotRaceReviewCall;
    await reviewRegion.getByRole("button", { name: "Inspect snapshot", exact: true }).click();

    await secondRecheckHeldReady;
    await expectPendingGateWhileShellMounted(shellIdentity);

    releaseSecondRecheckHeld?.();

    await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("article", { name: bundledCheck42.title })).toHaveCount(0);
    await expect(page.getByText(bundledCheck42.observations[0]!.detail)).toHaveCount(0);
    await expect(page.getByText("Confidential reviewer rationale before grant revocation.")).toHaveCount(0);
    await expect(page.getByText("Independent review unavailable")).toHaveCount(0);
    await expect(downloadEvidence).toHaveCount(0);
    await expect(downloadBundle).toHaveCount(0);
    expect(snapshotRaceChecksCall).toBe(checksBeforeSnapshot + 2);
    expect(snapshotRaceReviewCall).toBeGreaterThan(reviewsBeforeSnapshot);
    expect(snapshotRaceReviewCall).toBe(reviewsBeforeSecondRecheck);
  } finally {
    releaseSecondRecheckHeld?.();
  }

  // 4b. When the second /api/check-summaries recheck STILL authorizes check-42, renders same-scope 404 fallback cleanly with ZERO loops!
  snapshotRaceChecksCall = 0;
  snapshotRaceReviewCall = 0;
  snapshotRacePhase = "initial";
  reviewsBeforeSecondRecheck = undefined;
  snapshotRaceExcludeOnSecondRecheck = false;
  secondRecheckHeldReady = new Promise<void>((resolve) => {
    notifySecondRecheckHeld = resolve;
  });
  secondRecheckHoldPromise = new Promise<void>((resolve) => {
    releaseSecondRecheckHeld = resolve;
  });

  try {
    await page.goto("/?view=evidence&check=check-42");
    await expect(
      rationaleBlock(reviewRegion).getByText("Confidential reviewer rationale before grant revocation.", { exact: true }),
    ).toBeVisible();
    const shellIdentity = await captureShellIdentity();

    await reviewRegion.getByRole("button", { name: /Disposition history/ }).click();
    const checksBeforeSnapshot = snapshotRaceChecksCall;
    const reviewsBeforeSnapshot = snapshotRaceReviewCall;
    await reviewRegion.getByRole("button", { name: "Inspect snapshot", exact: true }).click();

    await secondRecheckHeldReady;
    await expectPendingGateWhileShellMounted(shellIdentity);

    releaseSecondRecheckHeld?.();

    await expect(reviewRegion.getByText("Independent review unavailable", { exact: true })).toBeVisible();
    await expect(page.getByRole("article", { name: bundledCheck42.title, exact: true })).toBeVisible();
    await expect(downloadEvidence).toBeVisible();
    await expect(downloadBundle).toBeVisible();
    expect(snapshotRaceChecksCall).toBe(checksBeforeSnapshot + 2);
    expect(snapshotRaceReviewCall).toBeGreaterThan(reviewsBeforeSnapshot);
    expect(snapshotRaceReviewCall).toBe(reviewsBeforeSecondRecheck);
    await page.clock.fastForward(150);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(snapshotRaceChecksCall).toBe(checksBeforeSnapshot + 2);
    expect(snapshotRaceReviewCall).toBe(reviewsBeforeSecondRecheck);
  } finally {
    releaseSecondRecheckHeld?.();
  }

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("keeps an open follow-up resolution draft and retry requestId attached to its thread when a newer follow-up is prepended", async ({ page }) => {
  const initialFollowUp = {
    id: "1",
    status: "open" as const,
    observationId: "observation-1",
    prompt: "Verify approval ticket for PR #42.",
    requestedByMemberId: reviewerAccess.memberId,
    requestedBy: reviewerPerson,
    requestedAt: "2026-10-16T09:00:00.000000Z",
    evidenceRevisionDigest: digestV1,
    responses: [],
    resolvedByMemberId: null,
    resolvedBy: null,
    resolvedAt: null,
    resolutionNote: null,
  };
  let reviewState: ReviewResponse = {
    ...emptyReview(reviewerAccess, digestV1, evidenceV1),
    followUps: [initialFollowUp],
  };
  const resolveAttempts: Array<Record<string, unknown>> = [];

  await mockSession(page, reviewerAccess, [evidenceV1]);
  await page.route(reviewPath, (route) => route.fulfill({ json: reviewState }));
  await page.route(followUpsPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reviewState = {
      ...reviewState,
      followUps: [
        {
          id: "2",
          status: "open",
          observationId: (body.observationId as string | null) ?? null,
          prompt: body.prompt as string,
          requestedByMemberId: reviewerAccess.memberId,
          requestedBy: reviewerPerson,
          requestedAt: "2026-10-16T10:00:00.000000Z",
          evidenceRevisionDigest: digestV1,
          responses: [],
          resolvedByMemberId: null,
          resolvedBy: null,
          resolvedAt: null,
          resolutionNote: null,
        },
        ...reviewState.followUps,
      ],
    };
    await route.fulfill({ status: 201, json: reviewState });
  });
  await page.route(`${followUpsPath}/1/resolve`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    resolveAttempts.push(body);
    if (resolveAttempts.length === 1) {
      await route.fulfill({ status: 500, json: { error: "review_unavailable" } });
      return;
    }
    reviewState = {
      ...reviewState,
      followUps: reviewState.followUps.map((item) =>
        item.id === "1"
          ? {
              ...item,
              status: "resolved",
              resolvedByMemberId: reviewerAccess.memberId,
              resolvedBy: reviewerPerson,
              resolvedAt: "2026-10-16T10:30:00.250000Z",
              resolutionNote: (body.resolutionNote as string | null) ?? null,
            }
          : item,
      ),
    };
    await route.fulfill({ json: reviewState });
  });

  await page.goto("/?view=evidence&check=check-42");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  const firstThread = () => followUpThreads(reviewRegion).filter({ hasText: "Verify approval ticket for PR #42." });
  const prependedThread = () => followUpThreads(reviewRegion).filter({ hasText: "Confirm rollback procedure." });

  await firstThread().getByRole("button", { name: "Mark resolved", exact: true }).click();
  await firstThread().getByLabel("Resolution note").fill("Verified CHG-8841 before prepending follow-up #2.");
  await firstThread().getByRole("button", { name: "Confirm resolution", exact: true }).click();
  await expect(reviewRegion.getByRole("alert")).toBeVisible();
  expect(resolveAttempts).toHaveLength(1);

  await reviewRegion.getByRole("button", { name: "Request follow-up", exact: true }).click();
  await reviewRegion.getByLabel("Requested clarification or artifact").fill("Confirm rollback procedure.");
  await reviewRegion.getByRole("button", { name: "Send follow-up request", exact: true }).click();

  await expect(prependedThread()).toBeVisible();
  await expect(prependedThread().getByLabel("Resolution note")).toHaveCount(0);
  await expect(firstThread().getByLabel("Resolution note")).toHaveValue(
    "Verified CHG-8841 before prepending follow-up #2.",
  );

  await firstThread().getByRole("button", { name: "Confirm resolution", exact: true }).click();
  await expect(firstThread().getByText("Resolved", { exact: true })).toBeVisible();
  expect(resolveAttempts).toHaveLength(2);
  expect(resolveAttempts[0]?.requestId).toEqual(expect.stringMatching(validIdPattern));
  expect(resolveAttempts[1]?.requestId).toBe(resolveAttempts[0]?.requestId);
});

test("deep-linking an open follow-up auto-opens the reply composer once, respects Cancel, submits response, and clears followUp when switching checks", async ({ page }) => {
  const otherCheck: Check = {
    ...evidenceV1,
    id: "check-43",
    title: "Branch protection enforcement",
    checkedAt: checkedAtV2,
  };
  let reviewState: ReviewResponse = {
    ...emptyReview(operatorAccess, digestV1, evidenceV1),
    followUps: [
      {
        id: "2",
        status: "open",
        observationId: "observation-1",
        prompt: "Attach the deployment approval ticket for release 42.",
        requestedByMemberId: reviewerAccess.memberId,
        requestedBy: reviewerPerson,
        requestedAt: "2026-10-16T09:10:00.000000Z",
        evidenceRevisionDigest: digestV1,
        responses: [],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
      {
        id: "1",
        status: "responded",
        observationId: null,
        prompt: "Earlier answered clarification.",
        requestedByMemberId: reviewerAccess.memberId,
        requestedBy: reviewerPerson,
        requestedAt: "2026-10-16T08:00:00.000000Z",
        evidenceRevisionDigest: digestV1,
        responses: [
          {
            id: "1",
            authorMemberId: operatorAccess.memberId,
            author: operatorPerson,
            note: "Already answered.",
            sourceReference: null,
            recordedAt: "2026-10-16T08:30:00.000000Z",
          },
        ],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
    ],
  };
  const responseAttempts: Array<Record<string, unknown>> = [];

  await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));
  await mockSession(page, operatorAccess, [evidenceV1, otherCheck]);
  await page.route(reviewPath, (route) => route.fulfill({ json: reviewState }));
  await page.route("**/api/checks/check-43/review", (route) => route.fulfill({
    json: emptyReview(operatorAccess, digestV2, otherCheck),
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: { access: operatorAccess, checkId: "check-42", evidenceRevisionDigest: digestV1, eligible: false, exception: null, earlier: [] },
  }));
  await page.route("**/api/checks/*/drafts*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(`${followUpsPath}/2/responses`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    responseAttempts.push(body);
    reviewState = {
      ...reviewState,
      followUps: reviewState.followUps.map((item) => (
        item.id === "2"
          ? {
              ...item,
              status: "responded",
              responses: [
                {
                  id: "1",
                  authorMemberId: operatorAccess.memberId,
                  author: operatorPerson,
                  note: body.note as string,
                  sourceReference: (body.sourceReference as string | null) ?? null,
                  recordedAt: "2026-10-16T10:00:00.000000Z",
                },
              ],
            }
          : item
      )),
    };
    await route.fulfill({ json: reviewState });
  });

  await page.goto("/evidence?check=check-42&followUp=2");
  const reviewRegion = page.getByRole("region", { name: "Independent review", exact: true });
  const targetCard = reviewRegion.locator("#review-follow-up-2");
  const composer = targetCard.getByLabel("Operator response");
  await expect(composer).toBeVisible();
  await expect(composer).toBeFocused();
  await expect(reviewRegion.locator("#review-follow-up-1").getByLabel("Operator response")).toHaveCount(0);

  // Manual Cancel closes the reply form and the deep-link effect must not re-open it.
  await targetCard.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(composer).toHaveCount(0);
  await expect(targetCard.getByRole("button", { name: "Respond to follow-up", exact: true })).toBeVisible();
  await page.waitForTimeout(100);
  await expect(composer).toHaveCount(0);

  // Operator re-opens manually and posts the response.
  await targetCard.getByRole("button", { name: "Respond to follow-up", exact: true }).click();
  await targetCard.getByLabel("Operator response").fill("Approved in CHG-8842.");
  await targetCard.getByRole("button", { name: "Post response", exact: true }).click();
  await expect(targetCard.getByText("Approved in CHG-8842.", { exact: true })).toBeVisible();
  expect(responseAttempts).toHaveLength(1);
  expect(responseAttempts[0]).toMatchObject({
    workspaceId: operatorAccess.workspaceId,
    memberId: operatorAccess.memberId,
    note: "Approved in CHG-8842.",
  });

  // Switching to another check clears `followUp` from the URL.
  await page.getByRole("link", { name: new RegExp(otherCheck.title) }).click();
  await expect(page).toHaveURL(/\/evidence\?check=check-43$/);
  expect(new URL(page.url()).searchParams.get("followUp")).toBeNull();
});

test("deep-linking a non-open follow-up or viewing without response capability focuses the thread card without opening a reply composer", async ({ page }) => {
  const controlOwnerAccess: WorkspaceAccess = {
    ...operatorAccess,
    memberId: "owner-only",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const followUps: ReviewResponse["followUps"] = [
    {
      id: "1",
      status: "responded",
      observationId: null,
      prompt: "Responded thread prompt.",
      requestedByMemberId: reviewerAccess.memberId,
      requestedBy: reviewerPerson,
      requestedAt: "2026-10-16T08:00:00.000000Z",
      evidenceRevisionDigest: digestV1,
      responses: [
        {
          id: "1",
          authorMemberId: operatorAccess.memberId,
          author: operatorPerson,
          note: "Provided earlier.",
          sourceReference: null,
          recordedAt: "2026-10-16T08:15:00.000000Z",
        },
      ],
      resolvedByMemberId: null,
      resolvedBy: null,
      resolvedAt: null,
      resolutionNote: null,
    },
    {
      id: "2",
      status: "open",
      observationId: null,
      prompt: "Open thread prompt.",
      requestedByMemberId: reviewerAccess.memberId,
      requestedBy: reviewerPerson,
      requestedAt: "2026-10-16T09:00:00.000000Z",
      evidenceRevisionDigest: digestV1,
      responses: [],
      resolvedByMemberId: null,
      resolvedBy: null,
      resolvedAt: null,
      resolutionNote: null,
    },
    {
      id: "3",
      status: "resolved",
      observationId: null,
      prompt: "Resolved thread prompt.",
      requestedByMemberId: reviewerAccess.memberId,
      requestedBy: reviewerPerson,
      requestedAt: "2026-10-16T07:00:00.000000Z",
      evidenceRevisionDigest: digestV1,
      responses: [],
      resolvedByMemberId: reviewerAccess.memberId,
      resolvedBy: reviewerPerson,
      resolvedAt: "2026-10-16T07:30:00.000000Z",
      resolutionNote: "Confirmed.",
    },
    {
      id: "4",
      status: "superseded",
      observationId: null,
      prompt: "Superseded thread prompt.",
      requestedByMemberId: reviewerAccess.memberId,
      requestedBy: reviewerPerson,
      requestedAt: "2026-10-15T15:00:00.000000Z",
      evidenceRevisionDigest: digestV2,
      responses: [],
      resolvedByMemberId: null,
      resolvedBy: null,
      resolvedAt: null,
      resolutionNote: null,
    },
  ];

  const cases: Array<[access: WorkspaceAccess, followUpId: string]> = [
    [operatorAccess, "1"],
    [operatorAccess, "3"],
    [operatorAccess, "4"],
    [reviewerAccess, "2"],
    [controlOwnerAccess, "2"],
  ];

  for (const [access, followUpId] of cases) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await page.route(authPath, (route) => route.fulfill({ json: { oidc: false } }));
    await mockSession(page, access, [evidenceV1]);
    await page.route(reviewPath, (route) => route.fulfill({
      json: { ...emptyReview(access, digestV1, evidenceV1), followUps },
    }));
    await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
      json: { access, checkId: "check-42", evidenceRevisionDigest: digestV1, eligible: false, exception: null, earlier: [] },
    }));
    await page.route("**/api/checks/*/drafts*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

    await page.goto(`/evidence?check=check-42&followUp=${followUpId}`);
    const card = page.locator(`#review-follow-up-${followUpId}`);
    await expect(card, `${access.memberId}: followUp=${followUpId}`).toBeFocused();
    await expect(page.getByLabel("Operator response"), `${access.memberId}: followUp=${followUpId}`).toHaveCount(0);
  }
});
