import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { mockPeriodPreview } from "./periodPreviewMock";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { apiDocument, documentVersion } from "./support/documents";
import { chooseAuditType, routeAssuranceChoices } from "./support/engagementAssurance";
import { checkCandidate, routeEvidenceCandidates, continueToEvidence } from "./support/engagementPicker";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-ruiz",
  role: "reviewer",
};

const digestA = `sha256:${"a".repeat(64)}`;
const docDigest = `sha256:${"b".repeat(64)}`;

const sharedCheck: Check = {
  id: "chk-1",
  title: "Production change approval",
  description: "Confirm independent review precedes every merge to main.",
  repository: "northwind/payments",
  checkedAt: "2026-03-14T10:15:00Z",
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [
    {
      id: "obs-1",
      label: "Independent review recorded",
      detail: "Pull request #42 approved on head commit.",
      recordedAt: "2026-03-14T10:10:00Z",
      source: "GitHub pull request #42",
    },
  ],
};

const attachableDocument = apiDocument(
  "71",
  "SOC 2 Change Ticket Log",
  documentVersion({
    version: 2,
    digest: docDigest,
    sizeBytes: 18432,
    contentType: "application/pdf",
    fileName: "chg-42-approval.pdf",
    uploadedByMemberId: operator.memberId,
    uploadedAt: "2026-06-20T09:00:00Z",
  }),
);

type FeedbackEntry = {
  id: string;
  selection: components["schemas"]["FeedbackSelection"];
  kind: "disposition" | "follow_up" | "response" | "resolution";
  disposition?: "accepted" | "follow_up_requested" | "exception_noted" | null;
  followUpId?: string | null;
  message?: string | null;
  sourceReference?: string | null;
  attachment?: {
    documentId: string;
    version: number;
    title: string;
    fileName: string;
    contentType: string;
    sizeBytes: number;
    digest: string;
    redacted?: boolean;
  } | null;
  authorMemberId: string;
  authorRole: "operator" | "reviewer";
  authorDisplayName: string;
  author: ReturnType<typeof person>;
  recordedAt: string;
};

type EngagementRecord = components["schemas"]["AuditEngagement"] & {
  answeredFollowUps?: number;
  flaggedItems?: number;
};

type World = {
  access: WorkspaceAccess;
  engagement: EngagementRecord | null;
  secondEngagement: EngagementRecord;
  feedback: FeedbackEntry[];
  nextFeedbackId: number;
  createdPayloads: Array<Record<string, unknown>>;
  listQueries: Array<{ q: string | null; state: string | null }>;
  reviewerSessionChecks: number;
  resolutionErrorCode: "audit_record_withdrawn" | "unredacted_export_restricted" | "role_not_allowed" | null;
};

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function buildWorld(): World {
  return {
    access: operator,
    engagement: null,
    secondEngagement: {
      id: "eng-archived",
      workspaceId: operator.workspaceId,
      title: "FY2025 ISO 27001 surveillance",
      ...releasedTeam,
      assuranceType: "iso27001_stage2",
      auditorFirm: "Northstar Assurance",
      state: "completed",
      accessStartsOn: "2025-11-01",
      accessEndsOn: "2025-12-31",
      releasedAt: "2025-11-01T09:00:00Z",
      completedAt: "2025-12-20T16:00:00Z",
      reviewItems: 2,
      itemsToReview: 0,
      openFollowUps: 0,
      answeredFollowUps: 0,
      flaggedItems: 0,
      createdByMemberId: operator.memberId,
      createdBy: person(operator.memberId, "Priya Shah"),
      periodFrom: "2025-01-01",
      periodUntil: "2025-11-01",
      periodState: "ended",
      createdAt: "2025-10-25T10:00:00Z",
    },
    feedback: [],
    nextFeedbackId: 10,
    createdPayloads: [],
    listQueries: [],
    reviewerSessionChecks: 0,
    resolutionErrorCode: null,
  };
}

function turnStateFor(world: World, followUpId: string): "waiting_on_operator" | "waiting_on_reviewer" | "resolved" {
  const threadEntries = world.feedback.filter((entry) => entry.followUpId === followUpId);
  if (threadEntries.some((entry) => entry.kind === "resolution")) return "resolved";
  if (threadEntries.some((entry) => entry.kind === "response")) return "waiting_on_reviewer";
  return "waiting_on_operator";
}

function liveEngagement(world: World): EngagementRecord | null {
  if (!world.engagement) return null;
  const followUps = world.feedback.filter((entry) => entry.kind === "follow_up");
  let openFollowUps = 0;
  let answeredFollowUps = 0;
  for (const fu of followUps) {
    const state = turnStateFor(world, fu.id);
    if (state !== "resolved") {
      openFollowUps += 1;
      if (state === "waiting_on_reviewer") answeredFollowUps += 1;
    }
  }
  const latestDisp = world.feedback.find((entry) => entry.kind === "disposition");
  const flaggedItems = latestDisp?.disposition === "exception_noted" || latestDisp?.disposition === "follow_up_requested" ? 1 : 0;
  const itemsToReview = latestDisp ? 0 : 1;
  return {
    ...world.engagement,
    state: world.feedback.length > 0 ? "in_review" : "released",
    reviewItems: 1,
    itemsToReview,
    openFollowUps,
    answeredFollowUps,
    flaggedItems,
  };
}

async function mountWorld(page: Page, world: World, access: WorkspaceAccess) {
  const overview: Overview = {
    access,
    total: access.role === "operator" ? 1 : 0,
    passed: access.role === "operator" ? 1 : 0,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: sharedCheck.checkedAt,
    recentChecks: access.role === "operator"
      ? [{
        id: sharedCheck.id,
        title: sharedCheck.title,
        repository: sharedCheck.repository,
        checkedAt: sharedCheck.checkedAt,
        status: sharedCheck.status,
      }]
      : [],
  };

  await page.route("**/api/session", (route) => {
    if (access.role === "reviewer") {
      world.reviewerSessionChecks += 1;
    }
    return route.fulfill({ json: access });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overview }));
  await page.route("**/api/external-findings*", (route) =>
    route.fulfill({ json: { access, findings: [], nextAfter: null } }),
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: {
        access,
        memberIds: [reviewer.memberId],
        members: [{ memberId: reviewer.memberId, displayName: "Marco Ruiz", role: "reviewer", active: true }],
        nextAfter: null,
      },
    }),
  );
  await page.route((url) => url.pathname === "/api/documents", (route) =>
    route.fulfill({
      json: {
        access,
        documents: [attachableDocument],
        limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
        total: 1,
        nextBefore: null,
      },
    }),
  );
  await routeAssuranceChoices(page, access);
  await routeEvidenceCandidates(page, access, [checkCandidate(sharedCheck)]);
  await mockPeriodPreview(page, {
    [sharedCheck.id]: { date: "2026-03-14", kind: "checked", digest: digestA },
  });

  // Engagement-scoped reviewers receive zero legacy checks from /api/check-summaries and 404 on /api/checks/:id.
  await routeChecks(page, (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === `/api/checks/${sharedCheck.id}`) {
      if (access.role === "reviewer") {
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      }
      return route.fulfill({ json: { access, check: sharedCheck, retentionDueAt: null } });
    }
    return route.fulfill({
      json: {
        access,
        checks: access.role === "operator" ? [sharedCheck] : [],
        nextCursor: null,
      },
    });
  });

  await page.route(`**/api/checks/${sharedCheck.id}/review`, (route) => {
    if (access.role === "reviewer") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    const engagement = liveEngagement(world);
    const latestDisp = world.feedback.find((entry) => entry.kind === "disposition");
    const followUps = world.feedback
      .filter((entry) => entry.kind === "follow_up")
      .map((fu) => {
        const turn = turnStateFor(world, fu.id);
        return {
          id: fu.id,
          prompt: fu.message ?? "",
          turnState: turn,
          authorMemberId: fu.authorMemberId,
          author: fu.author,
          recordedAt: fu.recordedAt,
          responseCount: world.feedback.filter((entry) => entry.followUpId === fu.id && entry.kind === "response").length,
        };
      });

    const engagementReviews = engagement && (latestDisp || followUps.length > 0)
      ? [{
        engagementId: engagement.id,
        engagementTitle: engagement.title,
        evidenceRevisionDigest: digestA,
        matchesCurrentRevision: true,
        disposition: latestDisp?.disposition
          ? {
            disposition: latestDisp.disposition,
            rationale: latestDisp.message ?? "",
            reviewerMemberId: latestDisp.authorMemberId,
            reviewer: latestDisp.author,
            recordedAt: latestDisp.recordedAt,
          }
          : null,
        followUps,
      }]
      : [];

    return route.fulfill({
      json: {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        role: access.role,
        checkId: sharedCheck.id,
        evidenceRevisionDigest: digestA,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
        engagementReviews,
        evidence: sharedCheck,
      },
    });
  });

  await page.route((url) => url.pathname === "/api/my-work", (route) => {
    const engagement = liveEngagement(world);
    const openWaitingFollowUps = world.feedback.filter(
      (entry) => entry.kind === "follow_up" && turnStateFor(world, entry.id) === "waiting_on_operator",
    );
    const reviewItems = access.role === "operator" && engagement
      ? openWaitingFollowUps.map((fu) => ({
        kind: "review_follow_up" as const,
        id: `engagement:${fu.id}`,
        parentId: engagement.id,
        revision: null,
        checkId: null,
        evidenceRevisionDigest: null,
        title: `${engagement.title} · ${sharedCheck.title}`,
        detail: fu.message ?? null,
        dueOn: null,
        waitingSince: fu.recordedAt.slice(0, 10),
        primaryAction: "respond" as const,
        count: 1,
      }))
      : [];

    const payload: MyWork = {
      access,
      asOf: "2026-06-21T12:00:00Z",
      dueSoonDays: 7,
      asked: access.role === "operator" ? ["review_follow_up", "control_review"] : ["engagement"],
      groups: {
        overdue: emptyGroup,
        dueToday: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: { total: reviewItems.length, items: reviewItems, nextCursor: null },
        noDate: emptyGroup,
      },
    };
    return route.fulfill({ json: payload });
  });

  await page.route((url) => url.pathname === "/api/audit-engagements", (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      const url = new URL(req.url());
      const q = url.searchParams.get("q");
      const state = url.searchParams.get("state");
      const list = url.searchParams.get("list");
      world.listQueries.push({ q, state });

      const current = liveEngagement(world);
      const all = [
        ...(current ? [current] : []),
        ...(access.role === "operator" ? [world.secondEngagement] : []),
      ];
      const filtered = all.filter((eng) => {
        if (state && eng.state !== state) return false;
        if (list && (eng.state === "completed" || eng.state === "access_ended") !== (list === "closed")) return false;
        if (q) {
          const needle = q.toLowerCase();
          const haystack = `${eng.title} ${eng.auditorFirm ?? ""}`.toLowerCase();
          if (!haystack.includes(needle)) return false;
        }
        return true;
      });
      return route.fulfill({ json: { access, engagements: filtered, nextAfter: null } });
    }

    const body = req.postDataJSON() as Record<string, unknown>;
    world.createdPayloads.push(body);
    world.engagement = {
      id: "eng-live-1",
      workspaceId: operator.workspaceId,
      title: String(body.title),
      ...releasedTeam,
      assuranceType: "soc2_type2",
      auditorFirm: "Apex Audit LLP",
      state: "released",
      accessStartsOn: String(body.accessStartsOn),
      accessEndsOn: String(body.accessEndsOn),
      releasedAt: "2026-06-15T09:00:00Z",
      reviewItems: 1,
      itemsToReview: 1,
      openFollowUps: 0,
      answeredFollowUps: 0,
      flaggedItems: 0,
      invitedByDisplayName: "Priya Shah",
      createdByMemberId: operator.memberId,
      createdBy: person(operator.memberId, "Priya Shah"),
      periodFrom: String(body.periodFrom),
      periodUntil: String(body.periodUntil),
      periodState: "in_progress",
      createdAt: "2026-06-15T08:00:00Z",
    };
    return route.fulfill({ status: 201, json: liveEngagement(world) });
  });

  await page.route((url) => url.pathname === "/api/audit-engagements/eng-live-1", (route) => {
    const engagement = liveEngagement(world);
    if (!engagement) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access,
        engagement,
        selections: [
          {
            kind: "check",
            checkId: sharedCheck.id,
            evidenceRevisionDigest: digestA,
            title: sharedCheck.title,
            status: sharedCheck.status,
            repository: sharedCheck.repository,
            checkedAt: sharedCheck.checkedAt,
          },
        ],
      },
    });
  });

  await page.route("**/api/audit-engagements/eng-live-1/continuity*", (route) =>
    route.fulfill({
      json: {
        access,
        from: `${world.engagement?.periodFrom ?? "2026-01-01"}T00:00:00Z`,
        until: `${world.engagement?.periodUntil ?? "2026-07-01"}T00:00:00Z`,
        githubConnected: false,
        uncheckedConnectors: [],
        checks: [],
      },
    }),
  );

  await page.route(`**/api/audit-engagements/eng-live-1/checks/${sharedCheck.id}/revisions/*`, (route) =>
    route.fulfill({
      json: {
        access,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: sharedCheck,
        exception: null,
        coveredBy: null,
      },
    }),
  );

  await page.route((url) => url.pathname.startsWith("/api/audit-engagements/eng-live-1/feedback"), (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const threadMatch = /\/feedback\/([^/]+)$/.exec(url.pathname);

    if (threadMatch && req.method() === "GET") {
      const fid = threadMatch[1]!;
      const followUp = world.feedback.find((entry) => entry.id === fid && entry.kind === "follow_up");
      if (!followUp) return route.fulfill({ status: 404, json: { error: "not_found" } });
      // Return thread replies newest-first on the wire so the panel proves oldest-first ordering.
      const entries = world.feedback.filter((entry) => entry.followUpId === fid);
      const turnState = turnStateFor(world, fid);
      return route.fulfill({
        json: {
          access,
          followUp,
          entries,
          resolved: turnState === "resolved",
          answered: turnState === "waiting_on_reviewer" || entries.some((entry) => entry.kind === "response"),
          turnState,
          nextBefore: null,
        },
      });
    }

    if (req.method() === "GET") {
      const followUpStates: Record<string, "waiting_on_operator" | "waiting_on_reviewer" | "resolved"> = {};
      for (const entry of world.feedback) {
        if (entry.kind === "follow_up") {
          followUpStates[entry.id] = turnStateFor(world, entry.id);
        }
      }
      return route.fulfill({
        json: {
          access,
          entries: world.feedback,
          followUpStates,
          nextBefore: null,
        },
      });
    }

    const body = req.postDataJSON() as {
      action: "disposition" | "follow_up" | "response" | "resolution";
      selection?: components["schemas"]["FeedbackSelection"];
      disposition?: "accepted" | "follow_up_requested" | "exception_noted";
      rationale?: string | null;
      prompt?: string;
      followUpId?: string;
      note?: string | null;
      sourceReference?: string | null;
      attachment?: { documentId: string; version: number } | null;
    };
    if (body.action === "resolution" && world.resolutionErrorCode) {
      return route.fulfill({ status: 403, json: { error: world.resolutionErrorCode } });
    }
    const id = String(world.nextFeedbackId++);
    const authorName = access.role === "operator" ? "Priya Shah" : "Marco Ruiz";
    const recordedAt = new Date(Date.UTC(2026, 5, 20, 10, world.nextFeedbackId, 0)).toISOString();

    let selection: components["schemas"]["FeedbackSelection"] = body.selection ?? {
      kind: "check",
      checkId: sharedCheck.id,
      evidenceRevisionDigest: digestA,
    };
    if (body.followUpId) {
      const parent = world.feedback.find((entry) => entry.id === body.followUpId);
      if (parent) selection = parent.selection;
    }

    const attachment = body.attachment
      ? {
        documentId: attachableDocument.id,
        version: attachableDocument.currentVersion.version,
        title: attachableDocument.title,
        fileName: attachableDocument.currentVersion.fileName,
        contentType: attachableDocument.currentVersion.contentType,
        sizeBytes: attachableDocument.currentVersion.sizeBytes,
        digest: attachableDocument.currentVersion.digest,
      }
      : null;

    const created: FeedbackEntry = {
      id,
      selection,
      kind: body.action,
      disposition: body.action === "disposition" ? (body.disposition ?? null) : null,
      followUpId: body.followUpId ?? null,
      message: body.action === "disposition"
        ? (body.rationale ?? null)
        : body.action === "follow_up"
          ? (body.prompt ?? null)
          : (body.note ?? null),
      sourceReference: body.action === "response" ? (body.sourceReference ?? null) : null,
      attachment: body.action === "response" ? attachment : null,
      authorMemberId: access.memberId,
      authorRole: access.role as "operator" | "reviewer",
      authorDisplayName: authorName,
      author: person(access.memberId, authorName),
      recordedAt,
    };
    // Prepend so feedback ledger and wire thread entries are newest-first.
    world.feedback = [created, ...world.feedback];
    return route.fulfill({ status: 201, json: created });
  });
}

test(
  "operator shares evidence, reviewer flags and asks a follow-up, operator replies with evidence, and both sides see the updated state",
  async ({ browser, baseURL, viewport }) => {
    // Two members in two browser contexts walk the whole handoff; on a loaded CI runner it needs more than 30 s.
    test.slow();
    const world = buildWorld();
    const operatorContext = await browser.newContext({ baseURL, viewport });
    const reviewerContext = await browser.newContext({ baseURL, viewport });

    try {
      const opPage = await operatorContext.newPage();
      const revPage = await reviewerContext.newPage();
      await mountWorld(opPage, world, operator);
      await mountWorld(revPage, world, reviewer);

      // 1. Operator creates an engagement using inclusive end date (2026-06-30 -> stored periodUntil 2026-07-01).
      await opPage.goto("/audits/engagements");
      await opPage.getByRole("button", { name: "New engagement", exact: true }).click();
      const createDrawer = opPage.getByRole("dialog", { name: "Create audit engagement" });
      await createDrawer.getByLabel("Engagement title").fill("H1 2026 SOC 2 Type II");
      await chooseAuditType(opPage);
      await createDrawer.getByLabel("Audit period start").fill("2026-01-01");
      await createDrawer.getByLabel("Audit period end").fill("2026-06-30");
      await createDrawer.getByLabel("Access starts").fill("2026-06-15");
      await createDrawer.getByLabel("Access ends").fill("2099-09-30");
      await continueToEvidence(createDrawer);
      await createDrawer.getByRole("checkbox", { name: sharedCheck.title, exact: true }).check();
      await createDrawer.getByRole("button", { name: "Create engagement", exact: true }).click();
      await expect(createDrawer).toHaveCount(0);

      expect(world.createdPayloads).toHaveLength(1);
      expect(world.createdPayloads[0]).toMatchObject({
        periodFrom: "2026-01-01",
        periodUntil: "2026-07-01",
      });

      // Engagement detail displays inclusive period (1 Jan 2026 – 30 Jun 2026) and clean empty Policies & scope.
      await expect(opPage.getByRole("heading", { name: "H1 2026 SOC 2 Type II", level: 1 })).toBeVisible();
      await expect(opPage.locator("#engagement-detail")).toContainText("30 Jun 2026");
      await expect(opPage.locator("#engagement-detail")).not.toContainText("1 Jul 2026");

      const engagementNav = opPage.getByRole("navigation", { name: "Audit engagement sections", exact: true });
      await engagementNav.getByRole("link", { name: "Policies & scope", exact: true }).click();
      await expect(opPage.getByRole("heading", { name: "No policies or scope pinned" })).toBeVisible();

      // Withdraw access requires a reason before submit is enabled.
      await engagementNav.getByRole("link", { name: /^Selected evidence/ }).click();
      await opPage.getByRole("button", { name: `More actions for ${sharedCheck.title}` }).click();
      await opPage.getByRole("menuitem", { name: "Withdraw access", exact: true }).click();
      const withdrawDialog = opPage.getByRole("dialog", { name: `Withdraw "${sharedCheck.title}"?` });
      await expect(withdrawDialog.getByRole("button", { name: "Withdraw access", exact: true })).toBeDisabled();
      await withdrawDialog.getByRole("button", { name: "Cancel", exact: true }).click();
      await expect(withdrawDialog).toHaveCount(0);

      // Engagement register supports search, state filter, and progress column.
      await opPage.goto("/audits/engagements");
      const engagementsTable = opPage.getByRole("table", { name: "Engagements" });
      await expect(engagementsTable.getByRole("row", { name: /H1 2026 SOC 2 Type II/ })).toContainText("0 of 1 reviewed");
      await opPage.getByRole("searchbox", { name: "Search engagements" }).fill("SOC 2");
      await expect(engagementsTable.getByRole("row", { name: /H1 2026 SOC 2 Type II/ })).toBeVisible();
      await expect(engagementsTable.getByRole("row", { name: /FY2025 ISO 27001/ })).toHaveCount(0);
      // Completed engagements are on the Closed list, which keeps the search and lives in the URL.
      const engagementLists = opPage.getByRole("navigation", { name: "Engagement lists" });
      await engagementLists.getByRole("link", { name: /^Closed/ }).click();
      await expect(opPage).toHaveURL(/list=closed/);
      await expect(opPage).toHaveURL(/q=SOC\+2/);
      await expect(opPage.getByRole("heading", { name: "No matching engagements" })).toBeVisible();
      await opPage.getByRole("button", { name: "Clear filters", exact: true }).first().click();
      await expect(engagementsTable.getByRole("row", { name: /FY2025 ISO 27001/ })).toBeVisible();
      await expect(engagementsTable.getByRole("row", { name: /H1 2026 SOC 2 Type II/ })).toHaveCount(0);
      await engagementLists.getByRole("link", { name: /^Open/ }).click();
      await expect(engagementsTable.getByRole("row", { name: /H1 2026 SOC 2 Type II/ })).toBeVisible();
      await expect(engagementsTable.getByRole("row", { name: /FY2025 ISO 27001/ })).toHaveCount(0);

      // 2. Reviewer opens /evidence directly, sees the shared check, flags an exception, and opens a follow-up.
      await revPage.goto(`/evidence?check=${sharedCheck.id}`);
      await expect(revPage.getByRole("heading", { name: "Shared checks" })).toBeVisible();
      await expect(revPage.getByText("Pull request #42 approved on head commit.", { exact: true })).toBeVisible();
      await expect(revPage.getByRole("link", { name: "Open in engagement", exact: true })).toBeVisible();

      await revPage.getByRole("button", { name: "Record disposition", exact: true }).click();
      const dispDrawer = revPage.getByRole("dialog", { name: "Record disposition" });
      await dispDrawer.getByRole("radio", { name: "Exception noted", exact: true }).check();
      await dispDrawer.getByLabel("Disposition rationale").fill("Emergency deploy lacked ticket reference.");
      await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
      await expect(notifications(revPage).getByText("Disposition recorded.", { exact: true })).toBeVisible();

      await revPage.getByRole("button", { name: "Open follow-up", exact: true }).click();
      const followUpDrawer = revPage.getByRole("dialog", { name: "Open follow-up question" });
      await followUpDrawer.getByLabel("Follow-up prompt").fill("Provide the emergency change ticket for PR #42.");
      await followUpDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
      await expect(notifications(revPage).getByText("Follow-up opened.", { exact: true })).toBeVisible();
      await expect(revPage.getByText(/Waiting on operator/)).toBeVisible();

      // The reviewer's list row keeps the engagement, the review state and the open follow-up.
      const reviewerChecks = revPage.getByRole("region", { name: "Shared checks", exact: true });
      await expect(reviewerChecks).toContainText("H1 2026 SOC 2 Type II");
      await expect(reviewerChecks).toContainText("Exception noted");
      await expect(reviewerChecks).toContainText("1 follow-up awaiting operator");

      // 3. Operator sees the reviewer's exception and follow-up on /evidence?check=chk-1 and in My work.
      await opPage.goto(`/evidence?check=${sharedCheck.id}`);
      const reviewRegion = opPage.getByRole("region", { name: "Independent review", exact: true });
      await expect(reviewRegion).toContainText("Exception noted");
      await expect(reviewRegion).toContainText("Emergency deploy lacked ticket reference.");
      await expect(reviewRegion).toContainText("Provide the emergency change ticket for PR #42.");

      await opPage.goto("/my-work");
      await expect(opPage.getByText("H1 2026 SOC 2 Type II · Production change approval")).toBeVisible();
      await expect(opPage.getByRole("main").getByRole("listitem").getByText("Auditor follow-up")).toBeVisible();

      // Operator opens the engagement's Reviewer feedback ledger, checks Complete engagement warning counts,
      // sees visible View thread + Waiting on operator, and replies with reference + document attachment.
      await opPage.goto("/audits/engagements?engagement=eng-live-1&section=feedback");
      const ledger = opPage.getByRole("region", { name: "Reviewer feedback", exact: true });
      await expect(ledger).toContainText("Waiting on operator");
      await expect(ledger).toContainText("No corrective action yet");
      await ledger.getByRole("button", { name: `Actions for Exception noted on ${sharedCheck.title}`, exact: true }).click();
      await expect(opPage.getByRole("menuitem", { name: "Raise nonconformity", exact: true })).toBeVisible();
      await opPage.keyboard.press("Escape");

      await opPage.getByRole("button", { name: "More engagement actions" }).click();
      await opPage.getByRole("menuitem", { name: "Complete engagement", exact: true }).click();
      const completeDialog = opPage.getByRole("alertdialog", { name: "Complete H1 2026 SOC 2 Type II?" });
      await expect(completeDialog).toContainText("1 flagged item");
      await expect(completeDialog).toContainText("1 open follow-up");
      await completeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
      await expect(completeDialog).toHaveCount(0);

      await ledger.getByRole("button", { name: `View thread for ${sharedCheck.title}` }).click();
      const threadRegion = opPage.getByRole("region", { name: "Follow-up thread", exact: true });
      await expect(threadRegion).toContainText("Waiting on operator");

      await threadRegion.getByLabel("Operator response").fill("Approved under emergency ticket CHG-42; sign-off log attached.");
      await threadRegion.getByLabel(/^Supporting reference/).fill("https://tickets.example.com/CHG-42");
      await threadRegion.getByRole("combobox", { name: /^Attach evidence document/ }).click();
      await opPage.getByRole("option", { name: /SOC 2 Change Ticket Log/ }).click();
      await threadRegion.getByRole("button", { name: "Send response", exact: true }).click();
      // Wait on the replies list, not the region: the region's text also holds the composer's typed value.
      const replies = threadRegion.getByRole("list", { name: "Follow-up replies" });
      await expect(replies).toContainText("Approved under emergency ticket CHG-42; sign-off log attached.");

      // Post a second operator reply so chronological ordering is proved across >= 2 replies.
      await threadRegion.getByLabel("Operator response").fill("Second clarification: deployment log verified by SRE.");
      await threadRegion.getByRole("button", { name: "Send response", exact: true }).click();
      await expect(replies).toContainText("Second clarification: deployment log verified by SRE.");

      // Operator immediately sees Waiting on reviewer, oldest-first order across both replies, reference link, and attachment link.
      await expect(threadRegion).toContainText("Waiting on reviewer");
      await expect(threadRegion.getByRole("link", { name: "https://tickets.example.com/CHG-42" })).toBeVisible();
      await expect(threadRegion.getByRole("link", { name: /SOC 2 Change Ticket Log/ })).toBeVisible();
      const opThreadText = await threadRegion.innerText();
      const opPromptIdx = opThreadText.indexOf("Provide the emergency change ticket for PR #42.");
      const opFirstIdx = opThreadText.indexOf("Approved under emergency ticket CHG-42; sign-off log attached.");
      const opSecondIdx = opThreadText.indexOf("Second clarification: deployment log verified by SRE.");
      expect(opPromptIdx).toBeGreaterThanOrEqual(0);
      expect(opPromptIdx).toBeLessThan(opFirstIdx);
      expect(opFirstIdx).toBeLessThan(opSecondIdx);

      // 4. Reviewer sees the updated turn state on /audits/engagements and inside the thread, oldest first across both replies.
      await revPage.goto("/audits/engagements");
      await expect(revPage.getByRole("region", { name: "Your engagements" })).toContainText("1 answered follow-up");
      await expect(revPage.getByRole("region", { name: "Your engagements" })).toContainText("30 Jun 2026");

      await revPage.goto("/audits/engagements?engagement=eng-live-1&section=feedback");
      const revLedger = revPage.getByRole("region", { name: "Reviewer feedback", exact: true });
      await expect(revLedger).toContainText("Waiting on reviewer");
      await revLedger.getByRole("button", { name: `View thread for ${sharedCheck.title}` }).first().click();

      const revThread = revPage.getByRole("region", { name: "Follow-up thread", exact: true });
      await expect(revThread).toContainText("Waiting on reviewer");
      await expect(revThread.getByRole("link", { name: "https://tickets.example.com/CHG-42" })).toBeVisible();
      await expect(revThread.getByRole("link", { name: /SOC 2 Change Ticket Log/ })).toBeVisible();
      const revThreadText = await revThread.innerText();
      const revPromptIdx = revThreadText.indexOf("Provide the emergency change ticket for PR #42.");
      const revFirstIdx = revThreadText.indexOf("Approved under emergency ticket CHG-42; sign-off log attached.");
      const revSecondIdx = revThreadText.indexOf("Second clarification: deployment log verified by SRE.");
      expect(revPromptIdx).toBeGreaterThanOrEqual(0);
      expect(revPromptIdx).toBeLessThan(revFirstIdx);
      expect(revFirstIdx).toBeLessThan(revSecondIdx);

      // Record-level 403 on Resolve follow-up renders inline without resetting the session.
      world.resolutionErrorCode = "audit_record_withdrawn";
      const revSessionsBeforeResolve403 = world.reviewerSessionChecks;
      const withdrawnResolveResponse = revPage.waitForResponse(
        (res) => res.url().includes("/api/audit-engagements/eng-live-1/feedback")
          && res.request().method() === "POST"
          && res.status() === 403,
      );
      await revThread.getByRole("button", { name: "Resolve follow-up", exact: true }).click();
      await withdrawnResolveResponse;
      await expect(revThread.getByText("Access to this record has been withdrawn.", { exact: true })).toBeVisible();
      await expect(revThread).toBeVisible();
      expect(world.reviewerSessionChecks).toBe(revSessionsBeforeResolve403);

      world.resolutionErrorCode = "unredacted_export_restricted";
      const restrictedResolveResponse = revPage.waitForResponse(
        (res) => res.url().includes("/api/audit-engagements/eng-live-1/feedback")
          && res.request().method() === "POST"
          && res.status() === 403,
      );
      await revThread.getByRole("button", { name: "Resolve follow-up", exact: true }).click();
      await restrictedResolveResponse;
      await expect(
        revThread.getByText("This engagement requires a redacted copy before resolving this follow-up.", { exact: true }),
      ).toBeVisible();
      await expect(revThread).toBeVisible();
      expect(world.reviewerSessionChecks).toBe(revSessionsBeforeResolve403);
      world.resolutionErrorCode = null;

      await revThread.getByRole("button", { name: "Back to feedback", exact: true }).click();
      await expect(revThread).toHaveCount(0);

      // A real session 403 (role_not_allowed) on Resolve follow-up still routes through onAuthFailure -> View unavailable.
      await revLedger.getByRole("button", { name: `View thread for ${sharedCheck.title}` }).first().click();
      await expect(revThread).toBeVisible();
      world.resolutionErrorCode = "role_not_allowed";
      const revSessionsBeforeRoleResolve = world.reviewerSessionChecks;
      const roleResolveResponse = revPage.waitForResponse(
        (res) => res.url().includes("/api/audit-engagements/eng-live-1/feedback")
          && res.request().method() === "POST"
          && res.status() === 403,
      );
      const roleSessionRevalidation = revPage.waitForResponse(
        (res) => new URL(res.url()).pathname === "/api/session" && res.status() === 200,
      );
      await revThread.getByRole("button", { name: "Resolve follow-up", exact: true }).click();
      await Promise.all([roleResolveResponse, roleSessionRevalidation]);
      await expect(revPage.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      expect(world.reviewerSessionChecks).toBeGreaterThan(revSessionsBeforeRoleResolve);
      world.resolutionErrorCode = null;
    } finally {
      await operatorContext.close();
      await reviewerContext.close();
    }
  },
);

test(
  "reviewer /evidence?check= stays scoped without /api/checks calls, handles redacted/withdrawn checks and mid-session 403 inline",
  async ({ page }) => {
    const legacyCheckRequests: string[] = [];
    const revisionRequests: string[] = [];
    let sessionChecks = 0;
    let triggerMidSession403 = false;

    const redactedDigest = `sha256:${"c".repeat(64)}`;
    const withdrawnDigest = `sha256:${"d".repeat(64)}`;
    const liveDigest = `sha256:${"e".repeat(64)}`;
    const restrictedDigest = `sha256:${"f".repeat(64)}`;
    const forbiddenDigest = `sha256:${"1".repeat(64)}`;
    const redactionSummary = {
      id: "red-1",
      originalDigest: digestA,
      redactedDigest,
      redactedFields: ["repository"],
      reason: "Mask internal repository name.",
      createdAt: "2026-06-20T10:00:00Z",
    };

    await page.route("**/api/session", (route) => {
      sessionChecks += 1;
      return route.fulfill({ json: reviewer });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/overview", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          total: 0,
          passed: 0,
          failed: 0,
          insufficientEvidence: 0,
          tenantCount: 0,
          repositoryCount: 0,
          latestCheckedAt: null,
          recentChecks: [],
        },
      }),
    );
    await routeChecks(page, (route) => {
      const pathname = new URL(route.request().url()).pathname;
      if (pathname.startsWith("/api/checks/")) {
        legacyCheckRequests.push(pathname);
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      }
      return route.fulfill({ json: { access: reviewer, checks: [], nextCursor: null } });
    });
    await page.route((url) => url.pathname === "/api/audit-engagements", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          engagements: [{
            id: "eng-scoped",
            workspaceId: reviewer.workspaceId,
            title: "Scoped Security Audit",
            ...releasedTeam,
            state: "released",
            accessStartsOn: "2026-01-01",
            accessEndsOn: "2026-12-31",
            releasedAt: "2026-01-01T00:00:00Z",
            reviewItems: 3,
            itemsToReview: 2,
            openFollowUps: 0,
            createdByMemberId: operator.memberId,
            periodFrom: "2026-01-01",
            periodUntil: "2026-07-01",
            periodState: "in_progress",
            createdAt: "2026-01-01T00:00:00Z",
          }],
          nextAfter: null,
        },
      }),
    );
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-scoped", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          engagement: {
            id: "eng-scoped",
            workspaceId: reviewer.workspaceId,
            title: "Scoped Security Audit",
            ...releasedTeam,
            state: "released",
            accessStartsOn: "2026-01-01",
            accessEndsOn: "2026-12-31",
            releasedAt: "2026-01-01T00:00:00Z",
            reviewItems: 3,
            itemsToReview: 2,
            openFollowUps: 0,
            createdByMemberId: operator.memberId,
            periodFrom: "2026-01-01",
            periodUntil: "2026-07-01",
            periodState: "in_progress",
            createdAt: "2026-01-01T00:00:00Z",
          },
          selections: [
            {
              kind: "check",
              checkId: "chk-redacted",
              evidenceRevisionDigest: digestA,
              title: "Redacted change review",
              status: "passed",
              repository: "redacted",
              checkedAt: "2026-03-14T10:15:00Z",
              redacted: true,
              redaction: redactionSummary,
              originalDigest: digestA,
            },
            {
              kind: "check",
              checkId: "chk-withdrawn",
              evidenceRevisionDigest: withdrawnDigest,
              title: "[Withdrawn]",
              withdrawnAt: "2026-06-20T12:00:00Z",
              withdrawnReason: "Replaced by Q2 sample.",
            },
            {
              kind: "check",
              checkId: "chk-live",
              evidenceRevisionDigest: liveDigest,
              title: "Live check withdrawn mid-session",
              status: "passed",
              repository: "northwind/payments",
              checkedAt: "2026-03-14T10:15:00Z",
            },
            {
              kind: "check",
              checkId: "chk-restricted",
              evidenceRevisionDigest: restrictedDigest,
              title: "Live check restricted mid-session",
              status: "passed",
              repository: "northwind/payments",
              checkedAt: "2026-03-14T10:15:00Z",
            },
            {
              kind: "check",
              checkId: "chk-forbidden",
              evidenceRevisionDigest: forbiddenDigest,
              title: "Live check role refused",
              status: "passed",
              repository: "northwind/payments",
              checkedAt: "2026-03-14T10:15:00Z",
            },
          ],
        },
      }),
    );
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-scoped/feedback", (route) =>
      route.fulfill({ json: { access: reviewer, entries: [], followUpStates: {}, nextBefore: null } }),
    );
    await page.route("**/api/audit-engagements/eng-scoped/checks/*/revisions/*", (route) => {
      const pathname = new URL(route.request().url()).pathname;
      revisionRequests.push(pathname);
      if (pathname.includes("/chk-live/") && triggerMidSession403) {
        return route.fulfill({ status: 403, json: { error: "audit_record_withdrawn" } });
      }
      if (pathname.includes("/chk-restricted/")) {
        return route.fulfill({ status: 403, json: { error: "unredacted_export_restricted" } });
      }
      if (pathname.includes("/chk-forbidden/")) {
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      }
      if (pathname.includes("/chk-redacted/")) {
        return route.fulfill({
          json: {
            access: reviewer,
            evidenceRevisionDigest: redactedDigest,
            originalDigest: digestA,
            redacted: true,
            redaction: redactionSummary,
            captureDigest: null,
            evidence: { ...sharedCheck, id: "chk-redacted", title: "Redacted change review", repository: "[REDACTED]" },
            exception: null,
            coveredBy: null,
          },
        });
      }
      return route.fulfill({
        json: {
          access: reviewer,
          evidenceRevisionDigest: liveDigest,
          captureDigest: null,
          evidence: { ...sharedCheck, id: "chk-live", title: "Live check withdrawn mid-session" },
          exception: null,
          coveredBy: null,
        },
      });
    });

    // 1. Direct URL to redacted shared check makes zero /api/checks/* calls and shows redacted copy.
    await page.goto("/evidence?check=chk-redacted");
    await expect(page.getByRole("heading", { name: "Redacted change review" })).toBeVisible();
    await expect(page.getByText(/Redacted copy/i)).toBeVisible();
    expect(legacyCheckRequests).toEqual([]);

    // 2. Direct URL to withdrawn shared check makes zero /api/checks/* or /revisions/ calls and shows inline refusal.
    const revCallsBeforeWithdrawn = revisionRequests.length;
    await page.goto("/evidence?check=chk-withdrawn");
    await expect(page.getByRole("heading", { name: "Withdrawn check" })).toBeVisible();
    await expect(page.getByText(/Reviewer access to this record has ended/i)).toBeVisible();
    expect(legacyCheckRequests).toEqual([]);
    expect(revisionRequests.slice(revCallsBeforeWithdrawn).some((p) => p.includes("chk-withdrawn"))).toBe(false);

    // 3. Mid-session 403 audit_record_withdrawn renders inline without resetting session or calling /api/session again.
    triggerMidSession403 = true;
    const sessionsBefore403 = sessionChecks;
    const withdrawnResponse = page.waitForResponse(
      (res) => res.url().includes("/chk-live/revisions/") && res.status() === 403,
    );
    await page.getByRole("link", { name: "Live check withdrawn mid-session" }).click();
    await withdrawnResponse;
    await expect(page.getByRole("alert").getByText("Access to this record has been withdrawn", { exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Shared checks", exact: true })).toBeVisible();
    expect(sessionChecks).toBe(sessionsBefore403);
    expect(legacyCheckRequests).toEqual([]);

    // 4. Mid-session 403 unredacted_export_restricted renders inline without resetting session or calling /api/session again.
    const sessionsBeforeRestricted = sessionChecks;
    const restrictedResponse = page.waitForResponse(
      (res) => res.url().includes("/chk-restricted/revisions/") && res.status() === 403,
    );
    await page.getByRole("link", { name: "Live check restricted mid-session" }).click();
    await restrictedResponse;
    await expect(
      page.getByRole("alert").getByText(
        "This engagement restricts connector check receipts to redacted copies, and no redacted copy is available for this check yet",
        { exact: true },
      ),
    ).toBeVisible();
    await expect(page.getByRole("heading", { name: "Shared checks", exact: true })).toBeVisible();
    expect(sessionChecks).toBe(sessionsBeforeRestricted);
    expect(legacyCheckRequests).toEqual([]);

    // 5. Real session 403 (role_not_allowed) still triggers the refusal view and session revalidation.
    const sessionsBeforeRoleRefusal = sessionChecks;
    const roleRefusalResponse = page.waitForResponse(
      (res) => res.url().includes("/chk-forbidden/revisions/") && res.status() === 403,
    );
    const sessionRevalidation = page.waitForResponse(
      (res) => new URL(res.url()).pathname === "/api/session" && res.status() === 200,
    );
    await page.getByRole("link", { name: "Live check role refused" }).click();
    await Promise.all([roleRefusalResponse, sessionRevalidation]);
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Shared checks", exact: true })).toHaveCount(0);
    expect(sessionChecks).toBeGreaterThan(sessionsBeforeRoleRefusal);
    expect(legacyCheckRequests).toEqual([]);
  },
);

test(
  "ReviewerSharedEvidence disambiguates duplicate checks across engagements, pages feedback, and shows PageFailure on 500",
  async ({ page }) => {
    let failDetails = false;

    await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/overview", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          total: 0,
          passed: 0,
          failed: 0,
          insufficientEvidence: 0,
          tenantCount: 0,
          repositoryCount: 0,
          latestCheckedAt: null,
          recentChecks: [],
        },
      }),
    );
    await routeChecks(page, (route) =>
      route.fulfill({ json: { access: reviewer, checks: [], nextCursor: null } }),
    );
    const makeEngagement = (id: string, title: string) => ({
      id,
      workspaceId: reviewer.workspaceId,
      title,
      ...releasedTeam,
      state: "in_review",
      accessStartsOn: "2026-01-01",
      accessEndsOn: "2026-12-31",
      releasedAt: "2026-01-01T00:00:00Z",
      reviewItems: 1,
      itemsToReview: 0,
      openFollowUps: 1,
      createdByMemberId: operator.memberId,
      periodFrom: "2026-01-01",
      periodUntil: "2026-07-01",
      periodState: "in_progress",
      createdAt: "2026-01-01T00:00:00Z",
    });
    const engA = makeEngagement("eng-a", "H1 2026 SOC 2 Type II");
    const engB = makeEngagement("eng-b", "Q2 ISO 27001 Surveillance");

    await page.route((url) => url.pathname === "/api/audit-engagements", (route) =>
      route.fulfill({ json: { access: reviewer, engagements: [engA, engB], nextAfter: null } }),
    );
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-a", (route) => {
      if (failDetails) return route.fulfill({ status: 500, json: { error: "internal" } });
      return route.fulfill({
        json: {
          access: reviewer,
          engagement: engA,
          selections: [{
            kind: "check",
            checkId: sharedCheck.id,
            evidenceRevisionDigest: digestA,
            title: sharedCheck.title,
            status: sharedCheck.status,
            repository: sharedCheck.repository,
            checkedAt: sharedCheck.checkedAt,
          }],
        },
      });
    });
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-b", (route) => {
      if (failDetails) return route.fulfill({ status: 500, json: { error: "internal" } });
      return route.fulfill({
        json: {
          access: reviewer,
          engagement: engB,
          selections: [{
            kind: "check",
            checkId: sharedCheck.id,
            evidenceRevisionDigest: digestA,
            title: sharedCheck.title,
            status: sharedCheck.status,
            repository: sharedCheck.repository,
            checkedAt: sharedCheck.checkedAt,
          }],
        },
      });
    });
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-a/feedback", (route) =>
      route.fulfill({ json: { access: reviewer, entries: [], followUpStates: {}, nextBefore: null } }),
    );
    await page.route((url) => url.pathname === "/api/audit-engagements/eng-b/feedback", (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      if (!before) {
        return route.fulfill({
          json: {
            access: reviewer,
            entries: [],
            followUpStates: { "fu-page-2": "waiting_on_operator" },
            nextBefore: "cursor-page-2",
          },
        });
      }
      return route.fulfill({
        json: {
          access: reviewer,
          entries: [{
            id: "fu-page-2",
            selection: { kind: "check", checkId: sharedCheck.id, evidenceRevisionDigest: digestA },
            kind: "follow_up",
            message: "Page-two ISO follow-up prompt.",
            authorMemberId: reviewer.memberId,
            authorRole: "reviewer",
            authorDisplayName: "Marco Ruiz",
            author: person(reviewer.memberId, "Marco Ruiz"),
            recordedAt: "2026-06-20T10:00:00Z",
          }],
          followUpStates: { "fu-page-2": "waiting_on_operator" },
          nextBefore: null,
        },
      });
    });
    await page.route("**/api/audit-engagements/*/checks/chk-1/revisions/*", (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          evidenceRevisionDigest: digestA,
          captureDigest: null,
          evidence: sharedCheck,
          exception: null,
          coveredBy: null,
        },
      }),
    );

    // 1. Clicking the second engagement's duplicate check switches to eng-b and loads page-2 feedback.
    await page.goto("/evidence");
    await expect(page.getByRole("link", { name: "Open in engagement" })).toHaveAttribute(
      "href",
      /engagement=eng-a/,
    );

    const sharedChecksRegion = page.getByRole("region", { name: "Shared checks", exact: true });
    await expect(sharedChecksRegion).toContainText("H1 2026 SOC 2 Type II");
    await expect(sharedChecksRegion).toContainText("Q2 ISO 27001 Surveillance");
    await sharedChecksRegion.getByRole("link", { name: sharedCheck.title }).nth(1).click();
    await expect(page.getByRole("link", { name: "Open in engagement" })).toHaveAttribute(
      "href",
      /engagement=eng-b/,
    );
    await expect(page.getByText("Page-two ISO follow-up prompt.")).toBeVisible();

    // 2. HTTP 500 on engagement detail renders PageFailure instead of empty "No checks yet".
    failDetails = true;
    await page.goto("/evidence");
    await expect(page.getByText("Could not load shared checks")).toBeVisible();
    await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(page.getByText("No checks yet")).toHaveCount(0);
  },
);
