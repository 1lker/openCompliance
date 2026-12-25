import type { Page, Route } from "@playwright/test";
import { mockPeriodPreview } from "../periodPreviewMock";
import { releasedTeam } from "./auditTeam";
import { routeChecks } from "./checkRoutes";
import { changePolicy, routeAssuranceChoices, routeContinuity } from "./engagementAssurance";
import { checkCandidate, policyCandidate, routeEvidenceCandidates } from "./evidenceCandidates";

export const operator = { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" as const };
export const priya = { workspaceId: "northwind", memberId: "priya-shah", role: "reviewer" as const };
export const mina = { workspaceId: "northwind", memberId: "mina-kaya", role: "reviewer" as const };
export const digest = `sha256:${"4e".repeat(32)}`;

export const check = {
  id: "check-1",
  title: "Production change approval",
  description: "Every production merge has an independent approval.",
  repository: "northwind/payments-api",
  checkedAt: "2026-11-12T10:15:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [{
    id: "obs-1", label: "Independent review", detail: "Approved by a second engineer before merge.",
    recordedAt: "2026-11-12T10:10:00Z", source: "GitHub review #101",
  }],
} as const;

export function memberRow(memberId: string, displayName: string, contactEmail: string, role = "reviewer") {
  return {
    memberId, displayName, contactEmail, role, deactivatedAt: null, identityLinked: true,
    codeExpiresAt: null, invitationIssued: true, lastSignedInAt: "2026-11-30T09:00:00Z", exampleRoster: false, standing: "active" as const,
  };
}

export function reviewerRecord(memberId: string, displayName: string, extra: Record<string, unknown> = {}) {
  return {
    memberId, displayName, lead: false, invitedAt: "2026-12-01T09:00:00Z", invitedByMemberId: operator.memberId,
    invitedByDisplayName: "Ilker Yoru", removedAt: null, removedByDisplayName: null, signedIn: true, ...extra,
  };
}

export function engagementRecord(extra: Record<string, unknown> = {}) {
  return {
    id: "eng-1", workspaceId: "northwind", title: "FY2026 SOC 2 Type II", periodFrom: "2026-01-01", periodUntil: "2027-01-01",
    createdByMemberId: operator.memberId, createdAt: "2026-12-01T08:30:00Z", periodState: "in_progress",
    revokedAt: null, revokedByMemberId: null,
    ...releasedTeam,
    createdByDisplayName: "Ilker Yoru",
    state: "draft", releasedAt: null, accessStartsOn: "2027-01-04", accessEndsOn: "2027-03-31",
    activeReviewers: 2, removedReviewers: 0, reviewItems: 1, itemsToReview: 1,
    ...extra,
  };
}

export type TeamWorld = {
  engagements: Array<Record<string, unknown>>;
  reviewers: Record<string, Array<Record<string, unknown>>>;
  writes: Array<{ path: string; body: Record<string, unknown> }>;
};

/** An operator's Northwind workspace with audit engagements and the audit team routes, kept in `world`. */
export async function mockOperatorWorld(page: Page, world: TeamWorld) {
  await mockPeriodPreview(page, { "check-1": { date: "2026-11-12", kind: "checked" }, "7": { date: "2026-03-01", kind: "in_force" } });
  await routeAssuranceChoices(page, operator);
  await routeContinuity(page, operator);
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      totals: { needsAction: 0, active: 4, deactivated: 0 },
      members: [
        memberRow(operator.memberId, "Ilker Yoru", "ilker@northwind.example", "operator"),
        memberRow(priya.memberId, "Priya Shah", "priya.shah@halden.example"),
        memberRow(mina.memberId, "Mina Kaya", "mina.kaya@halden.example"),
        memberRow("daniel-okafor", "Daniel Okafor", "daniel.okafor@halden.example"),
      ],
    },
  }));
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [check], access: operator } }));
  // The reviewer directory the pickers read; registered last, so it answers before the engagement routes.
  const reviewerDirectory = (route: Route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      reviewers: [
        { memberId: priya.memberId, displayName: "Priya Shah", contactEmail: "priya.shah@halden.example" },
        { memberId: mina.memberId, displayName: "Mina Kaya", contactEmail: "mina.kaya@halden.example" },
        { memberId: "daniel-okafor", displayName: "Daniel Okafor", contactEmail: "daniel.okafor@halden.example" },
      ],
    },
  });
  await routeEvidenceCandidates(page, operator, [checkCandidate(check), policyCandidate(changePolicy)]);
  await page.route("**/api/checks/check-1/review", (route) => route.fulfill({
    json: {
      workspaceId: "northwind", memberId: operator.memberId, role: "operator", checkId: "check-1",
      evidenceRevisionDigest: digest, disposition: "pending_review", currentDisposition: null,
      dispositionHistory: [], followUps: [], evidence: check,
    },
  }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route(/\/api\/documents(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, documents: [], limits: null, nextBefore: null, total: 0 },
  }));
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      world.writes.push({ path: "/api/audit-engagements", body });
      const created = engagementRecord({
        id: "eng-new", title: body.title, periodFrom: body.periodFrom, periodUntil: body.periodUntil,
        assuranceType: body.assuranceType, lifecycle: "planned",
        accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn, activeReviewers: body.reviewerMemberId ? 1 : 0,
      });
      world.engagements.unshift(created);
      world.reviewers["eng-new"] = [];
      return route.fulfill({ status: 201, json: created });
    }
    return route.fulfill({ json: { access: operator, engagements: world.engagements, nextAfter: null } });
  });
  await page.route(/\/api\/audit-engagements\/eng-[a-z0-9-]+$/, (route) => {
    const id = new URL(route.request().url()).pathname.split("/").pop()!;
    const engagement = world.engagements.find((candidate) => candidate.id === id);
    if (!engagement) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: operator, engagement, reviewers: world.reviewers[id] ?? [],
        selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digest, title: check.title }],
      },
    });
  });
  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (route) => route.fulfill({
    json: { access: operator, evidenceRevisionDigest: digest, captureDigest: null, evidence: check, exception: null, coveredBy: null, basis: { ruleId: null, peopleList: null, applicability: null, leftOut: [] } },
  }));
  await page.route("**/api/audit-engagements/*/feedback*", (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  const command = async (route: Route) => {
    const url = new URL(route.request().url());
    const parts = url.pathname.split("/");
    const id = parts[3]!;
    const body = route.request().postDataJSON() as Record<string, unknown>;
    world.writes.push({ path: url.pathname, body });
    const engagement = world.engagements.find((candidate) => candidate.id === id)!;
    const action = parts.slice(4).join("/");
    if (action === "release") {
      // The server judges the state on its own date, 4 Dec 2026 here: a window that starts later is scheduled.
      const scheduled = typeof engagement.accessStartsOn === "string" && engagement.accessStartsOn > "2026-12-04";
      Object.assign(engagement, { state: scheduled ? "access_scheduled" : "released", releasedAt: "2026-12-04T09:00:00Z" });
    }
    if (action === "complete") Object.assign(engagement, { state: "completed", completedAt: "2026-12-04T10:00:00Z" });
    if (action === "reopen") Object.assign(engagement, { state: "released", completedAt: null });
    if (action === "access") Object.assign(engagement, { accessEndsOn: body.accessEndsOn });
    if (action === "reviewers") {
      const person = body.person as Record<string, string>;
      const reviewer = person.kind === "new"
        ? reviewerRecord(person.newMemberId!, person.displayName!, { signedIn: false, lead: Boolean(body.lead) })
        : reviewerRecord(person.memberId!, "Daniel Okafor", { lead: Boolean(body.lead) });
      world.reviewers[id] = [...(world.reviewers[id] ?? []), reviewer];
      engagement.activeReviewers = Number(engagement.activeReviewers) + 1;
      return route.fulfill({
        json: {
          access: operator, reviewer,
          accessCode: person.kind === "new" ? { code: "ab".repeat(32), expiresAt: "2026-12-11T09:00:00Z" } : null,
        },
      });
    }
    if (action.startsWith("reviewers/") && action.endsWith("/remove")) {
      const memberId = parts[5]!;
      const reviewer = world.reviewers[id]!.find((candidate) => candidate.memberId === memberId)!;
      Object.assign(reviewer, { removedAt: "2026-12-04T09:30:00Z", removedByDisplayName: "Ilker Yoru" });
      engagement.activeReviewers = Number(engagement.activeReviewers) - 1;
      engagement.removedReviewers = Number(engagement.removedReviewers) + 1;
      return route.fulfill({ json: reviewer });
    }
    return route.fulfill({ json: engagement });
  };
  await page.route("**/api/audit-engagements/*/release", command);
  await page.route("**/api/audit-engagements/*/complete", command);
  await page.route("**/api/audit-engagements/*/reopen", command);
  await page.route("**/api/audit-engagements/*/access", command);
  await page.route("**/api/audit-engagements/*/reviewers", command);
  await page.route("**/api/audit-engagements/*/reviewers/*/remove", command);
  await page.route("**/api/audit-engagements/reviewers*", reviewerDirectory);
}

/** The default Northwind world: one draft engagement with Priya Shah as lead and Mina Kaya not yet signed in. */
export function northwindWorld(): TeamWorld {
  return {
    engagements: [
      engagementRecord(),
      engagementRecord({
        id: "eng-2", title: "ISO 27001 surveillance audit", periodFrom: "2026-04-01", periodUntil: "2026-10-01",
        periodState: "ended", state: "completed", completedAt: "2026-11-20T15:00:00Z", activeReviewers: 1, removedReviewers: 1,
        accessStartsOn: "2026-10-05", accessEndsOn: "2026-11-20",
      }),
    ],
    reviewers: {
      "eng-1": [
        reviewerRecord(priya.memberId, "Priya Shah", { lead: true }),
        reviewerRecord(mina.memberId, "Mina Kaya", { signedIn: false }),
      ],
      "eng-2": [
        reviewerRecord(priya.memberId, "Priya Shah", { lead: true }),
        reviewerRecord(mina.memberId, "Mina Kaya", { removedAt: "2026-10-20T11:00:00Z", removedByDisplayName: "Ilker Yoru" }),
      ],
    },
    writes: [],
  };
}

/** A reviewer's engagements as the API lists them for Priya Shah. */
export function reviewerEngagements(count: 1 | 2) {
  const first = engagementRecord({
    state: "in_review", releasedAt: "2026-12-02T09:00:00Z", invitedByDisplayName: "Ilker Yoru", reviewItems: 14, itemsToReview: 12,
  });
  const second = engagementRecord({
    id: "eng-3", title: "PCI DSS readiness review", periodFrom: "2026-07-01", periodUntil: "2026-10-01", periodState: "ended",
    state: "released", releasedAt: "2026-11-28T09:00:00Z", invitedByDisplayName: "Ilker Yoru", reviewItems: 3, itemsToReview: 3,
    accessStartsOn: "2026-12-01", accessEndsOn: "2027-01-15",
  });
  return count === 1 ? [first] : [first, second];
}

export async function mockReviewerWorld(page: Page, engagements: Array<Record<string, unknown>>) {
  await page.route("**/api/session", (route) => route.fulfill({ json: priya }));
  await routeContinuity(page, priya);
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [check], access: priya } }));
  await page.route("**/api/overview*", (route) => route.fulfill({
    json: {
      access: priya, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0,
      latestCheckedAt: null, recentChecks: [],
    },
  }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({
    json: { access: priya, engagements, nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-[a-z0-9-]+$/, (route) => {
    const id = new URL(route.request().url()).pathname.split("/").pop()!;
    const engagement = engagements.find((candidate) => candidate.id === id);
    if (!engagement) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({
      json: {
        access: priya, engagement,
        reviewers: [reviewerRecord(priya.memberId, "Priya Shah", { lead: true }), reviewerRecord(mina.memberId, "Mina Kaya")],
        selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digest, title: check.title }],
      },
    });
  });
  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (route) => route.fulfill({
    json: { access: priya, evidenceRevisionDigest: digest, captureDigest: null, evidence: check, exception: null, coveredBy: null, basis: { ruleId: null, peopleList: null, applicability: null, leftOut: [] } },
  }));
  await page.route("**/api/audit-engagements/*/feedback*", (route) => route.fulfill({
    json: { access: priya, entries: [], nextBefore: null },
  }));
}
