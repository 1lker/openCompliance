import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { checkCandidate, openCheckPicker, routeEvidenceCandidates } from "./support/engagementPicker";
import { person } from "./support/people";

type Link = components["schemas"]["EvidenceLink"];
type Summary = components["schemas"]["CheckSummary"];
type SelfReported = components["schemas"]["SelfReportedSource"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person(operator.memberId, "Priya Shah");
const daniel = person(reviewer.memberId, "Daniel Okafor");

const source: SelfReported = {
  ruleId: "backups.restore-tested", ruleTitle: "Backup restore tested", tokenName: "Backup script",
  coverage: "complete", coverageReason: null,
};

/** A check a script reported: its subject is the host it checked, and it was not applicable there. */
const scripted: Check = {
  id: "custom-1", title: "Backup restore tested", description: "A backup was restored into a scratch instance.",
  repository: "billing-db", checkedAt: "2026-12-06T04:00:00Z", status: "not_applicable",
  rule: "The restore finished and every table was read.",
  observations: [{
    id: "1", label: "Restore", detail: "No production database is in scope on this host.",
    recordedAt: "2026-12-06T04:00:00Z", source: "Self-reported through the API token Backup script",
  }],
  selfReported: source,
};
/** A connector check, which carries no self-reported source. */
const connector: Check = {
  id: "check-9", title: "Deployment review", description: "Compare review and deployment times.",
  repository: "example/dispatch", checkedAt: "2026-12-05T04:00:00Z", status: "passed",
  rule: "An independent approval must precede production deployment.", observations: [],
};

const control: Control = {
  id: "12", title: "Approve production deployments", objective: "Capture an independent review of each production change.",
  scope: "Production repositories", ownerMemberId: operator.memberId, ownerActive: true,
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-02-12",
  createdByMemberId: operator.memberId, createdAt: "2026-12-01T01:00:00Z",
  revision: 1, revisedByMemberId: operator.memberId, revisedAt: "2026-12-01T01:00:00Z",
};

const currentDigest = `sha256:${"a".repeat(64)}`;
const earlierDigest = `sha256:${"b".repeat(64)}`;

function summaryOf({ id, title, repository, checkedAt, status, selfReported }: Check): Summary {
  return { id, title, repository, checkedAt, status, ...(selfReported ? { selfReported } : {}) };
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
    return `{${entries.map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** The revision digest a receipt carries: the server derives it from the workspace and the evidence. */
function receiptDigest(workspaceId: string, evidence: Check): string {
  const tuple = `[${JSON.stringify(workspaceId)},${canonicalJson(evidence)},null]`;
  return `sha256:${createHash("sha256").update(`oc-check-revision-v1\0${tuple}`).digest("hex")}`;
}

function reviewOf(access: WorkspaceAccess, evidence: Check, extra: Partial<ReviewResponse> = {}): ReviewResponse {
  return {
    ...access, checkId: evidence.id, evidenceRevisionDigest: currentDigest, disposition: "pending_review",
    currentDisposition: null, dispositionHistory: [], followUps: [], evidence, ...extra,
  };
}

async function signIn(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function routeControls(page: Page) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [control], nextBefore: null, hasMore: false, owners: [] },
  }));
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, revisions: [control], nextBefore: null },
  }));
  await page.route("**/api/controls/*/evidence-items*", (route) => route.fulfill({
    json: { access: operator, items: [], nextAfter: null },
  }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) => route.fulfill({
    json: { access: operator, version: 1, changes: [] },
  }));
  await page.route("**/api/controls/*/evidence-requests*", (route) => route.fulfill({
    json: { access: operator, requests: [], nextBefore: null },
  }));
  await page.route("**/api/controls/*/manual-evidence*", (route) => route.fulfill({
    json: { access: operator, evidence: [], nextBefore: null },
  }));
  await page.route("**/api/controls/*/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [], nextBefore: null },
  }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) => route.fulfill({
    json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null },
  }));
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: operator, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
}

async function showLinks(page: Page) {
  await page.goto(`/controls/${control.id}`);
  const region = page.getByRole("region", { name: "Linked evidence" });
  await expect(region).toBeVisible();
  return region;
}

// A check a script reported, not applicable among the choices of Link evidence, is offered and confirmed by subject and token.
test("Link evidence offers a self-reported check that was not applicable and confirms it by subject and token", async ({ page }) => {
  await signIn(page, operator);
  await routeControls(page);
  await page.route("**/api/check-summaries?*", (route) => route.fulfill({
    json: { access: operator, checks: [summaryOf(scripted), summaryOf(connector)], nextCursor: null },
  }));
  await page.route(`**/api/checks/${scripted.id}/review`, (route) => route.fulfill({ json: reviewOf(operator, scripted) }));
  await page.route(/\/api\/controls\/12\/evidence-links(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, links: [], nextBefore: null },
  }));

  const links = await showLinks(page);
  await links.getByRole("button", { name: "Link evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Link evidence", exact: true });
  const choice = drawer.getByRole("button", { name: new RegExp(scripted.title) });
  await expect(choice).toBeVisible();
  await expect(choice).toContainText("billing-db");
  await expect(choice).toContainText("Self-reported");
  await expect(drawer.getByRole("button", { name: new RegExp(connector.title) })).not.toContainText("Self-reported");

  await choice.click();
  await expect(drawer.getByText("Confirm linked evidence")).toBeVisible();
  await expect(drawer.getByText("Not applicable", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Subject", { exact: true })).toBeVisible();
  await expect(drawer.getByText("billing-db")).toBeVisible();
  await expect(drawer.getByText("Backup script", { exact: true })).toBeVisible();
  await expect(drawer.getByText("Repository", { exact: true })).toHaveCount(0);
});

test("a pinned self-reported check is listed as self-reported and its receipt names the subject and token", async ({ page }) => {
  const digest = receiptDigest(operator.workspaceId, scripted);
  const link: Link = {
    id: "3", controlRevision: 1, checkId: scripted.id, checkTitle: scripted.title, result: scripted.status,
    checkedAt: scripted.checkedAt, evidenceRevisionDigest: digest, linkedAt: "2026-12-06T05:00:00Z",
    linkedByMemberId: operator.memberId, linkedBy: priya, selfReported: source,
  };
  const connectorLink: Link = {
    id: "2", controlRevision: 1, checkId: connector.id, checkTitle: connector.title, result: connector.status,
    checkedAt: connector.checkedAt, evidenceRevisionDigest: `sha256:${"c".repeat(64)}`, linkedAt: "2026-12-05T05:00:00Z",
    linkedByMemberId: operator.memberId, linkedBy: priya,
  };
  await signIn(page, operator);
  await routeControls(page);
  await page.route(/\/api\/controls\/12\/evidence-links(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, links: [link, connectorLink], nextBefore: null },
  }));
  await page.route(`**/api/checks/${scripted.id}/review/revisions/${encodeURIComponent(digest)}`, (route) => route.fulfill({
    json: { evidenceRevisionDigest: digest, evidence: scripted, captureDigest: null },
  }));

  const links = await showLinks(page);
  const row = links.getByRole("listitem").filter({ hasText: scripted.title });
  await expect(row).toContainText("Self-reported");
  await expect(links.getByRole("listitem").filter({ hasText: connector.title })).not.toContainText("Self-reported");

  await row.getByRole("button", { name: "Inspect receipt" }).click();
  const receipt = page.getByRole("dialog", { name: "Pinned evidence receipt", exact: true });
  await expect(receipt.getByText(scripted.title, { exact: true }).first()).toBeVisible();
  await expect(receipt.getByText("Subject", { exact: true })).toBeVisible();
  await expect(receipt.getByText("billing-db")).toBeVisible();
  await expect(receipt.getByText("Backup script", { exact: true })).toBeVisible();
  await expect(receipt.getByText("Repository", { exact: true })).toHaveCount(0);
});

test("a reviewer reads a self-reported check that was not applicable in the review and in a prior snapshot", async ({ page }) => {
  const prior = { ...scripted, checkedAt: "2026-12-05T04:00:00Z" } satisfies Check;
  const disposition = {
    id: "1", revisionNumber: 1, disposition: "accepted" as const, rationale: "Accepted the earlier report.",
    reviewerMemberId: reviewer.memberId, reviewer: daniel, evidenceRevisionDigest: earlierDigest,
    recordedAt: "2026-12-05T10:00:00Z",
  };
  await signIn(page, reviewer);
  await page.route("**/api/check-summaries*", (route) => route.fulfill({
    json: { access: reviewer, checks: [summaryOf(scripted)], nextCursor: null },
  }));
  await page.route(/\/api\/checks\/[^/?]+$/, (route) => route.fulfill({ json: { access: reviewer, check: scripted } }));
  await page.route(`**/api/checks/${scripted.id}/review`, (route) => route.fulfill({
    json: reviewOf(reviewer, scripted, { currentDisposition: disposition, dispositionHistory: [disposition] }),
  }));
  await page.route(`**/api/checks/${scripted.id}/review/revisions/${encodeURIComponent(earlierDigest)}`, (route) => route.fulfill({
    json: { evidenceRevisionDigest: earlierDigest, evidence: prior, captureDigest: null },
  }));

  await page.goto(`/?view=evidence&check=${scripted.id}`);
  const review = page.getByRole("region", { name: "Independent review", exact: true });
  await expect(review).toBeVisible();
  await review.getByRole("button", { name: "Inspect prior snapshot", exact: true }).click();
  const snapshot = review.getByRole("region", { name: "Historical evidence snapshot", exact: true });
  await expect(snapshot.getByText("Subject", { exact: true })).toBeVisible();
  await expect(snapshot.getByText("billing-db")).toBeVisible();
  await expect(snapshot.getByText("Backup script", { exact: true })).toBeVisible();
  await expect(snapshot.getByText("Repository", { exact: true })).toHaveCount(0);
});

test("an engagement lists a pinned self-reported check as self-reported and shows its subject and token", async ({ page }) => {
  const engagement = {
    id: "eng-1", workspaceId: reviewer.workspaceId, title: "December audit", ...releasedTeam,
    periodFrom: "2026-12-01", periodUntil: "2026-12-31", createdByMemberId: operator.memberId,
    createdAt: "2026-12-06T08:00:00Z", periodState: "in_progress", revokedAt: null, revokedByMemberId: null,
  };
  const pinnedScripted = {
    kind: "check", checkId: scripted.id, evidenceRevisionDigest: currentDigest, title: scripted.title, selfReported: source,
  } as const;
  const pinnedConnector = {
    kind: "check", checkId: connector.id, evidenceRevisionDigest: earlierDigest, title: connector.title,
  } as const;
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await routeContinuity(page, reviewer);
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: reviewer, engagements: [engagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [pinnedScripted, pinnedConnector] },
  }));
  await page.route(`**/api/audit-engagements/eng-1/checks/${scripted.id}/revisions/*`, (route) => route.fulfill({
    json: { access: reviewer, evidenceRevisionDigest: currentDigest, captureDigest: null, evidence: scripted, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto("/?view=engagements&engagement=eng-1");
  const selected = page.getByRole("region", { name: "Selected evidence (2)", exact: true });
  const scriptedRow = selected.getByRole("listitem").filter({ has: page.getByRole("link", { name: scripted.title, exact: true }) });
  const connectorRow = selected.getByRole("listitem").filter({ has: page.getByRole("link", { name: connector.title, exact: true }) });
  await expect(scriptedRow).toContainText("Self-reported");
  await expect(connectorRow).not.toContainText("Self-reported");
  await expect(page.getByRole("heading", { name: scripted.title, level: 2 })).toBeVisible();
  await expect(page.getByText("Subject", { exact: true })).toBeVisible();
  await expect(page.getByText("billing-db")).toBeVisible();
  await expect(page.getByText("Backup script", { exact: true })).toBeVisible();
  await expect(page.getByText("Repository", { exact: true })).toHaveCount(0);
});

test("the engagement check picker says a check was self-reported", async ({ page }) => {
  const passed = { ...scripted, status: "passed" } satisfies Check;
  await routeEvidenceCandidates(page, operator, [checkCandidate(passed), checkCandidate(connector)]);
  await openCheckPicker(page, [passed.id, connector.id]);
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer.getByRole("checkbox", { name: passed.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: connector.title, exact: true })).toBeVisible();
  await expect(drawer.getByText("Self-reported")).toHaveCount(1);
  await expect(drawer.getByText(/billing-db/)).toHaveCount(1);
});

test("My work and Home's Needs attention say a failed check was self-reported, and a connector's check does not", async ({ page }) => {
  const failed = (id: string, title: string, detail: string, selfReported?: true) => ({
    kind: "failed_check", primaryAction: "open_check", id, parentId: null, revision: null, checkId: id,
    evidenceRevisionDigest: null, title, detail, dueOn: null, waitingSince: "2026-12-05", count: 1,
    ...(selfReported ? { selfReported } : {}),
  });
  const none = { total: 0, items: [], nextCursor: null };
  const work = {
    access: operator, asOf: "2026-12-06T09:00:00Z", dueSoonDays: 7,
    asked: ["control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate",
      "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
    groups: {
      overdue: none, dueSoon: none, upcoming: none, noDate: none,
      waiting: {
        total: 2, nextCursor: null,
        items: [failed(scripted.id, scripted.title, scripted.repository, true), failed(connector.id, connector.title, connector.repository)],
      },
    },
  };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signIn(page, operator);
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0, tenantCount: 0,
      latestCheckedAt: null, recentChecks: [],
    },
  }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: work }));

  for (const [path, where] of [["/", page.getByRole("region", { name: "Needs attention", exact: true })], ["/my-work", page.getByRole("main")]] as const) {
    await page.goto(path);
    await expect(where.getByRole("row").filter({ hasText: scripted.title })).toContainText("Self-reported");
    await expect(where.getByRole("row").filter({ hasText: connector.title })).toContainText(connector.repository);
    await expect(where.getByRole("row").filter({ hasText: connector.title })).not.toContainText("Self-reported");
  }
});

test("the Evidence list and Home recent checks say a check was self-reported", async ({ page }) => {
  const passed = { ...scripted, status: "passed" } satisfies Check;
  const checks = [summaryOf(passed), summaryOf(connector)];
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      total: 2, passed: 2, failed: 0, insufficientEvidence: 0, repositoryCount: 1, tenantCount: 0,
      latestCheckedAt: passed.checkedAt, recentChecks: checks,
    },
  }));
  await page.route("**/api/check-summaries*", (route) => route.fulfill({ json: { checks, nextCursor: null } }));
  await page.route(/\/api\/checks\/[^/?]+$/, (route) => route.fulfill({ json: { check: passed } }));

  await page.goto("/");
  const recent = page.getByRole("region", { name: "Recent checks", exact: true });
  await expect(recent.getByRole("link", { name: `${passed.title} ${passed.repository} Self-reported`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${passed.id}`);
  await expect(recent.getByRole("link", { name: `${connector.title} ${connector.repository}`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${connector.id}`);
  await expect(recent.getByRole("link", { name: new RegExp(`${connector.title}.*Self-reported`) })).toHaveCount(0);
  await expect(recent.getByRole("listitem").filter({ hasText: passed.title })).toContainText("Self-reported");
  await expect(recent.getByRole("listitem").filter({ hasText: connector.title })).not.toContainText("Self-reported");

  await page.goto("/evidence");
  const table = page.getByRole("table", { name: "Checks", exact: true });
  const passedLinkSpec = page.getByRole("link", { name: `${passed.title} ${passed.repository} Self-reported`, exact: true });
  const passedLink = table.getByRole("link", { name: `${passed.title} ${passed.repository} Self-reported`, exact: true });
  await expect(passedLink).toHaveAttribute("href", `/evidence?check=${passed.id}`);
  await expect(table.getByRole("row").filter({ has: passedLinkSpec })).toContainText("Self-reported");
  const connectorLinkSpec = page.getByRole("link", { name: `${connector.title} ${connector.repository}`, exact: true });
  const connectorLink = table.getByRole("link", { name: `${connector.title} ${connector.repository}`, exact: true });
  await expect(connectorLink).toHaveAttribute("href", `/evidence?check=${connector.id}`);
  await expect(table.getByRole("row").filter({ has: connectorLinkSpec })).not.toContainText("Self-reported");
});

test("operator Home Recent checks puts Self-reported in a pushed custom-rule link's accessible name, and not on a connector check", async ({ page }) => {
  const passed = { ...scripted, status: "passed" } satisfies Check;
  const checks = [summaryOf(passed), summaryOf(connector)];
  const none = { total: 0, items: [], nextCursor: null };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signIn(page, operator);
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator, total: 2, passed: 2, failed: 0, insufficientEvidence: 0, repositoryCount: 1, tenantCount: 0,
      latestCheckedAt: passed.checkedAt, recentChecks: checks,
    },
  }));
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: operator, asOf: "2026-12-06T09:00:00Z", dueSoonDays: 7, asked: ["failed_check"],
      groups: { overdue: none, dueSoon: none, upcoming: none, waiting: none, noDate: none },
    },
  }));

  await page.goto("/");
  const recent = page.getByRole("region", { name: "Recent checks", exact: true });
  await expect(recent.getByRole("link", { name: `${passed.title} ${passed.repository} Self-reported`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${passed.id}`);
  await expect(recent.getByRole("link", { name: `${connector.title} ${connector.repository}`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${connector.id}`);
  await expect(recent.getByRole("link", { name: new RegExp(`${connector.title}.*Self-reported`) })).toHaveCount(0);
});

const coverageCases = [
  { name: "complete", status: "failed", coverage: "complete", reason: null, label: "Covered" },
  { name: "incomplete", status: "failed", coverage: "incomplete", reason: "Two archive tables were skipped", label: "Partly covered" },
  { name: "not_stated", status: "insufficient_evidence", coverage: "not_stated", reason: null, label: "Not assessed" },
] as const;

for (const { name, status, coverage, reason, label } of coverageCases) {
  test(`a ${status} self-reported check with ${name} coverage shows its facts and never reads GitHub remediation`, async ({ page }) => {
    const evidence: Check = { ...scripted, status, selfReported: { ...source, coverage, coverageReason: reason } };
    const remediationReads: string[] = [];
    await signIn(page, operator);
    await page.route(/\/api\/(?:remediations\/github|connectors\/github\/schedule)(?:\?|$)/, (route) => {
      remediationReads.push(new URL(route.request().url()).pathname);
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    });
    await page.route("**/api/check-summaries*", (route) => route.fulfill({
      json: { access: operator, checks: [summaryOf(evidence)], nextCursor: null },
    }));
    await page.route(/\/api\/checks\/[^/?]+$/, (route) => route.fulfill({ json: { access: operator, check: evidence } }));
    await page.route(`**/api/checks/${evidence.id}/review`, (route) => route.fulfill({ json: reviewOf(operator, evidence) }));

    await page.goto(`/?view=evidence&check=${evidence.id}`);
    const details = page.getByRole("article", { name: evidence.title, exact: true });
    await expect(details.getByText("Subject", { exact: true })).toBeVisible();
    await expect(details.getByText("billing-db")).toBeVisible();
    await expect(details.getByText("Backup script", { exact: true })).toBeVisible();
    await expect(details.getByText("Coverage", { exact: true })).toBeVisible();
    await expect(details.getByText(label)).toBeVisible();
    if (reason) await expect(details.getByText(reason)).toBeVisible();
    await expect(details.getByText("Repository", { exact: true })).toHaveCount(0);
    // The review has loaded, and with it the synced evidence, before the opened row is read.
    await expect(page.getByRole("region", { name: "Independent review", exact: true }).getByText("Pending review", { exact: true }))
      .toBeVisible();
    const table = page.getByRole("table", { name: "Checks", exact: true });
    const rowLinkSpec = page.getByRole("link", { name: `${evidence.title} ${evidence.repository} Self-reported`, exact: true });
    const rowLink = table.getByRole("link", { name: `${evidence.title} ${evidence.repository} Self-reported`, exact: true });
    await expect(rowLink).toHaveAttribute("aria-current", "true");
    await expect(table.getByRole("row").filter({ has: rowLinkSpec })).toContainText("Self-reported");
    expect(remediationReads).toEqual([]);
  });
}
