import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Assignment = components["schemas"]["PolicyAcknowledgementAssignment"];
type Revision = components["schemas"]["PolicyRevision"];
const participant = { workspaceId: "staff-fixture", memberId: "fixture-staff", role: "participant" } satisfies WorkspaceAccess;
const operator = { ...participant, memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const revokedMember = "previous-staff";
const first: Revision = {
  policyId: "9223372036854775807", revision: 1, title: "Production custody policy",
  content: `  Μυστικό · 封存\n\t<custody-text> & retain evidence\n${"c".repeat(330)}`,
  createdAt: "2026-12-02T15:00:00Z", draftEdits: 0, createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
  state: "superseded", change: null, submission: null,
  review: { decision: "approved", reason: "Approved custody wording.", reviewedAt: "2026-12-02T15:10:00Z", reviewedByMemberId: operator.memberId,
    reviewedBy: person(operator.memberId, "Priya Shah"), singleOperator: false },
  publication: { publishedAt: "2026-12-02T18:00:00Z", publishedByMemberId: operator.memberId, publishedBy: person(operator.memberId, "Priya Shah"),
    effectiveFrom: "2026-12-02",
    nextReviewOn: null, supersedesRevision: null, approvalRecorded: true },
};
const latest: Revision = { ...first, revision: 2, state: "in_force", content: "The newest published wording belongs to this revision.",
  publication: { publishedAt: "2026-12-03T01:00:00Z", publishedByMemberId: operator.memberId, publishedBy: person(operator.memberId, "Priya Shah"),
    effectiveFrom: "2026-12-03",
    nextReviewOn: null, supersedesRevision: 1, approvalRecorded: true } };
const draft: Revision = { ...latest, revision: 3, content: "A draft that is not assigned to participants.", state: "draft", publication: null, review: null };
const digest = `sha256:${createHash("sha256").update("oc-policy-acknowledgement-v1\0").update(
  `[${JSON.stringify(participant.workspaceId)},${first.policyId},${first.revision},${JSON.stringify(first.title)},${JSON.stringify(first.content)}]`,
).digest("hex")}`;
const latestDigest = `sha256:${createHash("sha256").update("oc-policy-acknowledgement-v1\0").update(
  `[${JSON.stringify(participant.workspaceId)},${latest.policyId},${latest.revision},${JSON.stringify(latest.title)},${JSON.stringify(latest.content)}]`,
).digest("hex")}`;
const assignment: Assignment = {
  id: "37", policyId: first.policyId, revision: first.revision, title: first.title, publishedAt: first.publication!.publishedAt,
  recipientMemberId: participant.memberId, recipient: person(participant.memberId, "Marco Alvarez"),
  assignedAt: "2026-12-03T02:00:00Z", active: true, acknowledgedAt: null,
  dueOn: "2026-12-17", revisionDigest: digest, roundNumber: 1, state: "pending",
};
const text = { policyId: first.policyId, revision: first.revision, title: first.title, content: first.content,
  publishedAt: assignment.publishedAt, revisionDigest: digest, effectiveFrom: first.publication!.effectiveFrom,
  dueOn: assignment.dueOn, agreementStatement: "I have read and understood this policy." };
const acknowledged: Assignment = { ...assignment, acknowledgedAt: "2026-12-03T02:10:11.123456Z", state: "acknowledged" };
const listPath = /\/api\/policy-acknowledgements(?:\?|$)/;
const detailPath = "**/api/policy-acknowledgements/37";
const ackPath = `${detailPath}/acknowledge`;
const assignedView = "/assigned-policies";

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => participant) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openAssigned(page: Page) {
  const select = page.getByRole("button", { name: assignment.title, exact: true });
  await expect(select).toBeEnabled();
  await select.press("Enter");
  return page.getByRole("region", { name: "Assigned policy revision", exact: true });
}

test("identifies staff before any legacy route reads and acknowledges only verified assigned text", async ({ page }) => {
  const admission = deferred();
  const forbidden: string[] = [];
  let identified = false;
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    // The inbox's unread count is the member's own, read once they are identified.
    if (path === "/api/me/inbox/unread") return;
    // So are the documents waiting for their signature, listed beside their acknowledgements.
    if (path === "/api/document-signatures") return;
    // The sidebar shows the workspace's logo; every member may read the brand, once they are identified.
    if (path === "/api/workspace/brand") return;
    // Identified members can read their language settings, session expiry and where feedback goes for them.
    if (identified && request.method() === "GET" && ["/api/language-settings", "/api/session/activity", "/api/feedback"].includes(path)) return;
    if (path.startsWith("/api/") && path !== "/api/session" && !path.startsWith("/api/policy-acknowledgements")) forbidden.push(path);
  });
  await page.route("**/api/session", async (route) => {
    await admission.promise;
    identified = true;
    await route.fulfill({ json: participant });
  });
  await page.route("**/api/language-settings", (route) => route.fulfill({
    json: { access: participant, language: "auto", workspaceDefault: "en" },
  }));
  await page.route(listPath, (route) => route.fulfill({ json: { access: participant, assignments: [assignment], nextBefore: null } }));
  await page.route(detailPath, (route) => route.fulfill({ json: { access: participant, assignment, policy: text } }));
  const writes: components["schemas"]["AcknowledgePolicy"][] = [];
  await page.route(ackPath, (route) => {
    writes.push(route.request().postDataJSON());
    return writes.length === 1 ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 201, json: { access: participant, assignment: acknowledged } });
  });

  const probing = page.waitForRequest("**/api/session");
  try {
    await page.goto("/?view=evidence&check=private", { waitUntil: "domcontentloaded" });
    await probing;
    await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toHaveCount(0);
    expect(forbidden).toEqual([]);
  } finally {
    admission.release();
  }
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Checks", exact: true })).toHaveCount(0);
  expect(forbidden).toEqual([]);
  await page.goto(assignedView);
  await expect(page.getByRole("heading", { name: "Assigned policies", exact: true })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${assignedView.replace("?", "\\?")}$`));
  await expect(page.getByRole("link", { name: /Overview|Evidence|Audit engagements|Policies/ })).toHaveCount(0);
  const detail = await openAssigned(page);
  await expect(detail.getByRole("heading", { name: "Assigned policy revision" })).toBeFocused();
  for (const line of first.content.split("\n")) await expect(detail).toContainText(line);
  await expect(page.locator("custody-text")).toHaveCount(0);
  await expect(detail.getByLabel(/^Assigned policy metadata/i)).toContainText("17 Dec 2026");
  await expect(detail).toContainText("I have read and understood this policy.");
  const submit = detail.getByRole("button", { name: "Acknowledge revision", exact: true });
  expect(writes).toEqual([]);
  await submit.press("Enter");
  await expect(detail.getByRole("alert").filter({ hasText: "Could not acknowledge the revision." })).toBeVisible();
  await submit.press("Enter");
  await expect(notifications(page).getByText("Policy revision acknowledged.", { exact: true })).toBeVisible();
  await expect(detail.locator(`time[datetime="${acknowledged.acknowledgedAt}"]`)).toContainText("02:10 UTC");
  await expect(detail).not.toContainText("02:10:11");
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({ workspaceId: participant.workspaceId, memberId: participant.memberId,
    requestId: writes[0]?.requestId, revisionDigest: digest });
  expect(forbidden).toEqual([]);
});

test("acknowledge all records every outstanding assignment with its listed digest and clears the list", { tag: "@narrow" }, async ({ page }) => {
  const second: Assignment = { ...assignment, id: "38", policyId: "48", title: "Temiz masa politikası", revisionDigest: `sha256:${"a".repeat(64)}`,
    // In Turkish and English: the reader's app is in English, so that is the text that is acknowledged.
    languages: { first: "tr", second: "en", prevailing: "tr", secondTitle: "Clean desk policy" } };
  // Lists come newest first.
  const done = [{ ...second, acknowledgedAt: "2026-12-03T02:10:12Z", state: "acknowledged" }, acknowledged] satisfies Assignment[];
  const writes: components["schemas"]["AcknowledgeAllPolicies"][] = [];
  await mockSession(page);
  await page.route(listPath, (route) => route.fulfill({
    json: { access: participant, assignments: writes.length > 0 ? done : [second, assignment], nextBefore: null },
  }));
  await page.route("**/api/policy-acknowledgements/acknowledge-all", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { access: participant, acknowledged: done, skipped: [] } });
  });

  await page.goto(assignedView);
  await page.getByRole("button", { name: "Acknowledge all", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Acknowledge all?", exact: true });
  await expect(dialog.getByText(assignment.title, { exact: true })).toBeVisible();
  await expect(dialog.getByText("Clean desk policy", { exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  await dialog.getByRole("button", { name: "Acknowledge 2 policies", exact: true }).click();

  await expect(notifications(page).getByText("Acknowledged 2 policies", { exact: true })).toBeVisible();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Clean desk policy", exact: true })).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: participant.workspaceId, memberId: participant.memberId, requestId: writes[0]?.requestId,
    assignments: [{ id: second.id, revisionDigest: second.revisionDigest, readLanguage: "en" }, { id: assignment.id, revisionDigest: digest }],
  }]);
});

test("operators assign the exact published revision and retain active and revoked assignment history", async ({ page }) => {
  await mockSession(page, () => operator);
  const policy = { id: first.policyId, title: draft.title, currentRevision: draft.revision, currentState: "draft",
    latestPublishedRevision: latest.revision, lastPublishedAt: latest.publication!.publishedAt, createdAt: first.createdAt,
    createdByMemberId: operator.memberId, ownerMemberId: operator.memberId, reviewIntervalMonths: null, inForceRevision: latest.revision,
    effectiveFrom: latest.publication!.effectiveFrom, nextReviewOn: null, reviewDue: false, retiredAt: null };
  const policyPath = `**/api/program/policies/${first.policyId}`;
  const directoryPerson: components["schemas"]["PolicyDirectoryPerson"] = {
    id: "501", memberId: participant.memberId, memberRole: "participant", externalRef: null,
    displayName: "Marco Alvarez", email: "marco@northwind.example", department: "Operations",
    active: true, joinedOn: "2026-01-10", firstDay: "2026-01-10", leftOn: null, leftAt: null, groups: [], activeWorkspaceExclusion: null,
    appMembership: "open", appAccount: person(participant.memberId, "Marco Alvarez"),
    appAccountEmail: null, closedRole: null,
  };
  const legacyRevoked: Assignment = {
    ...acknowledged,
    id: "35",
    revision: latest.revision,
    publishedAt: latest.publication!.publishedAt,
    revisionDigest: latestDigest,
    recipientMemberId: revokedMember,
    recipient: person(revokedMember, "Lena Fischer", false),
    active: false,
  };
  const createdRound: components["schemas"]["PolicyDistributionRoundSummary"] = {
    id: "801", policyId: first.policyId, revision: latest.revision, roundNumber: 1, trigger: "initial",
    revisionDigest: latestDigest, dueDays: 14, dueOn: "2026-12-17", nextRenewalOn: null, renewalDue: false,
    issuedAt: "2026-12-03T02:00:00Z", issuedByMemberId: operator.memberId,
    issuedBy: person(operator.memberId, "Priya Shah"), closedAt: null,
    counts: { total: 1, requiredTotal: 1, acknowledged: 0, pending: 1, overdue: 0, excluded: 0, notRequired: 0 },
  };
  const createdRoundDetail: PolicyDistributionRoundDetail = {
    access: operator,
    policyId: first.policyId,
    policyTitle: draft.title,
    round: createdRound,
    counts: createdRound.counts,
    recipients: [{
      id: "901", personId: directoryPerson.id, memberId: participant.memberId, displayName: directoryPerson.displayName,
      email: directoryPerson.email, sourceKind: "direct", sourceGroupId: null, sourceGroupName: null,
      addedAt: "2026-12-03T02:00:00Z", addedReason: "initial_snapshot", dueOn: "2026-12-17",
      assignmentId: "38", state: "pending", acknowledgedAt: null, acknowledgedRevisionDigest: null,
      closedReason: null, closedAt: null, lastRemindedAt: null, reminderCount: 0,
    }],
    nextBefore: null,
    snapshotHistory: [{
      id: "951", roundId: createdRound.id, recipientId: null, kind: "round_issued",
      detail: "Issued round 1 for revision 2", actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"), recordedAt: "2026-12-03T02:00:00Z",
    }],
    nextHistoryBefore: null,
    snapshotHistoryTotal: 1,
  };

  let issued = false;
  let legacyReads = 0;
  let distributionReads = 0;
  const writes: components["schemas"]["CreatePolicyDistributionRound"][] = [];

  await page.route("**/api/program/policies", (route) => route.fulfill({ json: { access: operator, policies: [policy], nextBefore: null } }));
  await page.route(policyPath, (route) => route.fulfill({
    json: { access: operator, policy, currentRevision: draft, lastPublishedRevision: latest, inForceRevision: latest } }));
  await page.route(new RegExp(`/api/program/policies/${first.policyId}/comparison\\?`), (route) => route.fulfill({ json: { access: operator, from: latest, to: draft,
    changes: [{ kind: "removed", text: latest.content }, { kind: "added", text: draft.content }] } }));
  await page.route(`${policyPath}/revisions`, (route) => route.fulfill({ json: { access: operator, revisions: [draft, latest, first], nextBefore: null } }));
  await page.route(`${policyPath}/distribution`, (route) => {
    distributionReads += 1;
    const overview: PolicyDistributionOverview = {
      access: operator,
      policyId: first.policyId,
      inForceRevision: latest.revision,
      settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] },
      rounds: issued ? [createdRound] : [],
      nextBefore: null,
      latestOpenRoundId: issued ? createdRound.id : null,
      latestOpenCounts: issued ? createdRound.counts : null,
      renewalDueOn: null,
      legacyAssignmentsCount: 1,
      legacyAcknowledgedCount: 1,
    };
    return route.fulfill({ json: overview });
  });
  await page.route(`${policyPath}/distribution/rounds`, (route) => {
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    issued = true;
    return route.fulfill({ status: 201, json: createdRoundDetail });
  });
  await page.route(`${policyPath}/distribution/rounds/${createdRound.id}*`, (route) =>
    route.fulfill({ json: createdRoundDetail }));
  await page.route(`${policyPath}/revisions/2/acknowledgements`, (route) => {
    legacyReads += 1;
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { access: operator, assignments: [legacyRevoked], nextBefore: null } });
  });
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, groups: [], nextBefore: null } }));
  await page.route("**/api/program/policy-audience/people*", (route) =>
    route.fulfill({ json: { access: operator, people: [directoryPerson], nextBefore: null } }));

  await page.goto("/?view=policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("link", { name: first.title, exact: true }).click();
  await page.getByRole("dialog", { name: first.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  const current = page.getByRole("region", { name: "Current revision", exact: true });
  await expect(current).toContainText("Revision 3");
  await expect(current.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  await expect.poll(() => distributionReads).toBe(1);
  expect(legacyReads).toBe(0);

  await page.getByRole("tab", { name: /^Acknowledgements\b/ }).click();
  const ackSection = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackSection.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  const legacyTable = ackSection.getByRole("table", { name: "Direct policy acknowledgement assignments" });
  await expect(legacyTable).toContainText("Lena Fischer");
  await expect(legacyTable).toContainText("Acknowledged");
  expect(legacyReads).toBe(1);

  await page.getByRole("tab", { name: "History", exact: true }).click();
  await page.getByRole("region", { name: "Revision history", exact: true }).getByRole("listitem")
    .filter({ has: page.getByText("Revision 1", { exact: true }) })
    .getByRole("button", { name: "Show full revision" }).press("Enter");
  const historic = page.getByRole("region", { name: "Policy revision 1", exact: true });
  await expect(historic).toBeVisible();
  await expect(historic.getByRole("link")).toHaveCount(0);
  await expect(historic.getByRole("button", { name: "View point-in-time roster", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Assign policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");
  const submit = drawer.getByRole("button", { name: "Assign policy", exact: true });
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not distribute this policy revision. Try again." })).toBeVisible();
  await submit.click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText("Round 1 issued to 1 person.", { exact: true })).toBeVisible();

  const recipientsTable = page.getByRole("table", { name: "Policy acknowledgement recipients" });
  await expect(recipientsTable).toContainText("Marco Alvarez");
  await expect(recipientsTable).toContainText("Pending");
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: writes[0]?.requestId,
    trigger: "initial",
    groupIds: [],
    personIds: [directoryPerson.id],
    dueDays: 14,
    dueOn: null,
    renewalIntervalMonths: null,
    saveAsPolicyDefaults: true,
  });
});
