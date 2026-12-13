import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  AuditFeedbackEvent,
  EngagementFrameworkReadiness,
  ReviewKindSummary,
  ReviewSummary,
  SelectedControl,
  SelectedDocumentVersion,
  SelectedPolicy,
  SelectedPolicyDetail,
  SelectedPolicyRosterSummary,
} from "../src/audit-engagements/types";
import { memberRow, reviewerRecord } from "./support/auditTeamMocks";
import { socPack } from "./support/engagementAssurance";
import {
  controlCandidate,
  documentVersionCandidate,
  evidenceRequestUploadCandidate,
  policyCandidate,
  routeEvidenceCandidates,
} from "./support/evidenceCandidates";
import { person } from "./support/people";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;
const digestC = `sha256:${"c".repeat(64)}`;
const digestD = `sha256:${"d".repeat(64)}`;

const pinnedPolicy: SelectedPolicy = {
  policyId: "49",
  revision: 1,
  title: "Access Control Policy",
  effectiveFrom: "2026-01-01",
  supersededOn: null,
  revisionDigest: digestA,
  approval: {
    decision: "approved",
    reason: "Approved for audit period.",
    reviewedAt: "2026-01-01T09:00:00Z",
    reviewedByMemberId: "marcus-lee",
    reviewedBy: person("marcus-lee", "Marcus Lee"),
    singleOperator: false,
    publishedAt: "2026-01-01T09:00:00Z",
    publishedByMemberId: "marcus-lee",
    publishedBy: person("marcus-lee", "Marcus Lee"),
    approvalRecorded: true,
  },
  frozen: false,
};

const pinnedPolicyDetail: SelectedPolicyDetail = {
  policyId: "49",
  revision: 1,
  title: "Access Control Policy",
  content: "Revision one: least-privilege access is verified quarterly.",
  effectiveFrom: "2026-01-01",
  supersededOn: null,
  revisionDigest: digestA,
  approval: pinnedPolicy.approval!,
  frozen: false,
};

const pinnedDoc: SelectedDocumentVersion = {
  documentId: "301",
  controlId: "12",
  pinId: "701",
  version: 1,
  documentTitle: "Q1 Access Review",
  fileName: "q1-access-review.pdf",
  contentType: "application/pdf",
  sizeBytes: 4200,
  digest: digestB,
  evidenceOn: "2026-02-15",
  uploadedAt: "2026-02-15T10:00:00Z",
  withdrawnAt: null,
  withdrawnByMemberId: null,
  withdrawnByName: null,
  withdrawnReason: null,
};

const pinnedUpload: SelectedDocumentVersion = {
  documentId: "302",
  controlId: "12",
  evidenceRequestId: "801",
  submissionAttempt: 1,
  version: 1,
  documentTitle: "Privileged Access Export",
  fileName: "priv-access-q1.pdf",
  contentType: "application/pdf",
  sizeBytes: 3100,
  digest: digestC,
  evidenceOn: "2026-02-18",
  uploadedAt: "2026-02-18T11:30:00Z",
  withdrawnAt: null,
  withdrawnByMemberId: null,
  withdrawnByName: null,
  withdrawnReason: null,
};

const pinnedControl: SelectedControl = {
  controlId: "12",
  revision: 1,
  title: "Quarterly Access Review",
  objective: "Verify quarterly user access recertification at revision one.",
  scope: "Production identity directory",
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-06-01",
  revisedAt: "2026-01-10T09:00:00Z",
  selectedAt: "2026-03-01T12:00:00Z",
  revisionDigest: digestD,
};

const readiness: EngagementFrameworkReadiness = {
  judgedOn: "2026-03-31",
  figure: {
    met: 24,
    applicable: 32,
    dueSoon: 2,
    notMet: 8,
    notApplicable: 0,
    percent: 75,
  },
};

function computeSummary(
  state: {
    policies: SelectedPolicy[];
    documentVersions: SelectedDocumentVersion[];
    controls: SelectedControl[];
    feedback: AuditFeedbackEvent[];
  },
): ReviewSummary {
  const latest = new Map<string, AuditFeedbackEvent["disposition"]>();
  for (const entry of state.feedback) {
    if (entry.kind !== "disposition" || !entry.disposition) continue;
    const sel = entry.selection;
    let key = "";
    if (sel.kind === "policy_version") key = `policy:${sel.policyId}:${sel.revision}`;
    else if (sel.kind === "document_version") key = `doc:${sel.documentId}:${sel.version}`;
    else if (sel.kind === "control") key = `control:${sel.controlId}:${sel.revision}`;
    if (key && !latest.has(key)) latest.set(key, entry.disposition);
  }

  const buckets: { kind: ReviewKindSummary["kind"]; keys: string[] }[] = [];
  if (state.policies.length > 0) {
    buckets.push({
      kind: "policy",
      keys: state.policies.map((p) => `policy:${p.policyId}:${p.revision}`),
    });
  }
  const controlPins = state.documentVersions.filter((d) => Boolean(d.pinId));
  if (controlPins.length > 0) {
    buckets.push({
      kind: "document_version",
      keys: controlPins.map((d) => `doc:${d.documentId}:${d.version}`),
    });
  }
  const requestUploads = state.documentVersions.filter((d) => Boolean(d.evidenceRequestId));
  if (requestUploads.length > 0) {
    buckets.push({
      kind: "evidence_request_upload",
      keys: requestUploads.map((d) => `doc:${d.documentId}:${d.version}`),
    });
  }
  if (state.controls.length > 0) {
    buckets.push({
      kind: "control",
      keys: state.controls.map((c) => `control:${c.controlId}:${c.revision}`),
    });
  }

  let accepted = 0;
  let flagged = 0;
  let waitingForReview = 0;
  const byKind: ReviewKindSummary[] = buckets.map((bucket) => {
    let kAccepted = 0;
    let kFlagged = 0;
    let kWaiting = 0;
    for (const key of bucket.keys) {
      const disp = latest.get(key);
      if (disp === "accepted") kAccepted += 1;
      else if (disp) kFlagged += 1;
      else kWaiting += 1;
    }
    accepted += kAccepted;
    flagged += kFlagged;
    waitingForReview += kWaiting;
    return {
      kind: bucket.kind,
      total: bucket.keys.length,
      accepted: kAccepted,
      waitingForReview: kWaiting,
      flagged: kFlagged,
      notProvided: 0,
    };
  });

  return { accepted, flagged, waitingForReview, notProvided: 0, byKind };
}

test("operator adds policy, document, evidence upload, and control; reviewer inspects pinned revisions and dispositions update review summary", async ({ page }) => {
  let currentAccess: WorkspaceAccess = operator;
  const state = {
    policies: [] as SelectedPolicy[],
    documentVersions: [] as SelectedDocumentVersion[],
    controls: [] as SelectedControl[],
    feedback: [] as AuditFeedbackEvent[],
    addBodies: [] as Record<string, unknown>[],
  };

  const engagementBase = {
    id: "eng-kinds",
    workspaceId: operator.workspaceId,
    title: "SOC 2 Type II — Q1 2026",
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "unspecified",
    lifecycle: "active",
    frameworkPack: {
      origin: socPack.origin,
      framework: socPack.framework,
      edition: socPack.edition,
      name: socPack.name,
    },
    scopeEntries: [],
    auditorFirm: "Ledger & Partners LLP",
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "released",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 0,
    itemsToReview: 0,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };

  function currentEngagement() {
    const summary = computeSummary(state);
    return {
      ...engagementBase,
      state: state.feedback.length > 0 ? "in_review" : "released",
      reviewItems: summary.accepted + summary.flagged + summary.waitingForReview,
      itemsToReview: summary.waitingForReview,
    };
  }

  const candidates = [
    policyCandidate({
      id: pinnedPolicy.policyId,
      title: pinnedPolicy.title,
      latestPublishedRevision: 1,
      effectiveFrom: pinnedPolicy.effectiveFrom,
    }),
    documentVersionCandidate({
      controlId: pinnedDoc.controlId,
      controlTitle: pinnedControl.title,
      pinId: pinnedDoc.pinId!,
      documentId: pinnedDoc.documentId,
      documentTitle: pinnedDoc.documentTitle,
      version: pinnedDoc.version,
      fileName: pinnedDoc.fileName,
      evidenceOn: pinnedDoc.evidenceOn,
    }),
    evidenceRequestUploadCandidate({
      controlId: pinnedUpload.controlId,
      controlTitle: pinnedControl.title,
      evidenceRequestId: pinnedUpload.evidenceRequestId!,
      attempt: pinnedUpload.submissionAttempt,
      documentId: pinnedUpload.documentId,
      documentTitle: pinnedUpload.documentTitle,
      version: pinnedUpload.version,
      fileName: pinnedUpload.fileName,
      evidenceOn: pinnedUpload.evidenceOn,
      reviewDecision: "accepted",
    }),
    controlCandidate({
      id: pinnedControl.controlId,
      title: pinnedControl.title,
      revision: pinnedControl.revision,
      applicability: pinnedControl.applicability,
      nextReviewOn: pinnedControl.nextReviewOn,
      revisedAt: pinnedControl.revisedAt,
    }),
  ];

  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: currentAccess,
      signInMethod: "accessCode",
      members: [
        memberRow(operator.memberId, "Priya Shah", "priya@northwind.example", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "daniel@halden.example", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route("**/api/policies*", (route) => {
    const url = route.request().url();
    if (url.includes("/timeline")) {
      return route.fulfill({ json: { access: currentAccess, policyId: "49", title: pinnedPolicy.title, versions: [] } });
    }
    return route.fulfill({ json: { access: currentAccess, policies: [], nextBefore: null } });
  });
  await routeEvidenceCandidates(page, operator, candidates);
  await page.route("**/api/audit-engagements/period-preview", (route) => {
    const body = route.request().postDataJSON() as { records: unknown[] };
    return route.fulfill({
      json: {
        records: body.records.map((record) => ({
          record,
          status: "in_period",
          governingDate: "2026-02-15",
          governingDateKind: "evidence_dated",
        })),
      },
    });
  });
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: currentAccess, engagements: [currentEngagement()], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-kinds$/, (route) => route.fulfill({
    json: {
      access: currentAccess,
      engagement: currentEngagement(),
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      policies: state.policies,
      documentVersions: state.documentVersions,
      controls: state.controls,
      frameworkReadiness: currentAccess.role === "operator" ? readiness : null,
      hasFeedback: state.feedback.length > 0,
      reviewSummary: computeSummary(state),
    },
  }));
  await page.route("**/api/audit-engagements/eng-kinds/evidence", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    state.addBodies.push(body);
    if (Array.isArray(body.policyIds) && body.policyIds.includes(pinnedPolicy.policyId)) {
      state.policies = [pinnedPolicy];
    }
    const nextDocs: SelectedDocumentVersion[] = [...state.documentVersions];
    if (Array.isArray(body.documentVersionSelections) && body.documentVersionSelections.length > 0) {
      if (!nextDocs.some((d) => d.documentId === pinnedDoc.documentId)) nextDocs.push(pinnedDoc);
    }
    if (Array.isArray(body.evidenceRequestUploadSelections) && body.evidenceRequestUploadSelections.length > 0) {
      if (!nextDocs.some((d) => d.documentId === pinnedUpload.documentId)) nextDocs.push(pinnedUpload);
    }
    state.documentVersions = nextDocs;
    if (Array.isArray(body.controlIds) && body.controlIds.includes(pinnedControl.controlId)) {
      state.controls = [pinnedControl];
    }
    return route.fulfill({ status: 201, json: currentEngagement() });
  });
  await page.route("**/api/audit-engagements/eng-kinds/policies/49/revisions/1", (route) => route.fulfill({
    json: { access: currentAccess, policy: pinnedPolicyDetail },
  }));
  await page.route("**/api/audit-engagements/eng-kinds/continuity*", (route) => route.fulfill({
    json: {
      access: currentAccess,
      from: "2026-01-01T00:00:00Z",
      until: "2026-04-01T00:00:00Z",
      githubConnected: false,
      uncheckedConnectors: [],
      checks: [],
    },
  }));
  await page.route("**/api/audit-engagements/eng-kinds/feedback*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: currentAccess, entries: state.feedback, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const event: AuditFeedbackEvent = {
      id: String(state.feedback.length + 1),
      kind: "disposition",
      selection: body.selection as AuditFeedbackEvent["selection"],
      followUpId: null,
      disposition: body.disposition as AuditFeedbackEvent["disposition"],
      message: String(body.rationale ?? ""),
      authorMemberId: currentAccess.memberId,
      authorDisplayName: "Daniel Okafor",
      author: person(currentAccess.memberId, "Daniel Okafor"),
      authorRole: "reviewer",
      recordedAt: new Date(Date.UTC(2026, 3, 1, 10, state.feedback.length)).toISOString(),
    };
    state.feedback = [event, ...state.feedback];
    return route.fulfill({ status: 201, json: event });
  });

  // 1. Operator views engagement: open-ended access reads "No end date", readiness is shown,
  //    and unspecified audit type renders as a prompt to set it.
  await page.goto("/?view=engagements&engagement=eng-kinds&section=evidence");
  const detail = page.locator("#engagement-detail");
  await expect(detail).toContainText("No end date");
  await expect(detail).not.toContainText("9999");
  await expect(detail).toContainText("75% · 24 of 32");
  await expect(detail.getByRole("button", { name: "Set audit type", exact: true })).toBeVisible();

  // Operator adds policy, control document pin, evidence-request upload, and control via the shared picker.
  await detail.getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  await expect(pickerTable.getByRole("checkbox", { name: pinnedPolicy.title, exact: true })).toBeVisible();
  for (const label of [
    pinnedPolicy.title,
    pinnedDoc.documentTitle,
    pinnedUpload.documentTitle,
    pinnedControl.title,
  ]) {
    await pickerTable.getByRole("checkbox", { name: label, exact: true }).check();
  }
  await drawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(state.addBodies).toHaveLength(1);
  expect(state.addBodies[0]).toMatchObject({
    policyIds: ["49"],
    controlIds: ["12"],
    documentVersionSelections: [{ controlId: "12", pinId: "701" }],
    evidenceRequestUploadSelections: [{ controlId: "12", evidenceRequestId: "801", attempt: 1 }],
  });

  const operatorSummary = page.getByRole("region", { name: "Review summary", exact: true });
  await expect(operatorSummary).toContainText(/Accepted\s*0/);
  await expect(operatorSummary).toContainText(/Waiting for review\s*4/);
  await expect(detail.getByRole("region", { name: "Selected evidence (3)", exact: true })).toBeVisible();
  await expect(detail.getByRole("region", { name: "Documents" })).toContainText("Q1 Access Review");
  await expect(detail.getByRole("region", { name: "Documents" })).toContainText("Privileged Access Export");
  await expect(detail.getByRole("region", { name: "Documents" })).toContainText("Evidence upload");
  await expect(detail.getByRole("region", { name: "Controls (1)" })).toContainText("Quarterly Access Review");

  // 2. Reviewer opens the same engagement: never sees operator workspace readiness or edit prompts,
  //    sees all pinned items at pinned revisions, and dispositions update the review summary.
  currentAccess = reviewer;
  await page.goto("/?view=engagements&engagement=eng-kinds&section=evidence");
  await expect(detail).toContainText("No end date");
  await expect(detail).not.toContainText("9999");
  await expect(detail).not.toContainText("75% · 24 of 32");
  await expect(detail.getByRole("button", { name: "Set audit type" })).toHaveCount(0);

  const reviewerSummary = page.getByRole("region", { name: "Review summary", exact: true });
  await expect(reviewerSummary).toContainText(/Accepted\s*0/);
  await expect(reviewerSummary).toContainText(/Waiting for review\s*4/);
  await expect(reviewerSummary).toContainText(/Flagged\s*0/);
  await expect(reviewerSummary).toContainText(/Not provided\s*0/);

  // Reviewer inspects pinned control revision 1 and records Accepted.
  await detail.getByRole("button", { name: "Inspect Quarterly Access Review, revision 1" }).click();
  const ctrlDrawer = page.getByRole("dialog", { name: "Quarterly Access Review" });
  await expect(ctrlDrawer).toContainText("Revision 1");
  await expect(ctrlDrawer).toContainText("Verify quarterly user access recertification at revision one.");
  await ctrlDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await dispDrawer.getByRole("radio", { name: "Accepted" }).check();
  await dispDrawer.getByLabel("Disposition rationale").fill("Control revision 1 design verified.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toHaveCount(0);
  await ctrlDrawer.getByRole("button", { name: "Close" }).click();
  await expect(ctrlDrawer).toHaveCount(0);

  // Reviewer flags the pinned document version via the shared disposition drawer.
  const docRow = detail.getByRole("region", { name: "Documents" }).getByRole("listitem").filter({ hasText: "Q1 Access Review" });
  await docRow.getByRole("button", { name: "Review actions for Q1 Access Review" }).click();
  await page.getByRole("menuitem", { name: "Record disposition" }).click();
  const docDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await docDispDrawer.getByRole("radio", { name: "Exception noted" }).check();
  await docDispDrawer.getByLabel("Disposition rationale").fill("Missing Q1 sign-off timestamp.");
  await docDispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(docDispDrawer).toHaveCount(0);

  await expect(reviewerSummary).toContainText(/Accepted\s*1/);
  await expect(reviewerSummary).toContainText(/Waiting for review\s*2/);
  await expect(reviewerSummary).toContainText(/Flagged\s*1/);

  // Reviewer opens Policies & scope, inspects pinned Policy version 1, and records Accepted.
  await page.getByRole("navigation", { name: "Audit engagement sections" }).getByRole("link", { name: "Policies & scope" }).click();
  await detail.getByRole("button", { name: "Inspect Access Control Policy, version 1" }).click();
  const policyDrawer = page.getByRole("dialog", { name: "Access Control Policy" });
  await expect(policyDrawer).toContainText("Revision one: least-privilege access is verified quarterly.");
  await policyDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  const polDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await polDispDrawer.getByRole("radio", { name: "Accepted" }).check();
  await polDispDrawer.getByLabel("Disposition rationale").fill("Policy version 1 matches access standard.");
  await polDispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(polDispDrawer).toHaveCount(0);
  await policyDrawer.getByRole("button", { name: "Close" }).click();

  // Review summary stays visible on Policies & scope and updates live after policy acceptance.
  await expect(reviewerSummary).toContainText(/Accepted\s*2/);
  await expect(reviewerSummary).toContainText(/Waiting for review\s*1/);
  await expect(reviewerSummary).toContainText(/Flagged\s*1/);
});

test("governance-only engagement shows review summary with consistent counts and zero feedback reads", async ({ page }) => {
  let currentAccess: WorkspaceAccess = reviewer;
  let feedbackReads = 0;

  const statement = {
    id: "91",
    title: "SOC 2 Applicability Statement",
    createdAt: "2026-01-15T10:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    entryCount: 1,
    entries: [],
  };
  const engagement = {
    id: "eng-gov-only",
    workspaceId: operator.workspaceId,
    title: "Governance-Only Engagement",
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "released",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 1,
    itemsToReview: 1,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };
  const reviewSummary: ReviewSummary = {
    accepted: 0,
    flagged: 0,
    waitingForReview: 1,
    notProvided: 0,
    byKind: [
      {
        kind: "applicability_statement",
        total: 1,
        accepted: 0,
        waitingForReview: 1,
        flagged: 0,
        notProvided: 0,
      },
    ],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: currentAccess, engagements: [engagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-gov-only$/, (route) => route.fulfill({
    json: {
      access: currentAccess,
      engagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      applicabilityStatement: statement,
      reviewSummary,
    },
  }));
  await page.route("**/api/audit-engagements/eng-gov-only/feedback*", (route) => {
    feedbackReads += 1;
    return route.fulfill({ json: { access: currentAccess, entries: [], nextBefore: null } });
  });
  await page.route("**/api/audit-engagements/eng-gov-only/continuity*", (route) => route.fulfill({
    json: {
      access: currentAccess,
      from: "2026-01-01T00:00:00Z",
      until: "2026-04-01T00:00:00Z",
      githubConnected: false,
      uncheckedConnectors: [],
      checks: [],
    },
  }));

  // Reviewer sees the engagement-wide Review summary even with no Selected evidence tab, and zero /feedback reads occur.
  await page.goto("/?view=engagements&engagement=eng-gov-only");
  const summaryRegion = page.getByRole("region", { name: "Review summary", exact: true });
  await expect(summaryRegion).toBeVisible();
  await expect(summaryRegion).toContainText(/Waiting for review\s*1/);
  await expect(summaryRegion).toContainText("1 applicability statement");
  await expect(
    page.getByRole("navigation", { name: "Audit engagement sections" }).getByRole("link", { name: /^Selected evidence/ }),
  ).toHaveCount(0);
  expect(feedbackReads).toBe(0);

  // Operator Overview does not falsely say "No evidence selected yet" while a reviewable governance item is pinned.
  currentAccess = operator;
  await page.goto("/?view=engagements&engagement=eng-gov-only");
  await expect(summaryRegion).toBeVisible();
  const overview = page.getByRole("region", { name: "Overview", exact: true });
  await expect(overview).not.toContainText("No evidence selected yet");
  await expect(overview).toContainText("Applicability statement");
  expect(feedbackReads).toBe(0);
});

test("follow-up without disposition on a pinned control keeps Reviewer feedback reachable without unnecessary feedback reads", async ({ page }) => {
  let currentAccess: WorkspaceAccess = reviewer;
  let feedbackReads = 0;
  const feedback: AuditFeedbackEvent[] = [];

  function currentEngagement() {
    const openFollowUps = feedback.filter((entry) => entry.kind === "follow_up").length;
    return {
      id: "eng-ctrl-followup",
      workspaceId: operator.workspaceId,
      title: "Control Follow-Up Engagement",
      periodFrom: "2026-01-01",
      periodUntil: "2026-04-01",
      asOfOn: null,
      periodState: "ended",
      assuranceType: "soc2_type2",
      lifecycle: "active",
      scopeEntries: [],
      createdByMemberId: operator.memberId,
      createdBy: person(operator.memberId, "Priya Shah"),
      createdAt: "2026-01-01T09:00:00Z",
      revokedAt: null,
      revokedByMemberId: null,
      state: feedback.length > 0 ? "in_review" : "released",
      releasedAt: "2026-01-02T09:00:00Z",
      completedAt: null,
      accessStartsOn: "2026-01-01",
      accessEndsOn: "9999-12-31",
      activeReviewers: 1,
      removedReviewers: 0,
      reviewItems: 1,
      itemsToReview: 1,
      openFollowUps,
      invitedByDisplayName: "Priya Shah",
      restrictedExportClasses: [],
    };
  }

  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: currentAccess, engagements: [currentEngagement()], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-ctrl-followup$/, (route) => route.fulfill({
    json: {
      access: currentAccess,
      engagement: currentEngagement(),
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      controls: [pinnedControl],
      hasFeedback: feedback.length > 0,
      reviewSummary: {
        accepted: 0,
        flagged: 0,
        waitingForReview: 1,
        notProvided: 0,
        byKind: [
          {
            kind: "control",
            total: 1,
            accepted: 0,
            waitingForReview: 1,
            flagged: 0,
            notProvided: 0,
          },
        ],
      },
    },
  }));
  await page.route("**/api/audit-engagements/eng-ctrl-followup/feedback*", (route) => {
    if (route.request().method() === "GET") {
      feedbackReads += 1;
      return route.fulfill({ json: { access: currentAccess, entries: feedback, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const event: AuditFeedbackEvent = {
      id: "fu-1",
      kind: "follow_up",
      selection: body.selection as AuditFeedbackEvent["selection"],
      followUpId: "fu-1",
      disposition: null,
      message: String(body.prompt ?? ""),
      authorMemberId: currentAccess.memberId,
      authorDisplayName: "Daniel Okafor",
      author: person(currentAccess.memberId, "Daniel Okafor"),
      authorRole: "reviewer",
      recordedAt: "2026-04-02T10:00:00Z",
    };
    feedback.push(event);
    return route.fulfill({ status: 201, json: event });
  });

  // 1. Before any feedback exists, loading the control-only engagement issues zero /feedback reads.
  await page.goto("/?view=engagements&engagement=eng-ctrl-followup&section=evidence");
  const detail = page.locator("#engagement-detail");
  await expect(detail.getByRole("region", { name: "Controls (1)" })).toContainText(pinnedControl.title);
  expect(feedbackReads).toBe(0);

  // 2. Reviewer opens ControlInspectDrawer (zero extra GET) and opens a follow-up with no disposition.
  await detail.getByRole("button", { name: "Inspect Quarterly Access Review, revision 1" }).click();
  const ctrlDrawer = page.getByRole("dialog", { name: pinnedControl.title });
  await expect(ctrlDrawer).toContainText(pinnedControl.objective);
  await ctrlDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
  const followUpDrawer = page.getByRole("dialog", { name: "Open follow-up question" });
  await followUpDrawer.getByLabel("Follow-up prompt").fill("Confirm who signed off Q1 revocations.");
  await followUpDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
  await expect(followUpDrawer).toHaveCount(0);
  await ctrlDrawer.getByRole("button", { name: "Close" }).click();

  // 3. Operator reloads the engagement: Reviewer feedback is reachable in nav and Overview, showing the follow-up.
  currentAccess = operator;
  await page.goto("/?view=engagements&engagement=eng-ctrl-followup");
  const nav = page.getByRole("navigation", { name: "Audit engagement sections" });
  const feedbackLink = nav.getByRole("link", { name: "Reviewer feedback", exact: true });
  await expect(feedbackLink).toBeVisible();
  await expect(page.getByRole("region", { name: "Overview", exact: true })).toContainText("1 open follow-up");
  await feedbackLink.click();
  await expect(detail.getByRole("region", { name: "Reviewer feedback" })).toContainText("Confirm who signed off Q1 revocations.");
});

test("Selected evidence count excludes policies and rosters across peek and record page", async ({ page }) => {
  const pinnedPolicyRoster: SelectedPolicyRosterSummary = {
    id: "91",
    policyId: pinnedPolicy.policyId,
    policyTitle: pinnedPolicy.title,
    revision: pinnedPolicy.revision,
    roundNumber: null,
    asOfOn: "2026-02-01",
    revisionDigest: digestA,
    rosterDigest: digestD,
    counts: {
      total: 10,
      requiredTotal: 10,
      acknowledged: 10,
      pending: 0,
      overdue: 0,
      excluded: 0,
      notRequired: 0,
    },
    selectedAt: "2026-02-01T10:00:00Z",
  };
  const baseEngagement = {
    workspaceId: operator.workspaceId,
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "released",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 2,
    itemsToReview: 2,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };
  const policyOnlyEngagement = {
    ...baseEngagement,
    id: "eng-policy-only",
    title: "SOC 2 Policy Only",
  };
  const mixedEngagement = {
    ...baseEngagement,
    id: "eng-mixed",
    title: "SOC 2 Mixed Records",
    reviewItems: 3,
    itemsToReview: 3,
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator,
      members: [
        memberRow(operator.memberId, "Priya Shah", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, engagements: [policyOnlyEngagement, mixedEngagement], nextAfter: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-policy-only$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: policyOnlyEngagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      policies: [pinnedPolicy],
      policyRosters: [pinnedPolicyRoster],
      hasFeedback: false,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-mixed$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: mixedEngagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      controls: [pinnedControl],
      documentVersions: [pinnedDoc],
      policies: [pinnedPolicy],
      hasFeedback: false,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-(?:policy-only|mixed)\/feedback(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-(?:policy-only|mixed)\/exports(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signingConfigured: false, signingFingerprint: null, exports: [], nextAfter: null },
  }));

  // 1. Policy-only peek excludes policies and rosters from Selected evidence.
  await page.goto("/?view=engagements&peek=eng-policy-only");
  const policyPeek = page.getByRole("dialog", { name: policyOnlyEngagement.title });
  const policySections = policyPeek.getByRole("list", { name: "Engagement sections" });
  await expect(policySections.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Selected evidence", exact: true }) })).toContainText("0");
  await expect(policySections.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Policies", exact: true }) })).toContainText("1");
  await expect(policySections.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Policy rosters", exact: true }) })).toContainText("1");

  // 2. Mixed peek counts only evidence items (1 control + 1 document = 2, excluding policy) and opens Selected evidence directly.
  await page.goto("/?view=engagements&peek=eng-mixed");
  const mixedPeek = page.getByRole("dialog", { name: mixedEngagement.title });
  const mixedSections = mixedPeek.getByRole("list", { name: "Engagement sections" });
  await expect(mixedSections.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Selected evidence", exact: true }) })).toContainText("2");
  await expect(mixedSections.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Policies", exact: true }) })).toContainText("1");
  await mixedSections.getByRole("link", { name: "Selected evidence", exact: true }).click();
  await expect(page).toHaveURL(/engagement=eng-mixed/);
  await expect(page).toHaveURL(/section=evidence/);
  const mixedDetail = page.locator("#engagement-detail");
  await expect(mixedDetail.getByRole("heading", { name: "Selected evidence (2)", exact: true })).toBeVisible();
  await expect(mixedDetail.getByRole("region", { name: "Documents", exact: true })).toContainText(pinnedDoc.documentTitle);
  await expect(mixedDetail.getByRole("region", { name: "Controls (1)", exact: true })).toContainText(pinnedControl.title);
});

test("Policy-only Selected evidence renders empty state linking to Policies & scope and recovers from invalid item deep links", async ({ page }) => {
  const policyOnlyEngagement = {
    id: "eng-policy-only",
    workspaceId: operator.workspaceId,
    title: "SOC 2 Policy Only",
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "released",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 1,
    itemsToReview: 1,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator,
      members: [
        memberRow(operator.memberId, "Priya Shah", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-policy-only$/, (route) => route.fulfill({
    json: {
      access: operator,
      engagement: policyOnlyEngagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [],
      policies: [pinnedPolicy],
      hasFeedback: false,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-policy-only\/feedback(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/eng-policy-only\/exports(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signingConfigured: false, signingFingerprint: null, exports: [], nextAfter: null },
  }));

  // 1. Policy-only Selected evidence (0) renders a non-blank empty state linking to Policies & scope.
  await page.goto("/?view=engagements&engagement=eng-policy-only&section=evidence");
  const nav = page.getByRole("navigation", { name: "Audit engagement sections" });
  await expect(nav.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Selected evidence", exact: true }) })).toContainText("0");
  const selectedRegion = page.getByRole("region", { name: "Selected evidence (0)", exact: true });
  await expect(selectedRegion.getByRole("heading", { name: "No evidence items selected", exact: true })).toBeVisible();
  await selectedRegion.getByRole("link", { name: "Open Policies & scope", exact: true }).click();
  await expect(page).toHaveURL(/section=governance/);
  await expect(page.getByRole("region", { name: "Policies (1)" })).toContainText(pinnedPolicy.title);

  // 2. Policy-only engagement opened with a stale/invalid ?item= renders recovery UI instead of a blank section.
  await page.goto("/?view=engagements&engagement=eng-policy-only&section=evidence&item=bogus");
  await expect(page.getByRole("heading", { name: "Selected item unavailable", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Clear item selection", exact: true }).click();
  await expect(page).not.toHaveURL(/item=/);
  await expect(selectedRegion.getByRole("heading", { name: "No evidence items selected", exact: true })).toBeVisible();
});

test("Reviewer journey inspects from follow-up with Back, steps with arrows and J/K, auto-advances on Accepted skipping tombstoned checks, and clears item when opening follow-ups", async ({ page }) => {
  const check1 = {
    kind: "check" as const,
    checkId: "check-1",
    evidenceRevisionDigest: digestA,
    title: "Change approval #1",
    withdrawnAt: null,
  };
  const check2Tombstoned = {
    kind: "check" as const,
    checkId: "check-2",
    evidenceRevisionDigest: digestB,
    title: "Tombstoned change approval #2",
    tombstonedAt: "2026-03-01T00:00:00Z",
    redacted: false,
    withdrawnAt: null,
  };
  const check3 = {
    kind: "check" as const,
    checkId: "check-3",
    evidenceRevisionDigest: digestC,
    title: "Change approval #3",
    withdrawnAt: null,
  };
  const check4 = {
    kind: "check" as const,
    checkId: "check-4",
    evidenceRevisionDigest: digestD,
    title: "Change approval #4",
    withdrawnAt: null,
  };

  function makeCheckPayload(id: string, title: string, digest: string) {
    return {
      access: reviewer,
      evidenceRevisionDigest: digest,
      captureDigest: digest,
      evidence: {
        id,
        title,
        description: `Description for ${title}.`,
        repository: "northwind/payments-api",
        checkedAt: "2026-02-01T10:00:00Z",
        status: "passed",
        rule: "Pull requests require independent review before merge.",
        observations: [
          {
            id: `${id}-obs-1`,
            label: "Approval verified",
            detail: "Independent reviewer approved PR before merge.",
            recordedAt: "2026-02-01T10:00:00Z",
            source: "github",
          },
        ],
      },
      exception: null,
      coveredBy: null,
    };
  }

  const checkPayloads = new Map([
    ["check-1", makeCheckPayload("check-1", check1.title, digestA)],
    ["check-3", makeCheckPayload("check-3", check3.title, digestC)],
    ["check-4", makeCheckPayload("check-4", check4.title, digestD)],
  ]);

  const checkFollowUp: AuditFeedbackEvent = {
    id: "101",
    kind: "follow_up",
    selection: { kind: "check", checkId: check1.checkId, evidenceRevisionDigest: check1.evidenceRevisionDigest },
    followUpId: null,
    disposition: null,
    message: "Please confirm branch protection was active on release day.",
    authorMemberId: reviewer.memberId,
    authorDisplayName: "Daniel Okafor",
    author: person(reviewer.memberId, "Daniel Okafor"),
    authorRole: "reviewer",
    recordedAt: "2026-02-05T10:00:00Z",
  };
  const controlFollowUp: AuditFeedbackEvent = {
    id: "102",
    kind: "follow_up",
    selection: { kind: "control", controlId: pinnedControl.controlId, revision: pinnedControl.revision },
    followUpId: null,
    disposition: null,
    message: "Confirm who signed off quarterly access recertification.",
    authorMemberId: reviewer.memberId,
    authorDisplayName: "Daniel Okafor",
    author: person(reviewer.memberId, "Daniel Okafor"),
    authorRole: "reviewer",
    recordedAt: "2026-02-05T11:00:00Z",
  };

  const feedbackEntries: AuditFeedbackEvent[] = [controlFollowUp, checkFollowUp];
  const postedDispositions: Array<{ checkId?: string; disposition?: string }> = [];

  const engagement = {
    id: "eng-reviewer-journey",
    workspaceId: reviewer.workspaceId,
    title: "SOC 2 Reviewer Journey",
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "in_review",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 5,
    itemsToReview: 4,
    openFollowUps: 2,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: reviewer,
      members: [
        memberRow(operator.memberId, "Priya Shah", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-reviewer-journey$/, (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [check1, check2Tombstoned, check3, check4],
      controls: [pinnedControl],
      hasFeedback: true,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-reviewer-journey\/checks\/([^/]+)\/revisions\/.+/, (route) => {
    const match = route.request().url().match(/\/checks\/([^/]+)\/revisions\//);
    const payload = match?.[1] ? checkPayloads.get(match[1]) : undefined;
    if (!payload) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: payload });
  });
  await page.route(/\/api\/audit-engagements\/eng-reviewer-journey\/feedback\/(101|102)(?:\?|$)/, (route) => {
    const isCtrl = route.request().url().includes("/feedback/102");
    return route.fulfill({
      json: {
        access: reviewer,
        followUp: isCtrl ? controlFollowUp : checkFollowUp,
        resolved: false,
        entries: [],
        nextBefore: null,
      },
    });
  });
  await page.route(/\/api\/audit-engagements\/eng-reviewer-journey\/feedback(?:\?|$)/, async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: reviewer, entries: feedbackEntries, nextBefore: null } });
    }
    const body = route.request().postDataJSON() as {
      action: "disposition" | "follow_up";
      selection: AuditFeedbackEvent["selection"];
      disposition?: AuditFeedbackEvent["disposition"];
      rationale?: string;
      prompt?: string;
    };
    const nextEvent: AuditFeedbackEvent = {
      id: String(200 + feedbackEntries.length),
      kind: body.action,
      selection: body.selection,
      followUpId: null,
      disposition: body.disposition ?? null,
      message: body.rationale ?? body.prompt ?? null,
      authorMemberId: reviewer.memberId,
      authorDisplayName: "Daniel Okafor",
      author: person(reviewer.memberId, "Daniel Okafor"),
      authorRole: "reviewer",
      recordedAt: "2026-02-06T12:00:00Z",
    };
    if (body.action === "disposition") {
      postedDispositions.push({
        checkId: body.selection.kind === "check" ? body.selection.checkId : undefined,
        disposition: body.disposition ?? undefined,
      });
    }
    feedbackEntries.unshift(nextEvent);
    return route.fulfill({ status: 201, json: nextEvent });
  });

  // 1. Inspect from Follow-up thread clears followUp=, unmounts the thread, focuses #pinned-check-heading, and Back restores it.
  await page.goto("/?view=engagements&engagement=eng-reviewer-journey&section=feedback&followUp=101");
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await expect(page.locator("#pinned-check-heading")).toHaveCount(0);

  await page.getByRole("button", { name: `Inspect ${check1.title}`, exact: true }).click();
  await expect(page).toHaveURL(/section=evidence/);
  await expect(page).toHaveURL(/check=check-1/);
  await expect(page).not.toHaveURL(/followUp=/);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toHaveCount(0);
  await expect(page.locator("#pinned-check-heading")).toHaveText(check1.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  await page.goBack();
  await expect(page).toHaveURL(/followUp=101/);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await expect(page.locator("#pinned-check-heading")).toHaveCount(0);

  // 2. Opening a follow-up thread from a pinned control while item= is set clears item= and does not keep PinnedEvidencePanel mounted.
  await page.getByRole("button", { name: `Inspect ${check1.title}`, exact: true }).click();
  await expect(page.locator("#pinned-check-heading")).toHaveText(check1.title);
  await page.getByRole("button", { name: "Inspect Quarterly Access Review, revision 1", exact: true }).click();
  const controlDrawer = page.getByRole("dialog", { name: pinnedControl.title });
  await controlDrawer.getByRole("button", { name: /Open thread$/ }).click();
  await expect(page).toHaveURL(/section=feedback/);
  await expect(page).toHaveURL(/followUp=102/);
  await expect(page).not.toHaveURL(/item=/);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await expect(page.locator("#pinned-check-heading")).toHaveCount(0);

  // Direct deep link carrying both item= and followUp= keeps PinnedEvidencePanel unmounted on Reviewer feedback.
  await page.goto(`/?view=engagements&engagement=eng-reviewer-journey&item=check&check=check-1&revision=${digestA}&followUp=101`);
  await expect(page.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
  await expect(page.locator("#pinned-check-heading")).toHaveCount(0);

  // 3. Stepping via Previous/Next buttons and J/K moves focus to each item heading.
  await page.getByRole("button", { name: `Inspect ${check1.title}`, exact: true }).click();
  await expect(page.locator("#pinned-check-heading")).toHaveText(check1.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();
  const navRow = page.getByLabel("Pinned evidence navigation", { exact: true });
  await expect(navRow).toContainText("Item 1 of 4");

  await navRow.getByRole("button", { name: "Next item", exact: true }).click();
  await expect(navRow).toContainText("Item 2 of 4");
  await expect(page.locator("#pinned-tombstoned-heading")).toHaveText(check2Tombstoned.title);
  await expect(page.locator("#pinned-tombstoned-heading")).toBeFocused();

  await navRow.getByRole("button", { name: "Previous item", exact: true }).click();
  await expect(navRow).toContainText("Item 1 of 4");
  await expect(page.locator("#pinned-check-heading")).toHaveText(check1.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  await page.keyboard.press("j");
  await expect(page.locator("#pinned-tombstoned-heading")).toBeFocused();
  await page.keyboard.press("j");
  await expect(navRow).toContainText("Item 3 of 4");
  await expect(page.locator("#pinned-check-heading")).toHaveText(check3.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  await page.keyboard.press("k");
  await expect(page.locator("#pinned-tombstoned-heading")).toBeFocused();
  await page.keyboard.press("k");
  await expect(navRow).toContainText("Item 1 of 4");
  await expect(page.locator("#pinned-check-heading")).toHaveText(check1.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  // 4. Accepted auto-advances past tombstoned check-2 to check-3 and focuses #pinned-check-heading after FormDrawer finishes closing.
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition", exact: true });
  await expect(dispDrawer).toBeVisible();
  // The drawer opens with no disposition picked: a rationale alone does not record one, and nothing is sent.
  await expect(dispDrawer.getByRole("radio", { checked: true })).toHaveCount(0);
  await dispDrawer.getByLabel("Disposition rationale").fill("Verified approval record.");
  await expect(dispDrawer.getByRole("status").filter({ hasText: "Choose a disposition." })).toBeVisible();
  await expect(dispDrawer.getByRole("button", { name: "Record disposition", exact: true })).toHaveAttribute("aria-disabled", "true");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).dispatchEvent("click");
  await expect(dispDrawer).toBeVisible();
  expect(postedDispositions).toHaveLength(0);
  await dispDrawer.getByRole("radio", { name: "Accepted", exact: true }).check();
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/check=check-3/);
  await expect(navRow).toContainText("Item 3 of 4");
  await expect(page.locator("#pinned-check-heading")).toHaveText(check3.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  // 5. Follow-up requested stays on check-3 instead of auto-advancing.
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toBeVisible();
  await dispDrawer.getByRole("radio", { name: "Follow-up requested", exact: true }).check();
  await dispDrawer.getByLabel("Disposition rationale").fill("Need deployment ticket link.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/check=check-3/);
  await expect(page.locator("#pinned-check-heading")).toHaveText(check3.title);

  // 6. Exception noted stays on check-4 instead of auto-advancing.
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/check=check-4/);
  await expect(page.locator("#pinned-check-heading")).toHaveText(check4.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toBeVisible();
  await dispDrawer.getByRole("radio", { name: "Exception noted", exact: true }).check();
  await dispDrawer.getByLabel("Disposition rationale").fill("Emergency hotfix bypass documented.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toHaveCount(0);
  await expect(page).toHaveURL(/check=check-4/);
  await expect(page.locator("#pinned-check-heading")).toHaveText(check4.title);

  expect(postedDispositions).toEqual([
    { checkId: "check-1", disposition: "accepted" },
    { checkId: "check-3", disposition: "follow_up_requested" },
    { checkId: "check-4", disposition: "exception_noted" },
  ]);
});

test("Overview keeps lifecycle states authoritative, counts missing document redactions, routes governance-only waiting items to Policies & scope, and surfaces signing probe auth errors", async ({ page }) => {
  const baseEngagement = {
    workspaceId: operator.workspaceId,
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 2,
    itemsToReview: 1,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: [],
  };

  const docMissingRedaction: SelectedDocumentVersion = {
    ...pinnedDoc,
    redactionMissing: true,
    redacted: false,
  };

  const detailById: Record<string, Record<string, unknown>> = {
    "eng-completed": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-completed",
        title: "Completed Audit",
        state: "completed",
        completedAt: "2026-04-02T09:00:00Z",
        openFollowUps: 1,
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: true })],
      selections: [],
      policies: [pinnedPolicy],
      hasFeedback: true,
      reviewSummary: {
        accepted: 0,
        waitingForReview: 1,
        flagged: 1,
        notProvided: 0,
        byKind: [{ kind: "policy", total: 2, accepted: 0, waitingForReview: 1, flagged: 1, notProvided: 0 }],
      },
    },
    "eng-revoked": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-revoked",
        title: "Revoked Audit",
        state: "released",
        revokedAt: "2026-03-15T09:00:00Z",
        revokedByMemberId: operator.memberId,
        openFollowUps: 1,
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: true })],
      selections: [],
      policies: [pinnedPolicy],
      hasFeedback: true,
      reviewSummary: {
        accepted: 0,
        waitingForReview: 1,
        flagged: 1,
        notProvided: 0,
        byKind: [{ kind: "policy", total: 2, accepted: 0, waitingForReview: 1, flagged: 1, notProvided: 0 }],
      },
    },
    "eng-scheduled": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-scheduled",
        title: "Scheduled Audit",
        state: "access_scheduled",
        accessStartsOn: "2027-01-15",
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: false })],
      selections: [],
      policies: [pinnedPolicy],
      hasFeedback: false,
      reviewSummary: {
        accepted: 0,
        waitingForReview: 2,
        flagged: 0,
        notProvided: 0,
        byKind: [{ kind: "policy", total: 2, accepted: 0, waitingForReview: 2, flagged: 0, notProvided: 0 }],
      },
    },
    "eng-ended": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-ended",
        title: "Access Ended Audit",
        state: "access_ended",
        accessEndsOn: "2026-03-01",
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: false })],
      selections: [],
      policies: [pinnedPolicy],
      hasFeedback: false,
      reviewSummary: {
        accepted: 0,
        waitingForReview: 2,
        flagged: 0,
        notProvided: 0,
        byKind: [{ kind: "policy", total: 2, accepted: 0, waitingForReview: 2, flagged: 0, notProvided: 0 }],
      },
    },
    "eng-draft-doc-redaction": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-draft-doc-redaction",
        title: "Draft Redaction Audit",
        state: "draft",
        releasedAt: null,
        restrictedExportClasses: ["document_versions"],
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: true })],
      selections: [],
      documentVersions: [docMissingRedaction],
      hasFeedback: false,
    },
    "eng-gov-waiting": {
      access: operator,
      engagement: {
        ...baseEngagement,
        id: "eng-gov-waiting",
        title: "Governance Waiting Audit",
        state: "in_review",
      },
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true, signedIn: true })],
      selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digestA, title: "Approved Check", withdrawnAt: null }],
      policies: [pinnedPolicy],
      hasFeedback: true,
      reviewSummary: {
        accepted: 1,
        waitingForReview: 1,
        flagged: 0,
        notProvided: 0,
        byKind: [
          { kind: "check", total: 1, accepted: 1, waitingForReview: 0, flagged: 0, notProvided: 0 },
          { kind: "policy", total: 1, accepted: 0, waitingForReview: 1, flagged: 0, notProvided: 0 },
        ],
      },
    },
  };

  const exportsGate: { release: (() => void) | null } = { release: null };
  let exportsReady: Promise<void> | null = null;
  let failExportsAuthForId: string | null = null;

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator,
      members: [
        memberRow(operator.memberId, "Priya Shah", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/([^/?]+)$/, (route) => {
    const id = route.request().url().split("/").pop() ?? "";
    const payload = detailById[id];
    if (!payload) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: payload });
  });
  await page.route(/\/api\/audit-engagements\/[^/]+\/feedback(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  await page.route(/\/api\/audit-engagements\/([^/]+)\/exports(?:\?|$)/, async (route) => {
    const match = route.request().url().match(/\/api\/audit-engagements\/([^/]+)\/exports/);
    if (match?.[1] && match[1] === failExportsAuthForId) {
      failExportsAuthForId = null;
      if (exportsReady) await exportsReady;
      return route.fulfill({ status: 401, json: { error: "unauthorized" } });
    }
    return route.fulfill({
      json: { access: operator, signingConfigured: false, signingFingerprint: null, exports: [], nextAfter: null },
    });
  });

  const overview = page.getByRole("region", { name: "Overview", exact: true });

  // 1. Completed engagement keeps "Engagement completed" authoritative with no active blockers.
  await page.goto("/?view=engagements&engagement=eng-completed");
  await expect(overview).toContainText("Engagement completed");
  await expect(overview.getByRole("list", { name: "Status and blockers" })).toHaveCount(0);

  // 2. Revoked engagement keeps "Access revoked" authoritative with no active blockers.
  await page.goto("/?view=engagements&engagement=eng-revoked");
  await expect(overview).toContainText("Access revoked");
  await expect(overview.getByRole("list", { name: "Status and blockers" })).toHaveCount(0);

  // 3. Scheduled engagement shows "Scheduled for audit team access" without waiting/sign-in blockers.
  await page.goto("/?view=engagements&engagement=eng-scheduled");
  await expect(overview).toContainText("Scheduled for audit team access");
  await expect(overview).not.toContainText("waiting for review");
  await expect(overview).not.toContainText("not yet signed in");

  // 4. Access-ended engagement shows "Reviewer access ended" without waiting/sign-in blockers.
  await page.goto("/?view=engagements&engagement=eng-ended");
  await expect(overview).toContainText("Reviewer access ended");
  await expect(overview).not.toContainText("waiting for review");
  await expect(overview).not.toContainText("not yet signed in");

  // 5. Draft engagement with a document version missing redaction blocks readiness and links to Selected evidence.
  await page.goto("/?view=engagements&engagement=eng-draft-doc-redaction");
  await expect(overview).not.toContainText("Ready to release");
  const missingRedactionItem = overview
    .getByRole("list", { name: "Status and blockers" })
    .getByRole("listitem")
    .filter({ hasText: "1 document missing redacted derivative" });
  await expect(missingRedactionItem.locator('[data-status-tone="warning"] .oc-status-badge')).toHaveCount(1);
  await overview.getByRole("link", { name: "1 document missing redacted derivative", exact: true }).click();
  await expect(page).toHaveURL(/section=evidence/);

  // 6. Governance-only waiting items link to Policies & scope rather than Selected evidence.
  await page.goto("/?view=engagements&engagement=eng-gov-waiting");
  const waitingItem = overview
    .getByRole("list", { name: "Status and blockers" })
    .getByRole("listitem")
    .filter({ hasText: "1 item waiting for review" });
  await expect(waitingItem.locator('[data-status-tone="info"] .oc-status-badge')).toHaveCount(1);
  await overview.getByRole("link", { name: "1 item waiting for review", exact: true }).click();
  await expect(page).toHaveURL(/section=governance/);

  // 7. A 401 from the background signing-status probe triggers sign-in recovery instead of staying signed in.
  exportsReady = new Promise<void>((resolve) => {
    exportsGate.release = resolve;
  });
  failExportsAuthForId = "eng-completed";
  await page.goto("/?view=engagements&engagement=eng-completed");
  await expect(overview).toContainText("Engagement completed");
  exportsGate.release?.();
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view audit engagements", exact: true })).toBeVisible();
});

test("Reviewer defaults to first inspectable pinned selection and keeps stepping reachable from withdrawn deep links", async ({ page }) => {
  const withdrawnCheck = {
    kind: "check" as const,
    checkId: "check-withdrawn",
    evidenceRevisionDigest: digestA,
    title: "[Withdrawn]",
    withdrawnAt: "2026-02-01T10:00:00Z",
    withdrawnByMemberId: operator.memberId,
    withdrawnByName: "Priya Shah",
    withdrawnReason: "Superseded sample.",
  };
  const restrictedCheck = {
    kind: "check" as const,
    checkId: "check-restricted",
    evidenceRevisionDigest: digestB,
    title: "[Redacted]",
    redactionMissing: true,
    withdrawnAt: null,
  };
  const activeCheck1 = {
    kind: "check" as const,
    checkId: "check-active-1",
    evidenceRevisionDigest: digestC,
    title: "Active check #1",
    withdrawnAt: null,
  };
  const activeCheck2 = {
    kind: "check" as const,
    checkId: "check-active-2",
    evidenceRevisionDigest: digestD,
    title: "Active check #2",
    withdrawnAt: null,
  };

  function makeCheckResponse(id: string, title: string, digest: string) {
    return {
      access: reviewer,
      evidenceRevisionDigest: digest,
      captureDigest: digest,
      evidence: {
        id,
        title,
        description: `Evidence for ${title}.`,
        repository: "northwind/payments-api",
        checkedAt: "2026-02-02T10:00:00Z",
        status: "passed",
        rule: "Pull requests require independent approval.",
        observations: [],
      },
      exception: null,
      coveredBy: null,
    };
  }

  const engagement = {
    id: "eng-withdrawn-first",
    workspaceId: reviewer.workspaceId,
    title: "Withdrawn First Audit",
    periodFrom: "2026-01-01",
    periodUntil: "2026-04-01",
    asOfOn: null,
    periodState: "ended",
    assuranceType: "soc2_type2",
    lifecycle: "active",
    scopeEntries: [],
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-01-01T09:00:00Z",
    revokedAt: null,
    revokedByMemberId: null,
    state: "released",
    releasedAt: "2026-01-02T09:00:00Z",
    completedAt: null,
    accessStartsOn: "2026-01-01",
    accessEndsOn: "9999-12-31",
    activeReviewers: 1,
    removedReviewers: 0,
    reviewItems: 4,
    itemsToReview: 2,
    openFollowUps: 0,
    invitedByDisplayName: "Priya Shah",
    restrictedExportClasses: ["check_receipts"],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: reviewer,
      members: [
        memberRow(operator.memberId, "Priya Shah", "operator"),
        memberRow(reviewer.memberId, "Daniel Okafor", "reviewer"),
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-withdrawn-first$/, (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement,
      reviewers: [reviewerRecord(reviewer.memberId, "Daniel Okafor", { lead: true })],
      selections: [withdrawnCheck, restrictedCheck, activeCheck1, activeCheck2],
      hasFeedback: false,
    },
  }));
  await page.route(/\/api\/audit-engagements\/eng-withdrawn-first\/checks\/check-active-1\/revisions\/.+/, (route) =>
    route.fulfill({ json: makeCheckResponse("check-active-1", activeCheck1.title, digestC) }),
  );
  await page.route(/\/api\/audit-engagements\/eng-withdrawn-first\/checks\/check-active-2\/revisions\/.+/, (route) =>
    route.fulfill({ json: makeCheckResponse("check-active-2", activeCheck2.title, digestD) }),
  );
  await page.route(/\/api\/audit-engagements\/eng-withdrawn-first\/feedback(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  // 1. Opening Selected evidence without ?item= skips withdrawn and redaction-missing checks and enables stepping.
  await page.goto("/?view=engagements&engagement=eng-withdrawn-first&section=evidence");
  await expect(page.locator("#pinned-check-heading")).toHaveText(activeCheck1.title);
  const navRow = page.getByLabel("Pinned evidence navigation", { exact: true });
  await expect(navRow).toContainText("Item 1 of 2");
  await page.keyboard.press("j");
  await expect(navRow).toContainText("Item 2 of 2");
  await expect(page.locator("#pinned-check-heading")).toHaveText(activeCheck2.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();

  // 2. Deep-linking directly to the withdrawn item keeps stepping into the inspectable list reachable.
  await page.goto(`/?view=engagements&engagement=eng-withdrawn-first&section=evidence&item=check&check=check-withdrawn&revision=${digestA}`);
  await expect(page.locator("#pinned-withdrawn-heading")).toBeVisible();
  await expect(navRow.getByRole("button", { name: "Next item", exact: true })).toBeEnabled();
  await navRow.getByRole("button", { name: "Next item", exact: true }).click();
  await expect(navRow).toContainText("Item 1 of 2");
  await expect(page.locator("#pinned-check-heading")).toHaveText(activeCheck1.title);
  await expect(page.locator("#pinned-check-heading")).toBeFocused();
});
