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

test("Selected evidence count excludes policies and rosters across peek and record page, and shows a non-blank empty state on a policy-only engagement", async ({ page }) => {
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

  // 3. Policy-only Selected evidence (0) renders a non-blank empty state linking to Policies & scope.
  await page.goto("/?view=engagements&engagement=eng-policy-only&section=evidence");
  const nav = page.getByRole("navigation", { name: "Audit engagement sections" });
  await expect(nav.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Selected evidence", exact: true }) })).toContainText("0");
  const selectedRegion = page.getByRole("region", { name: "Selected evidence (0)", exact: true });
  await expect(selectedRegion.getByRole("heading", { name: "No evidence items selected", exact: true })).toBeVisible();
  await selectedRegion.getByRole("link", { name: "Open Policies & scope", exact: true }).click();
  await expect(page).toHaveURL(/section=governance/);
  await expect(page.getByRole("region", { name: "Policies (1)" })).toContainText(pinnedPolicy.title);
});
