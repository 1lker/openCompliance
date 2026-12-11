import { mockPeriodPreview } from "./periodPreviewMock";
import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { chooseAuditType } from "./support/engagementAssurance";
import { chooseSectionPicker } from "./support/sectionPicker";
import { truncateMiddle } from "../src/ui/truncate";
import { chooseEvidenceTypes, manualEvidenceCandidate, routeEvidenceCandidates, trayCount } from "./support/engagementPicker";

const operator = { workspaceId: "alpha", memberId: "operator", role: "operator" } as const;
const reviewer = { workspaceId: "alpha", memberId: "auditor", role: "reviewer" } as const;
const engagement = {
  id: "audit-1", workspaceId: "alpha", title: "Access review assessment", ...releasedTeam,
  createdByMemberId: "operator", periodFrom: "2026-11-01", periodUntil: "2026-12-01", periodState: "ended", createdAt: "2026-12-02T12:00:00Z",
  createdBy: person("operator", "Priya Shah"),
} satisfies components["schemas"]["AuditEngagement"];
const control = {
  id: "12", title: "Quarterly access review", objective: "Confirm timely review", scope: "Production",
  ownerMemberId: "operator", ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-01-12", createdByMemberId: "operator", createdAt: "2026-12-01T01:00:00Z",
  revision: 1, revisedByMemberId: "operator", revisedAt: "2026-12-01T01:00:00Z",
} satisfies import("../src/controls/transport").Control;
const evidence = {
  id: "23", title: "November access register", controlRevision: 1,
  evidenceOn: "2026-11-01", documentReference: "NOVEMBER-REGISTER.pdf",
  documentDigest: `sha256:${"a".repeat(64)}`, submittedByMemberId: "operator", submittedBy: person("operator", "Priya Shah"),
  recordedAt: "2026-12-02T12:00:00Z", acceptance: null, document: null,
} satisfies components["schemas"]["ManualEvidence"];
const pinnedEvidence = (id: string, title: string) => ({
  controlId: control.id, manualEvidenceId: id, title, controlTitle: control.title, controlRevision: 1,
}) satisfies components["schemas"]["PinnedManualEvidence"];
const pinnedRecord = pinnedEvidence(evidence.id, evidence.title);
const manualLabel = (title: string) => `Manual evidence · ${title}, control ${control.title}, revision 1`;
const ledgerLabel = manualLabel(evidence.title);
const stored = {
  documentId: "81", version: 2, digest: evidence.documentDigest, fileName: "november-register.pdf",
  contentType: "application/pdf", sizeBytes: 4096,
} satisfies components["schemas"]["StoredEvidenceFile"];

async function mockWorkspace(page: Page, access: typeof operator | typeof reviewer) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
}

test("operator pins scoped manual evidence explicitly and preserves the exact creation retry", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page, operator);
  await mockPeriodPreview(page, {
    "23": { date: evidence.evidenceOn, kind: "evidence_dated" },
    "24": { date: "2026-12-01", kind: "evidence_dated" },
  });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  const outsideManual = manualEvidenceCandidate({
    controlId: control.id,
    controlTitle: control.title,
    controlRevision: 1,
    manualEvidenceId: "24",
    title: "Outside period register",
    evidenceOn: "2026-12-01",
    documentReference: evidence.documentReference,
    recordedAt: "2026-12-03T12:00:00Z",
  });
  const insideManual = manualEvidenceCandidate({
    controlId: control.id,
    controlTitle: control.title,
    controlRevision: 1,
    manualEvidenceId: evidence.id,
    title: evidence.title,
    evidenceOn: evidence.evidenceOn,
    documentReference: evidence.documentReference,
    recordedAt: evidence.recordedAt,
  });
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    return route.fulfill({
      json: afterKey === outsideManual.key
        ? { access: operator, items: [insideManual], nextCursor: null }
        : {
          access: operator,
          items: [outsideManual],
          nextCursor: { sortAt: outsideManual.sortAt, kind: outsideManual.detail.kind, key: outsideManual.key },
        },
    });
  });
  const writes: components["schemas"]["CreateAuditEngagement"][] = [];
  let created = false;
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") return route.fulfill({
      json: { access: operator, engagements: created ? [engagement] : [], nextAfter: null },
    });
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    created = true;
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], manualEvidenceSelections: [pinnedRecord] },
  }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  await chooseEvidenceTypes(page, ["Manual evidence"], form);
  const pickerTable = form.getByRole("table", { name: "Evidence records", exact: true });
  await expect(pickerTable.getByRole("row").filter({ hasText: "Outside period register" })).toContainText("outside period");
  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  const insideRow = pickerTable.getByRole("row").filter({ hasText: evidence.title });
  await expect(insideRow).toContainText(evidence.documentReference);
  await expect(insideRow.getByRole("link")).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  await expect(form.getByRole("button", { name: "Create engagement", exact: true })).toBeDisabled();
  expect(writes).toHaveLength(0);
  await insideRow.getByRole("checkbox").check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  const submit = form.getByRole("button", { name: "Create engagement", exact: true });
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();
  await submit.click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({
    assuranceType: "soc2_type2",
    workspaceId: operator.workspaceId, memberId: operator.memberId,
    requestId: expect.stringMatching(/^eng-/), accessStartsOn: "2026-12-01", accessEndsOn: "2027-12-31",
    title: engagement.title, periodFrom: engagement.periodFrom, periodUntil: engagement.periodUntil,
    selections: [], manualEvidenceSelections: [{ controlId: "12", manualEvidenceId: "23" }],
  });
});

test("assigned reviewer opens a manual feedback thread and inspects its exact custody record", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page, reviewer);
  let privateReads = 0;
  await page.route(/\/api\/controls(?:\/|\?|$)/, (route) => {
    privateReads += 1;
    return route.fulfill({ status: 404 });
  });
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: {
      access: reviewer, engagement, selections: [],
      manualEvidenceSelections: [pinnedRecord, pinnedEvidence("24", "Unselected private reference")],
    },
  }));
  const reads: string[] = [];
  let changedDigest = false;
  await page.route("**/api/audit-engagements/audit-1/controls/12/manual-evidence/*", (route) => {
    const id = new URL(route.request().url()).pathname.split("/").at(-1);
    reads.push(id ?? "");
    return route.fulfill({
      json: {
        access: reviewer,
        evidence: id === "23" ? { ...evidence, documentDigest: changedDigest ? `sha256:${"b".repeat(64)}` : evidence.documentDigest } : { ...evidence, id: "999", title: "Unselected private reference" },
      },
    });
  });
  const target = { kind: "manual_evidence", controlId: "12", manualEvidenceId: "23", controlRevision: 1, documentDigest: evidence.documentDigest };
  const followUp = { id: "71", selection: target, kind: "follow_up", message: "Who retained this register?",
    authorMemberId: reviewer.memberId, authorRole: "reviewer", recordedAt: engagement.createdAt };
  let feedbackRequests = 0;
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) => {
    feedbackRequests += 1;
    return route.fulfill({ json: { access: reviewer, entries: [followUp], nextBefore: null } });
  });

  await page.route("**/api/audit-engagements/audit-1/feedback/71*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null, followUp, resolved: false },
  }));
  await page.goto("/?view=engagements&engagement=audit-1&manualEvidenceId=999&section=evidence");
  const pinned = page.getByRole("region", { name: "Pinned manual evidence" });
  await expect(pinned).toBeVisible();
  expect(reads).toEqual([]);
  const openFeedback = async () => {
    if ((page.viewportSize()?.width ?? 1440) >= 1024) {
      await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Reviewer feedback/ }).click();
    } else {
      await chooseSectionPicker(page, "Audit engagement sections", "Reviewer feedback");
    }
  };
  await openFeedback();
  const ledger = page.getByRole("region", { name: "Feedback ledger" });
  await expect(ledger.getByText(followUp.message)).toBeVisible();
  // The entry's author arrives as a member ID with no person: the ledger says so, never the ID.
  await expect(ledger.getByText("Unknown member")).toBeVisible();
  await expect(ledger.getByText(reviewer.memberId, { exact: true })).toHaveCount(0);
  await ledger.getByRole("button", { name: `Actions for Follow-up question on ${ledgerLabel}` }).click();
  await page.getByRole("menuitem", { name: "Open thread 71" }).click();
  await expect(page.getByRole("button", { name: "Resolve follow-up", exact: true })).toBeVisible();
  await ledger.getByRole("button", { name: `Actions for Follow-up question on ${ledgerLabel}` }).click();
  await page.getByRole("menuitem", { name: `Inspect ${ledgerLabel}` }).click();
  await expect(pinned.getByRole("heading")).toBeFocused();
  await expect(pinned.getByText(evidence.documentReference, { exact: true })).toBeVisible();
  await expect(pinned.getByText(truncateMiddle(evidence.documentDigest), { exact: true })).toBeVisible();
  await expect(pinned.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(pinned).not.toContainText(evidence.submittedByMemberId);
  await expect(pinned.getByRole("link")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record disposition" })).toHaveCount(0);
  expect(feedbackRequests).toBeGreaterThan(0);
  expect(privateReads).toBe(0);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

  await pinned.getByRole("button", { name: `Inspect ${manualLabel("Unselected private reference")}` }).click();
  await expect(pinned.getByRole("alert").filter({ hasText: "Could not load pinned manual evidence" })).toBeVisible();
  await expect(pinned.getByText(evidence.documentReference, { exact: true })).toHaveCount(0);
  await expect(pinned.getByText("Unselected private reference", { exact: true })).toHaveCount(0);
  expect(reads).toEqual(["23", "24"]);
  changedDigest = true;
  await openFeedback();
  await expect(ledger).not.toContainText("for control 12");
  await ledger.getByRole("button", { name: `Actions for Follow-up question on ${ledgerLabel}` }).click();
  await page.getByRole("menuitem", { name: `Inspect ${ledgerLabel}` }).click();
  const mismatch = pinned.getByRole("alert").filter({ hasText: "The selected custody record does not match this feedback." });
  await expect(mismatch).toBeVisible();
  await pinned.getByRole("button", { name: "Retry" }).click();
  await expect(mismatch).toBeVisible();
  await expect(pinned.getByText(evidence.documentReference, { exact: true })).toHaveCount(0);
  expect(reads).toEqual(["23", "24", "23", "23"]);
});

test("a failed period check keeps Review disabled with a retry, then enables it", async ({ page }) => {
  await mockWorkspace(page, operator);
  await mockPeriodPreview(page, { "23": { date: evidence.evidenceOn, kind: "evidence_dated" } });
  let previewFails = true;
  await page.route("**/api/audit-engagements/period-preview", (route) => previewFails
    ? route.fulfill({ status: 500, json: { error: "evidence_unavailable" } })
    : route.fallback());
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  await routeEvidenceCandidates(page, operator, [
    manualEvidenceCandidate({
      controlId: control.id,
      controlTitle: control.title,
      controlRevision: 1,
      manualEvidenceId: evidence.id,
      title: evidence.title,
      evidenceOn: evidence.evidenceOn,
      documentReference: evidence.documentReference,
      recordedAt: evidence.recordedAt,
    }),
  ]);
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: operator, engagements: [], nextAfter: null },
  }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  await chooseEvidenceTypes(page, ["Manual evidence"], form);

  const row = form.getByRole("table", { name: "Evidence records", exact: true }).getByRole("row").filter({ hasText: evidence.title });
  await expect(form.getByRole("alert").filter({ hasText: "The period check could not be completed" })).toBeVisible();
  await expect(row.getByText("Period check failed", { exact: true })).toBeVisible();
  await expect(row.getByText("Checking period")).toHaveCount(0);

  previewFails = false;
  await form.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(row).toContainText("in period");
  await expect(form.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

for (const access of [operator, reviewer]) {
  test(`the pinned record names its stored file, and only an operator downloads it (${access.role})`, async ({ page }) => {
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await mockWorkspace(page, access);
    await page.route("**/api/audit-engagements", (route) =>
      route.fulfill({ json: { access, engagements: [engagement], nextAfter: null } }));
    await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
      json: { access, engagement, selections: [], manualEvidenceSelections: [pinnedRecord] },
    }));
    await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
      route.fulfill({ json: { access, entries: [], nextBefore: null } }));
    await page.route("**/api/audit-engagements/audit-1/controls/12/manual-evidence/23", (route) =>
      route.fulfill({ json: { access, evidence: { ...evidence, document: stored } } }));
    await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
    const pinned = page.getByRole("region", { name: "Pinned manual evidence" });
    await pinned.getByRole("button", { name: `Inspect ${ledgerLabel}` }).click();
    await expect(pinned.getByText(stored.fileName, { exact: true })).toBeVisible();
    await expect(pinned.locator('[data-status-form="plain"]', { hasText: "Reference only, no stored file" })).toHaveCount(0);
    const download = pinned.getByRole("link", { name: `Download ${stored.fileName}, version ${stored.version}` });
    if (access.role === "operator") {
      await expect(download).toHaveAttribute("href", `/api/documents/${stored.documentId}/versions/${stored.version}/download`);
    } else {
      await expect(download).toHaveCount(0);
    }
  });
}
