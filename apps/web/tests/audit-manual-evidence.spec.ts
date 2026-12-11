import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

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

async function mockWorkspace(page: Page, access: typeof reviewer) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
}

test("the pinned record names its stored file, and only an operator downloads it (reviewer)", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockWorkspace(page, reviewer);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], manualEvidenceSelections: [pinnedRecord] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));
  await page.route("**/api/audit-engagements/audit-1/controls/12/manual-evidence/23", (route) =>
    route.fulfill({ json: { access: reviewer, evidence: { ...evidence, document: stored } } }));
  await page.goto("/?view=engagements&engagement=audit-1&section=evidence");
  const pinned = page.getByRole("region", { name: "Pinned manual evidence" });
  await pinned.getByRole("button", { name: `Inspect ${ledgerLabel}` }).click();
  await expect(pinned.getByText(stored.fileName, { exact: true })).toBeVisible();
  await expect(pinned.locator('[data-status-form="plain"]', { hasText: "Reference only, no stored file" })).toHaveCount(0);
  const download = pinned.getByRole("link", { name: `Download ${stored.fileName}, version ${stored.version}` });
  await expect(download).toHaveCount(0);
});
