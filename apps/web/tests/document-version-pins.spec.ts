import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { releasedTeam } from "./support/auditTeam";
import { changePolicy, chooseAuditType, routeAssuranceChoices } from "./support/engagementAssurance";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } as const;
const reviewer = { workspaceId: "northwind", memberId: "marco-ruiz", role: "reviewer" } as const;
const control = {
  id: "12", title: "Quarterly access review", objective: "Confirm timely access reviews.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, owner: { id: operator.memberId, displayName: "Priya Shah", active: true },
  applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-01-12", createdByMemberId: operator.memberId, createdAt: "2026-12-01T09:00:00Z",
  revision: 2, revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"), revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];
const digestOne = `sha256:${"4e".repeat(32)}`;
const digestTwo = `sha256:${"a7".repeat(32)}`;
const pin = {
  id: "41", controlId: control.id, controlRevision: 2, documentId: "7", documentTitle: "Access review register",
  version: 1, digest: digestOne, fileName: "access-review-q3.pdf", contentType: "application/pdf", sizeBytes: 48213,
  uploadedAt: "2026-10-02T08:15:00Z", evidenceOn: "2026-09-30", pinnedByMemberId: operator.memberId,
  pinnedByName: "Priya Shah", pinnedAt: "2026-10-03T09:00:00Z", latestVersion: 2, newerVersionExists: true,
} satisfies components["schemas"]["DocumentPin"];
const engagement = {
  id: "audit-1", workspaceId: "northwind", title: "Q3 access review audit", ...releasedTeam,
  createdByMemberId: operator.memberId, periodFrom: "2026-07-01", periodUntil: "2026-10-01", periodState: "ended",
  createdAt: "2026-10-04T12:00:00Z",
  createdBy: person(operator.memberId, "Priya Shah"),
} satisfies components["schemas"]["AuditEngagement"];
const selected = {
  controlId: control.id, pinId: pin.id, documentId: pin.documentId, documentTitle: pin.documentTitle, version: 1,
  digest: digestOne, fileName: pin.fileName, contentType: pin.contentType, sizeBytes: pin.sizeBytes,
  uploadedAt: pin.uploadedAt, evidenceOn: pin.evidenceOn, withdrawnByMemberId: null, withdrawnByName: null, withdrawnAt: null,
} satisfies components["schemas"]["SelectedDocumentVersion"];
const withdrawn = {
  ...selected, pinId: "42", documentId: "8", documentTitle: "Joiner and leaver log", fileName: "joiners-q3.csv",
  contentType: "text/csv", digest: digestTwo, withdrawnByMemberId: operator.memberId, withdrawnByName: "Priya Shah",
  withdrawnAt: "2026-10-05T10:30:00Z",
} satisfies components["schemas"]["SelectedDocumentVersion"];

async function mockSession(page: Page, access: typeof operator | typeof reviewer) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  // The workspace shell and the create form read the check list from /api/checks or its paged form,
  // /api/check-summaries; both answer with no checks.
  await page.route((url) => url.pathname === "/api/checks" || url.pathname === "/api/check-summaries",
    (route) => route.fulfill({ json: { access, checks: [], nextCursor: null } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
}

test("a control keeps its pinned version, notes the newer one and pins an exact version with its evidence date", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) => route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  const writes: components["schemas"]["PinDocumentVersion"][] = [];
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["PinDocumentVersion"];
      writes.push(body);
      return route.fulfill({ status: 201, json: { access: operator, pin: { ...pin, id: "43", version: 2, digest: digestTwo, evidenceOn: body.evidenceOn, newerVersionExists: false } } });
    }
    return route.fulfill({ json: { access: operator, pins: [pin], nextBefore: null } });
  });
  await page.route("**/api/documents", (route) => route.fulfill({
    json: { access: operator, documents: [{ id: "7", title: pin.documentTitle }], total: 1, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] } },
  }));
  await page.route("**/api/documents/7", (route) => route.fulfill({
    json: { access: operator, document: { id: "7", title: pin.documentTitle }, nextBefore: null,
      limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      versions: [
        { version: 2, digest: digestTwo, sizeBytes: 50211, contentType: "application/pdf", fileName: "access-review-q4.pdf", uploadedByMemberId: operator.memberId, uploadedAt: "2026-11-02T08:00:00Z" },
        { version: 1, digest: digestOne, sizeBytes: 48213, contentType: "application/pdf", fileName: pin.fileName, uploadedByMemberId: operator.memberId, uploadedAt: pin.uploadedAt },
      ] },
  }));

  await page.goto("/?view=controls");
  await page.getByRole("button", { name: control.title, exact: true }).click();
  await page.getByRole("button", { name: "View manual evidence" }).click();
  const section = page.getByRole("region", { name: "Pinned documents", exact: true });
  const item = section.getByRole("listitem").filter({ hasText: pin.documentTitle });
  await expect(item.getByText(/^Version 1 ·/)).toBeVisible();
  await expect(item.getByText(/Version 2 is newer/)).toBeVisible();
  await expect(item.locator(`time[datetime="${pin.evidenceOn}"]`)).toBeVisible();
  await expect(item.locator(`time[datetime="${pin.uploadedAt}"]`)).toBeVisible();
  await expect(item.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(item.getByText(digestOne)).toHaveCount(0);

  await section.getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await drawer.getByRole("button", { name: "Pin version" }).click();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: pin.documentTitle }).click();
  await expect(drawer.getByRole("combobox", { name: "Version" })).toContainText("Version 2");
  await drawer.getByLabel("Evidence date").fill("2026-12-31");
  await drawer.getByRole("button", { name: "Pin version" }).click();
  await expect(page.getByRole("dialog", { name: "Pin document" })).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^pin-/),
    expectedRevision: 2, documentId: "7", version: 2, evidenceOn: "2026-12-31",
  }]);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("the reviewer downloads only the selected version and sees a withdrawn one with who and when", async ({ page }) => {
  await mockSession(page, reviewer);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: reviewer, engagement, selections: [], documentVersions: [selected, withdrawn] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }));

  await page.goto("/?view=engagements&engagement=audit-1");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  const active = section.getByRole("listitem").filter({ hasText: selected.documentTitle });
  await expect(active.getByRole("link", { name: "Download version 1" }))
    .toHaveAttribute("href", "/api/audit-engagements/audit-1/documents/7/versions/1/download");
  await expect(active.locator(`time[datetime="${selected.evidenceOn}"]`)).toBeVisible();
  const gone = section.getByRole("listitem").filter({ hasText: withdrawn.documentTitle });
  await expect(gone.getByText("Withdrawn", { exact: true })).toBeVisible();
  await expect(gone.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(gone.locator(`time[datetime="${withdrawn.withdrawnAt}"]`)).toBeVisible();
  await expect(gone.getByRole("link")).toHaveCount(0);
  await expect(gone.getByRole("button", { name: "Copy SHA-256 hash" })).toBeVisible();
  await expect(section.getByRole("button", { name: "More document actions" })).toHaveCount(0);
  // Only the operator adds evidence.
  await expect(page.getByRole("button", { name: "Add evidence" })).toHaveCount(0);
});

test("the operator withdraws the reviewer's access to a selected version after confirming", async ({ page }) => {
  await mockSession(page, operator);
  let current = selected as typeof selected | typeof withdrawn;
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], documentVersions: [current] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  const withdrawals: unknown[] = [];
  await page.route("**/api/audit-engagements/audit-1/documents/7/versions/1/withdraw", (route) => {
    withdrawals.push(route.request().postDataJSON());
    current = { ...withdrawn, documentId: "7", documentTitle: selected.documentTitle, digest: digestOne };
    return route.fulfill({ json: { access: operator, selection: current } });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  const section = page.getByRole("region", { name: "Documents", exact: true });
  await section.getByRole("button", { name: "More document actions" }).click();
  await page.getByRole("menuitem", { name: "Withdraw access" }).click();
  const dialog = page.getByRole("alertdialog");
  await dialog.getByRole("button", { name: "Withdraw access" }).click();
  await expect(section.getByText("Withdrawn", { exact: true })).toBeVisible();
  expect(withdrawals).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
  await expect(section.getByRole("link")).toHaveCount(0);
});

test("the create form selects a pinned version inside the period and sends it as a document selection", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "44": { date: "2026-10-02", kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  let controlsReads = 0;
  await page.route("**/api/controls", (route) => {
    controlsReads += 1;
    return route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } });
  });
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [pin, { ...pin, id: "44", evidenceOn: "2026-10-02", documentTitle: "October access register" }], nextBefore: null },
  }));
  const writes: components["schemas"]["CreateAuditEngagement"][] = [];
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: { access: operator, engagement, selections: [], documentVersions: [selected] },
  }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  const picker = form.getByRole("region", { name: "Documents", exact: true });
  expect(controlsReads).toBe(0);
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  const outside = picker.locator(".engagements-picker-row").filter({ hasText: "October access register" });
  await expect(outside.getByRole("button", { name: "Select" })).toBeDisabled();
  const inside = picker.locator(".engagements-picker-row").filter({ hasText: pin.documentTitle });
  await inside.getByRole("button", { name: "Select" }).click();
  await expect(picker.getByRole("group", { name: "Selected documents" }).or(picker.getByLabel("Selected documents"))).toContainText(pin.documentTitle);
  await form.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ documentVersionSelections: [{ controlId: control.id, pinId: pin.id }] });
});

test("the pin drawer searches documents and reaches older documents and versions page by page", async ({ page }) => {
  await mockSession(page, operator);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) => route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  const writes: components["schemas"]["PinDocumentVersion"][] = [];
  await page.route("**/api/controls/12/document-pins*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as components["schemas"]["PinDocumentVersion"];
      writes.push(body);
      return route.fulfill({ status: 201, json: { access: operator, pin: { ...pin, id: "45", documentId: "3", documentTitle: "Vendor security policy", version: 1, evidenceOn: body.evidenceOn, newerVersionExists: true } } });
    }
    return route.fulfill({ json: { access: operator, pins: [pin], nextBefore: null } });
  });
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };
  const documentReads: string[] = [];
  await page.route((url) => url.pathname === "/api/documents", (route) => {
    const query = new URL(route.request().url()).searchParams;
    documentReads.push(query.toString());
    const documents = query.get("search") === "vendor"
      ? [{ id: "3", title: "Vendor security policy" }]
      : query.get("before") === "7"
        ? [{ id: "3", title: "Vendor security policy" }]
        : [{ id: "7", title: pin.documentTitle }];
    const nextBefore = query.has("search") || query.has("before") ? null : "7";
    return route.fulfill({ json: { access: operator, documents, total: 2, nextBefore, limits } });
  });
  const version = (number: number, uploadedAt: string) => ({
    version: number, digest: number === 1 ? digestOne : digestTwo, sizeBytes: 48213, contentType: "application/pdf",
    fileName: `vendor-security-v${number}.pdf`, uploadedByMemberId: operator.memberId, uploadedAt,
  });
  await page.route((url) => url.pathname === "/api/documents/3", (route) => {
    const older = new URL(route.request().url()).searchParams.get("before") === "2";
    return route.fulfill({ json: {
      access: operator, document: { id: "3", title: "Vendor security policy" }, limits,
      versions: older ? [version(1, "2026-03-02T08:00:00Z")] : [version(2, "2026-11-02T08:00:00Z")],
      nextBefore: older ? null : "2",
    } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("button", { name: control.title, exact: true }).click();
  await page.getByRole("button", { name: "View manual evidence" }).click();
  await page.getByRole("region", { name: "Pinned documents", exact: true }).getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await drawer.getByRole("button", { name: "Load more documents" }).click();
  await expect(drawer.getByRole("button", { name: "Load more documents" })).toHaveCount(0);
  await drawer.getByRole("combobox", { name: "Document" }).click();
  await expect(page.getByRole("option")).toHaveText([pin.documentTitle, "Vendor security policy"]);
  await page.getByRole("option", { name: "Vendor security policy" }).click();
  await expect(drawer.getByRole("combobox", { name: "Version" })).toContainText("Version 2");
  await drawer.getByRole("button", { name: "Load older versions" }).click();
  await expect(drawer.getByRole("button", { name: "Load older versions" })).toHaveCount(0);
  await drawer.getByRole("combobox", { name: "Version" }).click();
  await page.getByRole("option", { name: /^Version 1,/ }).click();
  await drawer.getByLabel("Search documents").fill("vendor");
  await expect.poll(() => documentReads.at(-1)).toBe("search=vendor");
  await expect(drawer.getByRole("combobox", { name: "Document" })).toContainText("Vendor security policy");
  await drawer.getByLabel("Evidence date").fill("2026-03-31");
  await drawer.getByRole("button", { name: "Pin version" }).click();
  await expect(page.getByRole("dialog", { name: "Pin document" })).toHaveCount(0);
  expect(documentReads).toEqual(["", "before=7", "search=vendor"]);
  expect(writes).toEqual([expect.objectContaining({ documentId: "3", version: 1, evidenceOn: "2026-03-31" })]);
});

test("the create form reaches controls and pinned documents beyond the first page", async ({ page }) => {
  await mockSession(page, operator);
  await mockPeriodPreview(page, { "41": { date: pin.evidenceOn, kind: "evidence_dated" }, "46": { date: "2026-08-14", kind: "evidence_dated" } });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [reviewer.memberId], nextAfter: null },
  }));
  const older = { ...control, id: "3", title: "Vendor risk review" };
  const controlReads: string[] = [];
  await page.route((url) => url.pathname === "/api/controls", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    controlReads.push(before ?? "");
    return route.fulfill({ json: before === "12"
      ? { access: operator, controls: [older], nextBefore: null }
      : { access: operator, controls: [control], nextBefore: "12" } });
  });
  const olderPin = { ...pin, id: "46", controlId: older.id, documentId: "3", documentTitle: "Vendor security policy", evidenceOn: "2026-08-14" };
  const pinReads: string[] = [];
  await page.route("**/api/controls/3/document-pins*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    pinReads.push(before ?? "");
    return route.fulfill({ json: before === "47"
      ? { access: operator, pins: [olderPin], nextBefore: null }
      : { access: operator, pins: [{ ...olderPin, id: "47", documentTitle: "Vendor contract register", evidenceOn: "2026-09-01" }], nextBefore: "47" } });
  });
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  const picker = form.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("button", { name: "Load older controls" }).click();
  await expect(picker.getByRole("button", { name: "Load older controls" })).toHaveCount(0);
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: older.title }).click();
  await picker.getByRole("button", { name: "Load older documents" }).click();
  await expect(picker.getByRole("button", { name: "Load older documents" })).toHaveCount(0);
  const row = picker.locator(".engagements-picker-row").filter({ hasText: olderPin.documentTitle });
  await row.getByRole("button", { name: "Select" }).click();
  await expect(picker.getByLabel("Selected documents")).toContainText(olderPin.documentTitle);
  expect(controlReads).toEqual(["", "12"]);
  expect(pinReads).toEqual(["", "47"]);
});

test("the operator adds a policy and a document to a released engagement, and both read as pinned", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await routeAssuranceChoices(page, operator);
  await mockPeriodPreview(page, { [pin.id]: { date: pin.evidenceOn, kind: "evidence_dated" } });
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) => route.fulfill({
    json: { access: operator, pins: [pin], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [engagement], nextAfter: null } }));
  let added = false;
  const policy = { policyId: changePolicy.id, revision: 2, title: changePolicy.title, effectiveFrom: "2026-03-01" };
  await page.route("**/api/audit-engagements/audit-1", (route) => route.fulfill({
    json: added
      ? { access: operator, engagement, selections: [], documentVersions: [selected], policies: [policy] }
      : { access: operator, engagement, selections: [] },
  }));
  await page.route("**/api/audit-engagements/audit-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  const writes: components["schemas"]["AddEngagementEvidence"][] = [];
  await page.route("**/api/audit-engagements/audit-1/evidence", (route) => {
    writes.push(route.request().postDataJSON());
    added = true;
    return route.fulfill({ status: 201, json: engagement });
  });

  await page.goto("/?view=engagements&engagement=audit-1");
  await page.getByRole("button", { name: "Add evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence" });
  const submit = drawer.getByRole("button", { name: "Add evidence", exact: true });
  // Nothing chosen, nothing to add.
  await expect(submit).toHaveAttribute("aria-disabled", "true");
  await drawer.getByRole("combobox", { name: /^Policies/ }).click();
  await page.getByRole("option", { name: changePolicy.title }).click();
  await page.keyboard.press("Escape");
  const picker = drawer.getByRole("region", { name: "Documents", exact: true });
  await picker.getByRole("button", { name: "Browse documents" }).click();
  await picker.getByRole("combobox", { name: "Control" }).click();
  await page.getByRole("option", { name: control.title }).click();
  await picker.locator(".engagements-picker-row").filter({ hasText: pin.documentTitle }).getByRole("button", { name: "Select" }).click();
  await submit.click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, policyIds: [changePolicy.id],
    documentVersionSelections: [{ controlId: control.id, pinId: pin.id }],
  }]);
  await expect(page.getByRole("list", { name: "Pinned policy versions" })).toContainText(changePolicy.title);
  await expect(page.getByRole("region", { name: "Documents", exact: true }).getByRole("listitem").filter({ hasText: pin.documentTitle })
    .getByRole("link", { name: "Download version 1" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});
