import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type RecordEvidence = components["schemas"]["RecordManualEvidence"];
const operator: WorkspaceAccess = { role: "operator", workspaceId: "alpha", memberId: "alpha-operator" };
const control: Control = {
  id: "12", title: "Review emergency access", objective: "Verify temporary escalations.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 2, revisedAt: "2026-12-01T12:00:00Z", revisedByMemberId: operator.memberId,
};
const other: Control = { ...control, id: "13", title: "Remove unused accounts" };
const metadata = {
  title: "December access register",
  evidenceOn: "2026-11-30",
  documentReference: "REG-2026-11.pdf",
  documentDigest: `sha256:${"c".repeat(64)}`,
};
const manualPath = /\/api\/controls\/12\/manual-evidence(?:\?|$)/;

async function mockWorkspace(page: Page, getAccess: () => WorkspaceAccess = () => operator) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: getAccess() }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: getAccess(), controls: [control, other], nextBefore: null, hasMore: false, owners: [] } }),
  );
  await page.route(/\/api\/controls\/(12|13)\/revisions(?:\?|$)/, (route) => {
    const id = route.request().url().includes("/controls/13/") ? other : control;
    return route.fulfill({ json: { access: getAccess(), revisions: [id], nextBefore: null } });
  });
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: getAccess(), items: [], nextAfter: null } }),
  );
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: getAccess(), version: 1, changes: [] } }),
  );
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: getAccess(), links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: getAccess(), requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: getAccess(), pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: getAccess(), controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
}

async function openControlEvidence(page: Page) {
  await page.goto(`/controls/${control.id}`);
  const items = page.getByRole("region", { name: "Evidence items", exact: true });
  await expect(items).toBeVisible();
  return items;
}

async function openManualEvidence(page: Page) {
  await page.goto(`/controls/${control.id}`);
  const section = page.getByRole("region", { name: "Manual evidence", exact: true });
  await expect(section).toBeVisible();
  return section;
}

async function openRecordManualDrawer(page: Page) {
  await page.getByRole("region", { name: "Evidence items", exact: true }).getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Record manual evidence", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Record manual evidence", exact: true });
  await expect(form).toBeVisible();
  return form;
}

function recorded(input: RecordEvidence) {
  return {
    id: "31",
    controlRevision: input.expectedRevision,
    title: input.title,
    evidenceOn: input.evidenceOn,
    documentReference: input.documentReference,
    documentDigest: input.documentDigest,
    recordedAt: "2026-12-02T12:30:00Z",
    submittedByMemberId: input.memberId,
    submittedBy: person(input.memberId, "Priya Shah"),
    acceptance: null,
  };
}

async function fillForm(page: Page, reference = metadata.documentReference) {
  const form = await openRecordManualDrawer(page);
  await form.getByLabel("Evidence title").fill(metadata.title);
  await form.getByLabel("Evidence date", { exact: true }).fill(metadata.evidenceOn);
  await form.getByLabel("Document reference").fill(reference);
  await form.getByLabel("File checksum").fill(metadata.documentDigest.slice("sha256:".length));
  return form;
}

test("records only document metadata in a FormDrawer with a stable retry and retains older manual evidence", async ({ page }) => {
  await mockWorkspace(page);
  const historical = {
    ...recorded({ ...metadata, workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: "older", expectedRevision: 1 }),
    id: "30", title: "Prior access register", documentReference: "ARCHIVE-01.pdf",
  };
  let saved: ReturnType<typeof recorded> | undefined;
  const writes: RecordEvidence[] = [];
  await page.route(manualPath, (route) => {
    if (route.request().method() === "POST") {
      const body: RecordEvidence = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      saved = recorded(body);
      return route.fulfill({ status: 200, json: { access: operator, evidence: saved } });
    }
    if (new URL(route.request().url()).searchParams.get("before") === "31") {
      return route.fulfill({ json: { access: operator, evidence: [historical], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, evidence: saved ? [saved] : [], nextBefore: saved ? "31" : null } });
  });

  await openControlEvidence(page);
  await expect(page.getByRole("region", { name: "Manual evidence", exact: true })).toHaveCount(0);
  const form = await fillForm(page, "   ");
  const submit = form.getByRole("button", { name: "Save manual evidence" });
  await submit.click();
  await expect(fieldError(form, "Enter a document reference")).toBeVisible();
  await expect(form.getByLabel("Document reference")).toHaveAttribute("aria-invalid", "true");
  // The date input keeps an empty live region of its own; no alert says anything.
  await expect(form.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(writes).toHaveLength(0);
  const urlReference = "https://sharepoint.example.com/Shared Documents/SOC 2/access review.pdf";
  await form.getByLabel("Document reference").fill(urlReference);
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not record manual evidence." })).toBeVisible();
  await form.getByLabel("File checksum").fill(metadata.documentDigest.toUpperCase());
  await submit.click();
  await expect(notifications(page).getByText("Manual evidence recorded.")).toBeVisible();
  await expect(form).toHaveCount(0);
  expect(writes[0]).toEqual({
    ...metadata, documentReference: urlReference, workspaceId: operator.workspaceId, memberId: operator.memberId,
    expectedRevision: 2, requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
  });
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);

  const section = page.getByRole("region", { name: "Manual evidence", exact: true });
  const record = section.getByRole("listitem").filter({ hasText: metadata.title });
  await expect(record).toContainText("Priya Shah");
  await expect(record).not.toContainText(operator.memberId);
  await expect(record).not.toContainText("sha256:");
  await expect(record.locator(`time[datetime="${metadata.evidenceOn}"]`)).toBeVisible();
  await expect(record.getByRole("link")).toHaveCount(0);
  await expect(record.getByText("Passed", { exact: true })).toHaveCount(0);
  await record.getByRole("button", { name: new RegExp(metadata.title) }).click();
  const detailDrawer = page.getByRole("dialog", { name: metadata.title });
  await expect(detailDrawer.getByText("Revision 2")).toBeVisible();
  await expect(detailDrawer.getByText(urlReference, { exact: true })).toBeVisible();
  await expect(detailDrawer.getByRole("button", { name: "Copy SHA-256 hash" })).toBeVisible();
  await expect(detailDrawer.locator('time[datetime="2026-12-02T12:30:00Z"]')).toBeVisible();
  await detailDrawer.getByRole("button", { name: "Close" }).click();
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(section.getByRole("listitem").filter({ hasText: historical.title })).toBeVisible();
  await expect(record).toHaveCount(0);
  await section.getByRole("button", { name: "Go to previous page" }).click();
  await expect(record).toBeVisible();
});

test("closing the manual evidence FormDrawer asks to discard only after editing", async ({ page }) => {
  await mockWorkspace(page);
  await openControlEvidence(page);
  const openDrawer = () => openRecordManualDrawer(page);
  await expectUntouchedClosesAtOnce(page, openDrawer);
  await expectChangedAsksFirst(
    page,
    openDrawer,
    (drawer) => drawer.getByLabel("Evidence title").fill("Draft manual entry"),
    (drawer) => expect(drawer.getByLabel("Evidence title")).toHaveValue("Draft manual entry"),
  );
});

test("requires an explicit reload and fresh entry when the control revision changes", async ({ page }) => {
  await mockWorkspace(page);
  const writes: RecordEvidence[] = [];
  let revisionReads = 0;
  let saved: ReturnType<typeof recorded> | undefined;
  await page.route("**/api/controls/12/revisions*", (route) => {
    revisionReads += 1;
    const latest = revisionReads === 1 ? control : { ...control, revision: 3 };
    return route.fulfill({ json: { access: operator, revisions: [latest], nextBefore: null } });
  });
  await page.route(manualPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, evidence: saved ? [saved] : [], nextBefore: null } });
    }
    const body: RecordEvidence = route.request().postDataJSON();
    writes.push(body);
    if (body.expectedRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    saved = recorded(body);
    return route.fulfill({ status: 201, json: { access: operator, evidence: saved } });
  });

  await openControlEvidence(page);
  const initialRevisionReads = revisionReads;
  let form = await fillForm(page);
  await form.getByRole("button", { name: "Save manual evidence" }).click();
  const section = page.getByRole("region", { name: "Manual evidence", exact: true });
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Record manual evidence", exact: true })).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(revisionReads).toBe(initialRevisionReads);

  await section.getByRole("button", { name: "Reload control revision" }).click();
  await expect(page.getByText(/^Revision 3\b/)).toBeVisible();
  expect(revisionReads).toBe(initialRevisionReads + 1);
  expect(writes).toHaveLength(1);

  form = await openRecordManualDrawer(page);
  await expect(form.getByLabel("Evidence title")).toHaveValue("");
  await expect(form.getByLabel("Document reference")).toHaveValue("");
  await form.getByLabel("Evidence title").fill(metadata.title);
  await form.getByLabel("Evidence date", { exact: true }).fill(metadata.evidenceOn);
  await form.getByLabel("Document reference").fill(metadata.documentReference);
  await form.getByLabel("File checksum").fill(metadata.documentDigest);
  await form.getByRole("button", { name: "Save manual evidence" }).click();
  await expect(section.getByRole("listitem").filter({ hasText: metadata.title })).toBeVisible();
  expect(writes.map(({ expectedRevision }) => expectedRevision)).toEqual([2, 3]);
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);
});

test("discards a held write on control switch and makes no manual evidence requests as a reviewer", async ({ page }) => {
  let access = operator;
  await mockWorkspace(page, () => access);
  let release!: () => void;
  const heldWrite = new Promise<void>((resolve) => { release = resolve; });
  let requests = 0;
  await page.route(manualPath, async (route) => {
    requests += 1;
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } });
    const body: RecordEvidence = route.request().postDataJSON();
    await heldWrite;
    await route.fulfill({ status: 201, json: { access: operator, evidence: recorded(body) } }).catch(() => {});
  });

  try {
    await openControlEvidence(page);
    const form = await fillForm(page);
    const started = page.waitForRequest((request) => request.method() === "POST" && manualPath.test(request.url()));
    await form.getByRole("button", { name: "Save manual evidence" }).click();
    await started;
    await expect(form.getByRole("button", { name: "Cancel", exact: true })).toBeDisabled();
    const canceled = page.waitForEvent("requestfailed", (request) => request.method() === "POST" && manualPath.test(request.url()));
    await page.goto(`/controls/${other.id}`);
    await canceled;
    release();
    await expect(page.getByRole("heading", { name: other.title, exact: true })).toBeVisible();
    await expect(page.getByText(metadata.title, { exact: true })).toHaveCount(0);

    const beforeReviewer = requests;
    access = { ...operator, role: "reviewer", memberId: "alpha-reviewer" };
    await page.goto(`/controls/${control.id}`);
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Record manual evidence" })).toHaveCount(0);
    expect(requests).toBe(beforeReviewer);
  } finally {
    release();
  }
});

test("an accepted file a token uploaded names the token, a member's file does not, and malformed uploadedThrough is rejected", async ({ page }) => {
  await mockWorkspace(page);
  const file = { documentId: "81", version: 1, digest: metadata.documentDigest, fileName: "access-register.pdf",
    contentType: "application/pdf", sizeBytes: 4096 };
  const acceptance = {
    evidenceRequestId: "5", reviewedAt: "2026-12-03T09:00:00Z",
    reviewedBy: { id: "priya-shah", displayName: "Priya Shah" }, independent: true,
  };
  const base = { ...metadata, controlRevision: 2, recordedAt: "2026-12-02T12:30:00Z", submittedByMemberId: operator.memberId, acceptance };
  await page.route(manualPath, (route) => route.fulfill({ json: { access: operator, nextBefore: null, evidence: [
    { ...base, id: "32", title: "Uploaded by a script", document: { ...file, uploadedThrough: "Backup script" } },
    { ...base, id: "31", title: "Uploaded by a member", document: { ...file, documentId: "82", fileName: "member-register.pdf" } },
  ] } }));
  const section = await openManualEvidence(page);
  await expect(section.getByRole("listitem").filter({ hasText: "Uploaded by a script" })).toContainText("Backup script");
  const member = section.getByRole("listitem").filter({ hasText: "Uploaded by a member" });
  await expect(member.getByText("member-register.pdf")).toBeVisible();
  await expect(member).not.toContainText(/API token/);

  for (const invalid of [null, "   "]) {
    await page.route(manualPath, (route) => route.fulfill({ json: { access: operator, nextBefore: null, evidence: [
      { ...base, id: "33", title: "Malformed upload", document: { ...file, uploadedThrough: invalid } },
    ] } }));
    const reloaded = await openManualEvidence(page);
    await expect(reloaded.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await expect(reloaded.getByRole("listitem")).toHaveCount(0);
  }
});

test("an accepted upload reads as its file with a download; a reference reads as reference only", async ({ page }) => {
  await mockWorkspace(page);
  const file = { documentId: "81", version: 2, digest: metadata.documentDigest, fileName: "access-register.pdf",
    contentType: "application/pdf", sizeBytes: 4096 };
  const base = { ...metadata, controlRevision: 2, recordedAt: "2026-12-02T12:30:00Z", submittedByMemberId: operator.memberId };
  await page.route(manualPath, (route) => route.fulfill({ json: { access: operator, nextBefore: null, evidence: [
    { ...base, id: "32", title: "Uploaded access register", document: file, acceptance: { evidenceRequestId: "5",
      reviewedAt: "2026-12-03T09:00:00Z", reviewedBy: { id: "priya-shah", displayName: "Priya Shah" }, independent: true } },
    { ...base, id: "31", document: null, acceptance: null },
  ] } }));
  const section = await openManualEvidence(page);
  const uploaded = section.getByRole("listitem").filter({ hasText: "Uploaded access register" });
  await expect(uploaded.getByText(file.fileName, { exact: true })).toBeVisible();
  await expect(uploaded.getByRole("link", { name: `Download ${file.fileName}, version ${file.version}` }))
    .toHaveAttribute("href", `/api/documents/${file.documentId}/versions/${file.version}/download`);
  const referenceOnly = '[data-status-form="plain"]';
  await expect(uploaded.locator(referenceOnly, { hasText: "Reference only, no stored file" })).toHaveCount(0);
  const reference = section.getByRole("listitem").filter({ hasText: metadata.title });
  await expect(reference.locator(referenceOnly, { hasText: "Reference only, no stored file" })).toBeVisible();
  // A record whose response sent no person for its submitter reads "Unknown member", never the member ID.
  await expect(reference).toContainText("Unknown member");
  await expect(reference).not.toContainText(operator.memberId);
  await expect(reference.getByRole("link")).toHaveCount(0);
});

test("records manual evidence with an omitted checksum, rejects malformed checksums, omits the checksum row, and decodes U+FEFF references", async ({ page }) => {
  await mockWorkspace(page);
  const bomRef = "\uFEFFhttps://drive.example.com/Shared Drive/bom.pdf";
  const existingWithBom = {
    ...recorded({
      title: "Existing BOM reference",
      evidenceOn: "2026-11-28",
      documentReference: bomRef,
      documentDigest: null,
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      requestId: "bom-ref",
      expectedRevision: 2,
    }),
    id: "30",
    document: null,
  };
  let saved: ReturnType<typeof recorded> | undefined;
  const writes: RecordEvidence[] = [];
  await page.route(manualPath, (route) => {
    if (route.request().method() === "POST") {
      const body: RecordEvidence = route.request().postDataJSON();
      writes.push(body);
      saved = recorded(body);
      return route.fulfill({ status: 201, json: { access: operator, evidence: { ...saved, document: null } } });
    }
    return route.fulfill({
      json: {
        access: operator,
        evidence: saved ? [{ ...saved, document: null }, existingWithBom] : [existingWithBom],
        nextBefore: null,
      },
    });
  });

  const section = await openManualEvidence(page);
  // Existing record with U+FEFF decodes cleanly via trimProgramText and hides SHA-256 when documentDigest is null.
  const bomRow = section.getByRole("listitem").filter({ hasText: "Existing BOM reference" });
  await expect(bomRow).toBeVisible();
  await expect(bomRow.getByRole("button", { name: "Copy SHA-256 hash" })).toHaveCount(0);
  await expect(bomRow.getByText("SHA-256", { exact: true })).toHaveCount(0);

  const form = await openRecordManualDrawer(page);
  await form.getByLabel("Evidence title").fill("Cloud access sheet");
  await form.getByLabel("Evidence date").fill("2026-11-30");
  await form.getByLabel("Document reference").fill("https://drive.example.com/Shared Drive/access sheet.pdf");
  await form.getByLabel(/File checksum/).fill("not-valid-hex");
  await form.getByRole("button", { name: "Save manual evidence" }).click();
  await expect(fieldError(form, "Enter 64 hexadecimal characters")).toBeVisible();
  expect(writes).toHaveLength(0);

  await form.getByLabel(/File checksum/).fill("");
  await form.getByRole("button", { name: "Save manual evidence" }).click();
  await expect(form).toHaveCount(0);
  await expect(notifications(page).getByText("Manual evidence recorded.")).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]?.documentDigest).toBeNull();
  const savedRow = section.getByRole("listitem").filter({ hasText: "Cloud access sheet" });
  await expect(savedRow).toBeVisible();
  await expect(savedRow.getByRole("button", { name: "Copy SHA-256 hash" })).toHaveCount(0);
  await expect(savedRow.getByText("SHA-256", { exact: true })).toHaveCount(0);
});
