import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { DocumentLimits } from "../src/evidence-documents/transport";
import type { Finding, FindingDetails, RecordReport, Report, ReportFile } from "../src/external-findings/transport";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";

const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "aisha-khan", role: "tester" };
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
/** The server's default document limits. */
const limits: DocumentLimits = {
  maxBytes: 8_388_608,
  contentTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"],
};
const finding: Finding = {
  id: "finding-101",
  workspaceId: "northwind",
  title: "TLS 1.1 enabled on legacy ingress",
  scope: "Verify external TLS termination on the legacy ingress.",
  createdByMemberId: "priya-shah",
  testerMemberId: "aisha-khan",
  remediationOwnerMemberId: "diego-alvarez",
  createdAt: "2026-10-10T09:00:00Z",
};
const reportBytes = "%PDF-1.7 synthetic penetration test report";
const storedFile: ReportFile = {
  id: "41",
  fileName: "Northwind external pentest 2026.pdf",
  sizeBytes: 482_133,
  contentType: "application/pdf",
  digest: `sha256:${"4be1a0".padEnd(58, "7")}c09a12`,
  uploadedAt: "2026-10-15T09:12:00Z",
};
const recorded: Report = {
  id: "report-1",
  findingId: finding.id,
  revisionNumber: 1,
  recordedByMemberId: "aisha-khan",
  assessedOn: "2026-10-15",
  recordedAt: "2026-10-15T09:13:00Z",
  documentDigest: storedFile.digest,
  summary: "TLS 1.1 is accepted on the legacy ingress.",
  outcome: "finding_confirmed",
  file: storedFile,
};

async function mockWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/checks", (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access, memberIds: [], nextAfter: null },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function expectNoViolations(page: Page, scope = "#finding-detail") {
  const results = await scanAccessibility(page, (axe) => axe
    .include(scope)
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

test("tester attaches the report file and the record shows the server's fingerprint", { tag: "@matrix" }, async ({ page }) => {
  await mockWorkspace(page, tester);
  const uploads: { url: URL; contentType: string | null; body: string }[] = [];
  const records: RecordReport[] = [];
  let reports: Report[] = [];
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [finding], nextAfter: null } });
    }
    if (url.pathname.endsWith("/report-files") && request.method() === "POST") {
      uploads.push({ url, contentType: request.headers()["content-type"] ?? null, body: request.postData() ?? "" });
      return route.fulfill({ status: 201, json: storedFile });
    }
    if (url.pathname.endsWith("/reports") && request.method() === "POST") {
      records.push(request.postDataJSON() as RecordReport);
      reports = [recorded];
      return route.fulfill({ status: 201, json: recorded });
    }
    const details: FindingDetails = { ...finding, reports, nextBeforeRevision: null, reportFileLimits: limits };
    return route.fulfill({ json: details });
  });

  await page.goto(`/?view=findings&finding=${finding.id}`);
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record original report" });
  await expect(drawer.getByRole("radio", { name: /Attach the report file/ })).toBeChecked();
  await expect(drawer.getByLabel(/Revision fingerprint/i)).toHaveCount(0);
  await expectNoViolations(page, "dialog");

  // Submitting without a file names the missing file next to the field.
  await drawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await drawer.getByLabel(/Report summary/i).fill(recorded.summary);
  await drawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect(drawer.getByText("Choose the report file.").first()).toBeVisible();
  expect(uploads).toHaveLength(0);

  await drawer.locator("input[type=file]").setInputFiles({
    name: storedFile.fileName,
    mimeType: "application/pdf",
    buffer: Buffer.from(reportBytes),
  });
  await drawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect.poll(() => records.length).toBe(1);
  await expect(drawer).toBeHidden();

  // The file goes up as bytes with no digest; the report names the stored file only.
  expect(uploads).toHaveLength(1);
  const [upload] = uploads;
  if (!upload) throw new Error("The report file was not uploaded");
  expect(upload.url.searchParams.get("fileName")).toBe(storedFile.fileName);
  expect(upload.url.searchParams.has("sha256")).toBe(false);
  expect(upload.contentType).toBe("application/pdf");
  expect(upload.body).toBe(reportBytes);
  expect(records[0]).toMatchObject({ reportFileId: storedFile.id, assessedOn: "2026-10-15", outcome: "finding_confirmed" });
  expect(records[0]).not.toHaveProperty("documentDigest");
  expect(records[0]).not.toHaveProperty("documentReference");

  // Report history keeps at most three layers and omits the fingerprint chip; technical receipts live in Details.
  const history = page.getByRole("region", { name: "Report history" });
  const link = history.getByRole("link", { name: storedFile.fileName });
  await expect(link).toHaveAttribute("href", `/api/external-findings/${finding.id}/reports/${recorded.id}/file`);
  await expect(history.getByRole("button", { name: /Copy .*fingerprint/i })).toHaveCount(0);
  await expect(history.getByText(storedFile.digest, { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record retest", exact: true })).toBeVisible();
  await expectNoViolations(page);

  await page.getByRole("button", { name: "Details", exact: true }).click();
  const receipts = page.getByRole("region", { name: "Report receipts" });
  await expect(receipts.getByText("470.8 KiB")).toBeVisible();
  await expect(receipts.getByText("Uploaded 15 Oct 2026")).toBeVisible();
  await expect(receipts.getByRole("button", { name: "Copy revision fingerprint" })).toBeVisible();
  await expect(receipts.getByText(storedFile.digest, { exact: true })).toHaveCount(0);
  await expectNoViolations(page);
});

test("without private storage the tester sees why up front and records the custodian reference", { tag: "@matrix" }, async ({ page }) => {
  await mockWorkspace(page, tester);
  const records: RecordReport[] = [];
  let reports: Report[] = [];
  let uploads = 0;
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [finding], nextAfter: null } });
    }
    if (url.pathname.endsWith("/report-files")) {
      uploads += 1;
      return route.fulfill({ status: 503, json: { error: "document_storage_unavailable" } });
    }
    if (url.pathname.endsWith("/reports") && request.method() === "POST") {
      const input = request.postDataJSON() as RecordReport;
      records.push(input);
      const { file: _file, ...rest } = recorded;
      const saved: Report = { ...rest, documentReference: input.documentReference, documentDigest: input.documentDigest ?? "" };
      reports = [saved];
      return route.fulfill({ status: 201, json: saved });
    }
    const details: FindingDetails = { ...finding, reports, nextBeforeRevision: null, reportFileLimits: null };
    return route.fulfill({ json: details });
  });

  await page.goto(`/?view=findings&finding=${finding.id}`);
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record original report" });
  await expect(drawer.getByRole("radio", { name: /Attach the report file/ })).toBeDisabled();
  await expect(drawer.getByText(/Private file storage is not set up in this workspace/)).toBeVisible();
  await expect(drawer.getByRole("radio", { name: /The report stays with the custodian/ })).toBeChecked();
  await expect(drawer.locator("input[type=file]")).toHaveCount(0);
  await expectNoViolations(page, "dialog");

  const digest = `sha256:${"c".repeat(64)}`;
  await drawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await drawer.getByLabel(/External document reference/i).fill("NORTHWIND-RPT-2026-001.pdf");
  await drawer.getByLabel(/Revision fingerprint/i).fill(digest);
  await drawer.getByLabel(/Report summary/i).fill(recorded.summary);
  await drawer.getByRole("button", { name: "Record original report", exact: true }).click();
  await expect.poll(() => records.length).toBe(1);
  expect(uploads).toBe(0);
  expect(records[0]).toMatchObject({ documentReference: "NORTHWIND-RPT-2026-001.pdf", documentDigest: digest });
  expect(records[0]).not.toHaveProperty("reportFileId");
  const history = page.getByRole("region", { name: "Report history" });
  await expect(history.getByText("NORTHWIND-RPT-2026-001.pdf", { exact: true })).toBeVisible();
  await expect(history.getByRole("button", { name: /Copy .*fingerprint/i })).toHaveCount(0);

  await page.getByRole("button", { name: "Details", exact: true }).click();
  const receipts = page.getByRole("region", { name: "Report receipts" });
  await expect(receipts.locator('[data-status-form="plain"]', { hasText: "Reference only, no stored file" })).toBeVisible();
  await expect(receipts.getByRole("button", { name: "Copy revision fingerprint" })).toBeVisible();
});

test("an operator reads the recorded report file from the finding", { tag: "@matrix" }, async ({ page }) => {
  await mockWorkspace(page, operator);
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [finding], nextAfter: null } });
    }
    const details: FindingDetails = { ...finding, reports: [recorded], nextBeforeRevision: null, reportFileLimits: limits };
    return route.fulfill({ json: details });
  });

  await page.goto(`/?view=findings&finding=${finding.id}`);
  const history = page.getByRole("region", { name: "Report history" });
  await expect(history.getByRole("link", { name: storedFile.fileName })).toBeVisible();
  await expect(history.getByRole("button", { name: /Copy .*fingerprint/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record original report" })).toHaveCount(0);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByRole("region", { name: "Report receipts" }).getByRole("button", { name: "Copy revision fingerprint" })).toBeVisible();
  await expectNoViolations(page);
});

test("a reviewer downloads the selected report's file through the engagement", { tag: "@matrix" }, async ({ page }) => {
  const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marta-ruiz", role: "reviewer" };
  const engagement = {
    id: "eng-q4",
    workspaceId: "northwind",
    title: "Q4 penetration test sample",
    ...releasedTeam,
    reviewerMemberId: "marta-ruiz",
    periodFrom: "2026-10-01",
    periodUntil: "2027-01-01",
    createdByMemberId: "priya-shah",
    createdAt: "2026-10-20T08:00:00Z",
    periodState: "in_progress",
    revokedAt: null,
    revokedByMemberId: null,
  };
  const fileUrl = `/api/audit-engagements/${engagement.id}/findings/${finding.id}/reports/${recorded.id}/file`;
  let findingRouteCalls = 0;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/external-findings*", (route) => {
    findingRouteCalls += 1;
    return route.abort();
  });
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: reviewer, engagements: [engagement], nextAfter: null },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}`, (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement,
      selections: [{ kind: "report", findingId: finding.id, reportId: recorded.id, title: finding.title, revisionNumber: recorded.revisionNumber }],
    },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}/findings/${finding.id}/reports/${recorded.id}`, (route) => route.fulfill({
    json: { access: reviewer, report: recorded },
  }));
  await page.route(`**${fileUrl}`, (route) => route.fulfill({
    body: reportBytes,
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="report.pdf"`,
    },
  }));
  await page.route(`**/api/audit-engagements/${engagement.id}/feedback*`, (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto(`/?view=engagements&engagement=${engagement.id}&item=report&finding=${finding.id}&report=${recorded.id}`);
  const link = page.getByRole("link", { name: storedFile.fileName });
  await expect(link).toHaveAttribute("href", fileUrl);
  await expect(page.getByRole("button", { name: "Copy report fingerprint" })).toBeVisible();
  await expect(page.getByText(storedFile.digest, { exact: true })).toHaveCount(0);
  const download = page.waitForEvent("download");
  await link.click();
  expect((await download).url()).toContain(fileUrl);
  expect(findingRouteCalls).toBe(0);
});

test("after a refused upload or an unavailable file, the next attempt uploads the file again", async ({ page }) => {
  await mockWorkspace(page, tester);
  const uploadRequests: string[] = [];
  const recordedFiles: string[] = [];
  const uploadReplies = [
    { status: 409, json: { error: "request_id_reused" } },
    { status: 201, json: storedFile },
    { status: 201, json: { ...storedFile, id: "42" } },
  ];
  const recordReplies = [
    { status: 400, json: { error: "report_file_unavailable" } },
    { status: 201, json: { ...recorded, file: { ...storedFile, id: "42" } } },
  ];
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname === "/api/external-findings") {
      return route.fulfill({ json: { findings: [finding], nextAfter: null } });
    }
    if (url.pathname.endsWith("/report-files") && request.method() === "POST") {
      uploadRequests.push(url.searchParams.get("requestId") ?? "");
      return route.fulfill(uploadReplies.shift() ?? { status: 500 });
    }
    if (url.pathname.endsWith("/reports") && request.method() === "POST") {
      recordedFiles.push((request.postDataJSON() as RecordReport).reportFileId ?? "");
      return route.fulfill(recordReplies.shift() ?? { status: 500 });
    }
    const details: FindingDetails = { ...finding, reports: [], nextBeforeRevision: null, reportFileLimits: limits };
    return route.fulfill({ json: details });
  });

  await page.goto(`/?view=findings&finding=${finding.id}`);
  await page.getByRole("button", { name: "Record original report", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Record original report" });
  await drawer.getByLabel(/Assessed on/i).fill("2026-10-15");
  await drawer.getByLabel(/Report summary/i).fill(recorded.summary);
  await drawer.locator("input[type=file]").setInputFiles({
    name: storedFile.fileName,
    mimeType: "application/pdf",
    buffer: Buffer.from(reportBytes),
  });
  const record = drawer.getByRole("button", { name: "Record original report", exact: true });

  // The upload's request ID was taken: the retry sends the file under a new one.
  await record.click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await record.click();
  await expect.poll(() => recordedFiles).toEqual([storedFile.id]);
  expect(uploadRequests).toHaveLength(2);
  expect(uploadRequests[1]).not.toBe(uploadRequests[0]);

  // The stored file can no longer back the report: the retry uploads it again.
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await record.click();
  await expect.poll(() => recordedFiles).toEqual([storedFile.id, "42"]);
  expect(uploadRequests).toHaveLength(3);
  expect(new Set(uploadRequests).size).toBe(3);
  await expect(drawer).toBeHidden();
});
