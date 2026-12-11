import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import type { DocumentLimits } from "../src/evidence-documents/transport";
import type { Finding, FindingDetails, RecordReport, Report, ReportFile } from "../src/external-findings/transport";
import { releasedTeam } from "./support/auditTeam";

const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "aisha-khan", role: "tester" };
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

test("tester attaches the report file and the record shows the server's fingerprint", async ({ page }) => {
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

  // Report history omits the fingerprint chip; technical receipts live in Details.
  const history = page.getByRole("region", { name: "Report history" });
  const link = history.getByRole("link", { name: storedFile.fileName });
  await expect(link).toHaveAttribute("href", `/api/external-findings/${finding.id}/reports/${recorded.id}/file`);
  await expect(history.getByRole("button", { name: /Copy .*fingerprint/i })).toHaveCount(0);
  await expect(history.getByText(storedFile.digest, { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record retest", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Details", exact: true }).click();
  const receipts = page.getByRole("region", { name: "Report receipts" });
  await expect(receipts.getByRole("button", { name: "Copy revision fingerprint" })).toBeVisible();
  await expect(receipts.getByText(storedFile.digest, { exact: true })).toHaveCount(0);
});

test("a reviewer downloads the selected report's file through the engagement", async ({ page }) => {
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
