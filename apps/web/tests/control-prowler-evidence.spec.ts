import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { truncateMiddle } from "../src/ui/truncate";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
import { expectNotSetUp } from "./support/notSetUp";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type AttachProwler = components["schemas"]["AttachProwlerEvidence"];
type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];
type ProwlerFindingView = components["schemas"]["ProwlerFindingView"];
type ProwlerScopeAssessmentView = components["schemas"]["ProwlerScopeAssessmentView"];
type FindingVerificationReceipt = components["schemas"]["FindingVerificationReceipt"];

const FULL_SCAN_CHECK_ID = `prowler-${"a".repeat(64)}`;
const FULL_SCAN_SOURCE_DIGEST = `sha256:${"c".repeat(64)}`;
const FULL_SCAN_FINDING_1: ProwlerFindingView = {
  id: "901",
  scanId: "71",
  findingIndex: 0,
  findingUid: "prowler-aws-s3-block-1",
  prowlerCheckId: "s3_account_level_public_access_blocks",
  catalogRuleId: "prowler.aws.s3_account_level_public_access_blocks",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "s3",
  resourceId: `arn:aws:s3:us-east-1:111122223333:account`,
  resourceType: "AwsS3AccountPublicAccessBlock",
  checkTitle: "S3 account-level public access block enabled",
  observedAt: "2026-12-03T08:15:00Z",
  rawStatusCode: "PASS",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "pass",
  exceptionActive: false,
  effectiveVerdict: "passed",
  countsAsFailure: false,
  superseded: false,
  supersededByScanId: null,
  checkId: FULL_SCAN_CHECK_ID,
};
const FULL_SCAN_FINDING_MUTED: ProwlerFindingView = {
  ...FULL_SCAN_FINDING_1,
  id: "902",
  findingIndex: 1,
  findingUid: "prowler-aws-s3-block-2",
  region: "us-west-2",
  resourceId: "arn:aws:s3:us-west-2:111122223333:bucket/archive",
  checkTitle: "S3 bucket public read blocked",
  rawStatusCode: "FAIL",
  scannerSuppressed: true,
  suppressionNote: "Muted in Prowler allowlist; still counts as a failure in openCompliance.",
  reportedVerdict: "fail",
  effectiveVerdict: "failed",
  countsAsFailure: true,
  checkId: `prowler-${"b".repeat(64)}`,
};
const FULL_SCAN_FINDING_SUPERSEDED: ProwlerFindingView = {
  ...FULL_SCAN_FINDING_1,
  id: "850",
  scanId: "68",
  observedAt: "2026-11-20T08:00:00Z",
  effectiveVerdict: "excepted",
  exceptionActive: true,
  superseded: true,
  supersededByScanId: "71",
  checkId: `prowler-${"d".repeat(64)}`,
};
const SCOPE_ASSESSED: ProwlerScopeAssessmentView = {
  itemKind: "check",
  itemKey: "s3_account_level_public_access_blocks",
  catalogRuleId: "prowler.aws.s3_account_level_public_access_blocks",
  assessmentState: "assessed",
  verdict: "passed",
  effectiveVerdict: "passed",
  findingCount: 2,
  passedCount: 1,
  failedCount: 1,
  mutedCount: 1,
  exceptedCount: 0,
  insufficientEvidenceCount: 0,
};
const SCOPE_NOT_ASSESSED: ProwlerScopeAssessmentView = {
  itemKind: "region",
  itemKey: "eu-west-1",
  catalogRuleId: null,
  assessmentState: "not_assessed",
  verdict: null,
  effectiveVerdict: null,
  findingCount: 0,
  passedCount: 0,
  failedCount: 0,
  mutedCount: 0,
  exceptedCount: 0,
  insufficientEvidenceCount: 0,
};
const VERIFICATION_RECEIPT_901: FindingVerificationReceipt = {
  format: "open-compliance.prowler-finding.v1",
  finding: {
    sourceDigest: FULL_SCAN_SOURCE_DIGEST,
    findingIndex: 0,
    findingUid: FULL_SCAN_FINDING_1.findingUid,
    scannerVersion: "5.53.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: "111122223333",
    prowlerCheckId: FULL_SCAN_FINDING_1.prowlerCheckId,
    region: "us-east-1",
    service: "s3",
    resourceId: FULL_SCAN_FINDING_1.resourceId,
    observedAt: FULL_SCAN_FINDING_1.observedAt,
    rawStatusCode: "PASS",
    scannerSuppressed: false,
    reportedVerdict: "pass",
    checkId: FULL_SCAN_FINDING_1.checkId,
  },
};

function emptyControlFindings(access: WorkspaceAccess, controlId: string) {
  return {
    access,
    controlId,
    catalogRuleIds: ["aws-root-mfa"],
    summary: {
      passingCount: 0,
      failingCount: 0,
      exceptedCount: 0,
      insufficientEvidenceCount: 0,
      notAssessedCount: 0,
      hasPassingEvidence: false,
    },
    scopeAssessments: [],
    findings: [],
    nextAfter: null,
  };
}

const ACCOUNT = "111122223333";
const CHECK_ID = "s3_account_level_public_access_blocks";
const RESOURCE_ARN = `arn:aws:s3:us-east-1:${ACCOUNT}:account`;
const operator: WorkspaceAccess = {
  workspaceId: "prowler-fixture",
  memberId: "fixture-operator",
  role: "operator",
};
const control: Control = {
  id: "12",
  title: "Enforce AWS S3 account-level public access block",
  objective: "Keep S3 account-level public access block enabled for the scoped AWS account.",
  scope: `AWS commercial account ${ACCOUNT}`,
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: "2026-12-02T14:30:00Z",
  revisedByMemberId: operator.memberId,
};
const otherControl: Control = {
  ...control,
  id: "13",
  title: "Verify IAM root hardware MFA",
};
const prowlerPath = /\/api\/controls\/12\/prowler-evidence(?:\?|$)/;

const historicalRecord: ProwlerEvidence = {
  id: "37",
  controlRevision: 1,
  scannerVersion: "5.53.0",
  accountId: ACCOUNT,
  checkId: CHECK_ID,
  resourceId: RESOURCE_ARN,
  observedAt: "2026-11-30T10:00:00Z",
  sourceDigest: `sha256:${"b".repeat(64)}`,
  reportedVerdict: "fail",
  reportedCoverage: "partial",
  freshnessAtImport: "stale",
  submittedByMemberId: "prior-operator",
  recordedAt: "2026-12-02T11:20:00Z",
};

function makeSyntheticOcsfReport(extraPadding = "", version = "5.54.0"): string {
  // Include trailing whitespace and newline to verify exact bytes are preserved unchanged.
  return `[{"class_uid":2004,"status":"New","status_id":1,"status_code":"PASS","time":1767225600,"cloud":{"provider":"aws","account":{"uid":"${ACCOUNT}"}},"metadata":{"event_code":"${CHECK_ID}","product":{"uid":"prowler","version":"${version}"}},"resources":[{"uid":"${RESOURCE_ARN}"}],"unmapped":{"marker":"synthetic-secret-marker-must-not-render","pad":"${extraPadding}"}}]  \r\n`;
}

function makeAttachedRecord(
  input: AttachProwler,
  id: string,
  scannerVersion = "5.54.0",
): ProwlerEvidence {
  return {
    id,
    controlRevision: input.expectedRevision,
    scannerVersion,
    accountId: ACCOUNT,
    checkId: CHECK_ID,
    resourceId: RESOURCE_ARN,
    observedAt: "2026-12-03T08:15:00Z",
    sourceDigest: `sha256:${"a".repeat(64)}`,
    reportedVerdict: "pass",
    reportedCoverage:
      input.collectionComplete === true
        ? "complete"
        : input.collectionComplete === false
          ? "partial"
          : "unknown",
    freshnessAtImport: "recent",
    submittedByMemberId: input.memberId,
    submittedBy: person(input.memberId, "Priya Shah"),
    recordedAt: "2026-12-03T08:30:00Z",
  };
}

async function mockWorkspace(
  page: Page,
  current: () => Control = () => control,
  getAccess: () => WorkspaceAccess = () => operator,
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: getAccess() }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: getAccess(), controls: [current(), otherControl], nextBefore: null, hasMore: false, owners: [] },
    }),
  );
  await page.route(/\/api\/controls\/\d+\/revisions(?:\?|$)/, (route) => {
    const target = route.request().url().includes("/controls/13/") ? otherControl : current();
    return route.fulfill({ json: { access: getAccess(), revisions: [target], nextBefore: null } });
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
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const match = /\/api\/controls\/(\d+)\/prowler-findings/.exec(route.request().url());
    const targetId = match?.[1] ?? control.id;
    return route.fulfill({ json: emptyControlFindings(getAccess(), targetId) });
  });
  await page.route("**/api/controls/13/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: getAccess(), configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
}

async function openProwlerPanel(page: Page): Promise<Locator> {
  await page.goto(`/controls/${control.id}`);
  const section = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  await expect(section).toBeVisible();
  return section;
}

async function selectValidFile(form: Locator, name: string, content: string | Buffer) {
  await form.locator('input[type="file"]').setInputFiles({
    name,
    mimeType: "application/json",
    buffer: typeof content === "string" ? Buffer.from(content, "utf-8") : content,
  });
  await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
}

test("validates UTF-8 and 256 KiB boundaries in a FormDrawer, preserves exact bytes, retries with a stable requestId, and renders retained results cleanly", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  let attached: ProwlerEvidence | undefined;
  let initialLoadReleased = false;
  let releaseInitialLoad!: () => void;
  const holdInitialLoad = new Promise<void>((resolve) => {
    releaseInitialLoad = () => {
      initialLoadReleased = true;
      resolve();
    };
  });

  const untrustedSecrets = {
    rawReport: "synthetic-raw-report-must-never-appear",
    secretField: "synthetic-secret-value-must-never-appear",
  };

  await page.route(prowlerPath, async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as AttachProwler;
      writes.push(body);
      if (writes.length === 1) {
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      attached = makeAttachedRecord(body, "42");
      return route.fulfill({
        status: writes.length === 2 ? 201 : 200,
        json: { access: operator, evidence: { ...attached, ...untrustedSecrets } },
      });
    }

    const before = new URL(route.request().url()).searchParams.get("before");
    if (!initialLoadReleased && before === null) {
      await holdInitialLoad;
    }
    if (before === "42") {
      return route.fulfill({
        json: {
          access: operator,
          configuredAccountId: ACCOUNT,
          evidence: [{ ...historicalRecord, ...untrustedSecrets }],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        configuredAccountId: ACCOUNT,
        evidence: attached ? [{ ...attached, ...untrustedSecrets }] : [],
        nextBefore: attached ? "42" : null,
      },
    }).catch(() => {});
  });

  try {
    // Visible skeleton loading state
    const section = await openProwlerPanel(page);
    await expect(section.locator('[aria-busy="true"]')).toBeVisible();
    releaseInitialLoad();

    // Configured empty state
    await expect(section.getByText("No Prowler scanner results have been attached to this control yet.")).toBeVisible();
    await expect(section.getByText(`Configured import scope: AWS account ${ACCOUNT}`)).toBeVisible();

    // Open upload FormDrawer
    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
    await expect(form).toBeVisible();

    const fileInput = form.locator('input[type="file"]');

    // Reject empty 0-byte file client-side
    await fileInput.setInputFiles({
      name: "empty.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.alloc(0),
    });
    await expect(fieldError(form, /Selected file is empty/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Reject invalid UTF-8 bytes client-side (must never use lossy TextDecoder / file.text())
    await fileInput.setInputFiles({
      name: "invalid-utf8.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.from([0x5b, 0xff, 0xfe, 0x80, 0x5d]),
    });
    await expect(fieldError(form, /not valid UTF-8/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Reject oversized file (> 256 KiB / 262,145 bytes) client-side
    await fileInput.setInputFiles({
      name: "oversized.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.alloc(256 * 1024 + 1, 0x20),
    });
    await expect(fieldError(form, /exceeds the 256 KiB/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Exact valid UTF-8 report with trailing spaces & CRLF preserved unchanged
    const exactReportText = makeSyntheticOcsfReport("exact-byte-preservation");
    await selectValidFile(form, "prowler-s3.ocsf.json", exactReportText);
    await form.getByRole("radio", { name: /^Complete/ }).check();

    const submitButton = form.getByRole("button", { name: "Attach Prowler report", exact: true });
    await submitButton.click();
    await expect(form.getByRole("alert").filter({ hasText: /Could not attach the Prowler report/i })).toBeVisible();
    expect(writes).toHaveLength(1);

    // Retry same file & coverage -> MUST reuse exact same requestId and exact same report bytes
    await submitButton.click();
    await expect(notifications(page).getByText("Prowler scanner result attached to control revision 2.")).toBeVisible();
    await expect(form).toHaveCount(0);
    expect(writes).toHaveLength(2);
    expect(writes[0]).toEqual({
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
      expectedRevision: 2,
      collectionComplete: true,
      report: exactReportText,
    });
    expect(writes[1]).toEqual(writes[0]);

    // Verify newly attached row displays all required fields and NO raw report text or secrets
    const list = section.getByRole("list", { name: "Retained Prowler scanner results", exact: true });
    const row = list.getByRole("listitem").first();
    await expect(row).toContainText("Prowler 5.54.0");
    await expect(row).toContainText("Scanner reported: Pass");
    await expect(row).toContainText("Coverage: Complete");
    await expect(row).toContainText("Freshness at import: Recent");
    await expect(row).toContainText("Control revision 2 (current revision)");
    await expect(row).toContainText(truncateMiddle(`sha256:${"a".repeat(64)}`));
    await expect(row).toContainText("Priya Shah");
    await expect(row).toContainText("Submitted by");
    await expect(row).not.toContainText(operator.memberId);
    await expect(row.locator('time[datetime="2026-12-03T08:15:00Z"]')).toBeVisible();
    await expect(row.locator('time[datetime="2026-12-03T08:30:00Z"]')).toBeVisible();
    await expect(section).not.toContainText("synthetic-secret-marker-must-not-render");
    await expect(section).not.toContainText("synthetic-raw-report-must-never-appear");
    await expect(section).not.toContainText("synthetic-secret-value-must-never-appear");

    // Reopen drawer and verify retry ID resets cleanly after success (and exact 256 KiB file accepted)
    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const secondForm = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
    const baseExact = makeSyntheticOcsfReport("");
    const padLen = 256 * 1024 - Buffer.byteLength(baseExact, "utf-8");
    const exact256KiB = makeSyntheticOcsfReport("x".repeat(padLen));
    expect(Buffer.byteLength(exact256KiB, "utf-8")).toBe(256 * 1024);
    await selectValidFile(secondForm, "exact-256kib.ocsf.json", exact256KiB);
    await expect(secondForm.getByText(/UTF-8 file ready \(262,144 bytes\)/)).toBeVisible();
    await secondForm.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    await expect(secondForm).toHaveCount(0);
    expect(writes).toHaveLength(3);
    expect(writes[2]?.requestId).not.toBe(writes[1]?.requestId);
    expect("collectionComplete" in (writes[2] ?? {})).toBe(false);
    expect(writes[2]?.report).toBe(exact256KiB);

    // Accessibility & overflow check at current viewport (360, 768, 1440)
    const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(page.viewportSize()!.width);
  } finally {
    releaseInitialLoad();
  }
});

test("handles backend rejection errors, duplicate reports, and retry ID rotation cleanly", async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  const responses: Array<{ status: number; error: string }> = [
    { status: 400, error: "unsupported_prowler_report" },
    { status: 400, error: "prowler_scope_mismatch" },
    { status: 400, error: "prowler_finding_suppressed" },
    { status: 409, error: "prowler_report_already_attached" },
    { status: 409, error: "request_id_reused" },
  ];

  await page.route(prowlerPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, configuredAccountId: ACCOUNT, evidence: [], nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as AttachProwler;
    writes.push(body);
    const next = responses[writes.length - 1];
    if (next) {
      return route.fulfill({ status: next.status, json: { error: next.error } });
    }
    return route.fulfill({
      status: 201,
      json: { access: operator, evidence: makeAttachedRecord(body, "45") },
    });
  });

  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });

  await selectValidFile(form, "unsupported-version.ocsf.json", makeSyntheticOcsfReport("ver", "5.50.0"));
  await submit.click();
  const unsupportedAlert = form.getByRole("alert");
  await expect(unsupportedAlert).toContainText("5.51.0");
  await expect(unsupportedAlert).toContainText("5.54.0");

  await selectValidFile(form, "wrong-account.ocsf.json", makeSyntheticOcsfReport("a"));
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: `configured account ${ACCOUNT}` })).toBeVisible();
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);

  // Changing file rotates retry ID
  await selectValidFile(form, "suppressed.ocsf.json", makeSyntheticOcsfReport("b"));
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Suppressed Prowler findings cannot be attached" })).toBeVisible();
  expect(writes[2]?.requestId).not.toBe(writes[1]?.requestId);

  // Duplicate report 409
  await selectValidFile(form, "duplicate.ocsf.json", makeSyntheticOcsfReport("c"));
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "already attached to control revision 2" })).toBeVisible();

  // request_id_reused rotates retry ID so immediate retry uses a fresh requestId and succeeds
  await selectValidFile(form, "reused-conflict.ocsf.json", makeSyntheticOcsfReport("d"));
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "conflicts with an earlier scanner attachment" })).toBeVisible();
  await submit.click();
  await expect(notifications(page).getByText("Prowler scanner result attached to control revision 2.")).toBeVisible();
  expect(writes[5]?.requestId).not.toBe(writes[4]?.requestId);
});

test("enforces explicit revision reload on 409 revision_changed without silently retargeting", async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  let revisionReads = 0;
  let stale = false;
  let saved: ProwlerEvidence | undefined;

  await page.route("**/api/controls/12/revisions*", (route) => {
    if (stale) revisionReads += 1;
    return route.fulfill({
      json: { access: operator, revisions: stale ? [{ ...control, revision: 3 }, control] : [control], nextBefore: null },
    });
  });

  await page.route(prowlerPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: {
          access: operator,
          configuredAccountId: ACCOUNT,
          evidence: saved ? [saved, historicalRecord] : [historicalRecord],
          nextBefore: null,
        },
      });
    }
    const body = route.request().postDataJSON() as AttachProwler;
    writes.push(body);
    if (body.expectedRevision === 2) {
      stale = true;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    saved = makeAttachedRecord(body, "55");
    return route.fulfill({ status: 201, json: { access: operator, evidence: saved } });
  });

  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "stale-upload.ocsf.json", makeSyntheticOcsfReport("rev2"));
  await form.getByRole("button", { name: "Attach Prowler report", exact: true }).click();

  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  expect(revisionReads).toBe(0);

  await section.getByRole("button", { name: "Reload control revision" }).click();
  await expect(page.getByText(/^Revision 3\b/)).toBeVisible();
  expect(revisionReads).toBe(1);
  expect(writes).toHaveLength(1);

  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const freshForm = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  await expect(freshForm).toContainText("Target control revision 3");
  await selectValidFile(freshForm, "rev3-upload.ocsf.json", makeSyntheticOcsfReport("rev3"));
  await freshForm.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  await expect(notifications(page).getByText("Prowler scanner result attached to control revision 3.")).toBeVisible();
  expect(writes.map((w) => w.expectedRevision)).toEqual([2, 3]);
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);
});

test("handles unconfigured/disabled import scope, mid-session disable 404, and read-only historical revision filtering", async ({ page }) => {
  await mockWorkspace(page);
  let configuredAccountId: string | null = null;
  let disableOnPost = false;

  const currentRecord: ProwlerEvidence = {
    ...historicalRecord,
    id: "42",
    controlRevision: 2,
    reportedVerdict: "pass",
    reportedCoverage: "complete",
    freshnessAtImport: "recent",
    sourceDigest: `sha256:${"d".repeat(64)}`,
  };

  await page.route(prowlerPath, (route) => {
    if (route.request().method() === "POST") {
      if (disableOnPost) {
        configuredAccountId = null;
        return route.fulfill({ status: 404, json: { error: "not_found" } });
      }
      return route.fulfill({
        status: 201,
        json: { access: operator, evidence: currentRecord },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        configuredAccountId,
        evidence: [currentRecord, historicalRecord],
        nextBefore: null,
      },
    });
  });

  // 1. Unconfigured workspace still displays previously retained historical results read-only,
  // and filtering to an earlier revision keeps the disabled-import banner instead of falsely promising attachment on current revision
  const section = await openProwlerPanel(page);
  await expectNotSetUp(section.getByRole("group", { name: "Prowler report import" }), { isOperator: true, inSetupCheck: false });
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  await expect(section.getByText("Scanner reported: Fail")).toBeVisible();
  await expect(section.getByText("Freshness at import: Stale")).toBeVisible();
  await expect(section.getByText("Coverage: Partial")).toBeVisible();

  await section.getByRole("combobox", { name: "Filter retained revisions" }).click();
  await page.getByRole("option", { name: "Revision 1 (read-only history)", exact: true }).click();
  await expect(section.getByRole("group", { name: "Prowler report import" })).toBeVisible();
  await expect(section.getByText(/New Prowler reports can only be attached/i)).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);

  // 2. Configured workspace with historical revision filter entering explicit read-only history state
  configuredAccountId = ACCOUNT;
  const configured = await openProwlerPanel(page);
  await expect(configured.getByRole("button", { name: "Attach Prowler report", exact: true })).toBeVisible();

  await configured.getByRole("combobox", { name: "Filter retained revisions" }).click();
  await page.getByRole("option", { name: "Revision 1 (read-only history)", exact: true }).click();
  const readOnlyBanner = configured.getByRole("status").filter({ hasText: "Read-only scanner history" });
  await expect(readOnlyBanner).toBeVisible();
  await expect(readOnlyBanner.getByRole("button")).toHaveCount(1);
  await expect(configured.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  const list = configured.getByRole("list", { name: "Retained Prowler scanner results", exact: true });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 1 (earlier revision)");
  // A result whose response sent no person for its submitter reads "Unknown member", never the member ID.
  await expect(list.getByRole("listitem").first()).toContainText("Unknown member");
  await expect(list.getByRole("listitem").first()).not.toContainText(historicalRecord.submittedByMemberId);

  // Return to current revision switches the filter to Current revision 2 and restores attach capability
  await configured.getByRole("button", { name: "Return to current revision", exact: true }).click();
  await expect(configured.getByRole("combobox", { name: "Filter retained revisions" })).toContainText("Current revision 2");
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 2 (current revision)");
  await expect(configured.getByRole("button", { name: "Attach Prowler report", exact: true })).toBeVisible();

  // 3. Mid-session import disable (POST 404 -> GET confirms configuredAccountId: null) stays in Controls,
  // shows disabled scope, and moves focus cleanly to the section heading
  disableOnPost = true;
  await configured.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "mid-disable.ocsf.json", makeSyntheticOcsfReport("disable"));
  await form.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  await expect(configured.getByRole("group", { name: "Prowler report import" })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(configured.getByRole("heading", { name: "Prowler scanner results" })).toBeFocused();
  await expect(page.getByRole("heading", { name: control.title, exact: true })).toBeVisible();
});

test("aborts held requests on control switch and blocks non-operator access", async ({ page }) => {
  let access: WorkspaceAccess = operator;
  await mockWorkspace(page, () => control, () => access);

  let releaseRead!: () => void;
  const heldRead = new Promise<void>((resolve) => {
    releaseRead = resolve;
  });
  let reads = 0;

  await page.route(prowlerPath, async (route) => {
    reads += 1;
    try {
      await heldRead;
      await route.fulfill({
        json: {
          access: operator,
          configuredAccountId: ACCOUNT,
          evidence: [historicalRecord],
          nextBefore: null,
        },
      });
    } catch {
      // Switching controls aborts the browser fetch.
    }
  });

  try {
    const requestStarted = page.waitForRequest(prowlerPath);
    await page.goto(`/controls/${control.id}`);
    await requestStarted;
    await page.goto(`/controls/${otherControl.id}`);
    await expect(page.getByRole("heading", { name: otherControl.title, exact: true })).toBeVisible();
  } finally {
    releaseRead();
  }

  await expect(page.getByText(historicalRecord.sourceDigest, { exact: true })).toHaveCount(0);
  const operatorReads = reads;

  // Reviewer cannot access Controls or trigger Prowler requests
  access = { ...operator, role: "reviewer", memberId: "fixture-reviewer" };
  await page.goto(`/controls/${control.id}`);
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Attach Prowler report" })).toHaveCount(0);
  expect(reads).toBe(operatorReads);
});

test("supports pagination retry, stale-on-load revision detection, and focused control route", async ({ page }) => {
  await mockWorkspace(page);
  const rev2Record: ProwlerEvidence = {
    ...historicalRecord,
    id: "42",
    controlRevision: 2,
    reportedVerdict: "pass",
    reportedCoverage: "complete",
    freshnessAtImport: "recent",
    sourceDigest: `sha256:${"e".repeat(64)}`,
  };
  let olderAttempts = 0;

  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({
      json: { access: operator, revisions: [control, { ...control, revision: 1 }], nextBefore: null },
    }),
  );

  await page.route(prowlerPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "42") {
      olderAttempts += 1;
      if (olderAttempts === 1) {
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      return route.fulfill({
        json: {
          access: operator,
          configuredAccountId: ACCOUNT,
          evidence: [historicalRecord],
          nextBefore: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        configuredAccountId: ACCOUNT,
        evidence: [rev2Record],
        nextBefore: "42",
      },
    });
  });

  // FocusedControl route opened from an older revision link loads current revision 2 and binds Prowler panel to revision 2
  await page.goto("/?view=controls&control=12&revision=1");
  await expect(page.getByRole("heading", { name: control.title, exact: true })).toBeVisible();
  await expect(page.getByText(/Opened from revision 1\. Showing current revision 2\./)).toBeVisible();

  const section = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  const list = section.getByRole("list", { name: "Retained Prowler scanner results", exact: true });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 2 (current revision)");

  // Pagination error + retry preserves already-loaded row and appends older historical record
  await section.getByRole("button", { name: "Load older Prowler results" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "Could not load older Prowler scanner results." })).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await section.getByRole("button", { name: "Retry" }).click();
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByRole("listitem").nth(1)).toContainText("Control revision 1 (earlier revision)");
  await expect(section.getByRole("button", { name: "Load older Prowler results" })).toHaveCount(0);

  // Stale-on-load: if retained evidence already references revision 3 while control is loaded at revision 2, block attach and prompt reload
  await page.unroute(prowlerPath);
  await page.route(prowlerPath, (route) =>
    route.fulfill({
      json: {
        access: operator,
        configuredAccountId: ACCOUNT,
        evidence: [{ ...rev2Record, id: "99", controlRevision: 3 }],
        nextBefore: null,
      },
    }),
  );
  await page.reload();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(section.getByText(/already reference control revision 3/i)).toBeVisible();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
});

test("preserves selected file, in-flight POST, and idempotency nonce across transient retry", async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  let getCount = 0;
  let abortedPosts = 0;
  let releaseHeldPost!: () => void;
  const heldPost = new Promise<void>((resolve) => {
    releaseHeldPost = resolve;
  });

  page.on("requestfailed", (request) => {
    if (request.method() === "POST" && prowlerPath.test(request.url())) {
      abortedPosts += 1;
    }
  });

  await page.route(prowlerPath, async (route) => {
    if (route.request().method() === "GET") {
      getCount += 1;
      return route.fulfill({
        json: { access: operator, configuredAccountId: ACCOUNT, evidence: [], nextBefore: null },
      });
    }
    const body = route.request().postDataJSON() as AttachProwler;
    writes.push(body);
    if (writes.length === 1) {
      await heldPost;
      return route.fulfill({ status: 503, json: { error: "unavailable" } }).catch(() => {});
    }
    return route.fulfill({
      status: 201,
      json: { access: operator, evidence: makeAttachedRecord(body, "88") },
    });
  });

  try {
    const section = await openProwlerPanel(page);
    await expect(section.getByText("No Prowler scanner results have been attached to this control yet.")).toBeVisible();
    const initialGets = getCount;

    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
    const exactReportText = makeSyntheticOcsfReport("drawer-retry-stability");
    await selectValidFile(form, "stable-nonce.ocsf.json", exactReportText);
    await form.getByRole("radio", { name: /^Partial/ }).check();

    const postStarted = page.waitForRequest((req) => req.method() === "POST" && prowlerPath.test(req.url()));
    const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });
    await submit.click();
    await postStarted;

    // Escape while submitting must keep the drawer open and not abort the POST.
    await page.keyboard.press("Escape");
    await expect(form).toBeVisible();
    await expect(form.getByRole("button", { name: "Cancel", exact: true })).toBeDisabled();
    expect(abortedPosts).toBe(0);
    expect(getCount).toBe(initialGets);

    // Release first POST with a transient 503 failure, then retry — MUST reuse the exact original idempotency requestId
    releaseHeldPost();
    await expect(form.getByRole("alert").filter({ hasText: /Could not attach the Prowler report/i })).toBeVisible();
    await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
    expect(abortedPosts).toBe(0);

    await submit.click();
    await expect(notifications(page).getByText("Prowler scanner result attached to control revision 2.")).toBeVisible();
    expect(writes).toHaveLength(2);
    expect(writes[0]?.requestId).toMatch(/^[a-f0-9]{32}$/);
    expect(writes[1]).toEqual(writes[0]);
    expect(writes[0]?.collectionComplete).toBe(false);
    expect(writes[0]?.report).toBe(exactReportText);
    expect(getCount).toBe(initialGets);
  } finally {
    releaseHeldPost();
  }
});

test("maps 413 payload errors as non-transient rejections and flags stale revisions on 404 confirmation refresh", async ({ page }) => {
  await mockWorkspace(page);
  let postAttempt = 0;

  await page.route(prowlerPath, (route) => {
    if (route.request().method() === "POST") {
      postAttempt += 1;
      if (postAttempt === 1) {
        return route.fulfill({ status: 413, json: { error: "payload_too_large" } });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        configuredAccountId: ACCOUNT,
        evidence:
          postAttempt >= 2
            ? [{ ...historicalRecord, id: "99", controlRevision: 3 }]
            : [],
        nextBefore: null,
      },
    });
  });

  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "escaped-large.ocsf.json", makeSyntheticOcsfReport("payload413"));
  const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });

  // 413 Payload Too Large shows a non-transient rejection message (does not advise idempotent retry)
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "exceeds the server payload size limit" })).toBeVisible();

  // POST 404 whose confirmation GET reveals controlRevision 3 pins stale revision and prompts reload
  await selectValidFile(form, "stale404.ocsf.json", makeSyntheticOcsfReport("stale404"));
  await submit.click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(section.getByText(/already reference control revision 3/i)).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Reload control revision" })).toBeFocused();
});

test("reads full-scan control findings from PR #330 endpoint, supports superseded toggle, paging retry, offline verification peek, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page);
  const findingsRequests: string[] = [];
  const verificationRequests: string[] = [];
  let page2Attempts = 0;

  await page.route(prowlerPath, (route) =>
    route.fulfill({
      json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null },
    }),
  );
  await page.route(/\/api\/controls\/12\/prowler-findings(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    findingsRequests.push(`${url.pathname}${url.search}`);
    const includeSuperseded = url.searchParams.get("includeSuperseded") === "true";
    const after = url.searchParams.get("after");

    if (after === "901") {
      page2Attempts += 1;
      if (page2Attempts === 1) {
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      return route.fulfill({
        json: {
          access: operator,
          controlId: "12",
          catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
          summary: {
            passingCount: 1,
            failingCount: 1,
            exceptedCount: 0,
            insufficientEvidenceCount: 0,
            notAssessedCount: 1,
            hasPassingEvidence: true,
          },
          scopeAssessments: [SCOPE_ASSESSED, SCOPE_NOT_ASSESSED],
          findings: [{ ...FULL_SCAN_FINDING_MUTED, secretLeak: "must-not-render-full-scan-secret" }],
          nextAfter: null,
        },
      });
    }

    return route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 1,
          failingCount: 1,
          exceptedCount: includeSuperseded ? 1 : 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 1,
          hasPassingEvidence: true,
        },
        scopeAssessments: [SCOPE_ASSESSED, SCOPE_NOT_ASSESSED],
        findings: includeSuperseded
          ? [FULL_SCAN_FINDING_1, FULL_SCAN_FINDING_SUPERSEDED]
          : [{ ...FULL_SCAN_FINDING_1, rawPayload: "must-not-render-raw-payload" }],
        nextAfter: includeSuperseded ? null : "901",
      },
    });
  });

  await page.route("**/api/prowler-imports/71/findings/901/verification", (route) => {
    verificationRequests.push(new URL(route.request().url()).pathname);
    return route.fulfill({
      json: {
        ...VERIFICATION_RECEIPT_901,
        finding: { ...VERIFICATION_RECEIPT_901.finding, hiddenSecret: "must-not-render-receipt-secret" },
      },
    });
  });
  await page.route("**/api/prowler-imports/71/findings/902/verification", (route) => {
    verificationRequests.push(new URL(route.request().url()).pathname);
    return route.fulfill({
      json: {
        ...VERIFICATION_RECEIPT_901,
        finding: {
          ...VERIFICATION_RECEIPT_901.finding,
          findingIndex: FULL_SCAN_FINDING_MUTED.findingIndex,
          findingUid: FULL_SCAN_FINDING_MUTED.findingUid,
          region: FULL_SCAN_FINDING_MUTED.region,
          resourceId: FULL_SCAN_FINDING_MUTED.resourceId,
          rawStatusCode: FULL_SCAN_FINDING_MUTED.rawStatusCode,
          scannerSuppressed: true,
          reportedVerdict: "fail",
          checkId: FULL_SCAN_FINDING_MUTED.checkId,
        },
      },
    });
  });

  const section = await openProwlerPanel(page);
  await expect(section.getByRole("list", { name: "Prowler scan findings", exact: true })).toBeVisible();
  expect(findingsRequests[0]).toBe("/api/controls/12/prowler-findings");

  // Expected scope renders both assessed and not_assessed items
  const scopeList = section.getByRole("list", { name: "Expected Prowler scope", exact: true });
  await expect(scopeList.getByText("s3_account_level_public_access_blocks")).toBeVisible();
  await expect(scopeList.getByText("eu-west-1")).toBeVisible();

  // Scan link renders in row; untrusted secrets never render; no floating "Load more" button
  await expect(section.locator('a[href="/connectors/prowler-scans/71"]').first()).toBeVisible();
  await expect(section).not.toContainText("must-not-render-raw-payload");
  await expect(section.getByRole("button", { name: "Load more Prowler findings" })).toHaveCount(0);

  // Cursor Pagination with retry moves to page 2 without dropping page 1 on transient failure, then pages back
  const pagination = section.getByRole("navigation", { name: "Prowler scan findings pagination" });
  await expect(pagination).toBeVisible();
  await pagination.getByRole("button", { name: /next/i }).click();
  await expect(section.getByRole("alert")).toBeVisible();
  await expect(section.getByText(FULL_SCAN_FINDING_1.checkTitle)).toBeVisible();
  await section.getByRole("button", { name: "Retry", exact: true }).click();
  expect(findingsRequests).toContain("/api/controls/12/prowler-findings?after=901");
  await expect(section.getByText(FULL_SCAN_FINDING_MUTED.checkTitle)).toBeVisible();
  await expect(section.getByText("Muted in scanner")).toBeVisible();
  await expect(section).not.toContainText("must-not-render-full-scan-secret");

  // Open verification peek for muted finding to inspect suppression note and check link
  await section.getByRole("button", { name: "Inspect receipt" }).first().click();
  const mutedDrawer = page.getByRole("dialog");
  await expect(mutedDrawer).toBeVisible();
  await expect(mutedDrawer.getByText(FULL_SCAN_FINDING_MUTED.suppressionNote!)).toBeVisible();
  await expect(mutedDrawer.locator(`a[href*="${FULL_SCAN_FINDING_MUTED.checkId}"]`)).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(mutedDrawer).toHaveCount(0);

  // Return to page 1 via Previous pagination button
  await pagination.getByRole("button", { name: /previous/i }).click();
  await expect(section.getByText(FULL_SCAN_FINDING_1.checkTitle)).toBeVisible();

  // Toggle includeSuperseded query parameter and verify unified Excepted status form
  // without unmounting the section during reload (452-7).
  let releaseSuperseded: (() => void) | undefined;
  const supersededPaused = new Promise<void>((resolve) => {
    releaseSuperseded = resolve;
  });
  await page.route(/\/api\/controls\/12\/prowler-findings\?includeSuperseded=true$/, async (route) => {
    findingsRequests.push("/api/controls/12/prowler-findings?includeSuperseded=true");
    await supersededPaused;
    await route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 1,
          failingCount: 1,
          exceptedCount: 1,
          insufficientEvidenceCount: 0,
          notAssessedCount: 1,
          hasPassingEvidence: true,
        },
        scopeAssessments: [SCOPE_ASSESSED, SCOPE_NOT_ASSESSED],
        findings: [FULL_SCAN_FINDING_1, FULL_SCAN_FINDING_SUPERSEDED],
        nextAfter: null,
      },
    });
  });
  await section.getByRole("combobox", { name: "Finding history" }).click();
  await page.getByRole("option", { name: "Include superseded scans", exact: true }).click();
  await expect(section).toBeVisible();
  await expect(section.getByRole("combobox", { name: "Finding history" })).toBeVisible();
  releaseSuperseded!();
  expect(findingsRequests).toContain("/api/controls/12/prowler-findings?includeSuperseded=true");
  const findingsList = section.getByRole("list", { name: "Prowler scan findings", exact: true });
  await expect(findingsList.locator('a[href="/connectors/prowler-scans/68"]')).toBeVisible();
  await expect(findingsList.getByText("Excepted", { exact: true })).toBeVisible();
  await expect(findingsList.getByText(/Approved/)).toHaveCount(0);

  // Open offline verification receipt peek drawer for finding 901
  await section.getByRole("button", { name: "Inspect receipt" }).first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  expect(verificationRequests).toContain("/api/prowler-imports/71/findings/901/verification");
  await expect(drawer.getByText("open-compliance.prowler-finding.v1")).toBeVisible();
  await expect(drawer.getByText(truncateMiddle(FULL_SCAN_SOURCE_DIGEST))).toBeVisible();
  await expect(drawer.locator(`a[href*="${FULL_SCAN_CHECK_ID}"]`)).toBeVisible();
  await expect(drawer.locator('a[href="/connectors/prowler-scans/71"]')).toBeVisible();
  await expect(drawer).not.toContainText("must-not-render-receipt-secret");

  // Accessibility & horizontal overflow check
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("handles 401, 403, 404, and 409 responses on control Prowler findings and verification receipts", async ({ page }) => {
  let findingsStatus = 409;
  let verificationStatus = 404;
  let sessionStatus = 200;

  await mockWorkspace(page);
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    sessionStatus === 200
      ? route.fulfill({ json: operator })
      : route.fulfill({ status: sessionStatus, json: { error: "unauthorized" } }),
  );
  await page.route(prowlerPath, (route) =>
    route.fulfill({
      json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null },
    }),
  );
  await page.route(/\/api\/controls\/12\/prowler-findings(?:\?|$)/, (route) => {
    if (findingsStatus !== 200) {
      return route.fulfill({ status: findingsStatus, json: { error: "error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 1,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: true,
        },
        scopeAssessments: [SCOPE_ASSESSED],
        findings: [FULL_SCAN_FINDING_1],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/prowler-imports/71/findings/901/verification", (route) =>
    route.fulfill({ status: verificationStatus, json: { error: "error" } }),
  );

  // 409 on control findings shows retryable alert and recovers on Retry
  const section = await openProwlerPanel(page);
  await expect(section.getByRole("alert")).toBeVisible();
  findingsStatus = 200;
  await section.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(section.getByText(FULL_SCAN_FINDING_1.checkTitle)).toBeVisible();

  // 404, 409, and 403 on verification receipt display errors cleanly inside the peek drawer
  await section.getByRole("button", { name: "Inspect receipt" }).click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");

  verificationStatus = 409;
  await section.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  verificationStatus = 403;
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // 401 on verification triggers access revalidation / sign-in recovery
  verificationStatus = 401;
  sessionStatus = 401;
  await section.getByRole("button", { name: "Inspect receipt" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // 403 and 404 on control findings trigger access handling cleanly
  sessionStatus = 200;
  findingsStatus = 404;
  await page.goto(`/controls/${control.id}`);
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();

  findingsStatus = 403;
  await page.goto(`/controls/${control.id}`);
  await expect(page.getByRole("main").getByRole("alert").or(page.getByRole("heading", { level: 1, name: /Sign in|unavailable/i })).first()).toBeVisible();
});

test("role-gates Prowler import actions by workspace capability and blocks non-owner attachments and demo requests", async ({ page }) => {
  let currentAccess: WorkspaceAccess = {
    ...operator,
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
    ],
  };
  let prowlerRequests = 0;

  await mockWorkspace(page, () => ({ ...control, ownerMemberId: "another-owner" }), () => currentAccess);
  await page.route(prowlerPath, (route) => {
    prowlerRequests += 1;
    return route.fulfill({
      json: { access: currentAccess, configuredAccountId: ACCOUNT, evidence: [historicalRecord], nextBefore: null },
    });
  });
  await page.route(/\/api\/controls\/12\/prowler-findings(?:\?|$)/, (route) => {
    prowlerRequests += 1;
    return route.fulfill({
      json: {
        access: currentAccess,
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 1,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: true,
        },
        scopeAssessments: [SCOPE_ASSESSED],
        findings: [FULL_SCAN_FINDING_1],
        nextAfter: null,
      },
    });
  });

  // 1. Program manager sees import link to /prowler-scans and can attach to any control with contribution:workspace
  const managerSection = await openProwlerPanel(page);
  await expect(managerSection.locator('a[href="/connectors/prowler-scans"]')).toContainText("Import Prowler scan");
  await expect(managerSection.getByRole("button", { name: "Attach Prowler report", exact: true })).toBeVisible();

  // 2. Control owner without workspace_administration/program_management gets read-only Prowler scans link
  //    and cannot attach to another owner's control
  currentAccess = {
    ...operator,
    memberId: "control-owner-2",
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const ownerSection = await openProwlerPanel(page);
  await expect(ownerSection.locator('a[href="/connectors/prowler-scans"]')).toContainText("Prowler scans");
  await expect(ownerSection.getByRole("link", { name: "Import Prowler scan" })).toHaveCount(0);
  await expect(ownerSection.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);

  // 3. Demo workspace makes zero Prowler requests
  const callsBeforeDemo = prowlerRequests;
  currentAccess = { workspaceId: "demo", memberId: "demo-op", role: "operator" };
  await page.goto(`/controls/${control.id}`);
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  expect(prowlerRequests).toBe(callsBeforeDemo);
});
