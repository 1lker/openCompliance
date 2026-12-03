import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { recordedDigest } from "./support/recorded-digest";

type AttachProwler = components["schemas"]["AttachProwlerEvidence"];
type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];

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
  ownerActive: true, reviewOverdue: false, hasEvidence: false,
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

function makeSyntheticOcsfReport(extraPadding = ""): string {
  // Include trailing whitespace and newline to verify exact bytes are preserved unchanged.
  return `[{"class_uid":2004,"status":"New","status_id":1,"status_code":"PASS","time":1767225600,"cloud":{"provider":"aws","account":{"uid":"${ACCOUNT}"}},"metadata":{"event_code":"${CHECK_ID}","product":{"uid":"prowler","version":"5.53.0"}},"resources":[{"uid":"${RESOURCE_ARN}"}],"unmapped":{"marker":"synthetic-secret-marker-must-not-render","pad":"${extraPadding}"}}]  \r\n`;
}

function makeAttachedRecord(input: AttachProwler, id: string): ProwlerEvidence {
  return {
    id,
    controlRevision: input.expectedRevision,
    scannerVersion: "5.53.0",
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
    recordedAt: "2026-12-03T08:30:00Z",
  };
}

async function mockWorkspace(
  page: Page,
  current: () => Control = () => control,
  getAccess: () => WorkspaceAccess = () => operator,
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: getAccess() }));
  await page.route(/\/api\/controls\/\d+\/(?:evidence-links|manual-evidence|prowler-evidence|evidence-requests|framework-references)(?:\?|$)/, (route) =>
    route.request().method() === "GET"
      ? route.fulfill({ json: { access: getAccess(), links: [], evidence: [], requests: [], references: [], configuredAccountId: null, nextBefore: null } })
      : route.fallback());
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: getAccess(), controls: [current(), otherControl], nextBefore: null },
    }),
  );
}

async function openProwlerPanel(page: Page): Promise<Locator> {
  for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  return page.getByRole("region", { name: "Prowler scanner results", exact: true });
}

async function selectValidFile(form: Locator, name: string, content: string | Buffer) {
  await form.locator('input[type="file"]').setInputFiles({
    name,
    mimeType: "application/json",
    buffer: typeof content === "string" ? Buffer.from(content, "utf-8") : content,
  });
  await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
}

test("validates UTF-8 and 256 KiB boundaries, preserves exact bytes, retries with a stable requestId, and renders retained results cleanly", async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  const cursors: Array<string | null> = [];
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
    cursors.push(before);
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
    await page.goto("/?view=controls");
    await expect(page.getByRole("link", { name: control.title, exact: true })).toBeVisible();
    expect(cursors).toHaveLength(0);

    // Lazy load + visible loading state
    const section = await openProwlerPanel(page);
    await expect(section).toHaveAttribute("aria-busy", "true");
    await expect(section.getByText("Loading Prowler scanner results")).toBeVisible();
    releaseInitialLoad();

    // Configured empty state
    await expect(section.getByText("No Prowler scanner results have been attached to this control yet.")).toBeVisible();
    await expect(section.getByText(`Configured import scope: AWS account ${ACCOUNT}`)).toBeVisible();
    await expect(section.getByText(/separate from control readiness and reviewer disposition/i)).toBeVisible();

    // Open upload form — heading receives focus
    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
    await expect(form.getByRole("heading", { name: "Attach Prowler report" })).toBeFocused();

    const fileInput = form.locator('input[type="file"]');

    // Reject empty 0-byte file client-side
    await fileInput.setInputFiles({
      name: "empty.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.alloc(0),
    });
    await expect(form.getByText(/Selected file is empty/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Reject invalid UTF-8 bytes client-side (must never use lossy TextDecoder / file.text())
    await fileInput.setInputFiles({
      name: "invalid-utf8.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.from([0x5b, 0xff, 0xfe, 0x80, 0x5d]),
    });
    await expect(form.getByText(/not valid UTF-8/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Reject oversized file (> 256 KiB / 262,145 bytes) client-side
    await fileInput.setInputFiles({
      name: "oversized.ocsf.json",
      mimeType: "application/json",
      buffer: Buffer.alloc(256 * 1024 + 1, 0x20),
    });
    await expect(form.getByText(/exceeds the 256 KiB/i)).toBeVisible();
    expect(writes).toHaveLength(0);

    // Exact valid UTF-8 report with trailing spaces & CRLF preserved unchanged
    const exactReportText = makeSyntheticOcsfReport("exact-byte-preservation");
    await selectValidFile(form, "prowler-s3.ocsf.json", exactReportText);
    await form.getByRole("radio", { name: /^Complete/ }).check();

    const submitButton = form.getByRole("button", { name: "Attach Prowler report", exact: true });
    await submitButton.click();
    await expect(form.getByRole("alert")).toContainText(/Could not attach the Prowler report/i);
    expect(writes).toHaveLength(1);

    // Retry same file & coverage -> MUST reuse exact same requestId and exact same report bytes
    await submitButton.click();
    await expect(section.getByRole("status").filter({ hasText: "Prowler scanner result attached to control revision 2." })).toBeVisible();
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
    await expect(row).toContainText("Scanner reported: Pass");
    await expect(row).toContainText("Coverage: Complete");
    await expect(row).toContainText("Freshness at import: Recent");
    await expect(row).toContainText("Control revision 2 (current revision)");
    await expect(recordedDigest(row, `sha256:${"a".repeat(64)}`)).toBeVisible();
    await expect(row.locator('time[datetime="2026-12-03T08:15:00Z"]')).toBeVisible();
    await expect(row.locator('time[datetime="2026-12-03T08:30:00Z"]')).toBeVisible();
    await expect(section).not.toContainText("synthetic-secret-marker-must-not-render");
    await expect(section).not.toContainText("synthetic-raw-report-must-never-appear");
    await expect(section).not.toContainText("synthetic-secret-value-must-never-appear");

    // Reopen form and verify retry ID resets cleanly after success (and exact 256 KiB file accepted)
    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const secondForm = section.getByRole("region", { name: "Attach Prowler report", exact: true });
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
    const accessibility = await new AxeBuilder({ page })
      .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
      .analyze();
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

  await page.goto("/?view=controls");
  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
  const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });

  await selectValidFile(form, "wrong-account.ocsf.json", makeSyntheticOcsfReport("a"));
  await submit.click();
  await expect(form.getByRole("alert")).toContainText(`configured account ${ACCOUNT}`);

  // Changing file rotates retry ID
  await selectValidFile(form, "suppressed.ocsf.json", makeSyntheticOcsfReport("b"));
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("Suppressed Prowler findings cannot be attached");
  expect(writes[1]?.requestId).not.toBe(writes[0]?.requestId);

  // Duplicate report 409
  await selectValidFile(form, "duplicate.ocsf.json", makeSyntheticOcsfReport("c"));
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("already attached to control revision 2");

  // request_id_reused rotates retry ID so immediate retry uses a fresh requestId and succeeds
  await selectValidFile(form, "reused-conflict.ocsf.json", makeSyntheticOcsfReport("d"));
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("conflicts with an earlier scanner attachment");
  await submit.click();
  await expect(section.getByRole("status").filter({ hasText: "Prowler scanner result attached to control revision 2." })).toBeVisible();
  expect(writes[4]?.requestId).not.toBe(writes[3]?.requestId);
});

test("enforces explicit revision reload on 409 revision_changed without silently retargeting", async ({ page }) => {
  await mockWorkspace(page);
  const writes: AttachProwler[] = [];
  let revisionReads = 0;
  let saved: ProwlerEvidence | undefined;

  await page.route("**/api/controls/12/revisions*", (route) => {
    revisionReads += 1;
    return route.fulfill({
      json: { access: operator, revisions: [{ ...control, revision: 3 }, control], nextBefore: null },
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
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    saved = makeAttachedRecord(body, "55");
    return route.fulfill({ status: 201, json: { access: operator, evidence: saved } });
  });

  await page.goto("/?view=controls");
  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "stale-upload.ocsf.json", makeSyntheticOcsfReport("rev2"));
  await form.getByRole("button", { name: "Attach Prowler report", exact: true }).click();

  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  expect(revisionReads).toBe(0);

  // Stale conflict state persists across hiding and reopening panel until explicit reload
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);

  await section.getByRole("button", { name: "Reload control revision" }).click();
  await expect(page.getByText("Revision 3", { exact: true })).toBeVisible();
  expect(revisionReads).toBe(1);
  expect(writes).toHaveLength(1);

  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const freshForm = section.getByRole("region", { name: "Attach Prowler report", exact: true });
  await expect(freshForm).toContainText("Target control revision 3");
  await selectValidFile(freshForm, "rev3-upload.ocsf.json", makeSyntheticOcsfReport("rev3"));
  await freshForm.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  await expect(section.getByRole("status").filter({ hasText: "Prowler scanner result attached to control revision 3." })).toBeVisible();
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
  await page.goto("/?view=controls");
  const section = await openProwlerPanel(page);
  await expect(section.getByText("Prowler report import is not configured for this workspace.")).toBeVisible();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  await expect(section.getByText("Scanner reported: Fail")).toBeVisible();
  await expect(section.getByText("Freshness at import: Stale")).toBeVisible();
  await expect(section.getByText("Coverage: Partial")).toBeVisible();

  await section.getByRole("combobox", { name: "Filter retained revisions" }).click();
  await page.getByRole("option", { name: "Revision 1 (read-only history)", exact: true }).click();
  await expect(section.getByText("Prowler report import is not configured for this workspace.")).toBeVisible();
  await expect(section.getByText(/New Prowler reports can only be attached/i)).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);

  // 2. Configured workspace with historical revision filter entering explicit read-only history state
  configuredAccountId = ACCOUNT;
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toBeVisible();

  // Opening upload form and then filtering to historical revision closes the form and focuses the section heading
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  await expect(section.getByRole("region", { name: "Attach Prowler report", exact: true })).toBeVisible();
  await section.getByRole("combobox", { name: "Filter retained revisions" }).click();
  await page.getByRole("option", { name: "Revision 1 (read-only history)", exact: true }).click();
  await expect(section.getByText("Read-only scanner history")).toBeVisible();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  await expect(section.getByRole("heading", { name: "Prowler scanner results" })).toBeFocused();
  const list = section.getByRole("list", { name: "Retained Prowler scanner results", exact: true });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 1 (earlier revision)");

  // Return to current revision switches the filter to Current revision 2 and restores attach capability
  await section.getByRole("button", { name: "Return to current revision", exact: true }).click();
  await expect(section.getByRole("combobox", { name: "Filter retained revisions" })).toContainText("Current revision 2");
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 2 (current revision)");
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toBeVisible();

  // 3. Mid-session import disable (POST 404 -> GET confirms configuredAccountId: null) stays in Controls,
  // shows disabled scope, and moves focus cleanly to the section heading instead of document.body
  disableOnPost = true;
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "mid-disable.ocsf.json", makeSyntheticOcsfReport("disable"));
  await form.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  await expect(section.getByText("Prowler report import is not configured for this workspace.")).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("heading", { name: "Prowler scanner results" })).toBeFocused();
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
    await page.goto("/?view=controls");
    const requestStarted = page.waitForRequest(prowlerPath);
    const section = await openProwlerPanel(page);
    await requestStarted;
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await page.getByRole("link", { name: otherControl.title, exact: true }).click();
    await expect(page.getByRole("region", { name: control.title, exact: true })).toHaveCount(0);
    await expect(recordedDigest(section, historicalRecord.sourceDigest)).toHaveCount(0);
    await expect(page.getByRole("heading", { name: otherControl.title, exact: true })).toBeVisible();
  } finally {
    releaseRead();
  }

  await expect(recordedDigest(page.locator("body"), historicalRecord.sourceDigest)).toHaveCount(0);
  const operatorReads = reads;

  // Reviewer cannot access Controls or trigger Prowler requests
  access = { ...operator, role: "reviewer", memberId: "fixture-reviewer" };
  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Evidence", exact: true })).toHaveCount(0);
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

  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  const section = page.getByRole("region", { name: "Prowler scanner results", exact: true });
  const list = section.getByRole("list", { name: "Retained Prowler scanner results", exact: true });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByRole("listitem").first()).toContainText("Control revision 2 (current revision)");

  // Pagination error + retry preserves already-loaded row and appends older historical record
  await section.getByRole("button", { name: "Load older Prowler results" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "Could not load older Prowler scanner results." })).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await section.getByRole("button", { name: "Retry loading older Prowler results" }).click();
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
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(section.getByText(/already reference control revision 3/i)).toBeVisible();
  await expect(section.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
});

test("preserves selected file, in-flight POST, and idempotency nonce across unrelated sibling panel toggles", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(/\/api\/controls\/12\/manual-evidence(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }),
  );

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
    await page.goto("/?view=controls");
    const section = await openProwlerPanel(page);
    await expect(section.getByText("No Prowler scanner results have been attached to this control yet.")).toBeVisible();
    const initialGets = getCount;

    await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
    const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
    const exactReportText = makeSyntheticOcsfReport("sibling-panel-stability");
    await selectValidFile(form, "stable-nonce.ocsf.json", exactReportText);
    await form.getByRole("radio", { name: /^Partial/ }).check();

    // Selecting the already open Evidence tab before submit must preserve selected file, form, and avoid extra Prowler GETs
    await page.getByRole("tab", { name: "Evidence", exact: true }).click();
    await expect(page.getByRole("region", { name: "Manual evidence", exact: true })).toBeVisible();
    await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
    expect(getCount).toBe(initialGets);

    // Start pending POST while the sibling evidence panels stay mounted beside it
    const postStarted = page.waitForRequest((req) => req.method() === "POST" && prowlerPath.test(req.url()));
    const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });
    await submit.click();
    await postStarted;

    await expect(page.getByRole("region", { name: "Manual evidence", exact: true })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Evidence", exact: true })).toHaveAttribute("aria-selected", "true");
    await expect(form).toBeVisible();
    await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
    expect(abortedPosts).toBe(0);
    expect(getCount).toBe(initialGets);

    // Release first POST with a transient 503 failure, then retry — MUST reuse the exact original idempotency requestId
    releaseHeldPost();
    await expect(form.getByRole("alert")).toContainText(/Could not attach the Prowler report/i);
    await expect(form.getByText(/UTF-8 file ready/i)).toBeVisible();
    expect(abortedPosts).toBe(0);

    await submit.click();
    await expect(section.getByRole("status").filter({ hasText: "Prowler scanner result attached to control revision 2." })).toBeVisible();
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

  await page.goto("/?view=controls");
  const section = await openProwlerPanel(page);
  await section.getByRole("button", { name: "Attach Prowler report", exact: true }).click();
  const form = section.getByRole("region", { name: "Attach Prowler report", exact: true });
  await selectValidFile(form, "escaped-large.ocsf.json", makeSyntheticOcsfReport("payload413"));
  const submit = form.getByRole("button", { name: "Attach Prowler report", exact: true });

  // 413 Payload Too Large shows a non-transient rejection message (does not advise idempotent retry)
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("exceeds the server payload size limit");

  // POST 404 whose confirmation GET reveals controlRevision 3 pins stale revision and prompts reload
  await selectValidFile(form, "stale404.ocsf.json", makeSyntheticOcsfReport("stale404"));
  await submit.click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(section.getByText(/already reference control revision 3/i)).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Reload control revision" })).toBeFocused();
});


