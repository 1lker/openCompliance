import { expect, test, type Page } from "@playwright/test";
import { mockPeriodPreview } from "./periodPreviewMock";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType } from "./support/engagementAssurance";
import { checkCandidate, routeEvidenceCandidates, showTrayItems, trayCount } from "./support/engagementPicker";

const operatorAccess = { workspaceId: "alpha", memberId: "operator", role: "operator" } as const;
const digestA = `sha256:${"a".repeat(64)}`;

const githubCheck = {
  id: "check-github",
  title: "Production change approval",
  description: "Independent approval before merge.",
  repository: "alpha/service",
  checkedAt: "2026-01-15T10:00:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  bundleAvailable: true,
  observations: [],
} as const;
const withdrawnCheck = { ...githubCheck, id: "check-withdrawn", title: "Withdrawn check" } as const;
const inPeriodCheck = { ...githubCheck, id: "check-in-period", title: "Access review check" } as const;
const movingCheck = { ...githubCheck, id: "check-moving", title: "Key rotation check" } as const;
const recoveredCheck = { ...githubCheck, id: "check-recovered", title: "Backup recovery check" } as const;

const digestB = `sha256:${"b".repeat(64)}`;
const digestC = `sha256:${"c".repeat(64)}`;
const digestD1 = `sha256:${"d".repeat(64)}`;
const digestD2 = `sha256:${"e".repeat(64)}`;
const digestD3 = `sha256:${"f".repeat(64)}`;
const digestOldOutside = `sha256:${"1".repeat(64)}`;
const digestNewInPeriod = `sha256:${"2".repeat(64)}`;
// Sorts lexicographically before digestA and digestC in canonicalSelections.
const digestForged = `sha256:${"0".repeat(64)}`;

/** The mocked preview answers 500 while `fail` is set. */
type PreviewSwitch = { fail: boolean };

/** The server names every selected record it refuses by exact revision digest: GitHub by merge date, withdrawn or forged as unavailable. */
function refusedRecords(body: { selections: Array<{ checkId: string; evidenceRevisionDigest: string }> }) {
  const refused: Array<Record<string, unknown>> = [];
  for (const selection of body.selections) {
    if (selection.evidenceRevisionDigest === digestForged) {
      refused.push({
        record: { kind: "check", checkId: selection.checkId, evidenceRevisionDigest: selection.evidenceRevisionDigest },
        status: "unavailable",
      });
    } else if (selection.checkId === "check-github" && selection.evidenceRevisionDigest === digestA) {
      refused.push({
        record: { kind: "check", checkId: "check-github", evidenceRevisionDigest: digestA },
        status: "outside_period", governingDate: "2025-11-02", governingDateKind: "pull_request_merged",
      });
    } else if (selection.checkId === "check-withdrawn" && selection.evidenceRevisionDigest === digestB) {
      refused.push({
        record: { kind: "check", checkId: "check-withdrawn", evidenceRevisionDigest: digestB },
        status: "unavailable",
      });
    } else if (selection.checkId === "check-moving" && selection.evidenceRevisionDigest === digestD2) {
      refused.push({
        record: { kind: "check", checkId: "check-moving", evidenceRevisionDigest: digestD2 },
        status: "outside_period", governingDate: "2026-02-05", governingDateKind: "checked",
      });
    } else if (selection.checkId === "check-recovered" && selection.evidenceRevisionDigest === digestOldOutside) {
      refused.push({
        record: { kind: "check", checkId: "check-recovered", evidenceRevisionDigest: digestOldOutside },
        status: "outside_period", governingDate: "2025-10-10", governingDateKind: "checked",
      });
    }
  }
  return refused;
}

async function setUp(
  page: Page,
  requests: Array<Record<string, unknown>> = [],
  previewSwitch: PreviewSwitch = { fail: false },
) {
  const governing: Record<string, { date: string; kind: string; digest?: string } | "unavailable"> = {
    "check-github": { date: "2025-11-02", kind: "pull_request_merged", digest: digestA },
    "check-withdrawn": "unavailable",
    "check-in-period": { date: "2026-01-15", kind: "checked", digest: digestC },
    "check-moving": { date: "2026-01-15", kind: "checked", digest: digestD1 },
    [`check-moving:${digestD2}`]: { date: "2026-02-05", kind: "checked", digest: digestD2 },
    [`check-moving:${digestD3}`]: { date: "2026-01-18", kind: "checked", digest: digestD3 },
    "check-recovered": { date: "2025-10-10", kind: "checked", digest: digestOldOutside },
    [`check-recovered:${digestNewInPeriod}`]: { date: "2026-01-16", kind: "checked", digest: digestNewInPeriod },
  };
  await mockPeriodPreview(page, governing, requests);
  await page.route("**/api/audit-engagements/period-preview", (route) => previewSwitch.fail
    ? route.fulfill({ status: 500, json: { error: "evidence_unavailable" } })
    : route.fallback());
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operatorAccess, memberIds: ["auditor"], nextAfter: null },
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [githubCheck, withdrawnCheck, inPeriodCheck, movingCheck, recoveredCheck], access: operatorAccess },
  }));
  await routeEvidenceCandidates(page, operatorAccess, [
    checkCandidate(githubCheck),
    checkCandidate(withdrawnCheck),
    checkCandidate(inPeriodCheck),
    checkCandidate(movingCheck),
    checkCandidate(recoveredCheck),
  ]);
  await page.route("**/api/checks/check-github/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-github", evidenceRevisionDigest: digestA, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: githubCheck,
    },
  }));
  await page.route("**/api/checks/check-withdrawn/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-withdrawn", evidenceRevisionDigest: digestB, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: withdrawnCheck,
    },
  }));
  await page.route("**/api/checks/check-in-period/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-in-period", evidenceRevisionDigest: digestC, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: inPeriodCheck,
    },
  }));
  await page.route("**/api/checks/check-moving/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-moving", evidenceRevisionDigest: digestD2, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: movingCheck,
    },
  }));
  await page.route("**/api/checks/check-recovered/review", (route) => route.fulfill({
    json: {
      ...operatorAccess, checkId: "check-recovered", evidenceRevisionDigest: digestNewInPeriod, disposition: "pending_review",
      currentDisposition: null, dispositionHistory: [], followUps: [], evidence: recoveredCheck,
    },
  }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operatorAccess, engagements: [], nextAfter: null } })
    : route.fulfill({
      status: 409,
      json: {
        error: "selection_unavailable",
        refused: refusedRecords(
          route.request().postDataJSON() as { selections: Array<{ checkId: string; evidenceRevisionDigest: string }> },
        ),
      },
    }));
  return { governing };
}

async function openForm(page: Page) {
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  await page.getByLabel("Engagement title").fill("January sample");
  await chooseAuditType(page);
  await page.getByLabel("Audit period start").fill("2026-01-10");
  await page.getByLabel("Audit period end").fill("2026-01-20");
  await page.getByLabel("Access starts").fill("2026-12-01");
  await page.getByLabel("Access ends").fill("2027-12-31");
}

test("a Create engagement press before the engagements screen has loaded opens the drawer, and only once", { tag: "@narrow" }, async ({ page }) => {
  await setUp(page);
  // Hold the engagements screen's code until the press has landed.
  let releaseScreen = () => {};
  const screenHeld = new Promise<void>((resolve) => { releaseScreen = resolve; });
  await page.route(/\/assets\/EngagementsScreen-[^/]+\.js$/, async (route) => {
    await screenHeld;
    await route.continue();
  });
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer).toHaveCount(0);
  releaseScreen();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toHaveCount(0);

  // Leaving the screen and coming back does not open it again.
  const compact = page.viewportSize()!.width < 1024;
  const navigate = async (name: string) => {
    if (compact) await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await page.getByRole("link", { name, exact: true }).click();
  };
  await navigate("Evidence");
  await navigate("Audit engagements");
  await expect(page.getByRole("heading", { name: "No audit engagements yet" })).toBeVisible();
  await expect(drawer).toHaveCount(0);
});

test("the list shows the server's governing date and names every record by its title", { tag: "@narrow" }, async ({ page }) => {
  const requests: Array<Record<string, unknown>> = [];
  await setUp(page, requests);
  await openForm(page);
  await expect(page.getByText("Merged 2 Nov 2025 · outside period")).toBeVisible();
  await expect(page.locator('time[datetime="2025-11-02"]').first()).toHaveText("2 Nov 2025");
  await expect(page.getByText("2025-11-02")).toHaveCount(0);
  await expect(page.getByText("Not available", { exact: true })).toBeVisible();
  expect(requests.length).toBeGreaterThan(0);

  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  const selected = page.getByLabel("Selected items");
  await showTrayItems(page);
  await expect(selected.getByText("Production change approval", { exact: true })).toBeVisible();
  // The check is named by its title: no digest or check id is printed in the list, the picker or the selection.
  await expect(page.getByText(digestA)).toHaveCount(0);
  await expect(page.getByText(/sha256:/)).toHaveCount(0);
  await expect(selected.getByText("check-github")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Copy/ })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth))
    .toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a refused submit marks the row, summarises once and keeps the operator's input", { tag: "@webkit" }, async ({ page }) => {
  const { governing } = await setUp(page);
  await openForm(page);
  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();

  const banner = page.getByRole("alert").filter({ hasText: "1 selected record cannot be included." });
  await expect(banner).toBeVisible();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  const checkTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: "Production change approval", exact: true }),
  });
  await expect(checkTableRow).toContainText("Merged 2 Nov 2025 · outside period");
  await expect(checkTableRow).toContainText("Refused on submit");
  const row = page.locator("[data-refused-row]");
  await expect(row).toHaveCount(1);
  await expect(row.getByText("Merged 2 Nov 2025 · outside period")).toBeVisible();
  await expect(row.getByText("Refused on submit")).toBeVisible();
  await expect(page.getByLabel("Engagement title")).toHaveValue("January sample");

  await page.getByRole("button", { name: "Go to first refused row" }).click();
  await expect(row).toBeFocused();

  // Exact-ID forged check digests match only their own digest, and ticked check rows match the
  // revision digest ticking them resolved and submitted even when a check's revision moved after
  // the initial period preview.
  const inPeriodTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: inPeriodCheck.title, exact: true }),
  });
  const movingTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: movingCheck.title, exact: true }),
  });
  const recoveredTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: recoveredCheck.title, exact: true }),
  });
  await expect(inPeriodTableRow).toContainText("Checked 15 Jan 2026 · in period");
  await expect(inPeriodTableRow).not.toContainText("Refused on submit");
  await expect(movingTableRow).toContainText("Checked 15 Jan 2026 · in period");
  await expect(recoveredTableRow).toContainText("Checked 10 Oct 2025 · outside period");

  await inPeriodTableRow.getByRole("checkbox", { name: inPeriodCheck.title, exact: true }).click();
  await movingTableRow.getByRole("checkbox", { name: movingCheck.title, exact: true }).click();
  await recoveredTableRow.getByRole("checkbox", { name: recoveredCheck.title, exact: true }).click();
  await expect(trayCount(drawer)).toHaveText("4 of 50 selected");
  // Ticking resolves the moved digests (digestD2 outside period, digestNewInPeriod in period) and
  // updates the table rows' previews rather than keeping the earlier un-digested preview answers.
  await expect(movingTableRow).toContainText("Checked 5 Feb 2026 · outside period");
  await expect(recoveredTableRow).toContainText("Checked 16 Jan 2026 · in period");

  await drawer.getByRole("button", { name: "Add by exact ID", exact: true }).click();
  const exactEntry = drawer.locator("#engagement-exact-id-entry");
  const checkInput = exactEntry.getByLabel("Check", { exact: true });
  const fingerprintInput = exactEntry.getByLabel("Evidence revision fingerprint", { exact: true });
  const addExact = exactEntry.getByRole("button", { name: "Add exact selection", exact: true });

  await checkInput.fill(inPeriodCheck.id);
  await fingerprintInput.fill(digestForged);
  await addExact.click();
  await checkInput.fill(githubCheck.id);
  await fingerprintInput.fill(digestForged);
  await addExact.click();
  await checkInput.fill(recoveredCheck.id);
  await fingerprintInput.fill(digestOldOutside);
  await addExact.click();
  await expect(trayCount(drawer)).toHaveText("7 of 50 selected");

  // Unknown exact-ID digests whose base governing entry declares another digest preview as
  // unavailable (not the current revision's date).
  await showTrayItems(drawer);
  const selectedItems = drawer.getByLabel("Selected items", { exact: true });
  await expect(selectedItems.getByText("Not available", { exact: true })).toHaveCount(2);

  const submitButton = drawer.getByRole("button", { name: "Create engagement" });
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(page.getByRole("alert").filter({ hasText: "5 selected records cannot be included." })).toBeVisible();
  await expect(inPeriodTableRow).toContainText("Checked 15 Jan 2026 · in period");
  await expect(inPeriodTableRow).not.toContainText("Refused on submit");
  await expect(inPeriodTableRow).not.toContainText("Not available");
  await expect(checkTableRow).toContainText("Merged 2 Nov 2025 · outside period");
  await expect(checkTableRow).toContainText("Refused on submit");
  await expect(checkTableRow).not.toContainText("Not available");
  await expect(movingTableRow).toContainText("Checked 5 Feb 2026 · outside period");
  await expect(movingTableRow).toContainText("Refused on submit");
  await expect(movingTableRow).not.toContainText("Checked 15 Jan 2026 · in period");
  await expect(recoveredTableRow).toContainText("Checked 16 Jan 2026 · in period");
  await expect(recoveredTableRow).not.toContainText("Refused on submit");
  await expect(recoveredTableRow).not.toContainText("Checked 10 Oct 2025 · outside period");
  await expect(page.locator("[data-refused-row]")).toHaveCount(5);

  // If the check advances again before a period change, the still-ticked row stays matched to its
  // pinned digest (digestD2) instead of adopting the newer preview's revision (digestD3).
  governing["check-moving"] = { date: "2026-01-18", kind: "checked", digest: digestD3 };
  await drawer.getByLabel("Audit period start").fill("2026-01-11");
  await expect(movingTableRow).toContainText("Checked 5 Feb 2026 · outside period");
  await submitButton.click();
  await expect(page.getByRole("alert").filter({ hasText: "5 selected records cannot be included." })).toBeVisible();
  await expect(movingTableRow).toContainText("Checked 5 Feb 2026 · outside period");
  await expect(movingTableRow).toContainText("Refused on submit");

  // Unticking clears the row's pinned digest so it immediately reflects the newer preview (digestD3)
  // and never picks up the stale previously-resolved digest (digestD2) if that digest is later refused.
  await movingTableRow.getByRole("checkbox", { name: movingCheck.title, exact: true }).uncheck();
  await expect(trayCount(drawer)).toHaveText("6 of 50 selected");
  await expect(movingTableRow).toContainText("Checked 18 Jan 2026 · in period");
  await expect(movingTableRow).not.toContainText("Refused on submit");

  await checkInput.fill(movingCheck.id);
  await fingerprintInput.fill(digestD2);
  await addExact.click();
  await expect(trayCount(drawer)).toHaveText("7 of 50 selected");
  const finalSubmit = page.waitForResponse(
    (response) => response.request().method() === "POST" && new URL(response.url()).pathname === "/api/audit-engagements",
  );
  await submitButton.click();
  await finalSubmit;
  await expect(page.getByRole("alert").filter({ hasText: "5 selected records cannot be included." })).toBeVisible();
  await expect(movingTableRow).toContainText("Checked 18 Jan 2026 · in period");
  await expect(movingTableRow).not.toContainText("Refused on submit");
  await expect(movingTableRow).not.toContainText("Checked 5 Feb 2026 · outside period");
});

test("removing a refused record updates the refusal instead of leaving a dead action", async ({ page }) => {
  await setUp(page);
  await openForm(page);
  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  await page.getByRole("checkbox", { name: "Withdrawn check", exact: true }).click();
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();

  const banner = page.getByRole("alert").filter({ hasText: "2 selected records cannot be included." });
  await expect(banner).toBeVisible();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  const pickerTable = drawer.getByRole("table", { name: "Evidence records", exact: true });
  const githubTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: "Production change approval", exact: true }),
  });
  const withdrawnTableRow = pickerTable.getByRole("row").filter({
    has: page.getByRole("checkbox", { name: "Withdrawn check", exact: true }),
  });
  await expect(githubTableRow).toContainText("Merged 2 Nov 2025 · outside period");
  await expect(githubTableRow).toContainText("Refused on submit");
  await expect(withdrawnTableRow).toContainText("Not available");
  await expect(withdrawnTableRow).toContainText("Refused on submit");
  await expect(page.locator("[data-refused-row]")).toHaveCount(2);

  const selected = page.getByLabel("Selected items");
  await selected.getByRole("button", { name: "Remove Production change approval" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "1 selected record cannot be included." })).toBeVisible();
  await expect(githubTableRow).not.toContainText("Refused on submit");
  await expect(withdrawnTableRow).toContainText("Not available");
  await expect(withdrawnTableRow).toContainText("Refused on submit");
  await expect(page.locator("[data-refused-row]")).toHaveCount(1);
  await page.getByRole("button", { name: "Go to first refused row" }).click();
  await expect(page.locator("[data-refused-row]")).toBeFocused();

  await selected.getByRole("button", { name: "Remove Withdrawn check" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "cannot be included." })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Go to first refused row" })).toHaveCount(0);
  await expect(page.locator("[data-refused-row]")).toHaveCount(0);
  await expect(page.getByLabel("Engagement title")).toHaveValue("January sample");
});

test("a failed period check shows the failure with retry, keeps earlier answers and recovers", { tag: "@narrow" }, async ({ page }) => {
  const previewSwitch: PreviewSwitch = { fail: false };
  await setUp(page, [], previewSwitch);
  await openForm(page);
  const candidate = page.getByText("Merged 2 Nov 2025 · outside period");
  await expect(candidate).toBeVisible();

  previewSwitch.fail = true;
  await page.getByRole("checkbox", { name: "Production change approval", exact: true }).click();
  const failure = page.getByRole("alert").filter({ hasText: "The period check could not be completed" });
  await expect(failure).toBeVisible();
  const selected = page.getByLabel("Selected items");
  await showTrayItems(page);
  await expect(selected.getByText("Period check failed")).toBeVisible();
  await expect(selected.getByText("Checking period")).toHaveCount(0);
  await expect(candidate).toBeVisible();

  previewSwitch.fail = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(failure).toHaveCount(0);
  await expect(selected.getByText("Merged 2 Nov 2025 · outside period")).toBeVisible();
  await expect(selected.getByText("Period check failed")).toHaveCount(0);
});

test("an engagement shows the server's period state next to its audit team state", async ({ page }) => {
  // By the browser's clock all three periods are running; only the server's answer can say otherwise.
  await page.clock.setFixedTime(new Date("2026-02-15T10:00:00Z"));
  const engagement = {
    id: "eng-ended", workspaceId: "alpha", title: "Quarterly review", ...releasedTeam,
    periodFrom: "2026-01-01", periodUntil: "2026-04-01", periodState: "ended",
    createdByMemberId: "operator", createdAt: "2026-01-02T09:00:00Z", revokedAt: null, revokedByMemberId: null,
  };
  const upcoming = { ...engagement, id: "eng-upcoming", title: "Planned review", periodState: "not_started" };
  const revoked = { ...engagement, id: "eng-revoked", title: "Withdrawn review", periodState: "in_progress",
    revokedAt: "2026-01-05T09:00:00Z", revokedByMemberId: "operator", state: "access_ended" };
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: operatorAccess, engagements: [engagement, upcoming, revoked], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-ended", (route) => route.fulfill({
    json: { access: operatorAccess, engagement, selections: [] },
  }));
  await page.route("**/api/audit-engagements/eng-ended/feedback", (route) => route.fulfill({
    json: { access: operatorAccess, entries: [], nextBefore: null },
  }));
  await page.goto("/?view=engagements");

  const list = page.getByRole("region", { name: /engagements/i }).or(page.locator("body"));
  const row = (title: string) => list.getByRole("row").filter({ hasText: title });
  await expect(row("Quarterly review").getByText("Released", { exact: true })).toBeVisible();
  await expect(row("Withdrawn review").getByText("Access ended", { exact: true })).toBeVisible();
  await expect(row("Withdrawn review").locator("[data-status-form]")).toHaveCount(1);

  // In the header an ended period is a governing date that carries the period's end; a running one adds no mark.
  await page.getByRole("link", { name: "Quarterly review", exact: true }).click();
  await page.getByRole("dialog", { name: "Quarterly review" }).getByRole("link", { name: "Open full record" }).click();
  const detail = page.getByLabel("Quarterly review", { exact: true });
  await expect(detail.getByText("Released", { exact: true }).first()).toBeVisible();
  await expect(detail.locator('[data-status-form="plain"] time[datetime="2026-04-01"]')).toBeVisible();
  await expect(detail.getByText("Period in progress")).toHaveCount(0);
});
