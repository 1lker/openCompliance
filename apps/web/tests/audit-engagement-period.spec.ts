import { expect, test, type Page } from "@playwright/test";
import { mockPeriodPreview } from "./periodPreviewMock";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType } from "./support/engagementAssurance";
import { checkCandidate, routeEvidenceCandidates, showTrayItems } from "./support/engagementPicker";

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

const digestB = `sha256:${"b".repeat(64)}`;

/** The mocked preview answers 500 while `fail` is set. */
type PreviewSwitch = { fail: boolean };

/** The server names every selected record it refuses: the GitHub check by its merge date, the withdrawn one as unavailable. */
function refusedRecords(body: { selections: Array<{ checkId: string }> }) {
  const chosen = new Set(body.selections.map((selection) => selection.checkId));
  return [
    ...(chosen.has("check-github") ? [{
      record: { kind: "check", checkId: "check-github", evidenceRevisionDigest: digestA },
      status: "outside_period", governingDate: "2025-11-02", governingDateKind: "pull_request_merged",
    }] : []),
    ...(chosen.has("check-withdrawn") ? [{
      record: { kind: "check", checkId: "check-withdrawn", evidenceRevisionDigest: digestB },
      status: "unavailable",
    }] : []),
  ];
}

async function setUp(page: Page, requests: Array<Record<string, unknown>> = [], previewSwitch: PreviewSwitch = { fail: false }) {
  await mockPeriodPreview(page, {
    "check-github": { date: "2025-11-02", kind: "pull_request_merged" },
    "check-withdrawn": "unavailable",
  }, requests);
  await page.route("**/api/audit-engagements/period-preview", (route) => previewSwitch.fail
    ? route.fulfill({ status: 500, json: { error: "evidence_unavailable" } })
    : route.fallback());
  await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operatorAccess, memberIds: ["auditor"], nextAfter: null },
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [githubCheck, withdrawnCheck], access: operatorAccess },
  }));
  await routeEvidenceCandidates(page, operatorAccess, [checkCandidate(githubCheck), checkCandidate(withdrawnCheck)]);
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
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access: operatorAccess, engagements: [], nextAfter: null } })
    : route.fulfill({
      status: 409,
      json: {
        error: "selection_unavailable",
        refused: refusedRecords(route.request().postDataJSON() as { selections: Array<{ checkId: string }> }),
      },
    }));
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

test("a Create engagement press before the engagements screen has loaded opens the drawer, and only once", { tag: "@matrix" }, async ({ page }) => {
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

test("the list shows the server's governing date and names every record by its title", { tag: "@matrix" }, async ({ page }) => {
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

test("a refused submit marks the row, summarises once and keeps the operator's input", { tag: "@matrix" }, async ({ page }) => {
  await setUp(page);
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
});

test("removing a refused record updates the refusal instead of leaving a dead action", { tag: "@matrix" }, async ({ page }) => {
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

test("a failed period check shows the failure with retry, keeps earlier answers and recovers", { tag: "@matrix" }, async ({ page }) => {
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
