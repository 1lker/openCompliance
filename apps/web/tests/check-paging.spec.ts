import { expect, test, type Page } from "@playwright/test";
import { mockPeriodPreview } from "./periodPreviewMock";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";

const SEEDED_CHECKS = 1_000;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" as const };
const digest = `sha256:${"d".repeat(64)}`;
const statuses = ["passed", "failed", "insufficient_evidence", "passed"] as const;

function checkId(number: number) {
  return `check-${String(number).padStart(4, "0")}`;
}

function seedChecks(count: number) {
  return Array.from({ length: count }, (_, index) => {
    const number = index + 1;
    return {
      id: checkId(number),
      title: `Change approval ${String(number).padStart(4, "0")}`,
      description: "Production merges need an independent approval.",
      repository: number % 2 === 0 ? "northwind/payments-api" : "northwind/mobile-app",
      checkedAt: new Date(Date.UTC(2026, 11, 3) - number * 3_600_000).toISOString(),
      status: statuses[index % statuses.length]!,
      rule: "Every production merge has an approval from someone other than its author.",
      observations: [{
        id: `observation-${number}`,
        label: "Independent review",
        detail: `Pull request ${number} was approved before it merged.`,
        recordedAt: new Date(Date.UTC(2026, 11, 3) - number * 3_600_000).toISOString(),
        source: "GitHub review",
      }],
    };
  });
}

const seeded = seedChecks(SEEDED_CHECKS);

async function openWorkspace(page: Page) {
  const requests: URL[] = [];
  page.on("request", (request) => {
    if (request.method() === "GET") requests.push(new URL(request.url()));
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  return requests;
}

const checkRows = (page: Page) => page.getByRole("table", { name: "Checks", exact: true }).getByRole("button");

test("pages Evidence a page at a time and keeps the page and the open check in the URL", async ({ page }) => {
  const requests = await openWorkspace(page);
  await page.goto("/?view=evidence");

  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(page.getByText(`${MOCK_PAGE_SIZE} checks, newest first`)).toBeVisible();
  await expect(checkRows(page).first()).toContainText("Change approval 0001");
  await expect(page.getByRole("heading", { name: "Change approval 0001", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Newest checks", exact: true })).toHaveCount(0);

  await page.getByRole("link", { name: "Older checks", exact: true }).click();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE + 1).padStart(4, "0")}`);
  await page.getByRole("link", { name: "Older checks", exact: true }).click();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE * 2 + 1).padStart(4, "0")}`);
  await expect(page).toHaveURL((url) => url.searchParams.get("view") === "evidence"
    && url.searchParams.get("afterId") === checkId(MOCK_PAGE_SIZE * 2)
    && url.searchParams.has("afterCheckedAt"));

  const third = checkId(MOCK_PAGE_SIZE * 2 + 3);
  await checkRows(page).nth(2).click();
  await expect(page).toHaveURL((url) => url.searchParams.get("check") === third && url.searchParams.has("afterId"));
  await expect(page.getByRole("heading", { name: `Change approval ${third.slice(-4)}`, exact: true })).toBeVisible();

  await page.reload();
  await expect(checkRows(page).first()).toContainText(`Change approval ${String(MOCK_PAGE_SIZE * 2 + 1).padStart(4, "0")}`);
  await expect(page.getByRole("heading", { name: `Change approval ${third.slice(-4)}`, exact: true })).toBeVisible();
  await expect(checkRows(page).nth(2)).toHaveAttribute("aria-current", "true");

  await page.getByRole("link", { name: "Newest checks", exact: true }).click();
  await expect(page).toHaveURL(/\?view=evidence$/);
  await expect(checkRows(page).first()).toContainText("Change approval 0001");

  const summaryReads = requests.filter((url) => url.pathname === "/api/check-summaries");
  expect(summaryReads.length).toBeGreaterThan(0);
  expect(summaryReads.every((url) => !url.searchParams.has("limit"))).toBe(true);
  expect(requests.some((url) => url.pathname === "/api/checks")).toBe(false);
});

test("opens a check by URL when it is not on the first page", async ({ page }) => {
  const requests = await openWorkspace(page);
  const farId = checkId(900);
  await page.goto(`/?view=evidence&check=${farId}`);

  await expect(page.getByRole("heading", { name: "Change approval 0900", exact: true })).toBeVisible();
  await expect(page.getByText("Pull request 900 was approved before it merged.")).toBeVisible();
  await expect(checkRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await expect(checkRows(page).first()).toContainText("Change approval 0001");
  await expect(page.getByRole("table", { name: "Checks", exact: true }).locator('[aria-current="true"]')).toHaveCount(0);
  expect(requests.some((url) => url.pathname === `/api/checks/${farId}`)).toBe(true);
  expect(requests.some((url) => url.pathname === "/api/checks")).toBe(false);

  await page.goto("/?view=evidence&check=check-9999");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
});

test("shows a malformed page cursor as the newest page", async ({ page }) => {
  await openWorkspace(page);
  await page.goto("/?view=evidence&afterId=check-0010&afterCheckedAt=not-a-date");

  await expect(checkRows(page).first()).toContainText("Change approval 0001");
});

test("finds one of 1,000 checks by search in the engagement picker and pins it", async ({ page }) => {
  const searches: Array<string | null> = [];
  const created: Array<Record<string, unknown>> = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  await page.route("**/api/check-summaries*", (route) => {
    searches.push(new URL(route.request().url()).searchParams.get("search"));
    return route.fallback();
  });
  await mockPeriodPreview(page, Object.fromEntries(
    seeded.map((check) => [check.id, { date: "2026-12-01", kind: "checked" }]),
  ));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operator, memberIds: ["daniel-okafor"], nextAfter: null },
  }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/checks/check-0777/review", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      role: operator.role,
      checkId: "check-0777",
      evidenceRevisionDigest: digest,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
      evidence: seeded[776],
    },
  }));
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      created.push(body);
      return route.fulfill({
        status: 201,
        json: {
          id: "engagement-1",
          workspaceId: operator.workspaceId,
          title: body.title,
          reviewerMemberId: body.reviewerMemberId,
          periodFrom: body.periodFrom,
          periodUntil: body.periodUntil,
          createdByMemberId: operator.memberId,
          createdAt: "2026-12-03T09:00:00Z",
          periodState: "in_progress",
          revokedAt: null,
          revokedByMemberId: null,
        },
      });
    }
    return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
  });

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).first().click();
  await expect(page.getByRole("heading", { name: "Create audit engagement" })).toBeFocused();
  await page.getByLabel("Engagement title").fill("Northwind December sample");
  const reviewer = page.getByRole("combobox", { name: /Reviewer member ID/ });
  await reviewer.click();
  await page.getByRole("option", { name: "daniel-okafor", exact: true }).click();
  await page.getByLabel("Period start (UTC, inclusive)").fill("2026-11-01");
  await page.getByLabel("Period end (UTC, exclusive)").fill("2026-12-31");

  const picker = page.getByRole("heading", { name: /Pin evidence selections/ });
  await expect(picker).toBeVisible();
  await expect(page.getByRole("button", { name: /^Select Change approval/ })).toHaveCount(MOCK_PAGE_SIZE);
  await page.getByRole("button", { name: "Load more checks" }).click();
  await expect(page.getByRole("button", { name: /^Select Change approval/ })).toHaveCount(MOCK_PAGE_SIZE * 2);

  await page.getByRole("searchbox", { name: "Search checks" }).fill("0777");
  await expect(page.getByRole("button", { name: /^Select Change approval/ })).toHaveCount(1);
  expect(searches).toContain("0777");
  await page.getByRole("button", { name: "Select Change approval 0777" }).click();
  await expect(page.getByLabel("Selected evidence items").getByText(digest)).toBeVisible();

  await page.getByRole("button", { name: "Create engagement" }).click();
  await expect(page.getByRole("heading", { name: "Create audit engagement" })).toHaveCount(0);
  expect(created).toHaveLength(1);
  expect(created[0]?.selections).toEqual([{ kind: "check", checkId: "check-0777", evidenceRevisionDigest: digest }]);
});
