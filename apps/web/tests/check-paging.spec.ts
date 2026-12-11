import { expect, test, type Page } from "@playwright/test";
import { engagementRecord } from "./support/auditTeamMocks";
import { MOCK_PAGE_SIZE, routeChecks } from "./support/checkRoutes";
import {
  checkCandidate, openCheckPicker, operator, routeEvidenceCandidates, showTrayItems,
} from "./support/engagementPicker";

const SEEDED_CHECKS = 1_000;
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

async function openPicker(page: Page) {
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: seeded } }));
  await routeEvidenceCandidates(page, operator, seeded.map(checkCandidate));
  await openCheckPicker(page, seeded.map((check) => check.id));
}

const pickerTable = (page: Page) => page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("table");
const pickerRows = (page: Page) => pickerTable(page).getByRole("checkbox", { name: /^Change approval/ });
const searchBox = (page: Page) => page.getByRole("searchbox", { name: "Search evidence" });
const loadMore = (page: Page) => page.getByRole("button", { name: "Load more evidence records" });

test("finds one of 1,000 checks by search in the engagement picker and pins it", async ({ page }) => {
  const searches: Array<string | null> = [];
  const created: Array<Record<string, unknown>> = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/audit-engagements/evidence-candidates") searches.push(url.searchParams.get("search"));
  });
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
  await openPicker(page);
  const reviewer = page.getByRole("combobox", { name: /Lead reviewer/ });
  await reviewer.click();
  await page.getByRole("option", { name: /Daniel Okafor/ }).click();
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      created.push(body);
      return route.fulfill({
        status: 201,
        json: engagementRecord({
          id: "engagement-1",
          workspaceId: operator.workspaceId,
          title: body.title,
          periodFrom: body.periodFrom,
          periodUntil: body.periodUntil,
          createdByMemberId: operator.memberId,
          accessStartsOn: body.accessStartsOn,
          accessEndsOn: body.accessEndsOn,
        }),
      });
    }
    return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
  });

  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  await loadMore(page).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);

  await searchBox(page).pressSequentially("  0777 ");
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE * 2);
  await searchBox(page).press("Enter");
  await expect(pickerRows(page)).toHaveCount(1);
  expect(searches).toEqual([null, null, "0777"]);

  await page.getByRole("button", { name: "Clear Search evidence" }).click();
  await expect(pickerRows(page)).toHaveCount(MOCK_PAGE_SIZE);
  expect(searches).toEqual([null, null, "0777", null]);

  await searchBox(page).fill("0777");
  await searchBox(page).press("Enter");
  await expect(pickerRows(page)).toHaveCount(1);
  await pickerTable(page).getByRole("checkbox", { name: "Change approval 0777" }).check();
  await showTrayItems(page);
  await expect(page.getByLabel("Selected items").getByText("Change approval 0777", { exact: true })).toBeVisible();

  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("button", { name: "Create engagement" }).click();
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toHaveCount(0);
  expect(created).toHaveLength(1);
  expect(created[0]?.selections).toEqual([{ kind: "check", checkId: "check-0777", evidenceRevisionDigest: digest }]);
});
