import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type Risk = components["schemas"]["ProgramRisk"];
type Policy = components["schemas"]["PolicySummary"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const priya = person("priya-shah", "Priya Shah");

const initialRisk: Risk = {
  id: "29",
  title: "Restore job can miss its window",
  riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  scopeEntries: [],
  likelihood: "medium",
  impact: "high",
  treatment: null,
  exceptions: [],
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  acceptance: null,
  ownerAcceptance: null,
};

const refreshedRisk: Risk = {
  ...initialRisk,
  title: "Restore job misses recovery window",
  revision: 2,
  revisedAt: "2026-12-02T10:11:12Z",
};

const samplePolicy: Policy = {
  id: "49",
  title: "Backup and recovery policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-12-01T09:00:00Z",
  createdAt: "2026-12-01T08:00:00Z",
  createdByMemberId: "priya-shah",
  createdBy: priya,
  ownerMemberId: "priya-shah",
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-12-01",
  nextReviewOn: "2027-12-01",
  reviewDue: false,
  retiredAt: null,
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test(
  "returning to a loaded register keeps its rows visible with no skeleton while its refresh is held back",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    let riskReads = 0;
    let holdRiskRefresh = false;
    const refreshRequested = deferred();
    const releaseRefresh = deferred();

    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route(/\/api\/program\/risks(?:\?|$)/, async (route) => {
      riskReads += 1;
      if (holdRiskRefresh) {
        refreshRequested.resolve();
        await releaseRefresh.promise;
        return route.fulfill({ json: { access: operator, risks: [refreshedRisk], nextBefore: null } });
      }
      return route.fulfill({ json: { access: operator, risks: [initialRisk], nextBefore: null } });
    });
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], notAdopted: [], nextAfter: null } }),
    );
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, policies: [samplePolicy], nextBefore: null } }),
    );

    // 1. Visit Risk register and wait for its rows to load.
    await page.goto("/risk-register");
    const riskTable = page.getByRole("table", { name: "Recorded risks" });
    await expect(riskTable).toContainText(initialRisk.title);
    expect(riskReads).toBe(1);

    // 2. Navigate away to Policies so Risk register unmounts while its data remains in the query cache.
    await (await openNavigation(page)).getByRole("link", { name: "Policies", exact: true }).click();
    await expect(page).toHaveURL("/policies");
    await expect(page.getByRole("table", { name: "Policies" })).toContainText(samplePolicy.title);

    // 3. Hold the background refresh for Risk register, watch the main landmark for any skeleton, and return.
    holdRiskRefresh = true;
    await page.evaluate(() => {
      const globalState = window as unknown as { __ocSkeletonFlashes?: number; __stopWatch?: () => void };
      globalState.__stopWatch?.();
      globalState.__ocSkeletonFlashes = 0;
      const check = () => {
        const main = document.querySelector('[role="main"], main');
        if (!main) return;
        const hasSkeleton = main.querySelector('[class*="skeleton"], [class*="Skeleton"], .oc-skeleton-row') !== null;
        const hasBusyPending = Array.from(main.querySelectorAll('[aria-busy="true"]'))
          .some((el) => el.tagName !== "TABLE");
        if (hasSkeleton || hasBusyPending) {
          globalState.__ocSkeletonFlashes = (globalState.__ocSkeletonFlashes ?? 0) + 1;
        }
      };
      const observer = new MutationObserver(check);
      observer.observe(document.body, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ["aria-busy", "class"],
      });
      globalState.__stopWatch = () => observer.disconnect();
    });

    try {
      await (await openNavigation(page)).getByRole("link", { name: "Risks", exact: true }).click();
      await expect(page).toHaveURL("/risk-register");
      await refreshRequested.promise;

      // Cached rows stay on screen immediately while the refresh is still held back, with zero skeleton in between.
      await expect(riskTable).toContainText(initialRisk.title);
      const flashesWhileHeld = await page.evaluate(() => {
        const globalState = window as unknown as { __ocSkeletonFlashes?: number };
        return globalState.__ocSkeletonFlashes ?? 0;
      });
      expect(flashesWhileHeld).toBe(0);
    } finally {
      releaseRefresh.resolve();
    }

    // 4. Once the refresh settles, updated rows appear in place with still zero skeleton flashes.
    await expect(riskTable).toContainText(refreshedRisk.title);
    const totalFlashes = await page.evaluate(() => {
      const globalState = window as unknown as { __ocSkeletonFlashes?: number; __stopWatch?: () => void };
      globalState.__stopWatch?.();
      return globalState.__ocSkeletonFlashes ?? 0;
    });
    expect(totalFlashes).toBe(0);
    expect(riskReads).toBeGreaterThanOrEqual(2);
  },
);
