import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "mara-lindqvist", role: "tester" } satisfies WorkspaceAccess;

const changeApproval = {
  version: "github.change-approval@1",
  checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
  passesWhen: "The latest decision of an independent reviewer approves the final pull request head before the merge.",
  failsWhen: "The pull request was merged without an independent approval of its final head, or the reviewer later requested changes.",
  insufficientWhen: "Reviews or dismissals could not be read in full.",
};

const github: Entry = {
  ruleId: "github.change-approval", title: "Change approval", provider: "github", version: changeApproval.version,
  permissions: ["pull_requests:read", "metadata:read"],
  resourceScope: "Merged pull requests in the repository the GitHub connection is set up for.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [
    { framework: "aicpa-soc2-security", edition: "2017", identifier: "CC8.1", title: "Authorising and testing changes" },
    { framework: "iso-iec-27001", edition: "2022", identifier: "A.8.32", title: "Change management" },
  ],
  howToFix: "Require an approving review from someone other than the author before merging.",
  versions: [changeApproval],
  state: "run",
  scopes: [{
    targetId: "77", targetName: "northwind/payments-api", result: "failed", ruleVersion: changeApproval.version,
    versionKnown: true, checkId: "github-approval-6a1f", checkedAt: "2026-12-02T09:00:00Z", coverage: "complete",
    coverageReasons: [], lastCompleteRunAt: "2026-12-02T09:00:00Z",
  }],
};

const google: Entry = {
  ruleId: "google-workspace.selected-super-admin-2sv", title: "Super admin 2-Step Verification", provider: "google_workspace",
  version: "google-workspace.selected-super-admin-2sv@1",
  permissions: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
  resourceScope: "The super admin accounts selected in the connected Google Workspace tenant.",
  cadence: { kind: "on_request" },
  requirements: [{ framework: "aicpa-soc2-security", edition: "2017", identifier: "CC6.1", title: "Logical access protection" }],
  howToFix: "Turn on 2-Step Verification for each listed account.",
  versions: [{
    version: "google-workspace.selected-super-admin-2sv@1",
    checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
    passesWhen: "Every selected account is enrolled and enforced.", failsWhen: "A selected account is not enforced.",
    insufficientWhen: "One or more selected accounts could not be read.",
  }],
  state: "disabled",
  scopes: [],
};

function catalog(access: WorkspaceAccess, entries: Entry[] = [github, google]): Catalog {
  return {
    access,
    entries,
    unknown: access.role === "operator" ? [{
      ruleId: "github.retired-branch-protection", provider: "github",
      scopes: [{
        targetId: "77", targetName: "northwind/payments-api", result: "insufficient_evidence",
        ruleVersion: "github.retired-branch-protection@3", versionKnown: false, checkId: "github-retired-2c9d",
        checkedAt: "2026-11-12T08:30:00Z", coverage: "unknown", coverageReasons: ["source_unavailable"], lastCompleteRunAt: null,
      }],
    }] : [],
  };
}

function detail(access: WorkspaceAccess): Detail {
  return {
    access,
    entry: github,
    runs: [
      { checkId: "github-approval-6a1f", ruleVersion: changeApproval.version, versionKnown: true, targetName: "northwind/payments-api",
        result: "failed", checkedAt: "2026-12-02T09:00:00Z", coverage: "complete", coverageReasons: [] },
      { checkId: "github-approval-31c0", ruleVersion: changeApproval.version, versionKnown: true, targetName: "northwind/payments-api",
        result: "insufficient_evidence", checkedAt: "2026-12-01T09:00:00Z", coverage: "partial", coverageReasons: ["missing_permission"] },
    ],
    controls: access.role === "operator"
      ? [{ controlId: "12", title: "Independent change approval", controlRevision: 2, checkId: "github-approval-31c0" }]
      : [],
  };
}

async function mockCatalog(page: Page, access: WorkspaceAccess, entries?: Entry[]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(access, entries) }));
  await page.route("**/api/test-catalog/github.change-approval*", (route) => route.fulfill({ json: detail(access) }));
}

test("operator reads both tests, opens a run's receipt and follows the link to the pinning control", async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests");
  await expect(page.getByRole("heading", { name: "Tests", level: 1 })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "2 of 2 tests" })).toBeVisible();
  const githubRow = page.getByRole("row").filter({ has: page.getByRole("link", { name: "Change approval" }) });
  await expect(githubRow.getByText("Failed")).toBeVisible();
  const googleRow = page.getByRole("row").filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(googleRow.getByText("Passed")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Unknown tests" })).toBeVisible();
  await expect(page.getByText("github.retired-branch-protection")).toBeVisible();
  expect(await page.locator("body").innerText()).not.toContain("%");
  await waitForFiniteAnimations(page);
  const listScan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(listScan.violations).toEqual([]);

  await page.getByRole("link", { name: "Change approval" }).click();
  await expect(page).toHaveURL(/view=tests&rule=github\.change-approval/);
  await expect(page.getByRole("heading", { name: "Change approval", level: 2 })).toBeFocused();
  const receipt = page.getByRole("link", { name: "1 Dec 2026, 09:00 UTC" });
  await expect(receipt).toHaveAttribute("href", "/?view=evidence&check=github-approval-31c0");
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await expect(page.getByRole("link", { name: "Independent change approval" }))
    .toHaveAttribute("href", "/?view=controls&control=12");
  await waitForFiniteAnimations(page);
  const detailScan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(detailScan.violations).toEqual([]);
  await page.getByRole("link", { name: "Tests", exact: true }).first().click();
  await expect(page).toHaveURL(/\?view=tests$/);
});

test("a disabled or never-run test never reads as passed", async ({ page }) => {
  await mockCatalog(page, operator, [{ ...github, state: "never_run", scopes: [] }, google]);
  await page.goto("/?view=tests");
  await expect(page.getByText("Not run", { exact: true })).toBeVisible();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0);
});

test("a reviewer reads only the tests behind their selections and no controls", async ({ page }) => {
  await mockCatalog(page, reviewer, [github]);
  await page.goto("/?view=tests&rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Controls that pin this test" })).toHaveCount(0);
  await expect(page.getByText("A.8.32", { exact: true })).toBeVisible();
});

test("a tester cannot open the tests view", async ({ page }) => {
  let reads = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog**", (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "operator_or_reviewer_required" } });
  });
  await page.goto("/?view=tests");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(reads).toBe(0);
});
