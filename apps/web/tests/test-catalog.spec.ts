import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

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
  insufficientWhen: "Reviews or dismissals could not be read in full, for example because a permission is missing, GitHub limited requests or the source was unavailable.",
};

const soc2 = { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017" };
const iso27001 = { framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022" };
const gdpr = { framework: "eu-gdpr", frameworkName: "GDPR", edition: "2016-679" };

const github: Entry = {
  ruleId: "github.change-approval", title: "Change approval", provider: "github", version: changeApproval.version,
  permissions: ["pull_requests:read", "metadata:read"],
  resourceScope: "Merged pull requests in the repository the GitHub connection is set up for.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [
    { ...soc2, identifier: "CC5.2", title: "General technology controls" },
    { ...soc2, identifier: "CC8.1", title: "Authorising and testing changes" },
    { ...iso27001, identifier: "A.8.32", title: "Change management" },
  ],
  howToFix: "Require an approving review from someone other than the author before merging, and ask for a new review after pushing more changes. When evidence is insufficient, give the GitHub App read access to pull requests and run the check again.",
  versions: [changeApproval],
  connectorHealth: "configured",
  state: "run",
  scopes: [{
    targetId: "77", targetName: "northwind/payments-api", result: "failed", ruleVersion: changeApproval.version,
    versionKnown: true, checkId: "github-approval-6a1f", checkedAt: "2026-12-02T09:05:00Z", coverage: "partial",
    coverageReasons: [], runReason: "source_page_limit", lastCompleteRunAt: "2026-12-01T09:04:00Z",
  }],
};

const google: Entry = {
  ruleId: "google-workspace.selected-super-admin-2sv", title: "Super admin 2-Step Verification", provider: "google_workspace",
  version: "google-workspace.selected-super-admin-2sv@1",
  permissions: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
  resourceScope: "The super admin accounts selected in the connected Google Workspace tenant.",
  cadence: { kind: "on_request" },
  requirements: [
    { ...soc2, identifier: "CC6.1", title: "Logical access protection" },
    { ...iso27001, identifier: "A.5.17", title: "Authentication secrets" },
    { ...iso27001, identifier: "A.8.5", title: "Secure authentication" },
    { ...gdpr, identifier: "ART-32", title: "Security of processing" },
  ],
  howToFix: "Turn on 2-Step Verification for each listed account and enforce it in the Google Admin console. When evidence is insufficient, reconnect Google Workspace with read access to users and run the check again.",
  versions: [{
    version: "google-workspace.selected-super-admin-2sv@1",
    checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
    passesWhen: "Every selected account is an active super admin with 2-Step Verification enrolled and enforced.",
    failsWhen: "A selected account is suspended, is not a super admin, or does not have 2-Step Verification enrolled and enforced.",
    insufficientWhen: "One or more selected accounts could not be read, for example because consent was withdrawn, a permission is missing or Google was unavailable.",
  }],
  connectorHealth: "not_configured",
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
        checkedAt: "2026-11-12T08:30:00Z", coverage: "unknown", coverageReasons: ["source_unavailable"], runReason: null,
        lastCompleteRunAt: null,
      }],
    }] : [],
  };
}

function run(pullRequest: number, checkId: string, result: Detail["runs"][number]["result"], checkedAt: string) {
  return {
    checkId, title: "Change approval", pullRequest, ruleVersion: changeApproval.version, versionKnown: true,
    targetName: "northwind/payments-api", result, checkedAt, coverage: "complete" as const, coverageReasons: [],
  };
}

/** Where the workspace stands with the starter control that names the Google test. */
type Adoption = "not_adopted" | "adopted" | "revised_away";

const twoStepControl = { controlId: "21", title: "Two-step verification for administrators" };

function detail(access: WorkspaceAccess, entry: Entry = github, adoption: Adoption = "not_adopted"): Detail {
  const operating = access.role === "operator";
  const google = entry.provider === "google_workspace";
  return {
    access,
    entry,
    settings: [],
    runs: entry.provider === "github" && entry.state === "run" ? [
      run(184, "github-approval-6a1f", "failed", "2026-12-02T09:00:00Z"),
      run(183, "github-approval-5e02", "passed", "2026-12-02T08:40:00Z"),
      { ...run(181, "github-approval-31c0", "insufficient_evidence", "2026-12-01T09:00:00Z"),
        coverage: "partial", coverageReasons: ["missing_permission"] },
    ] : [],
    controls: operating && entry.state === "run"
      ? [{ controlId: "12", title: "Independent change approval", controlRevision: 2, checkId: "github-approval-31c0" }]
      : [],
    intendedControls: !operating ? []
      : google
        ? (adoption === "adopted" ? [{ ...twoStepControl, controlRevision: 1, ruleVersion: entry.version }] : [])
        : [
          { controlId: "12", title: "Independent change approval", controlRevision: 2, ruleVersion: changeApproval.version },
          { controlId: "15", title: "Independent approval of production changes", controlRevision: 1, ruleVersion: changeApproval.version },
        ],
    starterControls: operating && google && adoption === "not_adopted"
      ? [{ entryId: "admin-two-step-verification", title: twoStepControl.title }]
      : [],
    detachedControls: operating && google && adoption === "revised_away"
      ? [{ ...twoStepControl, controlRevision: 2 }]
      : [],
  };
}

async function mockCatalog(page: Page, access: WorkspaceAccess, entries: Entry[] = [github, google], adoption: Adoption = "not_adopted") {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(access, entries) }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, rules: [], nextAfter: null, total: 0 } }));
  for (const entry of entries) {
    await page.route(`**/api/test-catalog/${entry.ruleId}*`, (route) => route.fulfill({ json: detail(access, entry, adoption) }));
  }
}

const scanPage = (page: Page) =>
  scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));

test("operator reads both tests, opens a run's receipt and follows the link to the pinning control", { tag: "@matrix" }, async ({ page }) => {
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
  expect((await scanPage(page)).violations).toEqual([]);

  await page.getByRole("link", { name: "Change approval" }).click();
  await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
  await expect(page.getByRole("heading", { name: "Change approval", level: 2 })).toBeFocused();
  await expect(page.getByRole("link", { name: "Pull request #184" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-6a1f");
  const receipt = page.getByRole("link", { name: "Pull request #181" });
  await expect(receipt).toHaveAttribute("href", "/evidence?check=github-approval-31c0");
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await expect(page.getByRole("region", { name: "Controls that pin this test" }).getByRole("link", { name: "Independent change approval" }))
    .toHaveAttribute("href", "/controls?control=12");
  const intended = page.getByRole("region", { name: "Controls that name this test" });
  await expect(intended.getByRole("link", { name: "Independent approval of production changes" }))
    .toHaveAttribute("href", "/controls?control=15&revision=1");
  await expect(intended.getByRole("row")).toHaveCount(3);
  expect((await scanPage(page)).violations).toEqual([]);
  await page.getByRole("link", { name: "Tests", exact: true }).first().click();
  await expect(page).toHaveURL(/\/tests$/);
});

test("a test no control names yet points the operator to the starter control meant for it", { tag: "@matrix" }, async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests");
  const googleRow = page.getByRole("row").filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow).toBeVisible();
  // Narrow screens leave the Supports column to the record.
  const wide = (page.viewportSize()?.width ?? 1440) >= 768;
  await expect(googleRow.getByText("ART-32", { exact: true })).toHaveCount(wide ? 1 : 0);

  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  const intended = page.getByRole("region", { name: "Controls that name this test" });
  await expect(intended.getByText(/Two-step verification for administrators/)).toBeVisible();
  await expect(intended.getByRole("link", { name: "Open Frameworks" })).toHaveAttribute("href", "/frameworks");
  const pinned = page.getByRole("region", { name: "Controls that pin this test" });
  await expect(pinned.getByText(/Two-step verification for administrators/)).toHaveCount(0);
  const requirements = page.getByRole("region", { name: "Requirements it can support" });
  await expect(requirements.getByText("ART-32", { exact: true })).toBeVisible();
  expect((await scanPage(page)).violations).toEqual([]);
});

test("a control owner reads a test without links to the screens their presets do not open", async ({ page }) => {
  const controlOwner = {
    ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  await mockCatalog(page, controlOwner);
  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await expect(page.getByText("Connect Google Workspace to run this test", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Google Workspace" })).toHaveCount(0);
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  const intended = page.getByRole("region", { name: "Controls that name this test" });
  await expect(intended.getByText(/Two-step verification for administrators/)).toBeVisible();
  await expect(intended.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);
});

test("the Okta test links to the Okta screen only for a member whose presets open it", async ({ page }) => {
  const okta: Entry = {
    ...google, ruleId: "okta.admin-mfa", title: "Administrator multi-factor authentication", provider: "okta",
    version: "okta.admin-mfa@1", versions: google.versions.map((version) => ({ ...version, version: "okta.admin-mfa@1" })),
  };
  const controlOwner = {
    ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  const administeringOwner = {
    ...operator, presets: ["administrator", "control_owner"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }, ...controlOwner.capabilities],
  } satisfies WorkspaceAccess;
  for (const [access, links] of [[administeringOwner, 1], [controlOwner, 0]] as const) {
    await page.unrouteAll({ behavior: "wait" });
    await mockCatalog(page, access, [github, google, okta]);
    await page.goto("/?view=tests&rule=okta.admin-mfa");
    await expect(page.getByText("Connect Okta to run this test", { exact: true }), access.presets.join(", ")).toBeVisible();
    await expect(page.getByRole("link", { name: "Open Okta" }), access.presets.join(", ")).toHaveCount(links);
  }
});

test("an adopted starter control is not offered again, and one revised away from the test is linked", { tag: "@matrix" }, async ({ page }) => {
  const mappings = async (adoption: Adoption) => {
    await page.unrouteAll({ behavior: "wait" });
    await mockCatalog(page, operator, [github, google], adoption);
    await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
    await page.getByRole("button", { name: "Mappings", exact: true }).click();
    return page.getByRole("region", { name: "Controls that name this test" });
  };

  const adopted = await mappings("adopted");
  await expect(adopted.getByRole("link", { name: twoStepControl.title })).toHaveAttribute("href", "/controls?control=21&revision=1");
  await expect(adopted.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);
  expect((await scanPage(page)).violations).toEqual([]);

  const revised = await mappings("revised_away");
  await expect(revised.getByRole("link", { name: twoStepControl.title })).toHaveAttribute("href", "/controls?control=21&revision=2");
  await expect(revised.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);
  expect((await scanPage(page)).violations).toEqual([]);

  const offered = await mappings("not_adopted");
  await expect(offered.getByRole("link", { name: "Open Frameworks" })).toHaveAttribute("href", "/frameworks");
  await expect(offered.getByRole("link", { name: twoStepControl.title })).toHaveCount(0);
});

test("a disabled or never-run test never reads as passed", async ({ page }) => {
  await mockCatalog(page, operator, [{ ...github, state: "never_run", scopes: [] }, google]);
  await page.goto("/?view=tests");
  await expect(page.getByText("Not run", { exact: true })).toBeVisible();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0);
});

test("a disabled test's record sends the operator to connect its source", { tag: "@matrix" }, async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await expect(page.getByRole("heading", { name: "Super admin 2-Step Verification", level: 2 })).toBeVisible();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Google Workspace" })).toHaveAttribute("href", "/google-workspace");
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0);
  expect((await scanPage(page)).violations).toEqual([]);
});

test("a reviewer reads only the tests behind their selections and no controls", async ({ page }) => {
  await mockCatalog(page, reviewer, [github]);
  await page.goto("/?view=tests&rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Controls that pin this test" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Controls that name this test" })).toHaveCount(0);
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
