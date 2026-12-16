import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { PeopleJoinsStatus } from "../src/people-joins/transport";
import { revealFilterCombobox } from "./support/filterBar";
import { memberPage } from "./support/personPicker";
import { expectSelectedTabPanel } from "./support/tabs";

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

const awsRootMfa: Entry = {
  ruleId: "aws.root-mfa", title: "Root user MFA", provider: "aws", version: "aws.root-mfa@1",
  permissions: ["iam:GetAccountSummary"],
  resourceScope: "The connected AWS account.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [
    { ...iso27001, identifier: "A.8.5", title: "Secure authentication" },
  ],
  howToFix: "Turn on MFA for the AWS account root user.",
  versions: [{
    version: "aws.root-mfa@1",
    checks: "The AWS account root user has multi-factor authentication enabled.",
    passesWhen: "AccountMFAEnabled is 1.",
    failsWhen: "AccountMFAEnabled is 0.",
    insufficientWhen: "The account summary could not be read.",
  }],
  connectorHealth: "verified",
  state: "run",
  scopes: [{
    targetId: "111122223333", targetName: "111122223333", result: "passed", ruleVersion: "aws.root-mfa@1",
    versionKnown: true, checkId: "aws-root-mfa-1", checkedAt: "2026-12-03T06:00:00Z", coverage: "complete",
    coverageReasons: [], runReason: null, lastCompleteRunAt: "2026-12-03T06:00:00Z",
  }],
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

function detail(
  access: WorkspaceAccess,
  entry: Entry = github,
  adoption: Adoption = "not_adopted",
  settings: Detail["settings"] = [],
): Detail {
  const operating = access.role === "operator";
  const isGoogle = entry.provider === "google_workspace";
  return {
    access,
    entry,
    settings,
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
      : isGoogle
        ? (adoption === "adopted" ? [{ ...twoStepControl, controlRevision: 1, ruleVersion: entry.version }] : [])
        : [
          { controlId: "12", title: "Independent change approval", controlRevision: 2, ruleVersion: changeApproval.version },
          { controlId: "15", title: "Independent approval of production changes", controlRevision: 1, ruleVersion: changeApproval.version },
        ],
    starterControls: operating && isGoogle && adoption === "not_adopted"
      ? [{ entryId: "admin-two-step-verification", title: twoStepControl.title }]
      : [],
    detachedControls: operating && isGoogle && adoption === "revised_away"
      ? [{ ...twoStepControl, controlRevision: 2 }]
      : [],
  };
}

async function mockCatalog(
  page: Page,
  access: WorkspaceAccess,
  entries: Entry[] = [github, google],
  adoption: Adoption = "not_adopted",
  settingsByRule: Record<string, Detail["settings"]> = {},
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(access, entries) }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, rules: [], nextAfter: null, total: 0 } }));
  for (const entry of entries) {
    await page.route(`**/api/test-catalog/${entry.ruleId}*`, (route) =>
      route.fulfill({ json: detail(access, entry, adoption, settingsByRule[entry.ruleId] ?? []) }));
  }
}

/** Without a result filter the list groups the tests by result: one table per group, named after its result. */
function resultGroup(page: Page, result: string) {
  return page.getByRole("table", { name: result, exact: true });
}

/** A result group's fold button, which reads its result and how many tests the group holds. */
function groupToggle(page: Page, result: string, count: number) {
  return page.getByRole("button", { name: `${result} ${count}`, exact: true });
}

/** Opens a result group that starts folded. */
async function openGroup(page: Page, result: string, count: number) {
  const toggle = groupToggle(page, result, count);
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await toggle.click();
  await expect(resultGroup(page, result)).toBeVisible();
}

test("a requirement code in the peek's Supports line moves to the next line whole instead of splitting at a hyphen", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  const dora = { framework: "eu-dora", frameworkName: "DORA and Level 2 technical standards", edition: "2022-2554-l2-2024-2025" };
  const codes = [
    "DORA-ART-5", "DORA-ART-6", "DORA-ART-6(1)-(3)", "RTS-1774-ART-11", "DORA-ART-7", "DORA-ART-8(1)-(2)", "DORA-ART-9",
    "RTS-1774-ART-12", "DORA-ART-10", "DORA-ART-11(3)-(5)", "DORA-ART-12", "RTS-1774-ART-13", "DORA-ART-13", "DORA-ART-14",
    "DORA-ART-16(1)", "DORA-ART-17", "RTS-1774-ART-35", "DORA-ART-28", "DORA-ART-6(4)", "DORA-ART-18", "DORA-ART-30(2)",
  ];
  const entry: Entry = { ...awsRootMfa, requirements: codes.map((identifier) => ({ ...dora, identifier, title: identifier })) };
  await mockCatalog(page, operator, [entry]);
  await page.route("**/api/framework-packs", (route) => route.fulfill({
    json: {
      access: operator,
      packs: [{
        origin: "shipped", ...dora, name: dora.frameworkName, requirementCount: 195, mappedRequirementCount: 0, active: true,
        activation: null, recorded: null, licenceNote: "", sourceNote: "",
      }],
    },
  }));
  await page.goto("/tests?peek=test%3Aaws.root-mfa");
  const supports = page.getByRole("dialog", { name: "Root user MFA" }).getByText("DORA and Level 2 technical standards");
  await expect(supports).toBeVisible();
  await expect.poll(() => page.evaluate(() => document.fonts.status)).toBe("loaded");

  const lines = await supports.evaluate((element) => [...element.parentElement!.querySelectorAll("bdi")].map((code) => ({
    code: code.textContent,
    tops: [...new Set([...code.getClientRects()].map((rect) => Math.round(rect.top)))],
  })));
  expect(lines.map(({ code }) => code)).toEqual(codes);
  // The line wraps, and no code is split across two lines.
  expect(new Set(lines.flatMap(({ tops }) => tops)).size).toBeGreaterThan(1);
  expect(lines.filter(({ tops }) => tops.length > 1)).toEqual([]);
});

test("operator reads both tests, opens a run's receipt and follows the link to the pinning control", async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests&show=all");
  await expect(page.getByRole("heading", { name: "Tests", level: 1 })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "2 of 2 tests" })).toBeVisible();
  const testsTable = resultGroup(page, "Failed");
  const githubRow = testsTable.getByRole("row").filter({ has: page.getByRole("link", { name: "Change approval" }) });
  await expect(githubRow.getByText("Failed")).toBeVisible();
  await openGroup(page, "Disabled", 1);
  const googleRow = resultGroup(page, "Disabled").getByRole("row")
    .filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(googleRow.getByText("Passed")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Unknown tests" })).toBeVisible();
  await expect(page.getByText("github.retired-branch-protection")).toBeVisible();
  expect(await page.locator("body").innerText()).not.toContain("%");

  await testsTable.getByRole("link", { name: "Change approval" }).click();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:github.change-approval");
  const peek = page.getByRole("dialog", { name: "Change approval" });
  await expect(peek).toBeVisible();
  await expect(peek).not.toHaveAttribute("aria-modal", "true");
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toHaveAttribute("aria-current", "true");
  const fullRecord = peek.getByRole("link", { name: "Open full record" });
  await expect(fullRecord).toHaveAttribute("href", "/tests?rule=github.change-approval&show=all");
  await fullRecord.click();

  await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeFocused();
  await expect(page.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Pull request #184" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-6a1f");
  const receipt = page.getByRole("link", { name: "Pull request #181" });
  await expect(receipt).toHaveAttribute("href", "/evidence?check=github-approval-31c0");
  await page.getByRole("tab", { name: /^Mappings\b/ }).click();
  await expect(page).toHaveURL(/tab=mappings/);
  const controls = page.getByRole("region", { name: "Controls", exact: true });
  await expect(controls.getByRole("link", { name: "Independent change approval" }))
    .toHaveAttribute("href", "/controls/12?revision=2");
  await expect(controls.getByRole("link", { name: "Independent approval of production changes" }))
    .toHaveAttribute("href", "/controls/15?revision=1");
  await expect(controls.getByRole("row")).toHaveCount(3);
  await page.getByRole("navigation", { name: "Test navigation" }).getByRole("link", { name: "Tests", exact: true }).click();
  await expect(page).toHaveURL(/\/tests\?show=all$/);

  // Below 640 px, Supports and Last complete run remain visible and a row link opens the record page directly.
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(testsTable.getByRole("columnheader")).toHaveCount(1);
  await openGroup(page, "Disabled", 1);
  const narrowChangeApprovalLink = testsTable.getByRole("link", { name: "Change approval" });
  await expect(narrowChangeApprovalLink).toHaveAttribute("href", "/tests?rule=github.change-approval&show=all");
  await expect(googleRow.getByText(/CC6\.1, A\.5\.17 \+2/)).toBeVisible();
  await expect(googleRow.getByText("No complete run")).toBeVisible();
  await narrowChangeApprovalLink.click();
  await expect(page).toHaveURL(/\/tests\?rule=github\.change-approval/);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeFocused();
});

test("a test no control names yet points the operator to the starter control meant for it", async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests&show=all");
  await openGroup(page, "Disabled", 1);
  const googleRow = resultGroup(page, "Disabled").getByRole("row")
    .filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow).toBeVisible();
  // Both Supports and the last complete run remain visible at every width, including 360 px.
  await expect(googleRow.getByText(/CC6\.1, A\.5\.17 \+2/)).toBeVisible();
  await expect(googleRow.getByText("No complete run")).toBeVisible();
  const githubRow = resultGroup(page, "Failed").getByRole("row").filter({ has: page.getByRole("link", { name: "Change approval" }) });
  // The run reads its time and how long ago it was.
  await expect(githubRow.locator('time[datetime="2026-12-01T09:04:00Z"]')).toBeVisible();
  await expect(githubRow.locator('time[datetime="2026-12-01T09:04:00Z"]')).toHaveText(/^1 Dec 2026, 09:04 UTC \(.+ ago\)$/);

  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await page.getByRole("tab", { name: /^Mappings\b/ }).click();
  const controls = page.getByRole("region", { name: "Controls", exact: true });
  await expect(controls.getByText(/Two-step verification for administrators/)).toBeVisible();
  await expect(controls.getByRole("link", { name: "Open Frameworks" })).toHaveAttribute("href", "/frameworks");
  const requirements = page.getByRole("region", { name: "Requirements it can support" });
  await expect(requirements.getByText("ART-32", { exact: true })).toBeVisible();
});

test("a control owner reads a test without links to the screens their presets do not open", async ({ page }) => {
  const controlOwner = {
    ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  await mockCatalog(page, controlOwner);
  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await expect(page.getByText("Connect Google Workspace to run this test", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Connect Google Workspace" })).toHaveCount(0);
  await page.getByRole("tab", { name: /^Mappings\b/ }).click();
  const controls = page.getByRole("region", { name: "Controls", exact: true });
  await expect(controls.getByText(/Two-step verification for administrators/)).toBeVisible();
  await expect(controls.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);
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
    await expect(page.getByRole("link", { name: "Connect Okta" }), access.presets.join(", ")).toHaveCount(links);
  }
});

test("a JumpCloud test links to the JumpCloud screen only for a member whose presets open it", async ({ page }) => {
  const jumpcloud: Entry = {
    ...google, ruleId: "jumpcloud.admin-mfa", title: "JumpCloud requires MFA for every administrator of the Admin Portal",
    provider: "jumpcloud", version: "jumpcloud.admin-mfa@1",
    versions: google.versions.map((version) => ({ ...version, version: "jumpcloud.admin-mfa@1" })),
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
    await mockCatalog(page, access, [github, google, jumpcloud]);
    await page.goto("/?view=tests&rule=jumpcloud.admin-mfa");
    await expect(page.getByRole("link", { name: "Connect JumpCloud" }), access.presets.join(", ")).toHaveCount(links);
  }
});

test("an adopted starter control is not offered again, and one revised away from the test is linked", async ({ page }) => {
  const mappings = async (adoption: Adoption) => {
    await page.unrouteAll({ behavior: "wait" });
    await mockCatalog(page, operator, [github, google], adoption);
    await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
    await page.getByRole("tab", { name: /^Mappings\b/ }).click();
    return page.getByRole("region", { name: "Controls", exact: true });
  };

  const adopted = await mappings("adopted");
  await expect(adopted.getByRole("link", { name: twoStepControl.title })).toHaveAttribute("href", "/controls/21?revision=1");
  await expect(adopted.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);

  const revised = await mappings("revised_away");
  await expect(revised.getByRole("link", { name: twoStepControl.title })).toHaveAttribute("href", "/controls/21?revision=2");
  await expect(revised.getByRole("link", { name: "Open Frameworks" })).toHaveCount(0);

  const offered = await mappings("not_adopted");
  await expect(offered.getByRole("link", { name: "Open Frameworks" })).toHaveAttribute("href", "/frameworks");
  await expect(offered.getByRole("link", { name: twoStepControl.title })).toHaveCount(0);
});

/** Chooses which tests the list shows: those that can run, or all of them. */
async function chooseTestsShown(page: Page, option: "Tests that can run" | "All tests") {
  await (await revealFilterCombobox(page, "Tests shown")).click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

test("a disabled or never-run test never reads as passed", async ({ page }) => {
  await mockCatalog(page, operator, [{ ...github, state: "never_run", scopes: [] }, google]);
  await page.goto("/?view=tests&show=all");
  await expect(resultGroup(page, "Not run").getByText("Not run", { exact: true })).toBeVisible();
  await openGroup(page, "Disabled", 1);
  await expect(resultGroup(page, "Disabled").getByText("Disabled", { exact: true })).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toHaveCount(0);
  await expect(resultGroup(page, "Not run").getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(resultGroup(page, "Disabled").getByText("Passed", { exact: true })).toHaveCount(0);
});

test("a disabled test's record sends the operator to connect its source", async ({ page }) => {
  await mockCatalog(page, operator);
  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Super admin 2-Step Verification", level: 1 })).toBeVisible();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();
  const connection = page.getByRole("term").filter({ hasText: /^Connection$/ }).locator("+ dd");
  await expect(connection.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(connection.locator('[data-status-form="plain"]')).toBeVisible();
  await expect(page.getByRole("link", { name: "Connect Google Workspace" })).toHaveAttribute("href", "/google-workspace");
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0);

  // Details reads the permission by name; the provider's scope string waits behind "Technical details".
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  const reads = page.getByRole("region", { name: "What it reads" });
  const permissions = reads.getByRole("term").filter({ hasText: /^Provider permissions$/ }).locator("+ dd");
  await expect(permissions.getByText("Read directory users", { exact: true })).toBeVisible();
  const scope = reads.getByText(/admin\.directory\.user\.readonly/);
  await expect(scope).toBeHidden();
  await reads.getByRole("button", { name: "Technical details" }).click();
  await expect(scope).toBeVisible();
});

test("a reviewer reads only the tests behind their selections and no controls", async ({ page }) => {
  const disconnectedSharedGoogle: Entry = {
    ...google,
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [{
      targetId: "tenant-1",
      targetName: "northwind.example",
      result: "failed",
      ruleVersion: google.version,
      versionKnown: true,
      checkId: "google-2sv-1",
      checkedAt: "2026-12-02T10:00:00Z",
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: "2026-12-02T10:00:00Z",
    }],
  };
  const cloudTrail: Entry = { ...awsRootMfa, ruleId: "aws.cloudtrail-enabled", title: "CloudTrail is on", version: "aws.cloudtrail-enabled@1" };
  const disconnectedSharedPassed: Entry = {
    ...cloudTrail, connectorHealth: "not_configured", state: "disabled", scopes: [recorded(cloudTrail, "passed")],
  };
  await mockCatalog(page, reviewer, [disconnectedSharedGoogle, disconnectedSharedPassed, awsRootMfa, github]);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [], nextAfter: null } }));

  await page.goto("/tests");
  const googleRow = resultGroup(page, "Failed").getByRole("row")
    .filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow.getByText("Failed", { exact: true })).toBeVisible();
  await expect(googleRow.getByText("Shared evidence", { exact: true })).toHaveCount(0);
  await expect(googleRow.getByText("Disabled", { exact: true })).toHaveCount(0);
  await expect(groupToggle(page, "Disabled", 1)).toHaveCount(0);
  await openGroup(page, "Passed", 2);
  const passedRow = resultGroup(page, "Passed").getByRole("row").filter({ has: page.getByRole("link", { name: "CloudTrail is on" }) });
  await expect(passedRow.getByText("Passed", { exact: true })).toBeVisible();
  await expect(passedRow.getByText("Disabled", { exact: true })).toHaveCount(0);

  await (await revealFilterCombobox(page, "Status")).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/status=failed/);
  // A result filter shows one list of the tests with that result.
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  await expect(testsTable.getByRole("link", { name: "Super admin 2-Step Verification" })).toBeVisible();
  await expect(testsTable.getByRole("link", { name: "Root user MFA" })).toHaveCount(0);

  await testsTable.getByRole("link", { name: "Super admin 2-Step Verification" }).click();
  const googlePeek = page.getByRole("dialog", { name: "Super admin 2-Step Verification" });
  await expect(googlePeek).toBeVisible();
  await expect(googlePeek.getByText("Failed", { exact: true })).toBeVisible();
  await expect(googlePeek.getByText("Shared evidence", { exact: true })).toHaveCount(0);

  await page.goto("/?view=tests&rule=github.change-approval");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  await page.getByRole("tab", { name: /^Mappings\b/ }).click();
  await expect(page.getByRole("region", { name: "Controls", exact: true })).toHaveCount(0);
  await expect(page.getByText("A.8.32", { exact: true })).toBeVisible();
});

test("a test's open comment threads show on its row and its Comments tab", async ({ page }) => {
  await mockCatalog(page, operator, [github]);
  await page.route(/\/api\/comments\/open-threads\?/, (route) => {
    expect(new URL(route.request().url()).searchParams.get("recordKind")).toBe("test");
    return route.fulfill({
      json: { access: operator, recordKind: "test", records: [{ recordId: github.ruleId, openThreads: 2 }] },
    });
  });
  const opening = (id: string, body: string): components["schemas"]["Comment"] => ({
    id, replyToId: null, author: { id: "marcus-lee", displayName: "Marcus Lee" }, body,
    createdAt: "2026-12-10T09:30:00Z", editedAt: null, deleted: false, mentions: [], mentionOpen: false,
  });
  await page.route(/\/api\/comments\?/, (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get("recordKind")).toBe("test");
    expect(url.searchParams.get("recordId")).toBe(github.ruleId);
    return route.fulfill({
      json: {
        access: operator,
        record: { kind: "test", id: github.ruleId, title: github.title, controlId: null },
        total: 2,
        openThreads: 2,
        threads: [
          { comment: opening("9", "The last run missed two merges."), replies: [], resolution: null },
          { comment: opening("8", "Is the exception for the hotfix branch recorded?"), replies: [], resolution: null },
        ],
        nextBefore: null,
        mentionable: [],
        canComment: true,
      } satisfies components["schemas"]["RecordComments"],
    });
  });

  await page.goto("/tests");
  const row = resultGroup(page, "Failed").getByRole("row")
    .filter({ has: page.getByRole("link", { name: "Change approval" }) });
  await expect(row).toContainText("2 open threads");

  await page.goto("/?view=tests&rule=github.change-approval&tab=comments");
  const tab = page.getByRole("tab", { name: /^Comments\b/ });
  await expect(tab).toHaveAttribute("aria-selected", "true");
  await expect(tab).toContainText("2");
  const region = page.getByRole("region", { name: "Comments" });
  await expect(region.getByRole("listitem").filter({ hasText: "missed two merges" })).toBeVisible();
  await expect(region.getByRole("listitem").filter({ hasText: "hotfix branch" })).toBeVisible();
  await expect(region.getByRole("combobox", { name: "Comment on this test" })).toBeVisible();
});

test("a reviewer reads a test's shared results without its comments, which cover the whole test", async ({ page }) => {
  await mockCatalog(page, reviewer, [github]);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [], nextAfter: null } }));
  const commentReads: string[] = [];
  await page.route(/\/api\/comments(?:\/open-threads)?\?/, (route) => {
    commentReads.push(route.request().url());
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/tests");
  await expect(resultGroup(page, "Failed").getByRole("link", { name: "Change approval" })).toBeVisible();

  await page.goto("/?view=tests&rule=github.change-approval&tab=comments");
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  await expectSelectedTabPanel(page, "Test sections", /^Runs\b/);
  await expect(page.getByRole("tab", { name: /^Comments\b/ })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Comments" })).toHaveCount(0);
  expect(commentReads).toEqual([]);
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

test("filters tests by search, provider, status and framework, keeps them in the URL across reload, and clears them", async ({ page }) => {
  await mockCatalog(page, operator, [github, google, awsRootMfa]);
  await page.goto("/tests?show=all");
  const failed = resultGroup(page, "Failed");
  await expect(groupToggle(page, "Failed", 1)).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toBeVisible();
  await expect(groupToggle(page, "Disabled", 1)).toBeVisible();

  await (await revealFilterCombobox(page, "Provider")).click();
  await page.getByRole("option", { name: "GitHub", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/provider=github/);
  await expect(failed.getByRole("row")).toHaveCount(2);
  await expect(failed.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toHaveCount(0);
  await expect(groupToggle(page, "Disabled", 1)).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/provider=github/);
  await expect(failed.getByRole("row")).toHaveCount(2);
  await expect(failed.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toHaveCount(0);

  await (await revealFilterCombobox(page, "Status")).click();
  await page.getByRole("option", { name: "Disabled", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/status=disabled/);
  await expect(page.getByText("No tests match", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).toHaveURL(/\/tests$/);
  await expect(groupToggle(page, "Failed", 1)).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toBeVisible();
  await expect(groupToggle(page, "Disabled", 1)).toHaveCount(0);
  await chooseTestsShown(page, "All tests");
  await page.keyboard.press("Escape");
  await expect(groupToggle(page, "Disabled", 1)).toBeVisible();

  // Only the disabled Google test supports GDPR: its group is the only one, and it opens.
  await (await revealFilterCombobox(page, "Framework")).click();
  await page.getByRole("option", { name: "GDPR", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/framework=eu-gdpr/);
  const disabled = resultGroup(page, "Disabled");
  await expect(disabled.getByRole("row")).toHaveCount(2);
  await expect(disabled.getByRole("link", { name: "Super admin 2-Step Verification" })).toBeVisible();
  await expect(groupToggle(page, "Failed", 1)).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/framework=eu-gdpr/);
  await expect(disabled.getByRole("link", { name: "Super admin 2-Step Verification" })).toBeVisible();

  await page.getByRole("textbox", { name: "Search tests" }).fill("2-Step");
  await expect(page).toHaveURL(/q=2-Step/);
  await expect(disabled.getByRole("link", { name: "Super admin 2-Step Verification" })).toBeVisible();
});

/** A recorded result for one scope of a test. */
function recorded(entry: Entry, result: Entry["scopes"][number]["result"]): Entry["scopes"][number] {
  return {
    targetId: `${entry.ruleId}-target`, targetName: "northwind", result, ruleVersion: entry.version, versionKnown: true,
    checkId: `${entry.ruleId}-check`, checkedAt: "2026-12-03T06:00:00Z", coverage: result === "insufficient_evidence" ? "partial" : "complete",
    coverageReasons: result === "insufficient_evidence" ? ["missing_permission"] : [], runReason: null,
    lastCompleteRunAt: result === "insufficient_evidence" ? null : "2026-12-03T06:00:00Z",
  };
}

/** GitHub was disconnected after its test recorded a failure. */
const disconnectedFailedGithub: Entry = {
  ...github, connectorHealth: "not_configured", state: "disabled", scopes: [recorded(github, "failed")],
};
/** Google Workspace was disconnected after its test recorded a pass. */
const disconnectedPassedGoogle: Entry = { ...google, scopes: [recorded(google, "passed")] };
const insufficientAzure: Entry = {
  ...awsRootMfa, ruleId: "azure.mfa-for-admins", title: "Administrators use MFA", provider: "azure", version: "azure.mfa-for-admins@1",
  scopes: [recorded({ ...awsRootMfa, ruleId: "azure.mfa-for-admins", version: "azure.mfa-for-admins@1" }, "insufficient_evidence")],
};
const neverRunAws: Entry = {
  ...awsRootMfa, ruleId: "aws.cloudtrail-enabled", title: "CloudTrail is on", version: "aws.cloudtrail-enabled@1",
  state: "never_run", scopes: [],
};

test("a failure recorded before its source was disconnected stays under Failed, and a pass it recorded never counts", async ({ page }) => {
  await mockCatalog(page, operator, [disconnectedFailedGithub, disconnectedPassedGoogle, awsRootMfa, insufficientAzure, neverRunAws]);
  await page.goto("/tests");
  await expect(groupToggle(page, "Failed", 1)).toBeVisible();
  await expect(groupToggle(page, "Insufficient evidence", 1)).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toBeVisible();
  await expect(groupToggle(page, "Not run", 1)).toBeVisible();

  // The default list hides the disconnected test with nothing to show and keeps the one with a recorded failure.
  await expect(groupToggle(page, "Disabled", 1)).toHaveCount(0);
  await expect(page.getByText("Super admin 2-Step Verification")).toHaveCount(0);

  const githubRow = resultGroup(page, "Failed").getByRole("row").filter({ has: page.getByRole("link", { name: "Change approval" }) });
  await expect(githubRow.getByText("Failed", { exact: true })).toBeVisible();
  await expect(githubRow.getByText("Disabled", { exact: true })).toHaveCount(0);

  // With a result filter the counts lead between results, and Disabled counts both disconnected tests.
  await page.goto("/tests?status=failed");
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  const counts = page.getByRole("list", { name: "Test results" });
  await expect(counts.getByRole("link", { name: "Passed 1", exact: true })).toBeVisible();
  await expect(counts.getByRole("link", { name: "Disabled 2", exact: true })).toBeVisible();
  await expect(testsTable.getByRole("row")).toHaveCount(2);
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(counts.getByRole("link", { name: "Failed 1", exact: true })).toHaveAttribute("aria-current", "true");

  await page.goto("/tests?status=passed");
  await expect(testsTable.getByRole("row")).toHaveCount(2);
  await expect(testsTable.getByRole("link", { name: "Root user MFA" })).toBeVisible();

  await page.goto("/tests?status=disabled");
  await expect(testsTable.getByRole("row")).toHaveCount(3);
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toBeVisible();
  const googleRow = testsTable.getByRole("row").filter({ has: page.getByRole("link", { name: "Super admin 2-Step Verification" }) });
  await expect(googleRow.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(googleRow.getByText("Passed", { exact: true })).toHaveCount(0);
});

test("without a result filter the tests are grouped by result, worst first, and only the groups that need action start open", { tag: "@narrow" }, async ({ page }) => {
  await mockCatalog(page, operator, [awsRootMfa, neverRunAws, insufficientAzure, disconnectedFailedGithub]);
  await page.goto("/tests");
  const toggles = page.getByRole("main").getByRole("button", { name: /^(Failed|Insufficient evidence|Passed|Not run) \d+$/ });
  await expect(toggles).toHaveText([/^Failed\s*1$/, /^Insufficient evidence\s*1$/, /^Passed\s*1$/, /^Not run\s*1$/]);
  await expect(groupToggle(page, "Failed", 1)).toHaveAttribute("aria-expanded", "true");
  await expect(groupToggle(page, "Insufficient evidence", 1)).toHaveAttribute("aria-expanded", "true");
  await expect(groupToggle(page, "Passed", 1)).toHaveAttribute("aria-expanded", "false");
  await expect(groupToggle(page, "Not run", 1)).toHaveAttribute("aria-expanded", "false");

  // Every row keeps its own result.
  const azureRow = resultGroup(page, "Insufficient evidence").getByRole("row")
    .filter({ has: page.getByRole("link", { name: "Administrators use MFA" }) });
  await expect(azureRow.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(resultGroup(page, "Passed")).toBeHidden();

  // A folded group opens and folds again.
  await openGroup(page, "Passed", 1);
  await expect(resultGroup(page, "Passed").getByRole("link", { name: "Root user MFA" })).toBeVisible();
  await groupToggle(page, "Passed", 1).click();
  await expect(resultGroup(page, "Passed")).toBeHidden();
  await groupToggle(page, "Failed", 1).click();
  await expect(resultGroup(page, "Failed")).toBeHidden();

  // With nothing that needs action, the first group opens.
  await page.goto("/tests?provider=aws");
  await expect(groupToggle(page, "Passed", 1)).toHaveAttribute("aria-expanded", "true");
  await expect(groupToggle(page, "Not run", 1)).toHaveAttribute("aria-expanded", "false");
  await expect(resultGroup(page, "Passed").getByRole("link", { name: "Root user MFA" })).toBeVisible();
});

test("the peek steps only through open groups, and a peek on a row of a folded group opens that group", async ({ page }) => {
  await mockCatalog(page, operator, [disconnectedFailedGithub, insufficientAzure, awsRootMfa]);
  const peekParam = () => new URL(page.url()).searchParams.get("peek");
  await page.goto("/tests");
  const azureLink = resultGroup(page, "Insufficient evidence").getByRole("link", { name: "Administrators use MFA" });
  await azureLink.click();
  await expect(page.getByRole("dialog", { name: "Administrators use MFA" })).toBeVisible();

  // Passed is folded, so stepping on from the last open row goes nowhere.
  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "Administrators use MFA" })).toBeVisible();
  expect(peekParam()).toBe("test:azure.mfa-for-admins");
  await page.keyboard.press("k");
  await expect(page.getByRole("dialog", { name: "Change approval" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(resultGroup(page, "Failed").getByRole("link", { name: "Change approval" })).toBeFocused();

  await page.goto("/tests?peek=test%3Aaws.root-mfa");
  await expect(page.getByRole("dialog", { name: "Root user MFA" })).toBeVisible();
  await expect(groupToggle(page, "Passed", 1)).toHaveAttribute("aria-expanded", "true");
  await expect(resultGroup(page, "Passed").getByRole("link", { name: "Root user MFA" })).toBeVisible();
});

test("the result groups and counts follow the other filters, and a count opens the list filtered to its result and comes back with the URL", async ({ page }) => {
  await mockCatalog(page, operator, [disconnectedFailedGithub, awsRootMfa, insufficientAzure, neverRunAws]);
  await page.goto("/tests?provider=aws");
  await expect(groupToggle(page, "Passed", 1)).toBeVisible();
  await expect(groupToggle(page, "Not run", 1)).toBeVisible();
  await expect(groupToggle(page, "Failed", 1)).toHaveCount(0);
  await expect(groupToggle(page, "Insufficient evidence", 1)).toHaveCount(0);

  await page.goto("/tests?provider=aws&status=passed");
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  const counts = page.getByRole("list", { name: "Test results" });
  await expect(counts.getByRole("link", { name: "Passed 1", exact: true })).toBeVisible();
  await expect(counts.getByRole("link", { name: "Not run 1", exact: true })).toBeVisible();
  await expect(counts.getByRole("link")).toHaveCount(2);

  await counts.getByRole("link", { name: "Not run 1", exact: true }).click();
  await expect(page).toHaveURL(/provider=aws/);
  await expect(page).toHaveURL(/status=not_run/);
  await expect(testsTable.getByRole("row")).toHaveCount(2);
  await expect(testsTable.getByRole("link", { name: "CloudTrail is on" })).toBeVisible();

  await page.reload();
  await expect(testsTable.getByRole("row")).toHaveCount(2);
  await expect(testsTable.getByRole("link", { name: "CloudTrail is on" })).toBeVisible();
  await expect(counts.getByRole("link", { name: "Passed 1", exact: true })).toBeVisible();
});

/** GitHub's change approval before GitHub is connected: it cannot run and has recorded nothing. */
const disconnectedGithub: Entry = { ...github, connectorHealth: "not_configured", state: "disabled", scopes: [] };

test("with no source connected the list leads to Connectors, and every test is one click away and stays in the URL", async ({ page }) => {
  await mockCatalog(page, operator, [disconnectedGithub, google]);
  await page.goto("/tests");
  const main = page.getByRole("main");
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  const anyTable = main.getByRole("table", { name: /^(Tests|Failed|Insufficient evidence|Passed|Not run|Disabled)$/ });
  const disabled = resultGroup(page, "Disabled");
  const counts = page.getByRole("list", { name: "Test results" });
  await expect(main.locator('a[href="/connectors"]')).toBeVisible();
  await expect(anyTable).toHaveCount(0);
  await expect(counts.getByRole("listitem")).toHaveCount(1);

  await counts.getByRole("link", { name: "Disabled 2", exact: true }).click();
  await expect(page).toHaveURL(/\/tests\?status=disabled$/);
  await expect(testsTable.getByRole("row")).toHaveCount(3);
  await expect(main.locator('a[href="/connectors"]')).toHaveCount(0);
  // Tests that can run, chosen while Status is Disabled, drops Disabled: nothing can run, so the list leads to Connectors.
  await chooseTestsShown(page, "Tests that can run");
  await expect(page).toHaveURL(/\/tests$/);
  await expect(anyTable).toHaveCount(0);
  await expect(main.locator('a[href="/connectors"]')).toBeVisible();

  await page.goto("/tests");
  await expect(main.locator('a[href="/connectors"]')).toBeVisible();
  await expect(anyTable).toHaveCount(0);
  // All tests groups them under Disabled, the one group, which opens.
  await chooseTestsShown(page, "All tests");
  await expect(page).toHaveURL(/\/tests\?show=all$/);
  await expect(disabled.getByRole("row")).toHaveCount(3);

  await page.reload();
  await expect(disabled.getByRole("row")).toHaveCount(3);
  await chooseTestsShown(page, "Tests that can run");
  await expect(page).toHaveURL(/\/tests$/);
  await expect(anyTable).toHaveCount(0);
  await expect(main.locator('a[href="/connectors"]')).toBeVisible();

  // A member who cannot open Connectors is not sent there.
  const controlOwner = {
    ...operator,
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  await page.unrouteAll({ behavior: "wait" });
  await mockCatalog(page, controlOwner, [disconnectedGithub, google]);
  await page.goto("/tests");
  await expect(counts.getByRole("link", { name: "Disabled 2", exact: true })).toBeVisible();
  await expect(anyTable).toHaveCount(0);
  await expect(main.locator('a[href="/connectors"]')).toHaveCount(0);
});

test("on a phone the Status and Provider filters narrow the tests and come back with the URL", { tag: "@narrow" }, async ({ page }) => {
  await mockCatalog(page, operator, [disconnectedFailedGithub, awsRootMfa, insufficientAzure, neverRunAws]);
  await page.goto("/tests");
  await openGroup(page, "Passed", 1);
  await expect(resultGroup(page, "Passed").getByRole("link", { name: "Root user MFA" })).toBeVisible();

  await (await revealFilterCombobox(page, "Status")).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/status=failed/);
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(testsTable.getByRole("link", { name: "Root user MFA" })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/status=failed/);
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(testsTable.getByRole("link", { name: "Root user MFA" })).toHaveCount(0);

  await page.getByRole("list", { name: "Test results" }).getByRole("link", { name: "Passed 1", exact: true }).click();
  await expect(page).toHaveURL(/status=passed/);
  await (await revealFilterCombobox(page, "Provider")).click();
  await page.getByRole("option", { name: "Azure", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/provider=azure/);
  await expect(testsTable.getByRole("link", { name: "Administrators use MFA" })).toHaveCount(0);
  await expect(testsTable.getByRole("link", { name: "Root user MFA" })).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Test results" }).getByRole("link", { name: "Insufficient evidence 1", exact: true })).toBeVisible();
});

test("the Frameworks shown choice stays in the toolbar, never counts as a filter and keeps its URL parameter", async ({ page }) => {
  await mockCatalog(page, operator, [github, google, awsRootMfa]);
  await page.route("**/api/framework-packs", (route) => route.fulfill({
    json: {
      access: operator,
      packs: [{
        origin: "shipped",
        framework: soc2.framework,
        edition: soc2.edition,
        name: "SOC 2 Security",
        requirementCount: 61,
        mappedRequirementCount: 12,
        active: true,
        activation: null,
        recorded: null,
        licenceNote: "",
        sourceNote: "",
        readiness: { met: 12, applicable: 60, percent: 20, dueSoon: 0, notMet: 48, notApplicable: 1 },
      }],
    },
  }));
  await page.goto("/tests");
  const toolbar = page.getByRole("search", { name: "Filter tests" });
  const scope = toolbar.getByRole("combobox", { name: "Frameworks shown" });
  await expect(scope).toBeVisible();
  await expect(scope).toHaveText(/Active frameworks/);
  await expect(toolbar.getByRole("button", { name: /^Filters \(/ })).toHaveCount(0);

  await scope.click();
  await page.getByRole("option", { name: "All frameworks", exact: true }).click();
  await expect(scope).toHaveText(/All frameworks/);
  await expect(page).toHaveURL(/framework=all/);
  await expect(toolbar.getByRole("button", { name: /^Filters \(/ })).toHaveCount(0);
  await page.reload();
  await expect(scope).toHaveText(/All frameworks/);
});

test("a long result group leads to its result's list, which pages with Pagination, keeps the page in the URL across reload, and resets to page 1 when filtering", async ({ page }) => {
  const many: Entry[] = Array.from({ length: 35 }, (_, index) => {
    const number = String(index + 1).padStart(2, "0");
    return {
      ...awsRootMfa,
      ruleId: `aws.rule-${number}`,
      title: `AWS control test ${number}`,
      version: `aws.rule-${number}@1`,
    };
  });
  await mockCatalog(page, operator, many);
  await page.goto("/tests");
  // The one group opens with its first page of tests and leads to all of them.
  await expect(resultGroup(page, "Passed").getByRole("row")).toHaveCount(31);
  const showAll = page.getByRole("link", { name: "Show all 35", exact: true });
  await expect(showAll).toHaveAttribute("href", "/tests?status=passed");
  await showAll.click();
  await expect(page).toHaveURL(/\/tests\?status=passed$/);
  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  await expect(testsTable.getByRole("row")).toHaveCount(31);

  const pages = page.getByRole("navigation", { name: "Tests pages" });
  const next = pages.getByRole("link", { name: /next/i });
  await expect(next).toHaveAttribute("href", /page=2/);
  await next.click();

  await expect(page).toHaveURL(/page=2/);
  await expect(testsTable.getByRole("row")).toHaveCount(6);
  await expect(testsTable.getByRole("link", { name: "AWS control test 35" })).toBeVisible();
  const previous = pages.getByRole("link", { name: /previous/i });
  await expect(previous).toHaveAttribute("href", /\/tests\?status=passed$/);

  await page.reload();
  await expect(page).toHaveURL(/page=2/);
  await expect(testsTable.getByRole("row")).toHaveCount(6);

  await page.getByRole("textbox", { name: "Search tests" }).fill("test 01");
  await expect(page).toHaveURL(/q=test(\+|%20)01/);
  expect(new URL(page.url()).searchParams.get("page")).toBeNull();
  await expect(testsTable.getByRole("row")).toHaveCount(2);
  await expect(testsTable.getByRole("link", { name: "AWS control test 01" })).toBeVisible();
});

test("opens a test in a non-modal peek beside the list, steps between tests, restores focus on Escape, and links straight to a record tab", async ({ page }) => {
  await mockCatalog(page, operator, [github, google]);
  await page.goto("/tests?show=all");
  const changeApprovalLink = resultGroup(page, "Failed").getByRole("link", { name: "Change approval" });
  const googleLink = resultGroup(page, "Disabled").getByRole("link", { name: "Super admin 2-Step Verification" });
  await openGroup(page, "Disabled", 1);

  // Keyboard open + Escape restores focus to the opening row link (DESIGN.md 1.5).
  await changeApprovalLink.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "Change approval" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/tests\?show=all$/);
  await expect(changeApprovalLink).toBeFocused();

  await changeApprovalLink.click();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:github.change-approval");
  const githubPeek = page.getByRole("dialog", { name: "Change approval" });
  await expect(githubPeek).toBeVisible();
  await expect(githubPeek).not.toHaveAttribute("aria-modal", "true");
  await expect(changeApprovalLink).toHaveAttribute("aria-current", "true");
  await expect(githubPeek.getByRole("link", { name: "Pull request #184" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-6a1f");
  await expect(githubPeek.getByRole("link", { name: "Mappings · 5" }))
    .toHaveAttribute("href", "/tests?rule=github.change-approval&tab=mappings&show=all");

  // Opening Define custom rule via keyboard while the non-modal peek covers the header hides the peek so two drawers
  // are never visible at once; cancelling brings it back.
  const defineButton = page.getByRole("button", { name: "Define custom rule" });
  await defineButton.focus();
  await page.keyboard.press("Enter");
  const defineDrawer = page.getByRole("dialog", { name: "Define custom rule" });
  await expect(defineDrawer).toBeVisible();
  await expect(githubPeek).toHaveCount(0);
  await defineDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(defineDrawer).toHaveCount(0);
  await expect(githubPeek).toBeVisible();

  // No scrim blocks the list behind the peek: clicking a row of another group switches the peek directly.
  await googleLink.click();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:google-workspace.selected-super-admin-2sv");
  const googlePeek = page.getByRole("dialog", { name: "Super admin 2-Step Verification" });
  await expect(googlePeek).toBeVisible();
  await expect(googleLink).toHaveAttribute("aria-current", "true");

  // Previous/Next buttons and K/J keyboard shortcuts step between rows, across the groups in their order.
  await googlePeek.getByRole("button", { name: "Previous", exact: true }).click();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:github.change-approval");
  await expect(githubPeek).toBeVisible();
  await page.keyboard.press("j");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:google-workspace.selected-super-admin-2sv");
  await expect(googlePeek).toBeVisible();
  await page.keyboard.press("k");
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:github.change-approval");

  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).toHaveURL(/\/tests\?show=all$/);

  await changeApprovalLink.click();
  await page.getByRole("dialog", { name: "Change approval" }).getByRole("link", { name: "Mappings · 5" }).click();
  await expect(page).toHaveURL(/rule=github\.change-approval/);
  await expect(page).toHaveURL(/tab=mappings/);
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Controls", exact: true })).toBeVisible();
});

test("browser Back closes a switched test peek directly to the filtered page and Escape does not leave a dismissed peek in history", async ({ page }) => {
  test.setTimeout(120_000);
  const awsEntries: Entry[] = Array.from({ length: 32 }, (_, index) => {
    const number = String(index + 1).padStart(2, "0");
    return {
      ...awsRootMfa,
      ruleId: `aws.rule-${number}`,
      title: `AWS control test ${number}`,
      version: `aws.rule-${number}@1`,
    };
  });
  await mockCatalog(page, operator, [github, google, ...awsEntries]);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null, hasMore: false, owners: [] } }));

  const testsTable = page.getByRole("table", { name: "Tests", exact: true });
  const row1Link = testsTable.getByRole("link", { name: "AWS control test 31" });
  const row2Link = testsTable.getByRole("link", { name: "AWS control test 32" });
  const readFilteredUrlState = () => {
    const url = new URL(page.url());
    return `${url.pathname}?provider=${url.searchParams.get("provider")}&status=${url.searchParams.get("status")}&page=${url.searchParams.get("page")}&peek=${url.searchParams.get("peek")}`;
  };
  const markTableMounted = async (token: string) => {
    await testsTable.evaluate((el, value) => {
      (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken = value;
    }, token);
  };
  const readTableMountToken = () =>
    testsTable.evaluate((el) => (el as HTMLElement & { __ocMountToken?: string }).__ocMountToken);

  // Visit a prior workspace view so browser Back after closing a peek proves no extra history entry remains (IAN-468).
  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();
  await page.goto("/tests?provider=aws&status=passed&page=2");
  await expect(row1Link).toBeVisible();
  await expect(row2Link).toBeVisible();
  await markTableMounted("tests-list-initial");

  // Open row 1 from the closed list, then click row 2 directly behind the open non-modal peek.
  await row1Link.click();
  await expect(page.getByRole("dialog", { name: "AWS control test 31" })).toBeVisible();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:aws.rule-31");

  await row2Link.click();
  await expect(page.getByRole("dialog", { name: "AWS control test 32" })).toBeVisible();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("test:aws.rule-32");

  // Browser Back closes the peek directly back to the same filtered page instead of reopening row 1,
  // keeping the table mounted and restoring focus to the last-shown row link.
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(readFilteredUrlState).toBe("/tests?provider=aws&status=passed&page=2&peek=null");
  await expect(row1Link).toBeVisible();
  await expect.poll(readTableMountToken).toBe("tests-list-initial");
  await expect(row2Link).toBeFocused();

  // Switching rows behind an open peek and closing with Escape keeps the list mounted, restores focus,
  // and leaves no extra history entry: one Back leaves /tests for /controls.
  await row1Link.click();
  await expect(page.getByRole("dialog", { name: "AWS control test 31" })).toBeVisible();
  await row2Link.click();
  const switchedRow2 = page.getByRole("dialog", { name: "AWS control test 32" });
  await expect(switchedRow2).toBeVisible();
  await expect(switchedRow2.getByRole("heading", { name: "AWS control test 32", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(readFilteredUrlState).toBe("/tests?provider=aws&status=passed&page=2&peek=null");
  await expect.poll(readTableMountToken).toBe("tests-list-initial");
  await expect(row2Link).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("heading", { name: "Controls", exact: true, level: 1 })).toBeVisible();

  // Closing via the Close button (even with non-canonical query param order) also keeps the list mounted,
  // restores focus, and leaves one Back to /controls.
  await page.goto("/tests?page=2&status=passed&provider=aws");
  await expect(row1Link).toBeVisible();
  await markTableMounted("tests-list-close");
  await row1Link.click();
  const row1Peek = page.getByRole("dialog", { name: "AWS control test 31" });
  await expect(row1Peek).toBeVisible();
  await row1Peek.getByRole("button", { name: "Close", exact: true }).click();
  await page.mouse.move(0, 0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(readFilteredUrlState).toBe("/tests?provider=aws&status=passed&page=2&peek=null");
  await expect.poll(readTableMountToken).toBe("tests-list-close");
  await expect(row1Link).toBeFocused();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);

  // Direct deep-link / cross-page arrival into a peek falls back to replace on Escape and Close, staying on /tests.
  await page.goto("/tests?provider=aws&status=passed&page=2&peek=test%3Aaws.rule-31");
  await expect(page.getByRole("dialog", { name: "AWS control test 31" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(readFilteredUrlState).toBe("/tests?provider=aws&status=passed&page=2&peek=null");
  await expect(row1Link).toBeVisible();

  await page.goto("/tests?provider=aws&status=passed&page=2&peek=test%3Aaws.rule-31");
  const deepPeek = page.getByRole("dialog", { name: "AWS control test 31" });
  await expect(deepPeek).toBeVisible();
  await deepPeek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect.poll(readFilteredUrlState).toBe("/tests?provider=aws&status=passed&page=2&peek=null");
  await expect(row1Link).toBeVisible();
});

test("shows Test not found without stale summary facts when opening a peek returns 404", async ({ page }) => {
  await mockCatalog(page, operator, [github, google]);
  await page.route("**/api/test-catalog/github.change-approval*", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/tests?show=all");
  await openGroup(page, "Disabled", 1);
  await resultGroup(page, "Failed").getByRole("link", { name: "Change approval" }).click();

  const peek = page.getByRole("dialog", { name: "Change approval" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "Test not found" })).toBeVisible();
  await expect(peek.getByRole("term")).toHaveCount(0);
  await expect(peek.getByText("Enabled", { exact: true })).toHaveCount(0);
  await expect(peek.getByText("northwind/payments-api")).toHaveCount(0);
  await expect(peek.getByRole("heading", { name: "Latest runs" })).toHaveCount(0);
  await expect(peek.getByRole("heading", { name: "Record sections" })).toHaveCount(0);
  await expect(peek.getByRole("link", { name: "Open full record" })).toHaveCount(0);

  // Stepping to an available test clears the unavailable state and loads normally.
  await peek.getByRole("button", { name: "Next", exact: true }).click();
  const googlePeek = page.getByRole("dialog", { name: "Super admin 2-Step Verification" });
  await expect(googlePeek).toBeVisible();
  await expect(googlePeek.getByRole("heading", { name: "Latest runs" })).toBeVisible();
  await expect(googlePeek.getByRole("heading", { name: "Test not found" })).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("a peek link to a test the catalog does not list opens the peek with its not-found line", async ({ page }) => {
  await mockCatalog(page, operator, [github, google]);

  await page.goto("/tests?show=all&peek=test%3Anot-a-test");
  const peek = page.getByRole("dialog", { name: "Test", exact: true });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "Test not found" })).toBeVisible();
  await expect(resultGroup(page, "Failed")).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page).not.toHaveURL(/peek=/);
});

test("omits stepping controls when a deep-linked test is not on the visible catalog page", async ({ page }) => {
  const awsSecond: Entry = {
    ...awsRootMfa,
    ruleId: "aws.s3-block-public",
    title: "AWS S3 account block public access",
    version: "aws.s3-block-public@1",
  };
  await mockCatalog(page, operator, [github, awsRootMfa, awsSecond]);

  await page.goto("/tests?provider=aws&peek=test%3Agithub.change-approval");
  const peek = page.getByRole("dialog", { name: "Change approval" });
  await expect(peek).toBeVisible();
  await expect(resultGroup(page, "Passed").locator("tbody tr")).toHaveCount(2);
  await expect(peek.getByRole("button", { name: "Previous", exact: true })).toHaveCount(0);
  await expect(peek.getByRole("button", { name: "Next", exact: true })).toHaveCount(0);
});

test("keeps the active tab in the URL across reload, shows a one-sentence description in the record body with full text in Details, and preserves catalog filters in the breadcrumb", async ({ page }) => {
  const twoSentenceGithub: Entry = {
    ...github,
    versions: [{
      ...changeApproval,
      checks: "Checks independent review on every merged pull request. Dismissed reviews and missing permissions are reported separately.",
    }],
  };
  const setting: Detail["settings"][number] = {
    key: "resolution_days",
    label: "Days to resolve",
    description: "How many days an issue may stay open.",
    kind: "days",
    control: "days",
    nameHint: "",
    current: { state: "unset" },
    default: null,
    setBy: null,
    setAt: null,
  };
  await mockCatalog(page, operator, [twoSentenceGithub, awsRootMfa], "not_adopted", {
    [twoSentenceGithub.ruleId]: [setting],
  });

  await page.goto("/tests?provider=github");
  const testsTable = resultGroup(page, "Failed");
  await testsTable.getByRole("link", { name: "Change approval" }).click();
  await page.getByRole("dialog", { name: "Change approval" }).getByRole("link", { name: "Open full record" }).click();

  await expect(page).toHaveURL(/rule=github\.change-approval/);
  await expect(page).toHaveURL(/provider=github/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  const recordRegion = page.getByRole("region", { name: "Change approval", exact: true });
  await expect(header).not.toContainText("Checks independent review on every merged pull request.");
  await expect(recordRegion).toContainText("Checks independent review on every merged pull request.");
  await expect(recordRegion).not.toContainText("Dismissed reviews and missing permissions");

  await expect(page.getByRole("tab", { name: /^Runs 3$/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Settings 1$/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Mappings 5$/ })).toBeVisible();
  await expect(page.getByRole("tab", { name: /^Versions 1$/ })).toBeVisible();

  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page).toHaveURL(/tab=details/);
  await expect(page.getByText(/Dismissed reviews and missing permissions/)).toBeVisible();

  await page.reload();
  await expect(page).toHaveURL(/tab=details/);
  await expect(page.getByText(/Dismissed reviews and missing permissions/)).toBeVisible();

  await page.getByRole("tab", { name: /^Versions 1$/ }).click();
  await expect(page).toHaveURL(/tab=versions/);
  await page.reload();
  await expect(page.getByRole("heading", { name: /Version 1/, level: 2 })).toBeVisible();

  const breadcrumb = page.getByRole("navigation", { name: "Test navigation" }).getByRole("link", { name: "Tests", exact: true });
  await expect(breadcrumb).toHaveAttribute("href", "/tests?provider=github");
  await breadcrumb.click();
  await expect(page).toHaveURL(/\/tests\?provider=github$/);
  await expect(testsTable.getByRole("link", { name: "Change approval" })).toBeVisible();
  await expect(page.getByText("Root user MFA")).toHaveCount(0);
});

test(
  "a test record's sections are tabs that each name the panel they show, and on a phone every section stays a tab",
  { tag: "@narrow" },
  async ({ page }) => {
    const setting: Detail["settings"][number] = {
      key: "resolution_days",
      label: "Days to resolve",
      description: "How many days an issue may stay open.",
      kind: "days",
      control: "days",
      nameHint: "",
      current: { state: "unset" },
      default: null,
      setBy: null,
      setAt: null,
    };
    await mockCatalog(page, operator, [github, google], "not_adopted", { [github.ruleId]: [setting] });
    await page.goto("/tests?rule=github.change-approval");
    await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();

    const tablist = page.getByRole("tablist", { name: "Test sections", exact: true });
    await expect(tablist.getByRole("tab")).toHaveCount(6);
    await expectSelectedTabPanel(page, "Test sections", /^Runs\b/);

    await tablist.getByRole("tab", { name: /^Versions\b/ }).click();
    await expect(page).toHaveURL(/tab=versions/);
    await expectSelectedTabPanel(page, "Test sections", /^Versions\b/);
    await expect(page.getByRole("tabpanel").getByRole("heading", { name: /Version 1/, level: 2 })).toBeVisible();

    // On a phone the strip scrolls rather than folding sections into a More menu, and the chosen section is in view,
    // also when the page opens on it (0.95: a subpixel of the last tab may sit past the strip's edge).
    await expect(tablist.locator("..").getByRole("button", { name: /^More\b/ })).toHaveCount(0);
    const last = tablist.getByRole("tab").last();
    await last.click();
    await expect(last).toHaveAttribute("aria-selected", "true");
    await expect(last).toBeInViewport({ ratio: 0.95 });
    await page.reload();
    await expect(tablist.getByRole("tab").last()).toHaveAttribute("aria-selected", "true");
    await expect(tablist.getByRole("tab").last()).toBeInViewport({ ratio: 0.95 });
  },
);

test("a test version leaves out a condition it has no text for, and draws no conditions list when it has none", async ({ page }) => {
  const noChecks: Entry = {
    ...github,
    versions: [
      { ...changeApproval, checks: "" },
      { version: "github.change-approval@0", checks: "", passesWhen: "", failsWhen: "", insufficientWhen: "" },
    ],
  };
  await mockCatalog(page, operator, [noChecks, google]);

  await page.goto("/tests?rule=github.change-approval&tab=versions");
  const current = page.getByRole("region", { name: /^Version 1\b/ });
  await expect(current.getByRole("term").filter({ hasText: /^Passes when$/ })).toHaveCount(1);
  await expect(current.getByRole("term").filter({ hasText: /^Fails when$/ })).toHaveCount(1);
  await expect(current.getByRole("term").filter({ hasText: /^Insufficient evidence when$/ })).toHaveCount(1);
  await expect(current.getByRole("term").filter({ hasText: /^What it checks$/ })).toHaveCount(0);

  const earlier = page.getByRole("region", { name: "Version 0", exact: true });
  await expect(earlier).toBeVisible();
  await expect(earlier.getByRole("term")).toHaveCount(0);
});

test("shows Retry when loading tests fails and loads the catalog on retry", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], nextAfter: null, total: 0 } }));
  let failedOnce = false;
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => {
    if (!failedOnce) {
      failedOnce = true;
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({ json: catalog(operator, [github, google]) });
  });

  await page.goto("/tests");
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await retry.click();
  await expect(resultGroup(page, "Failed").getByRole("link", { name: "Change approval" })).toBeVisible();
});

test("pages a test record's runs forward and backward, scopes paging errors to the Runs tab, and retries cleanly", async ({ page }) => {
  const page1Runs = [
    run(184, "github-approval-6a1f", "failed", "2026-12-02T09:00:00Z"),
    run(183, "github-approval-5e02", "passed", "2026-12-02T08:40:00Z"),
  ];
  const page2Runs = [
    run(179, "github-approval-10b4", "passed", "2026-11-30T09:00:00Z"),
    run(178, "github-approval-09a1", "failed", "2026-11-29T09:00:00Z"),
  ];
  const requestedCursors: (string | null)[] = [];
  let failForward = true;
  let failBackward = false;

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog\/github\.change-approval(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    requestedCursors.push(after);
    if (after === "cursor-page-2") {
      if (failForward) return route.fulfill({ status: 500, json: { error: "unavailable" } });
      return route.fulfill({ json: { ...detail(operator, github), runs: page2Runs, nextAfter: null } });
    }
    if (failBackward) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { ...detail(operator, github), runs: page1Runs, nextAfter: "cursor-page-2" } });
  });

  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("tab", { name: /^Runs 2\+$/ })).toBeVisible();

  const runsSection = page.getByRole("region", { name: "Runs" });
  const runPages = runsSection.getByRole("navigation", { name: "Run pages" });
  const next = runPages.getByRole("button", { name: "Next page" });
  const previous = runPages.getByRole("button", { name: "Previous page" });

  await expect(runsSection.getByRole("link", { name: "Pull request #184" })).toBeVisible();
  await expect(runsSection.getByRole("link", { name: "Pull request #179" })).toHaveCount(0);
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  // Forward paging failure stays scoped to the Runs tab and does not leak onto other tabs.
  await next.click();
  const forwardAlert = runsSection.getByRole("alert");
  await expect(forwardAlert).toBeVisible();
  await expect(forwardAlert).toContainText(/older runs/i);
  await expect(runsSection.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(runsSection.getByRole("link", { name: "Pull request #184" })).toBeVisible();

  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await page.getByRole("tab", { name: /^Mappings\b/ }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);

  await page.getByRole("tab", { name: /^Runs\b/ }).click();
  await expect(runsSection.getByRole("alert")).toBeVisible();

  // Retrying forward paging clears the error and loads page 2 runs.
  failForward = false;
  await runsSection.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(runsSection.getByRole("link", { name: "Pull request #179" })).toBeVisible();
  await expect(runsSection.getByRole("link", { name: "Pull request #184" })).toHaveCount(0);
  await expect(previous).toBeEnabled();
  await expect(next).toBeDisabled();
  expect(requestedCursors.filter((cursor) => cursor === "cursor-page-2")).toHaveLength(2);

  // Backward paging failure uses an accurate title (not "older runs") and stays scoped to Runs.
  failBackward = true;
  await previous.click();
  const backwardAlert = runsSection.getByRole("alert");
  await expect(backwardAlert).toBeVisible();
  await expect(backwardAlert).not.toContainText(/older runs/i);
  await expect(backwardAlert).toContainText(/newer runs/i);
  await expect(runsSection.getByRole("link", { name: "Pull request #179" })).toBeVisible();

  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await page.getByRole("tab", { name: /^Runs\b/ }).click();
  await expect(runsSection.getByRole("alert")).toBeVisible();

  // Retrying backward paging returns to page 1 cleanly.
  failBackward = false;
  await runsSection.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(runsSection.getByRole("link", { name: "Pull request #184" })).toBeVisible();
  await expect(runsSection.getByRole("link", { name: "Pull request #179" })).toHaveCount(0);
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  // Clean Next -> Previous traversal without errors.
  await next.click();
  await expect(runsSection.getByRole("link", { name: "Pull request #179" })).toBeVisible();
  await previous.click();
  await expect(runsSection.getByRole("link", { name: "Pull request #184" })).toBeVisible();
});

test("a people-joins test shows API setupNote and setup guide links for admins, and makes zero /api/people-joins requests for reviewer, non-admin operator, and demo sessions", async ({ page }) => {
  const peopleJoinsGuideHref = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#people-joins-setup";
  const setupNote = "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.";
  const peopleJoinsDisabled: Entry = {
    ruleId: "people-joins-background-check-before-start",
    title: "Pre-employment screening before start",
    provider: "people_joins",
    version: "people-joins-background-check-before-start@1",
    permissions: ["HR people roster", "Pre-employment screening import"],
    resourceScope: "Recent joiners on the composed HR people roster.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC1.4", title: "Commitment to competence" },
    ],
    howToFix: "Upload a complete screening export and run the people-joins checks.",
    versions: [{
      version: "people-joins-background-check-before-start@1",
      checks: "Checks that every recent joiner completed pre-employment screening with an accepted outcome before starting.",
      passesWhen: "Every recent joiner has an accepted pre-employment screening completed on or before their start date.",
      failsWhen: "A recent joiner has a rejected or late screening, or is unmatched within tolerance.",
      insufficientWhen: "The HR roster or screening import is missing, incomplete, or required test settings are unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const peopleJoinsNeverRun: Entry = {
    ...peopleJoinsDisabled,
    connectorHealth: "configured",
    state: "never_run",
  };
  const statusFor = (access: WorkspaceAccess): PeopleJoinsStatus => ({
    access,
    health: "not_configured",
    hrRosterSources: null,
    connectedHrProviders: [],
    latestScreeningImport: null,
    latestTrainingImport: null,
    apiTrainingSnapshots: [],
    latestRun: null,
    importsAfterLatestRun: [],
    setupNote,
  });

  // 1. Admin operator: disabled state shows setupNote and #people-joins-setup link in list, peek, Runs tab, and Details tab.
  let adminReads = 0;
  await mockCatalog(page, operator, [github, peopleJoinsDisabled]);
  await page.route(/\/api\/people-joins$/, (route) => {
    adminReads += 1;
    return route.fulfill({ json: statusFor(operator) });
  });

  await page.goto("/tests?show=all");
  await openGroup(page, "Disabled", 1);
  const testsTable = resultGroup(page, "Disabled");
  const peopleJoinsRow = testsTable.getByRole("row").filter({
    has: page.getByRole("link", { name: peopleJoinsDisabled.title }),
  });
  await expect(peopleJoinsRow).toContainText("Needs HR roster and imports");
  await expect(peopleJoinsRow).not.toContainText("People joins is not connected");

  await testsTable.getByRole("link", { name: peopleJoinsDisabled.title }).click();
  const peek = page.getByRole("dialog", { name: peopleJoinsDisabled.title });
  await expect(peek).toBeVisible();
  await expect(peek.getByText(setupNote, { exact: true })).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", peopleJoinsGuideHref);
  await expect(peek.locator('a[href="/connectors"]')).toHaveCount(0);

  await peek.getByRole("link", { name: "Open full record" }).click();
  await expect(page).toHaveURL(/rule=people-joins-background-check-before-start/);
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: "Add an HR roster and import records to run this test", level: 2 })).toBeVisible();
  await expect(main.getByText(setupNote, { exact: true })).toBeVisible();
  await expect(main.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", peopleJoinsGuideHref);
  await expect(main.locator('a[href="/connectors"]')).toHaveCount(0);

  await page.getByRole("tab", { name: "Details", exact: true }).click();
  const setupDetail = main.getByRole("term").filter({ hasText: /^Setup$/ }).locator("+ dd");
  await expect(setupDetail).toHaveCount(1);
  await expect(setupDetail).toHaveText(setupNote);
  await expect(main.getByText(setupNote, { exact: true })).toHaveCount(1);
  expect(adminReads).toBeGreaterThan(0);

  // 2. Admin operator: never_run state renders API setupNote on Runs and Details tabs, and the Runs tab and the peek link
  //    People joins, where the checks run, since nothing else on them does.
  await page.unrouteAll({ behavior: "wait" });
  await mockCatalog(page, operator, [github, peopleJoinsNeverRun]);
  await page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: statusFor(operator) }));
  await page.goto("/tests?rule=people-joins-background-check-before-start");
  await expect(main.getByRole("heading", { name: "No runs yet", level: 2 })).toBeVisible();
  await expect(main.getByText(setupNote, { exact: true })).toBeVisible();
  await expect(main.getByRole("link", { name: "Open People joins" })).toHaveAttribute("href", "/people-joins");
  await expect(main.getByRole("link", { name: "Open setup guide" })).toHaveCount(0);
  await expect(main.locator('a[href="/connectors"]')).toHaveCount(0);
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(main.getByRole("term").filter({ hasText: /^Setup$/ }).locator("+ dd")).toHaveText(setupNote);
  await page.goto("/tests");
  await openGroup(page, "Not run", 1);
  await resultGroup(page, "Not run").getByRole("link", { name: peopleJoinsNeverRun.title }).click();
  const neverRunPeek = page.getByRole("dialog", { name: peopleJoinsNeverRun.title });
  await expect(neverRunPeek.getByText(setupNote, { exact: true })).toBeVisible();
  await expect(neverRunPeek.getByRole("link", { name: "Open People joins" })).toHaveAttribute("href", "/people-joins");
  await expect(neverRunPeek.getByRole("link", { name: "Open setup guide" })).toHaveCount(0);

  // 3. Reviewer and non-admin operator: test opens cleanly with fallback guidance and makes ZERO /api/people-joins requests.
  const controlOwner = {
    ...operator,
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  } satisfies WorkspaceAccess;
  for (const [label, access] of [["reviewer", reviewer], ["non-admin operator", controlOwner]] as const) {
    await page.unrouteAll({ behavior: "wait" });
    let forbiddenReads = 0;
    await mockCatalog(page, access, [peopleJoinsDisabled]);
    await page.route(/\/api\/people-joins$/, (route) => {
      forbiddenReads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/tests?show=all");
    await resultGroup(page, "Disabled").getByRole("link", { name: peopleJoinsDisabled.title }).click();
    const rolePeek = page.getByRole("dialog", { name: peopleJoinsDisabled.title });
    await expect(rolePeek, label).toBeVisible();
    await expect(rolePeek.getByRole("link", { name: "Open setup guide" }), label).toHaveAttribute("href", peopleJoinsGuideHref);
    await expect(rolePeek.locator('a[href="/connectors"]'), label).toHaveCount(0);
    await expect(rolePeek.getByText(setupNote, { exact: true }), label).toHaveCount(0);

    await rolePeek.getByRole("link", { name: "Open full record" }).click();
    await expect(main.getByRole("heading", { name: "Add an HR roster and import records to run this test", level: 2 }), label).toBeVisible();
    await expect(main.getByRole("link", { name: "Open setup guide" }), label).toHaveAttribute("href", peopleJoinsGuideHref);
    await expect(main.locator('a[href="/connectors"]'), label).toHaveCount(0);
    await expect(main.getByText(setupNote, { exact: true }), label).toHaveCount(0);

    await page.getByRole("tab", { name: "Details", exact: true }).click();
    await expect(main.getByRole("term").filter({ hasText: /^Setup$/ }), label).toHaveCount(0);
    expect(forbiddenReads, label).toBe(0);
  }

  // 4. Demo session: makes ZERO /api/people-joins requests.
  const demoOperator = { workspaceId: "demo", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
  await page.unrouteAll({ behavior: "wait" });
  let demoReads = 0;
  await mockCatalog(page, demoOperator, [peopleJoinsDisabled]);
  await page.route(/\/api\/people-joins$/, (route) => {
    demoReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/tests?rule=people-joins-background-check-before-start");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(demoReads).toBe(0);
});

test("a screenless connector other than people joins shows its own disconnected state on Tests without HR roster text or people-joins requests", async ({ page }) => {
  const sophosDisabled: Entry = {
    ruleId: "sophos-central-sensor-coverage",
    title: "Sophos Central endpoint protection coverage of managed computers",
    provider: "sophos_central",
    version: "sophos-central-sensor-coverage@1",
    permissions: ["Service Principal Read-Only"],
    resourceScope: "Managed computers matched against one Sophos Central tenant.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC6.8", title: "Controls to prevent or detect malicious software" },
    ],
    howToFix: "Install the Sophos Central endpoint agent and configure API credentials.",
    versions: [{
      version: "sophos-central-sensor-coverage@1",
      checks: "Lists every endpoint in the Sophos Central tenant and joins them against the workspace device roster.",
      passesWhen: "Every in-scope managed computer matches a healthy Sophos Central endpoint within the configured window.",
      failsWhen: "An in-scope managed computer has no sensor, a stale sensor, or an unhealthy sensor.",
      insufficientWhen: "The listing or device roster is unreadable or required test settings are unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const snowflakeDisabled: Entry = {
    ruleId: "snowflake.users-mfa-or-sso",
    title: "Every active Snowflake user has MFA or single sign-on",
    provider: "snowflake",
    version: "snowflake.users-mfa-or-sso@1",
    permissions: ["SNOWFLAKE.SECURITY_VIEWER", "SNOWFLAKE.GOVERNANCE_VIEWER", "SNOWFLAKE.OBJECT_VIEWER"],
    resourceScope: "Active human users in one Snowflake account.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC6.1", title: "Logical access security software, infrastructure, and architectures" },
    ],
    howToFix: "Enforce MFA or SSO authentication policies for active Snowflake users.",
    versions: [{
      version: "snowflake.users-mfa-or-sso@1",
      checks: "Lists active human users in Snowflake ACCOUNT_USAGE and verifies MFA or SSO authentication.",
      passesWhen: "Every active human Snowflake user has MFA enrolled or authenticates via SSO.",
      failsWhen: "An active human Snowflake user authenticates with password only and lacks MFA.",
      insufficientWhen: "ACCOUNT_USAGE views are unreadable or Snowflake is unavailable.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const tenableDisabled: Entry = {
    ruleId: "tenable-vm.assets-scanned",
    title: "In-scope assets recently scanned by Tenable VM",
    provider: "tenable_vm",
    version: "tenable-vm.assets-scanned@1",
    permissions: ["Basic [16] with Can View on All Assets", "Can View [16] on Scans"],
    resourceScope: "In-scope hosts, network devices, containers, and cloud assets in Tenable VM.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC7.1", title: "Detection and monitoring procedures for infrastructure and software" },
    ],
    howToFix: "Onboard every in-scope asset to Tenable VM and configure API credentials.",
    versions: [{
      version: "tenable-vm.assets-scanned@1",
      checks: "Checks that every in-scope asset is present in Tenable VM and was scanned within scan_window_days.",
      passesWhen: "Asset export completed cleanly and every in-scope asset was scanned within scan_window_days.",
      failsWhen: "At least one in-scope asset is missing, never scanned, or stale.",
      insufficientWhen: "Tenable VM credentials are unreadable or refused, or scan_window_days is unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const qualysDisabled: Entry = {
    ruleId: "qualys-vmdr.hosts-scanned",
    title: "In-scope hosts recently scanned by Qualys VMDR",
    provider: "qualys_vmdr",
    version: "qualys-vmdr.hosts-scanned@1",
    permissions: ["Reader (API access; never Auditor)"],
    resourceScope: "In-scope hosts discovered by Qualys VMDR on the configured regional platform.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC7.1", title: "Detection and monitoring procedures for infrastructure and software" },
    ],
    howToFix: "Onboard every in-scope host into Qualys VMDR and configure Reader API credentials.",
    versions: [{
      version: "qualys-vmdr.hosts-scanned@1",
      checks: "Checks that every in-scope host is known to Qualys VMDR and was scanned within scan_window_days.",
      passesWhen: "Host inventory completed cleanly and every in-scope host was scanned within scan_window_days.",
      failsWhen: "At least one in-scope host is missing, never scanned, or stale.",
      insufficientWhen: "Qualys VMDR credentials are unreadable or refused, or scan_window_days is unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const peopleJoinsDisabled: Entry = {
    ruleId: "people-joins-background-check-before-start",
    title: "Pre-employment screening before start",
    provider: "people_joins",
    version: "people-joins-background-check-before-start@1",
    permissions: ["HR people roster", "Pre-employment screening import"],
    resourceScope: "Recent joiners on the composed HR people roster.",
    cadence: { kind: "on_request" },
    requirements: [
      { ...soc2, identifier: "CC1.4", title: "Commitment to competence" },
    ],
    howToFix: "Upload a complete screening export and run the people-joins checks.",
    versions: [{
      version: "people-joins-background-check-before-start@1",
      checks: "Checks that every recent joiner completed pre-employment screening before starting.",
      passesWhen: "Every recent joiner has an accepted screening completed on or before start date.",
      failsWhen: "A recent joiner has a rejected or late screening.",
      insufficientWhen: "The HR roster or screening import is missing or incomplete.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };

  let peopleJoinsReads = 0;
  await mockCatalog(page, operator, [sophosDisabled, snowflakeDisabled, tenableDisabled, qualysDisabled, peopleJoinsDisabled]);
  await page.route(/\/api\/people-joins$/, (route) => {
    peopleJoinsReads += 1;
    return route.fulfill({ status: 500, json: { error: "unexpected_call" } });
  });

  const screenlessCases = [
    { entry: sophosDisabled, label: "Sophos Central" },
    { entry: snowflakeDisabled, label: "Snowflake" },
    { entry: tenableDisabled, label: "Tenable VM" },
    { entry: qualysDisabled, label: "Qualys VMDR" },
  ];

  await page.goto("/tests?show=all");
  const testsTable = resultGroup(page, "Disabled");
  for (const { entry, label } of screenlessCases) {
    const row = testsTable.getByRole("row").filter({
      has: page.getByRole("link", { name: entry.title }),
    });
    await expect(row).toContainText(`${label} is not connected`);
    await expect(row).not.toContainText("Needs HR roster and imports");
  }

  const peopleJoinsRow = testsTable.getByRole("row").filter({
    has: page.getByRole("link", { name: peopleJoinsDisabled.title }),
  });
  await expect(peopleJoinsRow).toContainText("Needs HR roster and imports");

  const main = page.getByRole("main");
  for (const [index, { entry, label }] of screenlessCases.entries()) {
    if (index > 0) await page.goto("/tests?show=all");
    await testsTable.getByRole("link", { name: entry.title }).click();
    const peek = page.getByRole("dialog", { name: entry.title });
    await expect(peek).toBeVisible();
    await expect(peek).toContainText("Not connected");
    await expect(peek).toContainText(`Runs appear here once ${label} is connected and collects its first result.`);
    await expect(peek).not.toContainText("Needs HR roster and imports");

    await peek.getByRole("link", { name: "Open full record" }).click();
    await expect(main.getByRole("heading", { name: `Connect ${label} to run this test`, level: 2 })).toBeVisible();
    await expect(main).not.toContainText("Needs HR roster and imports");
  }
  expect(peopleJoinsReads).toBe(0);
});

const priyaPerson = { id: "priya-shah", displayName: "Priya Shah", active: true };
const samPerson = { id: "sam-reyes", displayName: "Sam Reyes", active: true };
const ownedByControl: NonNullable<Entry["owner"]> = {
  person: priyaPerson, source: "control", control: { controlId: "12", title: "Independent change approval" },
  chosenBy: null, chosenAt: null,
};

test("a test's owner shows on its row and narrows the list, and an operator changes it on the test's page", async ({ page }) => {
  const owned: Entry = { ...github, owner: ownedByControl };
  const chosenAws: Entry = {
    ...awsRootMfa,
    owner: { person: samPerson, source: "chosen", control: null, chosenBy: priyaPerson, chosenAt: "2026-12-10T09:00:00Z" },
  };
  await mockCatalog(page, operator, [owned, google, chosenAws]);
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [[priyaPerson.id, priyaPerson.displayName], [samPerson.id, samPerson.displayName]]),
  }));
  const writes: unknown[] = [];
  await page.route("**/api/test-catalog/github.change-approval/owner", (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    const body = route.request().postDataJSON() as { ownerMemberId: string | null };
    writes.push(body);
    const owner = body.ownerMemberId === null
      ? ownedByControl
      : { ...ownedByControl, person: samPerson, source: "chosen", chosenBy: priyaPerson, chosenAt: "2026-12-15T10:00:00Z" };
    return route.fulfill({ json: { access: operator, ruleId: github.ruleId, owner } });
  });

  await page.goto("/tests");
  await expect(resultGroup(page, "Failed").getByRole("row").filter({ hasText: "Change approval" })).toContainText("Priya Shah");
  await openGroup(page, "Passed", 1);
  const passed = resultGroup(page, "Passed");
  await expect(passed.getByRole("row").filter({ hasText: "Root user MFA" })).toContainText("Sam Reyes");

  await (await revealFilterCombobox(page, "Owner")).click();
  await page.getByRole("option", { name: "Sam Reyes", exact: true }).click();
  await expect(page).toHaveURL(/owner=sam-reyes/);
  await expect(passed.getByRole("link", { name: "Root user MFA" })).toBeVisible();
  await expect(page.getByText("Change approval")).toHaveCount(0);
  await page.reload();
  await expect(passed.getByRole("link", { name: "Root user MFA" })).toBeVisible();
  await expect(page.getByText("Change approval")).toHaveCount(0);

  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("link", { name: "Independent change approval" }).first()).toBeVisible();
  await expect(page.getByText("Owner of Independent change approval")).toBeVisible();
  await expect(page.getByRole("button", { name: "Use the control's owner" })).toHaveCount(0);
  await page.getByRole("combobox", { name: "Owner: Priya Shah" }).click();
  await page.getByRole("option", { name: /^Sam Reyes/ }).click();
  await expect.poll(() => writes).toEqual([{ ownerMemberId: "sam-reyes" }]);
  await expect(page.getByRole("combobox", { name: "Owner: Sam Reyes" })).toBeVisible();
  await expect(page.getByText("Chosen by Priya Shah")).toBeVisible();

  await page.getByRole("button", { name: "Use the control's owner" }).click();
  await expect.poll(() => writes).toEqual([{ ownerMemberId: "sam-reyes" }, { ownerMemberId: null }]);
  await expect(page.getByRole("combobox", { name: "Owner: Priya Shah" })).toBeVisible();
  await expect(page.getByText("Owner of Independent change approval")).toBeVisible();
});

test("a test nobody owns says so on its page, and a reviewer reads no owner", async ({ page }) => {
  await mockCatalog(page, operator, [github]);
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [[priyaPerson.id, priyaPerson.displayName]]),
  }));
  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("combobox", { name: "Owner: No owner" })).toBeVisible();
  await expect(page.getByText("No control names this test")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Owner", exact: true })).toHaveCount(0);

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockCatalog(page, reviewer, [github]);
  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  await expect(page.getByText("No control names this test")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Owner/ })).toHaveCount(0);
});
