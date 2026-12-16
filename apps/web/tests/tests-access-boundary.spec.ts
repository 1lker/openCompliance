import { expect, test } from "@playwright/test";
import { showSection } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];
type CustomDetail = components["schemas"]["CustomRuleDetail"];

const administrator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "control_owner"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const controlOwner = {
  workspaceId: "northwind",
  memberId: "alex-chen",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;

const reviewer = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
} satisfies WorkspaceAccess;

const disabledWithRuns: Entry = {
  ruleId: "github.change-approval",
  title: "Change approval",
  provider: "github",
  version: "github.change-approval@1",
  permissions: ["pull_requests:read"],
  resourceScope: "Merged pull requests in the repository the GitHub connection is set up for.",
  cadence: { kind: "on_request" },
  requirements: [
    { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017", identifier: "CC8.1", title: "Authorising and testing changes" },
    { framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022", identifier: "A.8.32", title: "Change management" },
  ],
  howToFix: "Require an approving review from someone other than the author before merging.",
  versions: [{
    version: "github.change-approval@1",
    checks: "Every merged pull request was approved by someone other than its author.",
    passesWhen: "An independent reviewer approves the final head before merge.",
    failsWhen: "The pull request was merged without independent approval.",
    insufficientWhen: "Reviews could not be read in full.",
  }],
  connectorHealth: "not_configured",
  state: "disabled",
  scopes: [],
};

function ruleDetail(access: WorkspaceAccess): Detail {
  return {
    access,
    entry: disabledWithRuns,
    settings: [],
    runs: [{
      checkId: "github-approval-6a1f",
      title: "Change approval",
      pullRequest: 184,
      ruleVersion: disabledWithRuns.version,
      versionKnown: true,
      targetName: "northwind/payments-api",
      result: "passed",
      checkedAt: "2026-12-02T09:00:00Z",
      coverage: "complete",
      coverageReasons: [],
    }],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
  };
}

function customRuleDetail(access: WorkspaceAccess): CustomDetail {
  return {
    access,
    entry: {
      rule: {
        id: "backups.restore-tested",
        title: "Backup restore test",
        description: "Verifies automated restore drills.",
        passesWhen: "Restore completes cleanly.",
        failsWhen: "Restore fails or exceeds the recovery window.",
        cadenceHours: 168,
        createdBy: { id: "priya-shah", displayName: "Priya Shah" },
        createdAt: "2026-12-01T09:00:00Z",
        version: 1,
        retirement: null,
      },
      state: "not_reported",
      latestReportedAt: null,
      results: { subjects: 0, passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0 },
    },
    results: [],
    controls: [],
    nextAfter: null,
  };
}

test("disabled test with runs links to connector setup only for members with connector access, and non-managers never query framework packs", async ({ page }) => {
  for (const [access, expectsSetupLink, expectsPackRead] of [
    [administrator, true, true],
    [controlOwner, false, false],
    [reviewer, false, false],
  ] as const) {
    let packReads = 0;
    await page.unrouteAll({ behavior: "wait" });
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => {
      packReads += 1;
      return route.fulfill({
        json: {
          access,
          packs: [{
            origin: "shipped",
            framework: "aicpa-soc2-security",
            edition: "2017",
            name: "SOC 2 Security (Common Criteria)",
            active: true,
            requirementCount: 1,
            mappedRequirementCount: 1,
            readiness: null,
          }, {
            origin: "shipped",
            framework: "eu-gdpr",
            edition: "2016/679",
            name: "GDPR",
            active: true,
            requirementCount: 1,
            mappedRequirementCount: 0,
            readiness: null,
          }],
          nextBefore: null,
        },
      });
    });
    await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
      route.fulfill({ json: { access, entries: [disabledWithRuns], unknown: [] } }));
    await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
      route.fulfill({ json: { access, rules: [], nextAfter: null, total: 0 } }));
    await page.route(/\/api\/test-catalog\/github\.change-approval(?:\?|$)/, (route) =>
      route.fulfill({ json: ruleDetail(access) }));
    await page.route(/\/api\/custom-rules\/backups\.restore-tested(?:\?|$)/, (route) =>
      route.fulfill({ json: customRuleDetail(access) }));
    await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
      route.fulfill({ json: { access, engagements: [], nextAfter: null } }));

    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await page.goto("/tests?show=all");
    const changeApprovalLink = page.getByRole("table", { name: "Disabled", exact: true }).getByRole("link", { name: "Change approval" });
    await expect(changeApprovalLink).toBeVisible();

    await changeApprovalLink.click();
    const peek = page.getByRole("dialog", { name: "Change approval" });
    await expect(peek).toBeVisible();
    await expect(peek.getByRole("link", { name: "Open full record" })).toBeVisible();
    const peekSetupLink = peek.getByRole("link", { name: "Connect GitHub" });
    if (expectsSetupLink) {
      await expect(peekSetupLink).toHaveAttribute("href", "/github");
    } else {
      await expect(peekSetupLink).toHaveCount(0);
    }

    if (expectsPackRead) {
      await showSection(nav, "Program");
      await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
      await expect.poll(() => packReads).toBe(1);
    } else {
      expect(packReads).toBe(0);
    }

    packReads = 0;
    await page.goto("/tests?rule=github.change-approval");
    await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
    const setupLink = page.getByRole("link", { name: "Connect GitHub" });
    if (expectsSetupLink) {
      await expect(setupLink).toHaveAttribute("href", "/github");
    } else {
      await expect(setupLink).toHaveCount(0);
    }

    if (expectsPackRead) {
      await showSection(nav, "Program");
      await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
      await expect.poll(() => packReads).toBe(1);
    } else {
      expect(packReads).toBe(0);
    }

    packReads = 0;
    await page.goto("/tests?custom=backups.restore-tested");
    await expect(page.getByRole("heading", { name: "Backup restore test", level: 1 })).toBeVisible();
    if (expectsPackRead) {
      await showSection(nav, "Program");
      await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
      await expect.poll(() => packReads).toBe(1);
    } else {
      expect(packReads).toBe(0);
    }
  }
});
