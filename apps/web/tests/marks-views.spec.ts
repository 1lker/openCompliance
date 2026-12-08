import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { routeChecks } from "./support/checkRoutes";
import { connector, routeInventory } from "./support/connectorInventory";
import { reportOf, routeRepositories } from "./support/githubRepositories";
import { expectLevelWithFirstLine, expectMarked, manifestForm, markOf, setAppearance, type Appearance } from "./support/marks";
import {
  approvalControl, custom, mockControlMappings, mockPacks, mockRequirements, mockSession, mockStarterLibrary, operator, soc2,
} from "./support/marksViews";
import { mockTestCatalog } from "./support/testCatalog";

/**
 * Each screen with a framework or a connector on it draws its mark before the name, in each appearance. The form of
 * each mark is the manifest's decision for that id (`manifestForm`), so an owner's file added or withdrawn there
 * changes no screen's spec.
 */
const form = {
  soc2: manifestForm("framework", "aicpa-soc2-security"),
  iso27001: manifestForm("framework", "iso-iec-27001"),
  gdpr: manifestForm("framework", "eu-gdpr"),
  github: manifestForm("connector", "github"),
  googleWorkspace: manifestForm("connector", "google_workspace"),
  okta: manifestForm("connector", "okta"),
  jumpcloud: manifestForm("connector", "jumpcloud"),
  prowler: manifestForm("scanner", "prowler"),
};
const modes: Appearance[] = ["light", "dark"];

async function visit(page: Page, mode: Appearance, path: string) {
  await setAppearance(page, mode);
  await page.goto(path);
}

for (const mode of modes) {
  test.describe(`${mode} mode`, { tag: "@matrix" }, () => {
    test.beforeEach(async ({ page }) => mockSession(page));

    test("a framework's requirement view shows its mark before the title, and the connector's mark before the connector that would test it", async ({ page }) => {
      await mockPacks(page);
      await mockRequirements(page);
      await mockConnectorCoverage(page);
      await visit(page, mode, "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.32");
      await expectMarked(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001" }), form.iso27001, "lg");
      await expectLevelWithFirstLine(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001" }));

      const tests = page.getByRole("region", { name: "Automated tests" });
      await expect(tests.getByText("Change approval", { exact: false })).toBeVisible();
      await expectMarked(tests.getByRole("link", { name: "GitHub" }), form.github);
    });

    test("connector coverage marks its frameworks and connectors, and the peek marks the connector it opens", async ({ page }) => {
      await mockConnectorCoverage(page);
      await visit(page, mode, "/connector-coverage");
      const frameworks = page.getByRole("region", { name: "Frameworks" });
      await expectMarked(frameworks.getByRole("link", { name: "SOC 2 Security (Common Criteria)" }), form.soc2);
      await expectLevelWithFirstLine(frameworks.getByRole("link", { name: "SOC 2 Security (Common Criteria)" }));
      await expectMarked(frameworks.getByRole("link", { name: "ISO/IEC 27001" }), form.iso27001);
      await expectMarked(frameworks.getByRole("link", { name: "GDPR" }), form.gdpr);
      const connectors = page.getByRole("table", { name: "Connectors" });
      await expectMarked(connectors.getByRole("link", { name: "GitHub" }), form.github);
      await expectMarked(connectors.getByRole("link", { name: "Google Workspace" }), form.googleWorkspace);

      await page.goto("/connector-coverage?connector=github");
      await expectMarked(page.getByRole("dialog", { name: "GitHub" }).getByRole("heading", { name: "GitHub" }).locator(".oc-mark-name"), form.github, "lg");
      await expectLevelWithFirstLine(page.getByRole("dialog", { name: "GitHub" }).getByRole("heading", { name: "GitHub" }).locator(".oc-mark-name"));
      await page.goto("/connector-coverage?connector=google_workspace");
      await expectMarked(page.getByRole("dialog", { name: "Google Workspace" }).getByRole("heading", { name: "Google Workspace" }).locator(".oc-mark-name"), form.googleWorkspace, "lg");
    });

    test("the test catalog marks every test and unknown rule with its connector, and a test record marks its heading", async ({ page }) => {
      await mockTestCatalog(page);
      await visit(page, mode, "/?view=tests");
      await expectMarked(page.getByRole("link", { name: "Change approval" }), form.github);
      await expectMarked(page.getByRole("link", { name: "Super admin 2-Step Verification" }), form.googleWorkspace);
      await expectMarked(page.getByText("github.retired-branch-protection", { exact: true }), form.github);

      await page.goto("/?view=tests&rule=github.change-approval");
      await expectMarked(page.getByRole("heading", { level: 1, name: "Change approval" }), form.github, "lg");
      await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
      await expectMarked(page.getByRole("heading", { level: 1, name: "Super admin 2-Step Verification" }), form.googleWorkspace, "lg");
    });

    test("each connector screen marks its title with the mark the manifest decides for it", async ({ page }) => {
      await routeRepositories(page, () => reportOf([]));
      await routeChecks(page, (route) => route.fulfill({ json: { checks: [], access: null } }));
      await page.route("**/api/connectors/github", (route) => route.fulfill({
        json: { workspaceId: operator.workspaceId, memberId: operator.memberId, configured: true, repository: "northwind/payments-api" },
      }));
      await visit(page, mode, "/github");
      await expectMarked(page.getByRole("heading", { level: 1, name: "GitHub connection" }), form.github, "lg");
      await expectLevelWithFirstLine(page.getByRole("heading", { level: 1, name: "GitHub connection" }));

      const others = [
        ["/google-workspace", "Google Workspace", "google_workspace"], ["/google-cloud", "Google Cloud", "google_cloud"], ["/slack", "Slack", "slack"],
        ["/email-domains", "Email domains", "email_domain"], ["/azure", "Azure", "azure"], ["/aws", "AWS", "aws"],
        ["/entra", "Microsoft Entra ID", "entra"], ["/okta", "Okta", "okta"], ["/rippling", "Rippling", "rippling"],
        ["/jumpcloud", "JumpCloud", "jumpcloud"],
        ["/supabase", "Supabase", "supabase"], ["/vercel", "Vercel", "vercel"],
        ["/cloudflare", "Cloudflare", "cloudflare"], ["/netlify", "Netlify", "netlify"],
        ["/heroku", "Heroku", "heroku"], ["/render", "Render", "render"], ["/digitalocean", "DigitalOcean", "digitalocean"],
        ["/mongodb-atlas", "MongoDB Atlas", "mongodb_atlas"],
        ["/intune", "Microsoft Intune", "intune"], ["/jamf-pro", "Jamf Pro", "jamf_pro"],
        ["/azure-devops", "Azure DevOps", "azure_devops"], ["/bitbucket", "Bitbucket Cloud", "bitbucket"], ["/gitlab", "GitLab", "gitlab"],
        ["/crowdstrike-falcon", "CrowdStrike Falcon", "crowdstrike_falcon"],
        ["/microsoft-defender-endpoint", "Microsoft Defender for Endpoint", "microsoft_defender_endpoint"],
      ] as const;
      for (const [path, title, provider] of others) {
        await page.goto(path);
        await expectMarked(page.getByRole("heading", { level: 1, name: title }), manifestForm("connector", provider), "lg");
        await expectLevelWithFirstLine(page.getByRole("heading", { level: 1, name: title }));
      }
    });

    test("the Prowler scans register and scan record mark their headings with the official Prowler mark", async ({ page }) => {
      const scanSummary = {
        id: "77",
        sourceDigest: `sha256:${"ab".repeat(32)}`,
        sourceSizeBytes: 12_345,
        fileName: "aws-prod-2026-12-08.ocsf.json",
        scannerVersion: "5.54.0",
        ocsfSchemaVersion: "1.5.0",
        accountId: "111122223333",
        accountSource: "prowler_settings",
        observedFrom: "2026-12-08T08:00:00Z",
        observedAt: "2026-12-08T08:15:00Z",
        findingCount: 1,
        passedCount: 1,
        failedCount: 0,
        mutedCount: 0,
        insufficientEvidenceCount: 0,
        expectedChecks: [],
        expectedRegions: [],
        expectedServices: [],
        importedByMemberId: operator.memberId,
        importedAt: "2026-12-08T08:20:00Z",
        isLatestByObservationTime: true,
        supersededByScanId: null,
      };
      await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => route.fulfill({
        json: {
          access: operator,
          settings: {
            expectedAccountId: "111122223333",
            accountSource: "prowler_settings",
            configuredAwsConnectorAccountId: null,
            declaredAccountId: "111122223333",
            accountLocked: false,
            expectedChecks: [],
            expectedRegions: [],
            expectedServices: [],
            updatedByMemberId: operator.memberId,
            updatedAt: "2026-12-08T08:00:00Z",
          },
          supportedVersionRange: "5.51.0..=5.54.0",
          supportedReleases: [],
        },
      }));
      await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => route.fulfill({
        json: { access: operator, imports: [scanSummary], nextAfter: null },
      }));
      await page.route(/\/api\/prowler-imports\/77$/, (route) => route.fulfill({
        json: {
          access: operator,
          import: scanSummary,
          scopeAssessments: [],
          frameworkSuggestions: { total: 0, pending: 0, confirmed: 0, dismissed: 0 },
        },
      }));
      await page.route(/\/api\/prowler-imports\/catalog(?:\?|$)/, (route) => route.fulfill({
        json: {
          access: operator,
          version: "5.54.0",
          supportedVersionRange: "5.51.0..=5.54.0",
          supportedReleases: [],
          checks: [],
          services: [],
        },
      }));
      await page.route(/\/api\/prowler-imports\/77\/findings(?:\?|$)/, (route) => route.fulfill({
        json: { access: operator, findings: [], nextAfter: null },
      }));
      await page.route(/\/api\/prowler-imports\/77\/framework-suggestions(?:\?|$)/, (route) => route.fulfill({
        json: { access: operator, suggestions: [], nextAfter: null },
      }));

      await visit(page, mode, "/prowler-scans");
      const registerHeading = page.getByRole("heading", { level: 1, name: "Prowler scans" });
      await expectMarked(registerHeading, form.prowler, "lg");
      await expectLevelWithFirstLine(registerHeading);
      await expect(markOf(registerHeading).locator("img:visible")).toHaveAttribute("data-appearance", mode);

      await page.goto("/prowler-scans/77");
      const recordHeading = page.getByRole("heading", { level: 1, name: scanSummary.fileName });
      await expectMarked(recordHeading, form.prowler, "lg");
      await expectLevelWithFirstLine(recordHeading);
      await expect(markOf(recordHeading).locator("img:visible")).toHaveAttribute("data-appearance", mode);
    });

    test("the starter controls drawer and its review mark each framework, and a name stays what the checkbox is called", async ({ page }) => {
      await mockStarterLibrary(page);
      await visit(page, mode, "/?view=frameworks");
      await page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) }).getByRole("button", { name: "Add starter controls" }).click();
      const drawer = page.getByRole("dialog", { name: "Add starter controls" });
      const frameworks = drawer.getByRole("group", { name: "Frameworks" });
      const nameOf = (scope: Locator, name: string) => scope.locator(".oc-mark-name").filter({ hasText: new RegExp(`^${name}$`) });
      await expectMarked(nameOf(frameworks, "SOC 2 Security"), form.soc2);
      await expectMarked(nameOf(frameworks, "ISO/IEC 27001"), form.iso27001);
      await expectMarked(nameOf(frameworks, "GDPR"), form.gdpr);
      await expect(frameworks.getByRole("checkbox", { name: "SOC 2 Security", exact: true })).toBeChecked();

      await drawer.getByRole("button", { name: "Continue" }).click();
      await drawer.getByRole("button", { name: "Continue" }).click();
      await drawer.getByRole("button", { name: "Create 2 controls" }).click();
      const review = drawer.getByRole("region", { name: "Requirements with a control" });
      await expectMarked(nameOf(review, "SOC 2 Security"), form.soc2);
      await expectMarked(nameOf(review, "ISO/IEC 27001"), form.iso27001);
    });

    test("a control's framework references mark each pack, and its automated test marks the connector", async ({ page }) => {
      await mockControlMappings(page);
      await mockTestCatalog(page);
      await visit(page, mode, "/controls/12?tab=mappings");
      const references = page.getByRole("region", { name: "Framework references", exact: true });
      await expectMarked(references.getByText("SOC 2 Security (Common Criteria)", { exact: true }), form.soc2);
      await expectMarked(references.getByText(custom.name, { exact: true }), "fallback");

      await page.goto(`/controls/${approvalControl.id}?tab=details`);
      const rule = page.getByRole("region", { name: approvalControl.title, exact: true }).getByRole("region", { name: "Automated test" });
      await expectMarked(rule.getByRole("link", { name: "Change approval" }), form.github);
    });

    test("the connector peek marks each framework its tests support and its manual requirements belong to", async ({ page }) => {
      await mockConnectorCoverage(page);
      await visit(page, mode, "/connector-coverage?connector=github");
      const drawer = page.getByRole("dialog", { name: "GitHub" });
      for (const [name, expected] of [["SOC 2 Security (Common Criteria)", form.soc2], ["ISO/IEC 27001", form.iso27001]] as const) {
        const lines = drawer.getByText(name, { exact: true });
        // Once under the test's `Supports`, once under what stays manual without the connector.
        await expect(lines).toHaveCount(2);
        for (const line of await lines.all()) await expectMarked(line, expected);
      }
    });

    test("a test record's mappings mark each requirement's framework", async ({ page }) => {
      await mockTestCatalog(page);
      await visit(page, mode, "/?view=tests&rule=github.change-approval");
      await page.getByRole("button", { name: /^Mappings\b/ }).click();
      const requirements = page.getByRole("region", { name: "Requirements it can support" });
      for (const [name, expected] of [["SOC 2 Security (Common Criteria)", form.soc2], ["ISO/IEC 27001", form.iso27001]] as const) {
        const rows = requirements.getByText(name, { exact: true });
        await expect(rows.first()).toBeVisible();
        for (const row of await rows.all()) await expectMarked(row, expected);
      }
    });

    test("a connector's validation result marks its heading", async ({ page }) => {
      await routeInventory(page, operator, () => [connector("github"), connector("google_workspace")]);
      await page.route("**/api/connectors/inventory/github/validate", (route) => route.fulfill({
        json: { access: operator, connector: connector("github"), resources: [{ resource: "example/dispatch", reachable: true, problem: null, missingPermissions: [] }] },
      }));
      await visit(page, mode, "/?view=connectors");
      await page.getByRole("button", { name: "Validate GitHub" }).click();
      await expectMarked(page.getByRole("heading", { level: 2, name: "GitHub validation" }), form.github, "lg");
    });

    test("the connectors table marks each provider as the manifest decides", async ({ page }) => {
      await routeInventory(page, operator, () => [
        connector("github"), connector("google_workspace"), connector("okta", { resources: ["northwind.okta.com"] }),
        connector("jumpcloud", { resources: ["jumpcloud"] }),
      ]);
      await visit(page, mode, "/?view=connectors");
      const table = page.getByRole("table", { name: "Connectors" });
      await expectMarked(table.getByText("GitHub", { exact: true }), form.github);
      await expectMarked(table.getByText("Google Workspace", { exact: true }), form.googleWorkspace);
      await expectMarked(table.getByText("Okta", { exact: true }), form.okta);
      await expectMarked(table.getByText("JumpCloud", { exact: true }), form.jumpcloud);
    });

    test("the frameworks list marks each pack as the manifest decides, a custom one with the neutral tile", async ({ page }) => {
      await mockPacks(page);
      await visit(page, mode, "/?view=frameworks");
      const table = page.getByRole("table");
      await expectMarked(table.getByText(soc2.name, { exact: true }), form.soc2);
      await expectMarked(table.getByRole("link", { name: custom.name }), "fallback");
    });
  });
}
