import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { routeChecks } from "./support/checkRoutes";
import { connector, routeInventory } from "./support/connectorInventory";
import { reportOf, routeRepositories } from "./support/githubRepositories";
import { expectLevelWithFirstLine, expectMarked, setAppearance, type Appearance } from "./support/marks";
import {
  approvalControl, custom, mockControlMappings, mockPacks, mockRequirements, mockSession, mockStarterLibrary, operator, soc2,
} from "./support/marksViews";
import { mockTestCatalog } from "./support/testCatalog";

/** Each screen with a framework or a connector on it draws its mark before the name, in each appearance. */
const modes: Appearance[] = ["light", "dark"];

async function visit(page: Page, mode: Appearance, path: string) {
  await setAppearance(page, mode);
  await page.goto(path);
}

for (const mode of modes) {
  test.describe(`${mode} mode`, () => {
    test.beforeEach(async ({ page }) => mockSession(page));

    test("a framework's requirement view shows its monogram before the title, and GitHub's file before the connector that would test it", async ({ page }) => {
      await mockPacks(page);
      await mockRequirements(page);
      await mockConnectorCoverage(page);
      await visit(page, mode, "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.32");
      await expectMarked(page.getByRole("heading", { level: 2, name: "ISO/IEC 27001" }), "monogram", "lg");
      await expectLevelWithFirstLine(page.getByRole("heading", { level: 2, name: "ISO/IEC 27001" }));

      const tests = page.getByRole("region", { name: "Automated tests" });
      await expect(tests.getByText("Change approval", { exact: false })).toBeVisible();
      await expectMarked(tests.getByRole("link", { name: "GitHub" }), "file");
    });

    test("connector coverage marks its frameworks and connectors, and the peek marks the connector it opens", async ({ page }) => {
      await mockConnectorCoverage(page);
      await visit(page, mode, "/connector-coverage");
      const frameworks = page.getByRole("region", { name: "Frameworks" });
      await expectMarked(frameworks.getByRole("link", { name: "SOC 2 Security (Common Criteria)" }), "monogram");
      await expectLevelWithFirstLine(frameworks.getByRole("link", { name: "SOC 2 Security (Common Criteria)" }));
      await expectMarked(frameworks.getByRole("link", { name: "ISO/IEC 27001" }), "monogram");
      await expectMarked(frameworks.getByRole("link", { name: "GDPR" }), "monogram");
      const connectors = page.getByRole("table", { name: "Connectors" });
      await expectMarked(connectors.getByRole("link", { name: "GitHub" }), "file");
      await expectMarked(connectors.getByRole("link", { name: "Google Workspace" }), "tile");

      await page.goto("/connector-coverage?connector=github");
      await expectMarked(page.getByRole("dialog", { name: "GitHub" }).getByRole("heading", { name: "GitHub" }).locator(".oc-mark-name"), "file", "lg");
      await expectLevelWithFirstLine(page.getByRole("dialog", { name: "GitHub" }).getByRole("heading", { name: "GitHub" }).locator(".oc-mark-name"));
      await page.goto("/connector-coverage?connector=google_workspace");
      await expectMarked(page.getByRole("dialog", { name: "Google Workspace" }).getByRole("heading", { name: "Google Workspace" }).locator(".oc-mark-name"), "tile", "lg");
    });

    test("the test catalog marks every test and unknown rule with its connector, and a test record marks its heading", async ({ page }) => {
      await mockTestCatalog(page);
      await visit(page, mode, "/?view=tests");
      await expectMarked(page.getByRole("link", { name: "Change approval" }), "file");
      await expectMarked(page.getByRole("link", { name: "Super admin 2-Step Verification" }), "tile");
      await expectMarked(page.getByText("github.retired-branch-protection", { exact: true }), "file");

      await page.goto("/?view=tests&rule=github.change-approval");
      await expectMarked(page.getByRole("heading", { level: 2, name: "Change approval" }), "file", "lg");
      await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
      await expectMarked(page.getByRole("heading", { level: 2, name: "Super admin 2-Step Verification" }), "tile", "lg");
    });

    test("each connector screen marks its title: GitHub with its file, the others with their tile", async ({ page }) => {
      await routeRepositories(page, () => reportOf([]));
      await routeChecks(page, (route) => route.fulfill({ json: { checks: [], access: null } }));
      await page.route("**/api/connectors/github", (route) => route.fulfill({
        json: { workspaceId: operator.workspaceId, memberId: operator.memberId, configured: true, repository: "northwind/payments-api" },
      }));
      await visit(page, mode, "/github");
      await expectMarked(page.getByRole("heading", { level: 1, name: "GitHub connection" }), "file", "lg");
      await expectLevelWithFirstLine(page.getByRole("heading", { level: 1, name: "GitHub connection" }));

      const others = [
        ["/google-workspace", "Google Workspace"], ["/google-cloud", "Google Cloud"], ["/slack", "Slack"],
        ["/email-domains", "Email domains"], ["/azure", "Azure connection"], ["/aws", "AWS account"],
      ] as const;
      for (const [path, title] of others) {
        await page.goto(path);
        await expectMarked(page.getByRole("heading", { level: 1, name: title }), "tile", "lg");
        await expectLevelWithFirstLine(page.getByRole("heading", { level: 1, name: title }));
      }
    });

    test("the starter controls drawer and its review mark each framework, and a name stays what the checkbox is called", async ({ page }) => {
      await mockStarterLibrary(page);
      await visit(page, mode, "/?view=frameworks");
      await page.locator("header.workspace-page-header").getByRole("button", { name: "Add starter controls" }).click();
      const drawer = page.getByRole("dialog", { name: "Add starter controls" });
      const frameworks = drawer.getByRole("group", { name: "Frameworks" });
      const nameOf = (scope: Locator, name: string) => scope.locator(".oc-mark-name").filter({ hasText: new RegExp(`^${name}$`) });
      await expectMarked(nameOf(frameworks, "SOC 2 Security"), "monogram");
      await expectMarked(nameOf(frameworks, "ISO/IEC 27001"), "monogram");
      await expectMarked(nameOf(frameworks, "GDPR"), "monogram");
      await expect(frameworks.getByRole("checkbox", { name: "SOC 2 Security", exact: true })).toBeChecked();

      await drawer.getByRole("button", { name: "Continue" }).click();
      await drawer.getByRole("button", { name: "Continue" }).click();
      await drawer.getByRole("button", { name: "Create 2 controls" }).click();
      const review = drawer.getByRole("region", { name: "Requirements with a control" });
      await expectMarked(nameOf(review, "SOC 2 Security"), "monogram");
      await expectMarked(nameOf(review, "ISO/IEC 27001"), "monogram");
    });

    test("a control's framework references mark each pack, and its automated test marks the connector", async ({ page }) => {
      await mockControlMappings(page);
      await mockTestCatalog(page);
      await visit(page, mode, "/?view=controls");
      await page.getByRole("button", { name: "Review production changes", exact: true }).click();
      await page.getByRole("button", { name: "View framework references" }).click();
      const references = page.getByRole("region", { name: "Framework references", exact: true });
      await expectMarked(references.getByText("SOC 2 Security (Common Criteria)", { exact: true }), "monogram");
      await expectMarked(references.getByText(custom.name, { exact: true }), "fallback");

      await page.getByRole("button", { name: approvalControl.title, exact: true }).click();
      const rule = page.getByRole("region", { name: approvalControl.title, exact: true }).getByRole("region", { name: "Automated test" });
      await expectMarked(rule.getByRole("link", { name: "Change approval" }), "file");
    });

    test("the connector peek marks each framework its tests support and its manual requirements belong to", async ({ page }) => {
      await mockConnectorCoverage(page);
      await visit(page, mode, "/connector-coverage?connector=github");
      const drawer = page.getByRole("dialog", { name: "GitHub" });
      for (const name of ["SOC 2 Security (Common Criteria)", "ISO/IEC 27001"]) {
        const lines = drawer.getByText(name, { exact: true });
        // Once under the test's `Supports`, once under what stays manual without the connector.
        await expect(lines).toHaveCount(2);
        for (const line of await lines.all()) await expectMarked(line, "monogram");
      }
    });

    test("the tests list marks each framework a test supports, and a test record's mappings mark each requirement's framework", async ({ page }) => {
      await mockTestCatalog(page);
      await visit(page, mode, "/?view=tests");
      if ((page.viewportSize()?.width ?? 0) >= 1024) {
        const supports = page.getByRole("row").filter({ hasText: "Change approval" }).getByText("SOC 2 Security (Common Criteria)", { exact: true });
        await expectMarked(supports, "monogram");
      }

      await page.goto("/?view=tests&rule=github.change-approval");
      await page.getByRole("button", { name: "Mappings", exact: true }).click();
      const requirements = page.getByRole("region", { name: "Requirements it can support" });
      for (const name of ["SOC 2 Security (Common Criteria)", "ISO/IEC 27001"]) {
        const rows = requirements.getByText(name, { exact: true });
        await expect(rows.first()).toBeVisible();
        for (const row of await rows.all()) await expectMarked(row, "monogram");
      }
    });

    test("a connector's validation result marks its heading", async ({ page }) => {
      await routeInventory(page, operator, () => [connector("github"), connector("google_workspace")]);
      await page.route("**/api/connectors/inventory/github/validate", (route) => route.fulfill({
        json: { access: operator, connector: connector("github"), resources: [{ resource: "example/dispatch", reachable: true, problem: null, missingPermissions: [] }] },
      }));
      await visit(page, mode, "/?view=connectors");
      await page.getByRole("button", { name: "Validate GitHub" }).click();
      await expectMarked(page.getByRole("heading", { level: 2, name: "GitHub validation" }), "file", "lg");
    });

    test("the connectors table marks each provider by the owner's decision, or by our tile", async ({ page }) => {
      await routeInventory(page, operator, () => [connector("github"), connector("google_workspace")]);
      await visit(page, mode, "/?view=connectors");
      const table = page.getByRole("table", { name: "Connectors" });
      await expectMarked(table.getByText("GitHub", { exact: true }), "file");
      await expectMarked(table.getByText("Google Workspace", { exact: true }), "tile");
    });

    test("the frameworks list marks each pack: the shipped ones with their monogram, a custom one with the neutral tile", async ({ page }) => {
      await mockPacks(page);
      await visit(page, mode, "/?view=frameworks");
      const table = page.getByRole("table");
      await expectMarked(table.getByText(soc2.name, { exact: true }), "monogram");
      await expectMarked(table.getByRole("link", { name: custom.name }), "fallback");
    });
  });
}
