import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { createElement, type ReactElement, type ReactNode } from "react";
import { viewPaths } from "../src/routes/paths";
import { arrangeActions, PageHeaderMenu, type ActionNode } from "../src/ui/pageHeaderActions";
import { connector, routeInventory } from "./support/connectorInventory";
import { mockNotificationChoices } from "./support/notificationChoices";
import {
  connections, emailDomains, evidenceChecks, googleWorkspace, mockOperatorWorkspace, operator, peopleJoins, routeOpenedCheck,
} from "./support/headerViews";

/** DESIGN.md 4.8: the side rail shows from 1024 px. */
const NAV_RAIL_MIN_WIDTH = 1024;

type ViewCase = {
  name: string;
  path: string;
  /** The page title, where the view's name is not the title. */
  title?: string;
  /** The one primary action the view's header shows (DESIGN.md 4.6), or none. */
  primary?: string;
  /** Every action the header shows, in order: the secondary, the view's menu, then the primary last; absent when the view's header has none. */
  actions?: string[];
  /** The data this state of the view reads, over the workspace every view shares. */
  mock?: (page: Page) => Promise<unknown>;
};

async function signedInWithShared(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

/** An external tester: the workspace's own session replies, and the list of findings assigned to nobody yet. */
async function signedInAsTester(page: Page) {
  const tester = { workspaceId: operator.workspaceId, memberId: "lena-fischer", role: "tester" } satisfies WorkspaceAccess;
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  await page.route(/\/api\/external-findings(?:\?|$)/, (route) => route.fulfill({ json: { access: tester, findings: [], nextAfter: null } }));
}

/**
 * The operator's views and the state each one is measured in (DESIGN.md 4.6): the one primary action its header shows,
 * and the secondary actions beside it. A view whose rows carry their own action has none. Every view reads valid data
 * and draws its loaded body: a register with no records, a connection that is set up or not.
 */
const operatorViews: ViewCase[] = [
  { name: "Home", path: viewPaths.overview, title: "Home" },
  { name: "My work", path: viewPaths["my-work"], actions: ["New task"] },
  { name: "Controls", path: viewPaths.controls, primary: "New control" },
  { name: "Risk register", path: viewPaths["risk-register"], title: "Risks", primary: "Add risk" },
  { name: "Incidents", path: viewPaths.incidents, primary: "Record incident", actions: ["More incident actions", "Record incident"] },
  { name: "Program scope", path: viewPaths["program-scope"], primary: "Add scope entry" },
  {
    name: "Statement of Applicability",
    path: `${viewPaths.frameworks}?pack=shipped%2Faicpa-soc2-security%2F2017&tab=applicability`,
    title: "SOC 2 · Security",
    primary: "New statement",
    mock: (page) => page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: {
        access: operator,
        packs: [{
          origin: "shipped",
          framework: "aicpa-soc2-security",
          edition: "2017",
          name: "SOC 2 Security",
          sourceNote: "",
          licenceNote: "",
          requirementCount: 1,
          mappedRequirementCount: 0,
          active: true,
          activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T09:00:00Z" },
          recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T09:00:00Z" },
        }],
      },
    })),
  },
  {
    name: "Policies", path: viewPaths.policies, primary: "New policy", actions: ["Start from template", "More policy actions", "New policy"],
  },
  { name: "Audit engagements", path: viewPaths.engagements, title: "Audits", primary: "New engagement" },
  { name: "External findings", path: viewPaths.findings, title: "Audits", primary: "New finding" },
  { name: "External findings, as a tester", path: viewPaths.findings, title: "External findings", mock: signedInAsTester },
  {
    name: "Internal audits", path: viewPaths["internal-audits"], title: "Audits", primary: "Plan internal audit",
    actions: ["More internal audit actions", "Plan internal audit"],
  },
  { name: "Members", path: viewPaths.members, primary: "Add member" },
  { name: "API tokens", path: viewPaths["api-tokens"], primary: "Create API token" },
  {
    name: "Frameworks", path: viewPaths.frameworks, primary: "Add starter controls",
    actions: ["Import custom pack", "Add starter controls"],
  },
  {
    name: "Connectors", path: viewPaths.connectors, primary: "Validate GitHub",
    mock: (page) => routeInventory(page, operator, () => [connector("github")]),
  },
  { name: "Setup check", path: viewPaths["setup-check"], title: "Workspace" },
  { name: "Migrations", path: viewPaths.migrations, title: "Import", primary: "New import" },
  { name: "Trust Center", path: viewPaths["trust-center"], primary: "Publish document" },
  { name: "Activity", path: viewPaths.activity, title: "Activity log" },
  { name: "Tests", path: viewPaths.tests },
  // DESIGN.md 4.6 & G4-20: check export actions live inside CheckDetail's header beside Place legal hold.
  { name: "Evidence checks", path: viewPaths.evidence, title: "Evidence", actions: [] },
  {
    name: "Evidence check, opened", path: viewPaths.evidence, title: "Evidence", actions: [],
    mock: (page) => routeOpenedCheck(page, evidenceChecks.plain),
  },
  {
    name: "Evidence check with a verification bundle, opened", path: viewPaths.evidence, title: "Evidence",
    actions: [],
    mock: (page) => routeOpenedCheck(page, evidenceChecks.bundled),
  },
  {
    name: "Evidence documents", path: `${viewPaths.evidence}?section=documents`, title: "Evidence",
    primary: "Upload document",
  },
  { name: "GitHub, not set up", path: viewPaths.github, title: "GitHub", primary: "Create GitHub App" },
  {
    name: "AWS, connected", path: viewPaths.aws, title: "AWS",
    actions: ["Enable schedule", "Run again", "AWS connection actions"],
    mock: (page) => page.route(connections.aws.path, (route) => route.fulfill({ json: connections.aws.connected })),
  },
  {
    name: "Google Cloud, connected", path: viewPaths["google-cloud"], title: "Google Cloud",
    actions: ["Run again", "Google Cloud actions"],
    mock: (page) => page.route(connections.googleCloud.path, (route) => route.fulfill({ json: connections.googleCloud.connected })),
  },
  {
    name: "Slack, not connected", path: viewPaths.slack, title: "Slack",
    primary: "Connect Slack", actions: ["Slack connection actions", "Connect Slack"],
  },
  {
    name: "Slack, connected", path: viewPaths.slack, title: "Slack",
    actions: ["Run again", "Slack connection actions"],
    mock: (page) => page.route(connections.slack.path, (route) => route.fulfill({ json: connections.slack.connected })),
  },
  {
    name: "Azure, connected", path: viewPaths.azure, title: "Azure",
    actions: ["Run again", "Azure connection actions"],
    mock: (page) => page.route(connections.azure.path, (route) => route.fulfill({ json: connections.azure.connected })),
  },
  {
    name: "Azure, connected before its first run", path: viewPaths.azure, title: "Azure",
    actions: ["Run now", "Azure connection actions"],
    mock: (page) => page.route(connections.azure.path, (route) => route.fulfill({ json: connections.azure.neverRun })),
  },
  {
    name: "Email domains, none listed", path: viewPaths["email-domains"], title: "Email domains",
    actions: [],
  },
  {
    name: "Email domains, listed", path: viewPaths["email-domains"], title: "Email domains",
    actions: ["Run again", "Email domains actions"],
    mock: (page) => page.route(/\/api\/email-domains(?:\?|$)/, (route) => route.fulfill({ json: emailDomains.listed })),
  },
  {
    name: "People joins, before its first run", path: viewPaths["people-joins"], title: "People joins",
    primary: "Run now", actions: ["People joins actions", "Run now"],
  },
  {
    name: "People joins, after a run", path: viewPaths["people-joins"], title: "People joins",
    actions: ["Run again", "People joins actions"],
    mock: (page) => page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: peopleJoins.ran })),
  },
  {
    name: "Google Workspace, not connected", path: viewPaths["google-workspace"], title: "Google Workspace",
    primary: "Connect Google Workspace", actions: ["More Google Workspace actions", "Connect Google Workspace"],
    mock: async (page) => {
      await signedInWithShared(page);
      await routeInventory(page, operator, () => [connector("google_workspace")]);
    },
  },
  {
    name: "Google Workspace, connected", path: viewPaths["google-workspace"], title: "Google Workspace",
    actions: ["Run again", "More Google Workspace actions"],
    mock: async (page) => {
      await signedInWithShared(page);
      await routeInventory(page, operator, () => [connector("google_workspace")]);
      await page.route("**/api/connectors/google-workspace/status", (route) => route.fulfill({ json: googleWorkspace.connected.status }));
      await page.route("**/api/connectors/google-workspace/latest", (route) => route.fulfill({ json: googleWorkspace.connected.latest }));
    },
  },
  {
    name: "Microsoft Entra ID, connected", path: viewPaths.entra, title: "Microsoft Entra ID",
    actions: ["Run again", "Microsoft Entra ID connection actions"],
    mock: (page) => page.route(connections.entra.path, (route) => route.fulfill({ json: connections.entra.connected })),
  },
  {
    name: "Okta, connected", path: viewPaths.okta, title: "Okta",
    actions: ["Run again", "Okta connection actions"],
    mock: (page) => page.route(connections.okta.path, (route) => route.fulfill({ json: connections.okta.connected })),
  },
  {
    name: "Rippling, connected", path: viewPaths.rippling, title: "Rippling",
    actions: ["Run again", "Rippling connection actions"],
    mock: (page) => page.route(connections.rippling.path, (route) => route.fulfill({ json: connections.rippling.connected })),
  },
  {
    name: "JumpCloud, not connected", path: viewPaths.jumpcloud, title: "JumpCloud",
    primary: "Connect JumpCloud", actions: ["JumpCloud connection actions", "Connect JumpCloud"],
    mock: (page) => page.route(connections.jumpcloud.path, (route) => route.fulfill({ json: connections.jumpcloud.notConnected })),
  },
  {
    name: "JumpCloud, connected", path: viewPaths.jumpcloud, title: "JumpCloud",
    actions: ["Run again", "JumpCloud connection actions"],
    mock: (page) => page.route(connections.jumpcloud.path, (route) => route.fulfill({ json: connections.jumpcloud.connected })),
  },
  {
    name: "Supabase, connected", path: viewPaths.supabase, title: "Supabase",
    actions: ["Run again", "Supabase connection actions"],
    mock: (page) => page.route(connections.supabase.path, (route) => route.fulfill({ json: connections.supabase.connected })),
  },
  {
    name: "Vercel, connected", path: viewPaths.vercel, title: "Vercel",
    actions: ["Run again", "Vercel connection actions"],
    mock: (page) => page.route(connections.vercel.path, (route) => route.fulfill({ json: connections.vercel.connected })),
  },
  {
    name: "Cloudflare, connected", path: viewPaths.cloudflare, title: "Cloudflare",
    actions: ["Run again", "Cloudflare connection actions"],
    mock: (page) => page.route(connections.cloudflare.path, (route) => route.fulfill({ json: connections.cloudflare.connected })),
  },
  {
    name: "Netlify, connected", path: viewPaths.netlify, title: "Netlify",
    actions: ["Run again", "Netlify connection actions"],
    mock: (page) => page.route(connections.netlify.path, (route) => route.fulfill({ json: connections.netlify.connected })),
  },
  {
    name: "Heroku, connected", path: viewPaths.heroku, title: "Heroku",
    actions: ["Run again", "Heroku connection actions"],
    mock: (page) => page.route(connections.heroku.path, (route) => route.fulfill({ json: connections.heroku.connected })),
  },
  {
    name: "Render, connected", path: viewPaths.render, title: "Render",
    actions: ["Run again", "Render connection actions"],
    mock: (page) => page.route(connections.render.path, (route) => route.fulfill({ json: connections.render.connected })),
  },
  {
    name: "DigitalOcean, connected", path: viewPaths.digitalocean, title: "DigitalOcean",
    actions: ["Run again", "DigitalOcean connection actions"],
    mock: (page) => page.route(connections.digitalocean.path, (route) => route.fulfill({ json: connections.digitalocean.connected })),
  },
  {
    name: "MongoDB Atlas, connected", path: viewPaths["mongodb-atlas"], title: "MongoDB Atlas",
    actions: ["Run again", "MongoDB Atlas connection actions"],
    mock: (page) => page.route(connections.mongodbAtlas.path, (route) => route.fulfill({ json: connections.mongodbAtlas.connected })),
  },
  {
    name: "Microsoft Intune, connected", path: viewPaths.intune, title: "Microsoft Intune",
    actions: ["Run again", "Microsoft Intune connection actions"],
    mock: (page) => page.route(connections.intune.path, (route) => route.fulfill({ json: connections.intune.connected })),
  },
  {
    name: "Jamf Pro, connected", path: viewPaths["jamf-pro"], title: "Jamf Pro",
    actions: ["Run again", "Jamf Pro connection actions"],
    mock: (page) => page.route(connections.jamfPro.path, (route) => route.fulfill({ json: connections.jamfPro.connected })),
  },
  {
    name: "Kandji (Iru), connected", path: viewPaths.kandji, title: "Kandji (Iru)",
    actions: ["Run again", "Kandji (Iru) connection actions"],
    mock: (page) => page.route(connections.kandji.path, (route) => route.fulfill({ json: connections.kandji.connected })),
  },
  {
    name: "Azure DevOps, connected", path: viewPaths["azure-devops"], title: "Azure DevOps",
    actions: ["Run again", "Azure DevOps connection actions"],
    mock: async (page) => {
      await page.route(connections.azureDevOps.path, (route) => route.fulfill({ json: connections.azureDevOps.connected }));
      await page.route(connections.azureDevOps.rulePath, (route) => route.fulfill({ json: connections.azureDevOps.emergencyRule }));
    },
  },
  {
    name: "Bitbucket Cloud, connected", path: viewPaths.bitbucket, title: "Bitbucket Cloud",
    actions: ["Run again", "Bitbucket Cloud connection actions"],
    mock: async (page) => {
      await page.route(connections.bitbucket.path, (route) => route.fulfill({ json: connections.bitbucket.connected }));
      await page.route(connections.bitbucket.rulePath, (route) => route.fulfill({ json: connections.bitbucket.emergencyRule }));
    },
  },
  {
    name: "GitLab, connected", path: viewPaths.gitlab, title: "GitLab",
    actions: ["Run again", "GitLab connection actions"],
    mock: async (page) => {
      await page.route(connections.gitlab.path, (route) => route.fulfill({ json: connections.gitlab.connected }));
      await page.route(connections.gitlab.mergedMrRulePath, (route) => route.fulfill({ json: connections.gitlab.mergedMrRule }));
      await page.route(connections.gitlab.approvalRulePath, (route) => route.fulfill({ json: connections.gitlab.approvalRule }));
    },
  },
  {
    name: "CrowdStrike Falcon, connected", path: viewPaths["crowdstrike-falcon"], title: "CrowdStrike Falcon",
    actions: ["Run again", "CrowdStrike Falcon connection actions"],
    mock: (page) => page.route(connections.crowdstrikeFalcon.path, (route) => route.fulfill({ json: connections.crowdstrikeFalcon.connected })),
  },
  {
    name: "Microsoft Defender for Endpoint, connected", path: viewPaths["microsoft-defender-endpoint"], title: "Microsoft Defender for Endpoint",
    actions: ["Run again", "Microsoft Defender for Endpoint connection actions"],
    mock: (page) => page.route(connections.microsoftDefenderEndpoint.path, (route) => route.fulfill({ json: connections.microsoftDefenderEndpoint.connected })),
  },
  {
    name: "Datadog, connected", path: viewPaths.datadog, title: "Datadog",
    actions: ["Run again", "Datadog connection actions"],
    mock: (page) => page.route(connections.datadog.path, (route) => route.fulfill({ json: connections.datadog.connected })),
  },
  {
    name: "KnowBe4, connected", path: viewPaths.knowbe4, title: "KnowBe4",
    actions: ["Run again", "KnowBe4 connection actions"],
    mock: (page) => page.route(connections.knowbe4.path, (route) => route.fulfill({ json: connections.knowbe4.connected })),
  },
  {
    name: "1Password, connected", path: viewPaths.onepassword, title: "1Password",
    actions: ["Run again", "1Password connection actions"],
    mock: (page) => page.route(connections.onepassword.path, (route) => route.fulfill({ json: connections.onepassword.connected })),
  },
  {
    name: "PagerDuty, connected", path: viewPaths.pagerduty, title: "PagerDuty",
    actions: ["Run again", "PagerDuty connection actions"],
    mock: (page) => page.route(connections.pagerduty.path, (route) => route.fulfill({ json: connections.pagerduty.connected })),
  },
  {
    name: "BambooHR, connected", path: viewPaths.bamboohr, title: "BambooHR",
    actions: ["Run again", "BambooHR connection actions"],
    mock: (page) => page.route(connections.bamboohr.path, (route) => route.fulfill({ json: connections.bamboohr.connected })),
  },
  {
    name: "Deel, connected", path: viewPaths.deel, title: "Deel",
    actions: ["Run again", "Deel connection actions"],
    mock: (page) => page.route(connections.deel.path, (route) => route.fulfill({ json: connections.deel.connected })),
  },
  {
    name: "Jira Cloud, connected", path: viewPaths.jira, title: "Jira Cloud",
    actions: ["Run again", "Jira Cloud connection actions"],
    mock: (page) => page.route(connections.jira.path, (route) => route.fulfill({ json: connections.jira.connected })),
  },
  {
    name: "Linear, connected", path: viewPaths.linear, title: "Linear",
    actions: ["Run again", "Linear connection actions"],
    mock: (page) => page.route(connections.linear.path, (route) => route.fulfill({ json: connections.linear.connected })),
  },
  {
    name: "Snyk, connected", path: viewPaths.snyk, title: "Snyk",
    actions: ["Run again", "Snyk connection actions"],
    mock: (page) => page.route(connections.snyk.path, (route) => route.fulfill({ json: connections.snyk.connected })),
  },
  { name: "Vendors", path: viewPaths.vendors, primary: "Add vendor" },
  {
    name: "Changes",
    path: viewPaths.changes,
    primary: "New change",
    actions: ["Import CSV", "More change register actions", "New change"],
  },
  { name: "Data subject requests", path: viewPaths["data-subject-requests"], title: "Privacy", primary: "Log request" },
  {
    name: "Notifications", path: viewPaths.notifications, actions: ["Refresh", "Send test"],
    mock: (page) => mockNotificationChoices(page, () => operator),
  },
  { name: "Connector coverage", path: viewPaths["connector-coverage"] },
  {
    name: "Vulnerabilities",
    path: viewPaths.vulnerabilities,
    primary: "Add vulnerability",
    actions: ["More vulnerability register actions", "Add vulnerability"],
  },
  // With no AWS account set, Prowler scans shows its setup step in the page instead of a header action.
  { name: "Prowler scans", path: viewPaths["prowler-scans"] },
];

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

/** A control's box once it is on screen. Call `waitForPageSettled` first: a page still loading shows its skeleton. */
async function settledBox(locator: Locator) {
  let box = null as Awaited<ReturnType<Locator["boundingBox"]>>;
  await expect.poll(async () => (box = await locator.boundingBox()) !== null, { message: "box on screen" }).toBe(true);
  return box!;
}

/** The labels of the header's visible actions, in order; an icon-only one, such as the view's menu, by its accessible name. */
function actionLabels(header: Locator) {
  return header.locator("button, a[href]").evaluateAll((controls) => controls
    .filter((control) => !control.closest("nav") && control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.textContent?.trim() || (control.getAttribute("aria-label") ?? "")));
}

async function openNavigation(page: Page) {
  const nav = (page.viewportSize()?.width ?? 0) >= NAV_RAIL_MIN_WIDTH
    ? page.getByRole("navigation", { name: "Workspace navigation", exact: true })
    : (await navigationToggle(page).click(),
      page.getByRole("dialog", { name: "Navigation", exact: true }));
  await expect(nav.getByRole("group").getByRole("link").first()).toBeVisible();
  return nav;
}

const PENDING_STATUS = /^(?:Loading (?!the starter set)|Running the setup check)/;

async function waitForPageSettled(page: Page) {
  // A loading status is announced by its text; the role has no accessible name to filter by.
  // Restrict aria-busy and spinner checks to visible nodes so hidden loading states inside closed drawers are ignored.
  // A spinner is a progress bar without a value; a bar with a value (Home's setup progress) is content, not loading.
  await expect(page.getByRole("status").filter({ hasText: PENDING_STATUS })).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await expect(page.locator('[role="progressbar"]:not([aria-valuenow])').filter({ visible: true })).toHaveCount(0);
}

const VIEW_BATCH_SIZE = 10;

async function assertOperatorViewHeader(page: Page, view: ViewCase) {
  if (page.url() !== "about:blank") {
    await page.evaluate(() => {
      localStorage.clear();
      sessionStorage.clear();
    });
    await page.goto("about:blank");
  }
  await page.unrouteAll({ behavior: "ignoreErrors" });
  const { unanswered } = await mockOperatorWorkspace(page);
  await view.mock?.(page);
  await page.goto(view.path);
  const header = pageHeader(page);
  const heading = header.getByRole("heading", { level: 1 });
  await expect(heading, `${view.name} heading`).toBeVisible();
  if (view.title) await expect(heading, `${view.name} title`).toHaveText(view.title);
  await expect(page.getByRole("heading", { level: 1 }), `${view.name} single H1`).toHaveCount(1);
  await waitForPageSettled(page);

  // Poll header actions so lazy route chunks, follow-up queries, and PageHeaderActions portals finish committing.
  if (view.primary) await expect(header.getByRole("button", { name: view.primary, exact: true }), `${view.name} primary`).toBeVisible();
  if (view.actions) {
    await expect.poll(() => actionLabels(header), { message: `${view.name} header actions` }).toEqual(view.actions);
  }
  await waitForPageSettled(page);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ }), `${view.name} no alerts`).toHaveCount(0);
  expect(unanswered, `${view.name} reads only data this spec answers`).toEqual([]);
}

for (let start = 0; start < operatorViews.length; start += VIEW_BATCH_SIZE) {
  const batch = operatorViews.slice(start, start + VIEW_BATCH_SIZE);
  const first = batch[0]!.name;
  const last = batch.at(-1)!.name;
  test(`operator views ${start + 1}-${start + batch.length} (${first} through ${last}) open with the shared header and actions`, async ({ page }) => {
    for (const view of batch) {
      await assertOperatorViewHeader(page, view);
    }
  });
}

test("a framework's Applicability tab keeps the trail its Requirements tab shows, ending at Frameworks", async ({ page }) => {
  const view = operatorViews.find((candidate) => candidate.name === "Statement of Applicability")!;
  await assertOperatorViewHeader(page, view);
  const trail = page.getByRole("navigation", { name: "Framework navigation" });
  await expect(trail.getByRole("link", { name: "Frameworks", exact: true })).toBeVisible();
  await expect(trail.getByRole("link", { name: "SOC 2 · Security", exact: true })).toHaveCount(0);
});

test("the Frameworks header places Import custom pack and Add starter controls like every other page", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const width = page.viewportSize()?.width ?? 1440;
  await mockOperatorWorkspace(page);
  await page.goto(viewPaths.frameworks);
  const header = pageHeader(page);
  const title = header.getByRole("heading", { level: 1, name: "Frameworks", exact: true });
  const primary = header.getByRole("button", { name: "Add starter controls", exact: true });
  const menu = header.getByRole("button", { name: "More framework actions", exact: true });
  if (width >= 640) {
    await expect(primary).toBeVisible();
    // Measure once the framework list has loaded: before that the page shows its loading skeleton.
    await waitForPageSettled(page);
    const [titleBox, primaryBox] = await Promise.all([settledBox(title), settledBox(primary)]);
    await expect(menu, "no menu from 640 px up").toHaveCount(0);
    expect(await actionLabels(header.locator(".oc-header-actions")), "secondary, then the primary last").toEqual(["Import custom pack", "Add starter controls"]);
    expect(Math.abs((primaryBox.y + primaryBox.height / 2) - (titleBox.y + titleBox.height / 2)), "primary level with the title")
      .toBeLessThanOrEqual(titleBox.height);
    return;
  }
  // "Frameworks" and "Add starter controls" do not fit one 360 px line: both actions go into one "..." beside the
  // title, so the header keeps one line and the area tabs sit where the Applicability statements tab puts them.
  await expect(menu).toBeVisible();
  await waitForPageSettled(page);
  await expect(primary, "Add starter controls is a menu item, not a second line").toHaveCount(0);
  await expect(header.getByRole("button", { name: "Import custom pack", exact: true }), "Import custom pack is a menu item").toHaveCount(0);
  const [titleBox, menuBox] = await Promise.all([settledBox(title), settledBox(menu)]);
  expect(titleBox.height, "the title keeps one line").toBeLessThan(48);
  expect(Math.abs((menuBox.y + menuBox.height / 2) - (titleBox.y + titleBox.height / 2)), "menu level with the title")
    .toBeLessThanOrEqual(2);
  const tabs = page.getByRole("navigation", { name: "Frameworks sections", exact: true });
  const catalogueTabs = await settledBox(tabs);
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Add starter controls", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Import custom pack", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(menu).toBeFocused();
  // Closing a flow the "..." opened returns focus to the "...".
  await menu.click();
  await page.getByRole("menuitem", { name: "Add starter controls", exact: true }).click();
  const starter = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(starter).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(starter).toHaveCount(0);
  await expect(menu).toBeFocused();
  await tabs.getByRole("link", { name: "Applicability statements", exact: true }).click();
  await expect(header.getByRole("button", { name: "New statement", exact: true })).toBeVisible();
  await waitForPageSettled(page);
  const applicabilityTabs = await settledBox(tabs);
  expect(Math.abs(applicabilityTabs.y - catalogueTabs.y), "the area tabs stay put between All frameworks and Applicability statements")
    .toBeLessThanOrEqual(1);
});

test("at the default text size a header's primary sits on a line one title line tall, level with the title beside it", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const width = page.viewportSize()?.width ?? 1440;
  await mockOperatorWorkspace(page);
  // Audits: "New engagement" fits beside the title. Frameworks folds its primary into the "..." below 640 px.
  for (const view of [
    { path: viewPaths.engagements, title: "Audits", primary: "New engagement", besideTitle: true },
    ...(width >= 640 ? [{ path: viewPaths.frameworks, title: "Frameworks", primary: "Add starter controls", besideTitle: true }] : []),
  ]) {
    await page.goto(view.path);
    const header = pageHeader(page);
    const title = header.getByRole("heading", { level: 1, name: view.title, exact: true });
    const primary = header.getByRole("button", { name: view.primary, exact: true });
    await expect(primary).toBeVisible();
    await waitForPageSettled(page);
    const [headerBox, titleBox, primaryBox] = await Promise.all([header.boundingBox(), title.boundingBox(), primary.boundingBox()]);
    expect(headerBox && titleBox && primaryBox, `${view.title} header boxes`).toBeTruthy();
    const titleCentre = titleBox!.y + titleBox!.height / 2;
    const primaryCentre = primaryBox!.y + primaryBox!.height / 2;
    // The header ends half a title line under the primary's centre: its line is no taller than the title's, so the
    // content under the header does not move down.
    expect(Math.abs(headerBox!.y + headerBox!.height - primaryCentre - titleBox!.height / 2), `${view.title} primary's line is one title line tall`)
      .toBeLessThanOrEqual(1);
    if (view.besideTitle) {
      expect(Math.abs(primaryCentre - titleCentre), `${view.title} primary level with the title`).toBeLessThanOrEqual(1);
    } else {
      expect(primaryBox!.y, `${view.title} primary under the title`).toBeGreaterThan(titleBox!.y + titleBox!.height);
    }
  }
});

test("each navigation label is the title of the page it opens", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.goto(viewPaths.overview);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  const links = await (await openNavigation(page)).getByRole("group").getByRole("link").evaluateAll((anchors) => anchors
    .map((anchor) => ({ label: anchor.textContent?.trim() ?? "", href: anchor.getAttribute("href") ?? "" })));
  expect(links.length).toBeGreaterThan(0);
  // Settings opens its default section on desktop (>= 1024 px) and uses the area title below 1024 px. Audits is "Audits" at
  // every width: its sections are tabs under that title.
  const desktopContainerLandingTitles: Record<string, string> = {
    [viewPaths.settings]: "Workspace",
  };
  for (const link of links) {
    await page.goto(link.href);
    await expect(page.getByRole("heading", { level: 1 }), link.href).toHaveText(desktopContainerLandingTitles[link.href] ?? link.label);
  }

  // Below 1024 px, navigation moves into a dialog with the same links; Settings keeps its active section title and Audits lands on its area title.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto(viewPaths.overview);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  const narrowLinks = await (await openNavigation(page)).getByRole("group").getByRole("link").evaluateAll((anchors) => anchors
    .map((anchor) => ({ label: anchor.textContent?.trim() ?? "", href: anchor.getAttribute("href") ?? "" })));
  expect(narrowLinks).toEqual(links);
  for (const [href, expectedTitle] of [
    [viewPaths.settings, "Workspace"],
    [viewPaths.audits, "Audits"],
  ] as const) {
    await page.goto(href);
    await expect(page.getByRole("heading", { level: 1 }), `${href} (< 1024 px)`).toHaveText(expectedTitle);
  }
});

/** A header button a menu can carry: a label and a handler, nothing else. */
const action = (label: string, props: Partial<ButtonProps> = {}) => createElement(Button, { label, variant: "secondary", onClick: () => undefined, ...props });
const primary = (label: string) => action(label, { variant: "primary" });
const headerMenu = (label: string, items: string[]) => createElement(PageHeaderMenu, {
  label, items: items.map((item) => ({ label: item, onClick: () => undefined })),
});

/** The header's arrangement in words: what each place shows, in order. Nodes come as the header reads them: primary first. */
function arranged(narrow: boolean, title: string, nodes: Array<[ReactNode, ActionNode["slot"]]>) {
  const result = arrangeActions(nodes.map(([node, slot]) => ({ node, slot })), narrow, title, { current: null });
  const label = (node: ReactNode) => {
    const element = node as ReactElement<{ label?: string; href?: string; id?: string; width?: string }>;
    return element.props.label ?? element.props.href ?? "";
  };
  const placed = (node: ReactNode) => ((node as ReactElement<{ width?: string }>).props.width ? `${label(node)} (full width)` : label(node));
  const items = (result.menu?.props.items ?? []) as DropdownMenuOption[];
  return {
    lead: result.lead.map(placed),
    secondaries: result.secondaries.map(placed),
    menu: result.menu ? { label: result.menu.props.label, items: items.map((item) => ("label" in item ? item.label : "divider")) } : null,
    primary: result.primary.map(placed),
    besideTitle: result.titlePrimary ? label(result.titlePrimary) : null,
  };
}

test("the header folds two or more secondaries into a new \"More actions for\" menu, keeping the one nearest the primary when three wait", () => {
  expect(arranged(false, "Policies", [[primary("New policy"), "primary"], [action("Export"), "secondary"], [action("Import"), "secondary"]])).toEqual({
    lead: [], secondaries: [], menu: { label: "More actions for Policies", items: ["Export", "Import"] }, primary: ["New policy"], besideTitle: null,
  });
  expect(arranged(false, "Policies", [
    [primary("New policy"), "primary"], [action("Export"), "secondary"], [action("Import"), "secondary"], [action("Start from template"), "secondary"],
  ])).toEqual({
    lead: [],
    secondaries: ["Start from template"],
    menu: { label: "More actions for Policies", items: ["Export", "Import"] },
    primary: ["New policy"],
    besideTitle: null,
  });
});

test("the header merges two menus into the first one, the second's items after a divider, with any folded button first", () => {
  expect(arranged(false, "Incidents", [
    [primary("Record incident"), "primary"],
    [action("Export"), "secondary"],
    [action("Import"), "secondary"],
    [headerMenu("More incident actions", ["Archive"]), "secondary"],
    [headerMenu("Area actions", ["Settings"]), "actions"],
  ])).toEqual({
    lead: [],
    secondaries: ["Import"],
    menu: { label: "More incident actions", items: ["Export", "divider", "Archive", "divider", "Settings"] },
    primary: ["Record incident"],
    besideTitle: null,
  });
});

test("a second primary button goes into the menu, and the page keeps one primary", () => {
  expect(arranged(false, "Controls", [[primary("New control"), "primary"], [primary("Import controls"), "secondary"]])).toEqual({
    lead: [], secondaries: [], menu: { label: "More actions for Controls", items: ["Import controls"] }, primary: ["New control"], besideTitle: null,
  });
});

test("at 360 px actions the header cannot fold stay where the view put them, full width, and the primary leaves the title line", () => {
  const anchored = action("Download report", { id: "report-download" });
  const link = createElement("a", { href: "/evidence/export" });
  const nodes: Array<[ReactNode, ActionNode["slot"]]> = [
    [primary("Upload document"), "primary"], [anchored, "secondary"], [link, "secondary"], [action("Refresh"), "secondary"], [action("Export"), "secondary"],
  ];
  expect(arranged(true, "Evidence", nodes)).toEqual({
    lead: ["Download report (full width)", "/evidence/export"],
    secondaries: [],
    menu: { label: "More actions for Evidence", items: ["Refresh", "Export"] },
    primary: ["Upload document (full width)"],
    besideTitle: null,
  });
  // The same primary alone sits beside the title.
  expect(arranged(true, "Evidence", [[primary("Upload document"), "primary"]])).toEqual({
    lead: [], secondaries: [], menu: null, primary: [], besideTitle: "Upload document",
  });
});

