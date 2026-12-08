import { readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { viewPaths } from "../src/routes/paths";
import { connector, routeInventory } from "./support/connectorInventory";
import { waitForFiniteAnimations } from "./support/animations";
import {
  connections, emailDomains, evidenceChecks, googleWorkspace, mockOperatorWorkspace, operator, routeOpenedCheck,
} from "./support/headerViews";

/** DESIGN.md 4.8: the header actions share the title's row from 640 px; the side rail shows from 1024 px. */
const HEADER_ROW_MIN_WIDTH = 640;
const NAV_RAIL_MIN_WIDTH = 1024;

/** DESIGN.md 4.4: one touch-target rule on this spacing token. */
const TOUCH_TARGET_TOKEN = "--spacing-11";

type ViewCase = {
  name: string;
  path: string;
  /** The page title, where the view's name is not the title. */
  title?: string;
  /** The one primary action the view's header shows (DESIGN.md 4.6), or none. */
  primary?: string;
  /** Every action the header shows, the primary first; absent when the view's header has none. */
  actions?: string[];
  /** The view has its own one-line description, and it sits under the title. */
  described?: boolean;
  /** Record, connection and settings views cap their column at 960 px from 1024 px (DESIGN.md 4.8). */
  capped?: boolean;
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
  { name: "Home", path: viewPaths.overview, title: "Home", described: true },
  { name: "My work", path: viewPaths["my-work"], actions: ["Program overview"], described: true },
  { name: "Controls", path: viewPaths.controls, primary: "New control", described: true },
  { name: "Risk register", path: viewPaths["risk-register"], primary: "Add risk", described: true },
  { name: "Incidents", path: viewPaths.incidents, primary: "Record incident", actions: ["Record incident", "More incident actions"], described: true },
  { name: "Program scope", path: viewPaths["program-scope"], primary: "Add scope entry", described: true },
  { name: "Statement of Applicability", path: viewPaths["applicability-statements"], primary: "New statement", described: true },
  {
    name: "Policies", path: viewPaths.policies, primary: "New policy", actions: ["Start from template", "New policy"], described: true,
  },
  { name: "Audit engagements", path: viewPaths.engagements, primary: "New engagement", described: true },
  { name: "External findings", path: viewPaths.findings, primary: "New finding", described: true },
  { name: "External findings, as a tester", path: viewPaths.findings, title: "External findings", described: true, mock: signedInAsTester },
  {
    name: "Internal audits", path: viewPaths["internal-audits"], primary: "Plan internal audit",
    actions: ["Plan internal audit", "More internal audit actions"], described: true,
  },
  { name: "Members", path: viewPaths.members, primary: "Add member", described: true },
  { name: "API tokens", path: viewPaths["api-tokens"], primary: "Create API token", described: true },
  {
    name: "Frameworks", path: viewPaths.frameworks, primary: "Add starter controls",
    actions: ["Import custom pack", "Add starter controls"], described: true,
  },
  {
    name: "Connectors", path: viewPaths.connectors, primary: "Validate GitHub", described: true,
    mock: (page) => routeInventory(page, operator, () => [connector("github")]),
  },
  { name: "Setup check", path: viewPaths["setup-check"], primary: "Run again", described: true, capped: true },
  { name: "Migrations", path: viewPaths.migrations, primary: "New migration", described: true, capped: true },
  {
    name: "Trust Center", path: viewPaths["trust-center"], primary: "Publish document",
    actions: ["Publish document", "More Trust Center actions"], described: true,
  },
  { name: "Activity", path: viewPaths.activity, described: true },
  { name: "Tests", path: viewPaths.tests, described: true },
  // DESIGN.md 4.6: the checks section has no primary and no action until a check is open; `Upload document` is the
  // Documents section's.
  { name: "Evidence checks", path: viewPaths.evidence, title: "Evidence", actions: [], described: true },
  {
    name: "Evidence check, opened", path: viewPaths.evidence, title: "Evidence", actions: ["Download evidence"], described: true,
    mock: (page) => routeOpenedCheck(page, evidenceChecks.plain),
  },
  {
    name: "Evidence check with a verification bundle, opened", path: viewPaths.evidence, title: "Evidence",
    actions: ["Download evidence", "Download verification bundle"], described: true,
    mock: (page) => routeOpenedCheck(page, evidenceChecks.bundled),
  },
  {
    name: "Evidence documents", path: `${viewPaths.evidence}?section=documents`, title: "Evidence",
    primary: "Upload document", described: true,
  },
  { name: "GitHub connection, not set up", path: viewPaths.github, title: "GitHub connection", primary: "Create GitHub App", described: true, capped: true },
  {
    name: "AWS, connected", path: viewPaths.aws, title: "AWS",
    actions: ["Enable schedule", "Run again", "AWS connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.aws.path, (route) => route.fulfill({ json: connections.aws.connected })),
  },
  {
    name: "Google Cloud, connected", path: viewPaths["google-cloud"], title: "Google Cloud",
    actions: ["Run again", "Google Cloud actions"], described: true, capped: true,
    mock: (page) => page.route(connections.googleCloud.path, (route) => route.fulfill({ json: connections.googleCloud.connected })),
  },
  {
    name: "Slack, not connected", path: viewPaths.slack, title: "Slack",
    primary: "Connect Slack", actions: ["Connect Slack", "Slack connection actions"], described: true, capped: true,
  },
  {
    name: "Slack, connected", path: viewPaths.slack, title: "Slack",
    actions: ["Run again", "Slack connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.slack.path, (route) => route.fulfill({ json: connections.slack.connected })),
  },
  {
    name: "Azure, connected", path: viewPaths.azure, title: "Azure",
    actions: ["Run again", "Azure connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.azure.path, (route) => route.fulfill({ json: connections.azure.connected })),
  },
  {
    name: "Azure, connected before its first run", path: viewPaths.azure, title: "Azure",
    actions: ["Run now", "Azure connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.azure.path, (route) => route.fulfill({ json: connections.azure.neverRun })),
  },
  {
    name: "Email domains, none listed", path: viewPaths["email-domains"], title: "Email domains",
    actions: ["Email domains actions"], described: true, capped: true,
  },
  {
    name: "Email domains, listed", path: viewPaths["email-domains"], title: "Email domains",
    actions: ["Run again", "Email domains actions"], described: true, capped: true,
    mock: (page) => page.route(/\/api\/email-domains(?:\?|$)/, (route) => route.fulfill({ json: emailDomains.listed })),
  },
  {
    name: "Google Workspace, not connected", path: viewPaths["google-workspace"], title: "Google Workspace",
    primary: "Connect Google Workspace", actions: ["Connect Google Workspace", "More Google Workspace actions"], described: true, capped: true,
    mock: signedInWithShared,
  },
  {
    name: "Google Workspace, connected", path: viewPaths["google-workspace"], title: "Google Workspace",
    actions: ["Run again", "More Google Workspace actions"], described: true, capped: true,
    mock: async (page) => {
      await signedInWithShared(page);
      await routeInventory(page, operator, () => [connector("google_workspace")]);
      await page.route("**/api/connectors/google-workspace/status", (route) => route.fulfill({ json: googleWorkspace.connected.status }));
      await page.route("**/api/connectors/google-workspace/latest", (route) => route.fulfill({ json: googleWorkspace.connected.latest }));
    },
  },
  {
    name: "Microsoft Entra ID, connected", path: viewPaths.entra, title: "Microsoft Entra ID",
    actions: ["Run again", "Microsoft Entra ID connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.entra.path, (route) => route.fulfill({ json: connections.entra.connected })),
  },
  {
    name: "Okta, connected", path: viewPaths.okta, title: "Okta",
    actions: ["Run again", "Okta connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.okta.path, (route) => route.fulfill({ json: connections.okta.connected })),
  },
  {
    name: "Rippling, connected", path: viewPaths.rippling, title: "Rippling",
    actions: ["Run again", "Rippling connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.rippling.path, (route) => route.fulfill({ json: connections.rippling.connected })),
  },
  {
    name: "JumpCloud, not connected", path: viewPaths.jumpcloud, title: "JumpCloud",
    primary: "Connect JumpCloud", actions: ["Connect JumpCloud", "JumpCloud connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.jumpcloud.path, (route) => route.fulfill({ json: connections.jumpcloud.notConnected })),
  },
  {
    name: "JumpCloud, connected", path: viewPaths.jumpcloud, title: "JumpCloud",
    actions: ["Run again", "JumpCloud connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.jumpcloud.path, (route) => route.fulfill({ json: connections.jumpcloud.connected })),
  },
  {
    name: "Supabase, connected", path: viewPaths.supabase, title: "Supabase",
    actions: ["Run again", "Supabase connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.supabase.path, (route) => route.fulfill({ json: connections.supabase.connected })),
  },
  {
    name: "Vercel, connected", path: viewPaths.vercel, title: "Vercel",
    actions: ["Run again", "Vercel connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.vercel.path, (route) => route.fulfill({ json: connections.vercel.connected })),
  },
  {
    name: "Cloudflare, connected", path: viewPaths.cloudflare, title: "Cloudflare",
    actions: ["Run again", "Cloudflare connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.cloudflare.path, (route) => route.fulfill({ json: connections.cloudflare.connected })),
  },
  {
    name: "Netlify, connected", path: viewPaths.netlify, title: "Netlify",
    actions: ["Run again", "Netlify connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.netlify.path, (route) => route.fulfill({ json: connections.netlify.connected })),
  },
  {
    name: "Heroku, connected", path: viewPaths.heroku, title: "Heroku",
    actions: ["Run again", "Heroku connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.heroku.path, (route) => route.fulfill({ json: connections.heroku.connected })),
  },
  {
    name: "Render, connected", path: viewPaths.render, title: "Render",
    actions: ["Run again", "Render connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.render.path, (route) => route.fulfill({ json: connections.render.connected })),
  },
  {
    name: "DigitalOcean, connected", path: viewPaths.digitalocean, title: "DigitalOcean",
    actions: ["Run again", "DigitalOcean connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.digitalocean.path, (route) => route.fulfill({ json: connections.digitalocean.connected })),
  },
  {
    name: "MongoDB Atlas, connected", path: viewPaths["mongodb-atlas"], title: "MongoDB Atlas",
    actions: ["Run again", "MongoDB Atlas connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.mongodbAtlas.path, (route) => route.fulfill({ json: connections.mongodbAtlas.connected })),
  },
  {
    name: "Microsoft Intune, connected", path: viewPaths.intune, title: "Microsoft Intune",
    actions: ["Run again", "Microsoft Intune connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.intune.path, (route) => route.fulfill({ json: connections.intune.connected })),
  },
  {
    name: "Jamf Pro, connected", path: viewPaths["jamf-pro"], title: "Jamf Pro",
    actions: ["Run again", "Jamf Pro connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.jamfPro.path, (route) => route.fulfill({ json: connections.jamfPro.connected })),
  },
  {
    name: "Azure DevOps, connected", path: viewPaths["azure-devops"], title: "Azure DevOps",
    actions: ["Run again", "Azure DevOps connection actions"], described: true, capped: true,
    mock: async (page) => {
      await page.route(connections.azureDevOps.path, (route) => route.fulfill({ json: connections.azureDevOps.connected }));
      await page.route(connections.azureDevOps.rulePath, (route) => route.fulfill({ json: connections.azureDevOps.emergencyRule }));
    },
  },
  {
    name: "Bitbucket Cloud, connected", path: viewPaths.bitbucket, title: "Bitbucket Cloud",
    actions: ["Run again", "Bitbucket Cloud connection actions"], described: true, capped: true,
    mock: async (page) => {
      await page.route(connections.bitbucket.path, (route) => route.fulfill({ json: connections.bitbucket.connected }));
      await page.route(connections.bitbucket.rulePath, (route) => route.fulfill({ json: connections.bitbucket.emergencyRule }));
    },
  },
  {
    name: "GitLab, connected", path: viewPaths.gitlab, title: "GitLab",
    actions: ["Run again", "GitLab connection actions"], described: true, capped: true,
    mock: async (page) => {
      await page.route(connections.gitlab.path, (route) => route.fulfill({ json: connections.gitlab.connected }));
      await page.route(connections.gitlab.mergedMrRulePath, (route) => route.fulfill({ json: connections.gitlab.mergedMrRule }));
      await page.route(connections.gitlab.approvalRulePath, (route) => route.fulfill({ json: connections.gitlab.approvalRule }));
    },
  },
  {
    name: "CrowdStrike Falcon, connected", path: viewPaths["crowdstrike-falcon"], title: "CrowdStrike Falcon",
    actions: ["Run again", "CrowdStrike Falcon connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.crowdstrikeFalcon.path, (route) => route.fulfill({ json: connections.crowdstrikeFalcon.connected })),
  },
  {
    name: "Microsoft Defender for Endpoint, connected", path: viewPaths["microsoft-defender-endpoint"], title: "Microsoft Defender for Endpoint",
    actions: ["Run again", "Microsoft Defender for Endpoint connection actions"], described: true, capped: true,
    mock: (page) => page.route(connections.microsoftDefenderEndpoint.path, (route) => route.fulfill({ json: connections.microsoftDefenderEndpoint.connected })),
  },
  { name: "Vendors", path: viewPaths.vendors, primary: "Add vendor", described: true },
  {
    name: "Changes",
    path: viewPaths.changes,
    primary: "New change",
    actions: ["Import CSV", "New change", "More change register actions"],
    described: true,
  },
  { name: "Data subject requests", path: viewPaths["data-subject-requests"], primary: "Log request", described: true },
  { name: "Notifications", path: viewPaths.notifications, actions: ["Refresh", "Send test"], described: true, capped: true },
  { name: "Connector coverage", path: viewPaths["connector-coverage"], described: true },
  {
    name: "Vulnerabilities",
    path: viewPaths.vulnerabilities,
    primary: "Add vulnerability",
    actions: ["Import CSV", "Add vulnerability", "More vulnerability register actions"],
    described: true,
  },
  {
    name: "Prowler scans",
    path: viewPaths["prowler-scans"],
    primary: "Import scan",
    described: true,
  },
];

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

/** The visible filled buttons: Astryx sets its fill variable only on a primary (or destructive) button. */
async function filledButtonLabels(scope: Locator) {
  return scope.locator("button, a").evaluateAll((controls) => controls
    .filter((control) => control.checkVisibility({ visibilityProperty: true })
      && getComputedStyle(control).getPropertyValue("--_button-fill").trim() !== ""
      && getComputedStyle(control.parentElement!).getPropertyValue("--_button-fill").trim() === "")
    .map((control) => control.textContent?.trim() ?? ""));
}

async function box(locator: Locator) {
  const measured = await locator.boundingBox();
  expect(measured).not.toBeNull();
  return measured!;
}

/** The box around the header's visible actions, and the shortest of them. */
async function actionsBox(header: Locator) {
  const boxes = await header.locator("button, a[href]").evaluateAll((controls) => controls
    .filter((control) => !control.closest("nav") && control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.getBoundingClientRect())
    .map(({ left, right, top, height }) => ({ left, right, top, height })));
  expect(boxes.length).toBeGreaterThan(0);
  return {
    left: Math.min(...boxes.map((measured) => measured.left)),
    right: Math.max(...boxes.map((measured) => measured.right)),
    top: Math.min(...boxes.map((measured) => measured.top)),
    shortest: Math.min(...boxes.map((measured) => measured.height)),
  };
}

/** The labels of the header's visible actions, in order; an icon-only one, such as the view's menu, by its accessible name. */
function actionLabels(header: Locator) {
  return header.locator("button, a[href]").evaluateAll((controls) => controls
    .filter((control) => !control.closest("nav") && control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.textContent?.trim() || (control.getAttribute("aria-label") ?? "")));
}

/** The title's left edge and the header's right edge: the page margins the view draws. */
async function pageMargins(page: Page) {
  const header = pageHeader(page);
  const headerBox = await box(header);
  const headingBox = await box(header.getByRole("heading", { level: 1 }));
  return { left: headingBox.x, right: headerBox.x + headerBox.width };
}

/** The touch height DESIGN.md 4.4 sets, in pixels. */
function touchTarget(page: Page) {
  return page.evaluate((token) => {
    const probe = document.createElement("div");
    probe.style.inlineSize = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
    document.body.append(probe);
    const width = probe.getBoundingClientRect().width;
    probe.remove();
    return width;
  }, TOUCH_TARGET_TOKEN);
}

/** The description under the title, read from the header; empty when the header holds only the title. */
async function headerDescription(header: Locator) {
  return header.evaluate((element) => {
    const h1 = element.querySelector("h1");
    if (!h1) return "";
    const titleRow = (h1.closest(".oc-mark") ?? h1).parentElement;
    if (!titleRow) return "";
    const lines: string[] = [];
    for (let sibling = titleRow.nextElementSibling; sibling; sibling = sibling.nextElementSibling) {
      const text = (sibling as HTMLElement).innerText?.trim() ?? "";
      if (text) lines.push(text);
    }
    return lines.join("\n");
  });
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 0) >= NAV_RAIL_MIN_WIDTH) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

const PENDING_STATUS = /^(?:Loading (?!the starter set)|Running the setup check)/;

async function waitForPageSettled(page: Page) {
  // A loading status is announced by its text; the role has no accessible name to filter by.
  await expect(page.getByRole("status").filter({ hasText: PENDING_STATUS })).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]:not([aria-label="Loading the starter set"])')).toHaveCount(0);
}

for (const view of operatorViews) {
  test(`${view.name} opens with the shared header, its action in the header, and the same margins`, { tag: "@matrix" }, async ({ page }) => {
    const { unanswered } = await mockOperatorWorkspace(page);
    const wide = (page.viewportSize()?.width ?? 0) >= HEADER_ROW_MIN_WIDTH;

    // Measure baseline Controls margins under the shared operator session before installing per-view mocks
    // (such as signedInAsTester), and wait for Controls to settle before reading layout boxes.
    await page.goto(viewPaths.controls);
    const controlsHeader = pageHeader(page);
    await expect(controlsHeader.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(controlsHeader.getByRole("button", { name: "New control", exact: true })).toBeVisible();
    await waitForPageSettled(page);
    await waitForFiniteAnimations(page);
    await page.evaluate(() => document.fonts?.ready);
    const margins = await pageMargins(page);

    await view.mock?.(page);
    await page.goto(view.path);
    const header = pageHeader(page);
    const heading = header.getByRole("heading", { level: 1 });
    await expect(heading).toBeVisible();
    if (view.title) await expect(heading).toHaveText(view.title);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    await waitForPageSettled(page);

    // One primary action, in the header, and no other filled button on the page.
    // Poll header actions so lazy route chunks, follow-up queries, and PageHeaderActions portals finish committing.
    if (view.primary) await expect(header.getByRole("button", { name: view.primary, exact: true })).toBeVisible();
    if (view.actions) {
      await expect.poll(() => actionLabels(header), { message: `${view.name} header actions` }).toEqual(view.actions);
    }
    await waitForPageSettled(page);
    await expect.poll(() => filledButtonLabels(page.locator("body")), { message: view.name }).toEqual(view.primary ? [view.primary] : []);
    if (view.actions) {
      await expect.poll(() => actionLabels(header), { message: `${view.name} header actions` }).toEqual(view.actions);
    }
    await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
    expect(unanswered, `${view.name} reads only data this spec answers`).toEqual([]);

    if (view.described) {
      await expect.poll(() => headerDescription(header), { message: `${view.name} puts its description under the title` }).not.toBe("");
      const description = await headerDescription(header);
      expect(description, `${view.name} ends its description with a full stop, as every other view does`).toMatch(/\.$/);
      // Without its full stop, so a body line that starts with the same words is a second description.
      await expect(page.getByText(description.replace(/\.$/, "")), `${view.name} says it once`).toHaveCount(1);
    }

    const minTouchTarget = wide ? 0 : await touchTarget(page);
    await expect(async () => {
      await waitForFiniteAnimations(page);
      await page.evaluate(async () => {
        await document.fonts?.ready;
        const images = [...document.querySelectorAll<HTMLImageElement>("header img")].filter((img) => getComputedStyle(img).display !== "none");
        await Promise.all(images.map((img) => img.decode().catch(() => {})));
      });
      const headingBox = await box(heading);
      const headerBox = await box(header);
      const cappedAtWidth = Boolean(view.capped && (page.viewportSize()?.width ?? 0) >= NAV_RAIL_MIN_WIDTH);
      const expectedMargins = cappedAtWidth
        ? { left: headerBox.x, right: headerBox.x + headerBox.width }
        : margins;
      if (cappedAtWidth) {
        expect(headerBox.width, `${view.name} caps its header to the 960 px column`).toBeLessThanOrEqual(960);
      }

      if (!view.primary && !view.actions?.length) return;
      const actions = await actionsBox(header);
      if (wide) {
        expect(actions.right, `${view.name} ends its actions at the margin`).toBeCloseTo(expectedMargins.right, 0);
        expect(actions.top, `${view.name} puts its actions on the title row`).toBeCloseTo(headingBox.y, 0);
      } else {
        // A header whose only action is a MoreMenu keeps the menu's own width at the end margin (DESIGN.md pattern 18).
        const hasFullWidthAction = await header.locator("button, a[href]").evaluateAll((controls) => controls
          .filter((control) => !control.closest("nav") && control.checkVisibility({ visibilityProperty: true }))
          .some((control) => !control.closest('.oc-action-fixed, [aria-haspopup="menu"]')));
        if (hasFullWidthAction) {
          expect(actions.left, `${view.name} starts its actions at the margin`).toBeCloseTo(expectedMargins.left, 0);
        }
        expect(actions.right, `${view.name} stretches its actions to the margin`).toBeCloseTo(expectedMargins.right, 0);
        expect(actions.top, `${view.name} stacks its actions under the title`).toBeGreaterThanOrEqual(headingBox.y + headingBox.height);
        expect(actions.shortest, `${view.name} keeps the touch height`).toBeGreaterThanOrEqual(minTouchTarget - 0.5);
      }
    }).toPass();
  });
}

test("the Documents section of Evidence does not carry the line that describes the check results", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.goto(viewPaths.evidence);
  await expect(pageHeader(page).getByRole("heading", { level: 1 })).toBeVisible();
  const checksLine = await headerDescription(pageHeader(page));
  expect(checksLine, "the checks section has its line").not.toBe("");

  await page.goto(`${viewPaths.evidence}?section=documents`);
  await expect(pageHeader(page).getByRole("heading", { level: 1 })).toBeVisible();
  expect(await headerDescription(pageHeader(page))).not.toBe(checksLine);
});

test("an exception's evidence page does not carry the line that describes the list of check results", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.goto(viewPaths.evidence);
  await expect(pageHeader(page).getByRole("heading", { level: 1 })).toBeVisible();
  expect(await headerDescription(pageHeader(page)), "the checks section has its line").not.toBe("");

  const digest = `sha256:${"b".repeat(64)}`;
  await page.goto(`${viewPaths.evidence}?${new URLSearchParams({ check: "release-approval", revision: digest, exception: "9" })}`);
  await expect(page.getByRole("heading", { name: "Exception evidence", level: 2 })).toBeVisible();
  expect(await headerDescription(pageHeader(page))).toBe("");
});

test("each navigation label is the title of the page it opens", { tag: "@matrix" }, async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.goto(viewPaths.overview);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  const links = await (await openNavigation(page)).getByRole("group").getByRole("link").evaluateAll((anchors) => anchors
    .map((anchor) => ({ label: anchor.textContent?.trim() ?? "", href: anchor.getAttribute("href") ?? "" })));
  expect(links.length).toBeGreaterThan(0);
  for (const link of links) {
    await page.goto(link.href);
    await expect(page.getByRole("heading", { level: 1 }), link.href).toHaveText(link.label);
  }
});

test("the Vendors list places shell banners in the same order relative to the page header as Controls", { tag: "@matrix" }, async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => (
    route.request().method() === "DELETE"
      ? route.fulfill({ status: 500, json: { error: "unavailable" } })
      : route.fulfill({ json: operator })
  ));
  const bannerOrder = async (path: string) => {
    await page.goto(path);
    await expect(pageHeader(page).getByRole("heading", { level: 1 })).toBeVisible();
    const nav = await openNavigation(page);
    await nav.getByRole("button", { name: /^Operator\b/ }).click();
    await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
    if ((page.viewportSize()?.width ?? 0) < NAV_RAIL_MIN_WIDTH) {
      await page.keyboard.press("Escape");
      await expect(nav).toBeHidden();
    }
    const alert = page.getByRole("alert").filter({ hasText: /\S/ }).first();
    await expect(alert).toBeVisible();
    const alertHandle = await alert.elementHandle();
    expect(alertHandle).not.toBeNull();
    return pageHeader(page).evaluate(
      (header, banner) => (header.compareDocumentPosition(banner) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0,
      alertHandle!,
    );
  };
  const controlsFollowsHeader = await bannerOrder(viewPaths.controls);
  const vendorsFollowsHeader = await bannerOrder(viewPaths.vendors);
  expect(controlsFollowsHeader).toBe(true);
  expect(vendorsFollowsHeader).toBe(controlsFollowsHeader);
});

test("the header stacks its actions and keeps their touch height from the same width", () => {
  const breakpoints = readFileSync(new URL("../src/ui/breakpoints.ts", import.meta.url), "utf8");
  const narrowMatch = breakpoints.match(/NARROW_MEDIA_QUERY\s*=\s*"([^"]+)"/);
  expect(narrowMatch, "breakpoints.ts defines NARROW_MEDIA_QUERY").not.toBeNull();
  const headerWidths = [...narrowMatch![1]!.matchAll(/(\d+(?:\.\d+)?)(px|rem)/g)]
    .map(([, size, unit]) => `${size}${unit}`);

  const css = readFileSync(new URL("../src/ui/ui.css", import.meta.url), "utf8");
  const touchTargetWidths = [...css.matchAll(/@media\s*([^{]+)\{((?:[^{}]|\{[^{}]*\})*)\}/g)]
    .filter(([, , body]) => body!.includes(TOUCH_TARGET_TOKEN))
    .flatMap(([, query]) => [...query!.matchAll(/(\d+(?:\.\d+)?)(px|rem)/g)].map(([, size, unit]) => `${size}${unit}`));

  expect(headerWidths.length, "the header stacking breakpoint has a width query").toBeGreaterThan(0);
  expect(touchTargetWidths.length, "the touch-target rule has a width query").toBeGreaterThan(0);
  // DESIGN.md 4.8: queries are written in rem, so text scaling moves both together.
  expect(headerWidths, "header stacking uses 40rem").toEqual(["40rem"]);
  expect(touchTargetWidths, "touch-target height uses the same width as header stacking").toEqual(headerWidths);
});
