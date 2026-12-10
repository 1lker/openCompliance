import { readdirSync, readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "../src/about/credits";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";

type Notifications = components["schemas"]["Notifications"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-okafor", role: "participant" } satisfies WorkspaceAccess;
const exampleOperator = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" } satisfies WorkspaceAccess;
const exampleRoster = {
  workspaceId: exampleOperator.workspaceId,
  members: [
    { memberId: "example-operator", displayName: "Priya Shah", role: "operator" },
    { memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: "example-tester", displayName: "Lena Fischer", role: "tester" },
    { memberId: "example-participant", displayName: "Marco Alvarez", role: "participant" },
  ],
} satisfies components["schemas"]["ExampleRoster"];

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openAccountArea(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

test("every custom property a stylesheet reads is defined, so no declaration is dropped", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, settings: null, channels: [], deliveries: [], nextAfter: null } satisfies Notifications,
  }));
  await page.goto("/?view=notifications");
  const expectedHeading = (page.viewportSize()?.width ?? 1440) < 1024 ? "Settings" : "Notifications";
  await expect(page.getByRole("heading", { name: expectedHeading, level: 1 })).toBeVisible();

  const undefinedTokens = await page.evaluate(() => {
    const declared = new Set<string>();
    const read = new Map<string, number>();
    const visit = (rules: CSSRuleList) => {
      for (const rule of Array.from(rules)) {
        if (rule instanceof CSSStyleRule) {
          for (const [, name] of rule.cssText.matchAll(/(--[\w-]+)\s*:/g)) declared.add(name!);
          for (const [, name] of rule.cssText.matchAll(/var\(\s*(--[\w-]+)/g)) read.set(name!, (read.get(name!) ?? 0) + 1);
        } else if (rule instanceof CSSPropertyRule) {
          declared.add(rule.name);
        } else if ("cssRules" in rule) {
          visit((rule as CSSGroupingRule).cssRules);
        }
      }
    };
    for (const sheet of Array.from(document.styleSheets)) visit(sheet.cssRules);
    const root = getComputedStyle(document.documentElement);
    // The tokens a module's CSS reads from the theme and the app: Astryx's own components set their
    // private and optional names (`--_*`, `--astryx-*`, `--table-*`) on their own elements.
    const isThemeToken = (name: string) => /^--(spacing|color|radius|font|text|shadow|oc|auditor)-/.test(name);
    return [...read]
      .filter(([name]) => isThemeToken(name) && !declared.has(name) && root.getPropertyValue(name) === "")
      .map(([name, count]) => `${name} (${count})`)
      .sort();
  });
  expect(undefinedTokens).toEqual([]);
});

test("a toast appears in the app's own viewport, not a fallback one", async ({ page }) => {
  await mockSession(page);
  const delivery: components["schemas"]["Delivery"] = {
    id: 15, event: "test", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "pending", attempts: 0, failure: null, createdAt: "2026-12-03T09:30:00Z",
    nextAttemptAt: "2026-12-03T09:30:00Z", finishedAt: null,
  };
  const log: Notifications = {
    access: operator,
    settings: { email: true, webhook: false, dueSoonDays: 3, digestHourUtc: 7, maxAttempts: 3, retrySeconds: 300 },
    channels: [
      { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-03T06:30:01Z" },
      { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
    ],
    deliveries: [],
    nextAfter: null,
  };
  await page.route(/\/api\/notifications\/test$/, (route) => route.fulfill({ status: 202, json: { ...log, deliveries: [delivery] } }));
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({ json: log }));
  await page.goto("/?view=notifications");

  await page.getByRole("button", { name: "Send test" }).click();
  // Astryx also announces the message in a one-pixel live region (role "status") that is last in the document,
  // so look for it inside the layer region that holds toasts; the live region is outside it.
  const viewport = page.getByRole("region", { name: "Notifications", exact: true });
  await expect(viewport.getByText("Test message queued.")).toBeVisible();
  await expect(page.locator("[data-astryx-toast-fallback]")).toHaveCount(0);
});

async function openNotificationsAsOperator(page: Page, access: WorkspaceAccess = operator) {
  await mockSession(page, access);
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
    json: { access, settings: null, channels: [], deliveries: [], nextAfter: null } satisfies Notifications,
  }));
  await page.goto("/?view=notifications");
  const expectedHeading = (page.viewportSize()?.width ?? 1440) < 1024 ? "Settings" : "Notifications";
  await expect(page.getByRole("heading", { name: expectedHeading, level: 1 })).toBeVisible();
}

/**
 * Opens About from the keyboard (WebKit does not focus a button on click), checks that each license sits under
 * its own heading and that Close is the dialog's only control of that name, then closes it and expects focus back.
 */
async function openAndCloseAbout(page: Page, opener: Locator, closeWith: "Escape" | "Close") {
  await opener.focus();
  await opener.press("Enter");
  await page.getByRole("menuitem", { name: "About", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "About Open Compliance" });
  await expect(dialog).toBeVisible();
  const own = dialog.getByRole("region", { name: "Open Compliance", exact: true });
  await expect(own.getByText(OPEN_COMPLIANCE_LICENSE.license, { exact: true })).toBeVisible();
  await expect(own.getByRole("link", { name: /Open Compliance license/ })).toHaveAttribute("href", OPEN_COMPLIANCE_LICENSE.licenseText);
  const credit = dialog.getByRole("region", { name: /^Interface built with Astryx/ });
  await expect(credit.getByText(ASTRYX_CREDIT.license, { exact: true })).toBeVisible();
  await expect(credit.getByRole("link", { name: /Astryx license/ })).toHaveAttribute("href", ASTRYX_CREDIT.licenseText);
  await expect(dialog.getByRole("button", { name: "Close" })).toHaveCount(1);

  if (closeWith === "Escape") await page.keyboard.press("Escape");
  else await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(opener).toBeFocused();
}

test.describe("About", () => {
  test("credits Astryx with its link and license from the account area, and returns focus on close", { tag: "@matrix" }, async ({ page }) => {
    await openNotificationsAsOperator(page);
    const area = await openAccountArea(page);
    const opener = area.getByRole("button", { name: "Operator", exact: true });
    await opener.focus();
    await opener.press("Enter");
    await page.getByRole("menuitem", { name: "About", exact: true }).click();

    const dialog = page.getByRole("dialog", { name: "About Open Compliance" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: "Interface built with Astryx" })).toBeVisible();
    await expect(dialog.getByRole("link", { name: /^Astryx/ }).first()).toHaveAttribute("href", ASTRYX_CREDIT.homepage);
    for (const name of ASTRYX_CREDIT.packages) await expect(dialog.getByText(name, { exact: true })).toBeVisible();

    const layout = await page.evaluate(() => ({
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
    }));
    expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(opener).toBeFocused();
  });

  test("opens from the rail, each license under its own heading, and closes with its one Close button", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
    await openNotificationsAsOperator(page);
    const area = await openAccountArea(page);
    await openAndCloseAbout(page, area.getByRole("button", { name: "Operator", exact: true }), "Close");
  });

  test("opens from the collapsed rail's icon", { tag: "@webkit" }, async ({ page }) => {
    test.skip((page.viewportSize()?.width ?? 1440) < 1024, "The rail collapses only in the desktop layout");
    await openNotificationsAsOperator(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
    await openAndCloseAbout(page, nav.getByRole("button", { name: "Operator", exact: true }), "Escape");
  });

  test("serves the Astryx license text it links to", async ({ request, baseURL }) => {
    const response = await request.get(new URL(ASTRYX_CREDIT.licenseText, baseURL).toString());
    expect(response.ok()).toBe(true);
    expect(await response.text()).toContain("MIT License");
  });

  test("serves Open Compliance's own license text, the same as the repository's LICENSE", async ({ request, baseURL }) => {
    const response = await request.get(new URL(OPEN_COMPLIANCE_LICENSE.licenseText, baseURL).toString());
    expect(response.ok()).toBe(true);
    const normalizeLineEndings = (text: string) => text.replace(/\r\n/g, "\n");
    expect(normalizeLineEndings(await response.text()))
      .toBe(normalizeLineEndings(readFileSync(new URL("../../../LICENSE", import.meta.url), "utf8")));
  });
});

test("About opens from the participant's account area", { tag: "@webkit" }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: participant }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/policy-acknowledgements(?:\?|$)/, (route) => route.fulfill({
    json: { access: participant, assignments: [], nextBefore: null },
  }));
  await page.goto("/?view=assigned-policies");
  const area = await openAccountArea(page);
  const opener = area.getByRole("button", { name: "Participant", exact: true });
  await expect(opener).toBeVisible();
  await openAndCloseAbout(page, opener, "Close");
});

/**
 * Scrolls each link of the rail into view and expects it whole inside the region its list scrolls in, above the
 * dock, with the link itself under its centre and clickable. Visible is not enough: a link past the end of a
 * region that clips still has a box on screen, Playwright calls it visible, and the dock is what a click hits.
 * The dock must also stay where it was, so the list scrolls and the account controls do not.
 */
async function expectEveryRailLinkReachable(page: Page) {
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const dock = nav.locator(".workspace-rail-dock");
  const pinned = await dock.boundingBox();
  const viewport = page.viewportSize();
  expect(pinned).not.toBeNull();
  expect(pinned!.y + pinned!.height).toBeLessThanOrEqual(viewport!.height);

  const links = await nav.getByRole("link").all();
  expect(links.length).toBeGreaterThan(1);
  for (const link of links) {
    await link.scrollIntoViewIfNeeded();
    const placement = await link.evaluate((element) => {
      const rail = element.closest("nav")!;
      let region: Element = rail;
      for (let node = element.parentElement; node && node !== rail; node = node.parentElement) {
        if (/auto|scroll/.test(getComputedStyle(node).overflowY)) {
          region = node;
          break;
        }
      }
      const box = element.getBoundingClientRect();
      const bounds = region.getBoundingClientRect();
      const dockTop = rail.querySelector(".workspace-rail-dock")!.getBoundingClientRect().top;
      return {
        insideRegion: box.top >= bounds.top && box.bottom <= bounds.bottom,
        aboveDock: box.bottom <= dockTop,
        underCentre: element.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)),
      };
    });
    expect(placement, `link ${await link.getAttribute("href")}`).toEqual({ insideRegion: true, aboveDock: true, underCentre: true });
    await link.click({ trial: true });
  }
  expect(await dock.boundingBox()).toEqual(pinned);
}

const railWorkspaces = [
  { label: "the operator rail", access: operator, roster: null },
  { label: "the example workspace's operator rail with Switch role", access: exampleOperator, roster: exampleRoster },
];
const railHeights = [1000, 720];

for (const { label, access, roster } of railWorkspaces) {
  for (const height of railHeights) {
    for (const collapsed of [false, true]) {
      test(`${label} keeps every link reachable above the dock at 1440 by ${height}${collapsed ? ", collapsed" : ""}`, { tag: "@webkit" }, async ({ page }) => {
        test.skip((page.viewportSize()?.width ?? 0) < 1024, "The rail and its dock are the desktop layout");
        await page.setViewportSize({ width: 1440, height });
        if (roster) await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));
        await openNotificationsAsOperator(page, access);
        const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
        if (roster) await expect(nav.getByRole("button", { name: /Priya Shah/ })).toBeVisible();
        if (collapsed) {
          await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
          await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
          await waitForFiniteAnimations(page);
        }
        await expectEveryRailLinkReachable(page);
      });
    }
  }
}

/** The key/value lines of one TOML table (`[package]`), without comments and blank lines, or null when the manifest has none. */
function tomlTable(manifest: string, table: string): string[] | null {
  const lines = manifest.split(/\r?\n/).map((line) => line.trim());
  const isHeader = (line: string) => /^\[\[?[^\]]+\]\]?\s*(#.*)?$/.test(line);
  const start = lines.findIndex((line) => isHeader(line) && withoutComment(line) === `[${table}]`);
  if (start < 0) return null;
  const end = lines.findIndex((line, index) => index > start && isHeader(line));
  return lines
    .slice(start + 1, end < 0 ? undefined : end)
    .map(withoutComment)
    .filter((line) => line !== "");
}

/** One TOML line without its comment: everything from the first `#` outside a quoted string, and the whitespace before it. */
function withoutComment(line: string): string {
  let quote: string | null = null;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quote === '"' && char === "\\") index += 1;
    else if (quote !== null && char === quote) quote = null;
    else if (quote === null && (char === '"' || char === "'")) quote = char;
    else if (quote === null && char === "#") return line.slice(0, index).trimEnd();
  }
  return line;
}

/** The license a manifest's `[package]` declares: its own string, or "workspace" when it inherits the workspace's. */
function declaredLicense(manifest: string): string | null {
  for (const line of tomlTable(manifest, "package") ?? []) {
    if (/^license\.workspace\s*=\s*true$/.test(line) || /^license\s*=\s*\{\s*workspace\s*=\s*true\s*\}$/.test(line)) return "workspace";
    const own = /^license\s*=\s*"([^"]+)"$/.exec(line);
    if (own) return own[1] ?? null;
  }
  return null;
}

/** The directories of the Cargo workspace's members, from the `members` list of the root manifest (`dir` and `dir/*`). */
function workspaceMemberDirectories(root: URL): string[] {
  const table = tomlTable(readFileSync(new URL("Cargo.toml", root), "utf8"), "workspace") ?? [];
  const members = [...table.join("\n").matchAll(/^members\s*=\s*\[([^\]]*)\]/gm)]
    .flatMap((list) => [...(list[1] ?? "").matchAll(/"([^"]+)"/g)].map((entry) => entry[1] ?? ""));
  return members.flatMap((member) => {
    expect(member).toMatch(/^[\w./-]+(\/\*)?$/);
    if (!member.endsWith("/*")) return [member];
    const parent = member.slice(0, -2);
    return readdirSync(new URL(`${parent}/`, root), { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => `${parent}/${entry.name}`)
      .sort();
  });
}

test("Open Compliance's license matches the one its manifests declare", () => {
  const web = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { license: string };
  expect(web.license).toBe(OPEN_COMPLIANCE_LICENSE.license);
  // The workspace manifest declares the license once; every workspace member must declare or inherit the same one.
  const root = new URL("../../../", import.meta.url);
  const workspace = tomlTable(readFileSync(new URL("Cargo.toml", root), "utf8"), "workspace.package") ?? [];
  expect(workspace).toContain(`license = "${OPEN_COMPLIANCE_LICENSE.license}"`);
  const members = workspaceMemberDirectories(root);
  expect(members).toContain("apps/api");
  expect(members.length).toBeGreaterThan(1);
  const declared = members.map((member) => {
    const license = declaredLicense(readFileSync(new URL(`${member}/Cargo.toml`, root), "utf8"));
    return [member, license === "workspace" ? OPEN_COMPLIANCE_LICENSE.license : license];
  });
  expect(declared).toEqual(members.map((member) => [member, OPEN_COMPLIANCE_LICENSE.license]));
});

test("the credit matches the license and homepage Astryx declares", () => {
  for (const name of ASTRYX_CREDIT.packages) {
    const manifest = JSON.parse(readFileSync(new URL(`../node_modules/${name}/package.json`, import.meta.url), "utf8")) as {
      license: string;
      homepage: string;
    };
    expect(manifest.license).toBe(ASTRYX_CREDIT.license);
    expect(manifest.homepage.replace(/#.*$/, "")).toBe(ASTRYX_CREDIT.homepage);
  }
});

test("the shared ui stylesheets style only classes the app renders, and no unapproved Astryx internals", () => {
  const src = new URL("../src/", import.meta.url);
  const classNamesIn = (file: string) => {
    const sheet = readFileSync(new URL(file, src), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    return new Set([...sheet.matchAll(/([^{}]+)\{/g)]
      .flatMap(([, selector]) => [...selector!.matchAll(/\.(-?[_a-zA-Z][\w-]*)/g)].map(([, name]) => name!)));
  };
  const uiClasses = classNamesIn("ui/ui.css");
  const shellClasses = classNamesIn("ui/shell.css");
  expect(uiClasses.size).toBeGreaterThan(0);
  expect(shellClasses.size).toBeGreaterThan(0);
  const code = readdirSync(src, { recursive: true, encoding: "utf8" })
    .filter((path) => /\.tsx?$/.test(path))
    .map((path) => readFileSync(new URL(path, src), "utf8"))
    .join("\n");
  // DESIGN.md §4.8: ui.css never reaches into Astryx internals; shell.css keeps only the documented shell exceptions.
  expect([...uiClasses].filter((name) => name.startsWith("astryx-"))).toEqual([]);
  expect([...uiClasses].filter((name) => !new RegExp(`(?<![\\w-])${name}(?![\\w-])`).test(code))).toEqual([]);
  expect([...shellClasses].filter((name) => name.startsWith("astryx-")).sort()).toEqual([
    "astryx-app-shell-sidenav",
    "astryx-layout-content",
    "astryx-mobile-nav-drawer",
  ]);
  expect([...shellClasses].filter((name) => !name.startsWith("astryx-") && !new RegExp(`(?<![\\w-])${name}(?![\\w-])`).test(code))).toEqual([]);
});

test("no stylesheet under src pulls in another with @import, which the lint cannot see", () => {
  const src = new URL("../src/", import.meta.url);
  const sheets = readdirSync(src, { recursive: true, encoding: "utf8" })
    .filter((path) => /\.(css|pcss|postcss|sss|scss|sass|less|styl|stylus)$/.test(path));
  expect(sheets.length).toBeGreaterThan(0);
  const importing = sheets.filter((path) => /@import\b/i.test(readFileSync(new URL(path, src), "utf8").replace(/\/\*[\s\S]*?\*\//g, "")));
  expect(importing).toEqual([]);
});
