import { readdirSync, readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { ASTRYX_CREDIT, OPEN_COMPLIANCE_LICENSE } from "../src/about/credits";

type Notifications = components["schemas"]["Notifications"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function mockSession(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("a toast appears in the app's own viewport, not a fallback one", async ({ page }) => {
  await mockSession(page);
  let settings = {
    slug: operator.workspaceId,
    publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
    title: "Trust Center",
    summary: null as string | null,
    subprocessorsEnabled: false,
    updatedAt: null as string | null,
    updatedBy: null as { id: string; displayName: string; active: boolean } | null,
  };
  await page.route(/\/api\/trust-center$/, (route) => route.fulfill({
    json: {
      access: operator,
      documentStorageAvailable: true,
      settings,
      documents: [],
      publishedCount: 0,
      withdrawnCount: 0,
      subprocessors: [],
    },
  }));
  await page.route(/\/api\/trust-center\/settings$/, (route) => {
    settings = {
      ...settings,
      subprocessorsEnabled: true,
      updatedAt: "2026-12-06T12:30:00Z",
      updatedBy: { id: operator.memberId, displayName: "Priya Shah", active: true },
    };
    return route.fulfill({ status: 200, json: { access: operator, settings } });
  });
  await page.goto("/trust-center");

  await page.getByRole("region", { name: "Subprocessor list", exact: true }).getByRole("button", { name: "Turn on", exact: true }).click();
  // Astryx also announces the message in a one-pixel live region (role "status") that is last in the document,
  // so look for it inside the layer region that holds toasts; the live region is outside it.
  const viewport = page.getByRole("region", { name: "Notifications", exact: true });
  await expect(viewport.getByText("Subprocessor list turned on")).toBeVisible();
  await expect(page.locator("[data-astryx-toast-fallback]")).toHaveCount(0);
});

async function openNotificationsAsOperator(page: Page, access: WorkspaceAccess = operator) {
  await mockSession(page, access);
  await page.route(/\/api\/notifications(?:\?|$)/, (route) => route.fulfill({
    json: { access, settings: null, channels: [], deliveries: [], nextAfter: null } satisfies Notifications,
  }));
  await page.goto("/?view=notifications");
  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
}

test.describe("About", () => {
  test("opens from the account area with Open Compliance and Astryx license links, and returns focus on close", async ({ page }) => {
    await openNotificationsAsOperator(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const opener = nav.getByRole("button", { name: "Operator" });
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
    await expect(credit.getByRole("link", { name: /^Astryx/ }).first()).toHaveAttribute("href", ASTRYX_CREDIT.homepage);
    await expect(credit.getByRole("link", { name: /Astryx license/ })).toHaveAttribute("href", ASTRYX_CREDIT.licenseText);
    for (const name of ASTRYX_CREDIT.packages) await expect(dialog.getByText(name, { exact: true })).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Close" })).toHaveCount(1);

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(opener).toBeFocused();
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
