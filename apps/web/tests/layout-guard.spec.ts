import { expect, test, type Page } from "@playwright/test";
import { ESLint } from "eslint";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type { Check } from "../src/api";
import { activityEvent, activityPath, operator, priya } from "./support/activityMocks";
import { routeChecks } from "./support/checkRoutes";
import { mockOperatorWorkspace, routeOpenedCheck } from "./support/headerViews";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const srcRoot = join(webRoot, "src");

function findCssOutsideUi(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "ui" || rel.startsWith("ui/")) continue;
      findCssOutsideUi(full, found);
    } else if (entry.isFile() && /\.(css|pcss|postcss|sss|scss|sass|less|styl|stylus)$/.test(entry.name)) {
      found.push(`src/${rel}`);
    }
  }
  return found.sort();
}

let srcLintResultsPromise: Promise<ESLint.LintResult[]> | undefined;

function lintSrc(): Promise<ESLint.LintResult[]> {
  srcLintResultsPromise ??= new ESLint({ cwd: webRoot }).lintFiles(["src"]);
  return srcLintResultsPromise;
}

test("no screen file outside src/ui violates oc-layout/screen-owns-no-layout", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/screen-owns-no-layout")
      .map(({ line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} ${message}`),
  );
  expect(violations, `${violations.length} oc-layout violations remain`).toEqual([]);
});

test("no file in src violates oc-layout/no-deep-heading or oc-layout/no-small-buttons", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/no-deep-heading" || ruleId === "oc-layout/no-small-buttons")
      .map(({ ruleId, line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} [${ruleId}] ${message}`),
  );
  expect(violations, `${violations.length} heading/button hierarchy violations remain`).toEqual([]);
});

test("eslint-suppressions.json has no oc-layout/*, no-restricted-imports, or no-restricted-syntax suppressions", () => {
  const suppressions = JSON.parse(
    readFileSync(join(webRoot, "eslint-suppressions.json"), "utf8"),
  ) as Record<string, Record<string, { count?: number }>>;

  const ocLayoutKeys: string[] = [];
  const restrictedImportKeys: string[] = [];
  let restrictedSyntaxTotal = 0;
  for (const [file, rules] of Object.entries(suppressions)) {
    for (const [rule, entry] of Object.entries(rules)) {
      if (rule.startsWith("oc-layout/")) ocLayoutKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-imports") restrictedImportKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-syntax") restrictedSyntaxTotal += entry.count ?? 0;
    }
  }

  expect(ocLayoutKeys).toEqual([]);
  expect(restrictedImportKeys).toEqual([]);
  expect(restrictedSyntaxTotal).toBe(0);
});

test("no stylesheet exists under src outside src/ui", () => {
  expect(findCssOutsideUi(srcRoot)).toEqual([]);
});

async function measurePageScrollOwnership(page: Page) {
  return page.evaluate(() => {
    const main = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const heading = document.querySelector<HTMLElement>("h1");
    const inner = main
      ? [...main.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const splitPanes = main?.querySelector<HTMLElement>(".oc-split-panes") ?? null;
    const isScrollable = (el: HTMLElement | null) => {
      if (!el) return false;
      const style = window.getComputedStyle(el);
      return (style.overflowY === "auto" || style.overflowY === "scroll") && el.scrollHeight > el.clientHeight + 2;
    };

    const mainScrollable = isScrollable(main);
    const innerScrollable = isScrollable(inner);
    const splitPanesScrollable = isScrollable(splitPanes);
    const headingTopBefore = heading?.getBoundingClientRect().top ?? 0;

    let headingScrolledWithMain = false;
    if (main && mainScrollable) {
      const target = Math.min(240, main.scrollHeight - main.clientHeight);
      main.scrollTop = target;
      const after = heading?.getBoundingClientRect().top ?? headingTopBefore;
      headingScrolledWithMain = after < headingTopBefore - 10;
      main.scrollTop = 0;
    }

    let headingStayedPinnedOnInnerScroll = false;
    if (inner && innerScrollable) {
      const target = Math.min(240, inner.scrollHeight - inner.clientHeight);
      inner.scrollTop = target;
      const after = heading?.getBoundingClientRect().top ?? headingTopBefore;
      headingStayedPinnedOnInnerScroll = Math.abs(after - headingTopBefore) <= 1;
      inner.scrollTop = 0;
    }

    return {
      mainScrollable,
      innerScrollable,
      splitPanesScrollable,
      mainHeight: main ? main.getBoundingClientRect().height : 0,
      viewportHeight: window.innerHeight,
      headingScrolledWithMain,
      headingStayedPinnedOnInnerScroll,
      horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });
}

test("Page unpins its header on short and text-zoomed viewports and keeps it pinned at desktop height", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const events = Array.from({ length: 25 }, (_, index) =>
    activityEvent(
      String(1000 - index),
      "control_revised",
      `2026-12-07T${String(10 + Math.floor(index / 60)).padStart(2, "0")}:${String(59 - index).padStart(2, "0")}:00Z`,
      priya,
      { controlId: String(index + 1), controlRevision: 2, controlTitle: `Control ${index + 1}` },
    ),
  );
  await page.route(activityPath, (route) =>
    route.fulfill({ json: { access: operator, events, nextBefore: null } }),
  );
  const makeCheck = (index: number): Check => ({
    id: `check-${index + 1}`,
    title: `Automated check ${index + 1}`,
    description: `Recorded verification summary ${index + 1}.`,
    repository: "northwind/platform",
    checkedAt: `2026-12-07T09:${String(59 - index).padStart(2, "0")}:00Z`,
    status: "passed",
    rule: "Production repositories must retain verified change records.",
    observations: [],
  });
  const firstCheck = makeCheck(0);
  const checks = Array.from({ length: 25 }, (_, index) => (index === 0 ? firstCheck : makeCheck(index)));
  await routeOpenedCheck(page, firstCheck);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks } }));

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/settings/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true }).locator("tbody tr").first()).toBeVisible();

  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
    horizontalOverflow: 0,
  });

  // 200% browser zoom on a 1440x900 display (720x450 CSS px): header unpins and main scrolls the full page.
  await page.setViewportSize({ width: 720, height: 450 });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerScrollable: false,
    headingScrolledWithMain: true,
    horizontalOverflow: 0,
  });
  const zoomedActivity = await measurePageScrollOwnership(page);
  expect(zoomedActivity.mainHeight).toBeGreaterThan(zoomedActivity.viewportHeight * 0.6);

  // 200% root text resize at desktop height also unpins the header, then restores pinning at default scale.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerScrollable: false,
    headingScrolledWithMain: true,
  });
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
  });

  // Split-view Page (/evidence) also unpins its header at 200% zoom so split panes do not trap scroll.
  await page.setViewportSize({ width: 720, height: 450 });
  await page.goto("/evidence");
  await expect(page.getByRole("link", { name: /Automated check 1\b/ }).first()).toBeVisible();
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    splitPanesScrollable: false,
    headingScrolledWithMain: true,
    horizontalOverflow: 0,
  });
});
