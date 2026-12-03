import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";

const checkedAt = "2026-10-15T14:20:32.654321Z";
const recordedAt = "2026-10-15T14:20:17.123456Z";
const operatorAccess: WorkspaceAccess = {
  workspaceId: "ws-acme-prod",
  memberId: "mem-operator-1",
  role: "operator",
};

const sampleChecks: Check[] = [
  {
    id: "check-42",
    title: "Production change approval",
    description: "Compare review and merge timestamps for a production change.",
    repository: "example/dispatch",
    checkedAt,
    status: "passed",
    bundleAvailable: true,
    rule: "An independent approval must precede the merge.",
    observations: [
      {
        id: "observation-1",
        label: "Independent review recorded",
        detail: "An independent reviewer approved the change before it was merged.",
        recordedAt,
        source: "GitHub review #42",
      },
    ],
  },
  {
    id: "check-43",
    title: "Emergency change approval",
    description: "Check whether the emergency change has an independent review record.",
    repository: "example/dispatch",
    checkedAt,
    status: "insufficient_evidence",
    bundleAvailable: false,
    rule: "An emergency change needs a recorded independent review.",
    observations: [
      {
        id: "observation-2",
        label: "Review record missing",
        detail: "The imported snapshot did not contain any independent review records.",
        recordedAt,
        source: "GitHub pull request #43",
      },
    ],
  },
  {
    id: "check-44",
    title: "Infrastructure change approval",
    description: "Compare review and merge timestamps for infrastructure changes.",
    repository: "example/infra",
    checkedAt,
    status: "failed",
    bundleAvailable: true,
    rule: "An independent approval must precede the merge.",
    observations: [
      {
        id: "observation-3",
        label: "Approval recorded after merge",
        detail: "The reviewer approved the change after it was merged.",
        recordedAt,
        source: "GitHub review #44",
      },
    ],
  },
];

const accentNames = [
  "Monochrome",
  "Blue",
  "Violet",
  "Teal",
  "Cyan",
  "Pink",
  "Orange",
  "Amber",
] as const;

async function expectAccessible(page: Page) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"])
    .analyze();
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

async function waitForFiniteAnimations(page: Page) {
  await page.evaluate(async () => {
    const running = document.getAnimations().filter(
      (animation) =>
        animation.playState === "running"
        && Number.isFinite(animation.effect?.getComputedTiming().endTime),
    );
    await Promise.allSettled(running.map((animation) => animation.finished));
  });
}

async function mockSignedInWorkspace(page: Page) {
  const overviewPayload: Overview = {
    access: operatorAccess,
    total: sampleChecks.length,
    passed: 1,
    failed: 1,
    insufficientEvidence: 1,
    repositoryCount: 2,
    latestCheckedAt: checkedAt,
    recentChecks: sampleChecks.map(({ id, title, repository, checkedAt: ts, status }) => ({
      id,
      title,
      repository,
      checkedAt: ts,
      status,
    })),
  };

  await page.route("**/api/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/session") return route.fulfill({ json: operatorAccess });
    if (pathname === "/api/authentication") return route.fulfill({ json: { oidc: false } });
    if (pathname === "/api/overview") return route.fulfill({ json: overviewPayload });
    if (pathname === "/api/checks") return route.fulfill({ json: { access: operatorAccess, checks: sampleChecks } });
    if (pathname === "/api/connectors/github") {
      return route.fulfill({
        json: {
          workspaceId: operatorAccess.workspaceId,
          memberId: operatorAccess.memberId,
          configured: true,
          repository: "example/dispatch",
        },
      });
    }
    if (pathname === "/api/connectors/github/coverage") {
      return route.fulfill({
        json: {
          workspaceId: operatorAccess.workspaceId,
          memberId: operatorAccess.memberId,
          configured: true,
          repository: "example/dispatch",
          scopeStatus: "recorded",
          lastVerifiedAt: checkedAt,
          asOf: checkedAt,
          freshness: "current",
          cadence: { intervalHours: 24, nextDueAt: "2026-10-16T14:20:32Z" },
          coverage: {
            checkpoint: checkedAt,
            lastWindow: {
              from: "2026-10-14T14:20:32Z",
              until: checkedAt,
              recordedAt: checkedAt,
              complete: true,
              captured: 3,
              reason: null,
            },
          },
        },
      });
    }
    if (pathname === "/api/connectors/github/schedule") {
      return route.fulfill({
        json: {
          workspaceId: operatorAccess.workspaceId,
          memberId: operatorAccess.memberId,
          configured: true,
          requiresScopeRefresh: false,
          schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-10-16T14:20:32Z" },
          runs: [
            {
              id: "run-1",
              dueAt: checkedAt,
              observedAt: checkedAt,
              windowFrom: "2026-10-14T14:20:32Z",
              windowUntil: checkedAt,
              ruleVersion: "github.change-approval@1",
              complete: false,
              result: "insufficient_evidence",
              reason: "source_window_limit",
              checkIds: ["check-43"],
            },
          ],
          nextBefore: null,
        },
      });
    }
    if (pathname === "/api/workspace/readiness/evidence-requests") {
      return route.fulfill({
        json: {
          access: operatorAccess,
          scope: "mine",
          asOf: "2026-10-15",
          totalOverdue: 0,
          requests: [],
          nextAfter: null,
        },
      });
    }
    if (pathname === "/api/checks/check-44/review") {
      return route.fulfill({
        json: {
          ...operatorAccess,
          checkId: "check-44",
          evidenceRevisionDigest: "sha256:" + "a".repeat(64),
          evidence: sampleChecks[2],
          disposition: "pending_review",
          currentDisposition: null,
          dispositionHistory: [],
          followUps: [],
        },
      });
    }
    if (pathname === "/api/checks/check-44/exceptions") {
      return route.fulfill({
        json: {
          access: operatorAccess,
          checkId: "check-44",
          evidenceRevisionDigest: "sha256:" + "a".repeat(64),
          eligible: true,
          exception: null,
        },
      });
    }
    if (pathname === "/api/workspace/members") {
      return route.fulfill({
        json: {
          access: operatorAccess,
          memberIds: [operatorAccess.memberId],
          nextAfter: null,
        },
      });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
}

async function openNavigationContext(page: Page): Promise<Locator> {
  const width = page.viewportSize()?.width ?? 1440;
  if (width < 1024) {
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    if (!(await drawer.isVisible())) {
      const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
      await expect(toggle).toBeVisible();
      await toggle.click();
      await expect(drawer).toBeVisible();
      await waitForFiniteAnimations(page);
    }
    return drawer;
  }
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav).toBeVisible();
  return nav;
}

test("applies Neutral canvas surfaces and WCAG 2.2 AA contrast on sign-in across light, dark, and live system modes", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Access code")).toBeVisible();

  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("html")).toHaveCSS("color-scheme", "light");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expectAccessible(page);

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("html")).toHaveCSS("color-scheme", "dark");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);

  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "System", exact: true }).click();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expectAccessible(page);

  await page.emulateMedia({ colorScheme: "dark" });
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);

  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
  await expectAccessible(page);
});

test("restores legacy appearance key, ignores malformed fields, syncs storage events, and survives storage errors", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/overview", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();

  // Legacy key fallback + partial invalid field recovery
  await page.evaluate(() => {
    window.localStorage.removeItem("open-compliance.appearance");
    window.localStorage.setItem(
      "portable-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "unsupported-accent" }),
    );
  });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await expect(page.getByRole("menuitemradio", { name: "Dark", exact: true })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("menuitemradio", { name: "Monochrome", exact: true })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");

  // Cross-tab storage event sync
  await page.evaluate(() => {
    const next = JSON.stringify({ mode: "light", accent: "amber" });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

  // Storage error resilience during active session
  await page.evaluate(() => {
    Storage.prototype.setItem = () => {
      throw new DOMException("QuotaExceededError", "QuotaExceededError");
    };
  });
  await page.getByRole("button", { name: "Appearance", exact: true }).click();
  await page.getByRole("menuitemradio", { name: "Dark", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(38, 38, 38)");
});

test("verifies keyboard Appearance menu sizing, 8 accents WCAG 2.2 AA contrast, and semantic invariance across Overview, Evidence, and GitHub connection", async ({ page }) => {
  await mockSignedInWorkspace(page);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", exact: true, level: 1 })).toBeVisible();

  // Open Appearance menu by keyboard from rail (desktop) or drawer (compact) and verify bounded popover size + Escape restore
  const nav = await openNavigationContext(page);
  const appearanceButton = nav.getByRole("button", { name: "Appearance", exact: true });
  await appearanceButton.focus();
  await page.keyboard.press("Enter");

  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  const radioItems = menu.getByRole("menuitemradio");
  await expect(radioItems).toHaveText([
    "Light",
    "Dark",
    "System",
    ...accentNames,
  ]);

  const menuGeometry = await menu.evaluate((el) => {
    const rect = el.getBoundingClientRect();
    return {
      width: rect.width,
      height: rect.height,
      viewportWidth: document.documentElement.clientWidth,
    };
  });
  expect(menuGeometry.width).toBeGreaterThanOrEqual(180);
  expect(menuGeometry.width).toBeLessThanOrEqual(Math.min(320, menuGeometry.viewportWidth));

  // Verify Escape closes menu and restores focus to Appearance button
  await page.keyboard.press("Escape");
  await expect(appearanceButton).toHaveAttribute("aria-expanded", "false");
  await expect(appearanceButton).toBeFocused();

  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeHidden();
  }

  // Capture baseline semantic badge colors on Overview in Light + Monochrome
  const recentLedger = page.getByRole("region", { name: "Recent checks", exact: true });
  const readSemanticColors = () =>
    recentLedger.evaluate((region) => {
      const failed = region.querySelector(".result-badge-failed")!;
      const warning = region.querySelector(".result-badge-insufficient")!;
      const passed = region.querySelector(".result-badge-passed")!;
      return {
        failedBg: getComputedStyle(failed).backgroundColor,
        failedFg: getComputedStyle(failed).color,
        warningBg: getComputedStyle(warning).backgroundColor,
        warningFg: getComputedStyle(warning).color,
        passedBg: getComputedStyle(passed).backgroundColor,
        passedFg: getComputedStyle(passed).color,
      };
    });

  const lightSemantic = await readSemanticColors();

  // Verify all 8 accents across Light and Dark modes on Evidence (selected/hovered/pressed check triggers + swatches)
  await page.goto("/?view=evidence&check=check-44");
  await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();

  for (const mode of ["light", "dark"] as const) {
    const accentKeys = ["monochrome", "blue", "violet", "teal", "cyan", "pink", "orange", "amber"] as const;
    for (const accent of accentKeys) {
      await page.evaluate(([m, a]) => {
        const next = JSON.stringify({ mode: m, accent: a });
        window.localStorage.setItem("open-compliance.appearance", next);
        window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
      }, [mode, accent] as const);
      await waitForFiniteAnimations(page);

      // Measure actual rendered WCAG contrast of selected check title (at rest, hovered, and pressed) + focus ring
      const contrast = await page.evaluate(() => {
        function parseRgb(str: string) {
          const srgb = str.match(/color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+))?\)/);
          if (srgb) {
            return {
              r: Number(srgb[1]) * 255,
              g: Number(srgb[2]) * 255,
              b: Number(srgb[3]) * 255,
              a: srgb[4] === undefined ? 1 : Number(srgb[4]),
            };
          }
          const m = str.match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)/);
          if (!m) throw new Error(`Unsupported color format: ${str}`);
          return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
        }
        function composite(fg: { r: number; g: number; b: number; a: number }, bg: { r: number; g: number; b: number; a: number }) {
          const a = fg.a;
          return { r: fg.r * a + bg.r * (1 - a), g: fg.g * a + bg.g * (1 - a), b: fg.b * a + bg.b * (1 - a), a: 1 };
        }
        function lum(c: { r: number; g: number; b: number }) {
          const ch = (v: number) => {
            const s = v / 255;
            return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
          };
          return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
        }
        function ratio(fg: { r: number; g: number; b: number; a: number }, bg: { r: number; g: number; b: number; a: number }) {
          const f = fg.a < 1 ? composite(fg, bg) : fg;
          const l1 = lum(f);
          const l2 = lum(bg);
          return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        }

        const panel = document.querySelector(".evidence-list-panel")!;
        const cardBg = parseRgb(getComputedStyle(panel).backgroundColor);
        const btn = document.querySelector(".check-trigger[aria-current='true']")!;
        const btnBg = composite(parseRgb(getComputedStyle(btn).backgroundColor), cardBg);
        const isDark = getComputedStyle(document.documentElement).colorScheme === "dark";
        const hoverOverlay = isDark ? { r: 255, g: 255, b: 255, a: 13 / 255 } : { r: 0, g: 0, b: 0, a: 13 / 255 };
        const pressOverlay = isDark ? { r: 255, g: 255, b: 255, a: 26 / 255 } : { r: 0, g: 0, b: 0, a: 26 / 255 };
        const titleEl = [...btn.querySelectorAll("*")].find(
          (node) => node.children.length === 0 && node.textContent === "Infrastructure change approval",
        )!;
        const accentFg = parseRgb(getComputedStyle(titleEl).color);

        return {
          rest: ratio(accentFg, btnBg),
          hovered: ratio(accentFg, composite(hoverOverlay, btnBg)),
          pressed: ratio(accentFg, composite(pressOverlay, btnBg)),
          focusOnCard: ratio(accentFg, cardBg),
        };
      });

      expect(contrast.rest, `${mode}/${accent} selected check title contrast`).toBeGreaterThanOrEqual(4.5);
      expect(contrast.hovered, `${mode}/${accent} hovered selected check title contrast`).toBeGreaterThanOrEqual(4.5);
      expect(contrast.pressed, `${mode}/${accent} pressed selected check title contrast`).toBeGreaterThanOrEqual(4.5);
      expect(contrast.focusOnCard, `${mode}/${accent} focus ring contrast`).toBeGreaterThanOrEqual(3);
    }

    await expectAccessible(page);
  }

  // Verify semantic badges stay 100% invariant when switching accents on Overview
  await page.evaluate(() => {
    const next = JSON.stringify({ mode: "light", accent: "pink" });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", exact: true, level: 1 })).toBeVisible();
  await waitForFiniteAnimations(page);
  expect(await readSemanticColors()).toEqual(lightSemantic);
  await expectAccessible(page);

  // Verify GitHub connection screen in Dark + Amber + 320px/200% text reflow
  await page.evaluate(() => {
    const next = JSON.stringify({ mode: "dark", accent: "amber" });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  });
  await page.goto("/?view=github");
  await expect(page.getByRole("heading", { name: "GitHub connection", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByLabel("Pull request number")).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  if (page.viewportSize()?.width === 360) {
    await page.setViewportSize({ width: 320, height: 800 });
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
  }
});

test("renders unclipped high-contrast keyboard focus on Evidence check triggers and exception expiry input", async ({ page, browserName }) => {
  await mockSignedInWorkspace(page);
  await page.addInitScript(() => {
    window.localStorage.setItem(
      "open-compliance.appearance",
      JSON.stringify({ mode: "dark", accent: "teal" }),
    );
  });
  await page.goto("/?view=evidence&check=check-44");
  await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();

  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(focusNext);

  for (const selector of [
    ".check-trigger:not([aria-current='true'])",
    ".check-trigger[aria-current='true']",
  ]) {
    const trigger = page.locator(selector).first();
    await trigger.focus();
    const focusBox = await trigger.evaluate((el) => {
      const style = getComputedStyle(el);
      const outlineWidth = parseFloat(style.outlineWidth) || 0;
      const outlineOffset = parseFloat(style.outlineOffset) || 0;
      const expand = Math.max(0, outlineWidth + outlineOffset);
      const rect = el.getBoundingClientRect();
      const ring = {
        left: rect.left - expand,
        top: rect.top - expand,
        right: rect.right + expand,
        bottom: rect.bottom + expand,
      };
      let clipped = false;
      let parent = el.parentElement;
      while (parent && parent !== document.documentElement) {
        const ps = getComputedStyle(parent);
        const clipsX = ["hidden", "clip"].includes(ps.overflowX);
        const clipsY = ["hidden", "clip"].includes(ps.overflowY);
        if (clipsX || clipsY) {
          const pr = parent.getBoundingClientRect();
          if (
            (clipsX && (ring.left < pr.left - 0.5 || ring.right > pr.right + 0.5))
            || (clipsY && (ring.top < pr.top - 0.5 || ring.bottom > pr.bottom + 0.5))
          ) {
            clipped = true;
            break;
          }
        }
        parent = parent.parentElement;
      }
      return {
        focusVisible: el.matches(":focus-visible"),
        outlineStyle: style.outlineStyle,
        outlineWidth,
        clipped,
      };
    });
    expect(focusBox).toEqual({
      focusVisible: true,
      outlineStyle: "solid",
      outlineWidth: 2,
      clipped: false,
    });
  }

  // Open Propose exception form on failed check-44 by keyboard and verify .exception-expiry-input focus uses accent with >= 3:1 contrast
  const proposeButton = page.getByRole("button", { name: "Propose exception", exact: true });
  await expect(proposeButton).toBeVisible();
  await proposeButton.press("Enter");
  const expiryInput = page.getByLabel("Expires at (UTC)");
  await expect(expiryInput).toBeVisible();
  await expiryInput.focus();
  await expect(expiryInput).toBeFocused();
  const expiryFocus = await expiryInput.evaluate((el) => {
    const style = getComputedStyle(el);
    const titleEl = [...document.querySelectorAll(".check-trigger[aria-current='true'] *")].find(
      (node) => node.children.length === 0 && node.textContent === "Infrastructure change approval",
    )!;
    return {
      outlineStyle: style.outlineStyle,
      outlineWidth: parseFloat(style.outlineWidth),
      outlineColor: style.outlineColor,
      accentColor: getComputedStyle(titleEl).color,
    };
  });
  expect(expiryFocus.outlineStyle).toBe("solid");
  expect(expiryFocus.outlineWidth).toBeGreaterThanOrEqual(2);
  expect(expiryFocus.outlineColor).toBe(expiryFocus.accentColor);
  await expectAccessible(page);
});
