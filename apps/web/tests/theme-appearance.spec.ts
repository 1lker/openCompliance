import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { checkSummaryPage } from "./support/checkRoutes";
import { memberPage } from "./support/personPicker";

type ScopeEntry = components["schemas"]["ScopeEntry"];
type ScopeEvidenceControl = import("../src/scoped-control-evidence/transport").ScopeEvidenceControl;

const checkedAt = "2026-10-15T14:20:32.654321Z";
const recordedAt = "2026-10-15T14:20:17.123456Z";
const operatorAccess: WorkspaceAccess = {
  workspaceId: "ws-acme-prod",
  memberId: "mem-operator-1",
  role: "operator",
};
const reviewerAccess: WorkspaceAccess = {
  workspaceId: "ws-acme-prod",
  memberId: "mem-reviewer-1",
  role: "reviewer",
};
const testerAccess: WorkspaceAccess = {
  workspaceId: "ws-acme-prod",
  memberId: "mem-tester-1",
  role: "tester",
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

const primaryScope: ScopeEntry = {
  id: "9007199254740995",
  kind: "system",
  name: "Core payments",
  description: "Handles production settlement.",
  createdAt: "2026-10-10T09:00:00Z",
  createdByMemberId: operatorAccess.memberId,
};

const sampleScopedControl: ScopeEvidenceControl = {
  id: "9007199254741005",
  title: "Enforce production change approvals",
  revision: 2,
  ownerMemberId: operatorAccess.memberId,
  ownerActive: true,
  evidenceStatus: "current",
  hasCurrentManualEvidence: true,
  hasCurrentCheckEvidence: true,
  currentCheckOutcomes: { passed: 1, failed: 0, insufficientEvidence: 0 },
  freshness: { state: "current", date: "2026-10-12" },
  evidenced: true,
};

const sampleCompensatingControl: Control = {
  id: "9007199254741005",
  title: "Enforce production change approvals",
  objective: "Ensure every production change has an independent approval record.",
  scope: "Production repositories and deployment pipelines.",
  ownerMemberId: operatorAccess.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-10-01T10:00:00Z",
  createdByMemberId: operatorAccess.memberId,
  revision: 2,
  revisedAt: "2026-10-10T10:00:00Z",
  revisedByMemberId: operatorAccess.memberId,
};

const accentKeys = [
  "monochrome",
  "blue",
  "violet",
  "teal",
  "cyan",
  "pink",
  "orange",
  "amber",
] as const;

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

const themeModes = [
  { mode: "light", colorScheme: "light", label: "light" },
  { mode: "dark", colorScheme: "dark", label: "dark" },
  { mode: "system", colorScheme: "light", label: "system-light" },
  { mode: "system", colorScheme: "dark", label: "system-dark" },
] as const;

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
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

async function settleAnimations(page: Page) {
  await page.evaluate(() => {
    for (const animation of document.getAnimations()) {
      if (
        animation.playState === "running"
        && Number.isFinite(animation.effect?.getComputedTiming().endTime)
      ) {
        try {
          animation.finish();
        } catch {
          // Non-finishable browser-driven animations can be ignored.
        }
      }
    }
  });
}

async function installContrastHelpers(page: Page) {
  await page.addInitScript(() => {
    type Rgba = { r: number; g: number; b: number; a: number };

    function clampByte(value: number): number {
      return Math.max(0, Math.min(255, value));
    }

    function parseCssColor(raw: string): Rgba | null {
      const value = raw.trim();
      if (!value || value === "transparent" || value === "none") {
        return { r: 0, g: 0, b: 0, a: 0 };
      }
      const srgb = value.match(
        /color\(srgb\s+([+-]?[\d.]+)\s+([+-]?[\d.]+)\s+([+-]?[\d.]+)(?:\s*\/\s*([+-]?[\d.]+%?))?\)/,
      );
      if (srgb) {
        const alphaRaw = srgb[4];
        const a = alphaRaw === undefined
          ? 1
          : alphaRaw.endsWith("%")
            ? Number(alphaRaw.slice(0, -1)) / 100
            : Number(alphaRaw);
        return {
          r: clampByte(Number(srgb[1]) * 255),
          g: clampByte(Number(srgb[2]) * 255),
          b: clampByte(Number(srgb[3]) * 255),
          a,
        };
      }
      const rgb = value.match(
        /rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+%?))?\s*\)/,
      );
      if (rgb) {
        const alphaRaw = rgb[4];
        const a = alphaRaw === undefined
          ? 1
          : alphaRaw.endsWith("%")
            ? Number(alphaRaw.slice(0, -1)) / 100
            : Number(alphaRaw);
        return {
          r: clampByte(Number(rgb[1])),
          g: clampByte(Number(rgb[2])),
          b: clampByte(Number(rgb[3])),
          a,
        };
      }
      return null;
    }

    function compositeOver(fg: Rgba, bg: Rgba): Rgba {
      const outA = fg.a + bg.a * (1 - fg.a);
      if (outA <= 0) return { r: 0, g: 0, b: 0, a: 0 };
      return {
        r: (fg.r * fg.a + bg.r * bg.a * (1 - fg.a)) / outA,
        g: (fg.g * fg.a + bg.g * bg.a * (1 - fg.a)) / outA,
        b: (fg.b * fg.a + bg.b * bg.a * (1 - fg.a)) / outA,
        a: outA,
      };
    }

    function extractGradientOverlays(bgImage: string): Rgba[] {
      if (!bgImage || bgImage === "none") return [];
      const colors: Rgba[] = [];
      const tokenRe = /color\(srgb[^)]+\)|rgba?\([^)]+\)/g;
      let depth = 0;
      let current = "";
      const layers: string[] = [];
      for (const ch of bgImage) {
        if (ch === "(") depth += 1;
        if (ch === ")") depth = Math.max(0, depth - 1);
        if (ch === "," && depth === 0) {
          layers.push(current.trim());
          current = "";
        } else {
          current += ch;
        }
      }
      if (current.trim()) layers.push(current.trim());

      for (const layer of layers) {
        if (!layer.startsWith("linear-gradient(")) continue;
        const firstMatch = layer.match(tokenRe)?.[0];
        if (!firstMatch) continue;
        const parsed = parseCssColor(firstMatch);
        if (parsed && parsed.a > 0) colors.push(parsed);
      }
      return colors;
    }

    function resolveElementPaint(el: Element): Rgba {
      const chain: Element[] = [];
      let cur: Element | null = el;
      while (cur) {
        chain.push(cur);
        cur = cur.parentElement;
      }
      chain.reverse();

      const isDark = getComputedStyle(document.documentElement).colorScheme === "dark";
      let acc: Rgba = isDark
        ? { r: 38, g: 38, b: 38, a: 1 }
        : { r: 255, g: 255, b: 255, a: 1 };

      for (const node of chain) {
        const cs = getComputedStyle(node);
        const bg = parseCssColor(cs.backgroundColor);
        if (bg && bg.a > 0) acc = compositeOver(bg, acc);
        const gradients = extractGradientOverlays(cs.backgroundImage);
        for (const overlay of [...gradients].reverse()) {
          acc = compositeOver(overlay, acc);
        }
      }
      return acc;
    }

    function resolveBackdropBehind(el: Element): Rgba {
      if (!el.parentElement) return resolveElementPaint(document.documentElement);
      return resolveElementPaint(el.parentElement);
    }

    function relativeLuminance(c: Rgba): number {
      const ch = (v: number) => {
        const s = v / 255;
        return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
    }

    function contrastRatio(fgRaw: Rgba, bgOpaque: Rgba): number {
      const fg = fgRaw.a < 1 ? compositeOver(fgRaw, bgOpaque) : fgRaw;
      const l1 = relativeLuminance(fg);
      const l2 = relativeLuminance(bgOpaque);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    Object.assign(window, {
      __ocContrast: {
        textContrast(el: Element): number {
          const cs = getComputedStyle(el);
          const fg = parseCssColor(cs.color);
          if (!fg) throw new Error(`Unparseable color: ${cs.color}`);
          return contrastRatio(fg, resolveElementPaint(el));
        },
        fillVsBackdropContrast(el: Element): number {
          const fill = resolveElementPaint(el);
          const backdrop = resolveBackdropBehind(el);
          return contrastRatio(fill, backdrop);
        },
        borderContrast(el: Element): number {
          const cs = getComputedStyle(el);
          const border = parseCssColor(cs.borderTopColor);
          if (!border) throw new Error(`Unparseable borderColor: ${cs.borderTopColor}`);
          const inside = resolveElementPaint(el);
          const outside = resolveBackdropBehind(el);
          return Math.min(contrastRatio(border, inside), contrastRatio(border, outside));
        },
        outlineContrast(el: Element): {
          focusVisible: boolean;
          outlineStyle: string;
          outlineWidth: number;
          ratio: number;
        } {
          const cs = getComputedStyle(el);
          const outlineWidth = parseFloat(cs.outlineWidth) || 0;
          const outlineOffset = parseFloat(cs.outlineOffset) || 0;
          const outlineColor = parseCssColor(cs.outlineColor);
          if (!outlineColor) throw new Error(`Unparseable outlineColor: ${cs.outlineColor}`);
          const surface = outlineOffset < 0 ? resolveElementPaint(el) : resolveBackdropBehind(el);
          return {
            focusVisible: el.matches(":focus-visible"),
            outlineStyle: cs.outlineStyle,
            outlineWidth,
            ratio: contrastRatio(outlineColor, surface),
          };
        },
      },
    });
  });
}

async function mockSignedInWorkspace(
  page: Page,
  getAccess: () => WorkspaceAccess = () => operatorAccess,
) {
  await page.route("**/api/**", async (route) => {
    const access = getAccess();
    const url = new URL(route.request().url());
    const pathname = url.pathname;
    const overviewPayload: Overview = {
      access,
      total: sampleChecks.length,
      passed: 1,
      failed: 1,
      insufficientEvidence: 1,
      tenantCount: 0, repositoryCount: 2,
      latestCheckedAt: checkedAt,
      recentChecks: sampleChecks.map(({ id, title, repository, checkedAt: ts, status }) => ({
        id,
        title,
        repository,
        checkedAt: ts,
        status,
      })),
    };

    if (pathname === "/api/session") return route.fulfill({ json: access });
    if (pathname === "/api/authentication") return route.fulfill({ json: { oidc: false } });
    if (pathname === "/api/overview") return route.fulfill({ json: overviewPayload });
    if (pathname === "/api/check-summaries") {
      return route.fulfill({ json: checkSummaryPage({ access, checks: sampleChecks }, route.request().url()) });
    }
    const detail = pathname.match(/^\/api\/checks\/([^/]+)$/);
    if (detail) {
      const check = sampleChecks.find(({ id }) => id === decodeURIComponent(detail[1]!));
      return check ? route.fulfill({ json: { access, check } }) : route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (pathname === "/api/program/scope") {
      return route.fulfill({ json: { access, entries: [primaryScope], nextBefore: null } });
    }
    if (pathname === "/api/workspace/readiness/control-evidence") {
      return route.fulfill({
        json: {
          access,
          scopeEntry: { id: primaryScope.id, kind: primaryScope.kind, name: primaryScope.name },
          asOf: checkedAt,
          counts: {
            currentEvidence: 1, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0,
            currentCheckOutcomes: sampleScopedControl.currentCheckOutcomes,
          },
          controls: [sampleScopedControl],
          nextBefore: null,
        },
      });
    }
    if (pathname === "/api/controls") {
      return route.fulfill({
        json: { access, controls: [sampleCompensatingControl], nextBefore: null },
      });
    }
    if (pathname === "/api/connectors/github") {
      return route.fulfill({
        json: {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          configured: true,
          repository: "example/dispatch",
        },
      });
    }
    if (pathname === "/api/connectors/github/coverage") {
      return route.fulfill({
        json: {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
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
          workspaceId: access.workspaceId,
          memberId: access.memberId,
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
          access,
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
          ...access,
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
          access,
          checkId: "check-44",
          evidenceRevisionDigest: "sha256:" + "a".repeat(64),
          eligible: true,
          exception: null,
        },
      });
    }
    if (pathname === "/api/workspace/members") {
      return route.fulfill({
        json: memberPage(access, [[operatorAccess.memberId, "Example Operator"]]),
      });
    }
    if (pathname === "/api/findings") {
      return route.fulfill({
        json: { access, reports: [], nextBefore: null },
      });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
}

async function applyThemeChoice(
  page: Page,
  mode: "light" | "dark" | "system",
  colorScheme: "light" | "dark",
  accent: (typeof accentKeys)[number],
) {
  await page.emulateMedia({ colorScheme });
  await page.evaluate(([m, a]) => {
    const next = JSON.stringify({ mode: m, accent: a });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  }, [mode, accent] as const);
  await settleAnimations(page);
}

async function focusInKeyboardModality(page: Page, target: Locator, browserName?: string) {
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  const tabKey = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(tabKey);
  await target.focus();
  await settleAnimations(page);
}

// Astryx lands focus on the first row of a keyboard-opened menu one frame after the menu is visible, and that
// landing replaces any focus an earlier ArrowDown already set. Wait for the landing, then step down with real
// key presses until the row has focus.
async function arrowDownToMenuItem(page: Page, menu: Locator, item: Locator) {
  await expect(menu.getByRole("menuitemradio").first()).toBeFocused();
  for (let step = 0; step < 12; step += 1) {
    if (await item.evaluate((el) => document.activeElement === el)) break;
    await page.keyboard.press("ArrowDown");
  }
}

async function measureControlStates(
  page: Page,
  control: Locator,
  textTargets: Locator[],
  label: string,
  browserName?: string,
  options?: { checkUnclipped?: boolean },
) {
  await control.scrollIntoViewIfNeeded();
  await page.mouse.move(1, 1);
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await settleAnimations(page);

  for (const [idx, textTarget] of textTargets.entries()) {
    const restContrast = await textTarget.evaluate((el) =>
      (window as unknown as { __ocContrast: { textContrast(node: Element): number } }).__ocContrast.textContrast(el),
    );
    expect(restContrast, `${label}[${idx}] rest text contrast`).toBeGreaterThanOrEqual(4.5);
  }

  // Real keyboard focus (:focus-visible)
  await focusInKeyboardModality(page, control, browserName);
  const focusInfo = await control.evaluate((el, checkClip) => {
    const outline = (window as unknown as {
      __ocContrast: {
        outlineContrast(node: Element): {
          focusVisible: boolean;
          outlineStyle: string;
          outlineWidth: number;
          ratio: number;
        };
      };
    }).__ocContrast.outlineContrast(el);
    let clipped = false;
    if (checkClip) {
      const cs = getComputedStyle(el);
      const expand = Math.max(0, (parseFloat(cs.outlineWidth) || 0) + (parseFloat(cs.outlineOffset) || 0));
      const r = el.getBoundingClientRect();
      let p = el.parentElement;
      while (p && p !== document.documentElement) {
        const ps = getComputedStyle(p);
        const clipsX = ["hidden", "clip"].includes(ps.overflowX);
        const clipsY = ["hidden", "clip"].includes(ps.overflowY);
        if (clipsX || clipsY) {
          const pr = p.getBoundingClientRect();
          if (
            (clipsX && (r.left - expand < pr.left - 0.5 || r.right + expand > pr.right + 0.5))
            || (clipsY && (r.top - expand < pr.top - 0.5 || r.bottom + expand > pr.bottom + 0.5))
          ) {
            clipped = true;
            break;
          }
        }
        p = p.parentElement;
      }
    }
    return { ...outline, clipped };
  }, options?.checkUnclipped === true);
  expect(focusInfo.focusVisible, `${label} :focus-visible`).toBe(true);
  expect(focusInfo.outlineStyle, `${label} outlineStyle`).toBe("solid");
  expect(focusInfo.outlineWidth, `${label} outlineWidth`).toBeGreaterThanOrEqual(2);
  expect(focusInfo.ratio, `${label} focus ring contrast`).toBeGreaterThanOrEqual(3);
  if (options?.checkUnclipped) {
    expect(focusInfo.clipped, `${label} focus ring unclipped`).toBe(false);
  }

  // Real pointer hover()
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await control.hover();
  await settleAnimations(page);
  for (const [idx, textTarget] of textTargets.entries()) {
    const hoverContrast = await textTarget.evaluate((el) =>
      (window as unknown as { __ocContrast: { textContrast(node: Element): number } }).__ocContrast.textContrast(el),
    );
    expect(hoverContrast, `${label}[${idx}] real hover text contrast`).toBeGreaterThanOrEqual(4.5);
  }

  // Real pointer press (mouse.move + mouse.down), then move away before mouse.up to cancel click
  const box = await control.boundingBox();
  expect(box, `${label} boundingBox`).not.toBeNull();
  await page.mouse.move(box!.x + box!.width / 2, box!.y + box!.height / 2);
  await page.mouse.down();
  await settleAnimations(page);
  for (const [idx, textTarget] of textTargets.entries()) {
    const pressContrast = await textTarget.evaluate((el) =>
      (window as unknown as { __ocContrast: { textContrast(node: Element): number } }).__ocContrast.textContrast(el),
    );
    expect(pressContrast, `${label}[${idx}] real press text contrast`).toBeGreaterThanOrEqual(4.5);
  }
  await page.mouse.move(1, 1);
  await page.mouse.up();
  await settleAnimations(page);
}

test("applies Neutral canvas surfaces and WCAG 2.2 AA contrast on sign-in across light, dark, and live system modes", { tag: "@webkit" }, async ({ page }) => {
  await installContrastHelpers(page);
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

  await page.evaluate(() => {
    const next = JSON.stringify({ mode: "light", accent: "amber" });
    window.localStorage.setItem("open-compliance.appearance", next);
    window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
  });
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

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

test("keeps Appearance popover strictly within short viewports and keeps Amber keyboard-visible across all triggers", { tag: "@matrix" }, async ({ page, browserName }) => {
  test.setTimeout(90_000);
  let activeAccess: WorkspaceAccess | null = null;
  // The public view: no session, and the recorded checks readable without one.
  let publicView = false;
  await page.route("**/api/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    if (pathname === "/api/authentication") return route.fulfill({ json: { oidc: false } });
    if (!activeAccess && publicView) {
      if (pathname === "/api/check-summaries") {
        return route.fulfill({
          json: {
            checks: sampleChecks.map(({ id, title, repository, checkedAt: ts, status }) => ({ id, title, repository, checkedAt: ts, status })),
            nextCursor: null,
          },
        });
      }
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (!activeAccess) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    if (pathname === "/api/session") return route.fulfill({ json: activeAccess });
    if (pathname === "/api/overview") {
      return route.fulfill({
        json: {
          access: activeAccess,
          total: sampleChecks.length,
          passed: 1,
          failed: 1,
          insufficientEvidence: 1,
          tenantCount: 0, repositoryCount: 2,
          latestCheckedAt: checkedAt,
          recentChecks: sampleChecks,
        },
      });
    }
    if (pathname === "/api/findings") return route.fulfill({ json: { access: activeAccess, reports: [], nextBefore: null } });
    if (pathname === "/api/workspace/readiness/evidence-requests") {
      return route.fulfill({ json: { access: activeAccess, scope: "mine", asOf: "2026-10-15", totalOverdue: 0, requests: [], nextAfter: null } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  async function verifyTriggerOnShortViewport(trigger: Locator, contextLabel: string) {
    // Astryx moves focus to the row under the mouse on pointermove, and WebKit repeats pointermove at the
    // resting position whenever the menu scrolls. This check is keyboard-only, so park the pointer outside the
    // menu instead of wherever the previous click left it.
    await page.mouse.move(1, 1);
    await expect(trigger, `${contextLabel} trigger visible`).toBeVisible();
    await focusInKeyboardModality(page, trigger, browserName);
    await page.keyboard.press("Enter");

    const menu = page.getByRole("menu");
    await expect(menu, `${contextLabel} menu visible`).toBeVisible();
    await settleAnimations(page);
    await expect(menu.getByRole("menuitemradio")).toHaveText(["Light", "Dark", "System", ...accentNames]);

    const bounds = await menu.evaluate((el) => {
      const pop = el.closest("[popover]") ?? el;
      const popRect = pop.getBoundingClientRect();
      const menuRect = el.getBoundingClientRect();
      return {
        vw: window.innerWidth,
        vh: window.innerHeight,
        pop: { left: popRect.left, top: popRect.top, right: popRect.right, bottom: popRect.bottom },
        menu: { left: menuRect.left, top: menuRect.top, right: menuRect.right, bottom: menuRect.bottom },
      };
    });

    expect(bounds.pop.left, `${contextLabel} popover left >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.pop.top, `${contextLabel} popover top >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.pop.right, `${contextLabel} popover right <= innerWidth`).toBeLessThanOrEqual(bounds.vw + 0.5);
    expect(bounds.pop.bottom, `${contextLabel} popover bottom <= innerHeight`).toBeLessThanOrEqual(bounds.vh + 0.5);
    expect(bounds.menu.left, `${contextLabel} menu left >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.menu.top, `${contextLabel} menu top >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.menu.right, `${contextLabel} menu right <= innerWidth`).toBeLessThanOrEqual(bounds.vw + 0.5);
    expect(bounds.menu.bottom, `${contextLabel} menu bottom <= innerHeight`).toBeLessThanOrEqual(bounds.vh + 0.5);

    // Step through every item down to Amber with real ArrowDown
    const amber = menu.getByRole("menuitemradio", { name: "Amber", exact: true });
    await arrowDownToMenuItem(page, menu, amber);
    await expect(amber, `${contextLabel} Amber focused via ArrowDown`).toBeFocused();

    const amberVisibility = await amber.evaluate((item) => {
      const menuEl = item.closest('[role="menu"]')!;
      const menuRect = menuEl.getBoundingClientRect();
      const itemRect = item.getBoundingClientRect();
      return {
        menuTop: menuRect.top,
        menuBottom: menuRect.bottom,
        itemTop: itemRect.top,
        itemBottom: itemRect.bottom,
      };
    });
    expect(amberVisibility.itemTop, `${contextLabel} Amber top >= menu top`).toBeGreaterThanOrEqual(
      amberVisibility.menuTop - 0.5,
    );
    expect(amberVisibility.itemBottom, `${contextLabel} Amber bottom <= menu bottom`).toBeLessThanOrEqual(
      amberVisibility.menuBottom + 0.5,
    );

    // ArrowUp moves to Orange, ArrowDown returns to Amber, Escape closes and restores trigger focus
    await page.keyboard.press("ArrowUp");
    await expect(menu.getByRole("menuitemradio", { name: "Orange", exact: true })).toBeFocused();
    await page.keyboard.press("ArrowDown");
    await expect(amber).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();

    // Re-open with ArrowUp (direct jump to Amber), verify visible inside menu, and select with Enter
    await page.keyboard.press("ArrowUp");
    await expect(menu).toBeVisible();
    await expect(amber).toBeFocused();
    const directAmber = await amber.evaluate((item) => {
      const menuRect = item.closest('[role="menu"]')!.getBoundingClientRect();
      const itemRect = item.getBoundingClientRect();
      return {
        inMenu: itemRect.top >= menuRect.top - 0.5 && itemRect.bottom <= menuRect.bottom + 0.5,
      };
    });
    expect(directAmber.inMenu, `${contextLabel} Amber visible on ArrowUp open`).toBe(true);
    await page.keyboard.press("Enter");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();
    await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

    // Reset accent to monochrome for next check
    await page.evaluate(() => {
      const next = JSON.stringify({ mode: "light", accent: "monochrome" });
      window.localStorage.setItem("open-compliance.appearance", next);
      window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
    });
  }

  async function verifyAccountAppearanceOnShortViewport(trigger: Locator, contextLabel: string) {
    await page.mouse.move(1, 1);
    await expect(trigger, `${contextLabel} trigger visible`).toBeVisible();
    await focusInKeyboardModality(page, trigger, browserName);
    await page.keyboard.press("Enter");

    const appearanceItem = page.getByRole("menuitem", { name: "Appearance", exact: true });
    await expect(appearanceItem, `${contextLabel} Appearance row focused`).toBeFocused();
    await page.keyboard.press("Enter");

    const menu = page.getByRole("menu", { name: "Appearance", exact: true });
    await expect(menu, `${contextLabel} Appearance submenu visible`).toBeVisible();
    await settleAnimations(page);
    await expect(menu.getByRole("menuitemradio")).toHaveText(["Light", "Dark", "System", ...accentNames]);

    const bounds = await menu.evaluate((el) => {
      const pop = el.closest("[popover]") ?? el;
      const popRect = pop.getBoundingClientRect();
      return {
        vw: window.innerWidth,
        vh: window.innerHeight,
        pop: { left: popRect.left, top: popRect.top, right: popRect.right, bottom: popRect.bottom },
      };
    });

    expect(bounds.pop.left, `${contextLabel} popover left >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.pop.top, `${contextLabel} popover top >= 0`).toBeGreaterThanOrEqual(-0.5);
    expect(bounds.pop.right, `${contextLabel} popover right <= innerWidth`).toBeLessThanOrEqual(bounds.vw + 0.5);
    expect(bounds.pop.bottom, `${contextLabel} popover bottom <= innerHeight`).toBeLessThanOrEqual(bounds.vh + 0.5);

    const amber = menu.getByRole("menuitemradio", { name: "Amber", exact: true });
    await arrowDownToMenuItem(page, menu, amber);
    await expect(amber, `${contextLabel} Amber focused via ArrowDown`).toBeFocused();

    const amberVisibility = await amber.evaluate((item) => {
      const pop = item.closest("[popover]") ?? item.closest('[role="menu"]')!;
      const popRect = pop.getBoundingClientRect();
      const itemRect = item.getBoundingClientRect();
      return {
        popTop: popRect.top,
        popBottom: popRect.bottom,
        itemTop: itemRect.top,
        itemBottom: itemRect.bottom,
      };
    });
    expect(amberVisibility.itemTop, `${contextLabel} Amber top >= popover top`).toBeGreaterThanOrEqual(
      amberVisibility.popTop - 0.5,
    );
    expect(amberVisibility.itemBottom, `${contextLabel} Amber bottom <= popover bottom`).toBeLessThanOrEqual(
      amberVisibility.popBottom + 0.5,
    );

    await page.keyboard.press("ArrowUp");
    await expect(menu.getByRole("menuitemradio", { name: "Orange", exact: true })).toBeFocused();
    await page.keyboard.press("ArrowDown");
    await expect(amber).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(appearanceItem).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();

    await page.keyboard.press("Enter");
    await expect(appearanceItem).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(menu).toBeVisible();
    await arrowDownToMenuItem(page, menu, amber);
    await expect(amber).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(trigger).toHaveAttribute("aria-expanded", "false");
    await expect(trigger).toBeFocused();
    await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

    await page.evaluate(() => {
      const next = JSON.stringify({ mode: "light", accent: "monochrome" });
      window.localStorage.setItem("open-compliance.appearance", next);
      window.dispatchEvent(new StorageEvent("storage", { key: "open-compliance.appearance", newValue: next }));
    });
  }

  const baseWidth = page.viewportSize()?.width ?? 1440;

  if (baseWidth === 360) {
    // 1. 360x560 Sign-in (placement="below") + public mobile drawer + signed-in mobile drawer (operator & tester)
    await page.setViewportSize({ width: 360, height: 560 });
    activeAccess = null;
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
    await verifyTriggerOnShortViewport(
      page.getByRole("button", { name: "Appearance", exact: true }),
      "360x560 sign-in",
    );

    publicView = true;
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const publicDrawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(publicDrawer).toBeVisible();
    await verifyTriggerOnShortViewport(
      publicDrawer.getByRole("button", { name: "Appearance", exact: true }),
      "360x560 public drawer",
    );
    await page.keyboard.press("Escape");
    publicView = false;

    activeAccess = operatorAccess;
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    await verifyAccountAppearanceOnShortViewport(
      drawer.getByRole("button", { name: "Operator", exact: true }),
      "360x560 operator drawer",
    );
    await page.keyboard.press("Escape");

    // Tester role has only 2 nav links so drawer footer can sit higher on short viewports
    activeAccess = testerAccess;
    await page.goto("/?view=findings");
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await expect(drawer).toBeVisible();
    await verifyAccountAppearanceOnShortViewport(
      drawer.getByRole("button", { name: "Tester", exact: true }),
      "360x560 tester drawer",
    );
    await page.keyboard.press("Escape");

    // 2. 360x640 mobile drawer & sign-in
    await page.setViewportSize({ width: 360, height: 640 });
    activeAccess = null;
    await page.goto("/");
    await verifyTriggerOnShortViewport(
      page.getByRole("button", { name: "Appearance", exact: true }),
      "360x640 sign-in",
    );
    activeAccess = operatorAccess;
    await page.goto("/");
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await expect(drawer).toBeVisible();
    await verifyAccountAppearanceOnShortViewport(
      drawer.getByRole("button", { name: "Operator", exact: true }),
      "360x640 operator drawer",
    );
    await page.keyboard.press("Escape");

    // 3. 320x568 with 200% text size on sign-in, public TopNav, & mobile drawer
    await page.setViewportSize({ width: 320, height: 568 });
    activeAccess = null;
    await page.goto("/");
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await verifyTriggerOnShortViewport(
      page.getByRole("button", { name: "Appearance", exact: true }),
      "320x568 200% sign-in",
    );

    publicView = true;
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const narrowPublicDrawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(narrowPublicDrawer).toBeVisible();
    await verifyTriggerOnShortViewport(
      narrowPublicDrawer.getByRole("button", { name: "Appearance", exact: true }),
      "320x568 200% public drawer",
    );
    await page.keyboard.press("Escape");
    publicView = false;

    activeAccess = operatorAccess;
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expectNoHorizontalOverflow(page);
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await expect(drawer).toBeVisible();
    await verifyAccountAppearanceOnShortViewport(
      drawer.getByRole("button", { name: "Operator", exact: true }),
      "320x568 200% operator drawer",
    );
  } else if (baseWidth === 768) {
    await page.setViewportSize({ width: 768, height: 600 });
    activeAccess = null;
    await page.goto("/");
    await verifyTriggerOnShortViewport(
      page.getByRole("button", { name: "Appearance", exact: true }),
      "768x600 sign-in",
    );

    activeAccess = operatorAccess;
    await page.goto("/");
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    await verifyAccountAppearanceOnShortViewport(
      drawer.getByRole("button", { name: "Operator", exact: true }),
      "768x600 operator drawer",
    );
  } else {
    for (const vw of [1024, 1440] as const) {
      await page.setViewportSize({ width: vw, height: 600 });
      activeAccess = null;
      await page.goto("/");
      await verifyTriggerOnShortViewport(
        page.getByRole("button", { name: "Appearance", exact: true }),
        `${vw}x600 sign-in`,
      );

      activeAccess = operatorAccess;
      await page.goto("/");
      const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
      await expect(nav).toBeVisible();
      await verifyAccountAppearanceOnShortViewport(
        nav.getByRole("button", { name: "Operator", exact: true }),
        `${vw}x600 expanded rail`,
      );

      // Collapse rail and verify icon-only trigger (placement="end" alignment="end")
      await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
      await settleAnimations(page);
      await verifyAccountAppearanceOnShortViewport(
        nav.getByRole("button", { name: "Operator", exact: true }),
        `${vw}x600 collapsed rail`,
      );
      await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
      await settleAnimations(page);
    }
  }
});

test("maintains >= 3:1 field and control border contrast at rest, hover, and focus across Sign-in, Overview, Evidence, check-exceptions, and GitHub connection", { tag: "@webkit" }, async ({ page, browserName }) => {
  test.setTimeout(90_000);
  await installContrastHelpers(page);

  async function expectBorderedFieldAA(
    borderBox: Locator,
    focusTarget: Locator,
    label: string,
  ) {
    await borderBox.scrollIntoViewIfNeeded();
    await page.mouse.move(1, 1);
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    await settleAnimations(page);

    const restBorder = await borderBox.evaluate((el) =>
      (window as unknown as { __ocContrast: { borderContrast(node: Element): number } }).__ocContrast.borderContrast(el),
    );
    expect(restBorder, `${label} rest border contrast`).toBeGreaterThanOrEqual(3);

    await borderBox.hover();
    await settleAnimations(page);
    const hoverBorder = await borderBox.evaluate((el) =>
      (window as unknown as { __ocContrast: { borderContrast(node: Element): number } }).__ocContrast.borderContrast(el),
    );
    expect(hoverBorder, `${label} hover border contrast`).toBeGreaterThanOrEqual(3);

    await focusInKeyboardModality(page, focusTarget, browserName);
    const focusBorder = await borderBox.evaluate((el) =>
      (window as unknown as { __ocContrast: { borderContrast(node: Element): number } }).__ocContrast.borderContrast(el),
    );
    expect(focusBorder, `${label} focus border contrast`).toBeGreaterThanOrEqual(3);
  }

  function borderedWrapperOf(input: Locator): Locator {
    return input.locator("xpath=ancestor-or-self::*[contains(@style, 'border') or self::button or self::input][1]");
  }

  // 1. Sign-in Access code field contrast in Light & Dark
  let signedIn = false;
  let currentAccess: WorkspaceAccess = operatorAccess;
  await mockSignedInWorkspace(page, () => currentAccess);
  await page.route("**/api/session", async (route) => {
    if (!signedIn) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: currentAccess });
  });

  await page.goto("/");
  const accessCodeInput = page.getByLabel("Access code");
  await expect(accessCodeInput).toBeVisible();
  const accessCodeBox = accessCodeInput.locator("xpath=ancestor::div[1]");
  for (const mode of ["light", "dark"] as const) {
    await applyThemeChoice(page, mode, mode, "monochrome");
    await expectBorderedFieldAA(accessCodeBox, accessCodeInput, `sign-in Access code (${mode})`);
  }

  // 2. Signed-in Overview: Program scope Selector + GitHubSchedule Interval TextInput
  signedIn = true;
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", exact: true, level: 1 })).toBeVisible();
  const scopeSelector = page.getByRole("combobox", { name: "Program scope" });
  await expect(scopeSelector).toBeVisible();
  for (const mode of ["light", "dark"] as const) {
    await applyThemeChoice(page, mode, mode, "teal");
    await expectBorderedFieldAA(scopeSelector, scopeSelector, `Overview Program scope Selector (${mode})`);
  }
  await page.getByRole("region", { name: "GitHub schedule" }).getByRole("button", { name: "Edit schedule" }).click();
  const intervalInput = page.getByRole("dialog", { name: "Edit schedule" }).getByLabel("Interval (hours)");
  await expect(intervalInput).toBeVisible();
  const intervalBox = intervalInput.locator("xpath=ancestor::div[1]");
  for (const mode of ["light", "dark"] as const) {
    await applyThemeChoice(page, mode, mode, "teal");
    await expectBorderedFieldAA(intervalBox, intervalInput, `Overview Interval TextInput (${mode})`);
  }
  await page.keyboard.press("Escape");

  // 3. Evidence + Check Exceptions: Exception owner Selector, Proposal rationale TextArea, and .exception-expiry-input
  await page.goto("/?view=evidence&check=check-44");
  await page.getByRole("button", { name: "Propose exception", exact: true }).click();
  const ownerSelector = page.getByRole("combobox", { name: "Exception owner" });
  const rationaleInput = page.getByLabel("Proposal rationale");
  const rationaleBox = rationaleInput.locator("xpath=ancestor::div[1]");
  const expiryInput = page.getByLabel("Expires at (UTC)");
  await expect(expiryInput).toBeVisible();

  for (const mode of ["light", "dark"] as const) {
    for (const accent of ["monochrome", "teal", "amber"] as const) {
      await applyThemeChoice(page, mode, mode, accent);
      await expectBorderedFieldAA(ownerSelector, ownerSelector, `Exception owner Selector (${mode}/${accent})`);
      await expectBorderedFieldAA(rationaleBox, rationaleInput, `Proposal rationale TextArea (${mode}/${accent})`);
      await expectBorderedFieldAA(expiryInput, expiryInput, `.exception-expiry-input (${mode}/${accent})`);

      // Verify .exception-expiry-input focus outline also >= 3:1
      await focusInKeyboardModality(page, expiryInput, browserName);
      const expiryOutline = await expiryInput.evaluate((el) =>
        (window as unknown as {
          __ocContrast: { outlineContrast(node: Element): { outlineStyle: string; outlineWidth: number; ratio: number } };
        }).__ocContrast.outlineContrast(el),
      );
      expect(expiryOutline.outlineStyle).toBe("solid");
      expect(expiryOutline.outlineWidth).toBeGreaterThanOrEqual(2);
      expect(expiryOutline.ratio, `.exception-expiry-input focus outline (${mode}/${accent})`).toBeGreaterThanOrEqual(3);
    }
  }

  // Also check Reviewer AuditorReview RadioList radio circle borders + TextArea in Light & Dark
  currentAccess = reviewerAccess;
  await page.goto("/?view=evidence&check=check-44");
  const recordDispositionButton = page.getByRole("button", { name: "Record disposition", exact: true });
  await expect(recordDispositionButton).toBeVisible();
  await recordDispositionButton.click();
  const radioCircle = page
    .getByRole("radiogroup", { name: "Independent disposition" })
    .locator(".astryx-radio-indicator:not([data-checked])")
    .first();
  await expect(radioCircle).toBeVisible();
  const dispositionRationale = page.getByLabel("Disposition rationale");
  const dispositionBox = dispositionRationale.locator("xpath=ancestor::div[1]");
  for (const mode of ["light", "dark"] as const) {
    await applyThemeChoice(page, mode, mode, "monochrome");
    const radioBorder = await radioCircle.evaluate((el) =>
      (window as unknown as { __ocContrast: { borderContrast(node: Element): number } }).__ocContrast.borderContrast(el),
    );
    expect(radioBorder, `AuditorReview radio indicator border (${mode})`).toBeGreaterThanOrEqual(3);
    await expectBorderedFieldAA(dispositionBox, dispositionRationale, `AuditorReview Disposition rationale (${mode})`);
  }

  // 4. GitHub connection: Pull request number TextInput + From/Until DateInput borders
  currentAccess = operatorAccess;
  await page.goto("/?view=github");
  await expect(page.getByRole("heading", { name: "GitHub connection", exact: true, level: 1 })).toBeVisible();
  const prInput = page.getByLabel("Pull request number");
  const prBox = prInput.locator("xpath=ancestor::div[1]");
  const fromDateInput = page.getByLabel("From date (UTC, inclusive)");
  const fromDateBox = fromDateInput.locator("xpath=ancestor::div[contains(@class, 'astryx-')][1]");
  const untilDateInput = page.getByLabel("Until date (UTC, exclusive)");
  const untilDateBox = untilDateInput.locator("xpath=ancestor::div[contains(@class, 'astryx-')][1]");
  void borderedWrapperOf;

  for (const mode of ["light", "dark"] as const) {
    await applyThemeChoice(page, mode, mode, "blue");
    await expectBorderedFieldAA(prBox, prInput, `GitHub Pull request number (${mode})`);
    await expectBorderedFieldAA(fromDateBox, fromDateInput, `GitHub From DateInput (${mode})`);
    await expectBorderedFieldAA(untilDateBox, untilDateInput, `GitHub Until DateInput (${mode})`);
  }
});

for (const { mode, colorScheme, label: modeLabel } of themeModes) {
  test(`exercises real hover, real press, and real keyboard focus on Appearance and GitHub connector controls across 8 accents in ${modeLabel} mode`, { tag: "@webkit" }, async ({ page, browserName }) => {
    test.setTimeout(120_000);
    await installContrastHelpers(page);

    let signedIn = false;
    await mockSignedInWorkspace(page);
    await page.route("**/api/session", async (route) => {
      if (!signedIn) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
      return route.fulfill({ json: operatorAccess });
    });

    // 1. Sign-in Appearance trigger + open menu radio items, swatches, and radio circles across 8 accents
    await page.goto("/");
    const signInAppearance = page.getByRole("button", { name: "Appearance", exact: true });
    await expect(signInAppearance).toBeVisible();

    for (const [index, accent] of accentKeys.entries()) {
      const accentLabel = accentNames[index];
      const themeTag = `${modeLabel}/${accent}`;
      await applyThemeChoice(page, mode, colorScheme, accent);

      // Appearance trigger: rest, real :focus-visible, real hover()
      await focusInKeyboardModality(page, signInAppearance, browserName);
      const triggerFocus = await signInAppearance.evaluate((el) =>
        (window as unknown as {
          __ocContrast: {
            textContrast(node: Element): number;
            outlineContrast(node: Element): { focusVisible: boolean; outlineWidth: number; ratio: number };
          };
        }).__ocContrast.outlineContrast(el),
      );
      expect(triggerFocus.focusVisible, `${themeTag} Appearance trigger focusVisible`).toBe(true);
      expect(triggerFocus.ratio, `${themeTag} Appearance trigger focus ring`).toBeGreaterThanOrEqual(3);

      await signInAppearance.hover();
      await settleAnimations(page);
      const triggerHoverText = await signInAppearance.evaluate((el) =>
        (window as unknown as { __ocContrast: { textContrast(node: Element): number } }).__ocContrast.textContrast(el),
      );
      expect(triggerHoverText, `${themeTag} Appearance trigger hover text`).toBeGreaterThanOrEqual(4.5);

      // Open menu with Enter, focus active accent item via ArrowDown, test real hover + real press on radio item + swatch + radio circle
      await focusInKeyboardModality(page, signInAppearance, browserName);
      await page.keyboard.press("Enter");
      const menu = page.getByRole("menu");
      await expect(menu).toBeVisible();
      await settleAnimations(page);

      const accentItem = menu.getByRole("menuitemradio", { name: accentLabel, exact: true });
      await arrowDownToMenuItem(page, menu, accentItem);
      await expect(accentItem).toBeFocused();
      await settleAnimations(page);

      const itemFocusMetrics = await accentItem.evaluate((el) => {
        const api = (window as unknown as {
          __ocContrast: {
            textContrast(node: Element): number;
            fillVsBackdropContrast(node: Element): number;
            borderContrast(node: Element): number;
            outlineContrast(node: Element): { ratio: number };
          };
        }).__ocContrast;
        const swatch = el.querySelector(".accent-swatch")!;
        const uncheckedCircle = el.closest('[role="menu"]')!.querySelector(
          '[role="menuitemradio"][aria-checked="false"] .astryx-radio-indicator',
        )!;
        return {
          text: api.textContrast(el),
          swatch: api.fillVsBackdropContrast(swatch),
          uncheckedRadioBorder: api.borderContrast(uncheckedCircle),
          outline: api.outlineContrast(el).ratio,
        };
      });
      expect(itemFocusMetrics.text, `${themeTag} menu item focused text`).toBeGreaterThanOrEqual(4.5);
      expect(itemFocusMetrics.swatch, `${themeTag} swatch focused contrast`).toBeGreaterThanOrEqual(3);
      expect(itemFocusMetrics.uncheckedRadioBorder, `${themeTag} menu radio circle border`).toBeGreaterThanOrEqual(3);
      expect(itemFocusMetrics.outline, `${themeTag} menu item focus outline`).toBeGreaterThanOrEqual(3);

      // Real hover and real pointer press on accent menuitemradio
      await accentItem.hover();
      await settleAnimations(page);
      const box = await accentItem.boundingBox();
      expect(box).not.toBeNull();
      await page.mouse.move(box!.x + box!.width / 2, box!.y + box!.height / 2);
      await page.mouse.down();
      await settleAnimations(page);
      const itemPressMetrics = await accentItem.evaluate((el) => {
        const api = (window as unknown as {
          __ocContrast: { textContrast(node: Element): number; fillVsBackdropContrast(node: Element): number };
        }).__ocContrast;
        const swatch = el.querySelector(".accent-swatch")!;
        return {
          text: api.textContrast(el),
          swatch: api.fillVsBackdropContrast(swatch),
        };
      });
      await page.mouse.up();
      await expect(menu).toBeHidden();
      expect(itemPressMetrics.text, `${themeTag} menu item pressed text`).toBeGreaterThanOrEqual(4.5);
      expect(itemPressMetrics.swatch, `${themeTag} swatch pressed contrast`).toBeGreaterThanOrEqual(3);
    }

    // 2. GitHub connection: Link ("Back to evidence") + enabled connector buttons across 8 accents
    signedIn = true;
    await page.goto("/?view=github");
    await expect(page.getByRole("heading", { name: "GitHub connection", exact: true, level: 1 })).toBeVisible();
    await page.getByLabel("Pull request number").fill("42");
    await page.getByLabel("From date (UTC, inclusive)").fill("2026-10-14");
    await page.getByLabel("Until date (UTC, exclusive)").fill("2026-10-15");

    const backLink = page.getByRole("navigation", { name: "Connector navigation" }).getByRole("link", { name: "Connectors", exact: true });
    const recordPrButton = page.getByRole("button", { name: "Record pull request", exact: true });
    const collectWindowButton = page.getByRole("button", { name: "Collect date window", exact: true });
    await expect(recordPrButton).toBeEnabled();
    await expect(collectWindowButton).toBeEnabled();

    for (const accent of accentKeys) {
      const themeTag = `${modeLabel}/${accent}`;
      await applyThemeChoice(page, mode, colorScheme, accent);

      await measureControlStates(page, backLink, [backLink], `${themeTag} Back to evidence Link`, browserName);
      await measureControlStates(page, recordPrButton, [recordPrButton], `${themeTag} Record pull request button`, browserName);
      await measureControlStates(page, collectWindowButton, [collectWindowButton], `${themeTag} Collect date window button`, browserName);
    }
    await expectAccessible(page);
    await expectNoHorizontalOverflow(page);
  });
}

for (const { mode, colorScheme, label: modeLabel } of themeModes) {
  test(`exercises real hover, real press, and real keyboard focus on Evidence check triggers, buttons, and expiry input across 8 accents in ${modeLabel} mode`, { tag: "@webkit" }, async ({ page, browserName }) => {
    test.setTimeout(120_000);
    await installContrastHelpers(page);
    await mockSignedInWorkspace(page);

    await page.goto("/?view=evidence&check=check-44");
    await expect(page.getByRole("heading", { name: "Evidence", exact: true, level: 1 })).toBeVisible();

    const checksTable = page.getByRole("table", { name: "Checks", exact: true });
    const selectedLinkSpec = page.locator('a[aria-controls="check-detail"][aria-current="true"]');
    const unselectedLinkSpec = page.locator('a[aria-controls="check-detail"]:not([aria-current="true"])');
    const selectedRow = checksTable.locator('a[aria-controls="check-detail"][aria-current="true"]').first();
    const selectedTitle = selectedRow;
    const selectedRepo = checksTable.getByRole("row").filter({ has: selectedLinkSpec }).first().getByText("example/infra", { exact: true });
    const unselectedRow = checksTable.locator('a[aria-controls="check-detail"]:not([aria-current="true"])').first();
    const unselectedTitle = unselectedRow;
    const unselectedRepo = checksTable.getByRole("row").filter({ has: unselectedLinkSpec }).first().getByText("example/dispatch", { exact: true });

    const readSemanticBadges = () =>
      page.evaluate(() => {
        const failed = document.querySelector('[data-variant="error"]')!;
        const warning = document.querySelector('[data-variant="warning"]')!;
        const passed = document.querySelector('[data-status-form="done"] [role="img"]')!;
        return {
          failedBg: getComputedStyle(failed).backgroundColor,
          failedFg: getComputedStyle(failed).color,
          warningBg: getComputedStyle(warning).backgroundColor,
          warningFg: getComputedStyle(warning).color,
          passedBg: getComputedStyle(passed).backgroundColor,
          passedFg: getComputedStyle(passed).color,
        };
      });

    let baselineBadges: Awaited<ReturnType<typeof readSemanticBadges>> | null = null;
    for (const accent of accentKeys) {
      const themeTag = `${modeLabel}/${accent}`;
      await applyThemeChoice(page, mode, colorScheme, accent);

      const badges = await readSemanticBadges();
      if (!baselineBadges) {
        baselineBadges = badges;
      } else {
        expect(badges, `${themeTag} semantic badges invariant across accents`).toEqual(baselineBadges);
      }

      await measureControlStates(
        page,
        selectedRow,
        [selectedTitle, selectedRepo],
        `${themeTag} selected check-trigger`,
        browserName,
        { checkUnclipped: true },
      );
      await measureControlStates(
        page,
        unselectedRow,
        [unselectedTitle, unselectedRepo],
        `${themeTag} unselected check-trigger`,
        browserName,
        { checkUnclipped: true },
      );
    }

    await page.getByRole("button", { name: "Propose exception", exact: true }).click();
    const ownerCombo = page.getByRole("combobox", { name: "Exception owner" });
    await ownerCombo.click();
    await page.getByRole("option", { name: "Example Operator" }).click();
    await page.getByLabel("Proposal rationale").fill("Temporary emergency window pending follow-up review.");
    const expiryInput = page.getByLabel("Expires at (UTC)");
    await expiryInput.fill("2027-01-15T12:00");

    const submitPrimary = page.getByRole("button", { name: "Submit exception proposal", exact: true });
    const secondaryBtn = page.getByRole("button", { name: "Choose compensating control", exact: true });
    const ghostBtn = page.getByRole("button", { name: "Cancel", exact: true });
    await expect(submitPrimary).toBeEnabled();

    for (const accent of accentKeys) {
      const themeTag = `${modeLabel}/${accent}`;
      await applyThemeChoice(page, mode, colorScheme, accent);

      await measureControlStates(page, submitPrimary, [submitPrimary], `${themeTag} primary button`, browserName);
      await measureControlStates(page, secondaryBtn, [secondaryBtn], `${themeTag} secondary button`, browserName);
      await measureControlStates(page, ghostBtn, [ghostBtn], `${themeTag} ghost button`, browserName);

      // Real hover, focus, and border/text/outline contrast on .exception-expiry-input
      await expiryInput.scrollIntoViewIfNeeded();
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      await expiryInput.hover();
      await settleAnimations(page);
      const expiryHoverBorder = await expiryInput.evaluate((el) =>
        (window as unknown as { __ocContrast: { borderContrast(node: Element): number } }).__ocContrast.borderContrast(el),
      );
      expect(expiryHoverBorder, `${themeTag} expiry input hover border`).toBeGreaterThanOrEqual(3);

      await focusInKeyboardModality(page, expiryInput, browserName);
      const expiryFocus = await expiryInput.evaluate((el) => {
        const api = (window as unknown as {
          __ocContrast: {
            textContrast(node: Element): number;
            borderContrast(node: Element): number;
            outlineContrast(node: Element): { ratio: number; outlineWidth: number };
          };
        }).__ocContrast;
        return {
          text: api.textContrast(el),
          border: api.borderContrast(el),
          outline: api.outlineContrast(el),
        };
      });
      expect(expiryFocus.text, `${themeTag} expiry input text`).toBeGreaterThanOrEqual(4.5);
      expect(expiryFocus.border, `${themeTag} expiry input focus border`).toBeGreaterThanOrEqual(3);
      expect(expiryFocus.outline.outlineWidth).toBeGreaterThanOrEqual(2);
      expect(expiryFocus.outline.ratio, `${themeTag} expiry input focus outline`).toBeGreaterThanOrEqual(3);
    }
    await expectAccessible(page);
  });
}
