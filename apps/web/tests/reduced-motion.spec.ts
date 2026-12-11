import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";

type Notifications = components["schemas"]["Notifications"];
type Delivery = components["schemas"]["Delivery"];

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = person("priya-shah", "Priya Shah");

const sampleControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const sampleDelivery: Delivery = {
  id: 15,
  event: "test",
  channel: "email",
  recipientMemberId: "priya-shah",
  recipientName: "Priya Shah",
  status: "pending",
  attempts: 0,
  failure: null,
  createdAt: "2026-12-03T09:30:00Z",
  nextAttemptAt: "2026-12-03T09:30:00Z",
  finishedAt: null,
};

const notificationsLog: Notifications = {
  access: operator,
  settings: { email: true, webhook: false, dueSoonDays: 3, digestHourUtc: 7, maxAttempts: 3, retrySeconds: 300 },
  channels: [
    { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-03T06:30:01Z" },
    { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
  ],
  deliveries: [],
  nextAfter: null,
};

type MotionAudit = {
  animatedElements: string[];
  longTransitions: string[];
  smoothScrollers: string[];
  runningAnimations: string[];
};

/**
 * Inspects every element, pseudo-element backdrop, and Web Animation in the document under
 * `prefers-reduced-motion: reduce`. Static elements must report 0ms animations/transitions and
 * `scroll-behavior: auto`; only Astryx's `transitionend`-driven hosts (`dialog[data-side]` and
 * `[data-toast-id]`) may carry the sub-frame 0.01ms transition duration.
 */
async function auditReducedMotion(page: Page): Promise<MotionAudit> {
  return page.evaluate(() => {
    const maxTimeMs = (raw: string): number => {
      let max = 0;
      for (const token of raw.split(",")) {
        const value = token.trim();
        if (!value) continue;
        const parsed = Number.parseFloat(value);
        if (!Number.isFinite(parsed)) continue;
        const ms = value.endsWith("ms") ? parsed : value.endsWith("s") ? parsed * 1000 : parsed;
        if (ms > max) max = ms;
      }
      return max;
    };

    const hasAnimationName = (raw: string): boolean =>
      raw.split(",").some((part) => {
        const trimmed = part.trim();
        return trimmed !== "" && trimmed !== "none";
      });

    const describe = (el: Element): string => {
      const id = el.id ? `#${el.id}` : "";
      const role = el.getAttribute("role") ? `[role=${el.getAttribute("role")}]` : "";
      const side = el.getAttribute("data-side") ? `[data-side=${el.getAttribute("data-side")}]` : "";
      const toast = el.hasAttribute("data-toast-id") ? "[data-toast-id]" : "";
      return `${el.tagName.toLowerCase()}${id}${role}${side}${toast}`;
    };

    const animatedElements: string[] = [];
    const longTransitions: string[] = [];
    const smoothScrollers: string[] = [];

    for (const el of Array.from(document.querySelectorAll("*"))) {
      const style = getComputedStyle(el);
      const animMs = maxTimeMs(style.animationDuration);
      if (hasAnimationName(style.animationName) || animMs > 0) {
        animatedElements.push(`${describe(el)}(${style.animationName}:${style.animationDuration})`);
      }

      const transMs = maxTimeMs(style.transitionDuration);
      const isTransitionEndHost = el.matches("dialog[data-side], [data-toast-id]");
      if (isTransitionEndHost ? transMs > 0.02 : transMs > 0) {
        longTransitions.push(`${describe(el)}(${style.transitionDuration})`);
      }

      if (style.scrollBehavior !== "auto") {
        smoothScrollers.push(`${describe(el)}(${style.scrollBehavior})`);
      }

      if (el.tagName === "DIALOG") {
        const backdrop = getComputedStyle(el, "::backdrop");
        const backdropAnimMs = maxTimeMs(backdrop.animationDuration);
        const backdropTransMs = maxTimeMs(backdrop.transitionDuration);
        if (hasAnimationName(backdrop.animationName) || backdropAnimMs > 0) {
          animatedElements.push(`${describe(el)}::backdrop(${backdrop.animationName}:${backdrop.animationDuration})`);
        }
        if (backdropTransMs > 0) {
          longTransitions.push(`${describe(el)}::backdrop(${backdrop.transitionDuration})`);
        }
      }
    }

    const runningAnimations: string[] = [];
    for (const animation of document.getAnimations()) {
      if (animation.playState !== "running") continue;
      const timing = animation.effect?.getComputedTiming();
      const duration = typeof timing?.duration === "number" ? timing.duration : Infinity;
      const isCssAnimation = typeof CSSAnimation !== "undefined" && animation instanceof CSSAnimation;
      if (isCssAnimation || !Number.isFinite(duration) || duration > 0.02) {
        runningAnimations.push(`${animation.constructor.name}(duration=${String(timing?.duration)})`);
      }
    }

    return { animatedElements, longTransitions, smoothScrollers, runningAnimations };
  });
}

async function expectNoMotion(page: Page) {
  expect(await auditReducedMotion(page)).toEqual({
    animatedElements: [],
    longTransitions: [],
    smoothScrollers: [],
    runningAnimations: [],
  });
}

async function mockOperatorRoutes(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah"], nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [sampleControl], nextBefore: null, hasMore: false, owners: [priya] } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [sampleControl], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: "12",
        catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        checkedAt: "2026-12-03T09:30:00Z",
        ready: true,
        probes: [{ id: "active_operator", status: "ok", code: "ok" }],
        nextStep: "open_evidence",
      },
    }));
  await page.route(/\/api\/notifications\/test$/, (route) =>
    route.fulfill({ status: 202, json: { ...notificationsLog, deliveries: [sampleDelivery] } }));
  await page.route(/\/api\/notifications(?:\?|$)/, (route) =>
    route.fulfill({ json: notificationsLog }));
  let trustCenterSettings = {
    slug: operator.workspaceId,
    title: "Trust Center",
    summary: null as string | null,
    subprocessorsEnabled: false,
    updatedAt: null as string | null,
    updatedBy: null as typeof priya | null,
  };
  await page.route(/\/api\/trust-center$/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        documentStorageAvailable: true,
        settings: trustCenterSettings,
        documents: [],
        publishedCount: 0,
        withdrawnCount: 0,
        subprocessors: [],
      },
    }));
  await page.route(/\/api\/trust-center\/settings$/, (route) => {
    trustCenterSettings = {
      ...trustCenterSettings,
      subprocessorsEnabled: true,
      updatedAt: "2026-12-06T12:30:00Z",
      updatedBy: priya,
    };
    return route.fulfill({ status: 200, json: { access: operator, settings: trustCenterSettings } });
  });
}

test("stops Spinner animation completely when prefers-reduced-motion: reduce is active", async ({ page }) => {
  let releaseSwitch!: () => void;
  const pendingSwitch = new Promise<void>((resolve) => { releaseSwitch = resolve; });
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({
    json: {
      workspaceId: "northwind",
      members: [{ memberId: "priya-shah", displayName: "Priya Shah", role: "operator" }],
    },
  }));
  await page.route("**/api/example/session", async (route) => {
    await pendingSwitch;
    await route.fulfill({ status: 204 }).catch(() => undefined);
  });

  try {
    await page.emulateMedia({ reducedMotion: "no-preference" });
    await page.goto("/", { waitUntil: "domcontentloaded" });
    const chooser = page.getByRole("region", { name: "Example workspace" });
    await chooser.getByRole("button", { name: /Priya Shah/ }).click();

    const spinner = page.getByRole("progressbar", { name: "Entering as Priya Shah" });
    await expect(spinner).toBeVisible();

    await expect.poll(async () =>
      page.evaluate(() =>
        document.getAnimations().filter((animation) => animation.playState === "running").length,
      ),
    ).toBeGreaterThan(0);

    await page.emulateMedia({ reducedMotion: "reduce" });
    await expect(spinner).toBeVisible();
    await expectNoMotion(page);
  } finally {
    releaseSwitch();
  }
});

test("completes form drawer, alert dialog, peek, dropdown menu, dialog, page navigation, and toast with no motion under prefers-reduced-motion: reduce", { tag: "@webkit" }, async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await mockOperatorRoutes(page);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();
  await expectNoMotion(page);

  // 1. Form drawer + Discard AlertDialog open and close cleanly with no motion.
  await page.getByRole("button", { name: "New control", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New control definition" });
  await expect(drawer).toBeVisible();
  await expectNoMotion(page);

  await drawer.getByRole("textbox").first().fill("Draft control");
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await expectNoMotion(page);

  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeVisible();

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeHidden();
  await expectNoMotion(page);

  // 2. Peek panel opens and closes cleanly with no motion.
  await page.getByRole("link", { name: sampleControl.title }).click();
  const peek = page.getByRole("dialog", { name: sampleControl.title });
  await expect(peek).toBeVisible();
  await expectNoMotion(page);

  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await expectNoMotion(page);

  // 3. Dropdown menu + About dialog open and close cleanly with no motion.
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const accountButton = nav.getByRole("button", { name: "Operator", exact: true });
  await accountButton.click();
  const aboutMenuItem = page.getByRole("menuitem", { name: "About", exact: true });
  await expect(aboutMenuItem).toBeVisible();
  await expectNoMotion(page);

  await aboutMenuItem.click();
  const aboutDialog = page.getByRole("dialog", { name: "About Open Compliance" });
  await expect(aboutDialog).toBeVisible();
  await expectNoMotion(page);

  await page.keyboard.press("Escape");
  await expect(aboutDialog).toBeHidden();
  await expectNoMotion(page);

  // 4. Page navigation is instant and Toast appears and dismisses cleanly with no motion.
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/workspace(?:$|\?)/);
  await page.getByRole("navigation", { name: "Settings sections", exact: true })
    .getByRole("link", { name: "Notifications", exact: true })
    .click();
  await expect(page).toHaveURL(/\/settings\/notifications(?:$|\?)/);
  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
  await expectNoMotion(page);

  await nav.getByRole("link", { name: "Trust Center", exact: true }).click();
  await expect(page).toHaveURL(/\/trust-center(?:$|\?)/);
  await page.getByRole("region", { name: "Subprocessor list", exact: true }).getByRole("button", { name: "Turn on", exact: true }).click();
  const viewport = page.getByRole("region", { name: "Notifications", exact: true });
  await expect(viewport.getByText("Subprocessor list turned on")).toBeVisible();
  await expectNoMotion(page);

  await viewport.getByRole("button", { name: "Dismiss notification" }).click();
  await expect(viewport.locator("[data-toast-id]")).toHaveCount(0);
  await expectNoMotion(page);
});

test("keeps page changes instant under normal motion while drawers still carry theme motion", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await mockOperatorRoutes(page);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();

  await page.getByRole("button", { name: "New control", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New control definition" });
  await expect(drawer).toBeVisible();
  const drawerDurationMs = await drawer.evaluate((el) => {
    const raw = getComputedStyle(el).transitionDuration;
    return Math.max(...raw.split(",").map((part) => {
      const trimmed = part.trim();
      const parsed = Number.parseFloat(trimmed);
      return trimmed.endsWith("ms") ? parsed : parsed * 1000;
    }));
  });
  expect(drawerDurationMs).toBeGreaterThanOrEqual(100);
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  await waitForFiniteAnimations(page);

  await page.evaluate(() => {
    const startedEvents: string[] = [];
    const record = (kind: "animationstart" | "transitionstart", detail: string, target: EventTarget | null) => {
      if (!(target instanceof Element)) return;
      const main = document.querySelector('[role="main"]');
      if (!main || (target !== main && !main.contains(target))) return;
      if (target.closest('[role="progressbar"], .astryx-spinner')) return;
      startedEvents.push(`${kind}:${target.tagName.toLowerCase()}:${detail}`);
    };
    const onAnimationStart = (event: AnimationEvent) => record("animationstart", event.animationName, event.target);
    const onTransitionStart = (event: TransitionEvent) => record("transitionstart", event.propertyName, event.target);
    document.addEventListener("animationstart", onAnimationStart, true);
    document.addEventListener("transitionstart", onTransitionStart, true);
    Object.assign(window, {
      __ocMainNavTelemetry: {
        startedEvents,
        cleanup: () => {
          document.removeEventListener("animationstart", onAnimationStart, true);
          document.removeEventListener("transitionstart", onTransitionStart, true);
        },
      },
    });
  });

  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/workspace(?:$|\?)/);
  await page.getByRole("navigation", { name: "Settings sections", exact: true })
    .getByRole("link", { name: "Notifications", exact: true })
    .click();
  await expect(page).toHaveURL(/\/settings\/notifications(?:$|\?)/);
  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Send test" })).toBeVisible();

  const mainMotion = await page.evaluate(() => {
    const holder = window as unknown as {
      __ocMainNavTelemetry?: { startedEvents: string[]; cleanup: () => void };
    };
    const startedEvents = [...(holder.__ocMainNavTelemetry?.startedEvents ?? [])];
    holder.__ocMainNavTelemetry?.cleanup();
    delete holder.__ocMainNavTelemetry;

    const main = document.querySelector('[role="main"]');
    const style = main ? getComputedStyle(main) : null;
    const childMotion = main
      ? Array.from(main.children).map((child) => {
          const childStyle = getComputedStyle(child);
          return {
            animationName: childStyle.animationName,
            transitionDuration: childStyle.transitionDuration,
          };
        })
      : [];
    const mainAnimations = main
      ? document.getAnimations().filter((a) => {
          const target = (a.effect as KeyframeEffect | null)?.target;
          return target === main || (target instanceof Element && main.contains(target));
        })
      : [];
    return {
      hasMain: main !== null,
      hasRouteChildren: childMotion.length > 0,
      startedEvents,
      animationName: style?.animationName ?? "missing",
      transitionDuration: style?.transitionDuration ?? "missing",
      childMotion,
      runningOnMain: mainAnimations.filter((a) => a.playState === "running").length,
    };
  });
  expect(mainMotion.hasMain).toBe(true);
  expect(mainMotion.hasRouteChildren).toBe(true);
  expect(mainMotion.startedEvents).toEqual([]);
  expect(mainMotion.animationName).toBe("none");
  expect(mainMotion.transitionDuration).toBe("0s");
  expect(mainMotion.childMotion).toEqual(
    Array(mainMotion.childMotion.length).fill({ animationName: "none", transitionDuration: "0s" }),
  );
  expect(mainMotion.runningOnMain).toBe(0);
});
