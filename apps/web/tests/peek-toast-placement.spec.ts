import { expect, test, type Locator } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { Finding, FindingDetails } from "../src/external-findings/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const original: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Oscar Operator"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedAt: "2026-12-02T12:00:00Z",
};
const saved: Control = {
  ...original,
  revision: 2,
  objective: "Record an independent review before production changes are released.",
  revisedAt: "2026-12-03T10:00:00Z",
};

async function box(locator: Locator, name: string) {
  const found = await locator.boundingBox();
  expect(found, `${name} box`).not.toBeNull();
  return found!;
}

test("a toast raised by a save from a peek stays clear of the peek's footer buttons", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  let current = original;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    }
    current = saved;
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto(`/controls?peek=control%3A${original.id}`);
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control" });
  await form.getByLabel("Objective").fill(saved.objective);
  await form.getByRole("button", { name: "Save changes" }).click();

  const toast = notifications(page).locator(".astryx-toast").filter({ hasText: "Control revision saved." });
  await expect(toast).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(peek.getByText(saved.objective, { exact: true })).toBeVisible();
  await waitForFiniteAnimations(page);

  const footerControls = await peek.locator(".oc-actions").last().locator("button:visible, a[href]:visible").all();
  expect(footerControls.length, "the peek footer shows its actions").toBeGreaterThan(0);
  const toastBox = await box(toast, "toast");
  for (const control of footerControls) {
    const name = (await control.textContent())?.trim() || (await control.getAttribute("aria-label")) || "footer action";
    const controlBox = await box(control, name);
    const overlaps = toastBox.x < controlBox.x + controlBox.width
      && controlBox.x < toastBox.x + toastBox.width
      && toastBox.y < controlBox.y + controlBox.height
      && controlBox.y < toastBox.y + toastBox.height;
    expect(overlaps, `the toast covers "${name}" in the peek footer`).toBe(false);
  }
  await expect(toast, "the toast is still on screen when the footer is measured").toBeVisible();
});

test("creating a record keeps the confirmation toast clear of the auto-opened peek footer button so it can be clicked", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => {
    const role = new URL(route.request().url()).searchParams.get("role");
    const people: Array<[string, string]> = role === "tester"
      ? [["tester-1", "Lena Fischer"]]
      : role === "operator"
        ? [[operator.memberId, "Oscar Operator"]]
        : [];
    return route.fulfill({ json: memberPage(operator, people) });
  });

  const created: Finding = {
    id: "finding-201",
    workspaceId: operator.workspaceId,
    title: "Unauthenticated metrics endpoint",
    scope: "Verify Prometheus metrics endpoint on edge ingress.",
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Oscar Operator"),
    testerMemberId: "tester-1",
    tester: person("tester-1", "Lena Fischer"),
    remediationOwnerMemberId: operator.memberId,
    remediationOwner: person(operator.memberId, "Oscar Operator"),
    createdAt: "2026-12-12T10:00:00Z",
    latestOutcome: null,
  };
  let findings: Finding[] = [];
  await page.route(/\/api\/external-findings(\/|\?|$)/, async (route) => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (pathname === "/api/external-findings" && request.method() === "GET") {
      await route.fulfill({ json: { findings, nextAfter: null } });
      return;
    }
    if (pathname === "/api/external-findings" && request.method() === "POST") {
      findings = [created];
      await route.fulfill({ status: 201, json: created });
      return;
    }
    if (pathname === `/api/external-findings/${created.id}` && request.method() === "GET") {
      // Simulate realistic async detail fetch so FindingPeek opens without a footer first and mounts
      // its LayoutFooter after the create toast has already been raised.
      await new Promise((resolve) => setTimeout(resolve, 120));
      const details: FindingDetails = {
        ...created,
        reports: [],
        nextBeforeRevision: null,
        reportFileLimits: null,
      };
      await route.fulfill({ json: details });
      return;
    }
    if (pathname.endsWith("/remediation-tasks") && request.method() === "GET") {
      await route.fulfill({ json: { access: operator, tasks: [], nextAfter: null } });
      return;
    }
    await route.continue();
  });

  await page.goto("/audits/findings");
  await page.locator("header").getByRole("button", { name: "New finding", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New finding" });
  await expect(drawer).toBeVisible();
  await drawer.getByLabel(/Title/i).fill(created.title);
  await drawer.getByRole("textbox", { name: /Scope/i }).fill(created.scope);
  await drawer.getByRole("combobox", { name: /^Tester/ }).click();
  await page.getByRole("option", { name: /^Lena Fischer/ }).click();
  await drawer.getByRole("combobox", { name: /^Remediation owner/ }).click();
  await page.getByRole("option", { name: /^Oscar Operator/ }).click();
  await drawer.getByRole("button", { name: "Create finding", exact: true }).click();

  const peek = page.getByRole("dialog", { name: created.title, exact: true });
  await expect(peek).toBeVisible();
  const openFullRecord = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFullRecord).toBeVisible();
  const toast = notifications(page).locator(".astryx-toast").filter({ hasText: created.title });
  await expect(toast).toBeVisible();
  await waitForFiniteAnimations(page);

  const toastBox = await box(toast, "toast");
  const buttonBox = await box(openFullRecord, "Open full record");
  const overlaps = toastBox.x < buttonBox.x + buttonBox.width
    && buttonBox.x < toastBox.x + toastBox.width
    && toastBox.y < buttonBox.y + buttonBox.height
    && buttonBox.y < toastBox.y + toastBox.height;
  expect(overlaps, "the confirmation toast must not cover Open full record in the auto-opened peek footer").toBe(false);

  await expect(toast, "the toast is still visible when clicking the peek footer action").toBeVisible();
  await openFullRecord.click();
  await expect(page).toHaveURL(/\/audits\/findings\?finding=finding-201/);
  await expect(page.getByRole("heading", { level: 1, name: created.title })).toBeVisible();
});

test("opening a FormDialog clears active toasts", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Oscar Operator"]]) }),
  );
  let current = original;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    }
    current = saved;
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto(`/controls?peek=control%3A${original.id}`);
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control", exact: true });
  await form.getByLabel("Objective").fill(saved.objective);
  await form.getByRole("button", { name: "Save revision" }).click();

  const toast = notifications(page).locator(".astryx-toast").filter({ hasText: "Control revision saved." });
  await expect(toast).toBeVisible();

  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(toast).toBeVisible();
  await page.getByRole("checkbox", { name: `Select ${original.title}` }).click();
  await page.getByRole("button", { name: "Reassign owner", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Reassign control owner", exact: true })).toBeVisible();
  await expect(notifications(page).locator(".astryx-toast")).toHaveCount(0);
});

test("keeping a peek open after a toast does not churn ResizeObservers or run a steady-state animation frame loop", async ({ page }) => {
  await page.addInitScript(() => {
    const metrics = { roCreated: 0, roDisconnected: 0, rafCalls: 0 };
    const NativeRO = window.ResizeObserver;
    class CountingResizeObserver extends NativeRO {
      constructor(callback: ResizeObserverCallback) {
        super(callback);
        metrics.roCreated += 1;
      }
      override disconnect(): void {
        metrics.roDisconnected += 1;
        super.disconnect();
      }
    }
    window.ResizeObserver = CountingResizeObserver;
    const nativeRaf = window.requestAnimationFrame.bind(window);
    window.requestAnimationFrame = (callback: FrameRequestCallback) => {
      metrics.rafCalls += 1;
      return nativeRaf(callback);
    };
    (window as unknown as { __ocToastMetrics: typeof metrics }).__ocToastMetrics = metrics;
  });

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  let current = original;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    }
    current = saved;
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto(`/controls?peek=control%3A${original.id}`);
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control", exact: true });
  await form.getByLabel("Objective").fill(saved.objective);
  await form.getByRole("button", { name: "Save revision" }).click();

  const toast = notifications(page).locator(".astryx-toast").filter({ hasText: "Control revision saved." });
  await expect(toast).toBeVisible();
  await expect(form).toHaveCount(0);
  await waitForFiniteAnimations(page);

  const before = await page.evaluate(() => ({
    ...(window as unknown as { __ocToastMetrics: { roCreated: number; roDisconnected: number; rafCalls: number } }).__ocToastMetrics,
  }));
  await page.waitForTimeout(350);
  const after = await page.evaluate(() => ({
    ...(window as unknown as { __ocToastMetrics: { roCreated: number; roDisconnected: number; rafCalls: number } }).__ocToastMetrics,
  }));

  expect(after.roCreated - before.roCreated, "must not re-create ResizeObserver while the peek stays open").toBe(0);
  expect(after.rafCalls - before.rafCalls, "must not run a steady-state requestAnimationFrame loop while idle").toBeLessThanOrEqual(2);

  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toHaveCount(0);
  const afterClose = await page.evaluate(() => ({
    ...(window as unknown as { __ocToastMetrics: { roCreated: number; roDisconnected: number; rafCalls: number } }).__ocToastMetrics,
  }));
  expect(afterClose.roDisconnected, "panel ResizeObserver must disconnect when the peek closes").toBeGreaterThan(after.roDisconnected);
});
