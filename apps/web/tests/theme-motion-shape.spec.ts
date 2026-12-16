import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";
import { mockEmptyScopeEvidence } from "./support/scopeEvidence";

type CreateScopeEntry = components["schemas"]["CreateScopeEntry"];
type CreateControl = components["schemas"]["CreateControl"];

const SCOPE_PATH = /\/api\/program\/scope(?:\?|$)/;
const CONTROLS_PATH = /\/api\/controls(?:\?|$)/;

const operator = {
  workspaceId: "scope-fixture",
  memberId: "fixture-operator",
  role: "operator",
} satisfies WorkspaceAccess;

const priya = person(operator.memberId, "Priya Shah");

const existingEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12.123456Z",
  createdByMemberId: "prior-operator",
  createdBy: person("prior-operator", "Dana Okafor"),
  revision: 1,
  revisedAt: "2026-12-01T10:11:12.123456Z",
  revisedByMemberId: "prior-operator",
  revisedBy: person("prior-operator", "Dana Okafor"),
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-12-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

const olderEntry: ScopeRegisterEntry = {
  ...existingEntry,
  id: "20",
  kind: "system",
  name: "Legacy warehouse",
  description: "Historical reporting store.",
  latestPeriodId: "5",
};

const excludedControl: Control = {
  id: "11",
  title: "Physical badge audit",
  objective: "Verify badge logs for restricted office spaces.",
  scope: "Office facilities",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "excluded",
  applicabilityRationale: "Offices are managed by the building landlord.",
  nextReviewOn: "2027-02-01",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedBy: priya,
  revisedAt: "2026-12-01T09:00:00Z",
};

function parseCssDurationMs(raw: string): number {
  let maxMs = 0;
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    const ms = trimmed.endsWith("ms")
      ? Number.parseFloat(trimmed.slice(0, -2))
      : trimmed.endsWith("s")
        ? Number.parseFloat(trimmed.slice(0, -1)) * 1000
        : 0;
    if (Number.isFinite(ms) && ms > maxMs) maxMs = ms;
  }
  return maxMs;
}

async function mockProgramScope(page: Page) {
  let createdEntry: ScopeRegisterEntry | undefined;
  let listReads = 0;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  await page.route(SCOPE_PATH, (route) => {
    if (route.request().method() === "POST") {
      const body: CreateScopeEntry = route.request().postDataJSON();
      createdEntry = {
        ...existingEntry,
        id: "24",
        kind: body.kind,
        name: body.name,
        description: body.description,
        inScopeFrom: body.inScopeFrom ?? existingEntry.inScopeFrom,
        createdByMemberId: body.memberId,
        createdBy: person(body.memberId, "Priya Shah"),
      };
      return route.fulfill({ status: 201, json: { access: operator, entry: createdEntry } });
    }
    listReads += 1;
    const params = new URL(route.request().url()).searchParams;
    if (params.get("status") === "retired") {
      return route.fulfill({ json: { access: operator, entries: [], nextBefore: null } });
    }
    if (params.get("before") === existingEntry.id) {
      return route.fulfill({ json: { access: operator, entries: [olderEntry], nextBefore: null } });
    }
    const entries = createdEntry ? [createdEntry, existingEntry] : [existingEntry];
    return route.fulfill({ json: { access: operator, entries, nextBefore: existingEntry.id } });
  });

  await mockEmptyScopeEvidence(page, operator);
  await page.route("**/api/program/scope/24", (route) => {
    const entry = createdEntry ?? existingEntry;
    return route.fulfill({
      json: {
        access: operator,
        entry,
        periods: [{
          id: "8",
          inScopeFrom: entry.inScopeFrom,
          enteredAt: existingEntry.createdAt,
          enteredByMemberId: operator.memberId,
          enteredBy: priya,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
      },
    });
  });

  await page.route("**/api/program/scope/24/revisions", (route) => {
    const entry = createdEntry ?? existingEntry;
    return route.fulfill({
      json: {
        access: operator,
        revisions: [{
          revision: 1,
          name: entry.name,
          description: entry.description,
          revisedAt: existingEntry.createdAt,
          revisedByMemberId: operator.memberId,
          revisedBy: priya,
        }],
        nextBefore: null,
      },
    });
  });

  return { getListReads: () => listReads };
}

type RectSnapshot = { x: number; y: number; width: number; height: number };

type SavedRowTelemetry = {
  markedRows: string[];
  started: Array<{
    rowText: string;
    animationName: string;
    duration: string;
    iterationCount: string;
    rect: RectSnapshot;
  }>;
  ended: Array<{ rowText: string; animationName: string }>;
};

async function installSavedRowObserver(page: Page) {
  await page.evaluate(() => {
    const telemetry: SavedRowTelemetry = { markedRows: [], started: [], ended: [] };
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        if (record.type === "attributes" && record.target instanceof HTMLTableRowElement) {
          if (record.target.getAttribute("data-oc-recently-saved") === "true") {
            telemetry.markedRows.push((record.target.textContent ?? "").trim());
          }
        }
        if (record.type === "childList") {
          for (const added of record.addedNodes) {
            if (!(added instanceof Element)) continue;
            const rows = added.matches('tr[data-oc-recently-saved="true"]')
              ? [added]
              : [...added.querySelectorAll('tr[data-oc-recently-saved="true"]')];
            for (const row of rows) {
              telemetry.markedRows.push((row.textContent ?? "").trim());
            }
          }
        }
      }
    });
    observer.observe(document.body, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ["data-oc-recently-saved"],
    });
    document.addEventListener("animationstart", (event) => {
      if (!(event.target instanceof HTMLTableRowElement)) return;
      if (event.animationName !== "oc-row-saved-highlight") return;
      const computed = getComputedStyle(event.target);
      const rect = event.target.getBoundingClientRect();
      telemetry.started.push({
        rowText: (event.target.textContent ?? "").trim(),
        animationName: event.animationName,
        duration: computed.animationDuration,
        iterationCount: computed.animationIterationCount,
        rect: { x: rect.x, y: rect.y, width: rect.width, height: rect.height },
      });
    }, true);
    document.addEventListener("animationend", (event) => {
      if (!(event.target instanceof HTMLTableRowElement)) return;
      if (event.animationName !== "oc-row-saved-highlight") return;
      telemetry.ended.push({
        rowText: (event.target.textContent ?? "").trim(),
        animationName: event.animationName,
      });
    }, true);
    Object.assign(window, { __ocSavedRowTelemetry: telemetry });
  });
}

async function readSavedRowTelemetry(page: Page): Promise<SavedRowTelemetry> {
  return page.evaluate(() => {
    const holder = window as unknown as { __ocSavedRowTelemetry: SavedRowTelemetry };
    return {
      markedRows: [...holder.__ocSavedRowTelemetry.markedRows],
      started: [...holder.__ocSavedRowTelemetry.started],
      ended: [...holder.__ocSavedRowTelemetry.ended],
    };
  });
}

async function createScopeEntry(page: Page, name: string, description: string) {
  await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(form).toBeVisible();
  await form.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await form.getByRole("textbox", { name: /^Name/ }).fill(name);
  await form.getByRole("textbox", { name: /^Description/ }).fill(description);
  await form.getByRole("button", { name: "Save scope entry", exact: true }).click();
  await expect(notifications(page).getByText("Scope entry saved.")).toBeVisible();
}

test("briefly highlights a newly added register row once without layout shift or replay across refetch and filter toggle", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  const { getListReads } = await mockProgramScope(page);
  await page.goto("/?view=program-scope");
  await expect(page.getByRole("heading", { name: "Program scope", exact: true, level: 1 })).toBeVisible();

  await installSavedRowObserver(page);
  await createScopeEntry(page, "Billing service", "Processes invoices.");

  const table = page.getByRole("table", { name: "Scope entries", exact: true });
  const createdRow = table.getByRole("row").filter({ hasText: "Billing service" });
  await expect(createdRow).toBeVisible();

  await expect.poll(async () => {
    const telemetry = await readSavedRowTelemetry(page);
    return telemetry.ended.length;
  }, { timeout: 5_000 }).toBe(1);

  const telemetry = await readSavedRowTelemetry(page);
  expect(telemetry.markedRows.some((text) => text.includes("Billing service"))).toBe(true);
  expect(telemetry.started).toHaveLength(1);
  expect(telemetry.started[0]).toMatchObject({
    animationName: "oc-row-saved-highlight",
    iterationCount: "1",
  });
  const durationMs = parseCssDurationMs(telemetry.started[0]!.duration);
  expect(durationMs).toBeGreaterThan(0);
  expect(durationMs).toBeLessThan(5_000);
  expect(telemetry.started[0]!.rowText).toContain("Billing service");
  expect(telemetry.ended[0]!.rowText).toContain("Billing service");

  // Once the single brief highlight finishes, the marker clears with zero layout shift on the row.
  await expect(createdRow).not.toHaveAttribute("data-oc-recently-saved", "true");
  const duringRect = telemetry.started[0]!.rect;
  const afterRect = await createdRow.evaluate((row): RectSnapshot => {
    const rect = row.getBoundingClientRect();
    return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
  });
  expect(Math.abs(afterRect.x - duringRect.x)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(afterRect.y - duringRect.y)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(afterRect.width - duringRect.width)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(afterRect.height - duringRect.height)).toBeLessThanOrEqual(0.5);

  // Dismiss the auto-opened peek, then refetch the register and toggle Active -> Retired -> Active.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Billing service" })).toHaveCount(0);

  const readsBeforeRefresh = getListReads();
  await page.getByRole("navigation", { name: "Scope entry pages" }).getByRole("button", { name: "Next page" }).click();
  await expect(table.getByRole("row").filter({ hasText: olderEntry.name })).toBeVisible();

  const filterSelect = page.getByRole("combobox", { name: "Show", exact: true });
  await filterSelect.click();
  await page.getByRole("option", { name: "Retired", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No retired scope entries" })).toBeVisible();

  await filterSelect.click();
  await page.getByRole("option", { name: "Active and upcoming", exact: true }).click();
  await expect(createdRow).toBeVisible();
  expect(getListReads()).toBeGreaterThanOrEqual(readsBeforeRefresh + 3);

  await page.evaluate(
    () => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
  );
  await expect(createdRow).not.toHaveAttribute("data-oc-recently-saved", "true");
  const afterReplayCheck = await readSavedRowTelemetry(page);
  expect(afterReplayCheck.started).toHaveLength(1);
  expect(afterReplayCheck.ended).toHaveLength(1);
});

test("skips the saved-row highlight animation when prefers-reduced-motion is reduce", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await mockProgramScope(page);
  await page.goto("/?view=program-scope");
  await expect(page.getByRole("heading", { name: "Program scope", exact: true, level: 1 })).toBeVisible();

  await installSavedRowObserver(page);
  await createScopeEntry(page, "Billing service", "Processes invoices.");

  const table = page.getByRole("table", { name: "Scope entries", exact: true });
  const createdRow = table.getByRole("row").filter({ hasText: "Billing service" });
  await expect(createdRow).toBeVisible();
  await expect(createdRow).not.toHaveAttribute("data-oc-recently-saved", "true");

  const telemetry = await readSavedRowTelemetry(page);
  expect(telemetry.markedRows).toEqual([]);
  expect(telemetry.started).toEqual([]);
  expect(telemetry.ended).toEqual([]);
});

test("does not replay a saved-row highlight when a filtered-out save mounts after clearing filters", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  let createdControl: Control | undefined;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, priya.displayName]]) }));
  await page.route(CONTROLS_PATH, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as CreateControl;
      createdControl = {
        id: "99",
        title: body.title,
        objective: body.objective,
        scope: body.scope,
        ownerMemberId: body.ownerMemberId,
        ownerActive: true,
        owner: priya,
        applicability: body.applicability,
        applicabilityRationale: body.applicabilityRationale ?? null,
        nextReviewOn: body.nextReviewOn,
        reviewState: "upcoming",
        freshness: { state: "current", date: "2026-12-01" },
        createdByMemberId: operator.memberId,
        createdAt: "2026-12-03T10:00:00Z",
        revision: 1,
        revisedByMemberId: operator.memberId,
        revisedBy: priya,
        revisedAt: "2026-12-03T10:00:00Z",
      };
      return route.fulfill({ status: 201, json: { access: operator, control: createdControl } });
    }
    const applicability = new URL(route.request().url()).searchParams.get("applicability");
    const controls = applicability === "excluded"
      ? [excludedControl]
      : createdControl
        ? [createdControl, excludedControl]
        : [excludedControl];
    return route.fulfill({
      json: { access: operator, controls, nextBefore: null, hasMore: false, owners: [priya] },
    });
  });
  await page.route("**/api/controls/*/revisions*", (route) => {
    const record = route.request().url().includes("/controls/99/") && createdControl
      ? createdControl
      : excludedControl;
    return route.fulfill({ json: { access: operator, revisions: [record], nextBefore: null } });
  });

  await page.goto("/controls?applicability=excluded");
  const table = page.getByRole("table", { name: "Control definitions", exact: true });
  await expect(table.getByRole("link", { name: excludedControl.title, exact: true })).toBeVisible();

  await installSavedRowObserver(page);

  await page.getByRole("button", { name: "New control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "New control", exact: true });
  await expect(form).toBeVisible();
  await form.getByLabel("Title").fill("Verify backup restores");
  await form.getByLabel("Objective").fill("Backups are restored quarterly.");
  await form.getByLabel("Scope").fill("Production databases");
  await expect(chosenPerson(form, "Control owner")).toHaveText(priya.displayName);
  await form.getByLabel("Next review date").fill("2027-02-01");
  await form.getByRole("button", { name: "Save control", exact: true }).click();

  await expect(notifications(page).getByText("Control saved.")).toBeVisible();
  const peek = page.getByRole("dialog", { name: "Verify backup restores" });
  await expect(peek).toBeVisible();
  // Active applicability=excluded filter hides the newly created applicable row immediately.
  await expect(table.getByRole("row").filter({ hasText: "Verify backup restores" })).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();

  // With the filter cleared the register is grouped by health, and the new control is in its Current group.
  const savedRow = page.getByRole("main").getByRole("row").filter({ hasText: "Verify backup restores" });
  await expect(savedRow).toBeVisible();
  await page.evaluate(
    () => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))),
  );
  await expect(savedRow).not.toHaveAttribute("data-oc-recently-saved", "true");

  const telemetry = await readSavedRowTelemetry(page);
  expect(telemetry.markedRows).toEqual([]);
  expect(telemetry.started).toEqual([]);
  expect(telemetry.ended).toEqual([]);
});
