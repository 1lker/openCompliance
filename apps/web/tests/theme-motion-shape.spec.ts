import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type CreateScopeEntry = components["schemas"]["CreateScopeEntry"];

const APPEARANCE_STORAGE_KEY = "open-compliance.appearance";
const SCOPE_PATH = /\/api\/program\/scope(?:\?|$)/;

const ACCENTS = [
  "monochrome",
  "blue",
  "violet",
  "teal",
  "cyan",
  "pink",
  "orange",
  "amber",
] as const;

const EXPECTED_TOKENS = {
  "--radius-none": "0px",
  "--radius-inner": "6px",
  "--radius-element": "12px",
  "--radius-container": "18px",
  "--radius-page": "42px",
  "--radius-full": "9999px",
  "--duration-fast": "125ms",
  "--duration-medium": "300ms",
  "--duration-slow": "700ms",
  "--duration-exit": "125ms",
  "--ease-standard": "cubic-bezier(0.24, 1, 0.4, 1)",
  "--ease-entrance": "cubic-bezier(0, 0, 0.2, 1)",
  "--ease-move": "cubic-bezier(0, 0, 0.2, 1)",
  "--ease-exit": "cubic-bezier(0.3, 0, 0.6, 0.6)",
} as const;

const operator = {
  workspaceId: "scope-fixture",
  memberId: "fixture-operator",
  role: "operator",
} satisfies WorkspaceAccess;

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

async function mockProgramScope(page: Page) {
  let createdEntry: ScopeRegisterEntry | undefined;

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
    const entries = createdEntry ? [createdEntry, existingEntry] : [existingEntry];
    return route.fulfill({ json: { access: operator, entries, nextBefore: null } });
  });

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
          enteredBy: person(operator.memberId, "Priya Shah"),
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
          revisedBy: person(operator.memberId, "Priya Shah"),
        }],
        nextBefore: null,
      },
    });
  });
}

function normalizeCssToken(value: string): string {
  return value.trim().replace(/(^|[\s,(])\.(\d)/g, "$10.$2").replace(/,\s*/g, ", ");
}

async function applyAppearance(page: Page, mode: "light" | "dark", accent: (typeof ACCENTS)[number]) {
  await page.emulateMedia({ colorScheme: mode });
  await page.evaluate(
    ([key, nextMode, nextAccent]) => {
      const serialized = JSON.stringify({ mode: nextMode, accent: nextAccent });
      window.localStorage.setItem(key, serialized);
      window.dispatchEvent(new StorageEvent("storage", { key, newValue: serialized }));
    },
    [APPEARANCE_STORAGE_KEY, mode, accent] as const,
  );
  await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", `open-compliance-${accent}`);
}

type SavedRowTelemetry = {
  markedRows: string[];
  started: Array<{ rowText: string; animationName: string; duration: string; iterationCount: string }>;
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
            const rows = added.matches("tr[data-oc-recently-saved=\"true\"]")
              ? [added]
              : [...added.querySelectorAll("tr[data-oc-recently-saved=\"true\"]")];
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
      telemetry.started.push({
        rowText: (event.target.textContent ?? "").trim(),
        animationName: event.animationName,
        duration: computed.animationDuration,
        iterationCount: computed.animationIterationCount,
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

test("applies Astryx Extra rounded radius scale and crisp motion tokens across all eight accents", async ({ page }) => {
  await mockProgramScope(page);
  await page.goto("/?view=program-scope");
  await expect(page.getByRole("heading", { name: "Program scope", exact: true, level: 1 })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-monochrome");

  // Container surfaces (such as the Account and Appearance menus) follow --radius-container (18px)
  // and switching accents through the UI preserves the same radius and motion scale.
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("button", { name: "Operator", exact: true }).click();
  const appearanceItem = page.getByRole("menuitem", { name: "Appearance", exact: true });
  await expect(appearanceItem).toBeVisible();
  await appearanceItem.click();
  const menu = page.getByRole("menu", { name: "Appearance", exact: true });
  await expect(menu).toBeVisible();
  await expect(menu).toHaveCSS("border-top-left-radius", "18px");
  await menu.getByRole("menuitemradio", { name: "Blue", exact: true }).click();
  await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-blue");

  const main = page.getByRole("main");
  const addButton = page.getByRole("button", { name: "Add scope entry", exact: true });
  const filterSelectBox = page.getByRole("combobox", { name: "Show", exact: true }).locator("..");
  const activeNavLink = page.getByRole("navigation", { name: "Workspace navigation" })
    .getByRole("link", { name: "Program scope", exact: true });

  const checks: Array<{ mode: "light" | "dark"; accent: (typeof ACCENTS)[number] }> = [
    ...ACCENTS.map((accent) => ({ mode: "light" as const, accent })),
    { mode: "dark", accent: "monochrome" },
    { mode: "dark", accent: "blue" },
  ];

  for (const { mode, accent } of checks) {
    await applyAppearance(page, mode, accent);

    const actualTokens = await main.evaluate((node, tokenNames) => {
      const style = getComputedStyle(node);
      return Object.fromEntries(tokenNames.map((name) => [name, style.getPropertyValue(name).trim()]));
    }, Object.keys(EXPECTED_TOKENS));

    const normalizedTokens = Object.fromEntries(
      Object.entries(actualTokens).map(([name, value]) => [name, normalizeCssToken(value)]),
    );

    expect(normalizedTokens, `${mode}/${accent} theme tokens`).toEqual(EXPECTED_TOKENS);
    await expect(addButton, `${mode}/${accent} primary button radius`).toHaveCSS("border-top-left-radius", "12px");
    await expect(filterSelectBox, `${mode}/${accent} selector field box radius`).toHaveCSS("border-top-left-radius", "12px");
    await expect(activeNavLink, `${mode}/${accent} sidebar nav link radius`).toHaveCSS("border-top-left-radius", "6px");
  }
});

test("briefly highlights a newly added register row once and clears after the animation ends", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await mockProgramScope(page);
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
    duration: "0.7s",
    iterationCount: "1",
  });
  expect(telemetry.started[0]!.rowText).toContain("Billing service");
  expect(telemetry.ended[0]!.rowText).toContain("Billing service");

  // Once the single brief highlight finishes, the marker attribute is cleared cleanly.
  await expect(createdRow).not.toHaveAttribute("data-oc-recently-saved", "true");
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
