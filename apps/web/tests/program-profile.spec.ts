import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Pack = components["schemas"]["PackSummary"];
type Profile = components["schemas"]["ProgramProfile"];
type Answers = components["schemas"]["ProgramAnswers"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const pack = (framework: string, name: string): Pack => ({
  origin: "shipped", framework, edition: "1", name, sourceNote: "", licenceNote: "", requirementCount: 10,
  mappedRequirementCount: 0, active: false, activation: null, recorded: null,
});
const packs = [pack("iso-iec-27001", "ISO/IEC 27001"), pack("aicpa-soc2-security", "SOC 2 Security"), pack("eu-gdpr", "GDPR"), pack("pci-dss", "PCI DSS")];

/** A tab coming back to the foreground, as the browser announces it: the page reads its queries again. */
async function returnToTab(page: Page) {
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
  });
}

async function mockProfile(page: Page, start: Profile | null = null) {
  const state = { profile: start, saves: [] as Array<{ expectedRevision: number; step: string; answers: Answers }>, reads: 0, failReads: false, activated: [] as string[] };
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs.map((entry) => ({ ...entry, active: state.activated.includes(entry.framework) })), nextBefore: null },
  }));
  await page.route(/\/api\/framework-packs\/shipped\/[a-z0-9-]+\/1\/activation$/, (route) => {
    const framework = new URL(route.request().url()).pathname.split("/")[4]!;
    state.activated.push(framework);
    return route.fulfill({ json: { access: operator, pack: { ...packs.find((entry) => entry.framework === framework)!, active: true } } });
  });
  await page.route("**/api/program/profile", (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { expectedRevision: number; step: Profile["completedSteps"][number]; answers: Answers };
      state.saves.push(body);
      if (body.expectedRevision !== (state.profile?.revision ?? 0)) {
        return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      }
      const steps = new Set([...(state.profile?.completedSteps ?? []), body.step]);
      state.profile = {
        revision: (state.profile?.revision ?? 0) + 1,
        answers: body.answers,
        completedSteps: (["company", "frameworks", "systems"] as const).filter((step) => steps.has(step)),
        updatedBy: { id: operator.memberId, displayName: "Priya Shah" },
        updatedAt: "2026-12-15T18:00:00Z",
      };
    }
    state.reads += 1;
    if (state.failReads) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, profile: state.profile } });
  });
  return state;
}

test("the company profile saves each step, activates the suggested frameworks after a confirmation, and lists the matching connectors", { tag: "@matrix" }, async ({ page }) => {
  const state = await mockProfile(page);
  await page.goto("/settings/company");

  await page.getByRole("radio", { name: "11–50" }).check();
  await page.getByRole("checkbox", { name: "European Union" }).check();
  await page.getByRole("checkbox", { name: "United States" }).check();
  await page.getByRole("checkbox", { name: "Personal data of customers or their users" }).check();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect.poll(() => state.saves.length).toBe(1);
  expect(state.saves[0]).toMatchObject({ expectedRevision: 0, step: "company", answers: { headcount: "up_to_50", markets: ["eu", "us"], dataKinds: ["personal"] } });

  // The answers suggest SOC 2, ISO/IEC 27001 and GDPR; PCI DSS is offered but not chosen.
  await expect(page.getByRole("checkbox", { name: "SOC 2 · Security" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "ISO/IEC 27001" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "GDPR" })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "PCI DSS" })).not.toBeChecked();
  await page.getByRole("checkbox", { name: "GDPR" }).uncheck();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Activate 2 frameworks" }).click();
  await expect.poll(() => state.saves.length).toBe(2);
  expect([...state.activated].sort()).toEqual(["aicpa-soc2-security", "iso-iec-27001"]);
  expect(state.saves[1]).toMatchObject({ expectedRevision: 1, step: "frameworks" });

  await page.getByRole("checkbox", { name: "AWS" }).check();
  await page.getByRole("checkbox", { name: "GitHub" }).check();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect.poll(() => state.saves.length).toBe(3);
  expect(state.saves[2]).toMatchObject({ step: "systems", answers: { cloudProviders: ["aws"], codeHosts: ["github"] } });

  await expect(page.getByRole("heading", { name: "Next steps" })).toBeFocused();
  await expect(page.getByRole("link", { name: "Set up AWS" })).toHaveAttribute("href", "/aws");
  await expect(page.getByRole("list").getByText("Ask an administrator to set this up")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Set up GitHub" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Add starter controls" })).toBeVisible();
});

test("a reload resumes the company profile at the first step not saved", async ({ page }) => {
  await mockProfile(page, {
    revision: 2,
    answers: {
      headcount: "up_to_10", workModel: null, markets: ["tr"], dataKinds: [], identityProviders: [], cloudProviders: [],
      codeHosts: [], hrSystems: [], deviceManagement: [],
    },
    completedSteps: ["company", "frameworks"],
    updatedBy: { id: operator.memberId, displayName: "Priya Shah" },
    updatedAt: "2026-12-15T18:00:00Z",
  });
  await page.goto("/settings/company");
  await expect(page.getByRole("heading", { level: 2, name: "Systems" })).toBeVisible();
  await page.getByRole("button", { name: "Back" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Frameworks" })).toBeVisible();
});

test("a save over someone else's newer answers is refused, and the page shows the saved answers to continue from", async ({ page }) => {
  const state = await mockProfile(page, {
    revision: 1,
    answers: {
      headcount: "up_to_10", workModel: null, markets: [], dataKinds: [], identityProviders: [], cloudProviders: [],
      codeHosts: [], hrSystems: [], deviceManagement: [],
    },
    completedSteps: [],
    updatedBy: { id: operator.memberId, displayName: "Priya Shah" },
    updatedAt: "2026-12-15T18:00:00Z",
  });
  await page.goto("/settings/company");
  await expect(page.getByRole("radio", { name: "1–10" })).toBeChecked();
  // Someone else saves the company step while this page is open, and the page reads the profile again on focus.
  state.profile = { ...state.profile!, revision: 2, answers: { ...state.profile!.answers, headcount: "up_to_200" } };
  const readsBefore = state.reads;
  await returnToTab(page);
  await expect.poll(() => state.reads).toBeGreaterThan(readsBefore);
  await page.getByRole("radio", { name: "11–50" }).check();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toContainText("Someone else saved the profile while you were answering");
  await expect(page.getByRole("radio", { name: "51–200" })).toBeChecked();
  expect(state.saves).toHaveLength(1);
  expect(state.saves[0]?.expectedRevision).toBe(1);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect.poll(() => state.saves.length).toBe(2);
  expect(state.saves[1]).toMatchObject({ expectedRevision: 2, step: "company", answers: { headcount: "up_to_200" } });
});

test("when the saved answers cannot be read after a refused save, the page keeps the member's answers and asks for a reload", async ({ page }) => {
  const state = await mockProfile(page, {
    revision: 1,
    answers: {
      headcount: "up_to_10", workModel: null, markets: [], dataKinds: [], identityProviders: [], cloudProviders: [],
      codeHosts: [], hrSystems: [], deviceManagement: [],
    },
    completedSteps: [],
    updatedBy: { id: operator.memberId, displayName: "Priya Shah" },
    updatedAt: "2026-12-15T18:00:00Z",
  });
  await page.goto("/settings/company");
  await expect(page.getByRole("radio", { name: "1–10" })).toBeChecked();
  state.profile = { ...state.profile!, revision: 2 };
  state.failReads = true;
  await page.getByRole("radio", { name: "11–50" }).check();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toContainText("the saved answers could not be read. Reload the page");
  await expect(page.getByRole("alert")).not.toContainText("These are the saved answers now");
  await expect(page.getByRole("radio", { name: "11–50" })).toBeChecked();
});
