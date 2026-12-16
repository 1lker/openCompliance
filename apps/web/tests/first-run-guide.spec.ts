import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { freshChecklist, mockOperatorWorkspace, operator } from "./support/headerViews";
import { memberDirectory, type MemberFixture } from "./support/memberList";

type Schemas = components["schemas"];

const priya = { id: operator.memberId, displayName: "Priya Shah" };
const member = (memberId: string, displayName: string): MemberFixture => ({
  memberId, displayName, contactEmail: null, role: "operator", presets: ["administrator"],
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: null, exampleRoster: false,
});
const finishedProfile: Schemas["ProgramProfile"] = {
  revision: 3,
  answers: {
    headcount: null, workModel: null, markets: [], dataKinds: [], identityProviders: [], cloudProviders: [],
    codeHosts: [], hrSystems: [], deviceManagement: [],
  },
  completedSteps: ["company", "frameworks", "systems"],
  updatedBy: priya,
  updatedAt: "2026-12-15T18:00:00Z",
};

type Setup = { profile?: Schemas["ProgramProfile"] | null; website?: string | null; invited?: boolean };

/** Home for an administrator whose setup is as far as `setup` says; the website and logo routes save what they get. */
async function mockSetup(page: Page, setup: Setup = {}) {
  const state = { website: setup.website ?? null, logo: false, websiteSaves: [] as unknown[], logoWrites: [] as string[] };
  await mockOperatorWorkspace(page);
  await page.route("**/api/program/profile", (route) => route.fulfill({ json: { access: operator, profile: setup.profile ?? null } }));
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: memberDirectory(
      operator,
      setup.invited ? [member(operator.memberId, "Priya Shah"), member("omar", "Omar Haddad")] : [member(operator.memberId, "Priya Shah")],
    ),
  }));
  const brand = () => ({
    website: state.website,
    logo: state.logo ? { mediaType: "image/png", updatedAt: "2026-12-16T09:00:00Z" } : null,
  });
  await page.route("**/api/workspace/brand", (route) => route.fulfill({ json: brand() }));
  await page.route("**/api/workspace/website", (route) => {
    const body = route.request().postDataJSON() as { website: string | null };
    state.websiteSaves.push(body);
    state.website = body.website;
    return route.fulfill({ json: { access: operator, brand: brand() } });
  });
  await page.route("**/api/workspace/logo", (route) => {
    const method = route.request().method();
    if (method === "GET") return route.fulfill({ status: 404, json: { error: "not_found" } });
    state.logoWrites.push(method);
    state.logo = method === "PUT";
    return route.fulfill({ json: { access: operator, brand: brand() } });
  });
  return state;
}

const guide = (page: Page) => page.getByRole("region", { name: "Get started", exact: true });

test("an administrator's new workspace shows Get started under Needs attention, and Hide survives a reload until Settings brings it back", { tag: "@narrow" }, async ({ page }) => {
  await mockSetup(page);
  await page.goto("/");

  await expect(guide(page)).toBeVisible();
  await expect(guide(page).getByRole("link", { name: "Start profile", exact: true })).toBeVisible();
  const attention = page.getByRole("region", { name: "Needs attention", exact: true });
  const [attentionBox, guideBox] = [await attention.boundingBox(), await guide(page).boundingBox()];
  expect(guideBox!.y).toBeGreaterThan(attentionBox!.y);

  await guide(page).getByRole("button", { name: "Hide", exact: true }).click();
  await expect(guide(page)).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect(guide(page)).toHaveCount(0);

  await page.goto("/settings/workspace");
  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  await settings.getByRole("button", { name: "Show on Home", exact: true }).click();
  await expect(settings.getByRole("button", { name: "Show on Home", exact: true })).toHaveCount(0);
  await page.goto("/");
  await expect(guide(page)).toBeVisible();
});

test("each step is done from its record: a finished profile and a website move the guide to inviting", async ({ page }) => {
  await mockSetup(page, { profile: finishedProfile, website: "https://northwind.example" });
  await page.goto("/");

  await expect(guide(page).getByRole("link", { name: "Invite people", exact: true })).toBeVisible();
  await expect(guide(page).getByRole("link", { name: "Start profile", exact: true })).toHaveCount(0);
});

test("a workspace whose profile, website and invitations are done never shows the guide", async ({ page }) => {
  await mockSetup(page, { profile: finishedProfile, website: "https://northwind.example", invited: true });
  await page.goto("/");

  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Coverage", exact: true })).toBeVisible();
  await expect(guide(page)).toHaveCount(0);
});

test("a member who cannot set the workspace up never sees the guide", async ({ page }) => {
  await mockSetup(page);
  const tester = { ...operator, role: "tester" };
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(guide(page)).toHaveCount(0);
});

test("an administrator adds the website from Settings, and an address that is not https is not sent", async ({ page }) => {
  const state = await mockSetup(page);
  await page.goto("/settings/workspace");

  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  await settings.getByRole("button", { name: "Add website", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Website", exact: true });
  const field = dialog.getByRole("textbox", { name: /^Website/ });
  await field.fill("northwind.example");
  await dialog.getByRole("button", { name: "Save website", exact: true }).click();
  await expect(field).toHaveAttribute("aria-invalid", "true");
  expect(state.websiteSaves).toEqual([]);

  await field.fill("https://northwind.example");
  await dialog.getByRole("button", { name: "Save website", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(state.websiteSaves).toEqual([{ website: "https://northwind.example" }]);
  await expect(settings.getByRole("link", { name: "https://northwind.example", exact: true })).toBeVisible();
  await expect(settings.getByRole("button", { name: "Change website", exact: true })).toBeVisible();
});

test("the read-only public example refuses a website save in the dialog, and Settings stays open", async ({ page }) => {
  await mockSetup(page);
  await page.route("**/api/workspace/website", (route) => route.fulfill({ status: 403, json: { error: "example_read_only" } }));
  await page.goto("/settings/workspace");

  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  await settings.getByRole("button", { name: "Add website", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Website", exact: true });
  await dialog.getByRole("textbox", { name: /^Website/ }).fill("https://northwind.example");
  await dialog.getByRole("button", { name: "Save website", exact: true }).click();
  await expect(dialog.locator("form").getByText(/read-only, so changes are not saved/)).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(settings.getByRole("button", { name: "Add website", exact: true })).toBeVisible();
  await expect(page.getByText("View unavailable", { exact: true })).toHaveCount(0);
});

test("the read-only public example refuses a new name and a logo removal in their dialogs, and Settings stays open", async ({ page }) => {
  await mockSetup(page);
  const refuse = { status: 403, json: { error: "example_read_only" } };
  await page.route("**/api/workspace/name", (route) => route.fulfill(refuse));
  await page.route("**/api/workspace/brand", (route) => route.fulfill({
    json: { website: null, logo: { mediaType: "image/png", updatedAt: "2026-12-16T09:00:00Z" } },
  }));
  await page.route("**/api/workspace/logo", (route) => route.request().method() === "GET"
    ? route.fulfill({ status: 404, json: { error: "not_found" } })
    : route.fulfill(refuse));
  await page.goto("/settings/workspace");
  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  const readOnly = /read-only, so changes are not saved/;

  await settings.getByRole("button", { name: "Name workspace", exact: true }).click();
  const nameDialog = page.getByRole("dialog", { name: "Workspace name", exact: true });
  await nameDialog.getByRole("textbox").fill("Northwind");
  await nameDialog.getByRole("button", { name: "Save name", exact: true }).click();
  await expect(nameDialog.locator("form").getByText(readOnly)).toBeVisible();
  await nameDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?", exact: true }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(nameDialog).toBeHidden();

  await settings.getByRole("button", { name: "Change logo", exact: true }).click();
  const logoDialog = page.getByRole("dialog", { name: "Logo", exact: true });
  await logoDialog.getByRole("button", { name: "Remove logo", exact: true }).click();
  await expect(logoDialog.locator("form").getByText(readOnly)).toBeVisible();
  await logoDialog.getByRole("button", { name: "Cancel", exact: true }).click();

  await expect(settings.getByRole("button", { name: "Change logo", exact: true })).toBeVisible();
  await expect(page.getByText("View unavailable", { exact: true })).toHaveCount(0);
});

test("an administrator uploads a logo and removes it again", async ({ page }) => {
  const state = await mockSetup(page);
  await page.goto("/settings/workspace");

  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  await settings.getByRole("button", { name: "Add logo", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Logo", exact: true });
  await dialog.locator("input[type=file]").setInputFiles({
    name: "logo.png", mimeType: "image/png",
    buffer: Buffer.from("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da6364f8ff1f00030301ffeeb2a3c50000000049454e44ae426082", "hex"),
  });
  await dialog.getByRole("button", { name: "Save logo", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(settings.getByRole("button", { name: "Change logo", exact: true })).toBeVisible();

  await settings.getByRole("button", { name: "Change logo", exact: true }).click();
  await page.getByRole("dialog", { name: "Logo", exact: true }).getByRole("button", { name: "Remove logo", exact: true }).click();
  await expect(settings.getByRole("button", { name: "Add logo", exact: true })).toBeVisible();
  expect(state.logoWrites).toEqual(["PUT", "DELETE"]);
});

/** A set-up workspace whose people figures are 3 of 5 policy acknowledgements recorded and 1 of 3 assigned trainings complete. */
async function mockPeopleFigures(page: Page) {
  await mockSetup(page, { profile: finishedProfile, website: "https://northwind.example", invited: true });
  await page.route("**/api/workspace/setup-checklist", (route) => route.fulfill({
    json: {
      ...freshChecklist,
      stages: freshChecklist.stages.map((stage) => stage.key !== "people" ? stage : {
        ...stage,
        steps: [
          { key: "policies_acknowledged", state: "to_do", counts: [{ done: 3, total: 5 }] },
          { key: "training_completed", state: "to_do", counts: [] },
        ],
      }),
    },
  }));
  await page.route("**/api/program/trainings", (route) => route.fulfill({
    json: {
      access: operator, fileLimits: null,
      trainings: [{
        id: "5", title: "Security awareness 2027", description: null, materialKind: "video",
        materialUrl: "https://videos.example/security-awareness", materialFile: null, dueDays: 30, renewalMonths: 12,
        createdBy: priya, createdAt: "2026-12-14T09:00:00Z", updatedAt: "2026-12-14T09:00:00Z",
        audience: { everyone: true, groups: [], people: [] },
        counts: { assigned: 4, complete: 1, due: 2, overdue: 0, excluded: 1 },
      }],
    },
  }));
}

test("Home counts acknowledgements and completed training as counts of the assigned ones, never as a percentage", async ({ page }) => {
  await mockPeopleFigures(page);
  await page.goto("/");

  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByRole("link", { name: "Policies acknowledged: 3 of 5", exact: true })).toBeVisible();
  await expect(coverage.getByRole("link", { name: "Training completed: 1 of 3", exact: true })).toBeVisible();
  await expect(coverage.getByText(/\d+%/)).toHaveCount(0);
});

test("a screen reader reads each people figure's bar as its count of the assigned ones, not as a percentage", async ({ page }) => {
  await mockPeopleFigures(page);
  await page.goto("/");

  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByRole("progressbar", { name: "Policies acknowledged", exact: true })).toHaveAttribute("aria-valuetext", "3 of 5");
  await expect(coverage.getByRole("progressbar", { name: "Training completed", exact: true })).toHaveAttribute("aria-valuetext", "1 of 3");
});
