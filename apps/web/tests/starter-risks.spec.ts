import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

type Library = Omit<components["schemas"]["StarterRiskLibrary"], "access">;
type AdoptRequest = components["schemas"]["AdoptStarterRisks"];

const operator = { workspaceId: "starter-risk-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const riskPath = /\/api\/program\/risks(?:\?|$)/;

const library: Library = {
  version: 1,
  name: "Open Compliance starter risks",
  note: "Suggestions for the team to change.",
  categories: [{ id: "access", name: "Access" }, { id: "vendor", name: "Vendors" }],
  entries: [
    {
      id: "former-staff-keep-access", category: "access", title: "Former staff keep access",
      riskStatement: "A former employee could still sign in.", likelihood: "medium", impact: "high",
      treatment: { strategy: "mitigate", rationale: "Remove access on departure." },
      controls: [
        { entryId: "leavers-and-movers", title: "Access removal for leavers and movers", controlId: "4" },
        { entryId: "access-review", title: "Periodic access review", controlId: null },
      ],
      riskId: null,
    },
    {
      id: "stolen-credentials", category: "access", title: "Stolen passwords open company accounts",
      riskStatement: "A phished password lets an attacker sign in.", likelihood: "high", impact: "high",
      treatment: { strategy: "mitigate", rationale: "Require two-step verification." },
      controls: [{ entryId: "authentication-standard", title: "Authentication standard", controlId: null }],
      riskId: null,
    },
    {
      id: "vendor-data-breach", category: "vendor", title: "A vendor holding company data is breached",
      riskStatement: "A supplier breach exposes customer data.", likelihood: "medium", impact: "high",
      treatment: { strategy: "mitigate", rationale: "Review suppliers." },
      controls: [{ entryId: "supplier-security", title: "Supplier security review", controlId: "9" }],
      riskId: "3",
    },
  ],
};

function draftRisk(id: string, title: string): Risk {
  return {
    id, title, riskStatement: "Suggested by the starter library.", ownerMemberId: operator.memberId, ownerActive: true,
    scopeEntries: [], likelihood: "medium", impact: "high", treatment: { strategy: "mitigate", rationale: "Mitigate." },
    createdAt: "2026-12-14T10:00:00.123456Z", createdByMemberId: operator.memberId,
    revision: 1, revisedAt: "2026-12-14T10:00:00.123456Z", revisedByMemberId: operator.memberId, draft: true,
    owner: person(operator.memberId, "Priya Shah"), createdBy: person(operator.memberId, "Priya Shah"),
    revisedBy: person(operator.memberId, "Priya Shah"),
    exceptions: [], acceptance: null, ownerAcceptance: null,
  };
}

async function mockWorkspace(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
}

test("adds selected common risks as drafts and shows them in the register", { tag: "@narrow" }, async ({ page }) => {
  await mockWorkspace(page);
  let risks: Risk[] = [];
  let adoptions: AdoptRequest[] = [];
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks, nextBefore: null, hasMore: false, owners: [] } }));
  await page.route("**/api/starter-risks", (route) => route.fulfill({ json: { access: operator, ...library } }));
  await page.route("**/api/starter-risks/adoptions", async (route) => {
    const body = route.request().postDataJSON() as AdoptRequest;
    adoptions = [...adoptions, body];
    risks = [draftRisk("42", "Stolen passwords open company accounts"), draftRisk("41", "Former staff keep access")];
    await route.fulfill({
      status: 201,
      json: {
        access: operator,
        adoption: {
          id: "1", libraryVersion: 1, ownerMemberId: body.ownerMemberId, recordedByMemberId: operator.memberId,
          recordedAt: "2026-12-14T10:00:00.123456Z",
          created: [
            { entryId: "former-staff-keep-access", riskId: "41", title: "Former staff keep access", linkedControls: 1 },
            { entryId: "stolen-credentials", riskId: "42", title: "Stolen passwords open company accounts", linkedControls: 0 },
          ],
        },
      },
    });
  });

  await page.goto("/risk-register");
  await page.getByRole("button", { name: "Add common risks", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add common risks", exact: true });
  await expect(drawer).toBeVisible();
  // A risk already in the register is not offered again; the others are grouped by category.
  await expect(drawer.getByRole("checkbox")).toHaveCount(2);
  await expect(drawer).toContainText("1 common risk is already in the register");
  await expect(drawer.getByRole("heading", { name: "Access", exact: true })).toBeVisible();
  await expect(drawer).toContainText("Links 1 of 2 controls");
  await expect(drawer.getByText("Select at least one risk.")).toBeVisible();

  await drawer.getByRole("button", { name: "Select all", exact: true }).click();
  await expect(drawer.getByRole("status").filter({ hasText: "selected" })).toHaveText("2 of 2 selected");
  await drawer.getByRole("button", { name: "Add 2 risks", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("2 risks added as drafts.");
  expect(adoptions).toHaveLength(1);
  expect(adoptions[0]).toMatchObject({
    workspaceId: operator.workspaceId, memberId: operator.memberId, libraryVersion: 1,
    ownerMemberId: operator.memberId, entryIds: ["former-staff-keep-access", "stolen-credentials"],
  });
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(table.getByRole("row").filter({ hasText: "Former staff keep access" })).toContainText("Draft");
});

test("explains a conflict without adding anything", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [], nextBefore: null, hasMore: false, owners: [] } }));
  await page.route("**/api/starter-risks", (route) => route.fulfill({ json: { access: operator, ...library } }));
  await page.route("**/api/starter-risks/adoptions", (route) =>
    route.fulfill({ status: 409, json: { error: "entry_unavailable" } }));

  await page.goto("/risk-register");
  await page.getByRole("button", { name: "Add common risks", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add common risks", exact: true });
  await drawer.getByRole("checkbox", { name: "Former staff keep access" }).check();
  await drawer.getByRole("button", { name: "Add 1 risk", exact: true }).click();
  await expect(drawer).toContainText("Some of these risks were added in the meantime. Nothing was added.");
  await expect(drawer).toBeVisible();
});
