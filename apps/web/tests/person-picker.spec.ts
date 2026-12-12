import { expect, test, type Locator, type Page, type Request } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { AssignmentMember } from "../src/assignment-members/transport";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";
import { chosenPerson } from "./support/personPicker";
import { catalogResponse } from "./support/vendorCatalog";

// The one member picker (DESIGN.md pattern 9), driven through two of the forms that use it: the external
// finding's tester and the vendor's owner. Each behaviour is checked in both, so one form's change cannot
// break the other.

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
type Role = "tester" | "operator";
type Person = AssignmentMember;

const FIRST_NAMES = ["Ada", "Ben", "Chloe", "Dev", "Elif", "Farah", "Gus", "Hana", "Ivo", "Jun", "Kemal", "Lena", "Malik", "Nora", "Omar"];
/** Thirty people, more than one server page holds once the signed-in operator is counted. */
const crowd = (prefix: string): Person[] => Array.from({ length: 30 }, (_, index) => ({
  memberId: `${prefix}-${String(index + 1).padStart(2, "0")}`,
  displayName: `${FIRST_NAMES[index % FIRST_NAMES.length]} ${index < FIRST_NAMES.length ? "Okafor" : "Lindqvist"}`,
  contactEmail: null,
}));
const zoe: Person = { memberId: "zz-zoe", displayName: "Zoe Arden", contactEmail: "zoe.arden@northwind.example" };
const signedIn: Person = { memberId: operator.memberId, displayName: "Priya Shah", contactEmail: "priya.shah@northwind.example" };

const tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [],
} satisfies components["schemas"]["Tiering"];

const PAGE = 30;

async function routeMembers(
  page: Page,
  people: Partial<Record<Role, Person[]>>,
  answer?: (role: Role, prefix: string) => { status: number } | undefined,
) {
  await page.route("**/api/workspace/members*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const role = params.get("role") as Role;
    const prefix = params.get("prefix") ?? "";
    const replaced = answer?.(role, prefix);
    if (replaced) return route.fulfill({ status: replaced.status, json: { error: "unavailable" } });
    const after = params.get("after");
    const matching = (people[role] ?? [])
      .filter((person) => person.memberId.startsWith(prefix) || person.displayName.toLowerCase().startsWith(prefix.toLowerCase()))
      .sort((a, b) => a.memberId.localeCompare(b.memberId))
      .filter((person) => after === null || person.memberId > after);
    const shown = matching.slice(0, PAGE);
    const members = shown.map((person) => ({ ...person, role }));
    return route.fulfill({ json: {
      access: operator,
      memberIds: shown.map((person) => person.memberId),
      members,
      nextAfter: matching.length > PAGE ? shown.at(-1)!.memberId : null,
    } });
  });
}

async function routeWorkspace(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements*", (route) => route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }));
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, tiering, vendors: [], total: 0, nextBefore: null },
  }));
  await page.route("**/api/vendors/catalog", (route) => route.fulfill({ json: catalogResponse(operator, []) }));
}

const forms = [
  {
    form: "the external finding's tester",
    role: "tester" as Role,
    field: "Tester",
    async open(page: Page): Promise<Page | Locator> {
      await page.goto("/?view=findings");
      await page.getByRole("button", { name: "New finding", exact: true }).first().click();
      return page;
    },
  },
  {
    form: "the vendor's owner",
    role: "operator" as Role,
    field: "Owner",
    async open(page: Page): Promise<Page | Locator> {
      await page.goto("/?view=vendors");
      await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
      const drawer = page.getByRole("dialog", { name: "Add vendor" });
      await expect(chosenPerson(drawer, "Owner")).toBeVisible();
      await drawer.getByRole("button", { name: "Clear selection" }).click();
      await expect(chosenPerson(drawer, "Owner")).toHaveCount(0);
      return drawer;
    },
  },
] as const;

for (const { form, role, field, open } of forms) {
  test.describe(form, () => {
    test("offers every person of a server page, and a narrower search reaches people past it", async ({ page }) => {
      // 1. Server page & narrower prefix search reaching past page 1.
      await routeWorkspace(page);
      await routeMembers(page, { [role]: [...crowd(role), zoe, ...(role === "operator" ? [signedIn] : [])] });
      let scope = await open(page);
      let input = scope.getByRole("combobox", { name: new RegExp(`^${field}`) });
      await input.click();
      await expect(page.getByRole("option")).toHaveCount(PAGE);
      await input.pressSequentially("Zoe");
      await expect(page.getByRole("option")).toHaveCount(1);
      await page.getByRole("option", { name: /^Zoe Arden/ }).click();
      await expect(chosenPerson(scope, field)).toHaveText("Zoe Arden");

      // 2. Folded: tells two people of one name apart by their contact email, without duplicating
      // the address when displayName is already the same email.
      await page.unrouteAll({ behavior: "wait" });
      await routeWorkspace(page);
      await routeMembers(page, { [role]: [
        { memberId: `${role}-ar1`, displayName: "Alex Rivera", contactEmail: "alex.rivera@northwind.example" },
        { memberId: `${role}-ar2`, displayName: "Alex Rivera", contactEmail: "arivera@halden.example" },
        { memberId: `${role}-email`, displayName: "email-only@northwind.example", contactEmail: "EMAIL-ONLY@northwind.example" },
        ...(role === "operator" ? [signedIn] : []),
      ] });
      scope = await open(page);
      input = scope.getByRole("combobox", { name: new RegExp(`^${field}`) });
      await input.click();
      const emailOption = page.getByRole("option", { name: /email-only@northwind\.example/i });
      await expect(emailOption).toHaveCount(1);
      expect((await emailOption.innerText()).match(/email-only@northwind\.example/gi)).toHaveLength(1);
      await input.pressSequentially("Alex");
      const namesakes = page.getByRole("option", { name: /^Alex Rivera/ });
      await expect(namesakes).toHaveCount(2);
      await expect(namesakes.nth(0)).toContainText("alex.rivera@northwind.example");
      await expect(namesakes.nth(1)).toContainText("arivera@halden.example");
      await namesakes.nth(1).click();
      await expect(chosenPerson(scope, field)).toHaveText("Alex Rivera");

      // 3. Folded: says when the role has nobody, and offers Retry when people could not be loaded.
      await page.unrouteAll({ behavior: "wait" });
      await routeWorkspace(page);
      let failing = false;
      const people: Partial<Record<Role, Person[]>> = { [role]: [] };
      await routeMembers(page, people, (asked, prefix) => (failing && asked === role && prefix !== operator.memberId ? { status: 500 } : undefined));
      scope = await open(page);
      input = scope.getByRole("combobox", { name: new RegExp(`^${field}`) });
      await input.click();
      await expect(page.getByText(/members in this workspace yet/).filter({ visible: true })).toHaveCount(1);

      people[role] = [...crowd(role).slice(0, 3), ...(role === "operator" ? [signedIn] : [])];
      failing = true;
      await page.keyboard.press("Tab");
      await input.click();
      const retry = scope.getByRole("button", { name: "Retry", exact: true });
      await expect(retry).toBeVisible();
      failing = false;
      await retry.click();
      await expect(page.getByRole("option")).toHaveCount(people[role]!.length);
      await expect(retry).toHaveCount(0);

      failing = true;
      await input.pressSequentially("Ad");
      await expect(scope.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
      await expect(page.getByText(/matches this name/)).toHaveCount(0);

      // 4. Folded: a failed search leaves the list closed, so the banner and its Retry are not covered, and Retry reads the search again.
      await page.unrouteAll({ behavior: "wait" });
      await routeWorkspace(page);
      let searchFailing = false;
      const searchPeople = [...crowd(role).slice(0, 3), ...(role === "operator" ? [signedIn] : [])];
      await routeMembers(page, { [role]: searchPeople }, (asked, prefix) => (
        searchFailing && asked === role && prefix !== "" && prefix !== operator.memberId ? { status: 500 } : undefined));
      scope = await open(page);
      input = scope.getByRole("combobox", { name: new RegExp(`^${field}`) });
      await input.click();
      await expect(page.getByRole("option")).toHaveCount(searchPeople.length);

      searchFailing = true;
      await input.pressSequentially("Ad");
      const banner = scope.getByRole("alert").filter({ hasText: "People could not be loaded." });
      await expect(banner).toBeVisible();
      await expect(page.getByRole("option")).toHaveCount(0);
      await expect(scope.getByText("People could not be loaded.", { exact: true }).filter({ visible: true })).toHaveCount(1);

      searchFailing = false;
      await scope.getByRole("button", { name: "Retry", exact: true }).click();
      await expect(page.getByRole("option", { name: /^Ada/ })).toBeVisible();
      await expect(banner).toHaveCount(0);

      // 5. Folded: a person the server lists without a name reads Unknown member, never the member ID.
      await page.unrouteAll({ behavior: "wait" });
      await routeWorkspace(page);
      const nameless = `${role}-nameless`;
      await page.route("**/api/workspace/members*", (route) => route.fulfill({
        json: { access: operator, memberIds: [nameless], nextAfter: null },
      }));
      scope = await open(page);
      input = scope.getByRole("combobox", { name: new RegExp(`^${field}`) });
      await input.click();
      const option = page.getByRole("option");
      await expect(option).toHaveCount(1);
      await expect(option).toContainText("Unknown member");
      await expect(option).not.toHaveAccessibleName(new RegExp(nameless));
      await expect(page.getByText(nameless)).toHaveCount(0);
      await option.click();
      await expect(chosenPerson(scope, field)).toHaveText("Unknown member");
      await expect(page.getByText(nameless)).toHaveCount(0);
    });
  });
}

test.describe("forms that open with the signed-in operator as owner", () => {
  const owners = [
    {
      form: "Add vendor",
      async open(page: Page) {
        await page.goto("/?view=vendors");
        await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
        return page.getByRole("dialog", { name: "Add vendor" });
      },
    },
    {
      form: "Upload document",
      async open(page: Page) {
        await page.goto("/?view=evidence&section=documents");
        await page.getByRole("button", { name: "Upload document" }).first().click();
        return page.getByRole("dialog", { name: "Upload document" });
      },
    },
  ] as const;

  async function routeOwnerForms(page: Page, writes: Request[], answer?: Parameters<typeof routeMembers>[2]) {
    await routeWorkspace(page);
    await routeMembers(page, { operator: [signedIn, ...crowd("operator").slice(0, 2)] }, answer);
    await page.route(/\/api\/documents(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        writes.push(route.request());
        return route.fulfill({ status: 400, json: { error: "invalid_request" } });
      }
      return route.fulfill({ json: {
        access: operator, limits: { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] },
        documents: [], total: 0, nextBefore: null,
      } });
    });
    await page.route(/\/api\/vendors(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        writes.push(route.request());
        return route.fulfill({ status: 400, json: { error: "invalid_request" } });
      }
      return route.fulfill({ json: { access: operator, tiering, vendors: [], total: 0, nextBefore: null } });
    });
  }

  for (const { form, open } of owners) {
    test(`${form} names the owner it starts with before anyone opens the list`, async ({ page }) => {
      // 1. Names the owner it starts with before anyone opens the list.
      await routeOwnerForms(page, []);
      let drawer = await open(page);
      await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
      await expect(drawer.getByText(operator.memberId, { exact: true })).toHaveCount(0);

      // 2. Folded: does not submit once its owner is cleared.
      const writes: Request[] = [];
      await page.unrouteAll({ behavior: "wait" });
      await routeOwnerForms(page, writes);
      drawer = await open(page);
      if (form === "Add vendor") {
        await drawer.getByRole("textbox", { name: /^Name/ }).fill("Courier Mail");
        await drawer.getByRole("textbox", { name: /^Service provided/ }).fill("Transactional email for receipts");
        await drawer.getByRole("combobox", { name: /^Data shared/ }).click();
        await page.getByRole("option", { name: "Internal data", exact: true }).click();
        await drawer.getByRole("combobox", { name: /^Processing role/ }).click();
        await page.getByRole("option", { name: "Not a processor", exact: true }).click();
        await drawer.getByRole("textbox", { name: /^Country/ }).fill("Ireland");
      } else {
        await drawer.locator("input[type=file]").setInputFiles({
          name: "Access review Q4.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 Northwind access review"),
        });
      }
      await expect(chosenPerson(drawer, "Owner")).toBeVisible();
      await drawer.getByRole("button", { name: "Clear selection" }).click();
      await expect(chosenPerson(drawer, "Owner")).toHaveCount(0);
      const submit = drawer.getByRole("button", { name: form === "Add vendor" ? "Add vendor" : "Upload document", exact: true });
      await submit.click({ force: true });
      await expect(drawer).toBeVisible();
      expect(writes).toHaveLength(0);
      if (form === "Upload document") await expect(drawer.getByRole("combobox", { name: /^Owner/ })).toHaveAttribute("aria-invalid", "true");

      // 3. Folded: does not call its owner an unknown member when the lookup failed, and Retry names them.
      await page.unrouteAll({ behavior: "wait" });
      let failing = true;
      await routeOwnerForms(page, [], (_role, prefix) => (failing && prefix === operator.memberId ? { status: 503 } : undefined));
      drawer = await open(page);
      const banner = drawer.getByRole("alert").filter({ hasText: "People could not be loaded." });
      await expect(banner).toBeVisible();
      await expect(drawer.getByText("Unknown member")).toHaveCount(0);

      failing = false;
      await drawer.getByRole("button", { name: "Retry", exact: true }).click();
      await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
      await expect(banner).toHaveCount(0);
    });
  }
});
