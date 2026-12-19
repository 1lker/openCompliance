import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const priya = { id: "priya-shah", displayName: "Priya Shah" };

function person(id: string, name: string, extra: Partial<Schemas["RegisterPerson"]> = {}): Schemas["RegisterPerson"] {
  return {
    id,
    displayName: name,
    email: `${name.split(" ")[0]!.toLowerCase()}@northwind.example`,
    department: "Engineering",
    source: "member",
    memberRole: "participant",
    active: true,
    joinedOn: "2026-01-12",
    leftOn: null,
    groups: [],
    excludedReason: null,
    policies: { assigned: 2, done: 2, overdue: 0 },
    trainings: { assigned: 1, done: 0, overdue: 0 },
    screening: "not_recorded",
    screeningCompletedOn: null,
    section: "inProgress",
    ...extra,
  };
}

async function routeBasics(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("the People tab groups the directory by what each person owes, filters overdue, and opens a person", async ({ page }) => {
  await routeBasics(page, operator);
  const reads: string[] = [];
  await page.route(/\/api\/program\/people(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const overdueOnly = url.searchParams.get("overdue") === "true";
    const people = [
      person("11", "Ada Lin", {
        trainings: { assigned: 1, done: 0, overdue: 1 },
        screening: "completed",
        screeningCompletedOn: "2026-02-01",
        groups: [{ id: "3", name: "Engineering" }],
        section: "overdue",
      }),
      ...(overdueOnly ? [] : [person("12", "Ben Ortiz", {
        source: "hr_roster", memberRole: null, trainings: { assigned: 1, done: 1, overdue: 0 }, section: "complete",
      })]),
    ];
    return route.fulfill({
      json: {
        access: operator, people, total: people.length, page: 1, pageSize: 50,
        sections: { overdue: 1, inProgress: 0, complete: overdueOnly ? 0 : 1, nothingAssigned: 0, excluded: 0, left: 0 },
      },
    });
  });

  await page.goto("/people");
  await expect(page.getByRole("heading", { level: 1, name: "People" })).toBeVisible();
  const overdue = page.getByRole("table", { name: "Overdue" });
  await expect(overdue.getByRole("link")).toHaveText(["Ada Lin"]);
  await expect(overdue.getByText("1 training overdue")).toBeVisible();
  const complete = page.getByRole("table", { name: "Complete" });
  await expect(complete).toBeHidden();
  await page.getByRole("button", { name: /Complete/ }).click();
  await expect(complete.getByRole("link")).toHaveText(["Ben Ortiz"]);
  // A section the person opened stays open across a peek, and focus returns to the row.
  await complete.getByRole("link", { name: "Ben Ortiz" }).click();
  await expect(page.getByRole("dialog", { name: "Ben Ortiz" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(complete.getByRole("link", { name: "Ben Ortiz" })).toBeFocused();

  await page.getByRole("combobox", { name: "Show" }).click();
  await page.getByRole("option", { name: "Something overdue" }).click();
  await expect(page).toHaveURL(/\/people\?overdue=true$/);
  const list = page.getByRole("table", { name: "People" });
  await expect(list.getByRole("link")).toHaveText(["Ada Lin"]);
  expect(reads.at(-1)).toBe("?overdue=true");
  await expect(list.getByText("1 overdue")).toBeVisible();

  await list.getByRole("link", { name: "Ada Lin" }).click();
  const peek = page.getByRole("dialog", { name: "Ada Lin" });
  await expect(peek.getByText("Screened")).toBeVisible();
  await expect(peek.getByText("0 of 1 trainings")).toHaveCount(0);
  await expect(peek.getByText("0 of 1 training")).toBeVisible();
  await expect(peek.getByText("Engineering", { exact: true })).toBeVisible();

});

test("adds a training for everyone, then records a completion made elsewhere", async ({ page }) => {
  await routeBasics(page, operator);
  const writes: Array<{ path: string; body: Record<string, unknown> }> = [];
  let created = false;
  let ada: Schemas["TrainingPersonStatus"] = {
    personId: "11", displayName: "Ada Lin", email: "ada@northwind.example", state: "due",
    assignedOn: "2026-12-14", dueOn: "2027-01-13", completion: null,
  };
  const training = (): Schemas["Training"] => ({
    id: "5", title: "Security awareness 2027", description: null, materialKind: "video",
    materialUrl: "https://videos.example/security-awareness", materialFile: null, dueDays: 30, renewalMonths: 12,
    createdBy: priya, createdAt: "2026-12-14T09:00:00Z", updatedAt: "2026-12-14T09:00:00Z",
    audience: { everyone: true, groups: [], people: [] },
    counts: { assigned: 1, complete: ada.state === "complete" ? 1 : 0, due: ada.state === "due" ? 1 : 0, overdue: 0, excluded: 0 },
  });
  await page.route(/\/api\/program\/trainings(?:\/.*)?$/, (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET") {
      if (path === "/api/program/trainings") {
        return route.fulfill({ json: { access: operator, trainings: created ? [training()] : [], fileLimits: null, unmatched: [], pageSize: 50 } });
      }
      return route.fulfill({ json: { access: operator, training: training(), people: [ada], activity: [] } });
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    writes.push({ path, body });
    if (path === "/api/program/trainings") {
      created = true;
      return route.fulfill({ status: 201, json: { access: operator, training: training(), people: [ada], activity: [] } });
    }
    ada = {
      ...ada,
      state: "complete",
      dueOn: "2027-12-01",
      completion: {
        id: "9", completedOn: String(body.completedOn), reference: String(body.reference), selfAttested: false,
        recordedBy: priya, recordedAt: "2026-12-14T09:05:00Z", document: null,
      },
    };
    return route.fulfill({ status: 201, json: { access: operator, person: ada } });
  });

  await page.goto("/people?tab=trainings");
  await expect(page.getByRole("heading", { level: 1, name: "People" })).toBeVisible();
  await page.getByRole("button", { name: "New training" }).first().click();
  const drawer = page.getByRole("dialog", { name: "New training" });
  await drawer.getByRole("textbox", { name: "Title" }).fill("Security awareness 2027");
  await drawer.getByRole("textbox", { name: "Address" }).fill("ftp://videos.example/x");
  await drawer.getByRole("button", { name: "Add training" }).click();
  await expect(drawer.getByText("Enter an address that starts with https://.").first()).toBeVisible();
  expect(writes).toEqual([]);

  await drawer.getByRole("textbox", { name: "Address" }).fill("https://videos.example/security-awareness");
  await drawer.getByRole("button", { name: "Add training" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]?.path).toBe("/api/program/trainings");
  expect(writes[0]?.body).toMatchObject({
    workspaceId: "northwind",
    memberId: "priya-shah",
    title: "Security awareness 2027",
    materialKind: "video",
    materialUrl: "https://videos.example/security-awareness",
    dueDays: 30,
    renewalMonths: 12,
    audience: { everyone: true, groupIds: [], personIds: [] },
  });
  expect(typeof writes[0]?.body.requestId).toBe("string");

  const peek = page.getByRole("dialog", { name: "Security awareness 2027" });
  await expect(peek.getByText("Everyone", { exact: true })).toBeVisible();
  await peek.getByRole("button", { name: "Actions for Ada Lin" }).click();
  await page.getByRole("menuitem", { name: "Record completion" }).click();
  const dialog = page.getByRole("dialog", { name: "Record completion" });
  await dialog.getByRole("textbox", { name: /^Reference/ }).fill("KnowBe4 certificate 8812");
  await dialog.getByRole("button", { name: "Record completion" }).click();
  await expect(notifications(page)).toContainText("Completion recorded for Ada Lin.");
  expect(writes[1]?.path).toBe("/api/program/trainings/5/completions");
  expect(writes[1]?.body).toMatchObject({ personId: "11", reference: "KnowBe4 certificate 8812" });
  await expect(peek.getByText("Recorded by Priya Shah")).toBeVisible();
});
