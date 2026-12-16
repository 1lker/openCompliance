import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" };
const priya = { id: "priya-shah", displayName: "Priya Shah" };
const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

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

function myTraining(extra: Partial<Schemas["MyTraining"]> = {}): Schemas["MyTraining"] {
  return {
    id: "5",
    title: "Security awareness 2027",
    description: "Watch the whole video, then mark it as completed.",
    materialKind: "video",
    materialUrl: "https://videos.example/security-awareness",
    materialFile: null,
    renewalMonths: 12,
    state: "overdue",
    dueOn: "2026-12-01",
    completedOn: null,
    ...extra,
  };
}

async function routeBasics(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("a participant opens a training from My work and marks it as completed", async ({ page }) => {
  await routeBasics(page, participant);
  let completed = false;
  const completions: unknown[] = [];
  const queue = (): MyWork => ({
    access: participant,
    asOf: "2026-12-14T09:00:00Z",
    dueSoonDays: 7,
    asked: ["evidence_request", "policy_acknowledgement", "training"],
    groups: {
      overdue: completed ? emptyGroup : {
        total: 1,
        nextCursor: null,
        items: [{
          kind: "training", id: "5", title: "Security awareness 2027", primaryAction: "complete_training",
          parentId: null, revision: null, checkId: null, evidenceRevisionDigest: null, detail: null,
          dueOn: "2026-12-01", waitingSince: null, count: 1,
          owner: { id: participant.memberId, displayName: "Jonas Weber" }, ownerActive: true, canMoveDueDate: false,
        }],
      },
      dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup,
    },
  });
  await page.route("**/api/my-work", (route) => route.fulfill({ json: queue() }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));
  await page.route("**/api/trainings/mine", (route) => route.fulfill({
    json: { access: participant, trainings: completed ? [] : [myTraining()] },
  }));
  await page.route("**/api/trainings/5/complete", (route) => {
    completions.push(route.request().postDataJSON());
    completed = true;
    return route.fulfill({ json: { ...myTraining({ state: "complete", completedOn: "2026-12-14", dueOn: "2027-12-14" }), access: participant } });
  });

  await page.goto("/my-work");
  await page.getByRole("link", { name: "Security awareness 2027" }).click();
  const peek = page.getByRole("dialog", { name: "Security awareness 2027" });
  await expect(peek.getByRole("link", { name: "Watch training" })).toHaveAttribute("href", "https://videos.example/security-awareness");
  await expect(peek.getByText("Watch the whole video, then mark it as completed.")).toBeVisible();

  await peek.getByRole("button", { name: "Mark as completed" }).click();
  await expect(notifications(page)).toContainText("Training marked complete.");
  expect(completions).toEqual([{ workspaceId: "northwind", memberId: "jonas-weber" }]);
  await expect(page.getByRole("link", { name: "Security awareness 2027" })).toHaveCount(0);
  // The peek closes with the item; it does not linger as "Item unavailable".
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("Item unavailable")).toHaveCount(0);
  await expect(page).not.toHaveURL(/peek=/);
});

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

test("a later People page that falls inside one section keeps its heading", async ({ page }) => {
  await routeBasics(page, operator);
  await page.route(/\/api\/program\/people(?:\?|$)/, (route) => {
    const second = new URL(route.request().url()).searchParams.get("page") === "2";
    const people = second
      ? [person("60", "Zoe Park", { trainings: { assigned: 1, done: 1, overdue: 0 }, section: "complete" })]
      : [person("11", "Ada Lin", { trainings: { assigned: 1, done: 0, overdue: 1 }, section: "overdue" })];
    return route.fulfill({ json: {
      access: operator, people, total: 51, page: second ? 2 : 1, pageSize: 50,
      sections: { overdue: 50, inProgress: 0, complete: 1, nothingAssigned: 0, excluded: 0, left: 0 },
    } });
  });
  await page.goto("/people?page=2");
  const complete = page.getByRole("table", { name: "Complete" });
  await expect(complete.getByRole("link")).toHaveText(["Zoe Park"]);
  await expect(page.getByRole("table", { name: "People" })).toHaveCount(0);
});

test("on a phone the People filters open from Filters", { tag: "@narrow" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await routeBasics(page, operator);
  const reads: string[] = [];
  await page.route(/\/api\/program\/people(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const overdueOnly = url.searchParams.get("overdue") === "true";
    const people = [
      person("11", "Ada Lin", { trainings: { assigned: 1, done: 0, overdue: 1 }, section: "overdue" }),
      ...(overdueOnly ? [] : [person("12", "Ben Ortiz")]),
    ];
    return route.fulfill({ json: {
      access: operator, people, total: people.length, page: 1, pageSize: 50,
      sections: { overdue: 1, inProgress: overdueOnly ? 0 : 1, complete: 0, nothingAssigned: 0, excluded: 0, left: 0 },
    } });
  });
  await page.goto("/people");
  await expect(page.getByRole("table", { name: "In progress" }).getByRole("link")).toHaveText(["Ben Ortiz"]);
  await page.getByRole("button", { name: "Filters", exact: true }).click();
  const filters = page.getByRole("dialog", { name: "More filters" });
  await filters.getByRole("combobox", { name: "Show" }).click();
  await page.getByRole("option", { name: "Something overdue" }).click();
  await expect(page).toHaveURL(/\/people\?overdue=true$/);
  expect(reads.at(-1)).toBe("?overdue=true");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("table", { name: "People" }).getByRole("link")).toHaveText(["Ada Lin"]);
});

function device(id: string, name: string, extra: Partial<Schemas["PostureDevice"]> = {}): Schemas["PostureDevice"] {
  return {
    provider: "jamf_pro", source: "Jamf Pro", deviceId: id, name, serialNumber: `C02${id}`, platform: "macos",
    osVersion: "15.2", lastSeenAt: "2026-12-14T08:00:00Z", owner: null, userNamed: false, diskEncrypted: true,
    standing: "meets", sourceComplete: true, ...extra,
  };
}

test("the Devices tab lists each person's devices, filters those needing attention, and opens one", async ({ page }) => {
  await routeBasics(page, operator);
  const reads: string[] = [];
  const ada = { id: "11", displayName: "Ada Lin", email: "ada@northwind.example" };
  const unencrypted = device("2", "ada-mbp", { owner: ada, userNamed: true, diskEncrypted: false, standing: "attention" });
  await page.route(/\/api\/program\/devices(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const devices = url.searchParams.get("standing") === "attention"
      ? [unencrypted]
      : [unencrypted, device("1", "spare-mac", { diskEncrypted: null, standing: "not_reported" })];
    return route.fulfill({
      json: {
        access: operator, devices, total: devices.length, page: 1, pageSize: 50,
        sources: [{ provider: "jamf_pro", label: "Jamf Pro", asOf: "2026-12-14T09:00:00Z", complete: true }],
        summary: { total: 2, meets: 0, attention: 1, notReported: 1, unassigned: 1 },
      },
    });
  });

  await page.goto("/people?tab=devices");
  const list = page.getByRole("table", { name: "Devices" });
  await expect(list.getByRole("link")).toHaveText(["ada-mbp", "spare-mac"]);

  await page.getByRole("link", { name: /Needs attention/ }).click();
  await expect(list.getByRole("link")).toHaveText(["ada-mbp"]);
  expect(reads.at(-1)).toBe("?standing=attention");
  await expect(page).toHaveURL(/\/people\?tab=devices&standing=attention$/);

  await list.getByRole("link", { name: "ada-mbp" }).click();
  const peek = page.getByRole("dialog", { name: "ada-mbp" });
  await expect(peek.getByText("Ada Lin")).toBeVisible();
});

test("a participant sees how many of their devices meet their checks on My work", async ({ page }) => {
  await routeBasics(page, participant);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: participant, asOf: "2026-12-14T09:00:00Z", dueSoonDays: 7, asked: ["policy_acknowledgement"],
      groups: { overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
    } satisfies MyWork,
  }));
  await page.route("**/api/devices/mine", (route) => route.fulfill({
    json: {
      access: participant,
      devices: [device("1", "jonas-mbp"), device("2", "jonas-old", { diskEncrypted: false, standing: "attention" })],
    },
  }));

  await page.goto("/my-work");
  const progress = page.getByRole("group", { name: "Your progress" });
  const devices = progress.getByRole("progressbar", { name: "Devices encrypted" });
  await expect(devices).toHaveAttribute("aria-valuenow", "1");
  await expect(devices).toHaveAttribute("aria-valuemax", "2");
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
        return route.fulfill({ json: { access: operator, trainings: created ? [training()] : [], fileLimits: null } });
      }
      return route.fulfill({ json: { access: operator, training: training(), people: [ada] } });
    }
    const body = request.postDataJSON() as Record<string, unknown>;
    writes.push({ path, body });
    if (path === "/api/program/trainings") {
      created = true;
      return route.fulfill({ status: 201, json: { access: operator, training: training(), people: [ada] } });
    }
    ada = {
      ...ada,
      state: "complete",
      dueOn: "2027-12-01",
      completion: {
        id: "9", completedOn: String(body.completedOn), reference: String(body.reference), selfAttested: false,
        recordedBy: priya, recordedAt: "2026-12-14T09:05:00Z",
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

test("adds a training as an uploaded file, which the training links to", async ({ page }) => {
  await routeBasics(page, operator);
  const uploads: Array<{ search: string; type: string | null }> = [];
  const writes: Array<Record<string, unknown>> = [];
  const file: Schemas["TrainingMaterialFile"] = {
    id: "31", fileName: "phishing-awareness.pdf", sizeBytes: 524288, contentType: "application/pdf",
    uploadedAt: "2026-12-14T09:00:00Z",
  };
  let created = false;
  const training = (): Schemas["Training"] => ({
    id: "6", title: "Phishing awareness", description: null, materialKind: "file", materialUrl: null,
    materialFile: file, dueDays: 30, renewalMonths: 12, createdBy: priya,
    createdAt: "2026-12-14T09:00:00Z", updatedAt: "2026-12-14T09:00:00Z",
    audience: { everyone: true, groups: [], people: [] },
    counts: { assigned: 1, complete: 0, due: 1, overdue: 0, excluded: 0 },
  });
  await page.route(/\/api\/program\/training-files\?/, (route) => {
    uploads.push({ search: new URL(route.request().url()).search, type: route.request().headers()["content-type"] ?? null });
    return route.fulfill({ status: 201, json: file });
  });
  await page.route(/\/api\/program\/trainings(?:\/.*)?$/, (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET") {
      if (path === "/api/program/trainings") {
        return route.fulfill({
          json: {
            access: operator, trainings: created ? [training()] : [],
            fileLimits: { maxBytes: 8388608, contentTypes: ["application/pdf", "video/mp4"] },
          },
        });
      }
      return route.fulfill({ json: { access: operator, training: training(), people: [] } });
    }
    writes.push(request.postDataJSON() as Record<string, unknown>);
    created = true;
    return route.fulfill({ status: 201, json: { access: operator, training: training(), people: [] } });
  });

  await page.goto("/people?tab=trainings");
  await page.getByRole("button", { name: "New training" }).first().click();
  const drawer = page.getByRole("dialog", { name: "New training" });
  await drawer.getByRole("textbox", { name: "Title" }).fill("Phishing awareness");
  await drawer.getByRole("radio", { name: /A file/ }).check();
  await expect(drawer.getByRole("textbox", { name: "Address" })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Add training" }).click();
  await expect(drawer.getByText("Choose the file people should take.").first()).toBeVisible();
  expect(uploads).toEqual([]);

  await drawer.locator("input[type=file]").setInputFiles({
    name: "phishing-awareness.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 synthetic slides"),
  });
  await drawer.getByRole("button", { name: "Add training" }).click();
  await expect(drawer).toHaveCount(0);
  expect(uploads).toHaveLength(1);
  expect(uploads[0]?.type).toBe("application/pdf");
  expect(new URLSearchParams(uploads[0]?.search).get("fileName")).toBe("phishing-awareness.pdf");
  expect(writes[0]).toMatchObject({ title: "Phishing awareness", materialKind: "file", materialFileId: "31" });
  expect(writes[0]).not.toHaveProperty("materialUrl");

  const peek = page.getByRole("dialog", { name: "Phishing awareness" });
  await expect(peek.getByRole("link", { name: "phishing-awareness.pdf" }))
    .toHaveAttribute("href", "/api/program/trainings/6/material");
});

test("a participant downloads an uploaded training file from My work", async ({ page }) => {
  await routeBasics(page, participant);
  const material: Schemas["TrainingMaterialFile"] = {
    id: "31", fileName: "phishing-awareness.pdf", sizeBytes: 524288, contentType: "application/pdf",
    uploadedAt: "2026-12-14T09:00:00Z",
  };
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: participant, asOf: "2026-12-14T09:00:00Z", dueSoonDays: 7,
      asked: ["evidence_request", "policy_acknowledgement", "training"],
      groups: {
        overdue: {
          total: 1, nextCursor: null,
          items: [{
            kind: "training", id: "6", title: "Phishing awareness", primaryAction: "complete_training",
            parentId: null, revision: null, checkId: null, evidenceRevisionDigest: null, detail: null,
            dueOn: "2026-12-01", waitingSince: null, count: 1,
            owner: { id: participant.memberId, displayName: "Jonas Weber" }, ownerActive: true, canMoveDueDate: false,
          }],
        },
        dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup,
      },
    } satisfies MyWork,
  }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));
  await page.route("**/api/trainings/mine", (route) => route.fulfill({
    json: {
      access: participant,
      trainings: [myTraining({ id: "6", title: "Phishing awareness", materialKind: "file", materialUrl: null, materialFile: material })],
    },
  }));

  await page.goto("/my-work");
  await page.getByRole("link", { name: "Phishing awareness" }).click();
  const peek = page.getByRole("dialog", { name: "Phishing awareness" });
  await expect(peek.getByRole("link", { name: "Download material" })).toHaveAttribute("href", "/api/trainings/6/material");
  await expect(peek.getByRole("link", { name: "phishing-awareness.pdf" })).toHaveAttribute("href", "/api/trainings/6/material");
  await expect(peek.getByText("512.0 KiB")).toBeVisible();
});

test("chart search opens the right namesake on page two and edits their manager", { tag: "@matrix" }, async ({ page }) => {
  await routeBasics(page, operator);
  const ada = person("51", "Ada Lin", { email: "ada.design@northwind.example", department: "Design" });
  const ben = person("9", "Ben Ortiz");
  let manager = { id: "7", displayName: "Maya Chen", email: "maya@northwind.example" };
  const writes: unknown[] = [];
  await page.route("**/api/program/people/org-chart**", (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    const report = {
      ...ada, page: 2, managerId: manager.id, managerName: manager.displayName, managerEmail: manager.email,
    };
    const people = q === "nobody" ? [] : q ? [report] : [
      { ...report, id: "1", page: 1, department: "Engineering", email: "ada@northwind.example" }, report,
    ];
    return route.fulfill({ json: { access: operator, people, hasMore: false } });
  });
  await page.route(/\/api\/program\/people(?:\?|$)/, (route) => {
    const second = new URL(route.request().url()).searchParams.get("page") === "2";
    return route.fulfill({ json: {
      access: operator, people: second ? [{ ...ada, manager }] : [ben],
      page: second ? 2 : 1, total: 51, pageSize: 50,
      sections: { overdue: 0, inProgress: 0, complete: 0, nothingAssigned: 51, excluded: 0, left: 0 },
    } });
  });
  await page.route("**/api/program/people/51/manager", (route) => {
    writes.push(route.request().postDataJSON());
    manager = { id: ben.id, displayName: ben.displayName, email: ben.email! };
    return route.fulfill({ status: 204 });
  });
  await page.goto("/people?tab=org-chart");
  const links = page.getByRole("link", { name: "Ada Lin" });
  await expect(links).toHaveCount(2);
  const team = page.getByRole("button", { name: /Maya Chen.*direct report/ });
  await team.focus();
  await team.press("Enter");
  await expect(links.first()).not.toBeVisible();
  const search = page.getByLabel("Search organisation chart");
  await search.fill("nobody");
  await page.getByRole("button", { name: "Clear search" }).click();
  await expect(links).toHaveCount(2);
  await search.fill("Design");
  await expect(links).toHaveCount(1);
  await links.click();
  await expect(page).toHaveURL(/page=2.*peek=51/);
  const peek = page.getByRole("dialog", { name: "Ada Lin" });
  await expect(peek.getByText("Maya Chen")).toBeVisible();
  await peek.getByRole("button", { name: "Person actions" }).click();
  await page.getByRole("menuitem", { name: "Change manager" }).click();
  const dialog = page.getByRole("dialog", { name: "Change manager" });
  await dialog.getByRole("combobox").fill("Ben");
  await page.getByRole("option", { name: /Ben Ortiz/ }).click();
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toBeHidden();
  await expect(peek.getByText("Ben Ortiz")).toBeVisible();
  expect(writes).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, managerId: "9" }]);
});

test("the organisation chart retries a failed read and handles an empty directory", async ({ page }) => {
  await routeBasics(page, operator);
  let failing = true;
  await page.route("**/api/program/people/org-chart**", (route) => failing
    ? route.fulfill({ status: 500, json: { error: "access_unavailable" } })
    : route.fulfill({ json: { access: operator, people: [], hasMore: false } }));
  await page.goto("/people?tab=org-chart");
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  failing = false;
  await retry.click();
  await expect(page.getByText(/No active people yet/)).toBeVisible();
});
