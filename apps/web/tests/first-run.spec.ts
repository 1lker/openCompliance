import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { notifications } from "./support/toast";
import { chosenPerson } from "./support/personPicker";

type Pack = components["schemas"]["PackSummary"];
type Library = components["schemas"]["StarterLibrary"];
type Entry = components["schemas"]["OfferedEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const inactive: Pack = {
  origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security (Common Criteria)",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 0,
  active: false, activation: null, recorded: null,
};
const iso: Pack = { ...inactive, framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001", requirementCount: 100 };
const gdpr: Pack = { ...inactive, framework: "eu-gdpr", edition: "2016-679", name: "GDPR", requirementCount: 43 };

function entry(id: string, title: string, objective: string, soc2: string[], isoCodes: string[]): Entry {
  return {
    id, title, objective, scope: "Every system in program scope.", evidenceType: "record", reviewInterval: "yearly",
    mappings: [
      { framework: inactive.framework, edition: inactive.edition, requirements: soc2 },
      ...(isoCodes.length ? [{ framework: iso.framework, edition: iso.edition, requirements: isoCodes }] : []),
    ],
    status: "available", controlId: null, evidence: { evidenceCadence: "event_driven" },
  };
}

const entries = [
  entry("access-review", "Periodic access review", "System owners review who has access on a schedule.", ["CC6.2", "CC6.3"], ["A.5.18"]),
  entry("backups", "Backups and restore tests", "Production data is backed up and restores are tested.", ["CC7.5"], ["A.8.13"]),
  entry("physical-access", "Physical access to sites", "Sites have defined perimeters and entry is logged.", ["CC6.4"], []),
];

/** The workspace as the API reports it: which frameworks are active and which controls exist. */
type State = { active: Set<string>; controls: Control[]; writes: { path: string; body: Record<string, unknown> }[] };

function packWithState(pack: Pack, state: State): Pack {
  const isActive = state.active.has(pack.framework);
  const mapped = isActive && pack.framework === inactive.framework ? state.controls.length * 8 : 0;
  return {
    ...pack, active: isActive, mappedRequirementCount: mapped,
    activation: isActive ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null,
  };
}

function library(state: State): Library {
  return {
    access: operator, version: 1, name: "Open Compliance starter controls", note: "Written by the Open Compliance project.",
    packs: [inactive, iso, gdpr].map((pack) => ({ framework: pack.framework, edition: pack.edition, name: pack.name, active: state.active.has(pack.framework) })),
    entries: entries.map((item) => state.controls.some((control) => control.title === item.title)
      ? { ...item, status: "adopted", controlId: "1" } : item),
    mappingUpdates: [],
  };
}

function control(id: number, title: string, ownerMemberId: string): Control {
  return {
    id: String(id), title, objective: "Recorded from the starter set.", scope: "Every system in program scope.", ownerMemberId,
    ownerActive: true, owner: person(ownerMemberId, ownerMemberId === "priya-shah" ? "Priya Shah" : "Daniel Okafor"),
    applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-12-03", createdByMemberId: operator.memberId,
    createdAt: recordedAt, revision: 1, revisedByMemberId: operator.memberId, revisedAt: recordedAt,
  };
}

async function mockWorkspace(page: Page, initiallyActive: string[] = []) {
  const state: State = { active: new Set(initiallyActive), controls: [], writes: [] };
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [inactive, iso, gdpr].map((pack) => packWithState(pack, state)), nextBefore: null },
  }));
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/activation$/, (route) => {
    const framework = decodeURIComponent(route.request().url().split("/").at(-3)!);
    const body = route.request().postDataJSON() as Record<string, unknown>;
    state.writes.push({ path: `activation:${framework}`, body });
    state.active.add(framework);
    const pack = [inactive, iso, gdpr].find((candidate) => candidate.framework === framework)!;
    return route.fulfill({ json: { access: operator, pack: packWithState(pack, state) } });
  });
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/requirements$/, (route) => {
    const pack = packWithState(inactive, state);
    return route.fulfill({ json: {
      access: operator, pack, counts: { noControl: 33 - pack.mappedRequirementCount, mapped: pack.mappedRequirementCount },
      requirements: [{ identifier: "CC6.1", title: "Logical access", parent: null, description: null, state: "no_control", controls: [], notAdopted: [] }],
      unmappedCitations: [],
    } });
  });
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: library(state) }));
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { entryIds: string[]; ownerMemberId: string };
    state.writes.push({ path: "adoption", body });
    const created = body.entryIds.map((id, index) => {
      const item = entries.find((candidate) => candidate.id === id)!;
      state.controls.push(control(10 + index, item.title, body.ownerMemberId));
      return { entryId: id, controlId: String(10 + index), title: item.title };
    });
    return route.fulfill({ status: 201, json: { access: operator, adoption: {
      id: "3", libraryVersion: 1, ownerMemberId: body.ownerMemberId, recordedByMemberId: operator.memberId, recordedAt, created, notAdopted: [],
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [...state.controls].reverse(), nextBefore: null },
  }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: {
      access: operator, memberIds: ["priya-shah", "daniel-okafor"], nextAfter: null,
      members: [{ memberId: "priya-shah", displayName: "Priya Shah" }, { memberId: "daniel-okafor", displayName: "Daniel Okafor" }],
    },
  }));
  return state;
}

const drawerOf = (page: Page) => page.getByRole("dialog", { name: "Add starter controls" });

/** Counts every click the person makes, so the length of the path is asserted, not assumed. */
function clicker() {
  const counter = { clicks: 0 };
  return { counter, click: async (target: Locator) => { counter.clicks += 1; await target.click(); } };
}

test("an empty Controls page leads to owned starter controls without visiting Frameworks", async ({ page }) => {
  const state = await mockWorkspace(page);
  const { counter, click } = clicker();
  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
  await expect(page.getByText("Activate a framework first")).toHaveCount(0);

  await click(page.getByRole("main").getByRole("button", { name: "Add starter controls" }));
  const drawer = drawerOf(page);
  await expect(drawer).toBeVisible();
  await expect(page).toHaveURL(/\/controls$/);
  const frameworks = drawer.getByRole("group", { name: "Frameworks" });
  await expect(frameworks.getByRole("checkbox")).toHaveCount(3);
  await expect(drawer.getByText("Choose at least one framework.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Continue" })).toBeDisabled();

  await click(frameworks.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" }));
  await click(drawer.getByRole("button", { name: "Continue" }));
  const confirm = page.getByRole("alertdialog", { name: "Activate SOC 2 Security (Common Criteria)?" });
  expect(state.writes).toEqual([]);
  await click(confirm.getByRole("button", { name: "Activate SOC 2 Security (Common Criteria)" }));

  await expect(drawer.getByText("3 of 3 selected")).toBeVisible();
  expect(state.writes.map((write) => write.path)).toEqual(["activation:aicpa-soc2-security"]);
  await click(drawer.getByRole("button", { name: "Continue" }));
  await expect(chosenPerson(drawer, "Owner")).toHaveText("Priya Shah");
  await click(drawer.getByRole("button", { name: "Create 3 controls" }));

  await expect(drawer.getByText("3 controls created")).toBeVisible();
  await expect(drawer.getByText("Priya Shah")).toBeVisible();
  await expect(drawer.getByText("24 of 33 have a control")).toBeVisible();
  await expect(drawer.getByText(/^9 of 33$/)).toBeVisible();
  expect(state.writes.at(-1)).toMatchObject({ path: "adoption", body: { ownerMemberId: "priya-shah", entryIds: ["access-review", "backups", "physical-access"] } });
  // From an empty Controls page to created controls: the offer, one framework, continue, the activation
  // confirmation, continue to the owner, and create.
  expect(counter.clicks).toBe(6);
  await click(drawer.getByRole("button", { name: "Open controls" }));

  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("link", { name: "Periodic access review" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No controls yet" })).toHaveCount(0);
  // One more click opens the list.
  expect(counter.clicks).toBe(7);
});

test("with a framework already active the path from empty Controls to the list is five clicks", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  const { counter, click } = clicker();
  await page.goto("/controls");
  await click(page.getByRole("main").getByRole("button", { name: "Add starter controls" }));
  const drawer = drawerOf(page);
  await expect(drawer.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" })).toBeChecked();
  await click(drawer.getByRole("button", { name: "Continue" }));
  await click(drawer.getByRole("button", { name: "Continue" }));
  await click(drawer.getByRole("button", { name: "Create 3 controls" }));
  expect(counter.clicks).toBe(4);
  await click(drawer.getByRole("button", { name: "Open controls" }));
  await expect(page.getByRole("link", { name: "Periodic access review" })).toBeVisible();
  expect(counter.clicks).toBe(5);
});

test("the starter link reads the session and the controls once each, and cancels neither", async ({ page }) => {
  await mockWorkspace(page);
  const reads: string[] = [];
  const cancelled: string[] = [];
  const counted = (url: string) => ["/api/session", "/api/controls"].includes(new URL(url).pathname);
  page.on("request", (request) => { if (counted(request.url())) reads.push(new URL(request.url()).pathname); });
  page.on("requestfailed", (request) => { if (counted(request.url())) cancelled.push(new URL(request.url()).pathname); });

  const controlsAnswered = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/controls");
  await page.goto("/controls?starter=frameworks");
  const drawer = drawerOf(page);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("checkbox").first()).toBeVisible();
  await controlsAnswered;
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect([...reads].sort()).toEqual(["/api/controls", "/api/session"]);
  expect(cancelled).toEqual([]);
});

test("closing the review keeps a link to the new controls", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/controls?starter=frameworks");
  const drawer = drawerOf(page);
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 3 controls" }).click();
  await expect(drawer.getByText("3 controls created")).toBeVisible();
  await drawer.getByRole("button", { name: "Close" }).last().click();
  await expect(drawer).toBeHidden();
  await notifications(page).getByRole("link", { name: "View" }).click();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("link", { name: "Periodic access review" })).toBeVisible();
});

test("a link to a step opens it and is then removed, and a step needs a chosen framework", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  for (const query of ["?starter=bogus", "?starter=frameworks&starter=owner", "?starter=", "?starter=REVIEW"]) {
    await page.goto(`/controls${query}`);
    await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
    await expect(drawerOf(page)).toBeHidden();
  }

  await page.goto("/controls?starter=owner");
  const drawer = drawerOf(page);
  await expect(drawer.getByRole("combobox", { name: /^Owner/ })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Create 3 controls" })).toBeVisible();
  expect(new URL(page.url()).searchParams.has("starter")).toBe(false);
  await drawer.getByRole("button", { name: "Back" }).click();
  await expect(drawer.getByText("3 of 3 selected")).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  expect(new URL(page.url()).searchParams.has("starter")).toBe(false);

  const empty = await page.context().newPage();
  await mockWorkspace(empty);
  await empty.goto("/controls?starter=owner");
  await expect(drawerOf(empty).getByRole("group", { name: "Frameworks" })).toBeVisible();
  await expect(drawerOf(empty).getByText("Activate a framework first")).toHaveCount(0);
});

test("the Frameworks page says what is active, counts requirements with a control and activates after confirming", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/frameworks");
  await expect(page.getByText(/^3 frameworks, 0 active$/)).toBeVisible();
  await page.getByRole("button", { name: "Browse available frameworks" }).click();
  await page.getByRole("button", { name: "Actions for GDPR" }).click();
  await page.getByRole("menuitem", { name: "Activate", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate GDPR?" });
  await confirm.getByRole("button", { name: "Activate GDPR" }).click();
  await expect(page.getByText(/^3 frameworks, 1 active$/)).toBeVisible();
  await expect(page.getByRole("link", { name: "GDPR", exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Active", exact: true }).click();
  await expect(page.getByText("0 of 43 have a control")).toBeVisible();
  expect(new URL(page.url()).searchParams.has("pack")).toBe(false);
  await expect(notifications(page).getByText("GDPR activated.")).toBeVisible();
  await notifications(page).getByRole("link", { name: "View" }).click();
  await expect(page).toHaveURL(/pack=shipped%2Feu-gdpr%2F2016-679/);
});

test("Add starter controls on Frameworks and on a framework's requirements opens the same flow", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/frameworks");
  await page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) }).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = drawerOf(page);
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(drawer.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" })).toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: "ISO/IEC 27001" })).not.toBeChecked();
  await drawer.getByRole("button", { name: "Cancel" }).click();

  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  await page.getByRole("button", { name: "Add starter controls" }).click();
  await expect(drawer.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" })).toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: "ISO/IEC 27001" })).not.toBeChecked();
});

/** Counts requests by method and path, to see what an action costs. */
function requestLog(page: Page) {
  const log: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/")) log.push(`${request.method()} ${url.pathname}`);
  });
  return (entry: string) => log.filter((line) => line === entry).length;
}

const headerOpener = (page: Page) => page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) }).getByRole("button", { name: "Add starter controls" });
/** The empty Controls page and a framework's requirement strip each offer the flow inside the page body. */
const bodyOpener = (page: Page) => page.getByRole("main").getByRole("button", { name: "Add starter controls" });
const SOC2_REQUIREMENTS = "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017";

const openers: { name: string; path: string; mockActive: string[]; opener: (page: Page) => Locator }[] = [
  { name: "the empty Controls page", path: "/controls", mockActive: [], opener: bodyOpener },
  { name: "the Frameworks header", path: "/frameworks", mockActive: ["aicpa-soc2-security"], opener: headerOpener },
  { name: "a framework's requirements", path: SOC2_REQUIREMENTS, mockActive: ["aicpa-soc2-security"], opener: bodyOpener },
];

test("Cancel and Escape on the starter flow opened from Controls, Frameworks, and requirements return focus and change no address", async ({ page }) => {
  const state = await mockWorkspace(page);
  const requests = requestLog(page);
  for (const { name, path, mockActive, opener } of openers) {
    state.active = new Set(mockActive);
    await page.goto(path);
    const button = opener(page);
    await expect(button, name).toBeVisible();
    const url = page.url();
    for (const exit of ["Cancel", "Escape"] as const) {
      const sessionReads = requests("GET /api/session");
      await button.click();
      const drawer = drawerOf(page);
      await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
      if (exit === "Cancel") await drawer.getByRole("button", { name: "Cancel" }).click();
      else await page.keyboard.press("Escape");
      await expect(drawer, `${exit} from ${name}`).toBeHidden();
      await expect(button, `${exit} from ${name}`).toBeFocused();
      expect(page.url(), `${exit} from ${name}`).toBe(url);
      expect(requests("GET /api/session"), `${exit} from ${name}`).toBe(sessionReads);
    }
  }
});

test("closing the review on Frameworks returns focus to the header button", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/frameworks");
  const button = headerOpener(page);
  await button.click();
  const drawer = drawerOf(page);
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 3 controls" }).click();
  await expect(drawer.getByText("3 controls created")).toBeVisible();
  await drawer.getByRole("button", { name: "Close" }).last().click();
  await expect(drawer).toBeHidden();
  await expect(button).toBeFocused();
  await expect(page).toHaveURL(/\/frameworks$/);
});

/** The counts the framework's requirement view shows in its summary strip. */
const requirementCounts = (page: Page) => page.getByLabel("Framework summary");

test("Close and See the requirements on the review of a flow opened from a framework's requirements leave that view counting the new controls with focus on its opener", async ({ page }) => {
  const state = await mockWorkspace(page, ["aicpa-soc2-security"]);
  for (const leave of ["Close", "See the requirements"] as const) {
    state.controls.length = 0;
    await page.goto(SOC2_REQUIREMENTS);
    await expect(requirementCounts(page), leave).toContainText(/Requirements with a control\s*0 of 33/);
    await bodyOpener(page).click();
    const drawer = drawerOf(page);
    await drawer.getByRole("button", { name: "Continue" }).click();
    await drawer.getByRole("button", { name: "Continue" }).click();
    await drawer.getByRole("button", { name: "Create 3 controls" }).click();
    await expect(drawer.getByText("3 controls created")).toBeVisible();
    if (leave === "Close") await drawer.getByRole("button", { name: "Close" }).last().click();
    else await drawer.getByRole("link", { name: leave }).first().click();
    await expect(drawer, leave).toBeHidden();
    await expect(page, leave).toHaveURL(/\/frameworks\?pack=shipped%2Faicpa-soc2-security%2F2017$/);
    await expect(requirementCounts(page), leave).toContainText(/Requirements with a control\s*24 of 33/);
    await expect(bodyOpener(page), leave).toBeFocused();
  }
});

test("Open controls from Frameworks leaves the flow and lands on the new controls", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/frameworks?starter=frameworks");
  const drawer = drawerOf(page);
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 3 controls" }).click();
  await drawer.getByRole("button", { name: "Open controls" }).click();
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("link", { name: "Periodic access review" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(drawer).toBeHidden();
});

test("each step is a heading that takes focus when the flow moves to it", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/controls");
  await bodyOpener(page).click();
  const drawer = drawerOf(page);
  const heading = drawer.getByRole("heading", { level: 3 });
  await expect(heading).toHaveCount(1);
  await drawer.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" }).check();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Activate SOC 2 Security (Common Criteria)" }).click();
  await expect(drawer.getByText("3 of 3 selected")).toBeVisible();
  await expect(heading).toBeFocused();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await expect(drawer.getByRole("combobox", { name: /^Owner/ })).toBeVisible();
  await expect(heading).toBeFocused();
  await drawer.getByRole("button", { name: "Back" }).click();
  await expect(drawer.getByText("3 of 3 selected")).toBeVisible();
  await expect(heading).toBeFocused();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 3 controls" }).click();
  await expect(drawer.getByText("3 controls created")).toBeVisible();
  await expect(heading).toBeFocused();
});

test("following the review's link to the requirements closes the flow and leaves the toast", async ({ page }) => {
  await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/controls");
  await bodyOpener(page).click();
  const drawer = drawerOf(page);
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 3 controls" }).click();
  await drawer.getByRole("link", { name: "See the requirements" }).first().click();
  await expect(page).toHaveURL(/\/frameworks\?pack=shipped%2Faicpa-soc2-security%2F2017/);
  await expect(drawer).toBeHidden();
  await expect(notifications(page).getByRole("link", { name: "View" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("link", { name: "Periodic access review" })).toBeVisible();
});

test("closing with choices made asks before discarding them", async ({ page }) => {
  const state = await mockWorkspace(page, ["aicpa-soc2-security"]);
  await page.goto("/controls?starter=frameworks");
  const drawer = drawerOf(page);
  await expect(drawer.getByRole("checkbox", { name: "SOC 2 Security (Common Criteria)" })).toBeChecked();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });

  // Nothing chosen yet: the flow closes at once.
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  await expect(discard).toHaveCount(0);

  await bodyOpener(page).click();
  await drawer.getByRole("checkbox", { name: "ISO/IEC 27001" }).check();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(drawer.getByRole("checkbox", { name: "ISO/IEC 27001" })).toBeChecked();

  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(bodyOpener(page)).toBeFocused();
  expect(state.writes).toEqual([]);

  await bodyOpener(page).click();
  await expect(drawer.getByRole("checkbox", { name: "ISO/IEC 27001" })).not.toBeChecked();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("checkbox", { name: "Periodic access review" }).uncheck();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();

  await page.goto("/controls?starter=owner");
  await chosenPerson(drawer, "Owner").click();
  await page.keyboard.type("Daniel");
  await page.getByRole("option", { name: /Daniel Okafor/ }).click();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(discard).toBeVisible();
});

test("an activation made in the flow stays when the flow is cancelled, with no question and no toast", async ({ page }) => {
  const state = await mockWorkspace(page);
  await page.goto("/controls?starter=frameworks");
  const drawer = drawerOf(page);
  await drawer.getByRole("checkbox", { name: "ISO/IEC 27001" }).check();
  await drawer.getByRole("button", { name: "Continue" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  await expect(drawer.getByRole("checkbox", { name: "ISO/IEC 27001" })).toBeChecked();
  expect(state.writes).toEqual([]);

  await drawer.getByRole("button", { name: "Continue" }).click();
  await confirm.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  await expect(drawer.getByText(/selected$/)).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  expect(state.writes.map((write) => write.path)).toEqual(["activation:iso-iec-27001"]);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
  await page.goto("/frameworks");
  await expect(page.getByText(/^3 frameworks, 1 active$/)).toBeVisible();
});

test("a link to the review opens it without a result, and a workspace with every starter control adopted offers none", async ({ page }) => {
  const state = await mockWorkspace(page, ["aicpa-soc2-security"]);
  state.controls.push(control(1, "Periodic access review", "priya-shah"), control(2, "Backups and restore tests", "priya-shah"), control(3, "Physical access to sites", "priya-shah"));
  await page.goto("/controls?starter=review");
  const drawer = drawerOf(page);
  await expect(drawer.getByRole("region", { name: "Requirements with a control" })).toBeVisible();
  await expect(drawer.getByText(/controls? created$/)).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close" }).last().click();
  await expect(drawer).toBeHidden();

  await page.goto("/controls?starter=frameworks");
  await drawer.getByRole("button", { name: "Continue" }).click();
  await expect(drawer.getByRole("heading", { name: "Nothing left to add" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Continue" })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Select all", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Choose frameworks" })).toBeEnabled();
  await drawer.getByRole("button", { name: "Choose frameworks" }).click();
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
});

const activationRoute = /\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/activation$/;

/** What the shell shows once an access failure reaches it: 403 ends the access, 404 marks the workspace data stale. */
function accessPathShown(page: Page, status: number) {
  return status === 403
    ? page.getByRole("alert").filter({ has: page.getByRole("heading", { name: "View unavailable" }) })
    : page.getByRole("region", { name: "Workspace refresh status" });
}

test("403 and 404 when activating or deactivating from the Frameworks list close the confirmation, go to the access path, and offer no retry", async ({ page }) => {
  let status: 403 | 404 = 403;
  await mockWorkspace(page, ["eu-gdpr"]);
  await page.route(activationRoute, (route) => route.fulfill({ status, json: { error: status === 403 ? "role_not_allowed" : "not_found" } }));

  for (const code of [403, 404] as const) {
    status = code;
    await page.goto("/frameworks");
    await expect(page.getByText(/^3 frameworks, 1 active$/)).toBeVisible();
    await page.getByRole("link", { name: "Available", exact: true }).click();
    await page.getByRole("button", { name: "Actions for ISO/IEC 27001" }).click();
    await page.getByRole("menuitem", { name: "Activate", exact: true }).click();
    const activateConfirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
    await activateConfirm.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
    await expect(accessPathShown(page, code), `activate ${code}`).toBeVisible();
    await expect(activateConfirm, `activate ${code}`).toBeHidden();

    await page.goto("/frameworks");
    await expect(page.getByText(/^3 frameworks, 1 active$/)).toBeVisible();
    await page.getByRole("button", { name: "Actions for GDPR" }).click();
    await page.getByRole("menuitem", { name: "Deactivate" }).click();
    const deactivateConfirm = page.getByRole("alertdialog", { name: "Deactivate GDPR?" });
    await deactivateConfirm.getByRole("button", { name: "Deactivate framework" }).click();
    await expect(accessPathShown(page, code), `deactivate ${code}`).toBeVisible();
    await expect(deactivateConfirm, `deactivate ${code}`).toBeHidden();
    await expect(notifications(page).getByRole("button", { name: "Retry" }), `deactivate ${code}`).toHaveCount(0);
  }
});
