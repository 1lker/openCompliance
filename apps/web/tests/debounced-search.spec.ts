import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  DEFAULT_SEVERITY_TIERS,
} from "../src/incidents/constants";
import type {
  IncidentDetail,
  IncidentDetailResponse,
  IncidentPage,
  IncidentRegisterSummary,
  IncidentSettings,
  IncidentSummary,
} from "../src/incidents/types";
import { SEARCH_DEBOUNCE_MS } from "../src/shared/limits";
import { person } from "./support/people";

const CLOCK_SEED = new Date("2026-12-07T11:00:00Z");
const CLOCK_START = new Date("2026-12-07T12:00:00Z");

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");

const settings: IncidentSettings = {
  breachDueSoonHours: null,
  severityTiers: [...DEFAULT_SEVERITY_TIERS],
  art33Checklist: [...DEFAULT_ART33_CHECKLIST],
  art34Checklist: [...DEFAULT_ART34_CHECKLIST],
};

const summary: IncidentRegisterSummary = {
  totalIncidents: 2,
  openIncidents: 2,
  criticalOrHighOpen: 2,
  openBreaches: 0,
  breachDecisionPending: 0,
  breachesPastDeadline: 0,
  breachesDueSoon: 0,
  exerciseCount: 1,
};

const auditIncident: IncidentSummary = {
  id: "101",
  reference: "INC-0001",
  kind: "security",
  isExercise: false,
  title: "Audit log retention alert",
  description: "Automated audit trail pipeline fell behind for twenty minutes.",
  severity: "high",
  state: "investigating",
  csfFunction: "respond",
  detectedAt: "2026-12-01T09:15:00Z",
  reportedAt: "2026-12-01T09:30:00Z",
  containedAt: null,
  resolvedAt: null,
  closedAt: null,
  ownerMemberId: "priya-shah",
  owner: priya,
  ownerActive: true,
  reporterMemberId: "priya-shah",
  reporter: priya,
  affectedSystemsCount: 1,
  timelineCount: 1,
  openFollowUpCount: 0,
  engagementCount: 0,
  breach: null,
  createdAt: "2026-12-01T09:30:00Z",
  updatedAt: "2026-12-04T11:00:00Z",
};

const tokenIncident: IncidentSummary = {
  ...auditIncident,
  id: "102",
  reference: "INC-0002",
  title: "Compromised CI deploy token",
  description: "Build runner token leaked in a workflow log.",
  state: "open",
  csfFunction: "detect",
};

const exerciseRecord: IncidentSummary = {
  ...auditIncident,
  id: "103",
  reference: "EX-0001",
  isExercise: true,
  title: "Q4 tabletop drill",
  state: "closed",
};

const auditDetail: IncidentDetail = {
  ...auditIncident,
  affectedSystems: [],
  linkedControls: [],
  linkedRisks: [],
  linkedDocuments: [],
  rootCause: null,
  correctiveActions: null,
  lessonsLearned: null,
  followUpItems: [],
  engagements: [],
  breachAssessment: null,
  timeline: [],
  timelineNextBefore: null,
  createdBy: priya,
  updatedBy: priya,
};

function incidentsPage(incidents: IncidentSummary[]): IncidentPage {
  return {
    access: operator,
    asOf: "2026-12-04T12:00:00Z",
    total: incidents.length,
    nextBefore: null,
    summary,
    settings,
    incidents,
  };
}

async function gotoIncidentsWithPausedClock(page: Page) {
  await page.clock.install({ time: CLOCK_SEED });
  await page.clock.pauseAt(CLOCK_START);
  await page.goto("/incidents");
  const table = page.getByRole("table", { name: "Incidents", exact: true });
  await expect
    .poll(async () => {
      if (await table.isVisible()) return true;
      await page.clock.runFor(20);
      return await table.isVisible();
    })
    .toBe(true);
  await page.clock.runFor(50);
  return table;
}

test("debounces register search to one request once typing settles and keeps Incidents updates settled without session reads", async ({ page }) => {
  let sessionRequests = 0;
  const incidentQueries: URLSearchParams[] = [];

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    sessionRequests += 1;
    return route.fulfill({ json: operator });
  });
  await page.route(/\/api\/incidents\/101(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-04T12:00:00Z",
        settings,
        incident: auditDetail,
      } satisfies IncidentDetailResponse,
    }));
  await page.route(/\/api\/incidents(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    incidentQueries.push(params);
    if (params.get("exercises") === "only") {
      return route.fulfill({ json: incidentsPage([exerciseRecord]) });
    }
    const q = (params.get("search") ?? "").toLowerCase();
    const rows = [auditIncident, tokenIncident].filter((item) =>
      !q || item.title.toLowerCase().includes(q) || item.description.toLowerCase().includes(q));
    return route.fulfill({ json: incidentsPage(rows) });
  });

  const table = await gotoIncidentsWithPausedClock(page);
  await expect(table.getByRole("link", { name: auditIncident.title })).toBeVisible();
  await expect(table.getByRole("link", { name: tokenIncident.title })).toBeVisible();
  await expect.poll(() => sessionRequests).toBeGreaterThanOrEqual(1);
  await expect.poll(() => incidentQueries.length).toBeGreaterThanOrEqual(1);

  const sessionsAfterLoad = sessionRequests;
  const queriesAfterLoad = incidentQueries.length;

  // Typing a word updates the input immediately and fires zero requests before SEARCH_DEBOUNCE_MS.
  const searchBox = page.getByRole("searchbox", { name: "Search incidents" });
  await searchBox.focus();
  await searchBox.pressSequentially("audit");
  await expect(searchBox).toHaveValue("audit");
  await page.clock.runFor(SEARCH_DEBOUNCE_MS - 1);
  expect(incidentQueries.length).toBe(queriesAfterLoad);
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Once the debounce interval elapses, exactly one search request fires and zero session reads occur.
  const auditResponse = page.waitForResponse((response) =>
    /\/api\/incidents(?:\?|$)/.test(response.url())
    && new URL(response.url()).searchParams.get("search") === "audit",
  );
  await page.clock.runFor(1);
  await auditResponse;
  await page.clock.runFor(50);

  expect(incidentQueries.slice(queriesAfterLoad).map((p) => p.get("search"))).toEqual(["audit"]);
  expect(sessionRequests).toBe(sessionsAfterLoad);
  await expect(page).toHaveURL(/q=audit/);
  await expect(table.getByRole("link", { name: auditIncident.title })).toBeVisible();
  await expect(table.getByRole("link", { name: tokenIncident.title })).toHaveCount(0);

  // Clearing the search commits immediately without waiting for the debounce timer or re-reading /api/session.
  await searchBox.fill("");
  await page.clock.runFor(20);
  await expect(page).not.toHaveURL(/[?&]q=/);
  await expect(table.getByRole("link", { name: tokenIncident.title })).toBeVisible();
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Pressing Enter commits immediately before SEARCH_DEBOUNCE_MS without reading /api/session.
  const queriesBeforeEnter = incidentQueries.length;
  const enterResponse = page.waitForResponse((response) =>
    /\/api\/incidents(?:\?|$)/.test(response.url())
    && new URL(response.url()).searchParams.get("search") === "token",
  );
  await searchBox.pressSequentially("token");
  await page.keyboard.press("Enter");
  await enterResponse;
  await page.clock.runFor(SEARCH_DEBOUNCE_MS + 50);
  expect(incidentQueries.slice(queriesBeforeEnter).map((p) => p.get("search"))).toEqual(["token"]);
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Opening a peek before the debounce settles cancels the pending search and restores the committed value.
  await searchBox.fill("");
  await page.clock.runFor(50);
  await expect(table.getByRole("link", { name: auditIncident.title })).toBeVisible();
  const queriesBeforePeek = incidentQueries.length;

  await searchBox.pressSequentially("zzz");
  await page.clock.runFor(SEARCH_DEBOUNCE_MS - 50);
  await table.getByRole("link", { name: auditIncident.title }).click();
  await expect(page.getByRole("dialog", { name: auditIncident.title })).toBeVisible();
  await expect(searchBox).toHaveValue("");
  await page.clock.runFor(SEARCH_DEBOUNCE_MS + 100);
  expect(incidentQueries.slice(queriesBeforePeek).some((p) => p.get("search") === "zzz")).toBe(false);
  await expect(page).not.toHaveURL(/[?&]q=zzz/);
  expect(sessionRequests).toBe(sessionsAfterLoad);

  // Toggling mode stays settled without re-reading /api/session.
  await page.keyboard.press("Escape");
  await page.clock.runFor(50);
  await page.getByRole("navigation", { name: "Incident lists" }).getByRole("link", { name: "Exercises", exact: true }).click();
  await page.clock.runFor(50);
  await expect(page).toHaveURL(/mode=exercises/);
  expect(sessionRequests).toBe(sessionsAfterLoad);
});
