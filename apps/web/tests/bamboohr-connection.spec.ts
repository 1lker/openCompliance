import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { BamboohrConnection, HrPerson } from "../src/bamboohr-connection/transport";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const administratorOnly = {
  workspaceId: "northwind",
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
} satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/bamboohr";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const defaultScopes: BamboohrConnection["scopes"] = [
  {
    scope: "employee",
    purpose: "Required today: read each employee's ID, status, hire date, termination date, work email, department, job title, and manager (GET /api/v1/employees).",
    granted: true,
  },
];

const rosterPeople: HrPerson[] = [
  {
    id: "emp-101",
    status: "active",
    sourceStatus: "Active",
    startDate: "2026-01-12",
    endDate: null,
    workEmail: "ana@northwind.example",
    managerId: "emp-100",
    department: "Engineering",
    title: "Staff Engineer",
  },
  {
    id: "emp-102",
    status: "active",
    sourceStatus: "Active",
    startDate: null,
    endDate: null,
    workEmail: "ben@northwind.example",
    managerId: "emp-101",
    department: "Security",
    title: "Analyst",
  },
  {
    id: "emp-103",
    status: "leaver",
    sourceStatus: "Inactive",
    startDate: "2024-03-01",
    endDate: "2026-02-20",
    workEmail: "cleo@northwind.example",
    managerId: "emp-101",
    department: "Engineering",
    title: "Engineer",
  },
];

function completedConnection(overrides: Partial<BamboohrConnection> = {}): BamboohrConnection {
  const finishedAt = "2026-12-08T09:00:00Z";
  return {
    access: operator,
    configured: true,
    subdomain: "northwind",
    credentialSource: "api_key",
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    running: false,
    scopes: defaultScopes,
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt,
      outcome: "failed",
      failure: null,
      checkId: "chk-bamboohr-latest",
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        rosterComplete: true,
        totalPeople: 3,
        active: 2,
        leavers: 1,
        notStarted: 0,
        other: 0,
        peopleWithMissingFields: 1,
        leaversWithoutEndDate: 0,
        people: [
          {
            id: "emp-102",
            status: "active",
            sourceStatus: "Active",
            startDate: null,
            endDate: null,
            workEmail: "ben@northwind.example",
            missingFields: ["start_date"],
          },
          {
            id: "emp-103",
            status: "leaver",
            sourceStatus: "Inactive",
            startDate: "2024-03-01",
            endDate: "2026-02-20",
            workEmail: "cleo@northwind.example",
            missingFields: [],
          },
          {
            id: "emp-101",
            status: "active",
            sourceStatus: "Active",
            startDate: "2026-01-12",
            endDate: null,
            workEmail: "ana@northwind.example",
            missingFields: [],
          },
        ],
      },
    },
    roster: { asOf: finishedAt, complete: true, people: rosterPeople },
    ...overrides,
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

test("handles 403 from /api/test-catalog gracefully for administrator-only sessions without losing latestRun", async ({ page }) => {
  await mockSession(page, administratorOnly);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection({ access: administratorOnly }) }));

  await page.goto("/bamboohr");
  await expect(page.getByRole("heading", { name: "BambooHR", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  const testsTable = page.getByRole("table", { name: "BambooHR tests" });
  const ownRow = testsTable.getByRole("row").filter({ hasText: "BambooHR people roster is complete and current" });
  await expect(ownRow).toContainText("Failed");
  await expect(ownRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-bamboohr-latest");
  const googleRow = testsTable.getByRole("row").filter({ hasText: "Accounts of people who left are suspended" });
  await expect(googleRow).toContainText("Not available");
  await expect(page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(catalogReads).toBe(0);

  // Runtime 403 when the session allows reading /api/test-catalog still degrades gracefully without withdrawing the view.
  await page.unroute("**/api/session");
  await mockSession(page, operator);
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));
  await page.reload();
  await expect.poll(() => catalogReads).toBeGreaterThan(0);
  await expect(googleRow).toContainText("Not available");
  await expect(page.getByRole("heading", { name: "BambooHR", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  await expect(ownRow).toContainText("Failed");
  await expect(ownRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-bamboohr-latest");
  await expect(page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});
