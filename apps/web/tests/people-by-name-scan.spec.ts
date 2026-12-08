import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { Finding, Report } from "../src/external-findings/transport";
import type { PersonRecord } from "../src/ui/Person";
import { roleViewKeys, startHref, views, type ViewKey } from "../src/workspace-nav";
import { person } from "./support/people";
import { chosenPerson } from "./support/personPicker";

const project = process.env.OPEN_COMPLIANCE_EXAMPLE_TEST_PROJECT;
const origin = process.env.OPEN_COMPLIANCE_BASE_URL;
const memberIdPattern = /example-(operator|reviewer|tester|participant)/;
const roles = ["Operator", "Reviewer", "Tester", "Participant"] as const;
const roleKeys = {
  Operator: "operator",
  Reviewer: "reviewer",
  Tester: "tester",
  Participant: "participant",
} as const;

test.use({ trace: "off", screenshot: "off", video: "off" });

async function settle(page: Page) {
  await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: /^(?:Loading (?!the starter set)|Running the setup check)/ })).toHaveCount(0);
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
}

/** Every line of rendered text that names a member by ID, with the place it was found. */
async function memberIdLines(page: Page, where: string): Promise<string[]> {
  await settle(page);
  const text = await page.locator("body").innerText();
  return text.split("\n").filter((line) => memberIdPattern.test(line)).map((line) => `${where}: ${line.trim()}`);
}

/** Opens the first record of a register, then each of its tabs, and scans every one. */
async function scanFirstRecord(page: Page, where: string): Promise<string[]> {
  const opener = page.getByRole("table").first().getByRole("row").nth(1).locator("a, button").first();
  if (!(await opener.isVisible().catch(() => false))) return [];
  await opener.click();
  const found = await memberIdLines(page, `${where} › record`);
  const tabs = page.getByRole("tab");
  for (let index = 0; index < await tabs.count(); index += 1) {
    const tab = tabs.nth(index);
    const name = (await tab.innerText()).trim();
    await tab.click();
    found.push(...await memberIdLines(page, `${where} › record › ${name}`));
  }
  return found;
}

test.describe("the approval example", () => {
test.skip(!project || !origin, "Run the isolated Docker approval example to exercise this spec.");
test.setTimeout(240_000);
for (const role of roles) {
  test(`${role}: no screen names a person by member ID`, async ({ page }) => {
    await page.goto("/");
    const chooser = page.getByRole("region", { name: "Example workspace" });
    await chooser.getByRole("button", { name: new RegExp(`· ${role}`) }).click();
    // The role's start screen is a path of its own (/my-work for every role but the operator).
    await expect(chooser).toHaveCount(0);
    await page.waitForURL((url) => url.pathname === startHref({ workspaceId: "approval-example", memberId: `example-${roleKeys[role]}`, role: roleKeys[role] }));
    const found = await memberIdLines(page, `${role} start`);
    const keys: readonly ViewKey[] = role === "Participant"
      ? ["assigned-policies"]
      : roleViewKeys[roleKeys[role]].filter((key) => key !== "members");
    for (const key of keys) {
      await page.goto(views[key].href);
      const where = `${role} › ${views[key].label}`;
      found.push(...await memberIdLines(page, where));
      found.push(...await scanFirstRecord(page, where));
    }
    expect(found).toEqual([]);
  });
}
});

test.describe("a workspace outside the example", () => {
  const workspaceId = "northwind";
  const priya = person("member-4d1f", "Priya Shah");
  const daniel = person("member-7a2c", "Daniel Okafor");
  const lena = person("member-9e3b", "Lena Fischer");
  const memberIds = /member-[0-9a-f]{4}/;
  const operator: WorkspaceAccess = { workspaceId, memberId: priya.id, role: "operator" };
  const tester: WorkspaceAccess = { workspaceId, memberId: daniel.id, role: "tester" };
  const finding: Finding = {
    id: "finding-31", workspaceId, title: "Session tokens outlive sign-out", scope: "Checkout API sign-out flow.",
    createdByMemberId: priya.id, createdBy: priya, testerMemberId: daniel.id, tester: daniel,
    remediationOwnerMemberId: lena.id, remediationOwner: lena, createdAt: "2026-11-02T09:00:00Z",
  };
  const report: Report = {
    id: "report-7", findingId: finding.id, revisionNumber: 1, recordedByMemberId: daniel.id, recordedBy: daniel,
    assessedOn: "2026-11-10", recordedAt: "2026-11-10T14:20:00Z", documentReference: "northwind-pentest-2026-11.pdf",
    documentDigest: `sha256:${"a".repeat(64)}`, summary: "Tokens stay valid for an hour after sign-out.",
    outcome: "finding_confirmed",
  };
  const control: Control = {
    id: "12", title: "Quarterly access review", objective: "Review who can reach production every quarter.",
    scope: "Production accounts.", ownerMemberId: priya.id, ownerActive: true, owner: priya,
    applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01",
    createdAt: "2026-01-05T09:00:00Z", createdByMemberId: priya.id, revision: 1,
    revisedAt: "2026-01-05T09:00:00Z", revisedByMemberId: priya.id, revisedBy: priya,
    evidenceCadence: "periodic_manual", evidenceInterval: "quarterly", evidenceGraceDays: 14,
    evidenceAssigneeMemberId: lena.id, evidenceAssignee: lena,
  };

  /** The session, and an example roster of another workspace that gives the same IDs other names. */
  async function mockSession(page: Page, access: WorkspaceAccess) {
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route("**/api/example/roster", (route) => route.fulfill({ json: {
      workspaceId: "example",
      members: [priya, daniel, lena].map(({ id }) => ({ memberId: id, role: "operator", displayName: "Example Person" })),
    } }));
  }

  async function idLines(page: Page): Promise<string[]> {
    await expect(page.getByRole("status", { name: /^Loading/ })).toHaveCount(0);
    const text = await page.locator("body").innerText();
    return text.split("\n").filter((line) => memberIds.test(line) || line.includes("Example Person"));
  }

  test("a tester's finding and its reports name every person, without membership status", async ({ page }) => {
    await mockSession(page, tester);
    // A tester's responses name people without saying whether they are still members.
    const named = ({ id, displayName }: PersonRecord) => ({ id, displayName });
    const asTesterSees = {
      ...finding, createdBy: named(priya), tester: named(daniel), remediationOwner: { id: "member-2b8d", displayName: "Marco Alvarez" },
      remediationOwnerMemberId: "member-2b8d",
    };
    await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [asTesterSees], nextAfter: null } }));
    await page.route(`**/api/external-findings/${finding.id}*`, (route) => route.fulfill({ json: {
      ...asTesterSees, reports: [{ ...report, recordedBy: named(daniel) }], nextBeforeRevision: null, reportFileLimits: null,
    } }));
    await page.goto(`/?view=findings&finding=${finding.id}`);
    await expect(page.getByRole("region", { name: "Report history", exact: true })).toBeVisible();
    await expect(page.getByText(daniel.displayName).first()).toBeVisible();
    await expect(page.getByText("Marco Alvarez").first()).toBeVisible();
    await expect(page.getByText("Left the workspace")).toHaveCount(0);
    expect(await idLines(page)).toEqual([]);
  });

  test("the example roster never names the members of another workspace", async ({ page }) => {
    await mockSession(page, tester);
    const { recordedBy: _recordedBy, ...withoutName } = report;
    await page.route("**/api/external-findings", (route) => route.fulfill({ json: { findings: [finding], nextAfter: null } }));
    await page.route(`**/api/external-findings/${finding.id}*`, (route) =>
      route.fulfill({ json: { ...finding, reports: [withoutName], nextBeforeRevision: null, reportFileLimits: null } }));
    const roster = page.waitForResponse("**/api/example/roster");
    await page.goto(`/?view=findings&finding=${finding.id}`);
    await roster;
    const history = page.getByRole("region", { name: "Report history", exact: true });
    // A report the response sent no person for names no one by ID and takes no name from another workspace's roster.
    await expect(history).toContainText("Unknown member");
    await expect(history).not.toContainText(daniel.id);
    await expect(page.getByText("Example Person")).toHaveCount(0);
  });

  test("an operator's control and its edit form name every person", async ({ page }) => {
    await mockSession(page, operator);
    await page.route(/\/api\/controls(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/evidence-periods*`, (route) =>
      route.fulfill({ json: { access: operator, revision: control.revision, periods: [], nextBefore: null } }));
    await page.route(`**/api/controls/${control.id}/policies*`, (route) =>
      route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
    await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: {
      access: operator, memberIds: [priya.id, lena.id], nextAfter: null,
      members: [priya, lena].map(({ id, displayName }) => ({ memberId: id, displayName, role: "operator" })),
    } }));
    await page.goto("/?view=controls");
    await page.getByRole("link", { name: control.title }).first().click();
    const peek = page.getByRole("dialog", { name: control.title, exact: true });
    await peek.getByRole("button", { name: "Edit control", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Edit control definition" });
    await expect(chosenPerson(form, "Evidence assignee")).toHaveText(lena.displayName);
    await expect(chosenPerson(form, "Control owner")).toHaveText(priya.displayName);
    expect(await idLines(page)).toEqual([]);
  });
});
