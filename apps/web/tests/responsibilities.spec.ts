import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Responsibility = components["schemas"]["ProgramResponsibility"];
type Change = components["schemas"]["ResponsibilityChange"];

const operator = { workspaceId: "accountable", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const ivan = { id: "ivan", displayName: "Ivan Infra", active: true };
const nora = { id: "nora", displayName: "Nora Network", active: true };
const people: Record<string, typeof olivia> = { owner: olivia, ivan, nora };

function fresh(): Responsibility[] {
  return [
    ["program", "Running the program"],
    ["information_security", "Information security"],
    ["infrastructure", "Infrastructure"],
    ["people_operations", "People operations"],
    ["privacy", "Privacy"],
  ].map(([key, name]) => ({
    key: key as Responsibility["key"], name: name!, description: `Answers for ${name!.toLowerCase()}.`,
    revision: 0, holderMemberId: null, holder: null, heldSince: null, controls: key === "infrastructure" ? 2 : 0,
  }));
}

async function mockResponsibilities(page: Page) {
  let responsibilities = fresh();
  const history: Change[] = [];
  const writes: Array<{ path: string; body: Record<string, unknown> }> = [];
  let clock = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator,
      memberIds: ["ivan", "nora", "owner"],
      members: [
        { memberId: "ivan", displayName: "Ivan Infra", role: "operator" },
        { memberId: "nora", displayName: "Nora Network", role: "operator" },
        { memberId: "owner", displayName: "Olivia Operator", role: "operator" },
      ],
      nextAfter: null,
    },
  }));
  await page.route(/\/api\/program\/responsibilities$/, (route) => route.fulfill({ json: { access: operator, responsibilities, history } }));
  await page.route(/\/api\/program\/responsibilities\/[a-z_]+\/open-items\?/, (route) => {
    const member = new URL(route.request().url()).searchParams.get("member");
    const items = member === "ivan"
      ? [{ kind: "control", id: "11", parentId: null, title: "Backups and restore tests" },
        { kind: "evidence_request", id: "41", parentId: "11", title: "Backups and restore tests" }]
      : [];
    return route.fulfill({ json: { access: operator, key: "infrastructure", memberId: member, items } });
  });
  await page.route(/\/api\/program\/responsibilities\/[a-z_]+$/, (route) => {
    const key = new URL(route.request().url()).pathname.split("/").pop()!;
    const body = route.request().postDataJSON() as Record<string, unknown> & { holderMemberId: string | null; name: string };
    writes.push({ path: `/api/program/responsibilities/${key}`, body });
    const current = responsibilities.find((entry) => entry.key === key)!;
    clock += 1;
    const changedAt = `2026-12-15T1${clock}:00:00Z`;
    const holder = body.holderMemberId ? people[body.holderMemberId]! : null;
    const next: Responsibility = {
      ...current, name: body.name, revision: current.revision + 1, holderMemberId: body.holderMemberId, holder,
      heldSince: body.holderMemberId === current.holderMemberId ? current.heldSince : holder ? changedAt : null,
    };
    history.unshift({
      key: current.key, revision: next.revision, name: next.name, holderMemberId: next.holderMemberId, holder,
      previousHolderMemberId: current.holderMemberId, previousHolder: current.holder,
      holderChanged: current.holderMemberId !== next.holderMemberId, changedAt, changedByMemberId: "owner", changedBy: olivia,
    });
    responsibilities = responsibilities.map((entry) => (entry.key === key ? next : entry));
    return route.fulfill({ json: { access: operator, responsibility: next, history: history.filter((change) => change.key === key) } });
  });
  await page.route(/\/api\/members\/[a-z]+\/handover$/, (route) => {
    const body = route.request().postDataJSON() as { assignments: Array<Record<string, string>> };
    writes.push({ path: new URL(route.request().url()).pathname, body });
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        handedOver: body.assignments.map((assignment) => ({ ...assignment })),
        skipped: [],
        member: null,
      },
    });
  });
  return writes;
}

async function chooseHolder(page: Page, row: string, current: string, person: string) {
  const register = page.getByRole("table", { name: "Program responsibilities" });
  await register.getByRole("row", { name: new RegExp(row) }).getByRole("combobox", { name: `Holder: ${current}` }).click();
  await page.getByRole("option", { name: new RegExp(`^${person}`) }).click();
}

test("naming a holder, handing over, moving open items and the dated history", { tag: "@narrow" }, async ({ page }) => {
  const writes = await mockResponsibilities(page);
  await page.goto("/settings/responsibilities");
  const register = page.getByRole("table", { name: "Program responsibilities" });
  await expect(register.getByRole("row")).toHaveCount(6);
  await expect(page.getByRole("heading", { name: "No changes yet" })).toBeVisible();

  // Naming the first holder asks nothing more: nobody held it before.
  await chooseHolder(page, "Infrastructure", "No holder", "Ivan Infra");
  await expect(register.getByRole("combobox", { name: "Holder: Ivan Infra" })).toBeVisible();
  expect(writes[0]).toMatchObject({
    path: "/api/program/responsibilities/infrastructure",
    body: { expectedRevision: 0, holderMemberId: "ivan", name: "Infrastructure" },
  });
  await expect(page.getByRole("alertdialog")).toHaveCount(0);

  // Handing it to someone else offers to move what the previous holder still owns in this area.
  await chooseHolder(page, "Infrastructure", "Ivan Infra", "Nora Network");
  const move = page.getByRole("alertdialog", { name: "Move open items to Nora Network?" });
  await expect(move).toContainText("1 control and 1 open evidence request");
  await move.getByRole("button", { name: "Move items" }).click();
  await expect(move).toBeHidden();
  const handover = writes.find((write) => write.path === "/api/members/ivan/handover");
  expect(handover?.body).toMatchObject({
    assignments: [
      { kind: "control", id: "11", ownerMemberId: "nora" },
      { kind: "evidence_request", id: "41", parentId: "11", ownerMemberId: "nora" },
    ],
  });

  // The history keeps both holders, newest first.
  const log = page.getByRole("table", { name: "Responsibility history" });
  await expect(log.getByText("Nora Network took over from Ivan Infra")).toBeVisible();
  await expect(log.getByText("Ivan Infra named holder")).toBeVisible();
});

test("keeping open items with the previous holder moves nothing", async ({ page }) => {
  const writes = await mockResponsibilities(page);
  await page.goto("/settings/responsibilities");
  await chooseHolder(page, "Infrastructure", "No holder", "Ivan Infra");
  await expect(page.getByRole("combobox", { name: "Holder: Ivan Infra" })).toBeVisible();
  await chooseHolder(page, "Infrastructure", "Ivan Infra", "Nora Network");
  const move = page.getByRole("alertdialog", { name: "Move open items to Nora Network?" });
  await move.getByRole("button", { name: "Keep with Ivan Infra" }).click();
  await expect(move).toBeHidden();
  expect(writes.some((write) => write.path.endsWith("/handover"))).toBe(false);
});
