import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { Risk } from "../src/risk-register/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type LinkInput = components["schemas"]["LinkTreatmentControl"];
type Link = components["schemas"]["TreatmentControlLink"];
const risksPath = /\/api\/program\/risks(?:\?|$)/;
const controlsPath = /\/api\/controls(?:\?|$)/;
const treatmentPath = /\/api\/program\/risks\/22\/treatment-controls(?:\?|$)/;
const controlHistoryPath = /\/api\/controls\/12\/revisions(?:\?|$)/;
const operator = { workspaceId: "treatment-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-03T11:12:13.123456Z";
const risk: Risk = {
  id: "22", title: "Payments can stall", riskStatement: "A stalled processing job delays settlements.",
  ownerMemberId: operator.memberId, ownerActive: true, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: { strategy: "mitigate", rationale: "Require explicit approvals." },
  createdAt: timestamp, createdByMemberId: operator.memberId, revision: 2, revisedAt: timestamp, revisedByMemberId: operator.memberId,
  exceptions: [], acceptance: null,
};
const current: Control = {
  id: "12", title: "Approve deployments", objective: "Required for customer deployments.",
  scope: "Customer environments", ownerMemberId: operator.memberId, ownerActive: true,
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01",
  createdAt: timestamp, createdByMemberId: operator.memberId, revision: 3, revisedAt: timestamp, revisedByMemberId: operator.memberId,
};
const duplicate: Control = { ...current, id: "18", scope: "Test environments", objective: "Required for test releases." };
const historical: Control = {
  ...current, revision: 1, title: "Approve production releases", objective: "Approval from the original release team.",
  scope: `Production releases only.\n${"a".repeat(320)}`,
};
const oldLink: Link = {
  id: "33", riskRevision: 1, controlId: current.id, controlRevision: historical.revision,
  controlTitle: historical.title, linkedAt: timestamp, linkedByMemberId: "original-operator",
  linkedBy: person("original-operator", "Dana Okafor"),
};

async function sessions(page: Page, access: () => WorkspaceAccess = () => operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access() }));
}

async function openTreatmentControls(page: Page) {
  await page.goto("/?view=risk-register");
  await page.getByRole("listitem").filter({ hasText: risk.title }).getByRole("button", { name: "View treatment controls" }).click();
  return page.getByRole("region", { name: "Treatment controls", exact: true });
}

async function addControl(section: Locator) {
  await section.getByRole("button", { name: "Add treatment control", exact: true }).click();
  return section.getByRole("region", { name: "Add treatment control", exact: true });
}

async function chooseControl(page: Page, form: Locator, id: string) {
  await form.getByRole("combobox", { name: /^Control\b/ }).first().click();
  await page.getByRole("option", { name: /^Approve deployments/ }).filter({ hasText: `Control ${id}` }).click();
}

test("previews matching titles, pins an exact older revision and accepts the canonical replay", { tag: "@matrix" }, async ({ page }) => {
  await sessions(page);
  const controlCursors: Array<string | null> = [];
  const revisionCursors: Array<string | null> = [];
  const linkCursors: Array<string | null> = [];
  const writes: LinkInput[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    controlCursors.push(before);
    return route.fulfill({ json: { access: operator, controls: before ? [current] : [duplicate], nextBefore: before ? null : duplicate.id } });
  });
  await page.route(controlHistoryPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    revisionCursors.push(before);
    return route.fulfill({ json: {
      access: operator, revisions: before === "3" ? [{ ...current, revision: 2 }] : [historical],
      nextBefore: before === "3" ? "2" : null,
    } });
  });
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "POST") {
      writes.push(route.request().postDataJSON());
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({ status: 200, json: { access: operator, link: { ...oldLink, id: "38", riskRevision: risk.revision } } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    linkCursors.push(before);
    return route.fulfill({ json: {
      access: operator, links: before ? [{ ...oldLink, id: "29", controlTitle: "Retired approval procedure" }] : [oldLink],
      nextBefore: before ? null : oldLink.id,
    } });
  });

  const section = await openTreatmentControls(page);
  const linked = section.getByRole("list", { name: "Linked treatment controls" });
  await expect(linked).toContainText("Risk revision 1");
  expect(controlCursors).toHaveLength(0);
  expect(revisionCursors).toHaveLength(0);
  await section.getByRole("button", { name: "Load older treatment controls" }).click();
  await expect(linked).toContainText("Retired approval procedure");
  const form = await addControl(section);
  await form.getByRole("button", { name: "Load older controls" }).click();
  await chooseControl(page, form, duplicate.id);
  const preview = form.getByRole("region", { name: "Control preview", exact: true });
  await expect(preview).toContainText(duplicate.objective);
  await expect(preview).toContainText(duplicate.scope);
  await chooseControl(page, form, current.id);
  await expect(preview).toContainText(current.objective);
  await expect(preview).toContainText(current.scope);
  await expect(preview).not.toContainText(duplicate.scope);
  expect(revisionCursors).toHaveLength(0);
  await form.getByRole("button", { name: "View older control revisions" }).click();
  await form.getByRole("button", { name: "Load older control revisions" }).click();
  await form.getByRole("combobox", { name: "Control revision", exact: true }).click();
  await page.getByRole("option", { name: "Revision 1", exact: true }).click();
  await expect(preview.getByRole("heading", { name: historical.title })).toBeVisible();
  await expect(preview.getByText(historical.scope, { exact: true })).toHaveJSProperty("textContent", historical.scope);
  await expect(preview).toContainText(historical.objective);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  expect(writes).toHaveLength(0);
  const save = form.getByRole("button", { name: "Link treatment control" });
  await save.click();
  await expect(form.getByRole("alert")).toContainText("Could not link the treatment control.");
  await save.click();
  await expect(notifications(page).getByText("Treatment control already linked.")).toBeVisible();
  const row = linked.getByRole("listitem").filter({ hasText: "Risk revision 2" });
  await expect(row).toContainText(historical.title);
  await expect(row).toContainText("Control revision 1");
  await expect(row).toContainText("Linked by Dana Okafor");
  await expect(row).not.toContainText("Unknown member");
  await expect(row).not.toContainText("original-operator");
  await expect(row.locator(`time[datetime="${timestamp}"]`)).toBeVisible();
  expect(writes).toEqual(Array.from({ length: 2 }, () => ({
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRiskRevision: 2,
    controlId: current.id, controlRevision: 1,
  })));
  expect(linkCursors.filter((cursor) => cursor !== null)).toEqual(["33"]);
  expect(controlCursors.filter((cursor) => cursor !== null)).toEqual(["18"]);
  expect(revisionCursors).toEqual(["3", "2"]);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("requires a current risk reload after 409 and keeps links from the earlier risk revision", async ({ page }) => {
  await sessions(page);
  const writes: LinkInput[] = [];
  let reloads = 0;
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/program/risks/22/revisions", (route) => {
    reloads += 1;
    return route.fulfill({ json: { access: operator, revisions: [{ ...risk, revision: 3 }, risk], nextBefore: null } });
  });
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: [oldLink], nextBefore: null } });
    const input: LinkInput = route.request().postDataJSON();
    writes.push(input);
    if (input.expectedRiskRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    return route.fulfill({ status: 201, json: { access: operator, link: {
      ...oldLink, id: "37", riskRevision: 3, controlRevision: current.revision, controlTitle: current.title, linkedByMemberId: operator.memberId,
      linkedBy: person(operator.memberId, "Priya Shah"),
    } } });
  });

  const section = await openTreatmentControls(page);
  const form = await addControl(section);
  await chooseControl(page, form, current.id);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The risk revision changed." })).toBeVisible();
  expect(reloads).toBe(0);
  await page.getByRole("button", { name: "Hide treatment controls" }).click();
  await page.getByRole("button", { name: "View treatment controls" }).click();
  await expect(section.getByRole("button", { name: "Add treatment control", exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Reload risk revision" }).click();
  await addControl(section);
  await expect(form).toContainText("Risk revision 3");
  await expect(form.getByRole("button", { name: "Link treatment control" })).toBeDisabled();
  await chooseControl(page, form, current.id);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(notifications(page).getByText("Treatment control linked.")).toBeVisible();
  const list = section.getByRole("list", { name: "Linked treatment controls" });
  await expect(list.getByRole("listitem").filter({ hasText: "Risk revision 1" })).toContainText(historical.title);
  await expect(list.getByRole("listitem").filter({ hasText: "Risk revision 3" })).toContainText("Control revision 3");
  expect(writes.map(({ expectedRiskRevision, controlRevision }) => ({ expectedRiskRevision, controlRevision }))).toEqual([
    { expectedRiskRevision: 2, controlRevision: 3 }, { expectedRiskRevision: 3, controlRevision: 3 },
  ]);
  expect(reloads).toBe(1);
});

test("clears scoped content on an invalid receipt or denied role", async ({ page }) => {
  let access: WorkspaceAccess = operator;
  await sessions(page, () => access);
  let treatmentReads = 0;
  await page.route(risksPath, (route) => route.fulfill({ json: { access, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "GET") {
      treatmentReads += 1;
      return route.fulfill({ json: { access: operator, links: [oldLink], nextBefore: null } });
    }
    return route.fulfill({ status: 201, json: { access: operator, link: {
      ...oldLink, id: "37", riskRevision: 2, controlRevision: 3, controlTitle: "Wrong treatment control", linkedByMemberId: operator.memberId,
      linkedBy: person(operator.memberId, "Priya Shah"),
    } } });
  });
  const section = await openTreatmentControls(page);
  const form = await addControl(section);
  await chooseControl(page, form, current.id);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
  await expect(section).toHaveCount(0);
  await expect(page.getByText("Wrong treatment control", { exact: true })).toHaveCount(0);
  const operatorReads = treatmentReads;
  access = { ...operator, role: "reviewer" };
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "View treatment controls" })).toHaveCount(0);
  expect(treatmentReads).toBe(operatorReads);
});

test("discards a held control revision response when the operator selects another control", async ({ page }) => {
  await sessions(page);
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [duplicate, current], nextBefore: null } }));
  await page.route(treatmentPath, (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(controlHistoryPath, async (route) => {
    try {
      await held;
      await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    } catch {
      // Selecting another control can cancel the earlier read.
    } finally {
      finish();
    }
  });

  const section = await openTreatmentControls(page);
  const form = await addControl(section);
  await chooseControl(page, form, current.id);
  const request = page.waitForRequest(controlHistoryPath);
  await form.getByRole("button", { name: "View older control revisions" }).click();
  await request;
  const preview = form.getByRole("region", { name: "Control preview" });
  try {
    await chooseControl(page, form, duplicate.id);
    await expect(preview).toContainText(duplicate.scope);
  } finally {
    release();
    await settled;
  }
  await expect(form).toBeVisible();
  await expect(preview).not.toContainText(current.scope);
  await expect(form.getByRole("combobox", { name: "Control revision", exact: true })).toHaveCount(0);
});
