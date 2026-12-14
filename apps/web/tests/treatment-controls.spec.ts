import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { Risk } from "../src/risk-register/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type LinkInput = components["schemas"]["LinkTreatmentControl"];
type Link = components["schemas"]["TreatmentControlLink"];
const risksPath = /\/api\/program\/risks(?:\?|$)/;
const controlsPath = /\/api\/controls(?:\?|$)/;
const treatmentPath = /\/api\/program\/risks\/22\/treatment-controls(?:\?|$)/;
const unlinkPath = "**/api/program/risks/22/treatment-controls/33/unlink";
const controlHistoryPath = /\/api\/controls\/12\/revisions(?:\?|$)/;
const operator = { workspaceId: "treatment-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-03T11:12:13.123456Z";
const risk: Risk = {
  id: "22", title: "Payments can stall", riskStatement: "A stalled processing job delays settlements.",
  ownerMemberId: operator.memberId, ownerActive: true, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: { strategy: "mitigate", rationale: "Require explicit approvals." },
  createdAt: timestamp, createdByMemberId: operator.memberId, revision: 2, revisedAt: timestamp, revisedByMemberId: operator.memberId,
  exceptions: [], acceptance: null, ownerAcceptance: null,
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
  unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null,
};

async function sessions(page: Page, access: () => WorkspaceAccess = () => operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access() }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openTreatmentControls(page: Page) {
  await page.goto("/risk-register?risk=22");
  const section = page.getByRole("region", { name: "Treatment controls", exact: true });
  await expect(section).toBeVisible();
  return section;
}

async function addControl(page: Page, section: Locator) {
  await section.getByRole("button", { name: "Add treatment control", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add treatment control", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

/** Answers a control search as the server does: the newest controls without text, otherwise every match of the text. */
function searchControls(controls: Control[], reads: Array<string | null> = []) {
  return (route: Route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    reads.push(q);
    const matches = q === null ? controls
      : controls.filter((control) => [control.title, control.objective, control.scope].some((text) => text.toLowerCase().includes(q.toLowerCase())));
    return route.fulfill({ json: { access: operator, controls: matches.slice(0, 30), nextBefore: null, hasMore: matches.length > 30 } });
  };
}

/** Finds a control by its scope, which tells controls of one title apart, and chooses it. */
async function chooseControl(page: Page, form: Locator, control: Control) {
  await form.getByRole("combobox", { name: /^Control\b/ }).first().fill(control.scope);
  const option = page.getByRole("option", { name: new RegExp(`^${control.title}`) });
  await expect(option).toHaveCount(1);
  await option.click();
}

test("links each treatment control by title without an ID chip and unlinks via MoreMenu and confirm dialog", async ({ page }) => {
  await sessions(page);
  const unlinkWrites: Record<string, unknown>[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(treatmentPath, (route) => route.fulfill({ json: { access: operator, links: [oldLink], nextBefore: null } }));
  await page.route(unlinkPath, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    unlinkWrites.push(body);
    if (unlinkWrites.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        link: {
          ...oldLink,
          unlinkedAt: "2026-12-04T15:30:00Z",
          unlinkedByMemberId: operator.memberId,
          unlinkedBy: person(operator.memberId, "Priya Shah"),
        },
      },
    });
  });

  const section = await openTreatmentControls(page);
  const linked = section.getByRole("list", { name: "Linked treatment controls", exact: true });
  const controlLink = linked.getByRole("link", { name: historical.title, exact: true });
  await expect(controlLink).toHaveAttribute("href", "/controls/12?revision=1");
  // Raw control IDs do not appear in the treatment control row.
  await expect(linked).not.toContainText("Control 12");

  // Open row MoreMenu → destructive Unlink → AlertDialog; cancelling makes no write.
  await linked.getByRole("button", { name: `More actions for ${historical.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Unlink", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: `Unlink ${historical.title}?` });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(unlinkWrites).toHaveLength(0);

  // Confirming unlink retries with the same requestId on 503, then drops the control from active links and keeps history.
  await linked.getByRole("button", { name: `More actions for ${historical.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Unlink", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Unlink", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Retry unlink", exact: true }).click();

  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText("Treatment control unlinked.")).toBeVisible();
  expect(unlinkWrites).toHaveLength(2);
  expect(unlinkWrites[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
  });
  expect(unlinkWrites[1]).toEqual(unlinkWrites[0]);

  await expect(section.getByRole("list", { name: "Linked treatment controls", exact: true })).toHaveCount(0);
  await expect(section.getByRole("heading", { name: "No treatment controls linked" })).toBeVisible();
  const earlier = page.getByRole("list", { name: "Unlinked treatment controls" });
  await expect(earlier).toContainText(historical.title);
  await expect(earlier).toContainText("Priya Shah");
  await expect(earlier.locator('time[datetime="2026-12-04T15:30:00Z"]')).toBeVisible();
});

test("previews matching titles, pins an exact older revision and accepts the canonical replay", async ({ page }) => {
  await sessions(page);
  const controlReads: Array<string | null> = [];
  const revisionCursors: Array<string | null> = [];
  const linkCursors: Array<string | null> = [];
  const writes: LinkInput[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, searchControls([duplicate, current], controlReads));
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
    const replayed = writes.length > 1 ? [{ ...oldLink, id: "38", riskRevision: risk.revision }] : [];
    return route.fulfill({ json: {
      access: operator, links: before ? [{ ...oldLink, id: "29", controlTitle: "Retired approval procedure" }] : [...replayed, oldLink],
      nextBefore: before ? null : oldLink.id,
    } });
  });

  const section = await openTreatmentControls(page);
  const linked = section.getByRole("list", { name: "Linked treatment controls", exact: true });
  await expect(linked).toContainText("Linked at risk revision 1");
  expect(controlReads).toHaveLength(0);
  expect(revisionCursors).toHaveLength(0);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(linked).toContainText("Retired approval procedure");
  await expect(linked).not.toContainText(historical.title);
  const form = await addControl(page, section);
  await chooseControl(page, form, duplicate);
  const preview = form.getByRole("region", { name: "Control preview", exact: true });
  await expect(preview).toContainText(duplicate.objective);
  await expect(preview).toContainText(duplicate.scope);
  await chooseControl(page, form, current);
  await expect(preview).toContainText(current.objective);
  await expect(preview).toContainText(current.scope);
  await expect(preview).not.toContainText(duplicate.scope);
  await form.getByRole("combobox", { name: /^Revision\b/ }).click();
  await page.getByRole("option", { name: "Revision 1", exact: true }).click();
  await expect(preview).toContainText(historical.title);
  await expect(preview.getByText(historical.scope, { exact: true })).toHaveJSProperty("textContent", historical.scope);
  await expect(preview).toContainText(historical.objective);
  expect(writes).toHaveLength(0);
  const save = form.getByRole("button", { name: "Link treatment control" });
  await save.click();
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText("Could not link the treatment control.");
  await save.click();
  await expect(notifications(page).getByText("Treatment control already linked.")).toBeVisible();
  const row = linked.getByRole("listitem").filter({ hasText: "Linked at risk revision 2" });
  await expect(row.getByRole("link", { name: historical.title, exact: true })).toHaveAttribute("href", "/controls/12?revision=1");
  await expect(row).toContainText("Control revision 1");
  await expect(row).toContainText("Linked by Dana Okafor");
  await expect(row).not.toContainText("Unknown member");
  await expect(row).not.toContainText("original-operator");
  await expect(row.locator(`time[datetime="${timestamp}"]`)).toBeVisible();
  expect(writes).toEqual(Array.from({ length: 2 }, () => ({
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRiskRevision: 2,
    controlId: current.id, controlRevision: 1,
  })));
  // First page, second page, then both pages again for the answer to the write: the link it returns is on the first.
  expect(linkCursors).toEqual([null, "33", null, "33"]);
  expect(revisionCursors).toEqual(["3", "2"]);
});

test("requires a current risk reload after 409 and keeps links from the earlier risk revision", async ({ page }) => {
  await sessions(page);
  const writes: LinkInput[] = [];
  let reloads = 0;
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } }));
  await page.route("**/api/program/risks/22", (route) => {
    reloads += 1;
    return route.fulfill({ json: { access: operator, risk: { ...risk, revision: 3 } } });
  });
  const linked: Link[] = [];
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: [...linked, oldLink], nextBefore: null } });
    const input: LinkInput = route.request().postDataJSON();
    writes.push(input);
    if (input.expectedRiskRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    linked.unshift({
      ...oldLink, id: "37", riskRevision: 3, controlRevision: current.revision, controlTitle: current.title, linkedByMemberId: operator.memberId,
      linkedBy: person(operator.memberId, "Priya Shah"),
    });
    return route.fulfill({ status: 201, json: { access: operator, link: linked[0] } });
  });

  const section = await openTreatmentControls(page);
  let form = await addControl(page, section);
  await chooseControl(page, form, current);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The risk revision changed." })).toBeVisible();
  expect(reloads).toBe(0);
  await expect(section.getByRole("button", { name: "Add treatment control", exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Reload risk revision" }).click();
  form = await addControl(page, section);
  await expect(form).toContainText("risk revision 3");
  await expect(form.getByRole("button", { name: "Link treatment control" })).toBeDisabled();
  await chooseControl(page, form, current);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(notifications(page).getByText("Treatment control linked.")).toBeVisible();
  const list = section.getByRole("list", { name: "Linked treatment controls", exact: true });
  await expect(list.getByRole("listitem").filter({ hasText: "Linked at risk revision 1" })).toContainText(historical.title);
  await expect(list.getByRole("listitem").filter({ hasText: "Linked at risk revision 3" })).toContainText("Control revision 3");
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
  const form = await addControl(page, section);
  await chooseControl(page, form, current);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
  await expect(section).toHaveCount(0);
  await expect(page.getByText("Wrong treatment control", { exact: true })).toHaveCount(0);
  const operatorReads = treatmentReads;
  access = { ...operator, role: "reviewer" };
  await page.goto("/risk-register?risk=22");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add treatment control" })).toHaveCount(0);
  expect(treatmentReads).toBe(operatorReads);
});

test("discards a held control revision response when the operator selects another control", async ({ page }) => {
  await sessions(page);
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, searchControls([duplicate, current]));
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
  const form = await addControl(page, section);
  const request = page.waitForRequest(controlHistoryPath);
  await chooseControl(page, form, current);
  await request;
  const preview = form.getByRole("region", { name: "Control preview" });
  try {
    await chooseControl(page, form, duplicate);
    await expect(preview).toContainText(duplicate.scope);
  } finally {
    release();
    await settled;
  }
  await expect(form).toBeVisible();
  await expect(preview).not.toContainText(current.scope);
  await expect(form.getByRole("combobox", { name: /^Revision\b/ })).toHaveCount(0);
});

test("finds a control past the newest controls by typing and links that control", async ({ page }) => {
  await sessions(page);
  const newest = Array.from({ length: 30 }, (_, index): Control => ({
    ...current, id: String(200 - index), revision: 1, title: `Access review ${index + 1}`,
  }));
  const incidentPlan: Control = {
    ...current, id: "5", revision: 1, title: "Incident response plan",
    objective: "Contain and recover from security incidents.", scope: "Security incidents",
  };
  const writes: LinkInput[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, searchControls([...newest, incidentPlan]));
  const linked: Link[] = [];
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: linked, nextBefore: null } });
    writes.push(route.request().postDataJSON());
    linked.unshift({
      ...oldLink, id: "39", riskRevision: risk.revision, controlId: incidentPlan.id, controlRevision: 1,
      controlTitle: incidentPlan.title, linkedByMemberId: operator.memberId, linkedBy: person(operator.memberId, "Priya Shah"),
    });
    return route.fulfill({ status: 201, json: { access: operator, link: linked[0] } });
  });

  const section = await openTreatmentControls(page);
  const form = await addControl(page, section);
  await form.getByRole("combobox", { name: /^Control\b/ }).first().click();
  await expect(page.getByRole("option")).toHaveCount(30);
  await expect(page.getByRole("option", { name: /^Incident response plan/ })).toHaveCount(0);
  await page.keyboard.type("Incident response");
  const found = page.getByRole("option", { name: /^Incident response plan/ });
  await expect(found).toBeVisible();
  await found.click();
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(notifications(page).getByText("Treatment control linked.")).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRiskRevision: risk.revision,
    controlId: incidentPlan.id, controlRevision: 1,
  }]);
  await expect(section.getByRole("list", { name: "Linked treatment controls", exact: true })).toContainText(incidentPlan.title);
});

test("Retry after a failed control search asks the server again and finds the control", async ({ page }) => {
  await sessions(page);
  const searches: string[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(treatmentPath, (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(controlsPath, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    if (q !== null) searches.push(q);
    if (q !== null && searches.length === 1) return route.fulfill({ status: 500, json: { error: "internal" } });
    return route.fulfill({ json: { access: operator, controls: [current], nextBefore: null } });
  });

  const section = await openTreatmentControls(page);
  const form = await addControl(page, section);
  await form.getByRole("combobox", { name: /^Control\b/ }).first().fill("Approve");
  const retry = form.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await retry.click();
  await expect(page.getByRole("option", { name: /^Approve deployments/ })).toBeVisible();
  expect(searches).toEqual(["Approve", "Approve"]);
});

test("focusing the control field in an empty register shows a status for it, and not before", async ({ page }) => {
  await sessions(page);
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(treatmentPath, (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));

  const section = await openTreatmentControls(page);
  const form = await addControl(page, section);
  const field = form.getByRole("combobox", { name: /^Control\b/ }).first();
  // The field's status is what describes it: nothing before the focus load, and a visible message after, whatever it says.
  await expect(field).toHaveAccessibleDescription("");
  await field.click();
  await expect(field).not.toHaveAccessibleDescription("");
  await expect(form.locator(`[id="${await field.getAttribute("aria-describedby")}"]`)).toBeVisible();
});

test("a refused link leaves the treatment control form open to close or retry", async ({ page }) => {
  await sessions(page);
  const writes: LinkInput[] = [];
  await page.route(risksPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(controlsPath, searchControls([current]));
  const linked: Link[] = [];
  await page.route(treatmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: linked, nextBefore: null } });
    writes.push(route.request().postDataJSON() as LinkInput);
    if (writes.length === 1) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    linked.unshift({ ...oldLink, id: "37", riskRevision: risk.revision, controlRevision: current.revision, controlTitle: current.title });
    return route.fulfill({ status: 200, json: { access: operator, link: linked[0] } });
  });

  const section = await openTreatmentControls(page);
  const form = await addControl(page, section);
  await chooseControl(page, form, current);
  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(form.getByRole("button", { name: "Cancel", exact: true })).toBeEnabled();

  await form.getByRole("button", { name: "Link treatment control" }).click();
  await expect(form).toBeHidden();
  expect(writes).toHaveLength(2);
  await expect(section.getByRole("list", { name: "Linked treatment controls", exact: true })).toContainText(current.title);
});

/** Whether `second` comes after `first` in the page. */
async function follows(first: Locator, second: Locator) {
  const target = await second.elementHandle();
  return first.evaluate((node, other) => Boolean(other && node.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING), target);
}

test("paged links count the risk's active links, claim none on no page while some are active, and page under the last row", async ({ page }) => {
  await sessions(page);
  const ended = { unlinkedAt: "2026-12-04T15:30:00Z", unlinkedByMemberId: operator.memberId, unlinkedBy: person(operator.memberId, "Priya Shah") };
  const link = (id: string, controlTitle: string, end = {}): Link => ({ ...oldLink, id, controlTitle, ...end });
  const pages: Record<string, { links: Link[]; nextBefore: string | null }> = {
    "": { links: [link("50", "Approve deployments"), link("49", "Review firewall rules"), link("48", "Rotate signing keys", ended)], nextBefore: "48" },
    "48": { links: [link("30", "Encrypt backups", ended)], nextBefore: "30" },
    "30": { links: [link("20", "Monitor access logs")], nextBefore: null },
  };
  await page.route(risksPath, (route) => route.fulfill({
    json: { access: operator, risks: [{ ...risk, treatmentControlCount: 3 }], nextBefore: null },
  }));
  await page.route(treatmentPath, (route) => route.fulfill({
    json: { access: operator, ...pages[new URL(route.request().url()).searchParams.get("before") ?? ""] },
  }));

  const section = await openTreatmentControls(page);
  const count = section.locator(".oc-region-title-group").first();
  const linked = section.getByRole("list", { name: "Linked treatment controls", exact: true });
  const earlier = section.getByRole("list", { name: "Unlinked treatment controls" });
  const pager = section.getByRole("navigation", { name: "Treatment control pages" });
  const next = section.getByRole("button", { name: "Go to next page" });
  await expect(linked).toContainText("Review firewall rules");
  await expect(earlier).toContainText("Rotate signing keys");
  await expect(count).toHaveText(/\D3$/);
  expect(await follows(earlier, pager)).toBe(true);

  // A page that holds only earlier links keeps the risk's count and makes no claim that nothing is linked.
  await next.click();
  await expect(earlier).toContainText("Encrypt backups");
  await expect(linked).toHaveCount(0);
  await expect(count).toHaveText(/\D3$/);
  await expect(section.getByRole("heading", { name: "No treatment controls linked" })).toHaveCount(0);
  expect(await follows(earlier, pager)).toBe(true);

  await next.click();
  await expect(linked).toContainText("Monitor access logs");
  await expect(earlier).toHaveCount(0);
  await expect(count).toHaveText(/\D3$/);
  expect(await follows(linked, pager)).toBe(true);
});
