import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

type Attach = components["schemas"]["AttachFrameworkReference"];
type Reference = components["schemas"]["FrameworkReference"];
const operator = { workspaceId: "framework-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const control: Control = {
  id: "12", title: "Review production changes", objective: "Review changes before release.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, reviewOverdue: false, hasEvidence: false, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 2, revisedAt: "2026-12-01T12:00:00Z", revisedByMemberId: operator.memberId,
};
const other = { ...control, id: "13", title: "Verify temporary access" };
const referencesPath = /\/api\/controls\/12\/framework-references(?:\?|$)/;
const historical: Reference = {
  id: "20", framework: "iso27001", edition: "2022", referenceCode: "A.8.32",
  controlRevision: 1, mappedByMemberId: "prior-operator", mappedAt: "2026-12-01T10:11:12Z",
};
const replay: Reference = {
  ...historical, id: "30", framework: "nist_csf", edition: "2.0", referenceCode: "GV.OC-01",
  controlRevision: 2, mappedByMemberId: "another-operator", mappedAt: "2026-12-02T10:11:12Z",
};

async function mockWorkspace(page: Page, current = () => control, access: () => WorkspaceAccess = () => operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access() }));
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: access(), controls: [current(), other], nextBefore: null } }));
}

async function openReferences(page: Page) {
  for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  return page.getByRole("region", { name: "Framework references", exact: true });
}

async function addCitation(page: Page, section: Locator, framework: string, edition: string, code: string) {
  await section.getByRole("button", { name: "Add reference", exact: true }).click();
  const form = section.getByRole("region", { name: "Add framework reference", exact: true });
  await form.getByRole("combobox", { name: "Framework" }).click();
  await page.getByRole("option", { name: framework, exact: true }).click();
  await form.getByRole("textbox", { name: /^Edition/ }).fill(edition);
  await form.getByRole("textbox", { name: /^Reference code/ }).fill(code);
  return form;
}

function saved(input: Attach, id: string): Reference {
  const { framework, edition, referenceCode, expectedRevision, memberId } = input;
  return { id, framework, edition, referenceCode, controlRevision: expectedRevision, mappedByMemberId: memberId, mappedAt: replay.mappedAt };
}

test("loads citations lazily, retries canonical input and keeps the original mapper on replay", async ({ page }) => {
  await mockWorkspace(page);
  const writes: Attach[] = [];
  const cursors: Array<string | null> = [];
  const privateFields = { sourceUrl: "https://fixture.invalid/private-standard", standardText: "Fixture-only private standards text" };
  await page.route(referencesPath, (route) => {
    if (route.request().method() === "POST") {
      const input: Attach = route.request().postDataJSON();
      writes.push(input);
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      return route.fulfill({ status: 200, json: { access: operator, reference: { ...replay, ...privateFields } } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    return route.fulfill({ json: {
      access: operator,
      references: before ? [historical] : [{ ...replay, ...privateFields }],
      nextBefore: before ? null : replay.id,
    } });
  });

  await page.goto("/?view=controls");
  await expect(page.getByRole("link", { name: control.title, exact: true })).toBeVisible();
  expect(cursors).toHaveLength(0);
  const section = await openReferences(page);
  const list = section.getByRole("list", { name: "Control framework references", exact: true });
  await expect(list.getByRole("listitem").filter({ hasText: "NIST CSF" })).toContainText("GV.OC-01");
  await section.getByRole("button", { name: "Load older framework references" }).click();
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Control revision 1");
  expect(cursors.every((cursor) => cursor === null || cursor === replay.id)).toBe(true);
  expect(cursors.filter((cursor) => cursor !== null)).toEqual([replay.id]);

  const form = await addCitation(page, section, "NIST CSF", " 2.0 ", "https://fixture.invalid/citation");
  const submit = form.getByRole("button", { name: "Save framework reference" });
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("Enter an edition");
  expect(writes).toHaveLength(0);
  await form.getByRole("textbox", { name: /^Reference code/ }).fill(" gv.oc-01 ");
  await submit.click();
  await expect(form.getByRole("alert")).toContainText("Could not save the framework reference.");
  await form.getByRole("textbox", { name: /^Reference code/ }).fill("GV.OC-01");
  await submit.click();
  await expect(section.getByRole("status").filter({ hasText: "Framework reference already recorded." })).toBeVisible();
  expect(writes).toEqual(Array.from({ length: 2 }, () => ({
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRevision: 2,
    framework: "nist_csf", edition: "2.0", referenceCode: "GV.OC-01",
  })));
  const current = list.getByRole("listitem").filter({ hasText: "NIST CSF" });
  await expect(current).toContainText("Control revision 2");
  await expect(current).toContainText("Mapped by another-operator");
  await expect(current.locator(`time[datetime="${replay.mappedAt}"]`)).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByRole("link")).toHaveCount(0);
  await expect(list).not.toContainText(privateFields.sourceUrl);
  await expect(list).not.toContainText(privateFields.standardText);
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("requires explicit reload and re-entry on a changed revision and preserves historical references", async ({ page }) => {
  await mockWorkspace(page);
  const writes: Attach[] = [];
  let revisionReads = 0;
  let result: Reference | undefined;
  await page.route("**/api/controls/12/revisions", (route) => {
    revisionReads += 1;
    return route.fulfill({ json: { access: operator, revisions: [{ ...control, revision: 3 }, control], nextBefore: null } });
  });
  await page.route(referencesPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, references: result ? [result, historical] : [historical], nextBefore: null } });
    }
    const input: Attach = route.request().postDataJSON();
    writes.push(input);
    if (input.expectedRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    result = saved(input, "35");
    return route.fulfill({ status: 201, json: { access: operator, reference: result } });
  });

  await page.goto("/?view=controls");
  const section = await openReferences(page);
  let form = await addCitation(page, section, "CIS Controls", "V8-1", "4.1");
  await form.getByRole("button", { name: "Save framework reference" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(form).toHaveCount(0);
  expect(revisionReads).toBe(0);
  await page.getByRole("tab", { name: "Evidence", exact: true }).click();
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  await expect(section.getByRole("button", { name: "Add reference", exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Reload control revision" }).click();
  await section.getByRole("button", { name: "Add reference", exact: true }).click();
  form = section.getByRole("region", { name: "Add framework reference", exact: true });
  await expect(form).toContainText("Control revision 3");
  await expect(form.getByRole("textbox", { name: /^Edition/ })).toBeEmpty();
  await expect(form.getByRole("textbox", { name: /^Reference code/ })).toBeEmpty();
  await form.getByRole("combobox", { name: "Framework" }).click();
  await page.getByRole("option", { name: "CIS Controls", exact: true }).click();
  await form.getByRole("textbox", { name: /^Edition/ }).fill("V8-1");
  await form.getByRole("textbox", { name: /^Reference code/ }).fill("4.1");
  await form.getByRole("button", { name: "Save framework reference" }).click();
  await expect(section.getByRole("status").filter({ hasText: "Framework reference saved." })).toBeVisible();
  const list = section.getByRole("list", { name: "Control framework references", exact: true });
  const current = list.getByRole("listitem").filter({ hasText: "CIS Controls" });
  await expect(current).toContainText("Control revision 3");
  await expect(current).toContainText("Edition v8-1");
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Control revision 1");
  expect(writes.map(({ expectedRevision }) => expectedRevision)).toEqual([2, 3]);
  expect(revisionReads).toBe(1);
});

test("rejects an invalid successful receipt and an unreadable older page without retaining displayed citations", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(referencesPath, (route) => {
    if (route.request().method() === "POST") {
      const input: Attach = route.request().postDataJSON();
      return route.fulfill({ status: 201, json: { access: operator, reference: { ...saved(input, "31"), mappedByMemberId: "unexpected-operator" } } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    return before
      ? route.fulfill({ status: 200, body: "<p>Unexpected body</p>", contentType: "text/html" })
      : route.fulfill({ json: { access: operator, references: [replay], nextBefore: replay.id } });
  });

  await page.goto("/?view=controls");
  const section = await openReferences(page);
  await expect(section.getByText(replay.referenceCode, { exact: true })).toBeVisible();
  const form = await addCitation(page, section, "SOC 2", "2017", "cc6.1");
  await form.getByRole("button", { name: "Save framework reference" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
  await expect(section).toHaveCount(0);
  await expect(page.getByText("unexpected-operator")).toHaveCount(0);

  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await section.getByRole("button", { name: "Load older framework references" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
  await expect(section).toHaveCount(0);
});

test("aborts a held control-specific read on selection change and blocks reviewer reads", async ({ page }) => {
  let access: WorkspaceAccess = operator;
  await mockWorkspace(page, () => control, () => access);
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let settles!: () => void;
  const settled = new Promise<void>((resolve) => { settles = resolve; });
  let reads = 0;
  await page.route(referencesPath, async (route) => {
    reads += 1;
    try {
      await held;
      await route.fulfill({ json: { access: operator, references: [replay], nextBefore: null } });
    } catch {
      // Control replacement can cancel the browser fetch.
    } finally {
      settles();
    }
  });

  await page.goto("/?view=controls");
  const request = page.waitForRequest(referencesPath);
  const section = await openReferences(page);
  try {
    await request;
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await page.getByRole("link", { name: other.title, exact: true }).click();
    await expect(section).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect(page.getByText(replay.referenceCode, { exact: true })).toHaveCount(0);
  const operatorReads = reads;
  access = { ...operator, role: "reviewer" };
  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Mappings", exact: true })).toHaveCount(0);
  expect(reads).toBe(operatorReads);
});
