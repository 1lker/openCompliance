import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";

type Attach = components["schemas"]["AttachFrameworkReference"];
type Reference = components["schemas"]["FrameworkReference"];
type Requirement = components["schemas"]["ControlRequirement"];
const operator = { workspaceId: "framework-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const control: Control = {
  id: "12", title: "Review production changes", objective: "Review changes before release.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 2, revisedAt: "2026-12-01T12:00:00Z", revisedByMemberId: operator.memberId,
};
const other = { ...control, id: "13", title: "Verify temporary access" };
const referencesPath = /\/api\/controls\/12\/framework-references(?:\?|$)/;
const requirementsPath = /\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/;
function mapping(fields: Partial<Requirement> & Pick<Requirement, "framework" | "packName" | "edition" | "requirementIdentifier" | "requirementTitle">): Requirement {
  return {
    origin: "shipped", packActive: true, legacyFramework: null, controlRevision: 1,
    mappedByMemberId: "prior-operator", mappedAt: "2026-12-03T20:23:13Z", ...fields,
  };
}
const soc2 = mapping({ framework: "aicpa-soc2-security", packName: "SOC 2 Security (Common Criteria)", edition: "2017",
  legacyFramework: "soc2", requirementIdentifier: "CC6.1", requirementTitle: "Logical access security" });
const iso = mapping({ framework: "iso-iec-27001", packName: "ISO/IEC 27001", edition: "2022",
  legacyFramework: "iso27001", requirementIdentifier: "A.5.17", requirementTitle: "Authentication information" });
const gdpr = mapping({ framework: "eu-gdpr", packName: "GDPR", edition: "2016-679",
  requirementIdentifier: "ART-32", requirementTitle: "Security of processing" });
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
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(requirementsPath, (route) => route.fulfill({ json: { access: access(), requirements: [], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: access(), controls: [current(), other], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => route.fulfill({ json: { access: access(), revisions: [current()], nextBefore: null } }));
  await page.route("**/api/controls/13/revisions*", (route) => route.fulfill({ json: { access: access(), revisions: [other], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) => route.fulfill({ json: { access: access(), links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) => route.fulfill({ json: { access: access(), links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-items*", (route) => route.fulfill({ json: { access: access(), items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) => route.fulfill({ json: { access: access(), version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) => route.fulfill({ json: { access: access(), links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) => route.fulfill({ json: { access: access(), requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) => route.fulfill({ json: { access: access(), evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) => route.fulfill({ json: { access: access(), pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) => route.fulfill({ json: { access: access(), evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: access(), controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
}

async function openMappingsTab(page: Page) {
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  return page.getByRole("region", { name: "Framework requirements", exact: true });
}

async function addCitation(page: Page, section: Locator, framework: string, edition: string, code: string) {
  await section.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add external reference", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Add external reference", exact: true });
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

test("loads citations lazily, retries canonical input, keeps the original mapper and the page on screen on replay", { tag: "@narrow" }, async ({ page }) => {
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

  await page.goto("/controls/12");
  await expect(page.getByRole("heading", { level: 1, name: control.title, exact: true })).toBeVisible();
  expect(cursors).toHaveLength(0);
  const section = await openMappingsTab(page);
  const list = section.getByRole("list", { name: "External references", exact: true });
  await expect(list.getByRole("listitem").filter({ hasText: "NIST CSF" })).toContainText("GV.OC-01");
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Edition 2022");
  await expect(list.getByRole("listitem").filter({ hasText: "NIST CSF" })).toHaveCount(0);
  expect(cursors).toEqual([null, replay.id]);

  const form = await addCitation(page, section, "NIST CSF", " 2.0 ", "https://fixture.invalid/citation");
  const submit = form.getByRole("button", { name: "Save external reference" });
  await submit.click();
  // The check belongs to the reference code, so it shows on that field and not in the form's error banner.
  await expect(form.getByRole("textbox", { name: /^Reference code/ })).toHaveAttribute("aria-invalid", "true");
  await expect(form.getByRole("textbox", { name: /^Edition/ })).not.toHaveAttribute("aria-invalid", "true");
  await expect(form.locator('[role="alert"]:not([data-astryx-modal-live-region])')).toHaveCount(0);
  expect(writes).toHaveLength(0);
  await form.getByRole("textbox", { name: /^Reference code/ }).fill(" gv.oc-01 ");
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save the external reference." })).toBeVisible();
  await form.getByRole("textbox", { name: /^Reference code/ }).fill("GV.OC-01");
  await submit.click();
  await expect(notifications(page).getByText("External reference already recorded.")).toBeVisible();
  // The reference is on the first page: a 200 moves no rows, so the second page stays on screen.
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Edition 2022");
  await expect(list.getByRole("listitem").filter({ hasText: "NIST CSF" })).toHaveCount(0);
  const previous = section.getByRole("button", { name: "Go to previous page" });
  await previous.click();
  const current = list.getByRole("listitem").filter({ hasText: "NIST CSF" });
  await expect(current).toContainText("Edition 2.0");
  // The answer to the write read nothing: only the walk between pages did.
  expect(cursors).toEqual([null, replay.id, null]);
  await expect(list.getByText("another-operator")).toHaveCount(0);
  await expect(current.locator(`time[datetime="${replay.mappedAt}"]`)).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(previous).toBeDisabled();
  await expect(list.getByRole("link")).toHaveCount(0);
  await expect(list).not.toContainText(privateFields.sourceUrl);
  await expect(list).not.toContainText(privateFields.standardText);

  // The first page holds the reference, so the same answer changes the row in place and reads nothing.
  const again = await addCitation(page, section, "NIST CSF", "2.0", "GV.OC-01");
  await again.getByRole("button", { name: "Save external reference" }).click();
  await expect(again).toBeHidden();
  await expect(current).toContainText("Edition 2.0");
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Edition 2022");
  expect(cursors).toEqual([null, replay.id, null, replay.id]);
  expect(writes).toEqual(Array.from({ length: 3 }, () => ({
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRevision: 2,
    framework: "nist_csf", edition: "2.0", referenceCode: "GV.OC-01",
  })));
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("requires explicit reload and re-entry on a changed revision and preserves historical references", async ({ page }) => {
  await mockWorkspace(page);
  const writes: Attach[] = [];
  let revisionReads = 0;
  let result: Reference | undefined;
  await page.unroute("**/api/controls/12/revisions*");
  await page.route("**/api/controls/12/revisions*", (route) => {
    revisionReads += 1;
    const revisions = revisionReads === 1 ? [control] : [{ ...control, revision: 3 }, control];
    return route.fulfill({ json: { access: operator, revisions, nextBefore: null } });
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

  await page.goto("/controls/12?tab=mappings");
  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  let form = await addCitation(page, section, "CIS Controls", "V8-1", "4.1");
  await form.getByRole("button", { name: "Save external reference" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  await expect(form).toHaveCount(0);
  expect(revisionReads).toBe(1);
  await page.getByRole("button", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await section.getByRole("button", { name: "Reload control revision" }).click();
  await section.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add external reference", exact: true }).click();
  form = page.getByRole("dialog", { name: "Add external reference", exact: true });
  await expect(form).toContainText(control.title);
  await expect(form.getByRole("textbox", { name: /^Edition/ })).toBeEmpty();
  await expect(form.getByRole("textbox", { name: /^Reference code/ })).toBeEmpty();
  await form.getByRole("combobox", { name: "Framework" }).click();
  await page.getByRole("option", { name: "CIS Controls", exact: true }).click();
  await form.getByRole("textbox", { name: /^Edition/ }).fill("V8-1");
  await form.getByRole("textbox", { name: /^Reference code/ }).fill("4.1");
  await form.getByRole("button", { name: "Save external reference" }).click();
  await expect(notifications(page).getByText("External reference saved.")).toBeVisible();
  const list = section.getByRole("list", { name: "External references", exact: true });
  const current = list.getByRole("listitem").filter({ hasText: "CIS Controls" });
  await expect(current).toContainText("Edition v8-1");
  await expect(list.getByRole("listitem").filter({ hasText: "ISO/IEC 27001" })).toContainText("Edition 2022");
  expect(writes.map(({ expectedRevision }) => expectedRevision)).toEqual([2, 3]);
  expect(revisionReads).toBe(2);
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

  await page.goto("/controls/12?tab=mappings");
  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  await expect(section.getByText(replay.referenceCode, { exact: true })).toBeVisible();
  const form = await addCitation(page, section, "SOC 2", "2017", "cc6.1");
  await form.getByRole("button", { name: "Save external reference" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable" })).toBeVisible();
  await expect(section).toHaveCount(0);
  await expect(page.getByText("unexpected-operator")).toHaveCount(0);

  await page.goto("/controls/12?tab=mappings");
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable" })).toBeVisible();
  await expect(section).toHaveCount(0);
});

test("aborts a held control-specific read on tab switch and blocks reviewer reads", async ({ page }) => {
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
      // Tab switch can cancel the browser fetch.
    } finally {
      settles();
    }
  });

  await page.goto("/controls/12");
  const request = page.waitForRequest(referencesPath);
  const section = await openMappingsTab(page);
  try {
    await request;
    await page.getByRole("button", { name: "Evidence", exact: true }).click();
    await expect(section).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect(page.getByText(replay.referenceCode, { exact: true })).toHaveCount(0);
  const operatorReads = reads;
  access = { ...operator, role: "reviewer" };
  await page.goto("/controls/12?tab=mappings");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Mappings", exact: true })).toHaveCount(0);
  expect(reads).toBe(operatorReads);
});

test("lists a control mapped only to GDPR, which has no recorded citation", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(requirementsPath, (route) => route.fulfill({ json: { access: operator, requirements: [gdpr], nextBefore: null } }));
  await page.route(referencesPath, (route) => route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));

  await page.goto("/controls/12?tab=mappings");
  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  const list = section.getByRole("group", { name: "Mapped framework requirements", exact: true });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list).toContainText("GDPR");
  const row = list.getByRole("listitem").filter({ hasText: "ART-32" });
  await expect(row).toContainText("Security of processing");
  await expect(row.locator('time[datetime="2026-12-03T20:23:13Z"]')).toBeVisible();
  await expect(section.getByText("No requirements mapped")).toHaveCount(0);
});

test("lists every pack requirement across pages with its framework and shows a recorded citation only once", async ({ page }) => {
  await mockWorkspace(page);
  const custom = mapping({ origin: "custom", framework: "internal-ops", packName: "Internal operations", edition: "2026",
    requirementIdentifier: "OPS-7", requirementTitle: "Operational access review" });
  const retired = mapping({ framework: "iso-iec-27001", packName: "ISO/IEC 27001", edition: "2013", packActive: false,
    legacyFramework: "iso27001", requirementIdentifier: "A.9.4.2", requirementTitle: "Secure log-on procedures" });
  const cursors: Array<string | null> = [];
  await page.route(requirementsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    return route.fulfill({ json: before === null
      ? { access: operator, requirements: [gdpr, soc2, iso], nextBefore: "40" }
      : { access: operator, requirements: [custom, retired], nextBefore: null } });
  });
  // The ISO citation duplicates a mapped requirement; the NIST citation matches no pack.
  const coveredCitation: Reference = { ...historical, id: "21", referenceCode: "A.5.17" };
  await page.route(referencesPath, (route) => route.fulfill({
    json: { access: operator, references: [replay, coveredCitation], nextBefore: null },
  }));

  await page.goto("/controls/12?tab=mappings");
  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  const mappedList = section.getByRole("group", { name: "Mapped framework requirements", exact: true });
  const externalList = section.getByRole("list", { name: "External references", exact: true });
  await expect(mappedList.getByRole("listitem")).toHaveCount(5);
  await expect(externalList.getByRole("listitem")).toHaveCount(1);
  expect(cursors).toEqual([null, "40"]);
  for (const code of ["ART-32", "CC6.1", "A.5.17", "OPS-7", "A.9.4.2"]) {
    await expect(mappedList.getByText(code, { exact: true })).toHaveCount(1);
  }
  await expect(externalList.getByText("GV.OC-01", { exact: true })).toHaveCount(1);
  await expect(section.getByText("A.5.17", { exact: true })).toHaveCount(1);
  await expect(mappedList).toContainText("SOC 2 Security (Common Criteria)");
  await expect(externalList.getByRole("listitem").filter({ hasText: "NIST CSF" })).toContainText("GV.OC-01");

  const custom_ = mappedList.getByRole("listitem").filter({ hasText: "OPS-7" });
  await expect(custom_).toContainText("Custom pack");
  await expect(mappedList.getByRole("listitem").filter({ hasText: "ART-32" })).not.toContainText("Custom pack");

  // A requirement of an active pack opens in the Frameworks view; one of an inactive pack says so and has no link.
  const link = mappedList.getByRole("link", { name: /ART-32/ });
  await expect(link).toHaveAttribute("href", /^\/frameworks\?pack=shipped%2Feu-gdpr%2F2016-679&requirement=ART-32$/);
  const inactive = mappedList.getByRole("listitem").filter({ hasText: "A.9.4.2" });
  await expect(inactive).toContainText("Pack not active");
  await expect(inactive.getByRole("link")).toHaveCount(0);
  await expect(section.getByText("prior-operator")).toHaveCount(0);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("keeps recorded citations when the requirements cannot be read, and retries", async ({ page }) => {
  await mockWorkspace(page);
  let failing = true;
  await page.route(requirementsPath, (route) => failing
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, requirements: [gdpr], nextBefore: null } }));
  await page.route(referencesPath, (route) => route.fulfill({ json: { access: operator, references: [replay], nextBefore: null } }));

  await page.goto("/controls/12?tab=mappings");
  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  const externalList = section.getByRole("list", { name: "External references", exact: true });
  await expect(section.getByRole("alert").filter({ hasText: "Could not load framework requirements" })).toBeVisible();
  await expect(externalList.getByRole("listitem")).toHaveCount(1);
  await expect(externalList).toContainText("GV.OC-01");
  failing = false;
  await section.getByRole("button", { name: "Retry" }).click();
  await expect(section.getByRole("group", { name: "Mapped framework requirements", exact: true }).getByRole("listitem")).toHaveCount(1);
  await expect(externalList.getByRole("listitem")).toHaveCount(1);
  await expect(section.getByRole("alert")).toHaveCount(0);
});

test("a requirement row with no link and no Unmap action is as tall as the linked row with one beside it", async ({ page }) => {
  await mockWorkspace(page);
  const retired = mapping({ framework: "iso-iec-27001", packName: "ISO/IEC 27001", edition: "2013", packActive: false,
    legacyFramework: "iso27001", requirementIdentifier: "A.9.4.2", requirementTitle: "Secure log-on procedures" });
  await page.route(requirementsPath, (route) => route.fulfill({ json: { access: operator, requirements: [gdpr, retired], nextBefore: null } }));
  await page.route(referencesPath, (route) => route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));

  await page.goto("/controls/12?tab=mappings");
  const mapped = page.getByRole("region", { name: "Framework requirements", exact: true })
    .getByRole("group", { name: "Mapped framework requirements", exact: true });
  await expect(mapped.getByRole("listitem")).toHaveCount(2);
  const linked = mapped.getByRole("listitem").filter({ hasText: "ART-32" });
  const plain = mapped.getByRole("listitem").filter({ hasText: "A.9.4.2" });
  await expect(linked.getByRole("link")).toHaveCount(1);
  await expect(linked.getByRole("button", { name: "Unmap ART-32" })).toHaveCount(1);
  await expect(plain.getByRole("link")).toHaveCount(0);
  await expect(plain.getByRole("button")).toHaveCount(0);

  const linkedBox = (await linked.boundingBox())!;
  const plainBox = (await plain.boundingBox())!;
  expect(plainBox.height, "the row with nothing to open is as tall as the linked row").toBeCloseTo(linkedBox.height, 0);
});
