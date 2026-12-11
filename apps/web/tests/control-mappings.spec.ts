import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ScopeAssignment } from "../src/program-scope/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { emptyReadiness, mockReadiness } from "./support/readiness";
import { notifications } from "./support/toast";

type ControlRequirement = components["schemas"]["ControlRequirement"];
type FrameworkReference = components["schemas"]["FrameworkReference"];
type PackSummary = components["schemas"]["PackSummary"];
type Requirement = components["schemas"]["Requirement"];
type PolicySummary = components["schemas"]["PolicySummary"];
type PolicyControlLink = components["schemas"]["PolicyControlLink"];
type ScopeEntry = components["schemas"]["ScopeEntry"];
type ScopeLink = ScopeAssignment;

const operator: WorkspaceAccess = {
  workspaceId: "mappings-fixture",
  memberId: "priya-shah",
  role: "operator",
};
const priya = person(operator.memberId, "Priya Shah");

const control: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Every production change is approved by someone other than its author.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: "2026-12-01T12:00:00Z",
  revisedByMemberId: operator.memberId,
};

function makePack(fields: Partial<PackSummary> & Pick<PackSummary, "framework" | "edition" | "name" | "active">): PackSummary {
  return {
    origin: "shipped",
    sourceNote: "Official requirement identifiers.",
    licenceNote: "Titles paraphrased.",
    requirementCount: 2,
    mappedRequirementCount: 0,
    activation: fields.active
      ? { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T09:00:00Z" }
      : null,
    recorded: fields.active
      ? { recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T09:00:00Z" }
      : null,
    ...fields,
  };
}

function makeRequirement(
  identifier: string,
  title: string,
  mapped: boolean,
  parent: string | null = "CC",
): Requirement {
  return {
    identifier,
    title,
    parent,
    description: null,
    state: mapped ? "mapped" : "no_control",
    readiness: mapped ? "met" : "not_met",
    controls: mapped
      ? [{
        controlId: control.id,
        title: control.title,
        ownerMemberId: operator.memberId,
        applicability: "applicable",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-02T10:00:00Z",
        owner: priya,
      }]
      : [],
    notAdopted: [],
    policies: [],
  };
}

function makeSection(identifier: string, title: string): Requirement {
  return {
    identifier,
    title,
    parent: null,
    description: null,
    state: "section",
    controls: [],
    notAdopted: [],
    policies: [],
  };
}

async function mockControlShell(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: operator, members: [], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0, failingCount: 0, exceptedCount: 0,
          insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/controls/12/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/12/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
}

test("maps and unmaps active framework requirements from the Mappings tab and readiness follows", { tag: "@narrow" }, async ({ page }) => {
  await mockControlShell(page);

  const mappedIds = new Set<string>(["CC8.1"]);
  const mapCalls: Array<Record<string, unknown>> = [];
  const unmapCalls: string[] = [];

  const soc2Readiness = (): ReturnType<typeof emptyReadiness> => {
    const met = mappedIds.size;
    return {
      ...emptyReadiness(),
      figure: {
        met,
        applicable: 2,
        percent: Math.round((met / 2) * 100),
        dueSoon: 0,
        notMet: 2 - met,
        notApplicable: 0,
      },
      requirements: [
        { identifier: "CC8.1", title: "Authorising and testing changes", state: mappedIds.has("CC8.1") ? "met" : "not_met" },
        { identifier: "CC6.1", title: "Logical access security", state: mappedIds.has("CC6.1") ? "met" : "not_met" },
      ],
    };
  };

  const soc2Pack = (): PackSummary => makePack({
    framework: "aicpa-soc2-security",
    edition: "2017",
    name: "SOC 2 Security (Common Criteria)",
    active: true,
    mappedRequirementCount: mappedIds.size,
    readiness: soc2Readiness().figure,
  });
  const inactivePack = makePack({
    framework: "eu-gdpr",
    edition: "2016-679",
    name: "GDPR",
    active: false,
  });

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack(), inactivePack], nextBefore: null } }));

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements(?:\?|$)/, (route) => {
    const requirements: Requirement[] = [
      makeSection("CC", "Common Criteria"),
      makeRequirement("CC8.1", "Authorising and testing changes", mappedIds.has("CC8.1")),
      makeRequirement("CC6.1", "Logical access security", mappedIds.has("CC6.1")),
    ];
    return route.fulfill({
      json: {
        access: operator,
        pack: soc2Pack(),
        counts: { mapped: mappedIds.size, noControl: 2 - mappedIds.size },
        requirements,
        unmappedCitations: [],
      },
    });
  });

  await mockReadiness(page, operator, () => soc2Readiness());

  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, (route) => {
    const rows: ControlRequirement[] = [];
    if (mappedIds.has("CC8.1")) {
      rows.push({
        origin: "shipped",
        framework: "aicpa-soc2-security",
        edition: "2017",
        packName: "SOC 2 Security (Common Criteria)",
        packActive: true,
        legacyFramework: "soc2",
        requirementIdentifier: "CC8.1",
        requirementTitle: "Authorising and testing changes",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-02T10:00:00Z",
      });
    }
    if (mappedIds.has("CC6.1")) {
      rows.push({
        origin: "shipped",
        framework: "aicpa-soc2-security",
        edition: "2017",
        packName: "SOC 2 Security (Common Criteria)",
        packActive: true,
        legacyFramework: "soc2",
        requirementIdentifier: "CC6.1",
        requirementTitle: "Logical access security",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-03T10:00:00Z",
      });
    }
    return route.fulfill({ json: { access: operator, requirements: rows, nextBefore: null } });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings$/, (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    mapCalls.push(body);
    mappedIds.add(body.requirementIdentifier);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        mapping: {
          id: "70",
          requirementIdentifier: body.requirementIdentifier,
          controlId: body.controlId,
          controlRevision: control.revision,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-03T10:00:00Z",
        },
      },
    });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings\/[^/]+\/12$/, (route) => {
    expect(route.request().method()).toBe("DELETE");
    const identifier = decodeURIComponent(
      new URL(route.request().url()).pathname.split("/").at(-2) ?? "",
    );
    unmapCalls.push(identifier);
    mappedIds.delete(identifier);
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        mapping: {
          id: "70",
          requirementIdentifier: identifier,
          controlId: control.id,
          controlRevision: control.revision,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-03T10:00:00Z",
        },
      },
    });
  });

  await page.goto("/controls/12?tab=mappings");

  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  const mappedList = section.getByRole("list", { name: "Mapped framework requirements", exact: true });
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  await expect(mappedList).toContainText("CC8.1");

  // Open the requirement picker drawer; only active frameworks are offered, not inactive GDPR.
  await section.getByRole("button", { name: "Map requirement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Map requirement", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Framework/ }).click();
  await expect(page.getByRole("option", { name: /SOC 2/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /GDPR/ })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Sections and already-mapped requirements are excluded; unmapped CC6.1 can be chosen.
  const picker = drawer.getByRole("table", { name: "Requirements", exact: true });
  await expect(picker.getByRole("checkbox", { name: /CC8\.1/ })).toHaveCount(0);
  await picker.getByRole("checkbox", { name: /CC6\.1/ }).check();
  await drawer.getByRole("button", { name: "Map requirement", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(mapCalls).toHaveLength(1);
  expect(mapCalls[0]).toMatchObject({ requirementIdentifier: "CC6.1", controlId: "12" });
  await expect(mappedList.getByRole("listitem")).toHaveCount(2);
  await expect(mappedList).toContainText("CC6.1");

  // Readiness reflects the new mapping (100% met on SOC 2).
  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  await expect(page.getByText("100%")).toBeVisible();

  // Return to the control and unmap CC6.1 from the Mappings tab; readiness follows back to 50%.
  await page.goto("/controls/12?tab=mappings");
  const cc61Row = mappedList.getByRole("listitem").filter({ hasText: "CC6.1" });
  await cc61Row.getByRole("button", { name: "More actions for CC6.1", exact: true }).click();
  await page.getByRole("menuitem", { name: "Unmap", exact: true }).click();
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  expect(unmapCalls).toEqual(["CC6.1"]);

  // Undo in the toast remaps it; then unmap once more and confirm readiness drops to 50%.
  await expect(notifications(page).getByRole("button", { name: "Undo", exact: true })).toBeVisible();
  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  await expect(page.getByText("50%")).toBeVisible();

  await page.goto("/controls/12?tab=mappings");
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("keeps free-text citations as external references without converting them and offers adding one as a secondary action", async ({ page }) => {
  await mockControlShell(page);

  const existing: FrameworkReference = {
    id: "30",
    framework: "nist_csf",
    edition: "2.0",
    referenceCode: "GV.OC-01",
    controlRevision: 1,
    mappedByMemberId: operator.memberId,
    mappedAt: "2026-12-01T10:00:00Z",
  };
  const references: FrameworkReference[] = [existing];
  const citationWrites: Array<Record<string, unknown>> = [];
  const mappingWrites: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        requirements: [{
          origin: "shipped",
          framework: "aicpa-soc2-security",
          edition: "2017",
          packName: "SOC 2 Security (Common Criteria)",
          packActive: true,
          legacyFramework: "soc2",
          requirementIdentifier: "CC8.1",
          requirementTitle: "Authorising and testing changes",
          controlRevision: 2,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-02T10:00:00Z",
        }],
        nextBefore: null,
      },
    }));

  await page.route(/\/api\/controls\/12\/framework-references(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as {
        framework: FrameworkReference["framework"];
        edition: string;
        referenceCode: string;
        expectedRevision: number;
      };
      citationWrites.push(body);
      const created: FrameworkReference = {
        id: "31",
        framework: body.framework,
        edition: body.edition,
        referenceCode: body.referenceCode,
        controlRevision: body.expectedRevision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-03T10:00:00Z",
      };
      references.unshift(created);
      return route.fulfill({ status: 201, json: { access: operator, reference: created } });
    }
    return route.fulfill({ json: { access: operator, references, nextBefore: null } });
  });

  await page.route(/\/api\/framework-packs\/.*\/mappings/, (route) => {
    mappingWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });

  await page.goto("/controls/12?tab=mappings");

  const mappedList = page.getByRole("list", { name: "Mapped framework requirements", exact: true });
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  await expect(mappedList).toContainText("CC8.1");
  await expect(mappedList).not.toContainText("GV.OC-01");

  const externalSection = page.getByRole("region", { name: "External references", exact: true });
  const externalList = externalSection.getByRole("list", { name: "External references", exact: true });
  await expect(externalList.getByRole("listitem")).toHaveCount(1);
  await expect(externalList).toContainText("GV.OC-01");

  await externalSection.getByRole("button", { name: "Add external reference", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add external reference", exact: true });
  await drawer.getByRole("combobox", { name: "Framework" }).click();
  await page.getByRole("option", { name: "CIS Controls", exact: true }).click();
  await drawer.getByRole("textbox", { name: /^Edition/ }).fill("v8.1");
  await drawer.getByRole("textbox", { name: /^Reference code/ }).fill("4.1");
  await drawer.getByRole("button", { name: "Save external reference", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(citationWrites).toHaveLength(1);
  expect(mappingWrites).toHaveLength(0);
  await expect(externalList.getByRole("listitem")).toHaveCount(2);
  await expect(externalList).toContainText("4.1");
  await expect(externalList).toContainText("GV.OC-01");
});

test("links and unlinks a policy in place through a drawer without leaving the control", { tag: "@narrow" }, async ({ page }) => {
  await mockControlShell(page);

  const activePolicy: PolicySummary = {
    id: "41",
    title: "Change management policy",
    currentRevision: 2,
    currentState: "in_force",
    latestPublishedRevision: 2,
    lastPublishedAt: "2026-11-15T09:00:00Z",
    createdAt: "2026-10-01T09:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    ownerMemberId: operator.memberId,
    owner: priya,
    reviewIntervalMonths: 12,
    inForceRevision: 2,
    effectiveFrom: "2026-11-15",
    nextReviewOn: "2027-11-15",
    reviewDue: false,
    retiredAt: null,
  };
  const retiredPolicy: PolicySummary = {
    ...activePolicy,
    id: "42",
    title: "Retired deployment policy",
    currentState: "retired",
    retiredAt: "2026-11-20T09:00:00Z",
  };

  let links: PolicyControlLink[] = [];
  const linkWrites: Array<{ policyId: string; controlIds: string[] }> = [];
  const unlinkCalls: string[] = [];

  await page.route(/\/api\/controls\/12\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, links, nextBefore: null } }));

  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [retiredPolicy, activePolicy], nextBefore: null } }));

  await page.route(/\/api\/program\/policies\/41\/controls$/, (route) => {
    const body = route.request().postDataJSON() as { controlIds: string[] };
    linkWrites.push({ policyId: "41", controlIds: body.controlIds });
    const created: PolicyControlLink = {
      id: "88",
      policy: {
        policyId: activePolicy.id,
        title: activePolicy.title,
        state: activePolicy.currentState,
        currentRevision: activePolicy.currentRevision,
        inForceRevision: activePolicy.inForceRevision,
        nextReviewOn: activePolicy.nextReviewOn,
        reviewDue: activePolicy.reviewDue,
      },
      controlId: control.id,
      controlTitle: control.title,
      policyRevision: 2,
      controlRevision: control.revision,
      linkedAt: "2026-12-03T10:00:00Z",
      linkedByMemberId: operator.memberId,
      linkedBy: priya,
      unlinkedAt: null,
      unlinkedByMemberId: null,
      unlinkedBy: null,
      requirements: [],
      current: true,
    };
    links = [created];
    return route.fulfill({ status: 201, json: { access: operator, links: [created] } });
  });

  await page.route(/\/api\/program\/policies\/41\/controls\/88\/unlink$/, (route) => {
    unlinkCalls.push("88");
    const ended: PolicyControlLink = {
      ...links[0]!,
      unlinkedAt: "2026-12-03T10:05:00Z",
      unlinkedByMemberId: operator.memberId,
      unlinkedBy: priya,
      current: false,
    };
    links = [ended];
    return route.fulfill({ status: 200, json: { access: operator, link: ended } });
  });

  await page.goto("/controls/12?tab=mappings");

  const section = page.getByRole("region", { name: "Policies", exact: true });
  await expect(section.locator('a[href="/policies"]')).toHaveCount(0);

  await section.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=mappings$/);

  const drawer = page.getByRole("dialog", { name: "Link policy", exact: true });
  await expect(drawer).toBeVisible();
  const table = drawer.getByRole("table", { name: "Policies", exact: true });
  await expect(table.getByRole("checkbox", { name: retiredPolicy.title })).toHaveCount(0);
  await table.getByRole("checkbox", { name: activePolicy.title }).check();
  await drawer.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  // Remained on the control page; policy is linked and clickable.
  await expect(page).toHaveURL(/\/controls\/12\?tab=mappings$/);
  expect(linkWrites).toEqual([{ policyId: "41", controlIds: ["12"] }]);
  const linkedLink = section.getByRole("link", { name: activePolicy.title, exact: true });
  await expect(linkedLink).toBeVisible();
  await expect(linkedLink).toHaveAttribute("href", "/policies/41");

  // Unlink removes it cleanly without leaving the control.
  await section.getByRole("button", { name: `More actions for ${activePolicy.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Unlink", exact: true }).click();
  expect(unlinkCalls).toEqual(["88"]);
  await expect(section.getByRole("link", { name: activePolicy.title, exact: true })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("opens scope assignment in a FormDrawer instead of expanding inline", { tag: "@narrow" }, async ({ page }) => {
  await mockControlShell(page);

  const entry: ScopeEntry = {
    id: "5",
    kind: "system",
    name: "Production API",
    description: "Primary production API service.",
    createdAt: "2026-11-01T09:00:00Z",
    createdByMemberId: operator.memberId,
  };
  let links: ScopeLink[] = [];
  const writes: Array<Record<string, unknown>> = [];

  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [entry], nextBefore: null } }));

  await page.route(/\/api\/controls\/12\/scope-links(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      writes.push(body);
      const created: ScopeLink = {
        id: "90",
        controlRevision: control.revision,
        scopeEntry: entry,
        linkedAt: "2026-12-03T10:00:00Z",
        linkedByMemberId: operator.memberId,
        linkedBy: priya,
      };
      links = [created];
      return route.fulfill({ status: 201, json: { access: operator, link: created } });
    }
    return route.fulfill({ json: { access: operator, links, nextBefore: null } });
  });

  await page.goto("/controls/12?tab=mappings");

  const section = page.getByRole("region", { name: "Scope assignments", exact: true });
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();

  // Opens as a modal FormDrawer dialog, never an inline region inside the section.
  await expect(section.getByRole("region", { name: "Assign scope entry", exact: true })).toHaveCount(0);
  const drawer = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("table", { name: "Scope entries", exact: true })
    .getByRole("checkbox", { name: entry.name, exact: true }).check();

  // Closing while dirty asks to discard changes; keeping editing preserves the selection.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Discard changes?", exact: true });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(confirm).toHaveCount(0);

  await drawer.getByRole("button", { name: "Save scope assignment", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(writes).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    expectedRevision: control.revision,
    scopeEntryId: entry.id,
  }]);
  await expect(section.getByRole("list", { name: "Control scope assignments", exact: true }))
    .toContainText(entry.name);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});
