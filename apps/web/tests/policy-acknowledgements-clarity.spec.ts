import { createHash } from "node:crypto";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type Assignment = Schemas["PolicyAcknowledgementAssignment"];
type AudienceGroup = Schemas["PolicyAudienceGroup"];
type DirectoryPerson = Schemas["PolicyDirectoryPerson"];
type RoundSummary = Schemas["PolicyDistributionRoundSummary"];
type RoundRecipient = Schemas["PolicyDistributionRecipient"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const POLICY_ID = "49";
const POLICY_TITLE = "Change approval policy";
const POLICY_CONTENT = "Production changes must be reviewed and approved before release.";

const revDigest = `sha256:${createHash("sha256")
  .update("oc-policy-acknowledgement-v1\0")
  .update(
    `[${JSON.stringify(operator.workspaceId)},${POLICY_ID},1,${JSON.stringify(POLICY_TITLE)},${JSON.stringify(POLICY_CONTENT)}]`,
  )
  .digest("hex")}`;

const inForceRevision: Revision = {
  policyId: POLICY_ID,
  revision: 1,
  title: POLICY_TITLE,
  content: POLICY_CONTENT,
  createdAt: "2026-11-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  state: "in_force",
  change: null,
  submission: {
    submittedAt: "2026-11-01T08:30:00Z",
    submittedByMemberId: operator.memberId,
    submittedBy: person(operator.memberId, "Priya Shah"),
  },
  review: {
    decision: "approved",
    reason: "Approved for distribution.",
    reviewedAt: "2026-11-01T09:00:00Z",
    reviewedByMemberId: "marcus-lee",
    reviewedBy: person("marcus-lee", "Marcus Lee"),
    singleOperator: false,
  },
  publication: {
    publishedAt: "2026-11-01T09:00:00Z",
    publishedByMemberId: "marcus-lee",
    publishedBy: person("marcus-lee", "Marcus Lee"),
    effectiveFrom: "2026-11-01",
    nextReviewOn: null,
    supersedesRevision: null,
    approvalRecorded: true,
  },
};

const policySummary: Policy = {
  id: POLICY_ID,
  title: POLICY_TITLE,
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: inForceRevision.publication!.publishedAt,
  createdAt: "2026-11-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  reviewIntervalMonths: null,
  inForceRevision: 1,
  effectiveFrom: "2026-11-01",
  nextReviewOn: null,
  reviewDue: false,
  retiredAt: null,
};

const engineeringGroup: AudienceGroup = {
  id: "301",
  name: "Engineering",
  description: "Platform and product engineers",
  createdAt: "2026-01-10T09:00:00Z",
  createdByMemberId: operator.memberId,
  memberCount: 1,
  members: [
    {
      personId: "501",
      memberId: "marco-alvarez",
      displayName: "Marco Alvarez",
      email: "marco@northwind.example",
      active: true,
      addedAt: "2026-01-10T09:00:00Z",
    },
  ],
};

const directoryPeople: DirectoryPerson[] = [
  {
    id: "501",
    memberId: "marco-alvarez",
    memberRole: "participant",
    externalRef: "hr-501",
    displayName: "Marco Alvarez",
    email: "marco@northwind.example",
    department: "Engineering",
    active: true,
    joinedOn: "2025-03-01",
    leftOn: null,
    leftAt: null,
    groups: [{ id: engineeringGroup.id, name: engineeringGroup.name }],
    activeWorkspaceExclusion: null,
  },
];

const directAssignment: Assignment = {
  id: "37",
  policyId: POLICY_ID,
  revision: 1,
  title: POLICY_TITLE,
  publishedAt: inForceRevision.publication!.publishedAt,
  recipientMemberId: "marco-alvarez",
  recipient: person("marco-alvarez", "Marco Alvarez"),
  assignedAt: "2026-11-01T09:05:00Z",
  active: true,
  acknowledgedAt: null,
  dueOn: null,
  revisionDigest: revDigest,
  roundNumber: null,
  state: "pending",
};

const roundRecipient: RoundRecipient = {
  id: "901",
  personId: "501",
  memberId: "marco-alvarez",
  displayName: "Marco Alvarez",
  email: "marco@northwind.example",
  sourceKind: "group",
  sourceGroupId: engineeringGroup.id,
  sourceGroupName: engineeringGroup.name,
  addedAt: "2026-11-01T09:05:00Z",
  addedReason: "initial_snapshot",
  dueOn: "2026-11-15",
  assignmentId: "37",
  state: "pending",
  acknowledgedAt: null,
  acknowledgedRevisionDigest: null,
  closedReason: null,
  closedAt: null,
  lastRemindedAt: null,
  reminderCount: 0,
};

const roundSummary: RoundSummary = {
  id: "801",
  policyId: POLICY_ID,
  revision: 1,
  roundNumber: 1,
  trigger: "initial",
  revisionDigest: revDigest,
  dueDays: 14,
  dueOn: "2026-11-15",
  nextRenewalOn: null,
  renewalDue: false,
  issuedAt: "2026-11-01T09:05:00Z",
  issuedByMemberId: operator.memberId,
  issuedBy: person(operator.memberId, "Priya Shah"),
  closedAt: null,
  counts: {
    total: 1,
    requiredTotal: 1,
    acknowledged: 0,
    pending: 1,
    overdue: 0,
    excluded: 0,
    notRequired: 0,
  },
};

const roundDetail: PolicyDistributionRoundDetail = {
  access: operator,
  policyId: POLICY_ID,
  policyTitle: POLICY_TITLE,
  round: roundSummary,
  counts: roundSummary.counts,
  recipients: [roundRecipient],
  nextBefore: null,
  snapshotHistory: [],
  nextHistoryBefore: null,
  snapshotHistoryTotal: 0,
};

async function routePolicyBase(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policy: policySummary,
        currentRevision: inForceRevision,
        lastPublishedRevision: inForceRevision,
        inForceRevision,
      },
    }),
  );
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, groups: [engineeringGroup], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, people: directoryPeople, nextBefore: null } }),
  );
}

async function expectUniqueAccessibleLabels(drawer: Locator) {
  const controls = await drawer.evaluate((root) => {
    const isVisible = (el: Element): boolean => {
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden") return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };
    const normalize = (value: string | null | undefined): string =>
      (value ?? "").replace(/\s+/g, " ").trim();
    const labelForControl = (el: Element): string => {
      const ariaLabel = normalize(el.getAttribute("aria-label"));
      if (ariaLabel) return ariaLabel;
      const labelledBy = el.getAttribute("aria-labelledby");
      if (labelledBy) {
        const parts = labelledBy
          .split(/\s+/)
          .map((id) => normalize(document.getElementById(id)?.textContent))
          .filter(Boolean);
        if (parts.length > 0) return parts.join(" ");
      }
      if (el.id) {
        const direct = root.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (direct) return normalize(direct.textContent);
      }
      const wrapping = el.closest("label");
      if (wrapping) return normalize(wrapping.textContent);
      return "";
    };

    const form = root.querySelector("form") ?? root;
    const candidates = Array.from(
      form.querySelectorAll('input:not([type="hidden"]), textarea, select, button[aria-haspopup="listbox"]'),
    ).filter(isVisible);

    return candidates.map((el) => ({
      tag: el.tagName.toLowerCase(),
      type: el.getAttribute("type"),
      label: labelForControl(el),
      hasForLabel: Boolean(el.id && root.querySelector(`label[for="${CSS.escape(el.id)}"]`)),
    }));
  });

  expect(controls.length).toBeGreaterThanOrEqual(6);
  const labels = controls.map((control) => control.label);
  for (const label of labels) {
    expect(label.length).toBeGreaterThan(0);
  }
  const seen = new Set<string>();
  const duplicates: string[] = [];
  for (const label of labels) {
    if (seen.has(label)) duplicates.push(label);
    seen.add(label);
  }
  expect(duplicates).toEqual([]);

  for (const control of controls) {
    if (control.hasForLabel) {
      await expect(drawer.getByLabel(control.label, { exact: true })).toHaveCount(1);
    }
  }
}

test(
  "acknowledgements section has no second menu with the header's entries",
  { tag: "@narrow" },
  async ({ page }) => {
    await routePolicyBase(page);

    let mode: "direct_only" | "round" = "direct_only";
    await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => {
      const overview: PolicyDistributionOverview =
        mode === "direct_only"
          ? {
              access: operator,
              policyId: POLICY_ID,
              inForceRevision: 1,
              settings: {
                dueDays: null,
                renewalIntervalMonths: null,
                updatedAt: null,
                updatedByMemberId: null,
                updatedBy: null,
              },
              audienceRules: { groups: [], people: [] },
              rounds: [],
              nextBefore: null,
              latestOpenRoundId: null,
              latestOpenCounts: null,
              renewalDueOn: null,
              legacyAssignmentsCount: 1,
              legacyAcknowledgedCount: 0,
            }
          : {
              access: operator,
              policyId: POLICY_ID,
              inForceRevision: 1,
              settings: {
                dueDays: 14,
                renewalIntervalMonths: null,
                updatedAt: null,
                updatedByMemberId: null,
                updatedBy: null,
              },
              audienceRules: { groups: [engineeringGroup], people: [] },
              rounds: [roundSummary],
              nextBefore: null,
              latestOpenRoundId: roundSummary.id,
              latestOpenCounts: roundSummary.counts,
              renewalDueOn: null,
              legacyAssignmentsCount: 0,
              legacyAcknowledgedCount: 0,
            };
      return route.fulfill({ json: overview });
    });
    await page.route(`**/api/program/policies/${POLICY_ID}/revisions/1/acknowledgements*`, (route) =>
      route.fulfill({ json: { access: operator, assignments: [directAssignment], nextBefore: null } }),
    );
    await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds/${roundSummary.id}*`, (route) =>
      route.fulfill({ json: roundDetail }),
    );

    // 1. Direct assignments only: settings live in the page header menu and the section renders no menu at all.
    await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
    const ackRegion = page.getByRole("region", { name: "Acknowledgements", exact: true });
    await expect(ackRegion).toContainText("Marco Alvarez");

    const headerMenuButton = page.getByRole("button", { name: "More policy actions", exact: true });
    await headerMenuButton.click();
    const headerItemsDirect = (await page.getByRole("menuitem").allTextContents()).map((t) => t.trim());
    expect(headerItemsDirect).toEqual(
      expect.arrayContaining(["Distribution settings", "Audience directory & exclusions"]),
    );
    await page.keyboard.press("Escape");

    await expect(ackRegion.getByRole("button", { name: "More acknowledgement actions" })).toHaveCount(0);

    // 2. Active round: section menu holds round-only actions and repeats none of the header menu's entries.
    mode = "round";
    await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
    await expect(ackRegion).toContainText("Marco Alvarez");

    await headerMenuButton.click();
    const headerItemsRound = (await page.getByRole("menuitem").allTextContents()).map((t) => t.trim());
    await page.keyboard.press("Escape");

    const sectionMenuButton = ackRegion.getByRole("button", { name: "More acknowledgement actions", exact: true });
    await expect(sectionMenuButton).toBeVisible();
    await sectionMenuButton.click();
    const sectionItems = (await page.getByRole("menuitem").allTextContents()).map((t) => t.trim());
    await page.keyboard.press("Escape");

    expect(sectionItems.length).toBeGreaterThan(0);
    expect(sectionItems.filter((item) => headerItemsRound.includes(item))).toEqual([]);
  },
);

test("Assign drawer cannot be submitted with neither groups nor people, and submits with either one", async ({
  page,
}) => {
  await routePolicyBase(page);

  const createPayloads: Array<Record<string, unknown>> = [];
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 1,
        settings: {
          dueDays: 14,
          renewalIntervalMonths: null,
          updatedAt: null,
          updatedByMemberId: null,
          updatedBy: null,
        },
        audienceRules: { groups: [], people: [] },
        rounds: [],
        nextBefore: null,
        latestOpenRoundId: null,
        latestOpenCounts: null,
        renewalDueOn: null,
        legacyAssignmentsCount: 1,
        legacyAcknowledgedCount: 0,
      } satisfies PolicyDistributionOverview,
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/revisions/1/acknowledgements*`, (route) =>
    route.fulfill({ json: { access: operator, assignments: [directAssignment], nextBefore: null } }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    if (route.request().method() === "POST") {
      createPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 201, json: roundDetail });
    }
    return route.fallback();
  });
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds/${roundSummary.id}*`, (route) =>
    route.fulfill({ json: roundDetail }),
  );

  await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
  await expect(page.getByRole("region", { name: "Acknowledgements", exact: true })).toContainText("Marco Alvarez");

  // Open drawer with empty audience and valid due window: neither audience field is marked optional and submit is disabled.
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();

  const groupsField = drawer.getByLabel("Audience groups", { exact: true });
  const peopleField = drawer.getByLabel("People", { exact: true });
  await expect(groupsField).toHaveCount(1);
  await expect(peopleField).toHaveCount(1);
  await expect(groupsField).toBeEnabled();

  const submitButton = drawer.getByRole("button", { name: "Assign policy", exact: true });
  await expect(submitButton).toBeDisabled();

  // Group alone enables submit and sends groupIds with empty personIds.
  await groupsField.click();
  await page.getByRole("option", { name: /Engineering/ }).click();
  await page.keyboard.press("Escape");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(drawer).toHaveCount(0);

  expect(createPayloads).toHaveLength(1);
  expect(createPayloads[0]).toMatchObject({
    groupIds: [engineeringGroup.id],
    personIds: [],
  });

  // Reopen drawer: person alone enables submit and sends personIds with empty groupIds.
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(peopleField).toBeEnabled();
  await expect(submitButton).toBeDisabled();

  await peopleField.click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(drawer).toHaveCount(0);

  expect(createPayloads).toHaveLength(2);
  expect(createPayloads[1]).toMatchObject({
    groupIds: [],
    personIds: ["501"],
  });
});

test("each Assign drawer field has one unique accessible label", async ({ page }) => {
  await routePolicyBase(page);

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 1,
        settings: {
          dueDays: null,
          renewalIntervalMonths: null,
          updatedAt: null,
          updatedByMemberId: null,
          updatedBy: null,
        },
        audienceRules: { groups: [], people: [] },
        rounds: [],
        nextBefore: null,
        latestOpenRoundId: null,
        latestOpenCounts: null,
        renewalDueOn: null,
        legacyAssignmentsCount: 1,
        legacyAcknowledgedCount: 0,
      } satisfies PolicyDistributionOverview,
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/revisions/1/acknowledgements*`, (route) =>
    route.fulfill({ json: { access: operator, assignments: [directAssignment], nextBefore: null } }),
  );

  await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
  await expect(page.getByRole("region", { name: "Acknowledgements", exact: true })).toContainText("Marco Alvarez");

  await page.getByRole("button", { name: "Assign", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio").first()).toBeEnabled();

  // Default due-window mode: every visible control has a single unique accessible label.
  await expectUniqueAccessibleLabels(drawer);

  // Switch to specific due-date mode and verify again.
  await drawer.getByRole("radio").nth(1).check();
  await expect(drawer.getByRole("radio").nth(1)).toBeChecked();
  await expectUniqueAccessibleLabels(drawer);
});
