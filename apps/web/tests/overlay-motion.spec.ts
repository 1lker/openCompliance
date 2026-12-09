import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";

type Policy = components["schemas"]["PolicySummary"];
type PolicyRevision = components["schemas"]["PolicyRevision"];
type Vendor = components["schemas"]["Vendor"];
type Connector = components["schemas"]["ConnectorInventoryItem"];

const priya = person("priya-shah", "Priya Shah");

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};

const control1: Control = {
  id: "12",
  title: "Approve production release jobs",
  objective: "Every production release job receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const policy1: Policy = {
  id: "49",
  title: "Deployment access policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z",
  createdAt: "2026-11-02T08:31:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  ownerMemberId: priya.id,
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02",
  reviewDue: false,
  retiredAt: null,
};

const policyRevision1: PolicyRevision = {
  policyId: "49",
  revision: 1,
  title: policy1.title,
  state: "in_force",
  change: null,
  content: "Purpose.\n\nAccess is reviewed yearly.",
  createdAt: "2026-11-02T08:31:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  submission: { submittedAt: "2026-11-02T08:35:00Z", submittedByMemberId: priya.id, submittedBy: priya },
  review: {
    decision: "approved",
    reason: "Approved.",
    reviewedAt: "2026-11-02T09:12:21Z",
    reviewedByMemberId: priya.id,
    reviewedBy: priya,
    singleOperator: false,
  },
  publication: {
    publishedAt: "2026-11-02T09:12:21Z",
    publishedByMemberId: priya.id,
    publishedBy: priya,
    effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02",
    supersedesRevision: null,
    approvalRecorded: true,
  },
};

const vendor1: Vendor = {
  id: "12",
  name: "Courier Mail",
  service: "Transactional email for receipts",
  ownerMemberId: priya.id,
  owner: priya,
  status: "proposed",
  dataShared: "none",
  processingRole: "processor",
  country: "Ireland",
  contractReference: null,
  contractSignedOn: null,
  dpaReference: null,
  dpaSignedOn: null,
  dpaExemptionReason: null,
  tier: "low",
  tierAnswers: { system_access: "no" },
  tierAssessedOn: "2026-11-02",
  lastReviewedOn: null,
  nextReviewOn: null,
  reviewState: "not_scheduled",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: null,
  approvedByMemberId: null,
  approvedBy: null,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  change: "tiered",
  revision: 2,
  legalEntity: null,
  website: null,
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  createdAt: "2026-11-02T09:00:00Z",
  createdByMemberId: priya.id,
  revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
};

const tiering: components["schemas"]["Tiering"] = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [{
    id: "system_access",
    text: "Does the vendor get access to your systems or networks?",
    source: "ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2",
    options: [{ id: "no", label: "No", tier: "low" }, { id: "yes", label: "Yes", tier: "medium" }],
  }],
  tiers: [{ id: "low", reviewInterval: "yearly", reviewMustExamineOneOf: ["report"], source: "GDPR Art. 28(3)(h)" }],
};

const scopeEntry1: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: priya.id,
  revisedBy: priya,
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-12-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

const githubConnector: Connector = {
  provider: "github",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind/payments-api"],
  secretReference: { source: "file", reference: "/run/secrets/github_app_key" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-03T06:00:00Z",
  lastCompleteRunAt: "2026-12-03T06:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-04T06:00:00Z",
  collectedResource: { resource: "northwind/payments-api", selected: true },
  secretProblem: null,
  actions: { validate: true, changeScope: true, rotateSecret: true },
};

type ExitObservation = {
  kind: "drawer" | "dialog";
  observedExitMotion: boolean;
  keptHeadingDuringExit: boolean;
  keptBodyTextDuringExit: boolean;
  computedDurationMs: number;
  observedEvents: string[];
};

/**
 * Installs a race-free in-page exit observer on an open `<dialog>` after entry animations settle,
 * runs `triggerClose`, waits for the dialog to close completely, and returns what exit motion and
 * retained content ran before dismissal/unmount.
 */
async function observeOverlayExit(
  page: Page,
  dialog: Locator,
  kind: "drawer" | "dialog",
  expectedHeading: string,
  triggerClose: () => Promise<void>,
  expectedBodySnippet?: string,
): Promise<ExitObservation> {
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);

  await dialog.evaluate(
    (el, args) => {
      const target = el as HTMLDialogElement;
      const parseMs = (raw: string): number => {
        let max = 0;
        for (const part of raw.split(",")) {
          const trimmed = part.trim();
          const val = trimmed.endsWith("ms")
            ? Number.parseFloat(trimmed.slice(0, -2))
            : trimmed.endsWith("s")
              ? Number.parseFloat(trimmed.slice(0, -1)) * 1000
              : 0;
          if (Number.isFinite(val) && val > max) max = val;
        }
        return max;
      };

      const record = {
        kind: args.kind,
        observedExitMotion: false,
        keptHeadingDuringExit: false,
        keptBodyTextDuringExit: false,
        computedDurationMs: 0,
        observedEvents: [] as string[],
      };
      (window as unknown as Record<string, unknown>).__ocExitObservation = record;

      const checkContent = () => {
        const heading = target.querySelector("h1, h2, h3")?.textContent?.trim() ?? "";
        if (heading.includes(args.expectedHeading)) {
          record.keptHeadingDuringExit = true;
        }
        const text = target.textContent ?? "";
        if (!args.expectedBodySnippet || text.includes(args.expectedBodySnippet)) {
          record.keptBodyTextDuringExit = true;
        }
      };

      const onTransitionStart = (event: TransitionEvent) => {
        if (event.target !== target || event.propertyName !== "transform") return;
        record.observedExitMotion = true;
        record.observedEvents.push(`transitionstart:${event.propertyName}`);
        const ms = parseMs(getComputedStyle(target).transitionDuration);
        if (ms > record.computedDurationMs) record.computedDurationMs = ms;
        checkContent();
      };

      const onAnimationStart = (event: AnimationEvent) => {
        if (event.target !== target || event.animationName !== "oc-dialog-exit") return;
        record.observedExitMotion = true;
        record.observedEvents.push(`animationstart:${event.animationName}`);
        const ms = parseMs(getComputedStyle(target).animationDuration);
        if (ms > record.computedDurationMs) record.computedDurationMs = ms;
        checkContent();
      };

      target.addEventListener("transitionstart", onTransitionStart);
      target.addEventListener("animationstart", onAnimationStart);

      // Also sample active Web Animations across frames while the dialog stays connected.
      let frames = 0;
      const poll = () => {
        if (!target.isConnected) return;
        for (const animation of target.getAnimations()) {
          if (animation instanceof CSSTransition && animation.transitionProperty === "transform") {
            record.observedExitMotion = true;
            const timing = animation.effect?.getComputedTiming();
            const dur = typeof timing?.duration === "number" ? timing.duration : 0;
            if (dur > record.computedDurationMs) record.computedDurationMs = dur;
            checkContent();
          } else if (animation instanceof CSSAnimation && animation.animationName === "oc-dialog-exit") {
            record.observedExitMotion = true;
            const timing = animation.effect?.getComputedTiming();
            const dur = typeof timing?.duration === "number" ? timing.duration : 0;
            if (dur > record.computedDurationMs) record.computedDurationMs = dur;
            checkContent();
          }
        }
        frames += 1;
        if (frames < 90 && (target.open || target.matches(":popover-open"))) {
          requestAnimationFrame(poll);
        }
      };
      requestAnimationFrame(poll);
    },
    { kind, expectedHeading, expectedBodySnippet },
  );

  await triggerClose();
  await expect(dialog).toHaveCount(0);
  await waitForFiniteAnimations(page);

  const observation = await page.evaluate(
    () => (window as unknown as Record<string, ExitObservation | undefined>).__ocExitObservation,
  );
  if (!observation) {
    throw new Error(`Expected exit observation for ${kind} "${expectedHeading}"`);
  }
  return observation;
}

async function mockSession(page: Page) {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
}

async function mockControls(page: Page) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, controls: [control1], nextBefore: null, hasMore: false, owners: [priya] },
    }));
  await page.route("**/api/controls/*/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control1], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control1.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, assignments: [], nextBefore: null } }));
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        reviews: [],
        nextBefore: null,
        schedule: { intervalMonths: 12, dueOn: "2027-02-01", state: null, revision: 2, intervalMonthsMax: 95_676 },
      },
    }));
}

test.describe("IAN-602 / IAN-251 G-009 overlay motion language", () => {
  test("previously unmounted form drawers (Controls, Vendors, Policies, Program scope) stay mounted through Astryx exit transition", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, tiering, vendors: [vendor1], total: 1, nextBefore: null } }));
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, policies: [policy1], nextBefore: null } }));
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], nextAfter: null } }));
    await page.route("**/api/program/policies/49", (route) =>
      route.fulfill({
        json: {
          access: operator,
          policy: policy1,
          currentRevision: policyRevision1,
          lastPublishedRevision: policyRevision1,
          inForceRevision: policyRevision1,
        },
      }));
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, entries: [scopeEntry1], nextBefore: null } }));

    // 1. Controls -> New control FormDrawer
    await page.goto("/?view=controls");
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const controlDrawer = page.getByRole("dialog", { name: "New control definition", exact: true });
    const controlExit = await observeOverlayExit(
      page,
      controlDrawer,
      "drawer",
      "New control definition",
      () => controlDrawer.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(controlExit.observedExitMotion).toBe(true);
    expect(controlExit.keptHeadingDuringExit).toBe(true);
    expect(controlExit.computedDurationMs).toBeGreaterThanOrEqual(200);

    // 2. Vendors -> Add vendor FormDrawer
    await page.goto("/?view=vendors");
    await page.getByRole("button", { name: "Add vendor", exact: true }).click();
    const vendorDrawer = page.getByRole("dialog", { name: "Add vendor", exact: true });
    const vendorExit = await observeOverlayExit(
      page,
      vendorDrawer,
      "drawer",
      "Add vendor",
      () => page.keyboard.press("Escape"),
    );
    expect(vendorExit.observedExitMotion).toBe(true);
    expect(vendorExit.keptHeadingDuringExit).toBe(true);
    expect(vendorExit.computedDurationMs).toBeGreaterThanOrEqual(200);

    // 3a. Policies -> New policy FormDrawer (PolicyLibrary)
    await page.goto("/policies");
    await page.getByRole("button", { name: "New policy", exact: true }).click();
    const newPolicyDrawer = page.getByRole("dialog", { name: "New policy", exact: true });
    const newPolicyExit = await observeOverlayExit(
      page,
      newPolicyDrawer,
      "drawer",
      "New policy",
      () => newPolicyDrawer.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(newPolicyExit.observedExitMotion).toBe(true);
    expect(newPolicyExit.keptHeadingDuringExit).toBe(true);
    expect(newPolicyExit.computedDurationMs).toBeGreaterThanOrEqual(200);

    // 3b. Policy record -> New draft revision FormDrawer (PolicyRecord)
    await page.goto("/policies?policy=49");
    await page.getByRole("button", { name: "New draft revision", exact: true }).click();
    const policyDrawer = page.getByRole("dialog", { name: "New draft revision", exact: true });
    const policyExit = await observeOverlayExit(
      page,
      policyDrawer,
      "drawer",
      "New draft revision",
      () => policyDrawer.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(policyExit.observedExitMotion).toBe(true);
    expect(policyExit.keptHeadingDuringExit).toBe(true);
    expect(policyExit.computedDurationMs).toBeGreaterThanOrEqual(200);

    // 4. Program scope -> Add scope entry FormDrawer
    await page.goto("/?view=program-scope");
    await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
    const scopeDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
    const scopeExit = await observeOverlayExit(
      page,
      scopeDrawer,
      "drawer",
      "Add scope entry",
      () => scopeDrawer.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(scopeExit.observedExitMotion).toBe(true);
    expect(scopeExit.keptHeadingDuringExit).toBe(true);
    expect(scopeExit.computedDurationMs).toBeGreaterThanOrEqual(200);
  });

  test("FormDrawer discard AlertDialog, standalone FormDialog, and ConfirmDialog animate out with Astryx exit tokens", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/connectors\/inventory$/, (route) =>
      route.fulfill({ json: { access: operator, connectors: [githubConnector] } }));

    // 1. FormDrawer Discard AlertDialog (stays mounted; Keep editing animates out, Discard resets form cleanly)
    await page.goto("/?view=controls");
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "New control definition", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);
    const titleField = drawer.getByRole("textbox").first();
    await titleField.fill("Draft control title");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();

    const discardAlert = page.getByRole("alertdialog", { name: "Discard changes?" });
    const discardExit = await observeOverlayExit(
      page,
      discardAlert,
      "dialog",
      "Discard changes?",
      () => discardAlert.getByRole("button", { name: "Keep editing", exact: true }).click(),
    );
    expect(discardExit.observedExitMotion).toBe(true);
    expect(discardExit.keptHeadingDuringExit).toBe(true);
    expect(discardExit.computedDurationMs).toBeGreaterThanOrEqual(100);
    await expect(drawer).toBeVisible();
    await expect(titleField).toHaveValue("Draft control title");

    // Discard changes closes both overlays cleanly and re-opening resets the form state
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discardAlert).toBeVisible();
    await discardAlert.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    await expect(discardAlert).toHaveCount(0);
    await waitForFiniteAnimations(page);

    await page.getByRole("button", { name: "New control", exact: true }).click();
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("textbox").first()).toHaveValue("");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toHaveCount(0);

    // 2. Standalone FormDialog (BulkReassignOwnerDialog on Controls)
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    await controlsTable.getByRole("checkbox", { name: control1.title }).check();
    await page.getByRole("toolbar", { name: "Selected controls" }).getByRole("button", { name: "Reassign owner", exact: true }).click();
    const bulkDialog = page.getByRole("dialog", { name: "Reassign control owner", exact: true });
    const bulkExit = await observeOverlayExit(
      page,
      bulkDialog,
      "dialog",
      "Reassign control owner",
      () => bulkDialog.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(bulkExit.observedExitMotion).toBe(true);
    expect(bulkExit.keptHeadingDuringExit).toBe(true);
    expect(bulkExit.computedDurationMs).toBeGreaterThanOrEqual(100);

    // 3. Connectors -> Change scope FormDrawer + Disconnect ConfirmDialog
    await page.goto("/?view=connectors");
    await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();

    await page.getByRole("button", { name: "Actions for GitHub" }).click();
    await page.getByRole("menuitem", { name: "Change scope", exact: true }).click();
    const scopeConnectorDrawer = page.getByRole("dialog", { name: "Change scope", exact: true });
    const scopeConnectorExit = await observeOverlayExit(
      page,
      scopeConnectorDrawer,
      "drawer",
      "Change scope",
      () => scopeConnectorDrawer.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(scopeConnectorExit.observedExitMotion).toBe(true);
    expect(scopeConnectorExit.keptHeadingDuringExit).toBe(true);
    expect(scopeConnectorExit.computedDurationMs).toBeGreaterThanOrEqual(200);

    await page.getByRole("button", { name: "Actions for GitHub" }).click();
    await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
    const disconnectAlert = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
    const disconnectExit = await observeOverlayExit(
      page,
      disconnectAlert,
      "dialog",
      "Disconnect GitHub?",
      () => disconnectAlert.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
    expect(disconnectExit.observedExitMotion).toBe(true);
    expect(disconnectExit.keptHeadingDuringExit).toBe(true);
    expect(disconnectExit.computedDurationMs).toBeGreaterThanOrEqual(100);
  });

  test("PeekPanel (ControlPeek and ScopeEntryDetail) keeps heading and body content visible through exit transition and restores focus", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, entries: [scopeEntry1], nextBefore: null } }));
    await page.route(/\/api\/program\/scope\/22\/revisions(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          revisions: [{
            revision: 1,
            name: scopeEntry1.name,
            description: scopeEntry1.description,
            revisedAt: scopeEntry1.revisedAt,
            revisedByMemberId: priya.id,
            revisedBy: priya,
          }],
          nextBefore: null,
        },
      }));
    await page.route(/\/api\/program\/scope\/22(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          entry: scopeEntry1,
          periods: [{
            id: "7",
            inScopeFrom: scopeEntry1.inScopeFrom,
            enteredAt: scopeEntry1.createdAt,
            enteredByMemberId: priya.id,
            enteredBy: priya,
            entryReason: null,
            retiredOn: null,
            retiredAt: null,
            retiredByMemberId: null,
            retiredBy: null,
            retirementReason: null,
          }],
        },
      }));

    // 1. ControlPeek (previously unmounted when URL peek cleared)
    await page.goto("/controls");
    const rowLink = page.getByRole("table", { name: "Control definitions", exact: true })
      .getByRole("link", { name: control1.title, exact: true });
    await rowLink.click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    const controlPeekExit = await observeOverlayExit(
      page,
      controlPeek,
      "drawer",
      control1.title,
      () => page.keyboard.press("Escape"),
      control1.objective,
    );
    expect(controlPeekExit.observedExitMotion).toBe(true);
    expect(controlPeekExit.keptHeadingDuringExit).toBe(true);
    expect(controlPeekExit.keptBodyTextDuringExit).toBe(true);
    expect(controlPeekExit.computedDurationMs).toBeGreaterThanOrEqual(200);
    await expect(rowLink).toBeFocused();

    // 2. ScopeEntryDetail (keeps body content visible instead of flashing blank during exit)
    await page.goto("/?view=program-scope");
    const scopeRowLink = page.getByRole("link", { name: scopeEntry1.name, exact: true });
    await scopeRowLink.click();
    const scopePeek = page.getByRole("dialog", { name: scopeEntry1.name });
    await expect(scopePeek.getByText(scopeEntry1.description).first()).toBeVisible();
    const scopePeekExit = await observeOverlayExit(
      page,
      scopePeek,
      "drawer",
      scopeEntry1.name,
      () => page.keyboard.press("Escape"),
      scopeEntry1.description,
    );
    expect(scopePeekExit.observedExitMotion).toBe(true);
    expect(scopePeekExit.keptHeadingDuringExit).toBe(true);
    expect(scopePeekExit.keptBodyTextDuringExit).toBe(true);
    expect(scopePeekExit.computedDurationMs).toBeGreaterThanOrEqual(200);
    await expect(scopeRowLink).toBeFocused();
  });

  test("IAN-604 panels use wide width for peeks, info panels, and rich forms on desktop, keep default for short forms, and switch to full width below 640 px", { tag: "@narrow" }, async ({ page }) => {
    const viewportWidth = page.viewportSize()?.width ?? 1440;
    const isNarrow = viewportWidth < 640;

    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/connectors\/coverage(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, connectors: [], summary: { connected: 0, total: 0 } } }));
    const shippedPack: components["schemas"]["PackSummary"] = {
      origin: "shipped",
      framework: "iso-iec-27001",
      edition: "2022",
      name: "ISO/IEC 27001",
      sourceNote: "Identifiers only.",
      licenceNote: "Titles are paraphrased.",
      requirementCount: 1,
      mappedRequirementCount: 0,
      active: true,
      activation: { active: true, recordedByMemberId: priya.id, recordedAt: "2026-12-01T00:00:00Z" },
      recorded: null,
    };
    const shippedRequirement: components["schemas"]["Requirement"] = {
      identifier: "A.5.1",
      title: "Policies for information security",
      parent: null,
      description: null,
      state: "no_control",
      controls: [],
      notAdopted: [],
      policies: [],
    };
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, packs: [shippedPack], nextBefore: null } }));
    await mockReadiness(page, operator);
    await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements*", (route) =>
      route.fulfill({
        json: {
          access: operator,
          pack: shippedPack,
          counts: { noControl: 1, mapped: 0 },
          requirements: [shippedRequirement],
          unmappedCitations: [],
        },
      }));
    await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          resolver: "the system resolver",
          domains: [],
          schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" },
          running: false,
          lastRun: { finishedAt: "2026-12-04T10:00:00Z", complete: true },
        },
      }));

    async function assertPanelWidth(panel: Locator, expectedDesktopKind: "wide" | "default") {
      await expect(panel).toBeVisible();
      await waitForFiniteAnimations(page);
      const box = await panel.boundingBox();
      expect(box).not.toBeNull();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow).toBeLessThanOrEqual(1);
      if (isNarrow) {
        expect(box!.width).toBeGreaterThanOrEqual(viewportWidth - 2);
        expect(box!.width).toBeLessThanOrEqual(viewportWidth + 1);
      } else if (expectedDesktopKind === "wide") {
        // Wide panels use max(50%, 40rem): >= 640px at 768px and 720px at 1440px (vs 400px Astryx default).
        expect(box!.width).toBeGreaterThanOrEqual(640);
      } else {
        // Short-field form drawers keep Astryx's 400px default width on desktop.
        expect(box!.width).toBeLessThan(500);
      }
    }

    // 1. PeekPanel (ControlPeek via direct URL so it opens at both desktop and < 640 px)
    await page.goto(`/controls?peek=control:${control1.id}`);
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await assertPanelWidth(controlPeek, "wide");
    await page.keyboard.press("Escape");
    await expect(controlPeek).toHaveCount(0);

    // 2. Wide FormDrawer (New control — 10 fields, pickers, 3 textareas)
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const wideForm = page.getByRole("dialog", { name: "New control definition", exact: true });
    await assertPanelWidth(wideForm, "wide");
    await wideForm.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(wideForm).toHaveCount(0);

    // 3. InfoDrawer (PackLicenceDrawer — Licence note on Frameworks)
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022");
    await page.getByRole("button", { name: "Licence note" }).click();
    const infoDrawer = page.getByRole("dialog", { name: "Licence note" });
    await assertPanelWidth(infoDrawer, "wide");
    await page.keyboard.press("Escape");
    await expect(infoDrawer).toHaveCount(0);

    // 4. Default FormDrawer (Add domain — 3 short fields)
    await page.goto("/email-domains");
    await page.getByRole("button", { name: "Add domain", exact: true }).first().click();
    const defaultForm = page.getByRole("dialog", { name: "Add domain", exact: true });
    await assertPanelWidth(defaultForm, "default");
    await defaultForm.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(defaultForm).toHaveCount(0);
  });
});
