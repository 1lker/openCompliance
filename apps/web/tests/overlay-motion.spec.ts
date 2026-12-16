import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";

type Connector = components["schemas"]["ConnectorInventoryItem"];
type StarterLibrary = components["schemas"]["StarterLibrary"];
type ApiTokenRow = components["schemas"]["ApiTokenRow"];
type CreateApiToken = components["schemas"]["CreateApiToken"];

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

const control2: Control = {
  ...control1,
  id: "13",
  title: "Review production access quarterly",
  objective: "Production access is reviewed every quarter.",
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

const starterLibrary: StarterLibrary = {
  access: operator,
  version: 1,
  name: "Open Compliance starter controls",
  note: "Written by the Open Compliance project.",
  packs: [
    { framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security", active: true },
    { framework: "eu-gdpr", edition: "2016-679", name: "GDPR", active: false },
  ],
  entries: [{
    id: "access-review",
    title: "Periodic access review",
    objective: "System owners review who has access on a schedule.",
    scope: "Every system in program scope.",
    evidenceType: "recurring_manual_evidence",
    reviewInterval: "quarterly",
    evidence: { evidenceCadence: "periodic_manual", evidenceInterval: "quarterly" },
    mappings: [
      { framework: "aicpa-soc2-security", edition: "2017", requirements: ["CC6.2"] },
      { framework: "eu-gdpr", edition: "2016-679", requirements: ["Art. 32"] },
    ],
    status: "available",
    controlId: null,
  }],
  mappingUpdates: [],
};

async function assertPortaledInBody(dialog: Locator) {
  const placement = await dialog.evaluate((el) => ({
    inBody: document.body.contains(el),
    parentTag: el.parentElement?.tagName ?? null,
    htmlChildren: Array.from(document.documentElement.children, (child) => child.tagName),
  }));
  expect(placement.inBody).toBe(true);
  expect(placement.parentTag).not.toBe("HTML");
  expect(placement.htmlChildren).toEqual(["HEAD", "BODY"]);
}

async function assertDialogExitDropsInertnessAndHidesCleanly(
  page: Page,
  dialog: Locator,
  backgroundControl: Locator,
  triggerClose: () => Promise<void>,
) {
  await expect(dialog).toBeVisible();
  await expect(backgroundControl).toBeVisible();
  await waitForFiniteAnimations(page);

  const dialogHandle = await dialog.elementHandle();
  const bgHandle = await backgroundControl.elementHandle();
  if (!dialogHandle || !bgHandle) {
    throw new Error("Expected dialog and background control handles");
  }

  try {
    await page.evaluate(({ dlgEl, bgEl }) => {
      const dlg = dlgEl as HTMLDialogElement;
      const bg = bgEl as HTMLElement;
      const origRemoveAttribute = dlg.removeAttribute.bind(dlg);
      const isPopoverOpen = (): boolean => {
        try {
          return dlg.matches(":popover-open");
        } catch {
          return false;
        }
      };

      const state = {
        sawClosingAdded: false,
        openModalsAtFrame0: -1,
        backgroundFocusedAtFrame0: false,
        backgroundHitAtFrame0: false,
        sawClosingRemovedSync: false,
        openAtSyncRemoval: true,
        popoverOpenAtSyncRemoval: true,
        sawClosingRemovedViaObserver: false,
        openAtObserverRemoval: true,
        popoverOpenAtObserverRemoval: true,
      };

      dlg.removeAttribute = ((name: string) => {
        if (name === "data-oc-dialog-closing" && dlg.hasAttribute("data-oc-dialog-closing")) {
          state.sawClosingRemovedSync = true;
          state.openAtSyncRemoval = dlg.open;
          state.popoverOpenAtSyncRemoval = isPopoverOpen();
        }
        return origRemoveAttribute(name);
      }) as typeof dlg.removeAttribute;

      const observer = new MutationObserver(() => {
        const closing = dlg.getAttribute("data-oc-dialog-closing");
        if (closing === "true" && !state.sawClosingAdded) {
          state.sawClosingAdded = true;
          state.openModalsAtFrame0 = document.querySelectorAll('dialog[aria-modal="true"][open]').length;
          bg.focus({ preventScroll: true });
          state.backgroundFocusedAtFrame0 = document.activeElement === bg;
          const rect = bg.getBoundingClientRect();
          const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
          state.backgroundHitAtFrame0 = hit !== null && (hit === bg || bg.contains(hit));
        } else if (closing === null && state.sawClosingAdded && !state.sawClosingRemovedViaObserver) {
          state.sawClosingRemovedViaObserver = true;
          state.openAtObserverRemoval = dlg.open;
          state.popoverOpenAtObserverRemoval = isPopoverOpen();
        }
      });
      observer.observe(dlg, { attributes: true, attributeFilter: ["data-oc-dialog-closing"] });

      Object.assign(window, {
        __ocDialogExitContract: state,
        __ocDialogExitContractCleanup: () => {
          observer.disconnect();
          if (Object.hasOwn(dlg, "removeAttribute")) {
            delete (dlg as unknown as Record<string, unknown>).removeAttribute;
          }
        },
      });
    }, { dlgEl: dialogHandle, bgEl: bgHandle });

    await triggerClose();
    await expect(dialog).toHaveCount(0);
    await waitForFiniteAnimations(page);

    const result = await page.evaluate(() => {
      const holder = window as unknown as {
        __ocDialogExitContract?: {
          sawClosingAdded: boolean;
          openModalsAtFrame0: number;
          backgroundFocusedAtFrame0: boolean;
          backgroundHitAtFrame0: boolean;
          sawClosingRemovedSync: boolean;
          openAtSyncRemoval: boolean;
          popoverOpenAtSyncRemoval: boolean;
          sawClosingRemovedViaObserver: boolean;
          openAtObserverRemoval: boolean;
          popoverOpenAtObserverRemoval: boolean;
        };
        __ocDialogExitContractCleanup?: () => void;
      };
      holder.__ocDialogExitContractCleanup?.();
      delete holder.__ocDialogExitContractCleanup;
      return holder.__ocDialogExitContract;
    });

    expect(result).toBeDefined();
    expect(result!.sawClosingAdded).toBe(true);
    expect(result!.openModalsAtFrame0).toBe(0);
    expect(result!.backgroundFocusedAtFrame0).toBe(true);
    expect(result!.backgroundHitAtFrame0).toBe(true);
    expect(result!.sawClosingRemovedSync).toBe(true);
    expect(result!.openAtSyncRemoval).toBe(false);
    expect(result!.popoverOpenAtSyncRemoval).toBe(false);
    expect(result!.sawClosingRemovedViaObserver).toBe(true);
    expect(result!.openAtObserverRemoval).toBe(false);
    expect(result!.popoverOpenAtObserverRemoval).toBe(false);
  } finally {
    await dialogHandle.dispose();
    await bgHandle.dispose();
  }
}

async function assertExitingDrawerNonInteractive(
  page: Page,
  dialog: Locator,
  innerControl: Locator,
  triggerClose: () => Promise<void>,
) {
  await expect(dialog).toBeVisible();
  await expect(innerControl).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect.poll(async () =>
    dialog.evaluate((el) => el.getAnimations().filter((animation) => animation.playState === "running").length),
  ).toBe(0);

  const dialogHandle = await dialog.elementHandle();
  const controlHandle = await innerControl.elementHandle();
  if (!dialogHandle || !controlHandle) {
    throw new Error("Expected drawer and inner control handles");
  }

  try {
    await page.evaluate(({ dlgEl, ctrlEl }) => {
      const dlg = dlgEl as HTMLDialogElement;
      const ctrl = ctrlEl as HTMLElement;
      let resolveReady!: () => void;
      const ready = new Promise<void>((resolve) => {
        resolveReady = resolve;
      });

      const state: {
        snapshot: {
          hasClosingAttr: boolean;
          inert: boolean;
          pointerEvents: string;
          inViewport: boolean;
          hitInsideDialog: boolean;
        } | null;
        dialogClicks: number;
        controlClicks: number;
        ready: Promise<void>;
        liveClickPoint: () => { x: number; y: number } | null;
        cleanup: () => void;
      } = {
        snapshot: null,
        dialogClicks: 0,
        controlClicks: 0,
        ready,
        liveClickPoint: () => {
          const isOpen = dlg.isConnected && (dlg.open || (() => {
            try {
              return dlg.matches(":popover-open");
            } catch {
              return false;
            }
          })());
          if (!isOpen) return null;
          const ctrlRect = ctrl.getBoundingClientRect();
          const cx = ctrlRect.left + ctrlRect.width / 2;
          const cy = ctrlRect.top + ctrlRect.height / 2;
          if (ctrlRect.width > 0 && ctrlRect.height > 0 && cx >= 1 && cx <= window.innerWidth - 1 && cy >= 1 && cy <= window.innerHeight - 1) {
            return { x: cx, y: cy };
          }
          const dlgRect = dlg.getBoundingClientRect();
          if (dlgRect.width > 0 && dlgRect.height > 0 && dlgRect.left < window.innerWidth - 4) {
            return {
              x: Math.max(1, Math.min(dlgRect.left + 32, window.innerWidth - 8)),
              y: Math.max(1, Math.min(dlgRect.top + 80, window.innerHeight - 8)),
            };
          }
          return null;
        },
        cleanup: () => {
          observer.disconnect();
          dlg.removeEventListener("transitionstart", onTransitionStart);
          dlg.removeEventListener("click", onDialogClick, true);
          ctrl.removeEventListener("click", onControlClick, true);
        },
      };

      const onDialogClick = () => {
        state.dialogClicks += 1;
      };
      const onControlClick = () => {
        state.controlClicks += 1;
      };
      dlg.addEventListener("click", onDialogClick, true);
      ctrl.addEventListener("click", onControlClick, true);

      const capture = () => {
        if (state.snapshot !== null) return;
        const rect = ctrl.getBoundingClientRect();
        const cx = rect.left + rect.width / 2;
        const cy = rect.top + rect.height / 2;
        const hit = document.elementFromPoint(cx, cy);
        state.snapshot = {
          hasClosingAttr: dlg.getAttribute("data-oc-drawer-closing") === "true",
          inert: dlg.inert,
          pointerEvents: getComputedStyle(dlg).pointerEvents,
          inViewport: rect.width > 0 && rect.height > 0 && cx >= 0 && cx <= window.innerWidth && cy >= 0 && cy <= window.innerHeight,
          hitInsideDialog: hit !== null && dlg.contains(hit),
        };
        resolveReady();
      };

      const observer = new MutationObserver(() => {
        if (dlg.getAttribute("data-oc-drawer-closing") === "true") {
          capture();
        }
      });
      observer.observe(dlg, { attributes: true, attributeFilter: ["data-oc-drawer-closing"] });

      const onTransitionStart = (event: TransitionEvent) => {
        if (event.target === dlg && event.propertyName === "transform") {
          capture();
        }
      };
      dlg.addEventListener("transitionstart", onTransitionStart);

      Object.assign(window, { __ocExitingDrawerAudit: state });
    }, { dlgEl: dialogHandle, ctrlEl: controlHandle });

    await triggerClose();

    const livePoint = await page.evaluate(async () => {
      const holder = window as unknown as {
        __ocExitingDrawerAudit?: {
          ready: Promise<void>;
          liveClickPoint: () => { x: number; y: number } | null;
        };
      };
      const audit = holder.__ocExitingDrawerAudit;
      if (!audit) return null;
      await Promise.race([audit.ready, new Promise<void>((resolve) => setTimeout(resolve, 500))]);
      return audit.liveClickPoint();
    });

    if (livePoint) {
      await page.mouse.click(livePoint.x, livePoint.y);
    }

    await expect(dialog).toHaveCount(0);
    await waitForFiniteAnimations(page);

    const result = await page.evaluate(() => {
      const holder = window as unknown as {
        __ocExitingDrawerAudit?: {
          snapshot: {
            hasClosingAttr: boolean;
            inert: boolean;
            pointerEvents: string;
            inViewport: boolean;
            hitInsideDialog: boolean;
          } | null;
          dialogClicks: number;
          controlClicks: number;
          cleanup: () => void;
        };
      };
      const audit = holder.__ocExitingDrawerAudit;
      if (!audit) return null;
      audit.cleanup();
      delete holder.__ocExitingDrawerAudit;
      return {
        snapshot: audit.snapshot,
        dialogClicks: audit.dialogClicks,
        controlClicks: audit.controlClicks,
      };
    });

    expect(result).not.toBeNull();
    expect(result!.snapshot).not.toBeNull();
    expect(result!.snapshot!.hasClosingAttr).toBe(true);
    expect(result!.snapshot!.inert).toBe(true);
    expect(result!.snapshot!.pointerEvents).toBe("none");
    expect(result!.snapshot!.inViewport).toBe(true);
    expect(result!.snapshot!.hitInsideDialog).toBe(false);
    expect(result!.dialogClicks).toBe(0);
    expect(result!.controlClicks).toBe(0);
  } finally {
    await dialogHandle.dispose();
    await controlHandle.dispose();
  }
}

async function mockSession(page: Page, reducedMotion: "reduce" | "no-preference" = "reduce") {
  await page.emulateMedia({ reducedMotion });
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
}

async function mockControls(page: Page, controls: Control[] = [control1]) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, controls, nextBefore: null, hasMore: false, owners: controls.length ? [priya] : [] },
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

async function mockShippedFrameworkPack(page: Page) {
  await page.route(/\/api\/connectors\/coverage(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, connectors: [], summary: { connected: 0, total: 0 } } }));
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
}

async function mockProgramScopeEntries(page: Page, entries: ScopeRegisterEntry[]) {
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries, nextBefore: null } }));
  await page.route(/\/api\/program\/scope\/(\d+)\/revisions(?:\?|$)/, (route) => {
    const id = /\/api\/program\/scope\/(\d+)\/revisions/.exec(route.request().url())?.[1];
    const entry = (id && byId.get(id)) || entries[0]!;
    return route.fulfill({
      json: {
        access: operator,
        revisions: [{
          revision: entry.revision,
          name: entry.name,
          description: entry.description,
          revisedAt: entry.revisedAt,
          revisedByMemberId: priya.id,
          revisedBy: priya,
        }],
        nextBefore: null,
      },
    });
  });
  await page.route(/\/api\/program\/scope\/(\d+)(?:\?|$)/, (route) => {
    const id = /\/api\/program\/scope\/(\d+)/.exec(route.request().url())?.[1];
    const entry = (id && byId.get(id)) || entries[0]!;
    return route.fulfill({
      json: {
        access: operator,
        entry,
        periods: [{
          id: entry.latestPeriodId,
          inScopeFrom: entry.inScopeFrom,
          enteredAt: entry.createdAt,
          enteredByMemberId: priya.id,
          enteredBy: priya,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
        firstDayCorrections: [],
      },
    });
  });
}

test.describe("IAN-602 / IAN-251 G-009 overlay motion language", () => {
  test("FormDrawer discard AlertDialog, standalone FormDialog, and ConfirmDialog animate out with Astryx exit tokens", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);

    // FormDrawer Discard AlertDialog: Keep editing keeps typed input; Discard closes both and resets form state.
    await page.goto("/?view=controls");
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "New control", exact: true });
    await expect(drawer).toBeVisible();
    const titleField = drawer.getByRole("textbox").first();
    await titleField.fill("Draft control title");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();

    const discardAlert = page.getByRole("alertdialog", { name: "Discard changes?" });
    await expect(discardAlert).toBeVisible();
    await discardAlert.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discardAlert).toHaveCount(0);
    await expect(drawer).toBeVisible();
    await expect(titleField).toHaveValue("Draft control title");

    // Discard changes closes both overlays cleanly and re-opening resets the form state
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discardAlert).toBeVisible();
    await discardAlert.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    await expect(discardAlert).toHaveCount(0);

    await page.getByRole("button", { name: "New control", exact: true }).click();
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("textbox").first()).toHaveValue("");
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toHaveCount(0);
  });

  test("PeekPanel (ControlPeek and ScopeEntryDetail) keeps heading and body content visible through exit transition and restores focus", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await mockProgramScopeEntries(page, [scopeEntry1]);

    // 1. ControlPeek closes on Escape and restores focus to its row link
    await page.goto("/controls");
    const rowLink = page.getByRole("table", { name: "Control definitions", exact: true })
      .getByRole("link", { name: control1.title, exact: true });
    await rowLink.click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await expect(controlPeek).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(controlPeek).toHaveCount(0);
    await expect(rowLink).toBeFocused();

    // 2. ScopeEntryDetail closes on Escape and restores focus to its row link
    await page.goto("/?view=program-scope");
    const scopeRowLink = page.getByRole("link", { name: scopeEntry1.name, exact: true });
    await scopeRowLink.click();
    const scopePeek = page.getByRole("dialog", { name: scopeEntry1.name });
    await expect(scopePeek.getByText(scopeEntry1.description).first()).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(scopePeek).toHaveCount(0);
    await expect(scopeRowLink).toBeFocused();
  });

  test("InfoDrawer (PackLicenceDrawer) portals inside document.body, keeps content through exit transition, and restores focus", async ({ page }) => {
    await mockSession(page);
    await mockShippedFrameworkPack(page);

    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
    const licenceButton = page.getByRole("button", { name: "Licence note" });
    await licenceButton.click();
    const infoDrawer = page.getByRole("dialog", { name: "Licence note" });
    await expect(infoDrawer).toBeVisible();
    await assertPortaledInBody(infoDrawer);

    await page.keyboard.press("Escape");
    await expect(infoDrawer).toHaveCount(0);
    await expect(licenceButton).toBeFocused();
  });

  test("portaled overlays mount inside document.body and FormDrawer, FormDialog, and ConfirmDialog restore focus on close", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/connectors\/inventory$/, (route) =>
      route.fulfill({ json: { access: operator, connectors: [githubConnector] } }));

    // 1. FormDrawer: portals inside document.body and restores focus to New control
    await page.goto("/controls");
    const newControlButton = page.getByRole("button", { name: "New control", exact: true });
    await newControlButton.click();
    const formDrawer = page.getByRole("dialog", { name: "New control", exact: true });
    await expect(formDrawer).toBeVisible();
    await waitForFiniteAnimations(page);
    await assertPortaledInBody(formDrawer);
    await formDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(formDrawer).toHaveCount(0);
    await expect(newControlButton).toBeFocused();

    // 2. PeekPanel: portals inside document.body
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    await controlsTable.getByRole("link", { name: control1.title, exact: true }).click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await expect(controlPeek).toBeVisible();
    await assertPortaledInBody(controlPeek);
    await page.keyboard.press("Escape");
    await expect(controlPeek).toHaveCount(0);

    // 3. FormDialog (inline, not portaled): restores focus to Reassign owner
    await controlsTable.getByRole("checkbox", { name: control1.title }).check();
    const reassignButton = page.getByRole("toolbar", { name: "Selected controls" })
      .getByRole("button", { name: "Reassign owner", exact: true });
    await reassignButton.click();
    const bulkDialog = page.getByRole("dialog", { name: "Reassign control owner", exact: true });
    await expect(bulkDialog).toBeVisible();
    await waitForFiniteAnimations(page);
    await bulkDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(bulkDialog).toHaveCount(0);
    await expect(reassignButton).toBeFocused();

    // 4. ConfirmDialog: portals inside document.body and restores focus to Actions for GitHub
    await page.goto("/?view=connectors");
    const actionsButton = page.getByRole("button", { name: "Actions for GitHub" });
    await actionsButton.click();
    await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
    const disconnectAlert = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
    await expect(disconnectAlert).toBeVisible();
    await waitForFiniteAnimations(page);
    await assertPortaledInBody(disconnectAlert);
    await disconnectAlert.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(disconnectAlert).toHaveCount(0);
    await expect(actionsButton).toBeFocused();
  });

  test("FormDialog and ConfirmDialog drop modal inertness on frame 0 and hide before clearing data-oc-dialog-closing", async ({ page }) => {
    await mockSession(page, "no-preference");
    await mockControls(page);
    await page.route(/\/api\/connectors\/inventory$/, (route) =>
      route.fulfill({ json: { access: operator, connectors: [githubConnector] } }));

    // 1. FormDialog (Reassign control owner)
    await page.goto("/controls");
    const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
    await controlsTable.getByRole("checkbox", { name: control1.title }).check();
    await page.getByRole("toolbar", { name: "Selected controls" })
      .getByRole("button", { name: "Reassign owner", exact: true }).click();
    const bulkDialog = page.getByRole("dialog", { name: "Reassign control owner", exact: true });
    const newControlButton = page.getByRole("button", { name: "New control", exact: true });
    await assertDialogExitDropsInertnessAndHidesCleanly(
      page,
      bulkDialog,
      newControlButton,
      () => bulkDialog.getByRole("button", { name: "Cancel", exact: true }).click(),
    );

    // 2. ConfirmDialog (Disconnect GitHub?)
    await page.goto("/?view=connectors");
    await page.getByRole("button", { name: "Actions for GitHub" }).click();
    await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
    const disconnectAlert = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
    const validateButton = page.getByRole("button", { name: "Validate GitHub" });
    await assertDialogExitDropsInertnessAndHidesCleanly(
      page,
      disconnectAlert,
      validateButton,
      () => disconnectAlert.getByRole("button", { name: "Cancel", exact: true }).click(),
    );
  });

  test("exiting FormDrawer, InfoDrawer, and PeekPanel stay inert and ignore pointer clicks during slide-out", async ({ page }) => {
    await mockSession(page, "no-preference");
    await mockControls(page);
    await mockShippedFrameworkPack(page);

    // 1. FormDrawer (New control definition)
    await page.goto("/controls");
    await page.getByRole("button", { name: "New control", exact: true }).click();
    const formDrawer = page.getByRole("dialog", { name: "New control", exact: true });
    await assertExitingDrawerNonInteractive(
      page,
      formDrawer,
      formDrawer.getByRole("button", { name: "Save control", exact: true }),
      () => page.keyboard.press("Escape"),
    );

    // 2. InfoDrawer (PackLicenceDrawer)
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
    await page.getByRole("button", { name: "Licence note" }).click();
    const infoDrawer = page.getByRole("dialog", { name: "Licence note" });
    await assertExitingDrawerNonInteractive(
      page,
      infoDrawer,
      infoDrawer.getByRole("button", { name: "Close" }),
      () => page.keyboard.press("Escape"),
    );

    // 3. PeekPanel (ControlPeek)
    await page.goto("/controls");
    await page.getByRole("table", { name: "Control definitions", exact: true })
      .getByRole("link", { name: control1.title, exact: true }).click();
    const controlPeek = page.getByRole("dialog", { name: control1.title });
    await assertExitingDrawerNonInteractive(
      page,
      controlPeek,
      controlPeek.getByRole("link", { name: "Open full record", exact: true }),
      () => page.keyboard.press("Escape"),
    );
    await expect(page).toHaveURL(/\/controls(?:\?|$)/);
  });

  test("chained ControlReviews drawers and MoreMenu ReviewIntervalDialog restore focus to their section controls", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));

    await page.goto(`/controls/${control1.id}?tab=details`);
    const recordReviewButton = page.getByRole("button", { name: "Record review", exact: true });
    await expect(recordReviewButton).toBeVisible();

    // 1. Chained RecordReviewDrawer -> ControlDefinitionForm -> Cancel restores Record review
    await recordReviewButton.click();
    const reviewDrawer = page.getByRole("dialog", { name: "Record review" });
    await expect(reviewDrawer).toBeVisible();
    await waitForFiniteAnimations(page);
    await reviewDrawer.getByRole("radio", { name: /Changed/ }).check();
    await reviewDrawer.getByLabel("Note").fill("Approval rule changed to require two reviewers.");
    await reviewDrawer.getByRole("button", { name: "Continue", exact: true }).click();

    const editDrawer = page.getByRole("dialog", { name: "Edit control", exact: true });
    await expect(editDrawer).toBeVisible();
    await expect(reviewDrawer).toHaveCount(0);
    await waitForFiniteAnimations(page);
    await editDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(editDrawer).toHaveCount(0);
    await expect(recordReviewButton).toBeFocused();

    // 2. More control actions -> Change review interval -> Cancel restores Record review
    await page.getByRole("button", { name: "More control actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Change review interval", exact: true }).click();
    const intervalDialog = page.getByRole("dialog", { name: "Set review interval" });
    await expect(intervalDialog).toBeVisible();
    await waitForFiniteAnimations(page);
    await intervalDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(intervalDialog).toHaveCount(0);
    await expect(recordReviewButton).toBeFocused();
  });

  test("deferred post-close focus lands on Reload control revision after a 409 conflict closes ManualEvidenceForm", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);
    await page.route(/\/api\/controls\/12\/manual-evidence(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      }
      return route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } });
    });

    await page.goto(`/controls/${control1.id}`);
    const itemsSection = page.getByRole("region", { name: "Evidence items", exact: true });
    await expect(itemsSection).toBeVisible();

    await itemsSection.getByRole("button", { name: "Add evidence", exact: true }).click();
    await page.getByRole("menuitem", { name: "Record manual evidence", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Record manual evidence", exact: true });
    await expect(form).toBeVisible();
    await waitForFiniteAnimations(page);

    await form.getByLabel("Evidence title").fill("December access register");
    await form.getByLabel("Evidence date").fill("2026-11-30");
    await form.getByLabel("Document reference").fill("REG-2026-11.pdf");
    await form.getByLabel("File checksum").fill("c".repeat(64));
    await form.getByRole("button", { name: "Save manual evidence", exact: true }).click();

    await expect(form).toHaveCount(0);
    const section = page.getByRole("region", { name: "Manual evidence", exact: true });
    const reloadButton = section.getByRole("button", { name: "Reload control revision", exact: true });
    await expect(reloadButton).toBeVisible();
    await expect(reloadButton).toBeFocused();
  });

  test("nested ActivateFrameworksDialog returns focus inside StarterControlsDrawer on Escape and Cancel, and StarterControlsDrawer exits smoothly", async ({ page }) => {
    await mockSession(page);
    await mockControls(page, []);
    await page.route("**/api/starter-controls", (route) => route.fulfill({ json: starterLibrary }));

    await page.goto("/controls");
    await page.getByRole("button", { name: "Add starter controls", exact: true }).click();
    const starterDrawer = page.getByRole("dialog", { name: "Add starter controls" });
    await expect(starterDrawer).toBeVisible();
    await waitForFiniteAnimations(page);

    const gdprCheckbox = starterDrawer.getByRole("checkbox", { name: "GDPR", exact: true });
    await expect(gdprCheckbox).toBeVisible();
    await gdprCheckbox.check();

    const continueButton = starterDrawer.getByRole("button", { name: "Continue", exact: true });
    await continueButton.click();

    // 1. Escape closes nested ActivateFrameworksDialog, keeps StarterControlsDrawer open, and focuses Continue
    const activateAlert = page.getByRole("alertdialog", { name: /^Activate / });
    await expect(activateAlert).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(activateAlert).toHaveCount(0);
    await expect(starterDrawer).toBeVisible();
    await expect(continueButton).toBeFocused();

    // 2. Cancel closes nested ActivateFrameworksDialog, keeps StarterControlsDrawer open, and focuses Continue
    await continueButton.click();
    await expect(activateAlert).toBeVisible();
    await activateAlert.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(activateAlert).toHaveCount(0);
    await expect(starterDrawer).toBeVisible();
    await expect(continueButton).toBeFocused();

    // 3. Closing StarterControlsDrawer on ControlsScreen closes cleanly
    await gdprCheckbox.uncheck();
    await starterDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(starterDrawer).toHaveCount(0);
  });

  test("kept-mounted PeekPanel mid-exit reopen restores focus to the second row instead of the stale first row", async ({ page }) => {
    await mockSession(page, "no-preference");
    await mockControls(page, [control1, control2]);

    // A register whose peek opens beside its rows, so the second row stays reachable while the first peek slides out.
    await page.goto("/controls");
    const register = page.getByRole("table", { name: "Control definitions", exact: true });
    const rowA = register.getByRole("link", { name: control1.title, exact: true });
    const rowB = register.getByRole("link", { name: control2.title, exact: true });
    await expect(rowA).toBeVisible();
    await expect(rowB).toBeVisible();

    await rowA.focus();
    await rowA.press("Enter");
    const peekA = page.getByRole("dialog", { name: control1.title });
    await expect(peekA).toBeVisible();
    await waitForFiniteAnimations(page);

    // Trigger close on Row A and immediately open Row B mid-exit before the 300ms slide-out finishes.
    await page.keyboard.press("Escape");
    await expect(page.locator('dialog[data-oc-drawer-closing="true"]')).toHaveCount(1);
    await rowB.focus();
    await rowB.press("Enter");

    const peekB = page.getByRole("dialog", { name: control2.title });
    await expect(peekB).toBeVisible();
    await waitForFiniteAnimations(page);

    await page.keyboard.press("Escape");
    await expect(peekB).toHaveCount(0);
    await waitForFiniteAnimations(page);
    await expect(rowB).toBeFocused();
  });

  test("ApiTokensView overlays stay mounted through exit transitions and restore focus", async ({ page }) => {
    await mockSession(page);
    const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
    const existingToken: ApiTokenRow = {
      id: "7",
      name: "Nightly export",
      scopes: ["read_status"],
      allowsChanges: false,
      customRules: [],
      controls: [],
      evidenceRequests: [],
      hint: "oct_1a2b3c4d5e6f7081",
      state: "active",
      createdBy: priya,
      createdAt: "2026-12-01T09:00:00Z",
      expiresAt: "2027-01-01T00:00:00Z",
      lastUsedAt: "2026-12-05T08:30:00Z",
      revokedAt: null,
      revokedBy: null,
    };
    const secret = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;
    let tokens: ApiTokenRow[] = [existingToken];

    await page.route(/\/api\/api-tokens(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as CreateApiToken;
        const created: ApiTokenRow = {
          ...existingToken,
          id: "8",
          name: body.name,
          scopes: body.scopes,
          hint: secret.slice(0, 20),
          createdAt: "2026-12-06T10:00:00Z",
          expiresAt: `${body.expiresOn}T00:00:00Z`,
          lastUsedAt: null,
        };
        tokens = [created, ...tokens];
        return route.fulfill({ json: { access: operator, token: created, value: secret } });
      }
      return route.fulfill({
        json: { access: operator, tokens, nextAfter: null, expiry, requestsPerMinute: 60 },
      });
    });

    await page.goto("/tokens");
    await expect(page.getByRole("table", { name: "API tokens" }).getByText(existingToken.name)).toBeVisible();

    // 1. CreateApiTokenDrawer: Cancel restores focus to Create API token
    const createButton = page.getByRole("button", { name: "Create API token", exact: true });
    await createButton.click();
    const createDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
    await expect(createDrawer).toBeVisible();
    await createDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(createDrawer).toHaveCount(0);
    await expect(createButton).toBeFocused();

    // 2. Revoke ConfirmDialog: Cancel restores focus to the row menu
    const actionsButton = page.getByRole("button", { name: `Actions for ${existingToken.name}`, exact: true });
    await actionsButton.click();
    await page.getByRole("menuitem", { name: "Revoke", exact: true }).click();
    const revokeAlert = page.getByRole("alertdialog", { name: `Revoke ${existingToken.name}?` });
    await expect(revokeAlert).toBeVisible();
    await revokeAlert.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(revokeAlert).toHaveCount(0);
    await expect(actionsButton).toBeFocused();

    // 3. ApiTokenValueDialog: Done restores focus and drops the secret from DOM
    await createButton.click();
    await expect(createDrawer).toBeVisible();
    await createDrawer.getByRole("textbox", { name: /Name/ }).fill("Status dashboard");
    await createDrawer.getByRole("button", { name: "Create API token", exact: true }).click();

    const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
    await expect(valueDialog).toBeVisible();
    await expect(valueDialog.getByText(secret)).toBeVisible();
    await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
    await valueDialog.getByRole("button", { name: "Done", exact: true }).click();
    await expect(valueDialog).toHaveCount(0);
    await expect(createButton).toBeFocused();
    await expect(page.locator("body")).not.toContainText(secret.slice(21));
  });

  test("AboutDialog and GuardedReloadButton ConfirmDialog animate out with retained content via OverlayPresence", async ({ page }) => {
    await mockSession(page);
    await mockControls(page);

    // 1. AboutDialog from the rail account menu closes on Escape.
    await page.goto("/controls");
    await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Administrator, Compliance manager" }).click();
    await page.getByRole("menuitem", { name: "About", exact: true }).click();
    const aboutDialog = page.getByRole("dialog", { name: "About Open Compliance", exact: true });
    await expect(aboutDialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(aboutDialog).toHaveCount(0);

    // 2. GuardedReloadButton's ConfirmDialog closes via Keep editing and returns focus to Retry.
    await page.route(/\/assets\/MembersScreen-[^/]*\.js$|\/routes\/screens\/MembersScreen\.tsx/, (route) =>
      route.abort("internetdisconnected"));
    await page.goto("/settings/members");
    await expect(
      page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "Could not load this view" }) }),
    ).toBeVisible();

    await page.getByRole("main").evaluate((main) => {
      const form = document.createElement("form");
      form.setAttribute("aria-label", "Add member");
      const label = document.createElement("label");
      label.textContent = "Display name ";
      const input = document.createElement("input");
      input.name = "displayName";
      label.appendChild(input);
      form.appendChild(label);
      main.appendChild(form);
    });
    await page.getByRole("textbox", { name: "Display name" }).fill("Daniel Okafor");

    const retryButton = page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
    await retryButton.click();
    const reloadAlert = page.getByRole("alertdialog", { name: "Reload and discard changes?" });
    await expect(reloadAlert).toBeVisible();
    await expect(reloadAlert).toContainText("Add member");
    await reloadAlert.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(reloadAlert).toHaveCount(0);
    await expect(retryButton).toBeFocused();
  });
});
