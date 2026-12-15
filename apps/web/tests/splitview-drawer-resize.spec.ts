import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { routeChecks } from "./support/checkRoutes";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { discardDialog } from "./support/discard";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";

type PackSummary = components["schemas"]["PackSummary"];
type GapView = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type RecordRetentionStatusResponse = components["schemas"]["RecordRetentionStatusResponse"];
type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const digest = `sha256:${"a".repeat(64)}`;

const failedCheckObservations: Check["observations"] = Array.from({ length: 14 }, (_, index) => {
  const num = String(index + 1).padStart(2, "0");
  return {
    id: `obs-${num}`,
    label: `Pull request approval verification ${num}`,
    source: `github://northwind/dispatch/pull/${400 + index}`,
    recordedAt: `2026-12-03T12:${num}:00Z`,
    detail: `Recorded merge verification ${num} for commit ${num}abc91 showing missing independent reviewer sign-off before deployment to production.`,
  };
});

const failedCheck: Check = {
  id: "check-10",
  title: "Production change approval",
  repository: "northwind/dispatch",
  status: "failed",
  description: "Recorded approval verification for a pull request.",
  rule: "Independent approval must precede the merge.",
  checkedAt: "2026-12-03T13:11:12Z",
  observations: failedCheckObservations,
};

const evidenceChecks: Check[] = Array.from({ length: 24 }, (_, index) => {
  const num = index + 1;
  if (num === 10) return failedCheck;
  const padded = String(num).padStart(2, "0");
  return {
    id: `check-${padded}`,
    title: `Automated compliance check ${padded}`,
    repository: `northwind/service-${padded}`,
    status: num % 3 === 0 ? "failed" : "passed",
    description: `Recorded verification summary for service ${padded}.`,
    rule: "Production repositories must retain verified change records.",
    checkedAt: `2026-12-03T11:${padded}:00Z`,
    observations: [],
  };
});

/** A second check as long as `failedCheck`, so one check's reading-pane offset fits the other. */
const longNextCheck: Check = { ...evidenceChecks[10]!, observations: failedCheckObservations };
const twoLongChecks: Check[] = evidenceChecks.map((check) => (check.id === longNextCheck.id ? longNextCheck : check));

const isoPack: PackSummary = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
  name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.",
  licenceNote: "Titles are paraphrased.",
  requirementCount: 3,
  mappedRequirementCount: 0,
  active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: null,
};

const quarterlyControl: Control = {
  id: "12",
  title: "Quarterly access review",
  objective: "Review production access every quarter.",
  scope: "Production",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 1,
  revisedAt: "2026-12-01T09:00:00Z",
  revisedByMemberId: operator.memberId,
};

const inventoryControl: Control = {
  ...quarterlyControl,
  id: "7",
  title: "Asset inventory review",
  objective: "Review hardware and software asset inventory.",
};

function makeRequirement(
  identifier: string,
  title: string,
  parent: string | null,
  state: Requirement["state"],
  description: string | null = null,
): Requirement {
  return { identifier, title, parent, description, state, controls: [], notAdopted: [], policies: [] };
}

const isoGaps: GapView = {
  access: operator,
  pack: isoPack,
  counts: { noControl: 3, mapped: 0 },
  requirements: [
    makeRequirement("A", "Annex A reference controls", null, "section"),
    makeRequirement("A.5", "Organizational controls", "A", "section"),
    makeRequirement("A.5.9", "Inventory of information and other assets", "A.5", "no_control"),
    makeRequirement(
      "A.5.15",
      "Access control",
      "A.5",
      "no_control",
      "Rules to control physical and logical access to information are established and applied.",
    ),
    makeRequirement("A.6", "People controls", "A", "section"),
    makeRequirement("A.6.1", "Screening", "A.6", "no_control"),
  ],
  unmappedCitations: [],
};

test.beforeEach(async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
});

async function mockEvidenceWorkspace(page: Page) {
  const byId = new Map(evidenceChecks.map((check) => [check.id, check]));
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: evidenceChecks } }));
  await page.route("**/api/checks/*/review", (route) => {
    const match = /\/api\/checks\/([^/]+)\/review/.exec(route.request().url());
    const id = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    const check = byId.get(id) ?? failedCheck;
    const response: ReviewResponse = {
      ...operator,
      checkId: check.id,
      evidenceRevisionDigest: digest,
      evidence: check,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/checks/*/exceptions*", (route) => {
    const match = /\/api\/checks\/([^/]+)\/exceptions/.exec(route.request().url());
    const checkId = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    return route.fulfill({
      json: {
        access: operator,
        checkId,
        evidenceRevisionDigest: digest,
        eligible: true,
        exception: null,
        earlier: [],
      },
    });
  });
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => {
    const match = /\/connector_receipts\/([^/]+)\/status/.exec(route.request().url());
    const recordId = match?.[1] ? decodeURIComponent(match[1]) : failedCheck.id;
    const response: RecordRetentionStatusResponse = {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId,
      retentionDueAt: null,
      tombstonedAt: null,
      blockers: [],
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => {
    const response: CheckRedactionListResponse = {
      access: operator,
      originalDigest: digest,
      redactions: [],
      nextBefore: null,
    };
    return route.fulfill({ json: response });
  });
  await page.route("**/api/documents*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [],
        total: 0,
        nextBefore: null,
        limits: { maxBytes: 8388608, contentTypes: ["application/pdf"] },
      },
    }),
  );
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }),
  );
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [quarterlyControl, inventoryControl], nextBefore: null } }),
  );
}

async function mockFrameworksWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
  await mockConnectorCoverage(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack], nextBefore: null } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) =>
    route.fulfill({ json: isoGaps }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/control-tests", (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [quarterlyControl, inventoryControl], nextBefore: null } }),
  );
}

async function setViewportAndWait(page: Page, size: { width: number; height: number }) {
  const expectCompact = size.width < 1024;
  const expectNarrow = size.width < 640;
  await page.setViewportSize(size);
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 64rem)").matches))
    .toBe(expectCompact);
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 40rem)").matches))
    .toBe(expectNarrow);
  // Wait for React's useIsCompact() media-query subscriber to commit the responsive shell update.
  await expect(page.locator(".workspace-compact-topbar")).toHaveCount(expectCompact ? 1 : 0);
  await waitForFiniteAnimations(page);
}

const DESKTOP = { width: 1440, height: 1000 };
const COMPACT = { width: 768, height: 1024 };

/** Resizes across the 1024 px SplitView breakpoint (`1440 -> 768 -> 1440`), verifying `assertPreserved` at every step. */
async function resizeAcrossSplitBreakpoint(
  page: Page,
  assertPreserved: (viewport: { width: number; height: number }) => Promise<void>,
) {
  const desktop = page.viewportSize() ?? DESKTOP;
  await assertPreserved(desktop);
  await setViewportAndWait(page, COMPACT);
  await assertPreserved(COMPACT);
  await setViewportAndWait(page, desktop);
  await assertPreserved(desktop);
}

/** Resizes strictly across SplitView's 1024 px breakpoint (`1440 -> 768 -> 1440`) after preparing desktop focus state. */
async function resizeAcrossSplit1024(
  page: Page,
  prepareOnDesktop: () => Promise<void>,
  assertOnSplitStep: (viewport: { width: number; height: number }) => Promise<void>,
) {
  const desktop = page.viewportSize() ?? DESKTOP;
  await prepareOnDesktop();
  await assertOnSplitStep(desktop);
  await setViewportAndWait(page, COMPACT);
  await assertOnSplitStep(COMPACT);
  await setViewportAndWait(page, desktop);
  await assertOnSplitStep(desktop);
}

async function expectDirtyClosePrompt(page: Page, drawer: Locator, assertPreserved: () => Promise<void>) {
  const discard = discardDialog(page);

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discard).toBeHidden();
  await assertPreserved();

  await drawer.getByRole("button", { name: "Close", exact: true }).first().click();
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(discard).toBeHidden();
  await expect(drawer).toBeHidden();
}

async function expectSplitResizeControl(page: Page, label: string, width: number) {
  const control = page.getByRole("separator", { name: label, exact: true });
  if (width >= 1024) {
    await expect(control).toBeVisible();
  } else {
    await expect(control).toHaveCount(0);
  }
}

type EvidenceScrollSnapshot = {
  listTop: number;
  listMax: number;
  detailTop: number;
  detailMax: number;
  compactTop: number;
  compactMax: number;
  shellTop: number;
  shellMax: number;
};

async function readEvidenceScroll(page: Page): Promise<EvidenceScrollSnapshot> {
  return page.evaluate(() => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const compact = shell?.querySelector<HTMLElement>(".oc-split-panes") ?? null;
    const list = shell?.querySelector<HTMLElement>(".oc-split-list-pane .astryx-layout-content") ?? null;
    const detail = shell?.querySelector<HTMLElement>('.oc-split-panes > [role="complementary"]') ?? null;
    const maxOf = (el: HTMLElement | null) => (el ? Math.max(0, el.scrollHeight - el.clientHeight) : 0);
    return {
      listTop: list?.scrollTop ?? 0,
      listMax: maxOf(list),
      detailTop: detail?.scrollTop ?? 0,
      detailMax: maxOf(detail),
      compactTop: compact?.scrollTop ?? 0,
      compactMax: maxOf(compact),
      shellTop: shell?.scrollTop ?? 0,
      shellMax: maxOf(shell),
    };
  });
}

async function setEvidenceScroll(
  page: Page,
  targets: { list?: number; detail?: number; compact?: number; shell?: number },
): Promise<EvidenceScrollSnapshot> {
  await page.evaluate((next) => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const compact = shell?.querySelector<HTMLElement>(".oc-split-panes") ?? null;
    const list = shell?.querySelector<HTMLElement>(".oc-split-list-pane .astryx-layout-content") ?? null;
    const detail = shell?.querySelector<HTMLElement>('.oc-split-panes > [role="complementary"]') ?? null;
    if (next.list !== undefined && list) list.scrollTop = next.list;
    if (next.detail !== undefined && detail) detail.scrollTop = next.detail;
    if (next.compact !== undefined && compact) compact.scrollTop = next.compact;
    if (next.shell !== undefined && shell) shell.scrollTop = next.shell;
  }, targets);
  // Wait one animation frame so native scroll events flush to listeners before resizing or navigating.
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  return readEvidenceScroll(page);
}

test(
  "Evidence SplitView preserves drawer input, discard confirmation, list focus, pane scroll positions, and compact Back scroll restoration across 1024 px",
  async ({ page }) => {
    await mockEvidenceWorkspace(page);
    await page.goto("/evidence");

    const selectedCheckLink = page.getByRole("link", { name: `${failedCheck.title} ${failedCheck.repository}`, exact: true });
    await selectedCheckLink.click();
    await expect(page).toHaveURL(new RegExp(`[?&]check=${failedCheck.id}(?:&|$)`));
    await expect(selectedCheckLink).toHaveAttribute("aria-current", "true");

    const detail = page.getByRole("article", { name: failedCheck.title, exact: true });
    const createButton = detail.getByRole("button", { name: "Create redacted copy", exact: true });
    await expect(createButton).toBeVisible();

    const initial = page.viewportSize() ?? DESKTOP;
    const bounds = await readEvidenceScroll(page);
    expect(bounds.listMax).toBeGreaterThan(250);
    expect(bounds.detailMax).toBeGreaterThan(300);

    await createButton.scrollIntoViewIfNeeded();
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
    const afterDetailScroll = await readEvidenceScroll(page);
    const desiredList = Math.min(300, Math.floor(bounds.listMax * 0.6));
    const desiredDetail = afterDetailScroll.detailTop >= 200
      ? afterDetailScroll.detailTop
      : Math.min(500, Math.floor(bounds.detailMax * 0.6));
    const scrolled = await setEvidenceScroll(page, { list: desiredList, detail: desiredDetail });
    const savedListTop = scrolled.listTop;
    const savedDetailTop = scrolled.detailTop;
    expect(savedListTop).toBeGreaterThanOrEqual(200);
    expect(savedDetailTop).toBeGreaterThanOrEqual(200);
    await expect(createButton).toBeInViewport();

    await createButton.click();

    const drawer = page.getByRole("dialog", { name: "Create redacted copy", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);

    const customPaths = "observations.actor, accountEmail";
    const redactionReason = "Mask reviewer email addresses before external sharing.";
    await drawer.getByRole("button", { name: "Other fields to hide", exact: true }).click();
    const customPathsField = drawer.getByRole("textbox", { name: /^Other fields to hide/ });
    const reasonField = drawer.getByRole("textbox", { name: /^Reason/ });
    await customPathsField.fill(customPaths);
    await reasonField.fill(redactionReason);

    const assertDrawerPreserved = async () => {
      await expect(drawer).toBeVisible();
      await expect(customPathsField).toHaveValue(customPaths);
      await expect(reasonField).toHaveValue(redactionReason);
    };

    await resizeAcrossSplitBreakpoint(page, assertDrawerPreserved);
    await expectDirtyClosePrompt(page, drawer, assertDrawerPreserved);

    await expect(createButton).toBeFocused();
    await expect(createButton).toBeInViewport();
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).listTop - savedListTop))
      .toBeLessThanOrEqual(4);
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).detailTop - savedDetailTop))
      .toBeLessThanOrEqual(4);

    // Closing a drawer on the compact side of 1024 px also keeps the returned focus target in view.
    await createButton.click();
    await expect(drawer).toBeVisible();
    await setViewportAndWait(page, COMPACT);
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toBeHidden();
    await expect(createButton).toBeFocused();
    await expect(createButton).toBeInViewport();

    // Compact 768 px scroll survives 768 -> 1440 -> 768 while desktop pane offsets stay intact.
    const compactBounds = await readEvidenceScroll(page);
    expect(compactBounds.compactMax).toBeGreaterThan(300);
    const compactTarget = Math.min(500, Math.floor(compactBounds.compactMax * 0.5));
    const compactScrolled = await setEvidenceScroll(page, { compact: compactTarget });
    expect(compactScrolled.compactTop).toBeGreaterThanOrEqual(250);

    await setViewportAndWait(page, initial);
    await expectSplitResizeControl(page, "Resize selected check", initial.width);
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).listTop - savedListTop))
      .toBeLessThanOrEqual(4);
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).detailTop - savedDetailTop))
      .toBeLessThanOrEqual(4);

    await setViewportAndWait(page, COMPACT);
    await expectSplitResizeControl(page, "Resize selected check", COMPACT.width);
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).compactTop - compactScrolled.compactTop))
      .toBeLessThanOrEqual(4);

    // Compact 768 px vertical scroll is tracked and restored on Browser Back from another Evidence section.
    await page.getByRole("link", { name: "Documents", exact: true }).click();
    await expect(page).toHaveURL(/\/evidence\?section=documents/);
    await expect(page.getByRole("button", { name: "Upload document", exact: true })).toBeVisible();

    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/evidence\\?check=${failedCheck.id}`));
    await expect(page.getByRole("heading", { level: 2, name: failedCheck.title, exact: true })).toBeVisible();
    await expect
      .poll(async () => Math.abs((await readEvidenceScroll(page)).compactTop - compactScrolled.compactTop), {
        timeout: 5000,
      })
      .toBeLessThanOrEqual(4);

    // Beside the list the open check stays selected; below 1024 px the check takes the list's place.
    await setViewportAndWait(page, initial);
    await resizeAcrossSplit1024(
      page,
      async () => {
        await expect(selectedCheckLink).toHaveAttribute("aria-current", "true");
      },
      async ({ width }) => {
        if (width < 1024) {
          await expect(page.getByRole("heading", { level: 2, name: failedCheck.title, exact: true })).toBeVisible();
          await expect(selectedCheckLink).toBeHidden();
        } else {
          await expect(selectedCheckLink).toHaveAttribute("aria-current", "true");
        }
        await expectSplitResizeControl(page, "Resize selected check", width);
      },
    );
  },
);

const LIST_PANE = '.astryx-layout-content[role="main"] .oc-split-list-pane .astryx-layout-content';
const DETAIL_PANE = '.astryx-layout-content[role="main"] .oc-split-panes > [role="complementary"]';

/**
 * Stops the page's virtual clock, installed before navigation, so SplitView's restore frames and
 * timers run only when the test steps them. Rendering, resize observers and responses still run.
 */
async function pauseClock(page: Page) {
  await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
}

/**
 * Stands in for a slow device or a long list: caps the height of a pane's children (`null` lifts
 * the cap), so the pane cannot reach a saved position until they grow back. Returns once a
 * rendering step has reported the new height to resize observers, as SplitView's restore sees it.
 */
async function capPaneContent(page: Page, pane: string, height: number | null) {
  const before = await page.evaluate(({ selector, cap }) => {
    const el = document.querySelector<HTMLElement>(selector);
    if (!el) throw new Error(`${selector} not found`);
    const state = window as unknown as { capObserver?: ResizeObserver; capReports?: number };
    if (!state.capObserver) {
      state.capReports = 0;
      state.capObserver = new ResizeObserver(() => {
        state.capReports = (state.capReports ?? 0) + 1;
      });
    }
    for (const child of Array.from(el.children)) {
      if (!(child instanceof HTMLElement)) continue;
      state.capObserver.observe(child);
      if (cap === null) {
        child.style.removeProperty("max-height");
        child.style.removeProperty("overflow");
      } else {
        child.style.maxHeight = `${cap}px`;
        child.style.overflow = "hidden";
      }
    }
    return state.capReports ?? 0;
  }, { selector: pane, cap: height });
  await expect
    .poll(() => page.evaluate(() => (window as unknown as { capReports?: number }).capReports ?? 0))
    .toBeGreaterThan(before);
}

/**
 * Saves a list offset at 1440 px with focus on the selected check's link, narrows to 768 px, caps
 * the list's rows and pauses the clock, then returns to 1440 px: SplitView is restoring the list
 * and cannot reach its offset yet. Returns the saved offset.
 */
async function startSlowListRestore(page: Page): Promise<number> {
  await page.clock.install();
  await mockEvidenceWorkspace(page);
  await page.goto(`/evidence?check=${failedCheck.id}`);
  await expect(page.getByRole("heading", { level: 2, name: failedCheck.title, exact: true })).toBeVisible();
  await setViewportAndWait(page, DESKTOP);

  const initial = await readEvidenceScroll(page);
  expect(initial.listMax).toBeGreaterThan(200);
  const saved = await setEvidenceScroll(page, { list: Math.min(400, initial.listMax) });
  expect(saved.listTop).toBeGreaterThan(100);
  await page
    .getByRole("link", { name: `${failedCheck.title} ${failedCheck.repository}`, exact: true })
    .evaluate((link: HTMLElement) => link.focus({ preventScroll: true }));

  await setViewportAndWait(page, COMPACT);
  await capPaneContent(page, LIST_PANE, 40);
  await pauseClock(page);
  await setViewportAndWait(page, DESKTOP);
  return saved.listTop;
}

test("SplitView keeps restoring a pane's scroll position for as long as page restoration would while the pane is still loading", async ({ page }) => {
  const saved = await startSlowListRestore(page);

  // The rows come back in steps shorter than the settle time, the last well over a second after
  // the split returned.
  for (let height = 42; height <= 74; height += 2) {
    await capPaneContent(page, LIST_PANE, height);
    await page.clock.runFor(100);
  }
  await capPaneContent(page, LIST_PANE, null);
  await page.clock.runFor(100);

  expect(Math.abs((await readEvidenceScroll(page)).listTop - saved)).toBeLessThanOrEqual(4);
});

for (const { reader, act } of [
  {
    reader: "moves focus with Tab",
    act: async (page: Page) => {
      await page.keyboard.press("Tab");
    },
  },
  {
    reader: "drags across a pane's text",
    act: async (page: Page) => {
      const text = page
        .getByRole("article", { name: failedCheck.title, exact: true })
        .getByText(failedCheck.description, { exact: true });
      const box = await text.boundingBox();
      if (!box) throw new Error("check description not laid out");
      await page.mouse.move(box.x + 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.mouse.move(box.x + box.width - 2, box.y + box.height / 2);
      await page.mouse.up();
    },
  },
  {
    reader: "gets focus back on a control in a pane, as when a drawer closes",
    act: async (page: Page) => {
      await page
        .getByRole("article", { name: failedCheck.title, exact: true })
        .getByRole("button", { name: "Create redacted copy", exact: true })
        .focus();
    },
  },
]) {
  test(`SplitView stops restoring a pane's scroll position once the reader ${reader}`, async ({ page }) => {
    const saved = await startSlowListRestore(page);
    await page.clock.runFor(100);

    await act(page);
    const afterReader = (await readEvidenceScroll(page)).listTop;
    await capPaneContent(page, LIST_PANE, null);
    await page.clock.runFor(500);

    // The rows are back, and the list stays where the reader left it instead of being pulled to
    // the offset saved before the resize.
    const { listTop, listMax } = await readEvidenceScroll(page);
    expect(listMax).toBeGreaterThan(saved);
    expect(Math.abs(listTop - afterReader)).toBeLessThanOrEqual(4);
    expect(Math.abs(listTop - saved)).toBeGreaterThan(100);
  });
}

/**
 * Public demo mode: there is no session to read again when another check opens, so Evidence keeps
 * the split mounted across checks and the tests below hold SplitView's own `detailKey` rule. (A
 * signed-in workspace shows its pending state while it reads the session, which mounts the split
 * anew.)
 */
async function mockEvidenceDemo(page: Page, checks: Check[]) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await routeChecks(page, (route) => route.fulfill({ json: { checks } }));
}

test("SplitView resets detail scroll to the top when another check opens on compact layout or mid-restore", async ({ page }) => {
  await page.clock.install();
  await mockEvidenceDemo(page, twoLongChecks);
  await page.goto(`/evidence?check=${failedCheck.id}`);
  const firstHeading = page.getByRole("heading", { level: 2, name: failedCheck.title, exact: true });
  await expect(firstHeading).toBeVisible();
  await setViewportAndWait(page, DESKTOP);

  // 1. Choosing another check on the compact layout clears the previous check's desktop detail offset.
  const compactBounds = await readEvidenceScroll(page);
  expect(compactBounds.detailMax).toBeGreaterThan(300);
  const compactSaved = await setEvidenceScroll(page, { detail: Math.min(500, Math.floor(compactBounds.detailMax * 0.6)) });
  expect(compactSaved.detailTop).toBeGreaterThan(200);

  await setViewportAndWait(page, COMPACT);
  // On the compact layout the check replaces the list; "Checks" leads back to it.
  await page.getByRole("link", { name: "Checks", exact: true }).click();
  const nextLink = page.getByRole("link", { name: `${longNextCheck.title} ${longNextCheck.repository}`, exact: true });
  await nextLink.click();
  const nextHeading = page.getByRole("heading", { level: 2, name: longNextCheck.title, exact: true });
  await expect(nextHeading).toBeVisible();

  await setViewportAndWait(page, DESKTOP);
  await expect(nextHeading).toBeVisible();
  const afterCompactPick = await readEvidenceScroll(page);
  expect(afterCompactPick.detailMax).toBeGreaterThan(compactSaved.detailTop);
  expect(afterCompactPick.detailTop).toBeLessThanOrEqual(4);

  // 2. Switching checks mid-restore cancels the pending restore and never applies the previous check's position.
  const midBounds = await readEvidenceScroll(page);
  expect(midBounds.detailMax).toBeGreaterThan(300);
  const midSaved = await setEvidenceScroll(page, { detail: Math.min(500, Math.floor(midBounds.detailMax * 0.6)) });
  expect(midSaved.detailTop).toBeGreaterThan(200);
  const firstLink = page.getByRole("link", { name: `${failedCheck.title} ${failedCheck.repository}`, exact: true });

  await setViewportAndWait(page, COMPACT);
  await capPaneContent(page, DETAIL_PANE, 40);
  await pauseClock(page);
  await setViewportAndWait(page, DESKTOP);
  // Focus moves to the first check's link without scrolling, so Enter alone opens it while the restore is pending.
  await firstLink.evaluate((link: HTMLElement) => link.focus({ preventScroll: true }));
  await expect(firstLink).toBeFocused();

  await page.keyboard.press("Enter");
  await expect
    .poll(async () => {
      if (await firstHeading.isVisible()) return true;
      await page.clock.runFor(16);
      return firstHeading.isVisible();
    })
    .toBe(true);
  await page.clock.runFor(500);

  const afterMidRestore = await readEvidenceScroll(page);
  expect(afterMidRestore.detailMax).toBeGreaterThan(midSaved.detailTop);
  expect(afterMidRestore.detailTop).toBeLessThanOrEqual(4);
});

test(
  "Frameworks Map control drawer keeps typed input, discard confirmation, list state, focus, and ResizeHandle state across the 1024 px split breakpoint",
  async ({ page }) => {
    await mockFrameworksWorkspace(page);
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");

    const peopleSection = page.getByRole("treeitem", { name: /A\.6 People controls/ });
    const screeningItem = page.getByRole("treeitem", { name: /A\.6\.1 Screening/ });
    await expect(peopleSection).toHaveAttribute("aria-expanded", "true");
    await expect(screeningItem).toBeVisible();

    // Collapse A.6 so local TreeList expansion state differs from its initial mount default.
    await peopleSection.focus();
    await peopleSection.press("ArrowLeft");
    await expect(peopleSection).toHaveAttribute("aria-expanded", "false");
    await expect(screeningItem).toHaveCount(0);

    const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
    const mapButton = detail.getByRole("button", { name: "Map control", exact: true });
    await mapButton.focus();
    await mapButton.click();

    const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
    await expect(drawer.getByRole("region", { name: "Choose controls" }).getByRole("table")).toBeVisible();
    await waitForFiniteAnimations(page);

    const searchQuery = "Quarterly";
    const searchField = drawer.getByRole("searchbox", { name: "Search controls" });
    await searchField.fill(searchQuery);
    await searchField.press("Enter");
    await expect(drawer.getByRole("checkbox", { name: inventoryControl.title, exact: true })).toHaveCount(0);

    const controlCheckbox = drawer.getByRole("checkbox", { name: quarterlyControl.title, exact: true });
    await controlCheckbox.check();

    const assertDrawerPreserved = async () => {
      await expect(drawer).toBeVisible();
      await expect(searchField).toHaveValue(searchQuery);
      await expect(controlCheckbox).toBeChecked();
    };

    await resizeAcrossSplitBreakpoint(page, assertDrawerPreserved);
    await expectDirtyClosePrompt(page, drawer, assertDrawerPreserved);
    await expect(mapButton).toBeFocused();

    // Verify SplitView embedded kept the list pane mounted (TreeList collapsed state survives 1440 -> 768 -> 1440
    // even while detail replaces the tree below 1024 px) and toggled ResizeHandle.
    await expect(peopleSection).toHaveAttribute("aria-expanded", "false");
    await expect(screeningItem).toHaveCount(0);

    await setViewportAndWait(page, COMPACT);
    await expect(page.getByRole("tree")).toHaveCount(0);
    await expect(page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true })).toBeVisible();
    await expectSplitResizeControl(page, "Resize selected requirement", COMPACT.width);

    await setViewportAndWait(page, DESKTOP);
    await expect(peopleSection).toHaveAttribute("aria-expanded", "false");
    await expect(screeningItem).toHaveCount(0);
    await expectSplitResizeControl(page, "Resize selected requirement", DESKTOP.width);

    // Without a selected requirement, the tree stays visible and keeps search focus across 1024 px.
    await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
    await expect(page.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toHaveCount(0);

    const requirementsSearch = page.getByRole("textbox", { name: "Search requirements", exact: true });
    await resizeAcrossSplit1024(
      page,
      async () => {
        await requirementsSearch.focus();
        await expect(requirementsSearch).toBeFocused();
      },
      async () => {
        await expect(requirementsSearch).toBeFocused();
        await expect(peopleSection).toHaveAttribute("aria-expanded", "false");
        await expect(screeningItem).toHaveCount(0);
      },
    );
  },
);

test(
  "SplitView at 1024 px keeps both panes side by side beside the rail, and collapses out of side-by-side mode once the surface is narrower than both (IAN-723)",
  async ({ page }) => {
    await mockFrameworksWorkspace(page);
    await page.setViewportSize({ width: 1024, height: 900 });
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&requirement=A.5.15");

    const isoNav = page.getByRole("navigation", { name: "ISO/IEC 27001 sections", exact: true });
    await expect(isoNav).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeVisible();

    // Beside the rail at its width, the tree and the selected requirement fit side by side.
    await expect(page.getByRole("separator", { name: "Resize selected requirement", exact: true })).toBeVisible();

    // A surface narrower than LIST_MIN_WIDTH + PANE_MIN_WIDTH (640 px) makes SplitView leave side-by-side mode
    // instead of crushing the tree beside the detail pane.
    await page.setViewportSize({ width: 640, height: 900 });
    await expect(page.getByRole("separator", { name: "Resize selected requirement", exact: true })).toHaveCount(0);
    await expect(page.getByRole("tree")).toHaveCount(0);
    const backLink = page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true });
    await expect(backLink).toBeVisible();
    const detailBox = await page.getByRole("complementary", { name: "Selected requirement" }).boundingBox();
    expect(detailBox?.width ?? 0).toBeGreaterThanOrEqual(320);

    // Returning to the requirement list shows the tree across the full available surface (>= 320 px).
    await backLink.click();
    await expect.poll(() => new URL(page.url()).searchParams.get("requirement")).toBeNull();
    const tree = page.getByRole("tree");
    await expect(tree).toBeVisible();
    const treeBox = await tree.boundingBox();
    expect(treeBox?.width ?? 0).toBeGreaterThanOrEqual(320);

    // At 1440 px, the split widens back into side-by-side mode with both panes at readable widths.
    await page.setViewportSize(DESKTOP);
    await page.getByRole("treeitem", { name: /A\.5\.15 Access control/ }).click();
    await expect(page.getByRole("separator", { name: "Resize selected requirement", exact: true })).toBeVisible();
    const wideTreeBox = await tree.boundingBox();
    const wideDetailBox = await page.getByRole("complementary", { name: "Selected requirement" }).boundingBox();
    expect(wideTreeBox?.width ?? 0).toBeGreaterThanOrEqual(320);
    expect(wideDetailBox?.width ?? 0).toBeGreaterThanOrEqual(320);
  },
);

test(
  "an open requirement replaces the whole requirement list at 360 px, and Back brings the list back with focus on its node (IAN-723)",
  async ({ page }) => {
    await mockFrameworksWorkspace(page);
    await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) =>
      route.fulfill({
        json: {
          ...isoGaps,
          requirements: isoGaps.requirements.map((item) =>
            item.identifier === "A.5.15" ? { ...item, readiness: "not_met" } : item),
        },
      }),
    );
    await page.setViewportSize({ width: 360, height: 800 });
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

    const search = page.getByRole("textbox", { name: "Search requirements", exact: true });
    const node = page.getByRole("treeitem", { name: /A\.5\.15 Access control/ });
    await expect(search).toBeVisible();
    await node.click();

    // The requirement takes the list's place: its heading and status are on screen, and the list's search is gone.
    const detail = page.getByRole("complementary", { name: "Selected requirement" });
    await expect(detail.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeInViewport({ ratio: 1 });
    await expect(detail.getByText("Not met", { exact: true })).toBeInViewport({ ratio: 1 });
    await expect(search).toBeHidden();

    await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
    await expect(search).toBeVisible();
    await expect(node).toBeFocused();
  },
);

test("below 1024 px, returning from a deep-linked requirement to the tree brings its item into view with focus on it", async ({ page }) => {
  // A long tree: the deep-linked requirement sits far below the first screen.
  const many = Array.from({ length: 40 }, (_, index) =>
    makeRequirement(`A.8.${index + 1}`, `Technological control ${index + 1}`, "A.8", "no_control"));
  const longGaps: GapView = {
    ...isoGaps,
    counts: { noControl: isoGaps.counts.noControl + many.length, mapped: 0 },
    requirements: [...isoGaps.requirements, makeRequirement("A.8", "Technological controls", "A", "section"), ...many],
  };
  await mockFrameworksWorkspace(page);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) =>
    route.fulfill({ json: longGaps }),
  );
  await page.setViewportSize(COMPACT);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.38");
  await expect(page.getByRole("heading", { level: 2, name: /A\.8\.38 Technological control 38/ })).toBeVisible();

  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  const item = page.getByRole("treeitem", { name: /A\.8\.38 Technological control 38/ });
  await expect(item).toBeFocused();
  await expect(item).toBeInViewport();
});
