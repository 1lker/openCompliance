import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";

type EmailDomainsState = components["schemas"]["EmailDomains"];
type EmailDomainResult = components["schemas"]["EmailDomainResult"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const control = {
  id: "12",
  title: "Quarterly access review",
  objective: "Confirm timely access reviews.",
  scope: "Production",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-12",
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Priya Shah"),
  revisedAt: "2026-12-01T12:00:00Z",
} satisfies components["schemas"]["Control"];

const scopeEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments and shared production services governed by the compliance program.",
  createdAt: "2026-01-15T10:11:12Z",
  createdByMemberId: "dana-okafor",
  createdBy: person("dana-okafor", "Dana Okafor"),
  revision: 4,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Priya Shah"),
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-01-01",
  retiredOn: null,
  linkedControls: 2,
  linkedRisks: 1,
};

const scopePeriods = [
  {
    id: "7",
    inScopeFrom: "2026-01-01",
    enteredAt: "2026-06-01T10:00:00Z",
    enteredByMemberId: operator.memberId,
    enteredBy: person(operator.memberId, "Priya Shah"),
    entryReason: "Re-entered production scope after platform migration.",
    retiredOn: null,
    retiredAt: null,
    retiredByMemberId: null,
    retiredBy: null,
    retirementReason: null,
  },
  {
    id: "5",
    inScopeFrom: "2025-01-01",
    enteredAt: "2025-01-01T09:00:00Z",
    enteredByMemberId: "dana-okafor",
    enteredBy: person("dana-okafor", "Dana Okafor"),
    entryReason: "Initial FY25 audit scope boundary.",
    retiredOn: "2025-12-31",
    retiredAt: "2025-12-31T18:00:00Z",
    retiredByMemberId: "dana-okafor",
    retiredBy: person("dana-okafor", "Dana Okafor"),
    retirementReason: "Decommissioned legacy cluster before migration.",
  },
];

const scopeFirstDayCorrections = [
  {
    id: "91",
    periodId: "7",
    previousInScopeFrom: "2026-06-01",
    inScopeFrom: "2026-01-01",
    reason: "Recorded after FY26 audit period began covering customer-facing production infrastructure.",
    correctedAt: "2026-12-08T14:00:00Z",
    correctedByMemberId: operator.memberId,
    correctedBy: person(operator.memberId, "Priya Shah"),
  },
];

const scopeRevisions = [4, 3, 2, 1].map((revision) => ({
  revision,
  name: scopeEntry.name,
  description: `Revision ${revision}: Customer-facing production deployments, databases, and shared operational infrastructure included in audit coverage.`,
  revisedAt: `2026-12-0${revision}T10:11:12Z`,
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Priya Shah"),
}));

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function mockControlRoutes(page: Page) {
  await page.route("**/api/controls", (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        version: 1,
        changes: [
          {
            libraryItemId: "access-review-log",
            change: "added",
            shipped: {
              name: "Quarterly access review sign-off",
              description: "Record of manager review for production access.",
              type: "document",
              cadence: "kept_current",
              interval: null,
              providingRole: "Security lead",
              need: "required",
              requiredWhen: null,
              rule: null,
            },
          },
        ],
      },
    }));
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
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
}

async function mockScopeRoutes(page: Page) {
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [scopeEntry], nextBefore: null } }));
  await page.route("**/api/program/scope/22", (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: scopeEntry,
        periods: scopePeriods,
        firstPeriod: scopePeriods[0],
        firstDayCorrections: scopeFirstDayCorrections,
      },
    }));
  await page.route("**/api/program/scope/22/revisions", (route) =>
    route.fulfill({ json: { access: operator, revisions: scopeRevisions, nextBefore: null } }));
}

async function expectActionsResponsive(
  container: Locator,
  buttons: Locator[],
  viewportWidth: number,
  label: string,
) {
  const containerBox = await container.boundingBox();
  expect(containerBox, `${label} actions container box`).not.toBeNull();
  const boxes = await Promise.all(buttons.map((button) => button.boundingBox()));
  for (const [index, box] of boxes.entries()) {
    expect(box, `${label} button[${index}] box`).not.toBeNull();
  }

  if (viewportWidth < 640) {
    for (const [index, box] of boxes.entries()) {
      expect(
        box!.width,
        `${label} button[${index}] fills narrow width (${Math.round(box!.width)} vs ${Math.round(containerBox!.width)})`,
      ).toBeGreaterThanOrEqual(containerBox!.width - 2);
    }
    for (let index = 1; index < boxes.length; index += 1) {
      expect(
        boxes[index]!.y,
        `${label} button[${index}] stacks below button[${index - 1}]`,
      ).toBeGreaterThanOrEqual(boxes[index - 1]!.y + boxes[index - 1]!.height - 1);
    }
  } else {
    for (const [index, box] of boxes.entries()) {
      expect(
        box!.width,
        `${label} button[${index}] stays natural width at ${viewportWidth} px`,
      ).toBeLessThan(containerBox!.width * 0.5);
    }
    if (boxes.length >= 2) {
      expect(Math.abs(boxes[0]!.y - boxes[1]!.y), `${label} buttons share one row at ${viewportWidth} px`).toBeLessThanOrEqual(2);
    }
    const last = boxes[boxes.length - 1]!;
    expect(
      last.x + last.width,
      `${label} last button aligns to end edge at ${viewportWidth} px`,
    ).toBeGreaterThanOrEqual(containerBox!.x + containerBox!.width - 2);
  }
}

async function openAccountArea(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const navDrawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(navDrawer).toBeVisible();
  return navDrawer;
}

async function expectScrollableDrawerKeyboardAccessible(page: Page, dialog: Locator, label: string) {
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id), `${label} a11y violations`).toEqual([]);

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth < 640) {
    await expect.poll(async () => dialog.evaluate((root) => {
      const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
        const cs = getComputedStyle(el);
        return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
      });
      if (!scrollable) return null;
      return {
        overflows: scrollable.scrollHeight > scrollable.clientHeight,
        tabindex: scrollable.getAttribute("tabindex"),
      };
    }), { message: `${label} scrollable region must carry tabindex=0` }).toEqual({
      overflows: true,
      tabindex: "0",
    });

    // Reach the scrollable body using Tab from inside the drawer and scroll it with the keyboard.
    let reached = false;
    for (let step = 0; step < 12; step += 1) {
      const isFocused = await dialog.evaluate((root) => {
        const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
          const cs = getComputedStyle(el);
          return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
        });
        return scrollable !== undefined && document.activeElement === scrollable;
      });
      if (isFocused) {
        reached = true;
        break;
      }
      await page.keyboard.press("Tab");
    }
    expect(reached, `${label} scroll region is reachable by Tab`).toBe(true);
    const readScrollTop = () => dialog.evaluate((root) => {
      const scrollable = Array.from(root.querySelectorAll<HTMLElement>("*")).find((el) => {
        const cs = getComputedStyle(el);
        return /auto|scroll/.test(cs.overflowY) && el.scrollHeight > el.clientHeight;
      });
      return scrollable?.scrollTop ?? 0;
    });
    expect(await readScrollTop()).toBe(0);
    await page.keyboard.press("PageDown");
    await expect.poll(readScrollTop, { message: `${label} scrollTop moves after PageDown` }).toBeGreaterThan(0);
  }
}

test("region, form drawer, peek panel, and dialog actions are full width below 640 px and stay natural width from 640 px up", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  await mockSession(page);
  await mockControlRoutes(page);
  await mockScopeRoutes(page);

  // 1. Region actions on a control record page (single-button and two-button regions).
  await page.goto("/controls/12");
  const evidenceRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const reviewButton = evidenceRegion.getByRole("button", { name: "Review items", exact: true });
  const addItemButton = evidenceRegion.getByRole("button", { name: "Add item", exact: true });
  await expect(reviewButton).toBeVisible();
  await expect(addItemButton).toBeVisible();
  await expectActionsResponsive(
    evidenceRegion,
    [reviewButton, addItemButton],
    viewportWidth,
    "Two-button Region",
  );

  const pinnedRegion = page.getByRole("region", { name: "Pinned documents", exact: true });
  const pinButton = pinnedRegion.getByRole("button", { name: "Pin document", exact: true });
  await expect(pinButton).toBeVisible();
  await expectActionsResponsive(
    pinnedRegion,
    [pinButton],
    viewportWidth,
    "Single-button Region",
  );

  // 2. FormDrawer footer (Add scope entry).
  await page.goto("/program-scope");
  await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
  const formDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(formDrawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    formDrawer.locator(".oc-actions"),
    [
      formDrawer.getByRole("button", { name: "Cancel", exact: true }),
      formDrawer.getByRole("button", { name: "Save scope entry", exact: true }),
    ],
    viewportWidth,
    "FormDrawer",
  );
  await formDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(formDrawer).toBeHidden();

  // 3. PeekPanel footer (ScopeEntryDetail) and FormDialog footer (Correct first day in scope).
  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expect(peek).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    peek.locator(".oc-actions"),
    [peek.getByRole("button", { name: "Edit", exact: true })],
    viewportWidth,
    "PeekPanel",
  );

  await peek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  const formDialog = page.getByRole("dialog", { name: "Correct first day in scope" });
  await expect(formDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    formDialog.locator(".oc-actions"),
    [
      formDialog.getByRole("button", { name: "Cancel", exact: true }),
      formDialog.getByRole("button", { name: "Save correction", exact: true }),
    ],
    viewportWidth,
    "FormDialog",
  );
  await formDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(formDialog).toBeHidden();
  await peek.getByRole("button", { name: "Close", exact: true }).click();
  await expect(peek).toBeHidden();

  // 4. InfoDialog footer (About Open Compliance).
  const accountArea = await openAccountArea(page);
  await accountArea.getByRole("button", { name: "Operator", exact: true }).click();
  await page.getByRole("menuitem", { name: "About", exact: true }).click();
  const infoDialog = page.getByRole("dialog", { name: "About Open Compliance" });
  await expect(infoDialog).toBeVisible();
  await waitForFiniteAnimations(page);
  await expectActionsResponsive(
    infoDialog.locator(".oc-actions"),
    [infoDialog.getByRole("button", { name: "Close", exact: true })],
    viewportWidth,
    "InfoDialog",
  );

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("Pin document shows every long version option in full at 360 px without cutting text", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const viewportWidth = page.viewportSize()?.width ?? 1440;
  const longTitle = "Quarterly privileged access review register for production systems (Q4 2026)";
  const tokenPrimary = "Quarterly access review automation script (EU production primary)";
  const tokenSecondary = "Quarterly access review automation script (EU production secondary)";
  const limits = { maxBytes: 8388608, contentTypes: ["application/pdf"] };

  await mockSession(page);
  await mockControlRoutes(page);
  await page.route((url) => url.pathname === "/api/documents", (route) =>
    route.fulfill({
      json: {
        access: operator,
        documents: [{ id: "7", title: longTitle }],
        total: 1,
        nextBefore: null,
        limits,
      },
    }));
  await page.route((url) => url.pathname === "/api/documents/7", (route) =>
    route.fulfill({
      json: {
        access: operator,
        document: { id: "7", title: longTitle },
        limits,
        nextBefore: null,
        versions: [
          {
            version: 2,
            digest: `sha256:${"a7".repeat(32)}`,
            sizeBytes: 50211,
            contentType: "application/pdf",
            fileName: "access-review-q4-v2.pdf",
            uploadedByMemberId: operator.memberId,
            uploadedAt: "2026-11-02T08:00:00Z",
            uploadedThrough: tokenPrimary,
          },
          {
            version: 1,
            digest: `sha256:${"4e".repeat(32)}`,
            sizeBytes: 48213,
            contentType: "application/pdf",
            fileName: "access-review-q4-v1.pdf",
            uploadedByMemberId: operator.memberId,
            uploadedAt: "2026-10-02T08:15:00Z",
            uploadedThrough: tokenSecondary,
          },
        ],
      },
    }));

  await page.goto("/controls/12");
  await page.getByRole("button", { name: "Pin document", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Pin document" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);

  await drawer.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: longTitle }).click();

  const versionCombo = drawer.getByRole("combobox", { name: "Version" });
  await expect(versionCombo).toContainText(tokenPrimary);
  await versionCombo.click();

  const options = page.getByRole("option");
  await expect(options).toHaveCount(2);

  for (const token of [tokenPrimary, tokenSecondary]) {
    const option = options.filter({ hasText: token });
    await expect(option).toBeVisible();
    const geometry = await option.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      const truncated = Array.from(el.querySelectorAll("span")).filter((span) => {
        const cs = getComputedStyle(span);
        return span.scrollWidth > span.clientWidth + 1 || cs.textOverflow === "ellipsis" || cs.whiteSpace === "nowrap";
      }).map((span) => ({
        text: span.textContent?.trim(),
        scrollWidth: span.scrollWidth,
        clientWidth: span.clientWidth,
        whiteSpace: getComputedStyle(span).whiteSpace,
        textOverflow: getComputedStyle(span).textOverflow,
      }));
      return {
        x: rect.x,
        right: rect.right,
        height: rect.height,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        truncated,
      };
    });

    expect(geometry.truncated, `option for ${token} must not clip or ellipsize`).toEqual([]);
    expect(geometry.scrollWidth, `option for ${token} must not overflow horizontally`).toBeLessThanOrEqual(geometry.clientWidth + 1);
    expect(geometry.x).toBeGreaterThanOrEqual(0);
    expect(geometry.right).toBeLessThanOrEqual(viewportWidth + 1);
    if (viewportWidth < 640) {
      expect(geometry.height, `long version option wraps to multiple lines at 360 px`).toBeGreaterThan(40);
    }
  }

  // Select the second option and verify the closed trigger also keeps the text unclipped.
  await options.filter({ hasText: tokenSecondary }).click();
  await expect(versionCombo).toContainText(tokenSecondary);
  const triggerTruncated = await versionCombo.evaluate((el) =>
    Array.from(el.querySelectorAll("span")).filter((span) =>
      span.scrollWidth > span.clientWidth + 1 || getComputedStyle(span).textOverflow === "ellipsis",
    ).length,
  );
  expect(triggerTruncated, "selected Version trigger shows full text without ellipsis").toBe(0);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("Program scope peek scrolls by keyboard at 360 px and passes the accessibility scan without exceptions", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockScopeRoutes(page);

  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expectScrollableDrawerKeyboardAccessible(page, peek, "Program scope peek");
});

test("scrolling InfoDrawer content is reachable and scrollable by keyboard at 360 px", { tag: "@narrow" }, async ({ page }) => {
  const checkedAt = "2026-12-04T10:00:00Z";
  const manyObservations = Array.from({ length: 8 }, (_, index) => ({
    label: `DNS TXT observation ${index + 1}`,
    detail: `v=spf1 include:_spf${index + 1}.northwind.example include:mailgun${index + 1}.org ~all`,
    source: `DNS TXT northwind.example record ${index + 1} through the system resolver`,
    observedAt: checkedAt,
  }));
  const spfResult: EmailDomainResult = {
    ruleId: "email-domain-spf-record-published",
    title: "SPF record published",
    outcome: "insufficient_evidence",
    description: "SPF lookup returned multiple TXT records that require verification across sending services.",
    checkedAt,
    statement: "Every sending domain must publish exactly one SPF record listing all authorized mail senders.",
    howToFix: "Consolidate all approved mail senders into one SPF TXT record at the domain apex and remove duplicate v=spf1 entries so receiving mail servers evaluate authorization consistently.",
    coverage: "unknown",
    observations: manyObservations,
  };
  const state: EmailDomainsState = {
    access: operator,
    resolver: "the system resolver",
    domains: [{
      name: "northwind.example",
      sendsMail: true,
      selectors: ["google", "selector1"],
      dnssec: "not_signed",
      lastCheckedAt: checkedAt,
      addedAt: "2026-12-03T10:00:00Z",
      results: [spfResult],
    }],
    schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" },
    lastRun: { finishedAt: checkedAt, complete: false },
    running: false,
  };

  await mockSession(page);
  await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, (route) => route.fulfill({ json: state }));
  await page.goto("/email-domains");
  await page.getByRole("button", { name: "Records for SPF record published on northwind.example" }).click();

  const drawer = page.getByRole("dialog", { name: "SPF record published" });
  await expectScrollableDrawerKeyboardAccessible(page, drawer, "Email domain ResultDrawer InfoDrawer");
});
