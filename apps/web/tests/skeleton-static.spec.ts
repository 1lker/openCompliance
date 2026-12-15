import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { memberPage } from "./support/personPicker";

type SetupCheck = components["schemas"]["SetupCheck"];
type Tiering = components["schemas"]["Tiering"];
type VendorPage = components["schemas"]["VendorPage"];

const APPEARANCE_STORAGE_KEY = "open-compliance.appearance";

const operator = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
} satisfies WorkspaceAccess;

const setupCheckResult: SetupCheck = {
  access: operator,
  checkedAt: "2026-12-03T09:30:00Z",
  ready: true,
  probes: [
    { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
    { id: "active_operator", status: "ok", code: "operator_present" },
  ],
  nextStep: "open_evidence",
};

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [{
    id: "system_access",
    text: "Does the vendor get access to your systems or networks?",
    source: "ISO/IEC 27001:2022 A.5.19 and A.5.20; SOC 2 CC9.2",
    options: [{ id: "no", label: "No", tier: "low" }, { id: "yes", label: "Yes", tier: "medium" }],
  }],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const emptyVendorPage: VendorPage = {
  access: operator,
  tiering,
  vendors: [],
  total: 0,
  nextBefore: null,
  hasMore: false,
  owners: [],
};

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function mockSession(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
}

async function inspectVisibleSkeletons(scope: Locator) {
  return scope.locator(".astryx-skeleton").evaluateAll((elements) =>
    elements
      .map((element) => {
        const rect = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        return {
          visible: rect.width > 0 && rect.height > 0,
          animationName: style.animationName,
          animationCount: element.getAnimations().length,
        };
      })
      .filter((entry) => entry.visible),
  );
}

async function expectStaticSkeletons(
  scope: Locator,
  { minCount }: { minCount: number },
) {
  await expect.poll(async () => (await inspectVisibleSkeletons(scope)).length).toBeGreaterThanOrEqual(minCount);
  const skeletons = await inspectVisibleSkeletons(scope);
  expect(skeletons.length).toBeGreaterThanOrEqual(minCount);
  expect(skeletons.map((entry) => entry.animationName)).toEqual(Array(skeletons.length).fill("none"));
  expect(skeletons.map((entry) => entry.animationCount)).toEqual(Array(skeletons.length).fill(0));
}

/** The placeholder as a whole pulses once a load takes a moment (DESIGN.md Motion: Skeletons); its bars never animate on their own. */
async function expectPlaceholderPulses(scope: Locator) {
  const names = await scope.locator(".oc-skeleton-pulse").evaluateAll((elements) =>
    elements.map((element) => getComputedStyle(element).animationName));
  expect(names).toContain("oc-skeleton-pulse");
}

test("PageSkeleton and SigningKeySection RegionSkeleton draw bars with no animation of their own, and the placeholder pulses as one", async ({ page }) => {
  await mockSession(page);
  const setupGate = deferred();
  const keysGate = deferred();

  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, async (route) => {
    await setupGate.promise;
    await route.fulfill({ json: setupCheckResult }).catch(() => undefined);
  });
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, async (route) => {
    await keysGate.promise;
    await route.fulfill({
      json: { access: operator, configured: true, keys: [], nextAfter: null },
    }).catch(() => undefined);
  });
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, drills: [], nextBefore: null },
  }));

  try {
    await page.goto("/?view=setup-check");
    await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-monochrome");

    // Full-page PageSkeleton while the initial setup check is pending.
    await expect(page.getByRole("status", { name: "Running the setup check", exact: true })).toBeAttached();
    const main = page.getByRole("main");
    await expectStaticSkeletons(main, { minCount: 6 });
    await expectPlaceholderPulses(main);

    // Once setup probes land, SigningKeySection renders its own RegionSkeleton while signing keys load.
    setupGate.resolve();
    const signingRegion = page.getByRole("region", { name: "Audit handoff signing", exact: true });
    await expect(signingRegion).toBeVisible();
    await expect(signingRegion.getByRole("status", { name: "Loading signing keys", exact: true })).toBeAttached();
    await expectStaticSkeletons(signingRegion, { minCount: 2 });
  } finally {
    setupGate.resolve();
    keysGate.resolve();
  }
});

test("register RegionSkeleton and RecordPicker standalone Skeleton stay static in dark mode with an optional accent", async ({ page }) => {
  await page.addInitScript(
    ({ key, value }) => {
      window.localStorage.setItem(key, JSON.stringify(value));
    },
    { key: APPEARANCE_STORAGE_KEY, value: { mode: "dark", accent: "blue" } },
  );
  await mockSession(page);

  const vendorsGate = deferred();
  const scopeGate = deferred();

  await page.route(/\/api\/vendors(?:\?|$)/, async (route) => {
    await vendorsGate.promise;
    await route.fulfill({ json: emptyVendorPage }).catch(() => undefined);
  });
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, async (route) => {
    await scopeGate.promise;
    await route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }).catch(() => undefined);
  });

  try {
    // Register RegionSkeleton on Vendors under dark mode + blue accent theme.
    await page.goto("/?view=vendors");
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-blue");
    await expect(page.getByRole("heading", { name: "Vendors", exact: true, level: 1 })).toBeVisible();
    await expect(page.getByRole("status", { name: "Loading vendors", exact: true })).toBeAttached();
    await expectStaticSkeletons(page.getByRole("main"), { minCount: 3 });
    vendorsGate.resolve();

    // Standalone bare Astryx <Skeleton> rendered directly by RecordPicker inside a FormDrawer dialog.
    await page.goto("/?view=risk-register");
    await expect(page.getByRole("button", { name: "Add risk", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Add risk", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Add risk", exact: true });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("button", { name: "Choose scope entries", exact: true }).click();
    await expect(drawer.getByRole("status", { name: "Loading scope entries", exact: true })).toBeVisible();
    await expectStaticSkeletons(drawer, { minCount: 3 });
  } finally {
    vendorsGate.resolve();
    scopeGate.resolve();
  }
});
