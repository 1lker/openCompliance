import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";

type Policy = components["schemas"]["PolicySummary"];
type Vendor = components["schemas"]["Vendor"];
type Domain = components["schemas"]["EmailDomain"];
type EmailDomains = components["schemas"]["EmailDomains"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const webRoot = fileURLToPath(new URL("..", import.meta.url));

// ---- Fixtures: one realistic record per screen, only what the screen needs to open its drawer. ----

const policy: Policy = {
  id: "49", title: "Deployment access policy", currentRevision: 1, currentState: "in_force", latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z", createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"),
  reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02", reviewDue: false, retiredAt: null,
};

const vendor: Vendor = {
  id: "12", name: "Courier Mail", service: "Transactional email for receipts", ownerMemberId: "priya-shah",
  owner: person("priya-shah", "Priya Shah"), status: "proposed", dataShared: "none", processingRole: "processor", country: "Ireland",
  contractReference: null, contractSignedOn: null, dpaReference: null, dpaSignedOn: null, dpaExemptionReason: null,
  tier: "low", tierAnswers: { system_access: "no" }, tierAssessedOn: "2026-11-02", lastReviewedOn: null,
  nextReviewOn: null, reviewState: "not_scheduled", certificateState: "no_certificate", certificateName: null,
  certificateExpiresOn: null, approvedOn: null, approvedByMemberId: null, approvedBy: null, approvalConditions: null,
  endedOn: null, dataDisposition: null, dispositionConfirmation: null, change: "tiered", revision: 2,
  createdAt: "2026-11-02T09:00:00Z", createdByMemberId: "priya-shah", revisedAt: "2026-11-02T09:05:00Z",
  revisedByMemberId: "priya-shah", revisedBy: person("priya-shah", "Priya Shah"),
};
const tiering = {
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
} satisfies components["schemas"]["Tiering"];

const emailDomain: Domain = {
  name: "northwind.example", sendsMail: true, selectors: ["google"], dnssec: "not_signed",
  lastCheckedAt: "2026-12-04T10:00:00Z", addedAt: "2026-12-03T10:00:00Z", results: [],
};
const emailDomains: EmailDomains = {
  access: operator, resolver: "the system resolver", domains: [emailDomain],
  schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" }, running: false,
  lastRun: { finishedAt: "2026-12-04T10:00:00Z", complete: true },
};

const documentLimits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "image/png", "text/plain"] };

const shippedPack = {
  origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 10, mappedRequirementCount: 0, active: false,
  activation: null, recorded: null,
} satisfies components["schemas"]["PackSummary"];

async function mockSession(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah"], nextAfter: null } }));
}

// ---- The drawer kinds. Each opens from its screen's own button and names the one field it types into. ----

type Kind = {
  name: string;
  /** Mocks the screen and opens its page. */
  setup: (page: Page) => Promise<void>;
  opener: (page: Page) => Locator;
  drawer: string;
  field: (drawer: Locator) => Locator;
  /** What is typed into the field; it differs from whatever the field opened with. */
  value?: string;
};

const firstTextbox = (drawer: Locator) => drawer.getByRole("textbox").first();

const kinds: Kind[] = [
  {
    name: "Add scope entry",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
      await page.goto("/?view=program-scope");
    },
    opener: (page) => page.getByRole("button", { name: "Add scope entry", exact: true }),
    drawer: "Add scope entry",
    field: firstTextbox,
  },
  {
    name: "New policy",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, policies: [policy], nextBefore: null } }));
      await page.goto("/?view=policies");
    },
    opener: (page) => page.getByRole("button", { name: "New policy", exact: true }),
    drawer: "New policy",
    field: firstTextbox,
  },
  {
    name: "Add member",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({ json: {
        access: operator, signInMethod: "accessCode", nextAfter: null,
        members: [{
          memberId: "priya-shah", displayName: "Priya Shah", contactEmail: "priya@northwind.example", role: "operator",
          deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z", exampleRoster: false,
        }],
      } }));
      await page.goto("/?view=members");
    },
    opener: (page) => page.getByRole("button", { name: "Add member", exact: true }),
    drawer: "Add member",
    field: firstTextbox,
  },
  {
    name: "Add domain",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, (route) => route.fulfill({ json: emailDomains }));
      await page.goto("/email-domains");
    },
    opener: (page) => page.getByRole("button", { name: "Add domain", exact: true }).first(),
    drawer: "Add domain",
    field: (drawer) => drawer.getByRole("textbox", { name: "Domain" }),
  },
  {
    name: "Edit schedule, which opens with its saved interval",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, (route) => route.fulfill({ json: emailDomains }));
      await page.goto("/email-domains");
    },
    opener: (page) => page.getByRole("button", { name: "Edit schedule", exact: true }),
    drawer: "Edit schedule",
    field: (drawer) => drawer.getByRole("textbox", { name: "Interval (hours)" }),
    value: "48",
  },
  {
    name: "Add vendor",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, tiering, vendors: [vendor], total: 1, nextBefore: null } }));
      await page.goto("/?view=vendors");
    },
    opener: (page) => page.getByRole("button", { name: "Add vendor", exact: true }),
    drawer: "Add vendor",
    field: (drawer) => drawer.getByRole("textbox", { name: "Name" }),
  },
  {
    name: "Approve vendor",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/vendors(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, tiering, vendors: [vendor], total: 1, nextBefore: null } }));
      await page.route("**/api/vendors/12", (route) => route.fulfill({
        json: { access: operator, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null },
      }));
      await page.goto("/vendors?vendor=12");
    },
    opener: (page) => page.getByRole("button", { name: "Approve", exact: true }),
    drawer: "Approve vendor",
    field: (drawer) => drawer.getByRole("textbox", { name: "Conditions" }),
  },
  {
    name: "Upload document",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/documents(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, limits: documentLimits, documents: [], total: 0, nextBefore: null } }));
      await page.goto("/?view=evidence&section=documents");
    },
    opener: (page) => page.getByRole("button", { name: "Upload document" }),
    drawer: "Upload document",
    field: firstTextbox,
  },
  {
    name: "New control definition",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
      await page.goto("/?view=controls");
    },
    opener: (page) => page.getByRole("button", { name: "New control", exact: true }),
    drawer: "New control definition",
    field: firstTextbox,
  },
  {
    name: "Import custom pack",
    setup: async (page) => {
      await mockSession(page);
      await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
        route.fulfill({ json: { access: operator, packs: [shippedPack], nextBefore: null } }));
      await page.goto("/?view=frameworks");
    },
    opener: (page) => page.getByRole("button", { name: "Import custom pack", exact: true }),
    drawer: "Import custom pack",
    field: firstTextbox,
  },
];

const closers: Array<[string, (page: Page, drawer: Locator) => Promise<void>]> = [
  ["Escape", async (page) => { await page.keyboard.press("Escape"); }],
  ["the close button", async (_page, drawer) => { await drawer.getByRole("button", { name: "Close", exact: true }).first().click(); }],
  ["Cancel", async (_page, drawer) => { await drawer.getByRole("button", { name: "Cancel", exact: true }).click(); }],
];

const typed = "A decision still in progress";

for (const kind of kinds) {
  test(`${kind.name}: closing with typed input asks first, and a drawer with nothing typed closes at once`, async ({ page }) => {
    await kind.setup(page);
    const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
    const open = async () => {
      await kind.opener(page).click();
      const drawer = page.getByRole("dialog", { name: kind.drawer, exact: true });
      await expect(drawer).toBeVisible();
      await waitForFiniteAnimations(page);
      return drawer;
    };

    for (const [, close] of closers) {
      const drawer = await open();
      await close(page, drawer);
      await expect(drawer).toBeHidden();
      await expect(discard).toHaveCount(0);
    }

    for (const [, close] of closers) {
      const drawer = await open();
      const field = kind.field(drawer);
      await field.fill(kind.value ?? typed);
      await close(page, drawer);
      await expect(discard).toBeVisible();
      await expect(discard.getByText(`What you entered in ${kind.drawer} will be lost.`)).toBeVisible();
      await discard.getByRole("button", { name: "Keep editing" }).click();
      await expect(discard).toBeHidden();
      await expect(drawer).toBeVisible();
      await expect(field).toHaveValue(kind.value ?? typed);

      await close(page, drawer);
      await discard.getByRole("button", { name: "Discard changes" }).click();
      await expect(drawer).toBeHidden();

      // What was typed is gone: the drawer opens clean and closes at once.
      const reopened = await open();
      await page.keyboard.press("Escape");
      await expect(reopened).toBeHidden();
      await expect(discard).toHaveCount(0);
    }
  });
}

// ---- The inventory: no drawer can be added without saying whether it holds input. ----

function sourceFiles(directory: string): string[] {
  return readdirSync(directory).flatMap((entry) => {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) return sourceFiles(path);
    return path.endsWith(".tsx") ? [path] : [];
  });
}

/** The attributes of each `<FormDrawer ...>` tag in a file: everything up to the `>` that closes the opening tag. */
function formDrawerTags(source: string): string[] {
  const tags: string[] = [];
  for (let start = source.indexOf("<FormDrawer"); start !== -1; start = source.indexOf("<FormDrawer", start + 1)) {
    let depth = 0;
    let quote = "";
    let end = start + "<FormDrawer".length;
    for (; end < source.length; end += 1) {
      const character = source[end]!;
      if (quote) {
        if (character === quote && source[end - 1] !== "\\") quote = "";
      } else if (character === "{") depth += 1;
      else if (character === "}") depth -= 1;
      else if (depth === 0 && (character === '"' || character === "'")) quote = character;
      else if (depth === 0 && character === ">" && source[end - 1] !== "=") break;
    }
    tags.push(source.slice(start, end));
  }
  return tags;
}

test("every form drawer says whether closing it discards input", () => {
  const sourceRoot = join(webRoot, "src");
  const found = sourceFiles(sourceRoot).flatMap((file) => formDrawerTags(readFileSync(file, "utf8"))
    .map((tag) => ({ file: relative(webRoot, file), tag })))
    .filter(({ file }) => file !== join("src", "ui", "overlay", "FormDrawer.tsx"));
  expect(found.length).toBeGreaterThan(30);
  expect(found.filter(({ tag }) => !/\bisDirty=/.test(tag)).map(({ file }) => file)).toEqual([]);
});
