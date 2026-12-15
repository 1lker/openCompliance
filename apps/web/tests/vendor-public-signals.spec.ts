import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];
type VendorPublicSignals = components["schemas"]["VendorPublicSignals"];
type DomainSignals = components["schemas"]["DomainSignals"];
type Tiering = components["schemas"]["Tiering"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const listPath = /\/api\/vendors(?:\?|$)/;
const signalsPath = /\/api\/vendors\/9\/public-signals$/;

const tiering: Tiering = {
  formatVersion: 1,
  note: "Proposed defaults.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [{ id: "high", reviewInterval: "yearly", reviewMustExamineOneOf: ["report", "certificate"], source: "GDPR Art. 28(3)(h)" }],
};

const vendor: Vendor = {
  id: "9",
  name: "Ledger Payroll",
  service: "Payroll processing for EU and UK staff",
  ownerMemberId: "priya",
  owner: priya,
  status: "in_use",
  dataShared: "personal",
  processingRole: "processor",
  country: "Ireland",
  contractReference: null,
  contractSignedOn: null,
  dpaReference: null,
  dpaSignedOn: null,
  dpaExemptionReason: null,
  tier: "high",
  tierAnswers: {},
  tierAssessedOn: "2026-03-30",
  lastReviewedOn: "2026-11-20",
  nextReviewOn: "2027-11-20",
  reviewState: "upcoming",
  certificateState: "no_certificate",
  certificateName: null,
  certificateExpiresOn: null,
  approvedOn: "2026-04-02",
  approvedByMemberId: "priya",
  approvedBy: priya,
  approvalConditions: null,
  endedOn: null,
  dataDisposition: null,
  dispositionConfirmation: null,
  legalEntity: null,
  website: "https://www.ledger.example/about",
  trustPageUrl: null,
  securityPageUrl: null,
  dpaUrl: null,
  subprocessorsUrl: null,
  catalogVendorId: null,
  change: "reviewed",
  revision: 5,
  createdAt: "2026-03-30T09:00:00Z",
  createdByMemberId: "priya",
  revisedAt: "2026-11-20T10:00:00Z",
  revisedByMemberId: "priya",
  revisedBy: priya,
};

const detail = (access: WorkspaceAccess): VendorDetail =>
  ({ access, tiering, vendor, reviews: [], revisions: [vendor], revisionsNextBefore: null });

function signals(domain: string): DomainSignals {
  const weak = domain === "weak.example";
  return {
    readAt: "2026-12-15T09:30:00Z",
    email: {
      state: weak ? "not_met" : "met",
      checks: [{
        title: "DMARC record published",
        outcome: weak ? "failed" : "passed",
        summary: weak
          ? `No DMARC record is published at ${domain} or any parent domain.`
          : `DMARC record published at ${domain} (p=reject).`,
      }],
    },
    tls: weak
      ? { state: "not_met", protocol: null, certificateExpiresAt: null, problem: "The certificate has expired." }
      : { state: "met", protocol: "TLS 1.3", certificateExpiresAt: "2027-03-01T00:00:00Z", problem: null },
    securityTxt: weak
      ? { state: "not_met", url: null, contacts: [], policy: null, expiresAt: null, problem: "No security.txt is published at /.well-known/security.txt." }
      : {
        state: "met",
        url: `https://${domain}/.well-known/security.txt`,
        contacts: [`mailto:security@${domain}`],
        policy: null,
        expiresAt: "2027-06-30T00:00:00Z",
        problem: null,
      },
  };
}

function respond(domains: string[]): VendorPublicSignals {
  const read = domains.map((domain) => ({ domain, addedAt: "2026-12-15T09:30:00Z", addedBy: priya, signals: signals(domain) }));
  const every = (pick: (value: DomainSignals) => string) => (read.every((entry) => pick(entry.signals) === "met") ? 1 : 0);
  return {
    access: operator,
    vendorId: vendor.id,
    domains: read,
    trustPage: null,
    summary: domains.length === 0 ? null : {
      met: every((value) => value.email.state) + every((value) => value.tls.state) + every((value) => value.securityTxt.state),
      total: 4,
    },
  };
}

async function routeVendor(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/vendors\/9$/, (route) => route.fulfill({ json: detail(access) }));
}

test("an operator lists a vendor's domains, reads their public signals again and removes one", async ({ page }) => {
  await routeVendor(page, operator);
  let listed: string[] = [];
  const writes: { method: string; url: string; body: unknown }[] = [];
  await page.route(signalsPath, (route) => route.fulfill({ json: respond(listed) }));
  await page.route(/\/api\/vendors\/9\/public-signals\/(domains|read)(\/[^/]+)?$/, (route) => {
    const request = route.request();
    writes.push({ method: request.method(), url: request.url(), body: request.postDataJSON() });
    if (request.method() === "DELETE") listed = listed.filter((domain) => !request.url().endsWith(`/${domain}`));
    else if (request.url().endsWith("/domains")) listed = [...listed, (request.postDataJSON() as { domain: string }).domain];
    return route.fulfill({ json: respond(listed) });
  });

  await page.goto(`/vendors?vendor=${vendor.id}&tab=signals`);
  const tab = page.getByRole("tab", { name: "Public signals", exact: true });
  await expect(tab).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: "No domains listed" })).toBeVisible();

  // The vendor's website names the first domain to read.
  await page.getByRole("button", { name: "Add domain", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  await expect(drawer.getByRole("textbox", { name: "Domain" })).toHaveValue("www.ledger.example");
  await drawer.getByRole("textbox", { name: "Domain" }).fill("ledger.example");
  await drawer.getByRole("button", { name: "Add and read" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText("ledger.example added")).toBeVisible();
  expect(writes.at(-1)?.body).toEqual({ workspaceId: "northwind", memberId: "priya", domain: "ledger.example" });

  const domains = page.getByRole("list", { name: "Domains" });
  const ledger = domains.getByRole("listitem").filter({ hasText: "ledger.example" });
  await expect(ledger.getByText("TLS 1.3")).toBeVisible();
  await expect(ledger.getByRole("link", { name: "security@ledger.example" })).toHaveAttribute("href", "mailto:security@ledger.example");
  await expect(page.getByText("3 of 4 signals")).toBeVisible();

  // A pasted address is read as its domain.
  await page.getByRole("button", { name: "Add domain", exact: true }).click();
  await drawer.getByRole("textbox", { name: "Domain" }).fill("https://Weak.example/security");
  await drawer.getByRole("button", { name: "Add and read" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes.at(-1)?.body).toMatchObject({ domain: "weak.example" });
  const weak = domains.getByRole("listitem").filter({ hasText: "weak.example" });
  await expect(weak.getByText("No DMARC record is published at weak.example or any parent domain.", { exact: false })).toBeVisible();
  await expect(weak.getByText("The certificate has expired.")).toBeVisible();
  await expect(page.getByText("0 of 4 signals")).toBeVisible();

  await page.getByRole("button", { name: "Read again", exact: true }).click();
  await expect(notifications(page).getByText("Signals read")).toBeVisible();
  expect(writes.at(-1)).toMatchObject({ method: "POST", body: { workspaceId: "northwind", memberId: "priya" } });
  expect(writes.at(-1)?.url).toMatch(/\/public-signals\/read$/);

  await weak.getByRole("button", { name: "More actions for weak.example" }).click();
  await page.getByRole("menuitem", { name: "Remove domain" }).click();
  await expect(domains.getByRole("listitem")).toHaveCount(1);
  expect(writes.at(-1)).toMatchObject({ method: "DELETE" });
  expect(writes.at(-1)?.url).toMatch(/\/public-signals\/domains\/weak\.example$/);
  await expect(page.getByText("3 of 4 signals")).toBeVisible();
});

test("a domain that is not a public DNS name is refused before anything is read", async ({ page }) => {
  await routeVendor(page, operator);
  let writes = 0;
  await page.route(signalsPath, (route) => route.fulfill({ json: respond([]) }));
  await page.route(/\/api\/vendors\/9\/public-signals\/domains$/, (route) => {
    writes += 1;
    return route.fulfill({ json: respond(["ledger.example"]) });
  });
  await page.goto(`/vendors?vendor=${vendor.id}&tab=signals`);
  await page.getByRole("button", { name: "Add domain", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  await drawer.getByRole("textbox", { name: "Domain" }).fill("10.0.0.5");
  await drawer.getByRole("button", { name: "Add and read" }).click();
  await expect(drawer.locator("form").getByText("Enter a domain such as vendor.example.")).toBeVisible();
  expect(writes).toBe(0);
});

test("a member who cannot manage vendors sees no public signals tab and reads none", async ({ page }) => {
  await routeVendor(page, reviewer);
  let reads = 0;
  await page.route(signalsPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto(`/vendors?vendor=${vendor.id}&tab=signals`);
  await expect(page.getByRole("heading", { level: 1, name: vendor.name })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Public signals" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /^Reviews/ })).toHaveAttribute("aria-selected", "true");
  expect(reads).toBe(0);
});

test("the vendor list counts the public signals of a vendor that lists a domain, and says nothing for one that lists none", async ({ page }) => {
  await routeVendor(page, operator);
  const other: Vendor = { ...vendor, id: "10", name: "Courier Mail" };
  await page.route(listPath, (route) => route.fulfill({
    json: {
      access: operator, tiering, total: 2, nextBefore: null, hasMore: false, owners: [priya],
      vendors: [{ ...vendor, publicSignals: { met: 2, total: 4 } }, other],
    },
  }));
  await page.goto("/vendors");
  const rows = page.getByRole("row");
  await expect(rows.filter({ hasText: "Ledger Payroll" })).toContainText("2 of 4 signals");
  await expect(rows.filter({ hasText: "Courier Mail" })).not.toContainText("signals");
});

test("a review shows what the vendor's public signals showed when it was recorded, and one recorded without them shows none", async ({ page }) => {
  type VendorReview = components["schemas"]["VendorReview"];
  const review = (id: string, reviewedOn: string, publicSignals: VendorReview["publicSignals"]): VendorReview => ({
    id,
    vendorId: vendor.id,
    vendorRevision: Number(id),
    reviewedOn,
    reviewerMemberId: "priya",
    reviewer: priya,
    report: null,
    questionnaire: null,
    certificate: null,
    documentsNotShared: 0,
    decision: "continue",
    decisionNotes: null,
    publicSignals,
    findings: [],
    recordedAt: `${reviewedOn}T10:00:00Z`,
  });
  await routeVendor(page, operator);
  await page.route(/\/api\/vendors\/9$/, (route) => route.fulfill({
    json: {
      ...detail(operator),
      reviews: [
        review("5", "2026-11-20", { met: 3, total: 4, readAt: "2026-11-20T09:58:00Z" }),
        review("4", "2025-11-20", null),
      ],
    },
  }));

  await page.goto(`/vendors?vendor=${vendor.id}&tab=reviews`);
  const reviews = page.getByRole("listitem").filter({ has: page.getByRole("heading", { name: /^Review of/ }) });
  await expect(reviews).toHaveCount(2);
  await expect(reviews.nth(0).getByText("3 of 4 signals", { exact: false })).toBeVisible();
  await expect(reviews.nth(1).getByText("of 4 signals", { exact: false })).toHaveCount(0);
});
