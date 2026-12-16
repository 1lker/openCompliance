import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { dismissToasts, notifications } from "./support/toast";

type Overview = components["schemas"]["TrustCenterOverview"];
type Settings = components["schemas"]["TrustCenterSettings"];
type Document = components["schemas"]["TrustCenterDocument"];
type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];
type CustomDomain = components["schemas"]["CustomDomain"];
type Faq = components["schemas"]["TrustCenterFaq"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");

const report: Document = {
  id: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  documentId: "42",
  documentTitle: "SOC 2 Type II Report",
  documentVersion: 2,
  fileName: "soc2-type-ii-2026.pdf",
  contentType: "application/pdf",
  sizeBytes: 245760,
  digest: `sha256:${"ab".repeat(32)}`,
  publicTitle: "SOC 2 Type II Report (2026)",
  publicSummary: null,
  status: "published",
  publishedAt: "2026-12-05T10:00:00Z",
  publishedBy: priya,
  withdrawnAt: null,
  withdrawnBy: null,
  access: "on_request",
  downloadCount: 0,
};

function settings(overrides: Partial<Settings> = {}): Settings {
  return {
    slug: operator.workspaceId,
    publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
    title: "Northwind Trust Center",
    summary: null,
    subprocessorsEnabled: false,
    frameworksEnabled: true,
    ndaText: null,
    ndaVersion: null,
    accessDays: 30,
    contactEmail: null,
    privacyUrl: null,
    links: [],
    autoApproveDomains: [],
    ndaExempt: [],
    brandAccent: null,
    faviconUrl: null,
    faqs: [],
    customDomain: null,
    updatedAt: null,
    updatedBy: null,
    ...overrides,
  };
}

function overview(overrides: Partial<Overview> = {}): Overview {
  return {
    access: operator,
    documentStorageAvailable: true,
    settings: settings(),
    documents: [report],
    publishedCount: 1,
    withdrawnCount: 0,
    subprocessors: [],
    frameworks: [{ packId: "7", origin: "shipped", framework: "aicpa-soc2-security", name: "SOC 2", status: null, certificateId: null }],
    pendingRequestCount: 0,
    emailAvailable: true,
    ...overrides,
  };
}

const DOMAIN = "trust.northwind.example";
const CHECKED_AT = "2026-12-14T09:30:00Z";

/** A custom domain as the server shows it once saved: its DNS records to publish, not found yet. */
function unverifiedDomain(domain: string): CustomDomain {
  return {
    domain,
    verificationName: `_open-compliance-challenge.${domain}`,
    verificationValue: `open-compliance-verification=${"5e".repeat(16)}`,
    aliasTarget: "trust.compliance.example.test",
    verifiedAt: null,
    checkedAt: null,
    alias: null,
    serving: false,
  };
}

/** What a DNS check answers: the proof found, or a refusal with its status and error code. */
type DomainCheck = "found" | { status: number; error: string };

/**
 * Serves the overview and records every settings update, answering with the merged settings. A saved
 * custom domain comes back with its records to publish. Each DNS check takes the next of `domainChecks`
 * and records its body in `checks`.
 */
async function serveTrustCenter(
  page: Page,
  initial: Overview,
  { domainChecks = [], checks = [] }: { domainChecks?: DomainCheck[]; checks?: unknown[] } = {},
) {
  let current = initial;
  const updates: Record<string, unknown>[] = [];
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/trust-center/access-requests", (route) =>
    route.fulfill({ json: { access: operator, requests: [] } }));
  await page.route(/\/api\/trust-center(?:\?|$)/, (route) => route.fulfill({ json: current }));
  await page.route("**/api/trust-center/settings", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    updates.push(body);
    const { workspaceId: _workspace, memberId: _member, frameworks, customDomain, ...changes } = body;
    const next = {
      ...current.settings,
      ...changes,
      ...(customDomain === undefined
        ? {}
        : { customDomain: typeof customDomain === "string" ? unverifiedDomain(customDomain) : null }),
    } as Settings;
    current = {
      ...current,
      settings: next,
      frameworks: Array.isArray(frameworks)
        ? current.frameworks.map((framework) => {
          const change = (frameworks as { packId: string; status: string | null; certificateId: string | null }[])
            .find((entry) => entry.packId === framework.packId);
          return change
            ? { ...framework, status: change.status as "compliant" | null, certificateId: change.certificateId }
            : { ...framework, status: null, certificateId: null };
        })
        : current.frameworks,
    };
    return route.fulfill({ json: { access: operator, settings: next } });
  });
  await page.route("**/api/trust-center/custom-domain/check", (route) => {
    checks.push(route.request().postDataJSON());
    const answer = domainChecks.shift() ?? "found";
    const domain = current.settings.customDomain;
    if (answer !== "found" || !domain) {
      return route.fulfill(answer === "found"
        ? { status: 404, json: { error: "not_found" } }
        : { status: answer.status, json: { error: answer.error } });
    }
    const checked = {
      ...current.settings,
      customDomain: { ...domain, verifiedAt: CHECKED_AT, checkedAt: CHECKED_AT, alias: domain.aliasTarget },
    };
    current = { ...current, settings: checked };
    return route.fulfill({ json: { access: operator, settings: checked } });
  });
  return updates;
}

test("the ready list opens the contact form, saves contact, privacy notice and links, and leaves once done", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview({ settings: settings({ summary: "Security at Northwind." }) }));
  await page.goto("/trust-center");

  const ready = page.getByRole("region", { name: "Ready to share", exact: true });
  await expect(ready).toBeVisible();
  await ready.getByRole("button", { name: "Add contact email", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Edit contact and links" });
  await dialog.getByRole("textbox", { name: "Contact email" }).fill("security@northwind.example");
  await dialog.getByRole("textbox", { name: "Privacy notice" }).fill("http://northwind.example/privacy");
  await dialog.getByRole("button", { name: "Add link", exact: true }).click();
  await dialog.getByRole("textbox", { name: "Link 1 label" }).fill("Status page");
  await dialog.getByRole("textbox", { name: "Link 1 address" }).fill("https://status.northwind.example");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog.getByText("Enter an address that starts with https://.").first()).toBeVisible();
  expect(updates).toHaveLength(0);

  await dialog.getByRole("textbox", { name: "Privacy notice" }).fill("https://northwind.example/privacy");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(updates.at(-1)).toMatchObject({
    contactEmail: "security@northwind.example",
    privacyUrl: "https://northwind.example/privacy",
    links: [{ label: "Status page", url: "https://status.northwind.example" }],
  });
  await expect(ready).toBeHidden();
  await expect(page.getByRole("link", { name: "Status page", exact: true }))
    .toHaveAttribute("href", "https://status.northwind.example");
});

test("framework status and proof are saved for each active framework", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview());
  await page.goto("/trust-center");

  const region = page.getByRole("region", { name: "Frameworks", exact: true });
  await region.getByRole("button", { name: "Edit status", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Edit framework status" });
  await dialog.getByRole("combobox", { name: "SOC 2 status" }).click();
  await page.getByRole("option", { name: "Compliant", exact: true }).click();
  await dialog.getByRole("combobox", { name: "SOC 2 proof" }).click();
  await page.getByRole("option", { name: report.publicTitle, exact: true }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();

  expect(updates.at(-1)).toMatchObject({
    frameworks: [{ packId: "7", status: "compliant", certificateId: report.id }],
  });
  await expect(region.getByText("Compliant", { exact: true })).toBeVisible();
  await expect(region.getByText(report.publicTitle, { exact: true })).toBeVisible();
});

test("work domains approved on arrival are sent lowercased, once each, and a wrong one is refused", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview({ emailAvailable: false }));
  await page.goto("/trust-center");

  await page.getByRole("region", { name: "Access to private documents", exact: true })
    .getByRole("button", { name: "Edit", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Edit access to private documents" });
  const domains = dialog.getByRole("textbox", { name: "Approve on arrival" });
  await domains.fill("Buyer.Example\nnot a domain");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog.getByText(/Check not, a, domain\./).first()).toBeVisible();
  expect(updates).toHaveLength(0);

  await domains.fill("Buyer.Example, @partner.example\nbuyer.example");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(updates.at(-1)).toMatchObject({ autoApproveDomains: ["buyer.example", "partner.example"] });
  await expect(page.getByText("Waits for you until this server can send email")).toBeVisible();
});

const faqs: Faq[] = [
  { question: "Where is customer data stored?", answer: "In two EU regions." },
  { question: "Do you run penetration tests?", answer: "Yes, an outside firm tests every year." },
  { question: "Who can see our data?", answer: "Only named support staff, after you ask." },
];

function questionsList(page: Page) {
  return page.getByRole("region", { name: "Questions and answers", exact: true })
    .getByRole("list", { name: "Questions on the public page" });
}

test("an operator adds a question, then edits it by clicking its row", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview());
  await page.goto("/trust-center");

  await page.getByRole("region", { name: "Questions and answers", exact: true })
    .getByRole("button", { name: "Add question", exact: true }).click();
  const add = page.getByRole("dialog", { name: "Add question" });
  await add.getByRole("textbox", { name: /^Question/ }).fill("  Where is customer data stored?  ");
  await add.getByRole("textbox", { name: /^Answer/ }).fill("In two EU regions.\nBackups stay in them too.\n");
  await add.getByRole("button", { name: "Add question", exact: true }).click();
  await expect(add).toBeHidden();
  expect(updates).toHaveLength(1);
  expect(updates[0]!.faqs).toEqual([
    { question: "Where is customer data stored?", answer: "In two EU regions.\nBackups stay in them too." },
  ]);

  const row = questionsList(page).getByRole("listitem");
  await expect(row).toHaveCount(1);
  await row.getByText(/^In two EU regions\./).click();
  const edit = page.getByRole("dialog", { name: "Edit question" });
  await expect(edit.getByRole("textbox", { name: /^Question/ })).toHaveValue("Where is customer data stored?");
  await edit.getByRole("textbox", { name: /^Answer/ }).fill("In one EU region.");
  await edit.getByRole("button", { name: "Save question", exact: true }).click();
  await expect(edit).toBeHidden();
  expect(updates).toHaveLength(2);
  expect(updates[1]!.faqs).toEqual([{ question: "Where is customer data stored?", answer: "In one EU region." }]);
  await expect(row).toContainText("In one EU region.");
});

test("a question moves down, and another is removed once the operator confirms", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview({ settings: settings({ faqs }) }));
  await page.goto("/trust-center");
  const rows = questionsList(page).getByRole("listitem");
  await expect(rows).toHaveCount(3);

  await questionsList(page).getByRole("button", { name: `Actions for ${faqs[0]!.question}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Move down", exact: true }).click();
  await expect(rows).toContainText([faqs[1]!.question, faqs[0]!.question, faqs[2]!.question]);
  expect(updates.at(-1)!.faqs).toEqual([faqs[1], faqs[0], faqs[2]]);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
  await dismissToasts(page);

  await questionsList(page).getByRole("button", { name: `Actions for ${faqs[2]!.question}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Remove", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Remove this question?" });
  await confirm.getByRole("button", { name: "Remove question", exact: true }).click();
  await expect(confirm).toBeHidden();
  expect(updates).toHaveLength(2);
  expect(updates[1]!.faqs).toEqual([faqs[1], faqs[0]]);
  await expect(rows).toContainText([faqs[1]!.question, faqs[0]!.question]);
  await expect(rows).toHaveCount(2);
});

function customDomainRegion(page: Page) {
  return page.getByRole("region", { name: "Custom domain", exact: true });
}

test("a custom domain is saved lowercased, and Check DNS shows it verified once the record is found", async ({ page }) => {
  const checks: unknown[] = [];
  const updates = await serveTrustCenter(page, overview(), {
    domainChecks: [{ status: 503, error: "resolver_unavailable" }, "found"],
    checks,
  });
  await page.goto("/trust-center");
  const region = customDomainRegion(page);

  await region.getByRole("button", { name: "Add domain", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add custom domain" });
  await dialog.getByRole("textbox", { name: /^Domain/ }).fill("  Trust.Northwind.Example.  ");
  await dialog.getByRole("button", { name: "Save domain", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(updates).toHaveLength(1);
  expect(updates[0]).toMatchObject({ customDomain: DOMAIN });
  await expect(region).toContainText(DOMAIN);
  await expect(region).toContainText("Not verified");

  // DNS cannot be read: the domain stays unverified and the operator is told to try again.
  await region.getByRole("button", { name: "Check DNS", exact: true }).click();
  await expect(notifications(page)).toContainText("DNS could not be read");
  await expect(region).toContainText("Not verified");
  await dismissToasts(page);

  await region.getByRole("button", { name: "Check DNS", exact: true }).click();
  await expect(region).toContainText("Verified");
  await expect(region).not.toContainText("Not verified");
  expect(checks).toEqual([
    { workspaceId: operator.workspaceId, memberId: operator.memberId },
    { workspaceId: operator.workspaceId, memberId: operator.memberId },
  ]);
  expect(updates).toHaveLength(1);
});

test("Check DNS on a domain another workspace has verified says so and leaves it unverified", async ({ page }) => {
  const updates = await serveTrustCenter(page, overview({ settings: settings({ customDomain: unverifiedDomain(DOMAIN) }) }), {
    domainChecks: [{ status: 409, error: "conflict" }],
  });
  await page.goto("/trust-center");
  const region = customDomainRegion(page);
  await expect(region).toContainText("Not verified");

  await region.getByRole("button", { name: "Check DNS", exact: true }).click();
  await expect(notifications(page)).toContainText("Another workspace has already verified this domain.");
  await expect(region).toContainText(DOMAIN);
  await expect(region).toContainText("Not verified");
  expect(updates).toHaveLength(0);
});

test("clearing the custom domain removes it", async ({ page }) => {
  const verified = { ...unverifiedDomain(DOMAIN), verifiedAt: CHECKED_AT, checkedAt: CHECKED_AT };
  const updates = await serveTrustCenter(page, overview({ settings: settings({ customDomain: verified }) }));
  await page.goto("/trust-center");
  const region = customDomainRegion(page);
  await expect(region).toContainText(DOMAIN);

  await region.getByRole("button", { name: "Edit", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Edit custom domain" });
  const field = dialog.getByRole("textbox", { name: /^Domain/ });
  await expect(field).toHaveValue(DOMAIN);
  await field.fill("");
  await dialog.getByRole("button", { name: "Save domain", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(updates).toHaveLength(1);
  expect(updates[0]).toHaveProperty("customDomain", null);
  await expect(region.getByRole("button", { name: "Add domain", exact: true })).toBeVisible();
  await expect(region).not.toContainText(DOMAIN);
});

test("the public page shows framework status, its proof, contact and links", async ({ page }) => {
  const payload: PublicTrustCenter = {
    slug: "northwind",
    title: "Northwind Trust Center",
    summary: null,
    updatedAt: "2026-12-06T12:00:00Z",
    documents: [],
    subprocessorsEnabled: false,
    subprocessors: [],
    frameworks: [
      {
        name: "ISO 27001",
        status: "compliant",
        certificate: {
          id: "0123456789abcdef0123456789abcdef",
          title: "ISO certificate",
          access: "public",
          downloadPath: "/api/public/trust-center/northwind/documents/0123456789abcdef0123456789abcdef/download",
        },
      },
      {
        name: "SOC 2",
        status: "in_progress",
        certificate: {
          id: "11223344556677889900aabbccddeeff",
          title: "SOC 2 bridge letter",
          access: "on_request",
          downloadPath: null,
        },
      },
    ],
    ndaRequired: false,
    brandAccent: null,
    faviconUrl: null,
    faqs: [],
    contactEmail: "security@northwind.example",
    privacyUrl: "https://northwind.example/privacy",
    links: [{ label: "Status page", url: "https://status.northwind.example" }],
  };
  await page.route("**/api/public/trust-center/northwind", (route) => route.fulfill({ json: payload }));
  await page.goto("/trust/northwind");

  const frameworks = page.getByRole("region", { name: "Frameworks", exact: true });
  await expect(frameworks.getByText("Compliant", { exact: true })).toBeVisible();
  await expect(frameworks.getByText("In progress", { exact: true })).toBeVisible();
  await expect(frameworks.getByRole("link", { name: "Download ISO certificate" }))
    .toHaveAttribute("href", payload.frameworks[0]!.certificate!.downloadPath!);
  await expect(frameworks.getByRole("link", { name: /SOC 2 bridge letter/ })).toHaveCount(0);

  const contact = page.getByRole("region", { name: "Contact and links", exact: true });
  await expect(contact.getByRole("link", { name: "security@northwind.example" }))
    .toHaveAttribute("href", "mailto:security@northwind.example");
  await expect(contact.getByRole("link", { name: "Privacy notice" }))
    .toHaveAttribute("href", "https://northwind.example/privacy");
  await expect(contact.getByRole("link", { name: "Status page" }))
    .toHaveAttribute("href", "https://status.northwind.example");
});
