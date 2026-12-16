import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type Overview = components["schemas"]["TrustCenterOverview"];
type Settings = components["schemas"]["TrustCenterSettings"];
type Document = components["schemas"]["TrustCenterDocument"];
type PublicTrustCenter = components["schemas"]["PublicTrustCenter"];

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
    frameworks: [{ packId: "7", name: "SOC 2", status: null, certificateId: null }],
    pendingRequestCount: 0,
    emailAvailable: true,
    ...overrides,
  };
}

/** Serves the overview and records every settings update, answering with the merged settings. */
async function serveTrustCenter(page: Page, initial: Overview) {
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
    const { workspaceId: _workspace, memberId: _member, frameworks, ...changes } = body;
    const next = { ...current.settings, ...changes } as Settings;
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
