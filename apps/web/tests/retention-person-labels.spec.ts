import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type MemberRow = components["schemas"]["MemberRow"];
type RetentionPreviewResponse = components["schemas"]["RetentionPreviewResponse"];
type RetentionRuleSummary = components["schemas"]["RetentionRuleSummary"];

const priya = person("priya-shah", "Priya Shah");
const access: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};

const EMAIL_ONLY = "mail.only@northwind.example";
const NAMED_EMAIL = "daniel.okafor@northwind.example";

function member(overrides: Partial<MemberRow> & Pick<MemberRow, "memberId" | "displayName" | "contactEmail">): MemberRow {
  return {
    role: "operator",
    presets: ["administrator"],
    deactivatedAt: null,
    identityLinked: false,
    codeExpiresAt: null,
    lastSignedInAt: null,
    retentionDueAt: null,
    tombstonedAt: null,
    exampleRoster: false,
    ...overrides,
  };
}

const rules: RetentionRuleSummary[] = (["connector_receipts", "uploaded_documents", "people_records", "activity_log"] as const).map(
  (evidenceClass) => ({ evidenceClass, retentionDays: null, recordCount: 3, nextDueAt: null, updatedBy: null, updatedAt: null }),
);

async function routeRetention(page: Page, preview: RetentionPreviewResponse["eligible"] = []) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/retention/overview", (route) => route.fulfill({
    json: {
      access,
      canConfigureRetention: true,
      canManageLegalHolds: true,
      rules,
      activeHoldCount: 0,
      tombstoneCount: 0,
      lastRun: null,
    } satisfies components["schemas"]["RetentionOverviewResponse"],
  }));
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => route.fulfill({
    json: { access, canManageLegalHolds: true, holds: [], nextBefore: null } satisfies components["schemas"]["LegalHoldPage"],
  }));
  await page.route(/\/api\/retention\/preview(?:\?|$)/, (route) => route.fulfill({
    json: {
      access,
      evaluatedAt: "2026-12-08T10:00:00Z",
      eligibleCount: preview.length,
      heldCount: 0,
      eligible: preview,
      held: [],
    } satisfies RetentionPreviewResponse,
  }));
}

test("the Place legal hold member picker shows a contact email once, and not at all when it is the person's name", async ({ page }) => {
  await routeRetention(page);
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: {
      access,
      signInMethod: "accessCode",
      members: [
        member({ memberId: priya.id, displayName: priya.displayName, contactEmail: null }),
        member({ memberId: "daniel-okafor", displayName: "Daniel Okafor", contactEmail: NAMED_EMAIL }),
        member({ memberId: "mail-only", displayName: EMAIL_ONLY, contactEmail: EMAIL_ONLY.toUpperCase() }),
      ],
      nextAfter: null,
    },
  }));

  await page.goto("/evidence-retention?tab=holds");
  await page.getByRole("button", { name: "Place legal hold" }).click();
  const drawer = page.getByRole("dialog", { name: "Place legal hold" });
  await drawer.getByRole("combobox", { name: "Evidence class" }).click();
  await page.getByRole("option", { name: "People records", exact: true }).click();
  await drawer.getByRole("radio", { name: "Specific record" }).click();
  await drawer.getByRole("combobox", { name: /^Workspace member/ }).click();

  const emailOnly = page.getByRole("option", { name: new RegExp(EMAIL_ONLY.replace(/\./g, "\\."), "i") });
  await expect(emailOnly).toHaveCount(1);
  expect((await emailOnly.innerText()).match(new RegExp(EMAIL_ONLY.replace(/\./g, "\\."), "gi"))).toHaveLength(1);
  await expect(page.getByRole("option", { name: /^Daniel Okafor/ })).toContainText(NAMED_EMAIL);
});
