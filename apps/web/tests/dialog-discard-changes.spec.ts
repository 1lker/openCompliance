import { expect, test, type Page } from "@playwright/test";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { waitForFiniteAnimations } from "./support/animations";
import {
  check,
  engagementRecord,
  mockOperatorWorld,
  northwindWorld,
  operator,
  reviewerRecord,
} from "./support/auditTeamMocks";
import { discardDialog } from "./support/discard";
import { person } from "./support/people";

const scopeEntry: ScopeRegisterEntry = {
  id: "22",
  kind: "environment",
  name: "Production",
  description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Ilker Yoru"),
  revision: 1,
  revisedAt: "2026-12-01T10:11:12Z",
  revisedByMemberId: operator.memberId,
  revisedBy: person(operator.memberId, "Ilker Yoru"),
  status: "active",
  latestPeriodId: "7",
  inScopeFrom: "2026-01-01",
  retiredOn: null,
  linkedControls: 1,
  linkedRisks: 0,
};

async function setupRoutes(page: Page) {
  const world = northwindWorld();
  world.engagements = [
    engagementRecord({
      id: "eng-1",
      state: "released",
      releasedAt: "2026-12-02T09:00:00Z",
    }),
  ];
  world.reviewers["eng-1"] = [reviewerRecord("priya-shah", "Priya Shah", { lead: true })];

  await mockOperatorWorld(page, world);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/audit-engagements/eng-1/exports*", (route) =>
    route.fulfill({
      json: { access: operator, signingConfigured: false, signingFingerprint: null, exports: [], nextAfter: null },
    }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [scopeEntry], nextBefore: null } }));
  await page.route("**/api/program/scope/22", (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: scopeEntry,
        periods: [{
          id: "7",
          inScopeFrom: scopeEntry.inScopeFrom,
          enteredAt: scopeEntry.createdAt,
          enteredByMemberId: operator.memberId,
          enteredBy: scopeEntry.createdBy,
          entryReason: null,
          retiredOn: null,
          retiredAt: null,
          retiredByMemberId: null,
          retiredBy: null,
          retirementReason: null,
        }],
      },
    }));
  await page.route("**/api/program/scope/22/revisions", (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [{
          revision: 1,
          name: scopeEntry.name,
          description: scopeEntry.description,
          revisedAt: scopeEntry.createdAt,
          revisedByMemberId: operator.memberId,
          revisedBy: scopeEntry.createdBy,
        }],
        nextBefore: null,
      },
    }));
  await page.route("**/api/program/scope/22/open-work", (route) =>
    route.fulfill({ json: { access: operator, evidenceRequests: [], openEvidenceRequests: 0 } }));
}

async function openRetireScopeDialog(page: Page) {
  const peek = page.getByRole("dialog", { name: scopeEntry.name, exact: true });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `More actions for ${scopeEntry.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const dialog = page.getByRole("dialog", { name: `Retire ${scopeEntry.name}?` });
  await expect(dialog).toBeVisible();
  await waitForFiniteAnimations(page);
  return dialog;
}

test(
  "FormDialog and ReasonDialog confirm before discarding edits, single-choice dialogs close directly, and closed ConfirmDialogs leave no dangling ARIA references",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await setupRoutes(page);
    const discard = discardDialog(page);

    // 1. FormDialog (RetireScopeDialog): untouched closes directly; typed text asks on Escape and Cancel.
    await page.goto("/settings/program-scope?entry=22");
    const untouchedRetire = await openRetireScopeDialog(page);
    await page.keyboard.press("Escape");
    await expect(untouchedRetire).toBeHidden();
    await expect(discard).toHaveCount(0);

    const retireDialog = await openRetireScopeDialog(page);
    const retireReason = retireDialog.getByRole("textbox", { name: /^Reason/ });
    await retireReason.fill("Decommissioned after migrating cluster.");
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();

    // Open ConfirmDialog links valid live title and description elements.
    const openAlertRefs = await discard.evaluate((el) => {
      const lb = el.getAttribute("aria-labelledby");
      const db = el.getAttribute("aria-describedby");
      return {
        labelledbyOk: Boolean(lb && document.getElementById(lb)),
        describedbyOk: Boolean(db && document.getElementById(db)),
      };
    });
    expect(openAlertRefs).toEqual({ labelledbyOk: true, describedbyOk: true });

    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(retireDialog).toBeVisible();
    await expect(retireReason).toHaveValue("Decommissioned after migrating cluster.");

    // Cancel button in RetireScopeDialog also routes through the dirty-close guard.
    await retireDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(retireReason).toHaveValue("Decommissioned after migrating cluster.");

    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(retireDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // Reopening starts clean and closes immediately on Escape.
    const reopenedRetire = await openRetireScopeDialog(page);
    await page.keyboard.press("Escape");
    await expect(reopenedRetire).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 2. ReasonDialog (Withdraw access on an audit engagement): asks on Escape, Keep editing preserves text, Discard closes.
    await page.goto("/audits/engagements?engagement=eng-1&section=evidence");
    await page.getByRole("button", { name: `More actions for ${check.title}` }).click();
    await page.getByRole("menuitem", { name: "Withdraw access", exact: true }).click();
    const withdrawDialog = page.getByRole("dialog", { name: `Withdraw "${check.title}"?` });
    await expect(withdrawDialog).toBeVisible();
    await waitForFiniteAnimations(page);

    const withdrawReason = withdrawDialog.getByRole("textbox", { name: /^Reason/ });
    await withdrawReason.fill("Superseded by refreshed approval capture.");
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discard).toBeHidden();
    await expect(withdrawDialog).toBeVisible();
    await expect(withdrawReason).toHaveValue("Superseded by refreshed approval capture.");

    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(withdrawDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 3. Single-choice FormDialog (Change role): changing the choice closes directly on Escape without asking.
    await page.goto("/settings/members");
    await page.getByRole("button", { name: "Actions for Priya Shah" }).click();
    await page.getByRole("menuitem", { name: "Change role", exact: true }).click();
    const roleDialog = page.getByRole("dialog", { name: "Change role for Priya Shah" });
    await expect(roleDialog).toBeVisible();
    await waitForFiniteAnimations(page);

    await roleDialog.getByRole("combobox", { name: /^New role/ }).click();
    await page.getByRole("option", { name: "Operator", exact: true }).click();
    await page.keyboard.press("Escape");
    await expect(roleDialog).toBeHidden();
    await expect(discard).toHaveCount(0);

    // 4. Closed ConfirmDialogs leave no dangling aria-labelledby or aria-describedby IDREFs.
    await page.goto("/evidence");
    await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
    const closedAlertState = await page.evaluate(() => {
      const closed = Array.from(document.querySelectorAll('dialog[role="alertdialog"]:not([open])'));
      const dangling = closed.flatMap((el) => {
        const bad: string[] = [];
        for (const attr of ["aria-labelledby", "aria-describedby"] as const) {
          const id = el.getAttribute(attr);
          if (id && !document.getElementById(id)) {
            bad.push(`${attr}=${id}`);
          }
        }
        return bad;
      });
      return { closedCount: closed.length, dangling };
    });
    expect(closedAlertState.closedCount).toBeGreaterThan(0);
    expect(closedAlertState.dangling).toEqual([]);
  },
);
