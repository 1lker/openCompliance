import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { expect, test, type BrowserContext, type Locator, type Page } from "@playwright/test";
import { signInCodeField } from "./support/signInCode";
import { followRailLink, navigationToggle } from "./support/workspaceNavigation";
import { connectorTables, openConnectorGroups } from "./support/connectorList";
import { STEP_KEYS } from "../src/home/setupPhases";
import shellHome from "../src/i18n/en/shell-home.json" with { type: "json" };
import type { components } from "../src/generated/schema";
import { chooseEvidenceTypes, continueToEvidence } from "./support/engagementPicker";
import { checklistRegion, clickStepAction, stepRow } from "./support/firstEngagementStageAction";
import { peekFooterLink } from "./support/peekFooter";
import { chosenPerson } from "./support/personPicker";
import { dismissToasts, notifications } from "./support/toast";

type SetupChecklist = components["schemas"]["SetupChecklist"];
type SetupStep = components["schemas"]["SetupChecklistStep"];
type StepKey = SetupStep["key"];
type Role = "operator" | "reviewer" | "participant";

const enabled = process.env.OPEN_COMPLIANCE_FIRST_ENGAGEMENT_E2E === "1";
const apiBin = process.env.OPEN_COMPLIANCE_FIRST_ENGAGEMENT_API_BIN;
const databaseUrl = process.env.OPEN_COMPLIANCE_FIRST_ENGAGEMENT_DATABASE_URL;

test.use({ trace: "off", screenshot: "off", video: "off" });
test.skip(
  !enabled || !apiBin || !databaseUrl,
  "Run scripts/test-first-engagement.sh against a real server and database.",
);

const { setup } = shellHome;

const NOT_AVAILABLE_STEPS: readonly StepKey[] = [
  "training_completed",
  "risks_approved",
  "auditor_request_list_ready",
];

const AVAILABLE_STEPS: readonly StepKey[] = [
  "frameworks_active",
  "scope_recorded",
  "applicability_recorded",
  "requirements_mapped",
  "responsibilities_assigned",
  "owners_assigned",
  "reviews_scheduled",
  "policies_in_force",
  "evidence_collected",
  "policies_acknowledged",
  "connectors_working",
  "vendors_tiered",
  "risks_assessed",
  "auditor_invited",
];

function issueAccessCode(workspace: string, member: string, role: Role): string {
  if (!apiBin || !databaseUrl) {
    throw new Error("Real server harness environment variables are required");
  }
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: process.env.TMPDIR,
    DATABASE_URL: databaseUrl,
    ...(process.env.SSL_CERT_FILE ? { SSL_CERT_FILE: process.env.SSL_CERT_FILE } : {}),
    ...(process.env.SSL_CERT_DIR ? { SSL_CERT_DIR: process.env.SSL_CERT_DIR } : {}),
  };
  const code = execFileSync(apiBin, ["issue-access", workspace, member, role], {
    encoding: "utf8",
    env,
  }).trim();
  if (!/^[0-9a-f]{64}$/.test(code)) {
    throw new Error("Expected a 64-hex access code from open-compliance-api issue-access");
  }
  return code;
}

function addDays(isoDate: string, days: number): string {
  const date = new Date(`${isoDate}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

/**
 * The calendar day on the browser's own clock. The policy review form takes "today" from it, and it differs from the
 * server's UTC day for part of every day wherever the browser's time zone is not UTC.
 */
async function browserToday(page: Page): Promise<string> {
  return page.evaluate(() => {
    const now = new Date();
    const month = String(now.getMonth() + 1).padStart(2, "0");
    const day = String(now.getDate()).padStart(2, "0");
    return `${now.getFullYear()}-${month}-${day}`;
  });
}

async function readChecklist(context: BrowserContext): Promise<SetupChecklist> {
  const response = await context.request.get("/api/workspace/setup-checklist");
  expect(response.status()).toBe(200);
  return (await response.json()) as SetupChecklist;
}

function stepOf(checklist: SetupChecklist, key: StepKey): SetupStep {
  for (const stage of checklist.stages) {
    const found = stage.steps.find((entry) => entry.key === key);
    if (found) return found;
  }
  throw new Error(`Missing step ${key} in setup checklist response`);
}

async function closeAnyDialog(page: Page) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const dialog = page.getByRole("dialog").last();
    if (!(await dialog.isVisible().catch(() => false))) return;
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  }
}

async function openNavigation(page: Page): Promise<Locator> {
  await closeAnyDialog(page);
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav).toBeVisible();
    return nav;
  }
  const toggle = navigationToggle(page);
  await expect(toggle).toBeVisible();
  // A toast over the bottom bar covers "More" until it is closed, as it would for a person.
  await dismissToasts(page);
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function navigateTo(page: Page, label: string, expectedUrl: RegExp) {
  const nav = await openNavigation(page);
  await followRailLink(nav, label);
  await expect(page).toHaveURL(expectedUrl);
}

async function openConnector(page: Page, name: string, expectedUrl: RegExp) {
  // The list folds Not connected, where a connector not set up yet is listed.
  await openConnectorGroups(page);
  await connectorTables(page).getByRole("link", { name, exact: true }).click();
  await expect(page).toHaveURL(expectedUrl);
  await expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();
}

async function goHomeAndReadChecklist(page: Page): Promise<SetupChecklist> {
  const checklistRead = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/workspace/setup-checklist"
      && response.request().method() === "GET"
      && response.status() === 200,
  );
  if (new URL(page.url()).pathname === "/") {
    await page.reload();
  } else {
    await navigateTo(page, "Home", /\/(?:#setup-stages)?$/);
  }
  const response = await checklistRead;
  const checklist = (await response.json()) as SetupChecklist;
  if (!checklist.complete) await showAllPhases(page);
  return checklist;
}

async function loadCompletedHome(page: Page): Promise<SetupChecklist> {
  const checklistRead = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/workspace/setup-checklist"
      && response.request().method() === "GET"
      && response.status() === 200,
  );
  const myWorkRead = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/my-work"
      && response.request().method() === "GET"
      && response.status() === 200,
  );
  const packsRead = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/framework-packs"
      && response.request().method() === "GET"
      && response.status() === 200,
  );
  const pending = Promise.all([checklistRead, myWorkRead, packsRead]);
  pending.catch(() => undefined);
  if (new URL(page.url()).pathname === "/") {
    await page.reload();
  } else {
    await navigateTo(page, "Home", /\/(?:#setup-stages)?$/);
  }
  const [checklistResponse] = await pending;
  const checklist = (await checklistResponse.json()) as SetupChecklist;
  expect(checklist.complete).toBe(true);

  const queueRegion = page.getByRole("region", { name: "Needs attention", exact: true });
  await expect(queueRegion).toBeVisible();
  await expect(queueRegion.getByRole("status", { name: "Loading your work" })).toHaveCount(0);
  await expect(queueRegion.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(queueRegion.getByText("Not available", { exact: true })).toHaveCount(0);
  await expect(
    queueRegion
      .getByText("Nothing is waiting for you.", { exact: true })
      .or(queueRegion.getByRole("list")),
  ).toBeVisible();
  await expect(page.getByRole("region", { name: "Coverage", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toBeVisible();
  await expect(checklistRegion(page)).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  return checklist;
}

/** My work once it has read: the empty line, or the queue's list rows under their group headings. */
async function expectMyWorkRead(page: Page) {
  const main = page.getByRole("main");
  await expect(
    main
      .getByRole("status")
      .filter({ hasText: "Nothing is assigned to you." })
      .or(main.getByRole("region").getByRole("listitem"))
      .first(),
  ).toBeVisible();
}

async function showAllPhases(page: Page) {
  const phases = checklistRegion(page).getByRole("button");
  await expect(phases.first()).toBeVisible();
  for (const phase of await phases.all()) {
    if (await phase.getAttribute("aria-expanded") === "false") await phase.click();
    await expect(phase).toHaveAttribute("aria-expanded", "true");
  }
}

async function expectStepDone(page: Page, stepTitle: string) {
  const row = stepRow(page, stepTitle);
  await expect(async () => {
    await expect(row).toBeVisible({ timeout: 1_000 });
    await expect(row.getByRole("link"), `${stepTitle} should offer no action link once done`).toHaveCount(0, { timeout: 1_000 });
  }).toPass();
}

async function signInUi(page: Page, path: string, code: string) {
  await page.goto(path);
  const input = await signInCodeField(page);
  await input.fill(code);
  const sessionCreated = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/api/session"
      && response.request().method() === "POST",
  );
  await input.press("Enter");
  expect((await sessionCreated).status()).toBe(204);
}

async function selectOption(page: Page, scope: Page | Locator, fieldName: RegExp, optionName?: RegExp | string) {
  const trigger = scope
    .getByRole("combobox", { name: fieldName })
    .or(scope.getByRole("button", { name: fieldName }))
    .first();
  await trigger.click();
  const option = optionName
    ? page.getByRole("option", { name: optionName })
    : page.getByRole("option").first();
  await expect(option).toBeVisible();
  await option.click();
}

async function selectPerson(page: Page, scope: Page | Locator, fieldLabel: string) {
  const escaped = fieldLabel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  await selectOption(page, scope, new RegExp(`^${escaped}`));
  await expect(chosenPerson(scope, fieldLabel)).toBeFocused();
}

/**
 * A form that names the signed-in member as owner. The field reads their name from the server first and shows them
 * on a token that covers the search box, so a click before then lands on the token.
 */
async function expectSignedInOwner(scope: Page | Locator, fieldLabel: string) {
  await expect(chosenPerson(scope, fieldLabel)).toBeVisible();
}

async function fillDate(scope: Page | Locator, label: string | RegExp, isoDate: string) {
  await scope.getByRole("combobox", { name: label }).fill(isoDate);
}

async function openRecord(page: Page, title: string) {
  await page.getByRole("link", { name: title, exact: true }).click();
  const fullHeading = page.getByRole("heading", { level: 1, name: title, exact: true });
  const peekDialog = page.getByRole("dialog", { name: title, exact: true });
  await expect(fullHeading.or(peekDialog)).toBeVisible();
  if (await peekDialog.isVisible()) {
    await (await peekFooterLink(peekDialog, "Open full record")).click();
  }
  await expect(fullHeading).toBeVisible();
}

test(
  "a new workspace completes every setup checklist stage through the real API to its first audit engagement",
  async ({ browser, baseURL, viewport }, info) => {
    test.setTimeout(180_000);
    const runId = randomBytes(4).toString("hex");
    const workspace = `e2e-${info.project.name.replace(/[^a-z0-9-]/gi, "").toLowerCase()}-${runId}`;
    const operatorCode = issueAccessCode(workspace, "setup-operator", "operator");
    const participantCode = issueAccessCode(workspace, "setup-participant", "participant");
    const reviewerCode = issueAccessCode(workspace, "setup-auditor", "reviewer");

    // The journey is about the work, not the motion: with reduced motion the rail, drawers and toasts change at once,
    // so a click never meets a surface that is still moving. The motion itself has its own specs.
    const operatorContext = await browser.newContext({ baseURL, viewport, reducedMotion: "reduce" });
    const participantContext = await browser.newContext({ baseURL, viewport, reducedMotion: "reduce" });
    const reviewerContext = await browser.newContext({ baseURL, viewport, reducedMotion: "reduce" });

    const controlTitle = "Production change control";
    const statementTitle = "Initial applicability statement";
    const policyTitle = "Change management policy";
    const evidenceItemName = "Change log export";
    const documentTitle = "Change log Q1";
    const vendorName = "Cloud Host";
    const riskTitle = "Release outage";
    const engagementTitle = "First audit engagement";

    try {
      const page = await operatorContext.newPage();
      page.setDefaultTimeout(20_000);

      // 0. Sign in to the brand-new workspace and verify Home shows every setup stage to do.
      const initialChecklistRead = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname === "/api/workspace/setup-checklist"
          && response.request().method() === "GET"
          && response.status() === 200,
      );
      await signInUi(page, "/", operatorCode);
      // A new workspace opens the first sign-in setup over Home; leave it to reach the checklist.
      await page.getByRole("button", { name: "Set up later", exact: true }).click();
      await expect(checklistRegion(page)).toBeVisible();
      const fresh = (await (await initialChecklistRead).json()) as SetupChecklist;
      const todayUtc = fresh.asOf.slice(0, 10);
      const nextYearUtc = addDays(todayUtc, 365);
      const periodStartUtc = addDays(todayUtc, -30);
      const periodEndUtc = addDays(todayUtc, 1);

      expect(fresh.complete).toBe(false);
      expect(fresh.stages).toHaveLength(9);
      expect(fresh.stages.flatMap((stage) => stage.steps.map((step) => step.key)).sort()).toEqual([...STEP_KEYS].sort());
      await showAllPhases(page);
      for (const key of AVAILABLE_STEPS) {
        await expect(stepRow(page, setup.step[key]).getByRole("link")).toHaveCount(1);
        expect(stepOf(fresh, key).state, `${key} starts to_do`).toBe("to_do");
      }
      for (const key of NOT_AVAILABLE_STEPS) {
        expect(stepOf(fresh, key).state, `${key} starts not_available`).toBe("not_available");
      }

      // 1a. Frameworks and scope -> activate a framework by importing a custom 1-requirement pack.
      await clickStepAction(page, setup.step.frameworks_active, /\/frameworks$/);
      // Wait for FrameworksScreen to replace the route skeleton so the header ImportPackDrawer does not remount.
      await expect(page.getByRole("region", { name: "All frameworks", exact: true })).toBeVisible();
      const importBtn = page.getByRole("button", { name: "Import custom pack", exact: true });
      if (await importBtn.isVisible()) {
        await importBtn.click();
      } else {
        await page.getByRole("button", { name: "More framework actions", exact: true }).click();
        await page.getByRole("menuitem", { name: "Import custom pack", exact: true }).click();
      }
      const importDrawer = page.getByRole("dialog", { name: "Import custom pack", exact: true });
      await expect(importDrawer).toBeVisible();
      await importDrawer.locator('input[type="file"]').setInputFiles({
        name: "internal-ops.csv",
        mimeType: "text/csv",
        buffer: Buffer.from("identifier,title,parent\nOPS-1,Production change control,\n"),
      });
      await importDrawer.getByLabel(/^Framework identifier/i).fill("internal-ops");
      await importDrawer.getByLabel(/^Framework name/i).fill("Internal operations");
      await importDrawer.getByLabel(/^Edition/i).fill("2026");
      await importDrawer.getByLabel(/^Source note/i).fill("Workspace operations baseline");
      await importDrawer.getByLabel(/^Licence note/i).fill("Internal use");
      await importDrawer.getByRole("button", { name: "Check file", exact: true }).click();
      const importSubmit = importDrawer.getByRole("button", { name: "Import and activate", exact: true });
      await expect(importSubmit).toBeVisible();
      await importSubmit.click();
      await expect(page).toHaveURL(/\/frameworks\?pack=custom%2Finternal-ops%2F2026/);

      const afterFramework = await goHomeAndReadChecklist(page);
      expect(stepOf(afterFramework, "frameworks_active").state).toBe("done");
      expect(stepOf(afterFramework, "requirements_mapped").state).toBe("to_do");
      expect(afterFramework.complete).toBe(false);

      // 1b. Frameworks and scope -> record all three program scope kinds (system, entity, environment).
      await clickStepAction(page, setup.step.scope_recorded, /\/settings\/program-scope$/);
      const scopeEntries: ReadonlyArray<readonly [kindLabel: RegExp, name: string, description: string]> = [
        [/^System\b/i, "Payments API", "Production payment service"],
        [/^Organizational entity\b|^Entity\b/i, "Northwind Ltd", "Operating company"],
        [/^Environment\b/i, "Production", "Customer-facing production environment"],
      ];
      for (const [kindLabel, name, description] of scopeEntries) {
        await page.getByRole("button", { name: "Add scope entry", exact: true }).click();
        const scopeDrawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
        await expect(scopeDrawer).toBeVisible();
        await selectOption(page, scopeDrawer, /^Scope type/, kindLabel);
        await scopeDrawer.getByLabel(/^Name/).fill(name);
        await scopeDrawer.getByLabel(/^Description/).fill(description);
        await scopeDrawer.getByRole("button", { name: "Save scope entry", exact: true }).click();
        await expect(scopeDrawer).toBeHidden();
        // Saving opens the newly created entry in the Settings pane; its back row returns to the list for the next entry.
        const entryPeek = page.getByRole("dialog", { name, exact: true });
        await expect(entryPeek).toBeVisible();
        await entryPeek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
        await expect(entryPeek).toBeHidden();
      }

      const afterScope = await goHomeAndReadChecklist(page);
      expect(stepOf(afterScope, "scope_recorded").state).toBe("done");
      expect(stepOf(afterScope, "scope_recorded").counts).toEqual([{ done: 3, total: 3 }]);

      // 2a. Controls and owners -> create one applicable control with owner and next review date.
      await navigateTo(page, "Controls", /\/controls$/);
      await expect(page.getByRole("heading", { level: 2, name: "No controls yet", exact: true })).toBeVisible();
      await page.getByRole("button", { name: "New control", exact: true }).click();
      const controlDrawer = page.getByRole("dialog", { name: "New control", exact: true });
      await expect(controlDrawer).toBeVisible();
      await controlDrawer.getByLabel(/^Title/).fill(controlTitle);
      await controlDrawer.getByLabel(/^Objective/).fill("Every production release is reviewed before deployment.");
      await controlDrawer.getByLabel(/^Scope/).fill("Production services");
      await expectSignedInOwner(controlDrawer, "Control owner");
      await fillDate(controlDrawer, /^Next review date/, nextYearUtc);
      await controlDrawer.getByRole("button", { name: "Save control", exact: true }).click();
      await expect(controlDrawer).toBeHidden();
      // Saving opens the newly created control's peek drawer; wait for it and dismiss it before going Home.
      const controlPeek = page.getByRole("dialog", { name: controlTitle, exact: true });
      await expect(controlPeek).toBeVisible();
      await closeAnyDialog(page);

      const afterControl = await goHomeAndReadChecklist(page);
      expect(stepOf(afterControl, "owners_assigned").state).toBe("done");
      expect(stepOf(afterControl, "reviews_scheduled").state).toBe("done");
      expect(stepOf(afterControl, "requirements_mapped").state).toBe("to_do");

      // 2b. Controls and owners -> map OPS-1 to the control via the checklist's stage link.
      await clickStepAction(page, setup.step.requirements_mapped, /\/frameworks\?pack=custom%2Finternal-ops%2F2026/);
      await page.getByRole("button", { name: "Map control", exact: true }).first().click();
      const mapDrawer = page.getByRole("dialog", { name: "Map control", exact: true });
      await expect(mapDrawer).toBeVisible();
      await selectOption(page, mapDrawer, /^Requirement/, /OPS-1/);
      await mapDrawer.getByRole("checkbox", { name: controlTitle, exact: true }).check();
      await mapDrawer.getByRole("button", { name: "Map control", exact: true }).click();
      await expect(mapDrawer).toBeHidden();

      const afterMapping = await goHomeAndReadChecklist(page);
      expect(stepOf(afterMapping, "requirements_mapped").state).toBe("done");
      expect(stepOf(afterMapping, "responsibilities_assigned").state).toBe("to_do");

      // 2c. Controls and owners -> name a holder for every program responsibility via the checklist's stage link.
      await clickStepAction(page, setup.step.responsibilities_assigned, /\/settings\/responsibilities$/);
      const responsibilities = page.getByRole("table", { name: "Program responsibilities", exact: true });
      const unheld = responsibilities.getByRole("combobox", { name: "Holder: No holder", exact: true });
      await expect(unheld).toHaveCount(5);
      for (let left = 4; left >= 0; left -= 1) {
        // A toast from the previous save can cover the next row on a narrow screen, as it would for a person.
        await dismissToasts(page);
        await unheld.first().click();
        const holder = page.getByRole("option").first();
        await expect(holder).toBeVisible();
        await holder.click();
        await expect(unheld).toHaveCount(left);
      }

      const afterResponsibilities = await goHomeAndReadChecklist(page);
      expect(stepOf(afterResponsibilities, "responsibilities_assigned").state).toBe("done");
      expect(stepOf(afterResponsibilities, "responsibilities_assigned").counts).toEqual([{ done: 5, total: 5 }]);
      for (const key of ["requirements_mapped", "responsibilities_assigned", "owners_assigned", "reviews_scheduled"] as const) {
        await expectStepDone(page, setup.step[key]);
      }

      // 1c. Frameworks and scope -> record Statement of Applicability covering the control.
      await clickStepAction(
        page,
        setup.step.applicability_recorded,
        /\/applicability-statements$/,
        /\/frameworks\?tab=applicability$/,
      );
      await page.getByRole("button", { name: "New statement", exact: true }).click();
      const soaDrawer = page.getByRole("dialog", { name: "New statement", exact: true });
      await expect(soaDrawer).toBeVisible();
      await soaDrawer.getByLabel(/^Title/).fill(statementTitle);
      // Every applicable control starts ticked; the control is one of them.
      await expect(soaDrawer.getByRole("checkbox", { name: controlTitle, exact: true })).toBeChecked();
      await soaDrawer.getByRole("button", { name: "Save statement", exact: true }).click();
      await expect(soaDrawer).toBeHidden();

      const afterSoa = await goHomeAndReadChecklist(page);
      expect(stepOf(afterSoa, "applicability_recorded").state).toBe("done");
      for (const key of ["frameworks_active", "scope_recorded", "applicability_recorded"] as const) {
        await expectStepDone(page, setup.step[key]);
      }

      // 3. Policies -> create a policy, link it to the control, submit and approve it in force.
      await clickStepAction(page, setup.step.policies_in_force, /\/policies$/);
      await page.getByRole("button", { name: "New policy", exact: true }).click();
      const policyDrawer = page.getByRole("dialog", { name: "New policy", exact: true });
      await expect(policyDrawer).toBeVisible();
      await policyDrawer.getByLabel(/^Policy title/i).fill(policyTitle);
      await policyDrawer.getByLabel(/^Policy text/i).fill("Production changes require documented review and approval.");
      await policyDrawer.getByRole("button", { name: "Save draft", exact: true }).click();
      await expect(policyDrawer).toBeHidden();
      await expect(page.getByRole("heading", { level: 1, name: policyTitle, exact: true })).toBeVisible();

      await page.getByRole("tab", { name: /^Controls\b/ }).click();
      await page.getByRole("button", { name: "Link controls", exact: true }).click();
      const linkControlsDrawer = page.getByRole("dialog", { name: "Link controls", exact: true });
      await expect(linkControlsDrawer).toBeVisible();
      await selectOption(page, linkControlsDrawer, /^Controls/, controlTitle);
      await linkControlsDrawer.getByRole("button", { name: "Link controls", exact: true }).click();
      await expect(linkControlsDrawer).toBeHidden();

      await page.getByRole("button", { name: "Submit for review", exact: true }).click();
      const reviewButton = page.getByRole("button", { name: "Review revision", exact: true });
      await expect(reviewButton).toBeVisible();
      await reviewButton.click();
      const reviewDrawer = page.getByRole("dialog", { name: "Review revision", exact: true });
      await expect(reviewDrawer).toBeVisible();
      await reviewDrawer.getByRole("radio", { name: /^Approve\b/ }).check();
      await reviewDrawer.getByLabel(/^Review reason/i).fill("Approved for workspace operations.");
      await fillDate(reviewDrawer, "Effective from", await browserToday(page));
      await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
      const confirmApprove = page.getByRole("alertdialog");
      await expect(confirmApprove).toBeVisible();
      await confirmApprove.getByRole("button", { name: "Approve revision", exact: true }).click();
      await expect(reviewDrawer).toBeHidden();
      // The confirmation follows a read of the record that starts after the drawer closes. Wait for it, as a person
      // does, so that closing the toasts on the way home closes this one too.
      await expect(notifications(page).getByText("Review recorded for revision 1.", { exact: true })).toBeVisible();

      const afterPolicy = await goHomeAndReadChecklist(page);
      expect(stepOf(afterPolicy, "policies_in_force").state).toBe("done");
      await expectStepDone(page, setup.step.policies_in_force);

      // 4. Evidence -> add a required evidence item on the control, upload a PDF document and link it.
      await clickStepAction(page, setup.step.evidence_collected, /\/controls$/);
      await openRecord(page, controlTitle);
      await page.getByRole("button", { name: "Add evidence", exact: true }).click();
      const itemDrawer = page.getByRole("dialog", { name: "Add evidence item", exact: true });
      await expect(itemDrawer).toBeVisible();
      await itemDrawer.getByLabel(/^Name/).fill(evidenceItemName);
      await itemDrawer.getByLabel(/^Description/).fill("Export of approved production changes.");
      await itemDrawer.getByLabel(/^Provided by/).fill("Engineering");
      await selectOption(page, itemDrawer, /^Need/, /^Required$/);
      await itemDrawer.getByRole("button", { name: "Add item", exact: true }).click();
      await expect(itemDrawer).toBeHidden();

      const afterItem = await goHomeAndReadChecklist(page);
      expect(stepOf(afterItem, "evidence_collected").state).toBe("to_do");
      expect(stepOf(afterItem, "evidence_collected").counts).toMatchObject([{ done: 0, total: 1 }]);
      // With a required item missing its document, the Evidence stage now opens the pack's missing documents view.
      await expect(stepRow(page, setup.step.evidence_collected).getByRole("link")).toHaveAttribute(
        "href",
        /\/frameworks\?pack=custom%2Finternal-ops%2F2026&missing=documents/,
      );

      // Upload a real PDF through Evidence -> Documents.
      await navigateTo(page, "Evidence", /\/evidence$/);
      await page
        .getByRole("navigation", { name: "Evidence sections", exact: true })
        .getByRole("link", { name: "Documents", exact: true })
        .click();
      await expect(page).toHaveURL(/\/evidence\?section=documents/);
      await page.getByRole("button", { name: "Upload document", exact: true }).click();
      const uploadDrawer = page.getByRole("dialog", { name: "Upload document", exact: true });
      await expect(uploadDrawer).toBeVisible();
      await uploadDrawer.locator('input[type="file"]').setInputFiles({
        name: "change-log-q1.pdf",
        mimeType: "application/pdf",
        buffer: Buffer.from("%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"),
      });
      await uploadDrawer.getByLabel(/^Title/i).fill(documentTitle);
      await uploadDrawer.getByRole("button", { name: "Upload document", exact: true }).click();
      await expect(uploadDrawer).toBeHidden();

      // Link the uploaded document to the control's required evidence item.
      await navigateTo(page, "Controls", /\/controls$/);
      await openRecord(page, controlTitle);
      await page
        .getByRole("region", { name: "Evidence items", exact: true })
        .getByRole("listitem")
        .filter({ hasText: evidenceItemName })
        .getByRole("button", { name: new RegExp(`^${evidenceItemName}`) })
        .click();
      const linkDocDrawer = page.getByRole("dialog", { name: "Link document", exact: true });
      await expect(linkDocDrawer).toBeVisible();
      await selectOption(page, linkDocDrawer, /^Document/, documentTitle);
      await expect(linkDocDrawer.getByRole("combobox", { name: "Version" })).toContainText("Version 1");
      await fillDate(linkDocDrawer, "Evidence date", todayUtc);
      await linkDocDrawer.getByRole("button", { name: "Link document", exact: true }).click();
      await expect(linkDocDrawer).toBeHidden();

      const afterEvidence = await goHomeAndReadChecklist(page);
      expect(stepOf(afterEvidence, "evidence_collected").state).toBe("done");
      await expectStepDone(page, setup.step.evidence_collected);

      // 5. People -> assign policy acknowledgement to the participant and have them acknowledge it.
      await clickStepAction(page, setup.step.policies_acknowledged, /\/policies$/);
      await page.getByRole("link", { name: policyTitle, exact: true }).click();
      if ((page.viewportSize()?.width ?? 1440) >= 640) {
        await page.getByRole("dialog", { name: policyTitle }).getByRole("link", { name: "Open full record", exact: true }).click();
      }
      await expect(page.getByRole("heading", { level: 1, name: policyTitle, exact: true })).toBeVisible();
      await page.getByRole("tab", { name: /^Acknowledgements\b/ }).click();
      await page.getByRole("button", { name: "More policy actions", exact: true }).click();
      const peopleRead = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname === "/api/program/policy-audience/people"
          && response.request().method() === "GET"
          && response.status() === 200,
      );
      await page.getByRole("menuitem", { name: "Assign policy", exact: true }).click();
      await peopleRead;
      const assignDrawer = page.getByRole("dialog", { name: "Assign policy", exact: true });
      await expect(assignDrawer).toBeVisible();
      await assignDrawer.getByRole("button", { name: /^People/ }).click();
      const participantOption = page.getByRole("option", { name: /setup-participant/ });
      await expect(participantOption).toBeVisible();
      await participantOption.click();
      await page.keyboard.press("Escape");
      await assignDrawer.getByRole("textbox", { name: /^Due window \(days\)/ }).fill("14");
      await assignDrawer.getByRole("button", { name: "Assign policy", exact: true }).click();
      await expect(assignDrawer).toBeHidden();
      await expect(
        page.getByRole("table", { name: "Policy acknowledgement recipients" }),
      ).toContainText("setup-participant");

      const afterAssign = await goHomeAndReadChecklist(page);
      expect(stepOf(afterAssign, "policies_acknowledged").state).toBe("to_do");
      expect(stepOf(afterAssign, "policies_acknowledged").counts).toEqual([{ done: 0, total: 1 }]);

      // Participant signs in via a separate real browser context and acknowledges the policy.
      const participantPage = await participantContext.newPage();
      participantPage.setDefaultTimeout(20_000);
      await signInUi(participantPage, "/assigned-policies", participantCode);
      await expect(participantPage.getByRole("heading", { level: 1, name: "Assigned policies", exact: true })).toBeVisible();
      await participantPage.getByRole("button", { name: policyTitle, exact: true }).click();
      await participantPage.getByRole("button", { name: "Acknowledge revision", exact: true }).click();
      await expect(participantPage.getByRole("button", { name: "Acknowledge revision", exact: true })).toHaveCount(0);
      // Role boundary against the real server: participants cannot read or see the setup checklist.
      await expect(checklistRegion(participantPage)).toHaveCount(0);
      const participantChecklistResponse = await participantContext.request.get("/api/workspace/setup-checklist");
      expect(participantChecklistResponse.status()).toBe(403);

      const afterAck = await goHomeAndReadChecklist(page);
      expect(stepOf(afterAck, "policies_acknowledged").state).toBe("done");
      expect(stepOf(afterAck, "training_completed").state).toBe("not_available");
      await expectStepDone(page, setup.step.policies_acknowledged);

      // 6. Vendors -> add a vendor and answer its tier questions.
      await clickStepAction(page, setup.step.vendors_tiered, /\/vendors$/);
      await page.getByRole("button", { name: "Add vendor", exact: true }).first().click();
      const vendorDrawer = page.getByRole("dialog", { name: "Add vendor", exact: true });
      await expect(vendorDrawer).toBeVisible();
      await vendorDrawer.getByRole("textbox", { name: /^Name/ }).fill(vendorName);
      await vendorDrawer.getByRole("textbox", { name: /^Service provided/ }).fill("Managed hosting infrastructure");
      await selectOption(page, vendorDrawer, /^Data shared/, /^No company data$/i);
      await selectOption(page, vendorDrawer, /^Processing role/, /^Not a processor\b/i);
      await vendorDrawer.getByRole("textbox", { name: /^Country/ }).fill("Ireland");
      await vendorDrawer.getByRole("button", { name: "Add vendor", exact: true }).click();
      await expect(vendorDrawer).toBeHidden();

      const afterVendorAdded = await goHomeAndReadChecklist(page);
      expect(stepOf(afterVendorAdded, "vendors_tiered").state).toBe("to_do");
      expect(stepOf(afterVendorAdded, "vendors_tiered").counts).toEqual([{ done: 0, total: 1 }]);

      await clickStepAction(page, setup.step.vendors_tiered, /\/vendors$/);
      await openRecord(page, vendorName);
      await page.getByRole("button", { name: "Answer tier questions", exact: true }).click();
      const tierDrawer = page.getByRole("dialog", { name: "Answer tier questions", exact: true });
      await expect(tierDrawer).toBeVisible();
      const radioGroups = tierDrawer.getByRole("radiogroup");
      const groupCount = await radioGroups.count();
      expect(groupCount).toBeGreaterThan(0);
      for (let index = 0; index < groupCount; index += 1) {
        await radioGroups.nth(index).getByRole("radio").first().check();
      }
      await tierDrawer.getByRole("button", { name: "Set tier", exact: true }).click();
      await expect(tierDrawer).toBeHidden();

      const afterVendorTiered = await goHomeAndReadChecklist(page);
      expect(stepOf(afterVendorTiered, "vendors_tiered").state).toBe("done");
      await expectStepDone(page, setup.step.vendors_tiered);

      // 7. Risks -> add and assess a risk with likelihood, impact and treatment.
      await clickStepAction(page, setup.step.risks_assessed, /\/risk-register$/);
      await page.getByRole("button", { name: "Add risk", exact: true }).first().click();
      const riskDrawer = page.getByRole("dialog", { name: "Add risk", exact: true });
      await expect(riskDrawer).toBeVisible();
      await riskDrawer.getByRole("textbox", { name: /^Title/ }).fill(riskTitle);
      await riskDrawer.getByRole("textbox", { name: /^Risk statement/ }).fill("Unreviewed release disrupts production service.");
      await expectSignedInOwner(riskDrawer, "Risk owner");
      await selectOption(page, riskDrawer, /^Likelihood/, "3 Possible");
      await selectOption(page, riskDrawer, /^Impact/, "5 Severe");
      await selectOption(page, riskDrawer, /^Treatment strategy/, /^Mitigate$/i);
      await riskDrawer.getByRole("textbox", { name: /^Treatment rationale/ }).fill("Automated pre-release approval checks.");
      await riskDrawer.getByRole("button", { name: "Save risk", exact: true }).click();
      await expect(riskDrawer).toBeHidden();

      const afterRisk = await goHomeAndReadChecklist(page);
      expect(stepOf(afterRisk, "risks_assessed").state).toBe("done");
      expect(stepOf(afterRisk, "risks_approved").state).toBe("not_available");
      await expectStepDone(page, setup.step.risks_assessed);

      // 8a. Audit -> create the first engagement (without a reviewer yet) and confirm Audit stays open.
      await clickStepAction(page, setup.step.auditor_invited, /\/audits\/engagements$/);
      await page.getByRole("button", { name: "New engagement", exact: true }).click();
      const engagementDrawer = page.getByRole("dialog", { name: "Create audit engagement", exact: true });
      await expect(engagementDrawer).toBeVisible();
      await engagementDrawer.getByRole("textbox", { name: /^Engagement title/ }).fill(engagementTitle);
      await selectOption(page, engagementDrawer, /^Audit type/, /^SOC 2 Type 2/);
      await fillDate(engagementDrawer, "Audit period start", periodStartUtc);
      await fillDate(engagementDrawer, "Audit period end", periodEndUtc);
      await fillDate(engagementDrawer, "Access starts", todayUtc);
      await fillDate(engagementDrawer, "Access ends", nextYearUtc);
      await continueToEvidence(engagementDrawer);
      await chooseEvidenceTypes(page, ["Applicability statement"], engagementDrawer);
      await engagementDrawer.getByRole("checkbox", { name: statementTitle, exact: true }).check();
      await engagementDrawer.getByRole("button", { name: "Create engagement", exact: true }).click();
      await expect(page.getByRole("heading", { level: 1, name: engagementTitle, exact: true })).toBeVisible();

      const afterEngagementCreated = await goHomeAndReadChecklist(page);
      expect(stepOf(afterEngagementCreated, "auditor_invited").state).toBe("to_do");
      expect(stepOf(afterEngagementCreated, "auditor_invited").counts).toEqual([{ done: 0, total: 1 }]);
      expect(afterEngagementCreated.complete).toBe(false);
      await expect(checklistRegion(page)).toBeVisible();

      // 8b. Audit -> invite the auditor to the engagement; every stage except Systems is now done.
      await clickStepAction(page, setup.step.auditor_invited, /\/audits\/engagements$/);
      await openRecord(page, engagementTitle);
      await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: /^Audit team\b/ }).click();
      await page.getByRole("button", { name: "Invite reviewer", exact: true }).click();
      const inviteDrawer = page.getByRole("dialog", { name: "Invite reviewer", exact: true });
      await expect(inviteDrawer).toBeVisible();
      await selectPerson(page, inviteDrawer, "Reviewer");
      await inviteDrawer.getByRole("button", { name: "Invite reviewer", exact: true }).click();
      await expect(inviteDrawer).toBeHidden();

      const afterAuditorInvited = await goHomeAndReadChecklist(page);
      expect(stepOf(afterAuditorInvited, "auditor_invited").state).toBe("done");
      expect(stepOf(afterAuditorInvited, "auditor_invited").counts).toEqual([{ done: 1, total: 1 }]);
      expect(stepOf(afterAuditorInvited, "auditor_request_list_ready").state).toBe("not_available");
      await expectStepDone(page, setup.step.auditor_invited);
      expect(afterAuditorInvited.complete).toBe(false);
      for (const stage of afterAuditorInvited.stages) {
        const expectedDone = stage.key !== "systems";
        const isDone = stage.steps.every((entry) => entry.state !== "to_do");
        expect(isDone, `stage ${stage.key}`).toBe(expectedDone);
      }

      // Role boundary against the real server: the invited reviewer cannot read or see the setup checklist.
      const reviewerPage = await reviewerContext.newPage();
      reviewerPage.setDefaultTimeout(20_000);
      await signInUi(reviewerPage, "/", reviewerCode);
      await expect(reviewerPage).toHaveURL(/\/my-work$/);
      await expect(reviewerPage.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
      await expectMyWorkRead(reviewerPage);
      await expect(reviewerPage.locator('[aria-busy="true"]')).toHaveCount(0);
      await expect(checklistRegion(reviewerPage)).toHaveCount(0);

      // Signed in as the reviewer, / lands on My work without any setup checklist.
      await reviewerPage.goto("/");
      await expect(reviewerPage).toHaveURL(/\/my-work$/);
      await expect(reviewerPage.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
      await expectMyWorkRead(reviewerPage);
      await expect(reviewerPage.locator('[aria-busy="true"]')).toHaveCount(0);
      await expect(checklistRegion(reviewerPage)).toHaveCount(0);

      const reviewerChecklistResponse = await reviewerContext.request.get("/api/workspace/setup-checklist");
      expect(reviewerChecklistResponse.status()).toBe(403);

      // 9. Systems -> configure Email domains (parked RFC 6761 .invalid domain) and complete a real run.
      await clickStepAction(page, setup.step.connectors_working, /\/connectors$/);
      await openConnector(page, "Email domains", /\/email-domains$/);
      await page.getByRole("button", { name: "Add domain", exact: true }).click();
      const domainDrawer = page.getByRole("dialog", { name: "Add domain", exact: true });
      await expect(domainDrawer).toBeVisible();
      await domainDrawer.getByRole("textbox", { name: /^Domain/ }).fill("example.invalid");
      await domainDrawer.getByRole("checkbox", { name: "This domain never sends mail", exact: true }).check();
      await domainDrawer.getByRole("button", { name: "Add domain", exact: true }).click();
      await expect(domainDrawer).toBeHidden();

      const afterDomainAdded = await goHomeAndReadChecklist(page);
      expect(stepOf(afterDomainAdded, "connectors_working").state).toBe("to_do");
      expect(stepOf(afterDomainAdded, "connectors_working").counts).toEqual([{ done: 0, total: 1 }]);

      await clickStepAction(page, setup.step.connectors_working, /\/connectors$/);
      await openConnector(page, "Email domains", /\/email-domains$/);
      const runStarted = page.waitForResponse(
        (response) =>
          new URL(response.url()).pathname === "/api/email-domains/run"
          && response.request().method() === "POST",
      );
      await page.getByRole("button", { name: "Run now", exact: true }).click();
      expect((await runStarted).status()).toBe(202);
      await expect.poll(async () => {
        const res = await operatorContext.request.get("/api/email-domains");
        if (res.status() !== 200) return `HTTP ${res.status()}`;
        const body = (await res.json()) as { running: boolean; lastRun: { complete: boolean } | null };
        if (!body.running && body.lastRun?.complete === true) return "complete";
        return `running=${String(body.running)}, lastRun.complete=${String(body.lastRun?.complete ?? null)}`;
      }, {
        timeout: 30_000,
        message:
          "Email domains run for example.invalid did not complete within 30s; Step 9 requires a working system DNS resolver for RFC 6761 .invalid lookups",
      }).toBe("complete");

      // Verify the real server now reports every available setup step done and complete=true.
      const finalDirect = await readChecklist(operatorContext);
      expect(finalDirect.complete).toBe(true);
      for (const key of AVAILABLE_STEPS) {
        expect(stepOf(finalDirect, key).state, `${key} done`).toBe("done");
      }
      for (const key of NOT_AVAILABLE_STEPS) {
        expect(stepOf(finalDirect, key).state, `${key} not_available`).toBe("not_available");
      }

      // Return to Home: it must load cleanly, read the completed checklist, hide it, and keep it absent across reload.
      await loadCompletedHome(page);

      // Reload Home and wait for the reloaded setup-checklist and queue reads to finish; the checklist stays absent.
      await loadCompletedHome(page);
    } finally {
      await Promise.allSettled([
        operatorContext.close(),
        participantContext.close(),
        reviewerContext.close(),
      ]);
    }
  },
);
