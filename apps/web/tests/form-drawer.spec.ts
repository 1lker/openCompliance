import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { waitForFiniteAnimations } from "./support/animations";
import { chosenPerson, memberPage } from "./support/personPicker";

type EmailDomainsState = components["schemas"]["EmailDomains"];

const operator = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openScopeDrawer(page: Page) {
  await mockSession(page);
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  await page.goto("/?view=program-scope");
  await page.getByRole("button", { name: "Add scope entry" }).click();
  const drawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  return drawer;
}

test("a form drawer's footer reads the reason on its own line, then Cancel, then the primary at the end", async ({ page }) => {
  const drawer = await openScopeDrawer(page);
  const reason = drawer.getByRole("status").filter({ hasText: "Choose a scope type." });
  const cancel = drawer.getByRole("button", { name: "Cancel", exact: true });
  const primary = drawer.getByRole("button", { name: "Save scope entry", exact: true });
  await expect(reason).toBeVisible();
  await expect(cancel).toBeVisible();
  await expect(primary).toBeDisabled();
});

test("a form drawer using useServerError hides a server error on edit, keeps it hidden while retrying, and shows a new failure", async ({ page }) => {
  await mockSession(page);
  const empty: EmailDomainsState = {
    access: operator, resolver: "the system resolver", domains: [], schedule: null, running: false, lastRun: null,
  };
  let state = empty;
  let attempts = 0;
  let retryStarted = () => {};
  const retryInFlight = new Promise<void>((resolve) => { retryStarted = resolve; });
  let releaseRetry = () => {};
  const retryHeld = new Promise<void>((resolve) => { releaseRetry = resolve; });

  await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: state });
    if (request.method() !== "POST") return route.fulfill({ status: 404, json: { error: "not_found" } });
    attempts += 1;
    if (attempts === 1) return route.fulfill({ status: 409, json: { error: "domain_already_listed" } });
    if (attempts === 2) {
      retryStarted();
      await retryHeld;
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    const body = request.postDataJSON() as { name: string; sendsMail: boolean; selectors: string[] };
    state = {
      ...empty,
      domains: [{
        name: body.name, sendsMail: body.sendsMail, selectors: body.selectors,
        dnssec: null, lastCheckedAt: null, addedAt: "2026-12-03T10:00:00Z", results: [],
      }],
    };
    return route.fulfill({ json: state });
  });

  await page.goto("/email-domains");
  await page.getByRole("button", { name: "Add domain", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain", exact: true });
  await expect(drawer).toBeVisible();
  const field = drawer.getByRole("textbox", { name: "Domain" });
  const submit = drawer.getByRole("button", { name: "Add domain", exact: true });
  const serverAlert = drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });

  await field.fill("northwind.example");
  await submit.click();
  await expect(serverAlert).toBeVisible();
  await expect(field).toHaveValue("northwind.example");

  await field.fill("mail.northwind.example");
  await expect(serverAlert).toHaveCount(0);

  try {
    await submit.click();
    await retryInFlight;
    await expect(field).toBeDisabled();
    await expect(serverAlert).toHaveCount(0);
  } finally {
    releaseRetry();
  }

  await expect(serverAlert).toBeVisible();
  await expect(field).toHaveValue("mail.northwind.example");

  await field.fill("alerts.northwind.example");
  await expect(serverAlert).toHaveCount(0);
  await submit.click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("alerts.northwind.example");
  expect(attempts).toBe(3);
});

test("submitting an empty New control drawer flags every missing required field, focuses the error summary, and links each error to its field", async ({ page }) => {
  await mockSession(page);
  let creates = 0;
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Marcus Lee"]]) }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      creates += 1;
      return route.fulfill({ status: 500, json: { error: "unexpected" } });
    }
    return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
  });

  await page.goto("/controls");
  await page.getByRole("button", { name: "New control", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New control", exact: true });
  await expect(drawer).toBeVisible();
  await expect(chosenPerson(drawer, "Control owner")).toHaveText("Marcus Lee");

  await drawer.getByRole("button", { name: "Save control", exact: true }).click();
  expect(creates).toBe(0);

  const title = drawer.getByLabel("Title");
  const objective = drawer.getByLabel("Objective");
  const scope = drawer.getByLabel("Scope");
  const reviewDate = drawer.getByLabel("Next review date");
  for (const field of [title, objective, scope, reviewDate]) {
    await expect(field).toHaveAttribute("aria-invalid", "true");
  }

  const summary = drawer.locator('form [role="region"][tabindex="-1"]');
  await expect(summary).toBeVisible();
  await expect(summary).toBeFocused();
  await expect(summary.locator('[role="alert"], [role="status"], [aria-live]')).toHaveCount(0);
  const links = summary.getByRole("link");
  await expect(links).toHaveCount(4);

  // Clicking a summary link moves focus straight to its field without triggering the discard prompt.
  await title.fill("Draft control");
  await expect(links).toHaveCount(3);
  await links.last().click();
  await expect(reviewDate).toBeFocused();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);

  // Clearing the remaining errors removes the summary.
  await objective.fill("Ensure required reviews are completed on time.");
  await scope.fill("Production systems");
  await reviewDate.fill("2027-04-01");
  await expect(summary).toHaveCount(0);

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toBeHidden();

  // Drawers that schedule requestAnimationFrame field focus keep focus on the error summary across frames,
  // and in-place inline error message changes update the summary live.
  let holdCreates = 0;
  await page.route(/\/api\/retention\/overview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        canConfigureRetention: true,
        canManageLegalHolds: true,
        rules: [],
        activeHoldCount: 0,
        tombstoneCount: 0,
        lastRun: null,
      },
    }));
  await page.route(/\/api\/retention\/legal-holds(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      holdCreates += 1;
      return route.fulfill({ status: 500, json: { error: "unexpected" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        canManageLegalHolds: true,
        holds: [],
        nextBefore: null,
      },
    });
  });

  await page.goto("/settings/evidence-retention?tab=holds");
  await page.getByRole("button", { name: "Place legal hold", exact: true }).first().click();
  const holdDrawer = page.getByRole("dialog", { name: "Place legal hold", exact: true });
  await expect(holdDrawer).toBeVisible();
  await waitForFiniteAnimations(page);

  // Submit inside an animation frame so PlaceLegalHoldDrawer's requestAnimationFrame invalid-field
  // focuser is guaranteed to run on the following frame after FormDrawer's commit effects.
  await holdDrawer.getByRole("button", { name: "Place legal hold", exact: true }).evaluate((button) =>
    new Promise<void>((resolve) => {
      window.requestAnimationFrame(() => {
        (button as HTMLButtonElement).click();
        resolve();
      });
    }),
  );
  expect(holdCreates).toBe(0);

  const holdTitle = holdDrawer.getByLabel("Title");
  const holdReason = holdDrawer.getByLabel("Reason");
  await expect(holdTitle).toHaveAttribute("aria-invalid", "true");
  await expect(holdReason).toHaveAttribute("aria-invalid", "true");

  const holdSummary = holdDrawer.locator('form [role="region"][tabindex="-1"]');
  await expect(holdSummary).toBeVisible();
  await expect(holdSummary.locator('[role="alert"], [role="status"], [aria-live]')).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
  ));
  await expect(holdSummary).toBeFocused();

  const holdLinks = holdSummary.getByRole("link");
  await expect(holdLinks).toHaveCount(2);

  const titleErrorStatus = holdDrawer.locator("[data-type='error']").first();
  const initialTitleError = (await titleErrorStatus.textContent())?.trim() ?? "";
  expect(initialTitleError.length).toBeGreaterThan(0);
  await expect(holdLinks.first()).toContainText(initialTitleError);

  await holdTitle.fill("A".repeat(161));
  await expect(titleErrorStatus).not.toHaveText(initialTitleError);
  const updatedTitleError = (await titleErrorStatus.textContent())?.trim() ?? "";
  expect(updatedTitleError.length).toBeGreaterThan(0);
  await expect(holdLinks.first()).toContainText(updatedTitleError);
  await expect(holdTitle).toBeFocused();
});

test("a 403 or 401 on save keeps the form drawer open with typed input until retried or dismissed", async ({ page }) => {
  // One journey through every refusal the session can hold or apply.
  test.slow();
  const changeOperator: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "marcus-lee",
    role: "operator",
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
    ],
  };

  // The same member after an administrator took away program management, which the change register needs.
  const reducedRole: WorkspaceAccess = {
    ...changeOperator,
    capabilities: changeOperator.capabilities?.filter(({ capability }) => capability !== "program_management"),
  };
  let sessionStatus: 200 | 401 = 200;
  let sessionAccess: WorkspaceAccess = changeOperator;
  let sessionReads = 0;
  let postMode: "403" | "401" | "201" = "403";
  let posts = 0;
  let listRefusal: 403 | null = null;
  let listReads = 0;
  /** While set, a create waits for it before it answers. */
  let postHold: Promise<void> | null = null;
  let savedChanges: Array<Record<string, unknown>> = [];

  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    if (sessionStatus === 401) {
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: sessionAccess });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/changes/systems*", (route) =>
    route.fulfill({ json: { access: sessionAccess, systems: [], nextAfter: null } }));
  await page.route(/\/api\/changes(?:\?|$)/, async (route) => {
    if (route.request().method() === "POST") {
      posts += 1;
      if (postHold) await postHold;
      if (postMode === "403") {
        return route.fulfill({ status: 403, json: { error: "forbidden" } });
      }
      if (postMode === "401") {
        return route.fulfill({ status: 401, json: { error: "unauthenticated" } });
      }
      const body = route.request().postDataJSON() as { title: string; description: string; category: string; changeType: string };
      const created = {
        id: "301",
        title: body.title,
        description: body.description,
        systemScopeEntryId: null,
        systemName: null,
        systemKind: null,
        category: body.category,
        changeType: body.changeType,
        state: "draft",
        implementedWithoutApproval: false,
        requesterMemberId: changeOperator.memberId,
        requester: { id: changeOperator.memberId, displayName: "Marcus Lee" },
        plannedAt: null,
        actualAt: null,
        riskImpactNote: null,
        testingNote: null,
        rollbackPlan: null,
        linkedTicketRef: null,
        checklist: [false, false, false, false, false, false],
        source: "manual",
        sourceName: null,
        importedAt: null,
        externalRef: null,
        submittedAt: null,
        submittedBy: null,
        approvedAt: null,
        approvedBy: null,
        approvalNote: null,
        rejectedAt: null,
        rejectedBy: null,
        rejectionReason: null,
        implementedAt: null,
        implementedBy: null,
        outcome: null,
        implementationNotes: null,
        closedAt: null,
        closedBy: null,
        closureNote: null,
        emergencyApprovalWindowHours: null,
        emergencyApprovalDueAt: null,
        emergencyApprovalStatus: "not_applicable",
        evidenceDocumentCount: 0,
        createdAt: "2026-12-03T10:00:00Z",
        updatedAt: "2026-12-03T10:00:00Z",
      };
      savedChanges = [created];
      return route.fulfill({ status: 201, json: { access: sessionAccess, change: created } });
    }
    // The list answers as the server does: refused while the session is gone or the role lost list reads.
    listReads += 1;
    if (sessionStatus === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (listRefusal === 403) return route.fulfill({ status: 403, json: { error: "forbidden" } });
    return route.fulfill({
      json: {
        access: sessionAccess,
        changes: savedChanges,
        total: savedChanges.length,
        nextAfter: null,
        settings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
      },
    });
  });

  async function openAndFillChange(titleText: string, descriptionText: string) {
    await page.getByRole("button", { name: "New change", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "New change record", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);
    await drawer.getByRole("textbox", { name: "Title", exact: true }).fill(titleText);
    await drawer.getByRole("textbox", { name: "Description", exact: true }).fill(descriptionText);
    await drawer.getByRole("combobox", { name: /Category/i }).click();
    await page.getByRole("option").first().click();
    return drawer;
  }

  const formAlert = (drawer: ReturnType<Page["getByRole"]>) =>
    drawer.locator("form").locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });

  /** Leaves the tab and comes back until the list reads again; the session is checked again too. */
  async function returnToTab() {
    const before = listReads;
    await expect.poll(async () => {
      if (listReads === before) {
        await page.evaluate(() => {
          const show = (hidden: boolean) => {
            Object.defineProperty(document, "visibilityState", { configurable: true, get: () => (hidden ? "hidden" : "visible") });
            Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
            document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
          };
          show(true);
          show(false);
        });
      }
      return listReads;
    }).toBeGreaterThan(before);
  }

  /**
   * Returns focus to the tab until the background check reads the session once more. A check already running ignores
   * focus, so the read counted here starts after it and finds that check's answer applied.
   */
  async function checkSessionOnce() {
    const before = sessionReads;
    await expect.poll(async () => {
      if (sessionReads === before) await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      return sessionReads;
    }).toBeGreaterThan(before);
  }

  /** Runs two background session checks, so the first one's answer has been applied when this returns. */
  async function checkSessionInBackground() {
    await checkSessionOnce();
    await checkSessionOnce();
  }

  // 1. 403 on save keeps the drawer open with typed input and an inline alert, then refuses once dismissed.
  await page.goto("/changes");
  const drawer403 = await openAndFillChange("Emergency firewall rule update", "Allow outbound telemetry from staging cluster.");
  const readsBefore403 = sessionReads;
  await drawer403.getByRole("button", { name: "Save change", exact: true }).click();

  await expect(drawer403).toBeVisible();
  await expect(drawer403.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Emergency firewall rule update");
  await expect(drawer403.getByRole("textbox", { name: "Description", exact: true })).toHaveValue("Allow outbound telemetry from staging cluster.");
  await expect(formAlert(drawer403)).toBeVisible();
  await expect(formAlert(drawer403)).not.toContainText(/401|403|forbidden|role_not_allowed|sign_in_required|unauthenticated/i);
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore403);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);

  // The register behind withdraws when its list is refused on a return to the tab; the drawer stays.
  listRefusal = 403;
  await returnToTab();
  await expect(page.getByText("Changes unavailable", { exact: true })).toBeAttached();
  await expect(drawer403.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Emergency firewall rule update");

  // A role change the background check finds waits for the drawer to close.
  sessionAccess = reducedRole;
  await checkSessionInBackground();
  await expect(drawer403.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Emergency firewall rule update");

  await drawer403.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer403).toBeHidden();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  sessionAccess = changeOperator;
  listRefusal = null;

  // 2. 401 on save keeps the drawer open with typed input, and retrying after re-signing-in saves cleanly.
  await page.goto("/changes");
  const drawer401 = await openAndFillChange("Production egress update", "Allow collector webhook traffic.");
  postMode = "401";
  await drawer401.getByRole("button", { name: "Save change", exact: true }).click();
  sessionStatus = 401;

  await expect(drawer401).toBeVisible();
  await expect(drawer401.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Production egress update");
  await expect(drawer401.getByRole("textbox", { name: "Description", exact: true })).toHaveValue("Allow collector webhook traffic.");
  await expect(formAlert(drawer401)).toBeVisible();
  await expect(formAlert(drawer401)).not.toContainText(/401|403|forbidden|role_not_allowed|sign_in_required|unauthenticated/i);
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);
  // The background check confirms the session ended; the drawer that holds the refused save stays.
  await checkSessionInBackground();
  await expect(drawer401.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Production egress update");

  sessionStatus = 200;
  postMode = "201";
  const postsBeforeRetry = posts;
  await drawer401.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(drawer401).toBeHidden();
  expect(posts - postsBeforeRetry).toBe(1);
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Production egress update" })).toBeVisible();
  const createdPeek = page.getByRole("dialog", { name: "Production egress update" });
  if (await createdPeek.isVisible()) {
    await page.keyboard.press("Escape");
    await expect(createdPeek).toBeHidden();
  }

  // 3. Once a check confirms the member signed in again, dismissing the drawer leaves them on the register.
  const drawerSignedIn = await openAndFillChange("Vendor portal update", "Rotate the vendor portal certificate.");
  postMode = "401";
  await drawerSignedIn.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(formAlert(drawerSignedIn)).toBeVisible();
  await checkSessionInBackground();
  await drawerSignedIn.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawerSignedIn).toBeHidden();
  await expect(page.getByRole("button", { name: "New change", exact: true })).toBeVisible();
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);

  // 4. Dismissing a drawer after a 401 save error proceeds to sign-in, also after the list behind it was refused.
  const drawerDismiss401 = await openAndFillChange("Staging DNS adjustment", "Point staging webhook to new collector.");
  postMode = "401";
  await drawerDismiss401.getByRole("button", { name: "Save change", exact: true }).click();
  sessionStatus = 401;

  await expect(drawerDismiss401).toBeVisible();
  await expect(drawerDismiss401.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Staging DNS adjustment");
  await expect(formAlert(drawerDismiss401)).toBeVisible();
  await returnToTab();
  await expect(page.getByText("Changes unavailable", { exact: true })).toBeAttached();
  await expect(drawerDismiss401.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Staging DNS adjustment");

  await drawerDismiss401.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawerDismiss401).toBeHidden();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();

  // 5. Once the member is back, a drawer over the refused list keeps what was typed, whatever the register renders.
  sessionStatus = 200;
  await page.goto("/changes");
  const drawerBack = await openAndFillChange("Certificate rotation", "Rotate the edge certificate.");
  postMode = "401";
  await drawerBack.getByRole("button", { name: "Save change", exact: true }).click();
  sessionStatus = 401;
  await expect(formAlert(drawerBack)).toBeVisible();
  await returnToTab();
  await expect(page.getByText("Changes unavailable", { exact: true })).toBeAttached();
  sessionStatus = 200;
  await checkSessionInBackground();
  const viewport = page.viewportSize()!;
  await page.setViewportSize({ width: 900, height: viewport.height });
  await page.setViewportSize(viewport);
  await expect(drawerBack.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Certificate rotation");
  postMode = "201";
  await drawerBack.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(drawerBack).toBeHidden();
  // The saved change reads again by itself: the register leaves its refusal without a click on "Recheck access".
  await expect(page.getByText("Changes unavailable", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Certificate rotation" })).toBeVisible();

  // 6. A role change the background check finds waits for a drawer that only holds typed text.
  await page.goto("/changes");
  const drawerHeld = await openAndFillChange("Typed again", "Still not saved.");
  sessionAccess = reducedRole;
  await checkSessionInBackground();
  await expect(drawerHeld.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Typed again");
  await drawerHeld.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  sessionAccess = changeOperator;

  // 7. A sign-out the background check finds while a drawer only holds typed text reaches the sign-in at once.
  await page.goto("/changes");
  const drawerDraft = await openAndFillChange("Draft only", "Never saved.");
  sessionStatus = 401;
  await checkSessionOnce();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
  await expect(drawerDraft).toHaveCount(0);

  // 8. A refused save from a footer action other than the primary keeps the drawer and its input, and its retry saves.
  sessionStatus = 200;
  await page.goto("/changes");
  const drawerSubmit = await openAndFillChange("Release freeze exception", "Ship the billing hotfix during the freeze.");
  postMode = "401";
  await drawerSubmit.getByRole("button", { name: "Save & submit", exact: true }).click();
  sessionStatus = 401;
  await expect(formAlert(drawerSubmit)).toBeVisible();
  await expect(drawerSubmit.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Release freeze exception");
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);
  await checkSessionInBackground();
  await expect(drawerSubmit.getByRole("textbox", { name: "Title", exact: true })).toHaveValue("Release freeze exception");
  sessionStatus = 200;
  postMode = "201";
  const postsBeforeSubmit = posts;
  await drawerSubmit.getByRole("button", { name: "Save & submit", exact: true }).click();
  await expect(drawerSubmit).toBeHidden();
  expect(posts - postsBeforeSubmit).toBe(1);
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);

  // 9. A refusal that reaches the session while a retry saves does not turn that saved retry into a sign-in.
  await page.goto("/changes");
  const drawerRetry = await openAndFillChange("Queue depth alert", "Raise the queue depth threshold.");
  postMode = "401";
  await drawerRetry.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(formAlert(drawerRetry)).toBeVisible();
  let releasePost = () => {};
  postHold = new Promise<void>((resolve) => { releasePost = resolve; });
  postMode = "201";
  await drawerRetry.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(formAlert(drawerRetry)).toHaveCount(0);
  sessionStatus = 401;
  await checkSessionOnce();
  await expect(formAlert(drawerRetry)).toBeVisible();
  sessionStatus = 200;
  postHold = null;
  releasePost();
  await expect(drawerRetry).toBeHidden();
  await expect(page.getByLabel("Sign-in link or code")).toHaveCount(0);

  // 10. Another member's session replaces the screen at once, whatever the drawer holds.
  const priya: WorkspaceAccess = { ...changeOperator, memberId: "priya-shah" };
  const newChange = page.getByRole("button", { name: "New change", exact: true });
  //  Typed text only.
  await page.goto("/changes");
  const drawerTyped = await openAndFillChange("Typed by Marcus", "Never saved.");
  sessionAccess = priya;
  await checkSessionInBackground();
  await expect(drawerTyped).toHaveCount(0);
  await expect(newChange).toBeVisible();
  //  A refused 401 save.
  sessionAccess = changeOperator;
  await page.goto("/changes");
  const drawerSignedOut = await openAndFillChange("Refused for Marcus", "Saved after the sign-out.");
  postMode = "401";
  await drawerSignedOut.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(formAlert(drawerSignedOut)).toBeVisible();
  sessionAccess = priya;
  await checkSessionInBackground();
  await expect(drawerSignedOut).toHaveCount(0);
  await expect(newChange).toBeVisible();
  //  A refused 403 save: the session read that follows it answers as the other member.
  sessionAccess = changeOperator;
  await page.goto("/changes");
  const drawerForbidden = await openAndFillChange("Forbidden for Marcus", "Refused for another role.");
  postMode = "403";
  sessionAccess = priya;
  await drawerForbidden.getByRole("button", { name: "Save change", exact: true }).click();
  await expect(drawerForbidden).toHaveCount(0);
  await expect(newChange).toBeVisible();
});
