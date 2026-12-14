import { expect, test, type Locator, type Page } from "@playwright/test";
import { waitForFiniteAnimations } from "./support/animations";
import { closers, discardDialog, expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { control, evidenceItems, mockEvidenceItems, offeredChange, openControl, operator, type Write } from "./support/evidenceItems";

test("an adopted control lists each evidence item with its type, cadence, providing role and state", async ({ page }) => {
  await mockEvidenceItems(page);
  const section = await openControl(page);
  const row = (name: string) => section.getByRole("listitem").filter({ hasText: name });

  const stale = row(evidenceItems[0].name);
  await expect(stale.getByText(/^Stale · collected/)).toBeVisible();
  await expect(stale.locator('time[datetime="2026-06-30"]')).toBeVisible();
  await expect(stale).toContainText("Recurring evidence");
  await expect(stale).toContainText("Every quarter");
  await expect(stale).toContainText("IT");
  await expect(row(evidenceItems[1].name).getByText(/^Current · evidence/)).toBeVisible();
  await expect(row(evidenceItems[2].name).getByText("Missing", { exact: true })).toBeVisible();
  const required = row(evidenceItems[3].name);
  await expect(required.getByText("Missing", { exact: true })).toBeVisible();
  await expect(required).toContainText("Document");
  await expect(required).toContainText("When it happens");
  await expect(required).toContainText("Security");
  await expect(required).toContainText("Required");
  const notApplicable = row(evidenceItems[4].name);
  await expect(notApplicable.getByText("Not applicable", { exact: true })).toBeVisible();
  await expect(notApplicable.getByText(/^Reason: No production database/)).toBeVisible();
  await expect(notApplicable.getByText("Daniel Okafor", { exact: true })).toBeVisible();
  await expect(section.getByText(/sha256:/)).toHaveCount(0);
  await expect(section.getByText("daniel-okafor")).toHaveCount(0);
});

test("a linked document a token uploaded names the token, a member upload does not, and malformed uploadedThrough is rejected", async ({ page }) => {
  const tokenItem = {
    ...evidenceItems[0],
    latestDocument: { ...evidenceItems[0].latestDocument, uploadedThrough: "Access review sync" },
  };
  await mockEvidenceItems(page, [], { items: [tokenItem, evidenceItems[1]] });
  const section = await openControl(page);
  const byToken = section.getByRole("listitem").filter({ hasText: evidenceItems[0].name });
  const byMember = section.getByRole("listitem").filter({ hasText: evidenceItems[1].name });
  await expect(byToken).toContainText("Access review sync");
  await expect(byMember).toBeVisible();
  await expect(byMember).not.toContainText(/API token/);

  for (const invalid of [null, "   "]) {
    await page.route("**/api/controls/12/evidence-items*", (route) => route.fulfill({
      json: {
        access: operator,
        items: [{ ...evidenceItems[0], latestDocument: { ...evidenceItems[0].latestDocument, uploadedThrough: invalid } }],
        nextAfter: null,
      },
    }));
    await page.reload();
    const reloaded = await openControl(page);
    await expect(reloaded.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await expect(reloaded.getByRole("listitem")).toHaveCount(0);
  }
});

test("not applicable needs a reason, and a document version is linked to one item with its evidence date", async ({ page }) => {
  const writes: Write[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  const removals = section.getByRole("listitem").filter({ hasText: evidenceItems[2].name });

  await removals.getByRole("button", { name: `More actions for ${evidenceItems[2].name}` }).click();
  await page.getByRole("menuitem", { name: "Mark not applicable" }).click();
  const drawer = page.getByRole("dialog", { name: "Mark not applicable" });
  await expect(drawer.getByText("Enter the reason.")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Mark not applicable" })).toBeDisabled();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("textbox", { name: "Reason" }).fill("Reviews have removed nothing this year.");
  await drawer.getByRole("button", { name: "Mark not applicable" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]).toEqual({
    path: "revisions",
    body: expect.objectContaining({
      workspaceId: "northwind", memberId: "priya-shah", expectedRevision: 1, status: "not_applicable",
      notApplicableReason: "Reviews have removed nothing this year.", name: evidenceItems[2].name,
    }),
  });

  const required = section.getByRole("listitem").filter({ hasText: evidenceItems[3].name });
  await required.getByRole("button", { name: new RegExp(`^${evidenceItems[3].name}`) }).click();
  const link = page.getByRole("dialog", { name: "Link document" });
  await link.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Q3 removals log" }).click();
  await expect(link.getByRole("combobox", { name: "Version" })).toContainText("Version 1");
  await link.getByLabel("Evidence date").fill("2026-10-03");
  await link.getByRole("button", { name: "Link document" }).click();
  await expect(link).toHaveCount(0);
  expect(writes[1]).toEqual({
    path: "documents",
    body: expect.objectContaining({ documentId: "9", version: 1, evidenceOn: "2026-10-03" }),
  });
  await expect(required.getByText(/^Current · evidence/)).toBeVisible();
});

test("library items a control does not hold are offered and added only when chosen", async ({ page }) => {
  const writes: Write[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  await expect(section.getByText(/The starter library lists 1 evidence item/)).toBeVisible();
  await section.getByRole("button", { name: "Review items" }).click();
  const drawer = page.getByRole("dialog", { name: "Starter library items" });
  await expect(drawer.getByRole("checkbox", { name: offeredChange.shipped.name })).toBeChecked();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("button", { name: "Add chosen items" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toEqual([{
    path: "library-changes",
    body: expect.objectContaining({ version: 1, libraryItemIds: [offeredChange.libraryItemId] }),
  }]);
  await expect(section.getByText(/The starter library lists/)).toHaveCount(0);
});

test("an item's history lists every revision with who made it and when", async ({ page }) => {
  await mockEvidenceItems(page);
  const section = await openControl(page);
  const name = evidenceItems[4].name;
  await section.getByRole("listitem").filter({ hasText: name })
    .getByRole("button", { name: `More actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "View history" }).click();
  const history = page.getByRole("dialog", { name: "Item history" }).getByRole("list", { name: `History of ${name}` });
  const entries = history.getByRole("listitem");
  await expect(entries).toHaveCount(2);
  await expect(entries.nth(0).getByText(name, { exact: true })).toBeVisible();
  await expect(entries.nth(0).getByText("Not applicable", { exact: true })).toBeVisible();
  await expect(entries.nth(0).getByText(/Revision 2$/)).toBeVisible();
  await expect(entries.nth(0).getByText(/^Reason: No production database/)).toBeVisible();
  await expect(entries.nth(0).getByText("Daniel Okafor", { exact: true })).toBeVisible();
  await expect(entries.nth(0).locator('time[datetime="2026-11-20T10:00:00Z"]')).toBeVisible();
  await expect(entries.nth(1).getByText("Active", { exact: true })).toBeVisible();
  await expect(entries.nth(1).getByText(/Revision 1$/)).toBeVisible();
  await expect(entries.nth(1).getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(entries.nth(1).locator('time[datetime="2026-12-01T09:00:00Z"]')).toBeVisible();
});

test("editing a not-applicable item keeps it not applicable, and marking it applicable clears the reason", async ({ page }) => {
  const writes: Write[] = [];
  await mockEvidenceItems(page, writes);
  const section = await openControl(page);
  const item = evidenceItems[4];
  const menu = section.getByRole("button", { name: `More actions for ${item.name}` });

  await menu.click();
  await page.getByRole("menuitem", { name: "Edit" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit evidence item" });
  await drawer.getByRole("textbox", { name: "Name" }).fill("Review of direct production database accounts");
  await drawer.getByRole("button", { name: "Save item" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]).toEqual({
    path: "revisions",
    body: expect.objectContaining({
      expectedRevision: 2, status: "not_applicable", notApplicableReason: item.notApplicableReason,
      name: "Review of direct production database accounts",
    }),
  });

  await section.getByRole("button", { name: "More actions for Review of direct production database accounts" }).click();
  await page.getByRole("menuitem", { name: "Mark applicable" }).click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toEqual({
    path: "revisions",
    body: expect.objectContaining({ expectedRevision: 3, status: "active", notApplicableReason: null }),
  });
});

const requiredItem = evidenceItems[3];

async function openLinkDrawer(page: Page, section: Locator, name: string) {
  await section.getByRole("listitem").filter({ hasText: name })
    .getByRole("button", { name: new RegExp(`^${name}`) }).click();
  const link = page.getByRole("dialog", { name: "Link document" });
  await link.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Q3 removals log" }).click();
  await link.getByLabel("Evidence date").fill("2026-10-03");
  return link;
}

test("a document version that is no longer available is reported in the link drawer, and the control stays open", async ({ page }) => {
  await mockEvidenceItems(page, [], { fail: ({ path }) => path === "documents" ? { status: 404, error: "not_found" } : undefined });
  const section = await openControl(page);
  const link = await openLinkDrawer(page, section, requiredItem.name);
  await link.getByRole("button", { name: "Link document" }).click();
  await expect(link.getByText("That document version is no longer available.")).toBeVisible();
  await expect(section.getByRole("listitem").filter({ hasText: requiredItem.name })).toBeVisible();
  await expect(page.getByText("Controls unavailable")).toHaveCount(0);
});

test("a not found answer on a link while the control itself is gone still withdraws the control", async ({ page }) => {
  await mockEvidenceItems(page, [], {
    fail: ({ path }) => path === "documents" ? { status: 404, error: "not_found" } : undefined,
    goneAfterFailure: true,
  });
  const section = await openControl(page);
  const link = await openLinkDrawer(page, section, requiredItem.name);
  await link.getByRole("button", { name: "Link document" }).click();
  await expect(page.getByRole("region", { name: "Evidence items", exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable" })).toBeVisible();
});

test("the items chosen in the starter library drawer survive a refetch while it is open", async ({ page }) => {
  const writes: Write[] = [];
  const offer = (id: string, name: string) => ({ ...offeredChange, libraryItemId: `access-review/${id}`, shipped: { ...offeredChange.shipped, name } });
  const schedule = offer("review-schedule", "Review schedule naming each in-scope system");
  const owners = offer("review-owners", "Named owner for each in-scope system");
  const signOff = offer("review-sign-off", "Sign-off by the reviewer");
  const exceptions = offer("review-exceptions", "Exceptions approved during a review");
  const state = await mockEvidenceItems(page, writes, { offered: [[schedule, owners, signOff], [schedule, owners, signOff, exceptions]] });
  const section = await openControl(page);
  await section.getByRole("button", { name: "Review items" }).click();
  const drawer = page.getByRole("dialog", { name: "Starter library items" });
  const choice = (change: typeof schedule) => drawer.getByRole("checkbox", { name: change.shipped.name });
  await choice(owners).uncheck();
  await choice(signOff).uncheck();

  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => state.libraryReads).toBe(2);
  await expect(choice(exceptions)).toBeVisible();
  await expect(choice(owners)).not.toBeChecked();
  await expect(choice(signOff)).not.toBeChecked();
  await expect(choice(schedule)).toBeChecked();
  await drawer.getByRole("button", { name: "Add chosen items" }).click();
  await expect(drawer).toHaveCount(0);
  expect(writes[0]?.body.libraryItemIds).toEqual([schedule.libraryItemId, exceptions.libraryItemId]);
});

test("the starter library drawer asks before it drops an unticked item, and closes at once when nothing changed", async ({ page }) => {
  const offer = (id: string, name: string) => ({ ...offeredChange, libraryItemId: `access-review/${id}`, shipped: { ...offeredChange.shipped, name } });
  const schedule = offer("review-schedule", "Review schedule naming each in-scope system");
  const owners = offer("review-owners", "Named owner for each in-scope system");
  await mockEvidenceItems(page, [], { offered: [[schedule, owners]] });
  const section = await openControl(page);
  const open = async () => {
    await section.getByRole("button", { name: "Review items" }).click();
    const drawer = page.getByRole("dialog", { name: "Starter library items" });
    await expect(drawer.getByRole("checkbox", { name: owners.shipped.name })).toBeChecked();
    return drawer;
  };
  await expectUntouchedClosesAtOnce(page, open);
  await expectChangedAsksFirst(
    page,
    open,
    (drawer) => drawer.getByRole("checkbox", { name: owners.shipped.name }).uncheck(),
    (drawer) => expect(drawer.getByRole("checkbox", { name: owners.shipped.name })).not.toBeChecked(),
  );
});

test("the starter library drawer stops asking to discard an untick once that item is no longer offered", async ({ page }) => {
  const offer = (id: string, name: string) => ({ ...offeredChange, libraryItemId: `access-review/${id}`, shipped: { ...offeredChange.shipped, name } });
  const schedule = offer("review-schedule", "Review schedule naming each in-scope system");
  const owners = offer("review-owners", "Named owner for each in-scope system");
  const signOff = offer("review-sign-off", "Sign-off by the reviewer");
  const state = await mockEvidenceItems(page, [], {
    offered: [
      [schedule, owners, signOff],
      [schedule, signOff],
      [schedule, owners],
      [schedule],
      [schedule, owners],
      [schedule],
      [owners],
      [],
    ],
  });
  const section = await openControl(page);
  const drawer = page.getByRole("dialog", { name: "Starter library items" });
  const choice = (change: typeof schedule) => drawer.getByRole("checkbox", { name: change.shipped.name });
  const discard = discardDialog(page);
  const refetch = async () => {
    const nextRead = state.libraryReads + 1;
    await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
    await expect.poll(() => state.libraryReads).toBe(nextRead);
  };

  await page.emulateMedia({ reducedMotion: "reduce" });
  try {
    // Unticking a still-offered item still prompts; once every unticked item leaves the offer,
    // Escape closes at once and a later re-offer of a removed item starts ticked again.
    await section.getByRole("button", { name: "Review items" }).click();
    await waitForFiniteAnimations(page);
    await expect(choice(owners)).toBeChecked();
    await expect(choice(signOff)).toBeChecked();
    await choice(owners).uncheck();
    await choice(signOff).uncheck();

    await refetch();
    await expect(choice(owners)).toHaveCount(0);
    await expect(choice(signOff)).not.toBeChecked();
    await page.keyboard.press("Escape");
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing" }).click();
    await expect(discard).toBeHidden();
    await expect(drawer).toBeVisible();
    await expect(choice(signOff)).not.toBeChecked();

    await refetch();
    await expect(choice(signOff)).toHaveCount(0);
    await expect(choice(owners)).toBeChecked();
    await expect(choice(schedule)).toBeChecked();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(discard).toHaveCount(0);

    // Close and Cancel also close at once when the unticked item disappears from the offer.
    for (const [index, [, close]] of closers.slice(1).entries()) {
      if (index > 0) await refetch();
      await section.getByRole("button", { name: "Review items" }).click();
      await waitForFiniteAnimations(page);
      await expect(choice(owners)).toBeChecked();
      await choice(owners).uncheck();

      await refetch();
      await expect(choice(owners)).toHaveCount(0);
      await expect(choice(schedule)).toBeChecked();
      await close(page, drawer);
      await expect(drawer).toBeHidden();
      await expect(discard).toHaveCount(0);
    }

    // Shrinking the offer to zero items shows an empty state with nothing to apply and closes at once.
    await refetch();
    await section.getByRole("button", { name: "Review items" }).click();
    await waitForFiniteAnimations(page);
    await expect(choice(owners)).toBeChecked();
    await choice(owners).uncheck();

    await refetch();
    await expect(drawer.getByRole("checkbox")).toHaveCount(0);
    await expect(drawer.getByRole("heading", { level: 3 })).toBeVisible();
    await expect(drawer.getByRole("button", { name: /chosen items/i })).toHaveCount(0);
    await drawer.getByRole("button", { name: "Close", exact: true }).last().click();
    await expect(drawer).toBeHidden();
    await expect(discard).toHaveCount(0);
    await expect(section.getByRole("button", { name: "Review items" })).toHaveCount(0);
  } finally {
    await page.emulateMedia({ reducedMotion: "no-preference" }).catch(() => {});
  }
});

test("the same item submitted again keeps its request ID, and a changed item gets a new one", async ({ page }) => {
  const writes: Write[] = [];
  await mockEvidenceItems(page, writes, { fail: (_write, index) => index < 2 ? "lost" : undefined });
  const section = await openControl(page);
  await section.getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add item", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add evidence item" });
  await drawer.getByRole("textbox", { name: "Name" }).fill("Signed screening consent");
  await drawer.getByRole("textbox", { name: "Description" }).fill("The candidate's signed consent to the check.");
  await drawer.getByRole("textbox", { name: "Provided by" }).fill("HR");
  const submit = drawer.getByRole("button", { name: "Add item" });

  await submit.click();
  await expect(drawer.getByText("The change could not be saved. Try again.")).toBeVisible();
  await submit.click();
  await expect.poll(() => writes.length).toBe(2);
  await expect(submit).toBeEnabled();
  await drawer.getByRole("textbox", { name: "Name" }).fill("Signed screening consent form");
  await submit.click();
  await expect(drawer).toHaveCount(0);
  const ids = writes.map(({ body }) => body.requestId);
  expect(ids).toHaveLength(3);
  expect(ids[1]).toBe(ids[0]);
  expect(ids[2]).not.toBe(ids[0]);

  // Once a change went through, adding the very same item again is a new change with a new ID.
  await section.getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add item", exact: true }).click();
  await drawer.getByRole("textbox", { name: "Name" }).fill("Signed screening consent form");
  await drawer.getByRole("textbox", { name: "Description" }).fill("The candidate's signed consent to the check.");
  await drawer.getByRole("textbox", { name: "Provided by" }).fill("HR");
  await submit.click();
  await expect(drawer).toHaveCount(0);
  expect(writes).toHaveLength(4);
  expect(writes[3]?.body.requestId).not.toBe(ids[2]);
});

test("a retirement that fails is reported inside the confirmation, which stays open", async ({ page }) => {
  await mockEvidenceItems(page, [], { fail: ({ body }) => body.status === "retired" ? { status: 409, error: "revision_changed" } : undefined });
  const section = await openControl(page);
  const name = evidenceItems[2].name;
  await section.getByRole("button", { name: `More actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "Retire" }).click();
  const confirm = page.getByRole("alertdialog", { name: `Retire ${name}?` });
  await confirm.getByRole("button", { name: "Retire" }).click();
  await expect(confirm.getByText(/The item changed since you opened it/)).toBeVisible();
  await expect(confirm).toBeVisible();
  await expect(page.getByLabel("Notifications").getByText(/The item changed since you opened it/)).toHaveCount(0);
});

test("the history of an item is a list without a frame, and shows no earlier answer after the item changed", async ({ page }) => {
  const writes: Write[] = [];
  let historyReads = 0;
  let releaseHistory!: () => void;
  const holdSecondHistory = new Promise<void>((resolve) => { releaseHistory = resolve; });
  await mockEvidenceItems(page, writes);
  await page.route("**/api/controls/12/evidence-items/*/revisions*", async (route) => {
    if (route.request().method() === "GET") {
      historyReads += 1;
      if (historyReads === 2) await holdSecondHistory;
    }
    await route.fallback();
  });
  const section = await openControl(page);
  const item = evidenceItems[4];
  const menu = (name: string) => section.getByRole("button", { name: `More actions for ${name}` });
  const history = page.getByRole("dialog", { name: "Item history" });

  try {
    await menu(item.name).click();
    await page.getByRole("menuitem", { name: "View history" }).click();
    await expect(history.getByRole("listitem")).toHaveCount(2);
    await history.getByRole("button", { name: "Close" }).click();
    await expect(history).toHaveCount(0);

    await menu(item.name).click();
    await page.getByRole("menuitem", { name: "Edit" }).click();
    const drawer = page.getByRole("dialog", { name: "Edit evidence item" });
    await drawer.getByRole("textbox", { name: "Name" }).fill("Review of direct production database accounts");
    await drawer.getByRole("button", { name: "Save item" }).click();
    await expect(drawer).toHaveCount(0);

    await menu("Review of direct production database accounts").click();
    await page.getByRole("menuitem", { name: "View history" }).click();
    await expect(history).toBeVisible();
    await expect(history.getByRole("listitem")).toHaveCount(0);
    releaseHistory();
    await expect(history.getByRole("listitem")).toHaveCount(3);
  } finally {
    releaseHistory();
  }
});

test("other actions wait while an item is being marked applicable", async ({ page }) => {
  const writes: Write[] = [];
  let releaseWrite!: () => void;
  const holdWrite = new Promise<void>((resolve) => { releaseWrite = resolve; });
  await mockEvidenceItems(page, writes);
  await page.route("**/api/controls/12/evidence-items/*/*", async (route) => {
    if (route.request().method() === "POST") await holdWrite;
    await route.fallback();
  });
  const section = await openControl(page);
  const item = evidenceItems[4];
  try {
    await section.getByRole("button", { name: `More actions for ${item.name}` }).click();
    await page.getByRole("menuitem", { name: "Mark applicable" }).click();
    await expect(section.getByRole("button", { name: "Add evidence", exact: true })).toBeDisabled();
    await expect(section.getByRole("button", { name: "Review items" })).toBeDisabled();
    await expect(section.getByRole("button", { name: `More actions for ${item.name}` })).toBeDisabled();
    releaseWrite();
    await expect.poll(() => writes.length).toBe(1);
    await expect(section.getByRole("button", { name: "Add evidence", exact: true })).toBeEnabled();
  } finally {
    releaseWrite();
  }
});

test("applying a library update says it updated the items, with the interval the library sets", async ({ page }) => {
  const writes: Write[] = [];
  const changed = {
    ...offeredChange, change: "changed" as const, itemId: "31", adopted: offeredChange.shipped,
    shipped: { ...offeredChange.shipped, type: "recurring" as const, cadence: "periodic" as const, interval: "quarterly" as const },
  };
  await mockEvidenceItems(page, writes, { offered: [[changed]] });
  const section = await openControl(page);
  await section.getByRole("button", { name: "Review items" }).click();
  const drawer = page.getByRole("dialog", { name: "Starter library items" });
  await expect(drawer.getByText("Recurring evidence")).toBeVisible();
  await expect(drawer.getByText("Every quarter")).toBeVisible();
  await expect(drawer.getByText(/adding it takes the new text/)).toHaveCount(0);
  await drawer.getByRole("button", { name: "Apply chosen items" }).click();
  await expect(drawer).toHaveCount(0);
  const toasts = page.getByLabel("Notifications");
  await expect(toasts.getByText("Evidence item updated")).toBeVisible();
  await expect(toasts.getByText("Evidence item added")).toHaveCount(0);
});

const malformedItems: [string, (item: Record<string, unknown>) => Record<string, unknown>][] = [
  ["an interval the product does not know", (item) => ({ ...item, interval: "fortnightly" })],
  ["a person without a name", (item) => ({ ...item, revisedBy: { id: "priya-shah", active: true } })],
  ["a document without a version", (item) => ({ ...item, latestDocument: { documentId: "7", title: "Q2 access review", evidenceOn: "2026-06-30" } })],
  ["a condition that is not text", (item) => ({ ...item, requiredWhen: 7 })],
];

test("an item list with malformed interval, unnamed person, unversioned document, or non-text condition is refused instead of shown", async ({ page }) => {
  for (const [problem, damage] of malformedItems) {
    await page.unrouteAll();
    await mockEvidenceItems(page, [], { items: [damage({ ...evidenceItems[0] }), evidenceItems[1]] });
    await page.goto(`/controls/${control.id}`);
    const section = page.getByRole("region", { name: "Evidence items", exact: true });
    await expect(section.getByText("Could not load evidence items"), problem).toBeVisible({ timeout: 20_000 });
    await expect(section.getByRole("listitem"), problem).toHaveCount(0);
  }
});

test("a library answer with an item missing its description or providing role is not offered", async ({ page }) => {
  const { description: _description, ...incomplete } = offeredChange.shipped;
  const libraryChanges = { access: { workspaceId: "northwind", memberId: "priya-shah", role: "operator" }, version: 1,
    changes: [{ ...offeredChange, shipped: incomplete }] };
  const state = await mockEvidenceItems(page, [], { libraryChanges });
  const section = await openControl(page);
  await expect.poll(() => state.libraryReads).toBeGreaterThan(0);
  await expect(section.getByRole("listitem").first()).toBeVisible();
  await expect(section.getByRole("button", { name: "Review items" })).toHaveCount(0);
});

const controlOwnerGrant = [{ capability: "contribution", reach: "own_controls" }];

test("a control owner reads the evidence items of another owner's control and its history, with no action to change them", async ({ page }) => {
  await mockEvidenceItems(page, [], {
    session: { ...operator, memberId: "omar", presets: ["control_owner"], capabilities: controlOwnerGrant },
  });
  const section = await openControl(page);
  const row = section.getByRole("listitem").filter({ hasText: evidenceItems[0].name });
  await expect(row).toBeVisible();
  await expect(section.getByRole("button", { name: "Add evidence" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Review items" })).toHaveCount(0);
  await expect(row.getByRole("button", { name: `More actions for ${evidenceItems[0].name}` })).toHaveCount(0);
  await row.getByRole("button", { name: new RegExp(evidenceItems[0].name) }).click();
  await expect(page.getByRole("dialog", { name: "Item history" })).toBeVisible();
});

test("a control owner adds and changes the evidence items of their own control", async ({ page }) => {
  await mockEvidenceItems(page, [], { session: { ...operator, presets: ["control_owner"], capabilities: controlOwnerGrant } });
  const section = await openControl(page);
  await expect(section.getByRole("button", { name: "Add evidence", exact: true })).toBeVisible();
  await section.getByRole("listitem").filter({ hasText: evidenceItems[0].name })
    .getByRole("button", { name: `More actions for ${evidenceItems[0].name}` }).click();
  await expect(page.getByRole("menuitem", { name: "Edit" })).toBeVisible();
});

test("a history with a person without a name is refused instead of shown", async ({ page }) => {
  const [first] = (await import("./support/evidenceItems")).itemHistory;
  await mockEvidenceItems(page, [], { revisions: [{ ...first, revisedBy: { id: "daniel-okafor" } }] });
  const section = await openControl(page);
  const name = evidenceItems[4].name;
  await section.getByRole("button", { name: `More actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "View history" }).click();
  await expect(page.getByRole("dialog", { name: "Item history" }).getByText("Could not load the history")).toBeVisible({ timeout: 20_000 });
});

test("marking an item not applicable asks its one required question with one primary action, and a failure shows above the field", async ({ page }) => {
  await mockEvidenceItems(page, [], { fail: ({ body }) => body.status === "not_applicable" ? { status: 409, error: "revision_changed" } : undefined });
  const section = await openControl(page);
  await section.getByRole("button", { name: `More actions for ${evidenceItems[2].name}` }).click();
  await page.getByRole("menuitem", { name: "Mark not applicable" }).click();
  const dialog = page.getByRole("dialog", { name: "Mark not applicable" });
  const reason = dialog.getByRole("textbox", { name: "Reason" });
  await reason.fill("Reviews have removed nothing this year.");

  // The one field is required, so it carries no mark: only optional fields do.
  await expect(dialog.getByText("Required")).toHaveCount(0);
  const submit = dialog.getByRole("button", { name: "Mark not applicable" });
  await expect(submit).toBeEnabled();

  await submit.click();
  const failure = dialog.getByRole("alert");
  await expect(failure).toBeVisible();
});

test("the loading states of the items and of an item's history are skeletons sized in spacing tokens", async ({ page }) => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await mockEvidenceItems(page);
  await page.route("**/api/controls/12/evidence-items", async (route) => {
    if (route.request().method() === "GET") await gate;
    await route.fallback();
  });
  await page.goto(`/controls/${control.id}`);
  const section = page.getByRole("region", { name: "Evidence items", exact: true });
  const bars = section.locator('[aria-busy="true"] [aria-hidden="true"]');
  await expect(bars.first()).toBeVisible();
  release();

  await expect(section.getByRole("listitem").first()).toBeVisible();
  let releaseHistory!: () => void;
  const historyGate = new Promise<void>((resolve) => { releaseHistory = resolve; });
  await page.route("**/api/controls/12/evidence-items/*/revisions*", async (route) => {
    if (route.request().method() === "GET") await historyGate;
    await route.fallback();
  });
  await section.getByRole("button", { name: `More actions for ${evidenceItems[4].name}` }).click();
  await page.getByRole("menuitem", { name: "View history" }).click();
  const history = page.getByRole("dialog", { name: "Item history" });
  const historyBars = history.locator('[aria-busy="true"] [aria-hidden="true"]');
  await expect(historyBars.first()).toBeVisible();
  releaseHistory();
  await expect(history.getByRole("listitem").first()).toBeVisible();
});

test("retiring a shipped item reads the library offer again, so an offer for that item is withdrawn", async ({ page }) => {
  const shipped = evidenceItems[0];
  const changed = {
    ...offeredChange, change: "changed" as const, libraryItemId: shipped.libraryItemId, itemId: shipped.id, adopted: offeredChange.shipped,
    shipped: { ...offeredChange.shipped, type: "recurring" as const, cadence: "periodic" as const, interval: "quarterly" as const },
  };
  const state = await mockEvidenceItems(page, [], { offered: [[changed], []] });
  const section = await openControl(page);
  await expect(section.getByRole("button", { name: "Review items" })).toBeVisible();
  expect(state.libraryReads).toBe(1);

  await section.getByRole("button", { name: `More actions for ${shipped.name}` }).click();
  await page.getByRole("menuitem", { name: "Retire" }).click();
  await page.getByRole("alertdialog", { name: `Retire ${shipped.name}?` }).getByRole("button", { name: "Retire" }).click();
  await expect(section.getByRole("button", { name: "Review items" })).toHaveCount(0);
  expect(state.libraryReads).toBe(2);
});

test("Link document shows Version loading and blocks Link version until the chosen document's versions arrive (IAN-653)", async ({ page }) => {
  const writes: Write[] = [];
  await mockEvidenceItems(page, writes);
  let releaseVersions!: () => void;
  const versionsGate = new Promise<void>((resolve) => { releaseVersions = resolve; });
  await page.route("**/api/documents/9", async (route) => {
    await versionsGate;
    await route.fallback();
  });

  const section = await openControl(page);
  const required = section.getByRole("listitem").filter({ hasText: evidenceItems[3].name });
  await required.getByRole("button", { name: new RegExp(`^${evidenceItems[3].name}`) }).click();
  const link = page.getByRole("dialog", { name: "Link document" });
  await expect(link).toBeVisible();

  await link.getByRole("combobox", { name: "Document" }).click();
  await page.getByRole("option", { name: "Q3 removals log" }).click();

  const submitButton = link.getByRole("button", { name: "Link document", exact: true });
  const versionField = link.getByRole("combobox", { name: "Version" });
  await expect(submitButton).toBeDisabled();
  await expect(versionField).toContainText("Loading versions");

  await link.getByLabel("Evidence date").fill("2026-10-03");
  await expect(submitButton).toBeDisabled();
  expect(writes).toHaveLength(0);

  releaseVersions();
  await expect(versionField).toContainText("Version 1");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(link).toHaveCount(0);
  expect(writes).toEqual([{
    path: "documents",
    body: expect.objectContaining({ documentId: "9", version: 1, evidenceOn: "2026-10-03" }),
  }]);
});

test("the items under a control page by number, and a page that fails offers Retry where the pager is", async ({ page }) => {
  await mockEvidenceItems(page);
  const [first, second, third, fourth] = evidenceItems;
  const reads: Array<string | null> = [];
  let olderFailures = 1;
  await page.route((url) => url.pathname === "/api/controls/12/evidence-items", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    if (!after) return route.fulfill({ json: { access: operator, items: [first, second], nextAfter: second.id } });
    if (olderFailures-- > 0) return route.fulfill({ status: 500, json: { error: "internal" } });
    return route.fulfill({ json: { access: operator, items: [third, fourth], nextAfter: null } });
  });
  const section = await openControl(page);
  const row = (name: string) => section.getByRole("listitem").filter({ hasText: name });
  await expect(row(first.name)).toBeVisible();
  await expect(section.getByRole("button", { name: "Go to previous page" })).toBeDisabled();

  await section.getByRole("button", { name: "Go to next page" }).click();
  const retry = section.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(row(first.name)).toBeVisible();
  await retry.click();
  await expect(row(third.name)).toBeVisible();
  await expect(row(first.name)).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await section.getByRole("button", { name: "Go to previous page" }).click();
  await expect(row(first.name)).toBeVisible();
  await expect(row(third.name)).toHaveCount(0);
  expect(reads).toEqual([null, second.id, second.id]);
});

test("an item added to a list of several pages shows once, on the page that holds it, and no page takes an extra row", async ({ page }) => {
  await mockEvidenceItems(page);
  const [first, second, third] = evidenceItems;
  const pageSize = 2;
  const listed: Array<Record<string, unknown> & { id: string }> = [first, second, third];
  await page.route((url) => url.pathname === "/api/controls/12/evidence-items", async (route) => {
    if (route.request().method() === "POST") {
      const { name, description, type, cadence, interval, providingRole, need, requiredWhen, rule } =
        route.request().postDataJSON() as Record<string, unknown>;
      const item = {
        ...evidenceItems[3], name, description, type, cadence, interval, providingRole, need, requiredWhen, rule,
        id: String(40 + listed.length), libraryItemId: null, revision: 1, status: "active", state: "missing",
        notApplicableReason: null, documentCount: 0, latestDocument: null,
      };
      listed.push(item);
      return route.fulfill({ status: 201, json: { access: operator, item } });
    }
    const after = new URL(route.request().url()).searchParams.get("after");
    const rest = listed.filter(({ id }) => after === null || BigInt(id) > BigInt(after));
    const items = rest.slice(0, pageSize);
    return route.fulfill({ json: { access: operator, items, nextAfter: rest.length > pageSize ? items[pageSize - 1]!.id : null } });
  });
  const section = await openControl(page);
  const row = (name: string) => section.getByRole("listitem").filter({ hasText: name });
  const next = section.getByRole("button", { name: "Go to next page" });
  const previous = section.getByRole("button", { name: "Go to previous page" });
  async function addItem(name: string) {
    await section.getByRole("button", { name: "Add evidence", exact: true }).click();
    await page.getByRole("menuitem", { name: "Add item", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Add evidence item" });
    await drawer.getByRole("textbox", { name: "Name" }).fill(name);
    await drawer.getByRole("textbox", { name: "Description" }).fill("Kept for the audit period.");
    await drawer.getByRole("textbox", { name: "Provided by" }).fill("IT");
    await drawer.getByRole("button", { name: "Add item" }).click();
    await expect(drawer).toHaveCount(0);
  }

  await expect(row(first.name)).toBeVisible();
  await next.click();
  await expect(row(third.name)).toBeVisible();

  // The list reads oldest first, so a new item belongs on the last page: it shows there, after the rows it had.
  await addItem("Firewall rule review");
  await expect(row("Firewall rule review")).toHaveCount(1);
  await expect(row(third.name)).toBeVisible();
  await expect(row(first.name)).toHaveCount(0);
  await previous.click();
  await expect(row(first.name)).toBeVisible();
  await expect(row(second.name)).toBeVisible();
  await expect(row("Firewall rule review")).toHaveCount(0);
  await next.click();
  await expect(row("Firewall rule review")).toHaveCount(1);

  // The last page is full, so the next new item starts a page of its own.
  await addItem("Penetration test report");
  await expect(row("Penetration test report")).toHaveCount(1);
  await expect(row(third.name)).toHaveCount(0);
  await expect(row("Firewall rule review")).toHaveCount(0);
  await expect(next).toBeDisabled();
  await previous.click();
  await expect(row(third.name)).toBeVisible();
  await expect(row("Firewall rule review")).toHaveCount(1);
  await expect(row("Penetration test report")).toHaveCount(0);
});
