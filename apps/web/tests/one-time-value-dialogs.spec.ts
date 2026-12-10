import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { fieldError } from "./support/fields";

type MemberRow = components["schemas"]["MemberRow"];
type ApiTokenRow = components["schemas"]["ApiTokenRow"];
type CreateApiToken = components["schemas"]["CreateApiToken"];

const operator = { workspaceId: "one-time-dialogs-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const ownerMember: MemberRow = {
  memberId: "owner",
  displayName: "Olivia Operator",
  contactEmail: "olivia@example.test",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  deactivatedAt: null,
  identityLinked: false,
  codeExpiresAt: null,
  lastSignedInAt: "2026-12-02T09:15:00Z",
  exampleRoster: false,
};
const testerMember: MemberRow = {
  ...ownerMember,
  memberId: "tess",
  displayName: "Tess Tester",
  contactEmail: null,
  role: "tester",
  presets: [],
  lastSignedInAt: null,
};
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const signInCode = "a".repeat(64);
const apiTokenValue = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;
const fillOf = (button: Locator) => button.evaluate((element) => getComputedStyle(element).backgroundColor);

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function disableClipboard(page: Page) {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
  });
}

async function mockRejectingClipboard(page: Page) {
  await page.addInitScript(() => {
    const state = { allow: false, copied: [] as string[] };
    (window as unknown as { __clipboardState: typeof state }).__clipboardState = state;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          if (!state.allow) throw new DOMException("Clipboard write denied", "NotAllowedError");
          state.copied.push(text);
        },
      },
    });
    Object.defineProperty(document, "execCommand", {
      configurable: true,
      value: () => false,
    });
  });
}

async function openOneTimeCodeDialog(page: Page): Promise<{ dialog: Locator; primaryFill: string }> {
  await mockSession(page);
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", members: [ownerMember, testerMember], nextAfter: null },
  }));
  await page.route(/\/api\/members\/tess\/access-code$/, (route) => route.fulfill({
    json: {
      access: operator,
      member: { ...testerMember, codeExpiresAt: "2026-12-03T10:15:00Z" },
      accessCode: { code: signInCode, expiresAt: "2026-12-03T10:15:00Z" },
    },
  }));

  await page.goto("/members");
  const primaryRef = page.getByRole("button", { name: "Add member", exact: true });
  await expect(primaryRef).toBeEnabled();
  await page.mouse.move(0, 0);
  const primaryFill = await fillOf(primaryRef);
  await page.getByRole("button", { name: "Actions for Tess Tester" }).click();
  await page.getByRole("menuitem", { name: "Issue new sign-in code" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Sign-in code for Tess Tester" });
  await expect(dialog).toBeVisible();
  return { dialog, primaryFill };
}

async function openApiTokenValueDialog(page: Page): Promise<{ dialog: Locator; primaryFill: string }> {
  await mockSession(page);
  let tokens: ApiTokenRow[] = [];
  await page.route(/\/api\/api-tokens(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body: CreateApiToken = route.request().postDataJSON();
      const created: ApiTokenRow = {
        id: "8",
        name: body.name,
        scopes: body.scopes,
        customRules: [],
        controls: [],
        evidenceRequests: [],
        hint: apiTokenValue.slice(0, 20),
        state: "active",
        createdBy: olivia,
        createdAt: "2026-12-06T10:00:00Z",
        expiresAt: `${body.expiresOn}T00:00:00Z`,
        lastUsedAt: null,
        revokedAt: null,
        revokedBy: null,
      };
      tokens = [created, ...tokens];
      return route.fulfill({ json: { access: operator, token: created, value: apiTokenValue } });
    }
    return route.fulfill({ json: { access: operator, tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });

  await page.goto("/tokens");
  const createButton = page.getByRole("button", { name: "Create API token", exact: true });
  await expect(createButton).toBeEnabled();
  await page.mouse.move(0, 0);
  const primaryFill = await fillOf(createButton);
  await createButton.click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Status dashboard");
  await drawer.getByRole("button", { name: "Create API token" }).click();
  const dialog = page.getByRole("alertdialog", { name: "New API token" });
  await expect(dialog).toBeVisible();
  return { dialog, primaryFill };
}

const dialogs = [
  {
    name: "sign-in code dialog",
    open: openOneTimeCodeDialog,
    valueLabel: "Sign-in code",
    copyButtonLabel: "Copy sign-in code",
    storedCheckboxLabel: "I stored this sign-in code",
    expectedValue: signInCode,
  },
  {
    name: "API token value dialog",
    open: openApiTokenValueDialog,
    valueLabel: "API token",
    copyButtonLabel: "Copy API token",
    storedCheckboxLabel: "I stored this API token",
    expectedValue: apiTokenValue,
  },
] as const;

for (const subject of dialogs) {
  test(`${subject.name} reports failure when no clipboard is available, keeps the value selectable and labels it on a valid element`, async ({ page }) => {
    await disableClipboard(page);
    const { dialog } = await subject.open(page);

    // Value is labelled on a grouping element that permits aria-labelledby, not on <code>.
    const valueGroup = dialog.getByRole("group", { name: subject.valueLabel, exact: true });
    await expect(valueGroup).toBeVisible();
    await expect(valueGroup).toContainText(subject.expectedValue);
    await expect(dialog.locator("code[aria-label], code[aria-labelledby]")).toHaveCount(0);

    const copyButton = dialog.getByRole("button", { name: subject.copyButtonLabel, exact: true });
    await expect(copyButton).toBeFocused();
    await expect(fieldError(dialog, /\S/)).toHaveCount(0);

    await copyButton.click();

    // Copying reports failure visibly and programmatically without falsely claiming it copied.
    const error = fieldError(dialog, /copy|clipboard/i);
    await expect(error).toBeVisible();
    await expect(copyButton).toHaveAccessibleDescription(/copy|clipboard/i);
    await expect(valueGroup).toHaveAccessibleDescription(/copy|clipboard/i);
    await expect(dialog.getByText("Copied", { exact: true })).toHaveCount(0);

    // Value remains visible and user-selectable after copy failure.
    const codeElement = valueGroup.locator("code");
    await expect(codeElement).toBeVisible();
    await codeElement.click({ clickCount: 3 });
    const selected = await page.evaluate(() => window.getSelection()?.toString() ?? "");
    expect(selected.trim()).toBe(subject.expectedValue);

    await dialog.getByRole("checkbox", { name: subject.storedCheckboxLabel }).check();
    await dialog.getByRole("button", { name: "Done" }).click();
    await expect(dialog).toBeHidden();
  });

  test(`${subject.name} reports a rejected clipboard write and clears the failure once copying succeeds`, async ({ page }) => {
    await mockRejectingClipboard(page);
    const { dialog } = await subject.open(page);

    const valueGroup = dialog.getByRole("group", { name: subject.valueLabel, exact: true });
    const copyButton = dialog.getByRole("button", { name: subject.copyButtonLabel, exact: true });
    await copyButton.click();

    await expect(fieldError(dialog, /copy|clipboard/i)).toBeVisible();
    await expect(valueGroup).toContainText(subject.expectedValue);

    await page.evaluate(() => {
      (window as unknown as { __clipboardState: { allow: boolean } }).__clipboardState.allow = true;
    });
    await copyButton.click();

    await expect(fieldError(dialog, /\S/)).toHaveCount(0);
    const copied = await page.evaluate(() => (window as unknown as { __clipboardState: { copied: string[] } }).__clipboardState.copied);
    expect(copied).toEqual([subject.expectedValue]);
  });

  test(`${subject.name} promotes Done to the primary action once the stored checkbox is ticked`, { tag: "@matrix" }, async ({ page }) => {
    const { dialog, primaryFill } = await subject.open(page);

    const doneButton = dialog.getByRole("button", { name: "Done", exact: true });
    const storedCheckbox = dialog.getByRole("checkbox", { name: subject.storedCheckboxLabel });

    await expect(doneButton).toBeDisabled();
    await expect.poll(() => fillOf(doneButton)).not.toBe(primaryFill);

    await storedCheckbox.check();
    await page.mouse.move(0, 0);
    await expect(doneButton).toBeEnabled();
    await expect.poll(() => fillOf(doneButton)).toBe(primaryFill);

    await storedCheckbox.uncheck();
    await page.mouse.move(0, 0);
    await expect(doneButton).toBeDisabled();
    await expect.poll(() => fillOf(doneButton)).not.toBe(primaryFill);

    await storedCheckbox.check();
    await doneButton.click();
    await expect(dialog).toBeHidden();
  });
}
