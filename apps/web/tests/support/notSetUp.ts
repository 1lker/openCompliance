import { expect, type Locator } from "@playwright/test";

/**
 * What every capability the server is not set up for shows, whatever the capability: the plain
 * `Not connected` status with no tone, no retry and no technical wording, and who can change it.
 * An operator also gets Setup check when Setup check probes the capability; in the example
 * workspace nobody is told to ask an operator; everyone else is told whom to ask.
 */
export async function expectNotSetUp(
  group: Locator,
  { isOperator, onSetupCheck = false, hasSetupCheck = true, isDemo = false, inSetupCheck = true }: {
    isOperator: boolean;
    onSetupCheck?: boolean;
    hasSetupCheck?: boolean;
    isDemo?: boolean;
    inSetupCheck?: boolean;
  },
) {
  const probedInSetupCheck = inSetupCheck && hasSetupCheck;
  await expect(group).toBeVisible();
  await expect(group.locator('[data-status-form="plain"]', { hasText: "Not connected" })).toBeVisible();
  await expect(group.locator('[data-status-form="attention"], [data-status-form="failure"], [data-status-form="badge"]')).toHaveCount(0);
  await expect(group.getByRole("alert")).toHaveCount(0);
  await expect(group.getByRole("button")).toHaveCount(0);
  const setupCheck = group.getByRole("link", { name: "Open Setup check" });
  if (isDemo) {
    await expect(setupCheck).toHaveCount(0);
    await expect(group).not.toContainText(/ask an operator/i);
  } else if (isOperator && !onSetupCheck && probedInSetupCheck) {
    await expect(setupCheck).toHaveAttribute("href", "/setup-check");
  } else {
    await expect(setupCheck).toHaveCount(0);
    if (!isOperator) {
      await expect(group).toContainText(/operator/i);
    } else if (!probedInSetupCheck && !onSetupCheck) {
      await expect(group).toContainText(/administrator of the server that runs Open Compliance/i);
      await expect(group).not.toContainText(/Setup check/i);
    }
  }
  expect(await group.innerText()).not.toMatch(/deployment|model provider|\b(HTTP|[45]\d\d)\b/i);
}
