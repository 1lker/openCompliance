import { expect, type Locator } from "@playwright/test";

/**
 * What every capability the server is not set up for shows, whatever the capability: the plain
 * `Not connected` status with no tone, no retry and no technical wording, and who can change it.
 * An operator gets the capability's guide (a connector's section of the setup guide, or the self-hosting guide of a
 * server capability), or Setup check when Setup check probes it and there is no guide; in the example
 * workspace nobody is told to ask an operator; everyone else is told whom to ask.
 */
export async function expectNotSetUp(
  group: Locator,
  { isOperator, hasSetupGuide, onSetupCheck = false, hasSetupCheck = true, isDemo = false, inSetupCheck = true }: {
    isOperator: boolean;
    hasSetupGuide: boolean;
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
  const setupCheck = group.getByRole("link", { name: "Open Workspace settings" });
  const setupGuide = group.getByRole("link", { name: "Open setup guide" });
  if (isDemo || !isOperator || !hasSetupGuide) {
    await expect(setupGuide).toHaveCount(0);
  }
  if (isDemo) {
    await expect(setupCheck).toHaveCount(0);
    await expect(group).not.toContainText(/ask an operator/i);
  } else if (isOperator && hasSetupGuide) {
    // A guide sends an operator to the page that says how to turn the capability on, never to Setup check.
    await expect(setupGuide).toHaveAttribute("href", /\/docs\/(?:connectors\/)?[a-z0-9-]+\/(?:#[a-z0-9-]+)?$/);
    await expect(setupCheck).toHaveCount(0);
  } else if (isOperator && !onSetupCheck && probedInSetupCheck) {
    await expect(setupCheck).toHaveAttribute("href", "/settings/workspace?section=server-health");
  } else {
    await expect(setupCheck).toHaveCount(0);
    if (!isOperator) {
      await expect(group).toContainText(/operator/i);
    } else if (!probedInSetupCheck && !onSetupCheck) {
      await expect(group).not.toContainText(/Workspace settings|Setup check/i);
    }
  }
  expect(await group.innerText()).not.toMatch(/deployment|model provider|\b(HTTP|[45]\d\d)\b/i);
}
