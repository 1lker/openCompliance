import { expect, type Locator, type Page } from "@playwright/test";

/** The groups of the Connectors list without a Status filter, in the order the list shows them. */
export const CONNECTOR_GROUPS = ["Needs attention", "Finish connecting", "Connected", "Not connected"] as const;

export type ConnectorGroup = (typeof CONNECTOR_GROUPS)[number];

/**
 * The tables of the Connectors list: one for each group without a Status filter, one named Connectors with one. The rows
 * of a folded group are not visible until `openConnectorGroups` opens it.
 */
export function connectorTables(page: Page): Locator {
  return page.getByRole("table", { name: /^(Connectors|Needs attention|Finish connecting|Connected|Not connected)$/ });
}

/** The list's connector rows, without the header row of each table. */
export function connectorRows(page: Page): Locator {
  return connectorTables(page).getByRole("row").filter({ has: page.getByRole("cell") });
}

/** The button that opens and folds one group of the Connectors list, named by the group and its count. */
export function connectorGroup(page: Page, group: ConnectorGroup): Locator {
  return page.getByRole("button", { name: new RegExp(`^${group} \\d+$`) });
}

/** Opens every folded group of the Connectors list, so each of its rows reads. */
export async function openConnectorGroups(page: Page) {
  // A new workspace can have only the folded Not connected group, with no table visible yet.
  await expect(connectorTables(page).or(connectorGroup(page, "Not connected")).first()).toBeVisible();
  for (const group of CONNECTOR_GROUPS) {
    const trigger = connectorGroup(page, group);
    if (await trigger.count() === 0) continue;
    if (await trigger.getAttribute("aria-expanded") === "false") await trigger.click();
    await expect(trigger).toHaveAttribute("aria-expanded", "true");
  }
}
