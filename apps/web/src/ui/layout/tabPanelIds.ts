import { useId } from "react";

export type TabPanelIds<T extends string> = {
  /** The `id` of a tab, which its panel names with `aria-labelledby`. */
  tabId: (tab: T) => string;
  /** The `id` of the panel a tab shows, which the tab names with `panelId`. */
  panelId: (tab: T) => string;
};

/**
 * Ids that tie the tabs of an in-page section strip to the panel each one shows. The strip is a `TabList` with
 * `role="tablist"`, each `Tab` takes `id={tabId(value)}` and `panelId={panelId(value)}`, and the current section sits
 * in its panel: `Page tabPanel={{ id: panelId(current), labelledBy: tabId(current) }}` on a record page, or a
 * `TabPanel` with the same two ids elsewhere (DESIGN.md 5.1).
 */
export function useTabPanelIds<T extends string>(): TabPanelIds<T> {
  const base = useId();
  return {
    tabId: (tab) => `${base}-tab-${tab}`,
    panelId: (tab) => `${base}-panel-${tab}`,
  };
}
