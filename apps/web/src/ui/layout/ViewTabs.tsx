import type { ReactNode } from "react";
import { AreaNav, type AreaNavItem } from "./AreaNav";
import "./inner-nav.css";

export type ViewTab = AreaNavItem;

export type ViewTabsProps = {
  /** Accessible name of the tabs' `nav` landmark ("Queue scope"). */
  label: string;
  /** The views of one list, each a URL; fewer than two draws no tabs and leaves `end` alone on the row. */
  tabs: readonly ViewTab[];
  currentId: string;
  /** Switches the view in place on a plain click (`AreaNav`'s `onSelect`); the tabs stay links. */
  onSelect?: (id: string) => void;
  /** Right end of the same row: the list's quiet filters (`FilterBar`) and muted facts such as its count. */
  end?: ReactNode;
};

/**
 * The tabs row of a list page (tabs.md, toolbar.md): plain text tabs that are links (`aria-current="page"` on the
 * current one, a thin ink underline, no rule under the row), with the list's quiet filters and count at the right end
 * of the same row, so a list page has the title row and this row before its first record. Below 640 px the tabs keep
 * their own row and scroll sideways inside it; the end slot goes under them.
 */
export function ViewTabs({ label, tabs, currentId, onSelect, end }: ViewTabsProps) {
  const hasTabs = tabs.length > 1;
  return (
    <div className="oc-view-tabs" data-has-tabs={hasTabs ? "true" : undefined}>
      {hasTabs && <AreaNav label={label} items={tabs} currentId={currentId} onSelect={onSelect} />}
      {end !== undefined && end !== null && end !== false && <div className="oc-view-tabs-end">{end}</div>}
    </div>
  );
}
