import { createContext, useContext, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { AreaNav, type AreaNavItem } from "./AreaNav";
import "./inner-nav.css";

// On phones a register can have a second view switch after its area navigation.
// Keep the tab row's tools after both choices in reading and keyboard order.
const PhoneTools = createContext<HTMLDivElement | null | undefined>(undefined);

export function PhoneRegisterTabs({ children }: { children: ReactNode }) {
  const [slot, setSlot] = useState<HTMLDivElement | null>(null);
  return (
    <PhoneTools value={slot}>
      {children}
      <div className="oc-phone-register-tools" ref={setSlot} />
    </PhoneTools>
  );
}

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
  /**
   * `"secondary"` for a list's views under an area's own tabs (Audits > Audit engagements > Open, Closed): the views
   * draw as quiet pills, so the page never shows two rows of the same underlined tabs. The tabs stay links.
   */
  level?: "primary" | "secondary";
};

/**
 * The tabs row of a list page (tabs.md, toolbar.md): plain text tabs that are links (`aria-current="page"` on the
 * current one, a thin ink underline, no rule under the row), with the list's quiet filters and count at the right end
 * of the same row, so a list page has the title row and this row before its first record. Below 640 px the tabs keep
 * their own row and fold overflow into a menu; the end slot goes under them. A filter bar in an end slot that sits
 * beside the tabs stays at the right end; one that has moved under them starts at the left edge, like the filter row of
 * a list with no tabs (the row carries `data-end-wrapped` while that is so). A count alone is not a filter and stays at
 * the right end either way.
 */
export function ViewTabs({ label, tabs, currentId, onSelect, end, level = "primary" }: ViewTabsProps) {
  const phoneTools = useContext(PhoneTools);
  const hasTabs = tabs.length > 1;
  const hasEnd = end !== undefined && end !== null && end !== false;
  const rowRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const row = rowRef.current;
    const nav = row?.querySelector<HTMLElement>(":scope > .oc-area-nav");
    const slot = row?.querySelector<HTMLElement>(":scope > .oc-view-tabs-end");
    if (!row || !nav || !slot) return;
    // Tabs and slot on one line are centred on it and overlap vertically; a slot that wrapped starts below the tabs.
    const markWrapped = () => {
      if (slot.offsetTop >= nav.offsetTop + nav.offsetHeight) row.setAttribute("data-end-wrapped", "true");
      else row.removeAttribute("data-end-wrapped");
    };
    markWrapped();
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(markWrapped);
    observer?.observe(row);
    observer?.observe(nav);
    observer?.observe(slot);
    return () => {
      observer?.disconnect();
      row.removeAttribute("data-end-wrapped");
    };
  }, [hasTabs, hasEnd]);

  const tools = hasEnd && <div className="oc-view-tabs-end">{end}</div>;
  return (
    <div
      ref={rowRef}
      className="oc-view-tabs"
      data-has-tabs={hasTabs ? "true" : undefined}
      data-level={level === "secondary" ? "secondary" : undefined}
    >
      {hasTabs && <AreaNav label={label} items={tabs} currentId={currentId} onSelect={onSelect} />}
      {phoneTools === undefined || !hasTabs ? tools : phoneTools && createPortal(tools, phoneTools)}
    </div>
  );
}
