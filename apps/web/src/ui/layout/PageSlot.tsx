import { createContext, useContext, useLayoutEffect, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { RecordPropertiesContext, type PropertiesPlacement } from "./Facts";

export type PageSlotName = "status" | "notice" | "facts";

export type PageSlotsValue = {
  /** Says that a part of the content fills the slot, so `Page` draws its place; returns the release. */
  claim: (name: PageSlotName) => () => void;
  propertiesPlacement: PropertiesPlacement;
  targets: Record<PageSlotName, HTMLElement | null>;
};

export const PageSlotsContext = createContext<PageSlotsValue | undefined>(undefined);

/**
 * Lets a state of a page that is drawn inside `Page` (a shared state many screens return as their content, such as the
 * example workspace's connection) fill the page's own places, so it looks like any other page of its type: `status`
 * beside the title, `notice` above the content, `facts` in the Properties panel of a record or connection page. A
 * screen that knows its status, notice and facts passes them to `Page` as props instead; a `status` or `facts` prop wins
 * over a slot, and a slotted notice is drawn under the page's own notice, never dropped.
 * Outside a `Page` it draws nothing.
 */
export function PageSlot({ name, children }: { name: PageSlotName; children: ReactNode }) {
  const slots = useContext(PageSlotsContext);
  const claim = slots?.claim;
  useLayoutEffect(() => claim?.(name), [claim, name]);
  const target = slots?.targets[name];
  if (!target) return null;
  return createPortal(
    name === "facts" ? <RecordPropertiesContext.Provider value={slots.propertiesPlacement}>{children}</RecordPropertiesContext.Provider> : children,
    target,
  );
}
