import { createContext, useContext, useLayoutEffect, type ContextType, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { LeadFactsContext, RecordPropertiesContext } from "./Facts";

export type PageSlotName = "status" | "notice" | "facts";

export type PageSlotsValue = {
  /** Says that a part of the content fills the slot, so `Page` draws its place; returns the release. */
  claim: (name: PageSlotName) => () => void;
  targets: Record<PageSlotName, HTMLElement | null>;
  /** Says that the content offers the page's create action, so the header leaves its own out; returns the release. */
  claimCreateAction: () => () => void;
};

export const PageSlotsContext = createContext<PageSlotsValue | undefined>(undefined);

/** Set by `Page` while it draws its facts as pills: slotted facts follow it, since a portal reads the contexts of its source. */
export const SlottedLeadFactsContext = createContext<ContextType<typeof LeadFactsContext>>(undefined);

/** While `isOffered`, the page's create action stands in the content (an empty register), so the header does not repeat it. */
export function useOffersCreateAction(isOffered: boolean) {
  const claim = useContext(PageSlotsContext)?.claimCreateAction;
  useLayoutEffect(() => (isOffered ? claim?.() : undefined), [claim, isOffered]);
}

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
  const lead = useContext(SlottedLeadFactsContext);
  const claim = slots?.claim;
  useLayoutEffect(() => claim?.(name), [claim, name]);
  const target = slots?.targets[name];
  if (!target) return null;
  if (name !== "facts") return createPortal(children, target);
  return createPortal(
    lead
      ? <LeadFactsContext.Provider value={lead}>{children}</LeadFactsContext.Provider>
      : <RecordPropertiesContext.Provider value="peek">{children}</RecordPropertiesContext.Provider>,
    target,
  );
}
