import type { ReactNode, Ref } from "react";
import { useIsNarrow } from "../breakpoints";
import { InlineRow } from "./InlineFacts";
import { TightStack } from "./TextHelpers";

export type NestedWorkItemRowProps = {
  /** The item's name, a link to its peek where it has one. Left out when the entry above already names it. */
  name?: ReactNode;
  /** Its state: `RemediationStatusText`, `LifecycleText` (dot and text). */
  state: ReactNode;
  /** The person with the relationship label (`Owner`), or the visible step when nobody holds it (`Assign owner`). */
  person: ReactNode;
  /** Due text, or when it was completed. */
  due?: ReactNode;
  /** The row's `MoreMenu`. It stays on the first line at every width. */
  menu?: ReactNode;
  /** A short note under the row, such as how the item was closed. */
  children?: ReactNode;
  /** Takes focus back after the menu's dialogs close. */
  factsRef?: Ref<HTMLDivElement>;
};

/**
 * DESIGN.md 5.1 `layout/NestedWorkItemRow`: one work item nested under an entry (a follow-up item, a remediation
 * item). State, person and due text on one line with the row menu at its end, indented by one step
 * (`--spacing-4`) that only this wrapper sets. Below 40rem the facts stack (state, person, due) and the menu stays on
 * the first line.
 */
export function NestedWorkItemRow({ name, state, person, due, menu, children, factsRef }: NestedWorkItemRowProps) {
  const narrow = useIsNarrow();
  return (
    <div className="oc-indented-row oc-nested-work-item">
      <TightStack>
        {name}
        <InlineRow wrap="nowrap" fill="start" justify="between" vAlign={narrow ? "start" : "center"}>
          <div className="oc-nested-work-item-facts" ref={factsRef} tabIndex={factsRef ? -1 : undefined}>
            {state}
            {person}
            {due}
          </div>
          {menu}
        </InlineRow>
        {children}
      </TightStack>
    </div>
  );
}
