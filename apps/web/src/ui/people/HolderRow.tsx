import type { ReactNode } from "react";
import "./owner-field.css";

/** A stacked register row keeps the holder and menu beside the name, with one full-width line of facts. */
export function HolderRow({ name, holder, menu, facts }: {
  name: ReactNode;
  holder: ReactNode;
  menu: ReactNode;
  facts: ReactNode;
}) {
  return (
    <div className="oc-holder-row">
      <div className="oc-holder-line">
        <div className="oc-holder-name">{name}</div>
        {holder}
        {menu}
      </div>
      <div className="oc-holder-facts">{facts}</div>
    </div>
  );
}
