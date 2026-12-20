import type { ReactNode } from "react";
import "./owner-field.css";

/** Keep the menu beside the name. The holder and facts share the next line when both fit. */
export function HolderRow({ name, holder, menu, facts }: {
  name: ReactNode;
  holder: ReactNode;
  menu: ReactNode;
  facts: ReactNode;
}) {
  return (
    <div className="oc-holder-row">
      {name}
      {menu}
      <div className="oc-holder-line">
        {holder}
        <div className="oc-holder-facts">{facts}</div>
      </div>
    </div>
  );
}
