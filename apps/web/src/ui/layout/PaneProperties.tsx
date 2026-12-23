import type { ReactNode } from "react";
import { translate as commonText } from "../../i18n/common";
import { RecordPropertiesContext } from "./Facts";
import "./record-page.css";

/**
 * The facts of a pane that has no sections to stand beside them (an Inbox notification): label and value pairs in
 * one column. Facts that are all blank draw nothing.
 */
export function PaneProperties({ children }: { children: ReactNode }) {
  return (
    <section className="oc-record-properties" aria-label={commonText("record.properties")}>
      <RecordPropertiesContext.Provider value="peek">{children}</RecordPropertiesContext.Provider>
    </section>
  );
}
