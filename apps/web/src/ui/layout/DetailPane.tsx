import { Text } from "@astryxdesign/core/Text";
import { useId, type ReactNode } from "react";
import { translate as commonText } from "../../i18n/common";
import { RecordPropertiesContext } from "./Facts";
import "./record-page.css";

export type DetailPaneProps = {
  /** A pane that other views link to by fragment keeps a stable ID. */
  id?: string;
  /** The ID of the pane's title, which names the pane. */
  "aria-labelledby": string;
  children: ReactNode;
};

/**
 * The record a split view's reading pane shows (DESIGN.md 4.1, "Record page template"): the same parts as a record
 * page in one column. Its header comes first, its facts stand in `PaneColumns`, and each top-level `Region`
 * is a section whose title sits on a muted band. A screen composes it and sets no spacing of its own.
 */
export function DetailPane({ id, "aria-labelledby": labelledBy, children }: DetailPaneProps) {
  return (
    <article className="oc-detail-pane" id={id} aria-labelledby={labelledBy}>
      {children}
    </article>
  );
}

export type PaneHeaderProps = {
  /** The pane's title: the heading that names the pane. */
  title: ReactNode;
  /** The record's status marks, on one line under the title. */
  status?: ReactNode;
  /** The pane's actions: `[one secondary] [⋯]`. */
  actions?: ReactNode;
  /** A wayfinding line above the title, shown when the pane stands alone. */
  wayfinding?: ReactNode;
  /** One quiet sentence under the status, for a record that needs no notice. */
  children?: ReactNode;
};

/**
 * The header of a `DetailPane`. The title wraps in its own column and the actions stay at the top of the far edge,
 * so a long title never pushes them onto a line of their own; the status sits under the title. In a pane narrower
 * than 30rem the actions take the last line, under the status.
 */
export function PaneHeader({ title, status, actions, wayfinding, children }: PaneHeaderProps) {
  return (
    <header className="oc-pane-header">
      {wayfinding && <div className="oc-pane-header-wayfinding">{wayfinding}</div>}
      <div className="oc-pane-header-title">{title}</div>
      {status && <div className="oc-pane-header-status">{status}</div>}
      {actions && <div className="oc-pane-header-actions">{actions}</div>}
      {children && <div className="oc-pane-header-summary">{children}</div>}
    </header>
  );
}

/**
 * The body of a `DetailPane`: its facts beside its sections, as on a
 * record page, and above them where the column is narrower than 50rem.
 */
export function PaneColumns({ facts, children }: { facts: ReactNode; children: ReactNode }) {
  const headingId = useId();
  return (
    <div className="oc-record-columns">
      <section className="oc-record-properties" aria-labelledby={headingId}>
        <Text as="h3" type="label" weight="medium" display="block" id={headingId}>{commonText("record.properties")}</Text>
        <RecordPropertiesContext.Provider value="peek">{facts}</RecordPropertiesContext.Provider>
      </section>
      <div className="oc-record-main oc-detail-pane">{children}</div>
    </div>
  );
}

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
