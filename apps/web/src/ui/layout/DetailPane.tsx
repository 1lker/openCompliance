import type { ReactNode } from "react";
import { RecordPropertiesContext } from "./Facts";
import "./record-page.css";
import { translate as commonText } from "../../i18n/common";

export type DetailPaneProps = {
  /** A pane that other views link to by fragment keeps a stable ID. */
  id?: string;
  /** The ID of the pane's title, which names the pane. */
  "aria-labelledby": string;
  children: ReactNode;
};

/**
 * The record a split view's reading pane shows (DESIGN.md 4.1, "Record page template"): the same parts as a record
 * page in one column. Its header comes first, its facts sit in a `PaneProperties` card, and each top-level `Region`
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
 * The Properties card of a `DetailPane`: the record's facts as label and value pairs in one column, a hairline
 * between them, as in a record page's Properties panel. A card whose facts are all blank is not drawn.
 */
export function PaneProperties({ children }: { children: ReactNode }) {
  return (
    <section className="oc-record-properties" aria-label={commonText("record.properties")}>
      <RecordPropertiesContext.Provider value={true}>{children}</RecordPropertiesContext.Provider>
    </section>
  );
}
