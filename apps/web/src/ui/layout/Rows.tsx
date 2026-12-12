import { Link } from "@astryxdesign/core/Link";
import { List } from "@astryxdesign/core/List";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, createContext, isValidElement, useContext, type MouseEvent, type ReactNode } from "react";
import { isPlainLinkClick } from "../plainLinkClick";
import "../ui.css";
import "./page.css";
import { activateRowTarget, isSyntheticRowDelegation } from "./rowClick";

export type RowsKind = "records" | "log" | "settings";

const RowsKindContext = createContext<RowsKind>("records");

const densityByKind = {
  records: "balanced",
  log: "compact",
  settings: "spacious",
} as const;

export type RowsProps = {
  /**
   * Collection density (LAYOUT-SPEC §3 and §5):
   * - `"records"` (default): `balanced`
   * - `"log"`: `compact` with `sm` controls ([T:incident-console:369])
   * - `"settings"`: `spacious`
   */
  kind?: RowsKind;
  listStyle?: "none" | "disc" | "decimal" | "circle";
  start?: number;
  header?: ReactNode;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
};

/**
 * A single-line or ListItem collection with dividers (LAYOUT-SPEC §1 and §3, [structure]).
 * Always uses `hasDividers` and `edge="flush"` so row text aligns on the content line with zero extra box.
 */
export function Rows({
  kind = "records",
  listStyle,
  start,
  header,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: RowsProps) {
  return (
    <RowsKindContext.Provider value={kind}>
      <SizeProvider value={kind === "log" ? "sm" : null}>
        <List
          density={densityByKind[kind]}
          hasDividers
          edge="flush"
          listStyle={listStyle}
          start={start}
          header={header}
          aria-label={ariaLabel}
          aria-labelledby={ariaLabelledBy}
        >
          {children}
        </List>
      </SizeProvider>
    </RowsKindContext.Provider>
  );
}

/**
 * Explicit list item for `DividerRows` when each `<li>` needs its own accessible name
 * (`aria-label` or `aria-labelledby`).
 */
export function DividerRow({
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  return (
    <li className="oc-divider-row" aria-label={ariaLabel} aria-labelledby={ariaLabelledBy}>
      {children}
    </li>
  );
}

/**
 * A semantic list of rich multi-line entries separated by full-width `Divider`s with no outer border
 * (replaces `Panel as="ul" layout="rows"` per LAYOUT-SPEC §3 and Q2).
 */
export function DividerRows({
  as = "ul",
  kind = "records",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  as?: "ul" | "ol";
  kind?: RowsKind;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  const items = Children.toArray(children).filter((child) => child !== "");
  return (
    <SizeProvider value={kind === "log" ? "sm" : null}>
      <VStack
        as={as}
        gap={0}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        className="oc-divider-rows"
        data-rows-kind={kind}
      >
        {items.map((child, index) => (
          isValidElement(child) && child.type === DividerRow
            ? child
            : <li key={isValidElement(child) && child.key != null ? child.key : index} className="oc-divider-row">{child}</li>
        ))}
      </VStack>
    </SizeProvider>
  );
}

/**
 * Trailing row controls (such as a row's "⋯" MoreMenu or one quiet row action on rows without a
 * page of their own) shown on row hover and focus-within on fine-pointer desktops, and always
 * visible on coarse pointers and narrow viewports (R5).
 */
export function RowHoverActions({ children }: { children?: ReactNode }) {
  return <div className="oc-row-hover-actions">{children}</div>;
}

export type ListRowProps = {
  /** Primary row lead (title, kind, or status). When `onActivate` or `href` is set, rendered as the primary row trigger. */
  title: ReactNode;
  /** Optional status or turn-state placed inline beside the title (never taking a narrow side column). */
  status?: ReactNode;
  /** Single-line muted metadata line (`role · timestamp · selection`); truncates on one line with full text on hover. */
  meta?: ReactNode;
  /** Plain-text string shown on hover over the truncated metadata line. */
  metaTitle?: string;
  /** Lets the metadata line break between its facts instead of truncating, for facts that must stay readable on a narrow screen. */
  wrapMeta?: boolean;
  /** Full-width body content below the metadata line (written text, attachments, secondary links). */
  body?: ReactNode;
  /** Optional trailing control on the title line: a `MoreMenu` for several actions, or one quiet button for a single action; shown on hover and focus. Never a repeated text button on every row. */
  menu?: ReactNode;
  /** Click handler for the row's single main action. */
  onActivate?: () => void;
  /** Navigation target when the row's single main action is a link. */
  href?: string;
  /** Full accessible name for the row's primary trigger (must contain the visible `title` per WCAG 2.5.3). */
  activateLabel?: string;
  /** Supplementary accessible action hint appended to the visible `title` (keeps WCAG 2.5.3 Label in Name). */
  activateHint?: string;
  /** Marks the currently selected or inspected row (`aria-current="true"`). */
  isCurrent?: boolean;
};

/**
 * Shared row inside `Rows` (`List hasDividers edge="flush"`, IAN-857 R5 + Addendum 1):
 * - Whole-row click activates the row's single main target (`href` or `onActivate`) with no repeated
 *   text button in `endContent`.
 * - Overflow `menu` (`MoreMenu`) sits on the title line instead of a fixed side column so narrow
 *   screens keep full content width.
 * - `meta` stays on one line and truncates with ellipsis, revealing `metaTitle` on hover; with `wrapMeta` it
 *   breaks between its facts instead.
 * - Links inside `body` use primary ink with hover-only underline and clean word wrapping.
 */
export function ListRow({
  title,
  status,
  meta,
  metaTitle,
  wrapMeta,
  body,
  menu,
  onActivate,
  href,
  activateLabel,
  activateHint,
  isCurrent,
}: ListRowProps) {
  const kind = useContext(RowsKindContext);
  const interactive = Boolean(href || onActivate);

  const handleRowClick = (event: MouseEvent<HTMLLIElement>) => {
    if (!interactive) return;
    const row = event.currentTarget;
    if (isSyntheticRowDelegation(row)) return;
    const trigger = row.querySelector<HTMLElement>(".oc-list-row-trigger");
    if (!trigger) return;
    activateRowTarget(event, row, trigger);
  };

  const triggerContent = activateHint ? (
    <>
      {title}
      <VisuallyHidden>{` — ${activateHint}`}</VisuallyHidden>
    </>
  ) : title;

  const lead = href ? (
    <Link
      href={href}
      color="inherit"
      className="oc-list-row-trigger"
      label={activateLabel}
      aria-current={isCurrent ? "true" : undefined}
      onClick={onActivate ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onActivate();
      } : undefined}
    >
      {triggerContent}
    </Link>
  ) : onActivate ? (
    <button
      type="button"
      className="oc-list-row-trigger"
      aria-label={activateLabel}
      aria-current={isCurrent ? "true" : undefined}
      onClick={onActivate}
    >
      {triggerContent}
    </button>
  ) : (
    <span className="oc-list-row-lead">{title}</span>
  );

  return (
    <li
      className="oc-list-row-item"
      data-rows-kind={kind}
      data-interactive={interactive ? "true" : undefined}
      data-current={isCurrent ? "true" : undefined}
      onClick={interactive ? handleRowClick : undefined}
    >
      <div className="oc-list-row">
        <div className="oc-list-row-head">
          <div className="oc-list-row-title-group">
            {lead}
            {status && <span className="oc-list-row-status">{status}</span>}
          </div>
          {menu && (
            <div className="oc-list-row-menu">
              <RowHoverActions>{menu}</RowHoverActions>
            </div>
          )}
        </div>
        {meta && (
          <div className="oc-list-row-meta" data-wrap={wrapMeta ? "true" : undefined} title={metaTitle}>
            {meta}
          </div>
        )}
        {body && <div className="oc-list-row-body">{body}</div>}
      </div>
    </li>
  );
}
