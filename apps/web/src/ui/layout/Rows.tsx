import { Collapsible } from "@astryxdesign/core/Collapsible";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { List } from "@astryxdesign/core/List";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, cloneElement, createContext, isValidElement, useCallback, useContext, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactElement, type ReactNode, type Ref } from "react";
import { useIsNarrow } from "../breakpoints";
import { formatCount } from "../format";
import { isPlainLinkClick } from "../plainLinkClick";
import "../ui.css";
import "./page.css";
import { withDestructiveLast } from "./menuOrder";
import { useListKeyboard } from "./useListKeyboard";
import { activateRowTarget, isSyntheticRowDelegation } from "./rowClick";

/** The same column for the leading mark and text in static and interactive group headers.
 * A long count stays with the label when the two wrap onto separate lines. */
export function GroupBand({ leading, label, count, end, current }: {
  leading: ReactNode;
  label: string;
  count?: ReactNode;
  end?: ReactNode;
  current?: boolean;
}) {
  return (
    <span className="oc-group-band" data-current={current || undefined}>
      <span className="oc-group-band-slot">{leading}</span>
      <span className="oc-group-band-text">
        <span>{label}</span>
        {count != null && <>{" "}<span className="oc-group-band-count">{count}</span></>}
      </span>
      {end && <span className="oc-group-band-slot">{end}</span>}
    </span>
  );
}

/** Stage title and state start at the step text column, leaving the icon column clear. */
export function StepGroup({ title, status, hint, children }: {
  title: string;
  status?: ReactNode;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <div className="oc-step-group">
      {hint && <Text type="supporting" weight="medium" color="secondary">{hint}</Text>}
      {status && (
        <div className="oc-step-group-title">
          <Text type="label">{title}</Text>
          {status}
        </div>
      )}
      <Rows kind="steps" aria-label={title}>{children}</Rows>
    </div>
  );
}

export type RowsKind = keyof typeof densityByKind;

const RowsKindContext = createContext<RowsKind>("records");

const densityByKind = {
  records: "balanced",
  instructions: "balanced",
  log: "compact",
  settings: "spacious",
  links: "compact",
  steps: "compact",
  assignments: "compact",
} as const;

export type RowsProps = {
  /**
   * Collection density (LAYOUT-SPEC §3 and §5):
   * - `"records"` (default): `balanced`
   * - `"log"`: `compact` with `sm` controls ([T:incident-console:369])
   * - `"settings"`: `spacious`
   * - `"assignments"`: one person with a trailing action, under a shared assignment heading.
   * - `"links"`: `compact`, for rows that only go somewhere (a name, then `RowGoEnd`): one line each, as close as
   *   claude.ai's sidebar rows, so the groups they sit in read apart at the page's region gap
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
  useListKeyboard();
  return (
    <RowsKindContext.Provider value={kind}>
      <SizeProvider value={kind === "log" ? "sm" : null}>
        <List
          className={kind === "instructions" ? "oc-rows oc-instructions" : "oc-rows"}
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
 * (replaces `Panel as="ul" layout="rows"` per LAYOUT-SPEC §3 and Q2). `isNumbered` counts the entries in quiet ink
 * before their text, for a list somebody compares with another one. `isLong` is for a list of many hundred entries that
 * changes while it is used: the browser leaves out the ones that are not in view.
 */
export function DividerRows({
  isNumbered = false,
  isLong = false,
  as = isNumbered ? "ol" : "ul",
  kind = "records",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  isNumbered?: boolean;
  isLong?: boolean;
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
        data-numbered={isNumbered || undefined}
        data-long={isLong || undefined}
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
 * A group of rows under a muted label ("Today", "12 Dec 2026"), as claude.ai groups its list by day (list-row.md,
 * group label at the supporting step, medium weight, secondary ink). Groups follow one another at the sibling gap.
 */
export function RowGroup({ label, children }: { label: ReactNode; children?: ReactNode }) {
  return (
    <VStack gap={1}>
      <Text type="supporting" weight="medium" color="secondary">{label}</Text>
      {children}
    </VStack>
  );
}

/** Day groups of a log, one after another at the sibling gap. */
export function RowGroups({ children }: { children?: ReactNode }) {
  return <VStack gap={3}>{children}</VStack>;
}

/**
 * Rows that need no decision, folded behind one quiet trigger at the end of a list ("3 stages done"): Astryx
 * `Collapsible`, closed by default (`defaultIsOpen` opens it when a row inside needs attention on arrival), its
 * chevron at the start so the trigger text starts on the list's left edge. `isOpen` with `onOpenChange` makes it
 * controlled. `isIndented` starts the rows where the trigger's text does, for several folds below each other whose
 * rows would otherwise read as their siblings.
 */
export function FoldedRows({ label, defaultIsOpen = false, isIndented = false, isOpen, onOpenChange, children }: {
  label: string;
  defaultIsOpen?: boolean;
  isIndented?: boolean;
  /** Controlled: the list decides, as when the row it shows beside a peek is inside. */
  isOpen?: boolean;
  onOpenChange?: (isOpen: boolean) => void;
  children?: ReactNode;
}) {
  return (
    <Collapsible defaultIsOpen={defaultIsOpen} isOpen={isOpen} onOpenChange={onOpenChange} chevronPosition="start"
      trigger={<Text color="secondary">{label}</Text>}>
      {isIndented ? <div className="oc-folded-rows-body">{children}</div> : children}
    </Collapsible>
  );
}

/**
 * The end slot (`ListRow status`) of a row that only goes somewhere: how many items wait there, when the page counts
 * them, then a quiet chevron. The chevron says the row is a way in; a bare name reads as a label.
 */
export function RowGoEnd({ count }: { count?: number | string }) {
  return (
    <span className="oc-row-go-end" data-words={typeof count === "string" || undefined}>
      {count !== undefined && <Text type="supporting" color="secondary" hasTabularNumbers>{typeof count === "number" ? formatCount(count) : count}</Text>}
      <Icon icon="chevronRight" size="sm" color="secondary" />
    </span>
  );
}

/**
 * The groups of one list, each a `RowSection`. Each group has a filled header, so the
 * groups need only `gap={4}` between them to read apart: a folded group is one header, and headers sit close.
 */
export function RowSections({ children, "aria-label": label }: { children?: ReactNode; "aria-label"?: string }) {
  if (label) {
    return (
      <VStack gap={4} role="list" aria-label={label}>
        {Children.map(children, (section) => section && <div role="listitem">{section}</div>)}
      </VStack>
    );
  }
  return <VStack gap={4}>{children}</VStack>;
}

/**
 * Keep the optional create action outside the fold button so it works even on a folded group.
 */
export function RowSection({ label, mark, count, description, meta, add, help, compact, defaultIsOpen = true, isOpen, onOpenChange, children }: {
  label: ReactNode;
  /** The group's state before its name (`GroupMark`). */
  mark?: ReactNode;
  /** Visible context for the whole group, below its label and count even when folded. */
  description?: string;
  /** A compact band that can place its metadata beneath the label on phones. */
  compact?: boolean;
  /** How many rows the group holds; left out when that is not known (a group cut short under a filter that no count follows). */
  count?: number;
  /** Muted facts after the label, for a section that is not a group of rows (the risk register's "Risk matrix  3 high"). */
  meta?: ReactNode;
  /** Optional help beside the fold button, in the same slot as the create action. */
  help?: ReactNode;
  add?: GroupAddAction;
  defaultIsOpen?: boolean;
  /** Whether the section is open, for a list that opens a section itself (the one holding the row a peek shows). */
  isOpen?: boolean;
  onOpenChange?: (isOpen: boolean) => void;
  children?: ReactNode;
}) {
  const heading = (
    <HStack as="span" gap={2} vAlign="center" wrap={meta && !compact ? "wrap" : undefined} className={compact ? "oc-compact-group" : undefined}>
      {mark}
      <Text weight="medium" maxLines={compact && !meta ? 1 : undefined}>{compact && typeof label === "string" ? <span title={label}>{label}</span> : label}</Text>
      {count === undefined ? null : (
        <>
          {" "}
          <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(count)}</Text>
        </>
      )}
      {meta}
    </HStack>
  );
  const section = (
    <Collapsible
      className="oc-row-section"
      defaultIsOpen={defaultIsOpen}
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      chevronPosition="start"
      trigger={description ? (
        <VStack as="span" gap={1} className="oc-group-summary">
          {heading}
          <Text as="span" color="secondary">{description}</Text>
        </VStack>
      ) : heading}
    >
      {children}
    </Collapsible>
  );
  if (!add && !help) return section;
  return (
    <div className="oc-group-with-add">
      {add ? <IconButton id={add.id} variant="ghost" icon={<Icon icon="oc:add" />}
        label={add.label} tooltip={add.label} onClick={add.onClick} /> : help}
      {section}
    </div>
  );
}

export type GroupAddAction = { id: string; label: string; onClick: () => void };

/**
 * Trailing row controls (such as a row's "⋯" MoreMenu or one quiet row action on rows without a
 * page of their own) shown on row hover and focus-within on fine-pointer desktops, and always
 * visible on coarse pointers and narrow viewports (R5).
 *
 * `isBusy` is set while an action from these controls is running (a file being made, a write in
 * flight) and shows its progress on the trigger: the controls stay revealed, whether or not the
 * pointer or focus is still on the row, until it settles, and the menu's trigger reads as busy to
 * assistive technology (`aria-busy`; Astryx's `MoreMenu` takes no ARIA props of its own).
 *
 * A `MoreMenu` passed here lists its destructive items last, after a divider (`withDestructiveLast`), so every row
 * menu orders them the same way whatever order its screen wrote them in.
 */
/**
 * A "⋯" a screen puts on a stacked register entry's title line itself: its box takes no height, so the button, centred
 * on the line, does not push the next line down (`.oc-row-title-menu`, page.css).
 */
export function TitleLineMenu({ children }: { children?: ReactNode }) {
  return <span className="oc-row-title-menu">{children}</span>;
}

export function RowHoverActions({ isBusy = false, children }: { isBusy?: boolean; children?: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!isBusy) return undefined;
    const trigger = ref.current?.querySelector('button[aria-haspopup="menu"]');
    trigger?.setAttribute("aria-busy", "true");
    return () => trigger?.removeAttribute("aria-busy");
  }, [isBusy]);
  const ordered = Children.map(children, (child) => (
    isValidElement(child) && child.type === MoreMenu
      ? cloneElement(child as ReactElement<MoreMenuProps>, { items: withDestructiveLast((child as ReactElement<MoreMenuProps>).props.items) })
      : child
  ));
  return <div ref={ref} className="oc-row-hover-actions" data-busy={isBusy ? "true" : undefined}>{ordered}</div>;
}

/**
 * One fact of a row that stands in its own column on a wide register (DESIGN.md 4.3, "Columns on a wide register").
 * The size names what the column holds, so the same fact is as wide on every register and the columns of a list drawn
 * as several tables (one per `RowSection`) line up: no screen passes a width.
 */
export type RowColumn = {
  key: string;
  size: "short" | "person" | "owner" | "level" | "reference" | "rating" | "text" | "phrase" | "date" | "due" | "deadline" | "time" | "long-time" | "reason" | "content" | "detail";
  /** The fact, worded so it reads without a header (`Review 17 Jan 2027`, a person, reference codes). Blank leaves the place empty. */
  content?: ReactNode;
  /** The fact already says its column's name, visibly or for a screen reader only, so the row does not add it. */
  namesItself?: boolean;
};

const RowColumnsContext = createContext(false);

/** Set by `RegisterTable` while its box is wide enough for a row's facts to stand in columns and none of them is cut. */
export const RowColumnsProvider = RowColumnsContext.Provider;

/** The register's column names by fact key: a row in columns is one cell, so each fact says its column's name itself. */
const RowColumnNamesContext = createContext<ReadonlyMap<string, string>>(new Map());
export const RowColumnNamesProvider = RowColumnNamesContext.Provider;

/** Whether this register's facts fit in aligned columns, including the page-wide fit check. */
export function useRowColumns() {
  return useContext(RowColumnsContext);
}

type RowColumnsScopeValue = {
  /** A table of the page has a fact that does not fit its place: every table of the page keeps two-line rows. */
  isBlocked: boolean;
  report: (id: string, fits: boolean) => void;
};

const RowColumnsScopeContext = createContext<RowColumnsScopeValue | null>(null);

/**
 * One page's registers agree on their rows: a list drawn as several tables (one per `RowSection`) shows columns in all
 * of them or in none, so a group whose facts are cut never stands in two lines between groups in one. `Page` sets it.
 */
export function RowColumnsScope({ children }: { children: ReactNode }) {
  const [cut, setCut] = useState<ReadonlySet<string>>(() => new Set());
  const report = useCallback((id: string, fits: boolean) => {
    setCut((current) => {
      if (fits !== current.has(id)) return current;
      const next = new Set(current);
      if (fits) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);
  const value = useMemo(() => ({ isBlocked: cut.size > 0, report }), [cut, report]);
  return <RowColumnsScopeContext.Provider value={value}>{children}</RowColumnsScopeContext.Provider>;
}

export function useRowColumnsScope(): RowColumnsScopeValue | null {
  return useContext(RowColumnsScopeContext);
}

export type RowSummaryProps = {
  /**
   * The row's facts as columns, for a register on a wide screen: there the row is one line (title, these facts each
   * in its own aligned place, status, "⋯") and `meta` and `date` are not drawn, so every fact they hold must be
   * here too. Narrower, and in a `ListRow`, the row keeps its two lines and these are not drawn.
   */
  columns?: RowColumn[];
  /**
   * With `columns`: the room the status keeps at the end of the line. `"long"` where the register's longest chip is a
   * phrase (`Required evidence missing`); the default holds two words (`Awaiting approval`).
   * Use "none" across the list when no row needs the slot.
   */
  statusSize?: "long" | "none";
  /** Keep a single state beside a marked title and line up the facts under the name. */
  statusOnTitleLine?: boolean;
  /** Start every line under a marked title at the title, not at its mark. */
  factsUnderTitle?: boolean;
  /** Align statuses before variable-width row actions. */
  keepsActionSlot?: boolean;
  /** Use when secondary facts need to remain readable across multiple lines. */
  wrapFacts?: boolean;
  /** The title line's lead: the record's title link or trigger. */
  title: ReactNode;
  /** One status mark in the end slot of the title line. */
  status?: ReactNode;
  /** One muted metadata line (`InlineFacts`); truncates with ellipsis. */
  meta?: ReactNode;
  /** A fact with its own wrapping line below the title when the row's columns stack. */
  stackedDetail?: ReactNode;
  /** With `columns`: a fact only a few rows have, on its own line below the title, so the list keeps no column for it. */
  columnsDetail?: ReactNode;
  /** Plain-text string shown on hover over the truncated metadata line. */
  metaTitle?: string;
  /** Optional date in the end slot of the metadata line. */
  date?: ReactNode;
  /** One muted line under the metadata line, such as the text a search matched, starting at the match; cut with an ellipsis at the end of one line. */
  note?: ReactNode;
  /**
   * The row's one main action when the row has no page of its own to open (a quiet ghost `Button`, such as "Link
   * policy"): after the status, always visible, so touch and keyboard users see it without hovering. Below 640 px it
   * sits beside the status, under the title. The row's whole-row click runs it.
   */
  action?: ReactNode;
  /** The row's "⋯" menu, last on the title line, shown on hover and focus; adds no height. */
  menu?: ReactNode;
  /**
   * In a list where some rows have a "⋯" and others none, a row without one keeps the menu's width, so every status
   * mark ends on one x down the list.
   */
  keepsMenuSlot?: boolean;
  /** Id of the status, so the row's title link can name it in `aria-describedby`. */
  statusId?: string;
  /** Id of the meta line, so the row's title link can name it in `aria-describedby`. */
  metaId?: string;
};

/**
 * The two lines of a list row (list-row spec): title with the status end slot and the "⋯" menu, over
 * one muted metadata line. `ListRow` renders it inside its `<li>`; a register renders it inside its
 * title cell, so a stacked register row and a list row are the same two lines. The one exception is
 * `note`, a third muted line a row shows only while a search is hitting text the row does not show.
 */
export function RowSummary({
  title, status, meta, metaTitle, date, note, stackedDetail, columnsDetail, action, menu, keepsMenuSlot = false, statusId, metaId, columns, statusSize, keepsActionSlot, wrapFacts, statusOnTitleLine, factsUnderTitle,
}: RowSummaryProps) {
  const narrow = useIsNarrow();
  const columnNames = useContext(RowColumnNamesContext);
  const inColumns = useRowColumns() && (keepsActionSlot || (columns !== undefined && columns.length > 0));
  if (inColumns) {
    return (
      <div className="oc-list-row-summary" data-facts-under-title={(columnsDetail && factsUnderTitle) || undefined} data-wrap-facts={wrapFacts || undefined}>
        <div className="oc-list-row-head" data-oc-row-columns="true" data-oc-status-size={statusSize}>
          <div className="oc-list-row-title">{title}</div>
          {columns && <div className="oc-list-row-columns" id={metaId}>
            {columns.map((column) => (
              <div key={column.key} className="oc-list-row-column" data-oc-fact={column.key} data-size={column.size}>
                {column.content !== undefined && column.content !== null && column.content !== false && column.content !== "" && (
                  <Text type="supporting" color="secondary">
                    {!column.namesItself && columnNames.has(column.key) && <VisuallyHidden>{`${columnNames.get(column.key)} `}</VisuallyHidden>}
                    {column.content}
                  </Text>
                )}
              </div>
            ))}
          </div>}
          {statusSize !== "none" && <span className="oc-list-row-status" id={statusId} data-oc-fact="status">{status}</span>}
          {keepsActionSlot ? (
            <span className="oc-list-row-action" data-reserved="true">
              {action}
            </span>
          ) : action && <span className="oc-list-row-action">{action}</span>}
          {menu ? (
            <div className="oc-list-row-menu">
              <RowHoverActions>{menu}</RowHoverActions>
            </div>
          ) : keepsMenuSlot && <div className="oc-list-row-menu" data-empty="true" aria-hidden="true" />}
        </div>
        {columnsDetail && <Text type="supporting" color="secondary">{columnsDetail}</Text>}
        {!columns && meta && (
          <div className="oc-list-row-meta-line">
            <div className="oc-list-row-meta" title={metaTitle} id={metaId}>{meta}</div>
          </div>
        )}
        {note && (
          <Text type="supporting" color="secondary" maxLines={1} wordBreak="break-word">{note}</Text>
        )}
      </div>
    );
  }
  return (
    <div className="oc-list-row-summary" data-inline-status={statusOnTitleLine || undefined} data-facts-under-title={factsUnderTitle || undefined} data-wrap-facts={wrapFacts || narrow || statusOnTitleLine || undefined} data-stacked-detail={stackedDetail ? "true" : undefined}>
      <div className="oc-list-row-head" data-labeled-action={keepsActionSlot && action ? "true" : undefined}>
        <div className="oc-list-row-title">{title}</div>
        {status && <span className="oc-list-row-status" id={statusId}>{status}</span>}
        {action && <span className="oc-list-row-action">{action}</span>}
        {menu ? (
          <div className="oc-list-row-menu">
            <RowHoverActions>{menu}</RowHoverActions>
          </div>
        ) : keepsMenuSlot && <div className="oc-list-row-menu" data-empty="true" aria-hidden="true" />}
      </div>
      {stackedDetail && <Text type="supporting" color="secondary">{stackedDetail}</Text>}
      {(meta || date) && (
        <div className="oc-list-row-meta-line">
          {meta && (
            <div className="oc-list-row-meta" title={metaTitle} id={metaId}>
              {meta}
            </div>
          )}
          {date && (
            <span className="oc-list-row-date">
              <Text type="supporting" color="secondary">{date}</Text>
            </span>
          )}
        </div>
      )}
      {note && (
        <Text type="supporting" color="secondary" maxLines={1} wordBreak="break-word">{note}</Text>
      )}
    </div>
  );
}

export type ListRowProps = {
  "aria-label"?: string;
  /** Fixed leading status column for two-line steps. */
  leading?: ReactNode;
  /** Delegate the row to its one visible action link when the label belongs below the facts. */
  hasBodyLink?: boolean;
  /** Keep inline facts visible on as many lines as they need. */
  wrapMeta?: boolean;
  /** Primary row lead (title, kind, or status); a long title wraps. When `onActivate` or `href` is set, rendered as the primary row trigger. */
  title: ReactNode;
  /** Optional status mark in the end slot of the title line, so status marks share one x down a list. */
  status?: ReactNode;
  /** Single-line muted metadata line (`role · timestamp · selection`); truncates on one line with full text on hover. */
  meta?: ReactNode;
  /** Plain-text string shown on hover over the truncated metadata line. */
  metaTitle?: string;
  /** Optional date (`DateText`) in the end slot of the metadata line. */
  date?: ReactNode;
  /** Full-width body content below the metadata line (written text, attachments, secondary links). */
  body?: ReactNode;
  /** What the reader decides on the row, always visible after the status (`RowSummary`'s `action`): only on a list that exists to be decided. */
  action?: ReactNode;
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
  /** Ref to the row's link trigger (with `href`), so a split inspector can return focus to the open row. */
  triggerRef?: Ref<HTMLAnchorElement>;
  /** The title's button, for a row that opens with `onActivate` and has no address. */
  buttonRef?: Ref<HTMLButtonElement>;
  /** Id of the region the row's trigger opens or updates (`aria-controls`), such as a split inspector's detail. */
  controls?: string;
  /** ID of the row's title trigger, for a page that moves focus to a row (after paging or a bulk change). */
  titleId?: string;
  /**
   * Leading selection slot for bulk actions, in front of the title: a `CheckboxInput` (label hidden), or `null` for
   * a row that cannot be selected, which keeps the slot empty so its title starts where the selectable rows' titles
   * do. Leave it out on a list without selection.
   */
  selection?: ReactNode;
  /** In a list where only some rows have a "⋯", a row without one keeps its width, so every status ends on one x. */
  keepsMenuSlot?: boolean;
};

/**
 * Shared row inside `Rows` (`List hasDividers edge="flush"`, IAN-857 R5 + Addendum 1):
 * - Whole-row click activates the row's single main target (`href` or `onActivate`) with no repeated
 *   text button in `endContent`. The trigger takes focus first (Safari and Firefox on Mac do not
 *   focus a clicked button), so a drawer or peek opened from the row returns focus to it.
 * - The title wraps rather than being cut; the end slot holds the `status` mark on the
 *   title line and the `date` on the metadata line. The overflow `menu` (`MoreMenu`) sits last on the
 *   title line instead of a fixed side column so narrow screens keep full content width.
 * - `meta` stays on one line and truncates with ellipsis, revealing `metaTitle` on hover.
 * - The title line is one text line for a button, a link and plain text, and a `MoreMenu` adds no height to it, so a
 *   row is as tall and as padded whether or not it can be activated or has a menu; only the cursor, the hover fill and
 *   the focus ring differ. A text button in `menu` on a row with a status is the exception below 640 px: it drops to
 *   its own line under the status and keeps its height, so the row is taller by that line.
 * - Rows have no dividers; hover and the selected row fill the row with rounded ends that reach past
 *   the text on both sides, so the text stays on the content line.
 * - Links inside `body` use primary ink with the link hover fill (never an underline) and clean word wrapping.
 */
export function ListRow({
  "aria-label": ariaLabel,
  leading,
  hasBodyLink,
  wrapMeta,
  title,
  status,
  meta,
  metaTitle,
  date,
  body,
  action,
  menu,
  onActivate,
  href,
  activateLabel,
  activateHint,
  isCurrent,
  triggerRef,
  buttonRef,
  controls,
  titleId,
  selection,
  keepsMenuSlot,
}: ListRowProps) {
  const kind = useContext(RowsKindContext);
  const interactive = Boolean(href || onActivate || hasBodyLink);

  const handleRowClick = (event: MouseEvent<HTMLLIElement>) => {
    if (!interactive) return;
    const row = event.currentTarget;
    if (isSyntheticRowDelegation(row)) return;
    const trigger = row.querySelector<HTMLElement>(hasBodyLink ? ".oc-list-row-body a[href]" : ".oc-list-row-trigger");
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
      ref={triggerRef}
      href={href}
      id={titleId}
      color="inherit"
      className="oc-list-row-trigger"
      label={activateLabel}
      aria-current={isCurrent ? "true" : undefined}
      aria-controls={controls}
      onClick={onActivate ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        event.currentTarget.focus();
        onActivate();
      } : undefined}
    >
      {triggerContent}
    </Link>
  ) : onActivate ? (
    <button
      ref={buttonRef}
      type="button"
      id={titleId}
      className="oc-list-row-trigger"
      aria-label={activateLabel}
      aria-current={isCurrent ? "true" : undefined}
      aria-controls={controls}
      onClick={(event) => {
        event.currentTarget.focus();
        onActivate();
      }}
    >
      {triggerContent}
    </button>
  ) : (
    <span className="oc-list-row-lead">{title}</span>
  );

  return (
    <li
      className="oc-list-row-item"
      aria-label={ariaLabel}
      data-rows-kind={kind}
      data-wrap-meta={wrapMeta || undefined}
      data-interactive={interactive ? "true" : undefined}
      data-current={isCurrent ? "true" : undefined}
      data-has-selection={selection !== undefined ? "true" : undefined}
      onClick={interactive ? handleRowClick : undefined}
    >
      {leading && <span className="oc-list-row-leading">{leading}</span>}
      {selection !== undefined && <span className="oc-list-row-select">{selection}</span>}
      <div className="oc-list-row">
        <RowSummary title={lead} status={status} meta={meta} metaTitle={metaTitle} date={date} action={action} menu={menu} keepsMenuSlot={keepsMenuSlot} />
        {body && <div className="oc-list-row-body">{body}</div>}
      </div>
    </li>
  );
}

/** Reserve each action's place even when a row cannot offer it. */
export function RowActionSlots({ children, more }: { children: ReactNode; more?: ReactNode }) {
  return (
    <div className="oc-row-action-slots" data-stacked={more ? true : undefined}>
      {Children.map(children, (action) => <span>{action}</span>)}
      {more && <span>{more}</span>}
    </div>
  );
}

/** Shared column labels for a grouped register. Stacked rows carry their own labels. */
export function RowColumnHeadings({ kind, labels }: { kind: RowsKind; labels: readonly string[] }) {
  return (
    <div className="oc-row-column-headings" data-rows-kind={kind} aria-hidden="true">
      {labels.map((label) => <span key={label}>{label}</span>)}
    </div>
  );
}
