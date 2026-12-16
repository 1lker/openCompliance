import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Text, type TextProps } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, Fragment, isValidElement, type MouseEvent, type ReactNode, type Ref } from "react";
import { BreakAtSeparators } from "../BreakAtSeparators";
import { useIsAutoHeightViewport, useIsNarrow } from "../breakpoints";
import { truncateMiddle } from "../truncate";
import { keepWholeUnitsInNode, useInWideRegister } from "../wholeUnits";
import "../ui.css";

/** Inline environment variable / setting name that stays together or breaks cleanly at `_` without overflowing. */
export function SettingCode({ value }: { value: string }) {
  const parts = value.split("_");
  return (
    <Code size="inherit" className="oc-setting-code">
      <bdi>
        {parts.map((part, index) => (
          <Fragment key={index}>
            {index > 0 && <>_<wbr /></>}
            {part}
          </Fragment>
        ))}
      </bdi>
    </Code>
  );
}

/**
 * Monospace text at its line's type step with no chip (DESIGN 4.2: account IDs, permission actions, repo names). A
 * text value may wrap after its separators (`/`, `.`, `@`, `_`, `-`) and never inside a part, so one long project path
 * or branch name wraps in its column instead of turning a whole register into stacked rows.
 */
export function MachineText({
  type,
  color,
  as,
  title,
  children,
}: {
  type?: Exclude<TextProps["type"], "body">;
  color?: TextProps["color"];
  as?: TextProps["as"];
  title?: string;
  children?: ReactNode;
}) {
  const content = typeof children === "string" ? <BreakAtSeparators value={children} /> : children;
  return (
    <Text type={type} color={color} as={as} className="oc-machine-text">
      {title ? <span title={title}>{content}</span> : content}
    </Text>
  );
}

/** A hyphen with the character after it: the one place a line would otherwise break inside `DORA-ART-6`. */
const HYPHEN_WITH_NEXT_CHARACTER = /(-\S)/u;

/**
 * Wraps each hyphen and the character after it in a no-wrap span, so a code that fits its line never splits at a
 * hyphen. The text, and so what is copied, searched and read aloud, stays the code as written; a code longer than the
 * line still breaks wherever the line breaks.
 */
function keepHyphensWithNextCharacter(code: string): ReactNode {
  const parts = code.split(HYPHEN_WITH_NEXT_CHARACTER);
  if (parts.length === 1) return code;
  return parts.map((part, index) => (
    index % 2 === 1
      ? <span key={index} className="oc-code-hyphen">{part}</span>
      : <Fragment key={index}>{part}</Fragment>
  ));
}

/**
 * A requirement code people read aloud (`CC6.1`, `DORA-ART-6`, `A.5.1`): the face, size, ink and wrapping of the line
 * it sits in. A code that fits its line moves to the next one whole instead of splitting at a hyphen; a custom pack's
 * code longer than the line breaks at the line's end instead of running past it. Machine values (IDs, digests, rule
 * IDs) stay `MachineText`.
 */
export function RequirementCode({ title, children }: { title?: string; children?: ReactNode }) {
  return <bdi title={title}>{typeof children === "string" ? keepHyphensWithNextCharacter(children) : children}</bdi>;
}

/**
 * Links read as a sentence list, "A, B, C". An Astryx `Link` is an inline-flex box, which a browser may break away
 * from the comma after it (a comma first on a line, or alone on one when the link is as wide as the line). Here each
 * link is drawn inline, the comma is the plain text after its last word, and a line wraps between items or inside a
 * long title. What is copied and read stays "A, B, C". Plain text and `RequirementCode` lists need no helper: a comma
 * after text cannot start a line.
 */
export function CommaList({ children }: { children?: ReactNode }) {
  const items = Children.toArray(children);
  return (
    <>
      {items.map((item, index) => (
        <Fragment key={isValidElement(item) && item.key !== null ? item.key : index}>
          {index > 0 && " "}
          <span className="oc-comma-item">{item}{index < items.length - 1 && ","}</span>
        </Fragment>
      ))}
    </>
  );
}

/** Middle-truncated supporting monospace value with a full-value tooltip when truncated. */
export function TruncatedMachineValue({ value, as }: { value: string; as?: "span" }) {
  const display = truncateMiddle(value);
  return (
    <MachineText
      as={as}
      type="supporting"
      color="secondary"
      title={display !== value ? value : undefined}
    >
      {display}
    </MachineText>
  );
}

/**
 * Vertical stack of peer blocks inside a region, tab panel, or detail pane (`VStack gap={4}`,
 * matching the region heading → content and peek block rhythm in LAYOUT-SPEC §1).
 */
export function ContentStack({
  as,
  id,
  role,
  tabIndex,
  containerRef,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-describedby": ariaDescribedBy,
  "aria-busy": ariaBusy,
  children,
}: {
  as?: "div" | "section" | "article";
  id?: string;
  role?: "tabpanel" | "region" | "group" | "status";
  tabIndex?: number;
  containerRef?: Ref<HTMLDivElement>;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  return (
    <VStack
      ref={containerRef}
      as={as}
      id={id}
      role={role}
      tabIndex={tabIndex}
      gap={4}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      aria-describedby={ariaDescribedBy}
      aria-busy={ariaBusy || undefined}
    >
      {children}
    </VStack>
  );
}

/**
 * Tab panel inside a tabbed `Page`: provides `role="tabpanel"` while keeping the page's
 * `gap={6}` + automatic region divider rhythm across child `<Region>`s.
 */
export function TabPanel({
  id,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  id?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  return (
    <VStack
      role="tabpanel"
      id={id}
      gap={6}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      className="oc-page-regions"
    >
      {children}
    </VStack>
  );
}

/**
 * Tight vertical stack binding closely related lines inside one item (`VStack gap={1}`, LAYOUT-SPEC §1).
 */
export function TightStack({
  as,
  id,
  "aria-label": ariaLabel,
  children,
}: {
  as?: "div" | "span" | "header";
  id?: string;
  "aria-label"?: string;
  children?: ReactNode;
}) {
  const inWideRegister = useInWideRegister();
  return (
    <VStack as={as} id={id} gap={1} aria-label={ariaLabel}>
      {inWideRegister ? keepWholeUnitsInNode(children) : children}
    </VStack>
  );
}

/**
 * Full-width, start-aligned, multiline selectable trigger button inside a split-list table row
 * (e.g. CheckTable row button): wraps cleanly without clipping two-line titles.
 */
export function TableRowButton({
  label,
  selected = false,
  isDisabled,
  buttonRef,
  "aria-controls": ariaControls,
  "aria-label": ariaLabel,
  "aria-describedby": ariaDescribedBy,
  onClick,
  children,
}: {
  label: string;
  selected?: boolean;
  isDisabled?: boolean;
  buttonRef?: Ref<HTMLButtonElement>;
  "aria-controls"?: string;
  "aria-label"?: string;
  "aria-describedby"?: string;
  onClick: () => void;
  children?: ReactNode;
}) {
  return (
    <Button
      aria-current={selected || undefined}
      aria-controls={ariaControls}
      aria-label={ariaLabel}
      aria-describedby={ariaDescribedBy}
      label={label}
      variant={selected ? "secondary" : "ghost"}
      isDisabled={isDisabled}
      width="100%"
      className="oc-row-trigger"
      ref={buttonRef}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

/** Multiline-wrapping button for dynamic titles inside narrow drawers or rows. */
export function WrapButton(props: Omit<ButtonProps, "className" | "xstyle" | "style">) {
  return <Button {...props} className="oc-wrap-button" />;
}

/** Supporting text carrying an inline action button that steps onto its own row below 640 px for touch targets. */
export function InlineActionText(props: Omit<TextProps, "size" | "className" | "xstyle" | "style">) {
  return <Text {...props} className="oc-inline-action-text" />;
}

/**
 * A pair of related form fields laid out side-by-side (`FormLayout direction="horizontal"`, LAYOUT-SPEC §2),
 * stacking vertically below 640 px (`useIsNarrow`) so paired date/time inputs never collide on phones.
 */
export function FormRow({ children }: { children?: ReactNode }) {
  const narrow = useIsNarrow();
  return <FormLayout direction={narrow ? "vertical" : "horizontal"}>{children}</FormLayout>;
}

/** One nested item under a parent entry (for example a remediation item under a review, DESIGN-GATE check 6),
 * indented by one spacing step (`--spacing-4`) inside `src/ui`.
 */
export function IndentedRow({ children }: { children?: ReactNode }) {
  return <div className="oc-indented-row">{children}</div>;
}

/** Caps prose to the product reading measure (`42rem`, DESIGN.md §3.1) inside full-width register tables. */
export function ProseMeasure({ children }: { children?: ReactNode }) {
  return <div className="oc-prose-measure">{children}</div>;
}

/**
 * Sticky bulk-selection toolbar wrapper (DESIGN pattern 10): sits inline in `Page`'s header slot
 * while the header is pinned and sticks to the bottom edge below the table whenever `Page` unpins
 * its header (`useIsAutoHeightViewport()`, `< 40rem` wide or `< 40rem` tall / root text-zoomed).
 */
export function SelectionToolbarFrame({
  "aria-label": ariaLabel,
  children,
}: {
  "aria-label"?: string;
  children?: ReactNode;
}) {
  const isSticky = useIsAutoHeightViewport();
  return (
    <div
      role={ariaLabel ? "region" : undefined}
      aria-label={ariaLabel}
      className={isSticky ? "oc-selection-toolbar oc-selection-toolbar-sticky" : "oc-selection-toolbar"}
    >
      <div className="oc-selection-toolbar-inner">{children}</div>
    </div>
  );
}

/**
 * Swaps a register's filter bar and desktop bulk-selection toolbar inside one CSS Grid cell
 * while `Page`'s header is pinned so toggling selection never changes header height or moves the
 * table (DESIGN pattern 10). Whenever `Page` unpins its header (`useIsAutoHeightViewport()`),
 * omits `selectionToolbar` (the bottom-sticky toolbar sits after the table) while keeping
 * `filterBar` in the same slot wrapper so it never remounts when crossing the breakpoint.
 */
export function SelectionToolbarSlot({
  filterBar,
  selectionToolbar,
}: {
  filterBar?: ReactNode;
  selectionToolbar?: ReactNode;
}) {
  const isAutoHeight = useIsAutoHeightViewport();
  const activeSelectionToolbar = isAutoHeight ? undefined : selectionToolbar;
  if (!filterBar && !activeSelectionToolbar) return null;
  const hasSelection = Boolean(activeSelectionToolbar);
  return (
    <div className="oc-selection-toolbar-slot">
      {filterBar && (
        <div
          className={
            hasSelection
              ? "oc-selection-toolbar-slot-layer oc-selection-toolbar-slot-hidden"
              : "oc-selection-toolbar-slot-layer"
          }
          aria-hidden={hasSelection || undefined}
          inert={hasSelection || undefined}
        >
          {filterBar}
        </div>
      )}
      {activeSelectionToolbar && (
        <div className="oc-selection-toolbar-slot-layer oc-selection-toolbar-slot-active">
          {activeSelectionToolbar}
        </div>
      )}
    </div>
  );
}

/** Colour swatch circle shown beside each accent option in the Appearance menu. */
export function AccentSwatch({ color }: { color: string }) {
  return <span className="accent-swatch" style={{ backgroundColor: color }} aria-hidden="true" />;
}

/** A favicon at the size a browser tab shows it. */
export function FaviconPreview({ src, alt }: { src: string; alt: string }) {
  return <img src={src} alt={alt} width={16} height={16} />;
}

/** Click-interception root around the signed-in workspace shell (`App.tsx`). */
export function NavigationRoot({
  onClick,
  children,
}: {
  onClick?: (event: MouseEvent) => void;
  children?: ReactNode;
}) {
  return (
    <div className="workspace-app" onClick={onClick}>
      {children}
    </div>
  );
}
