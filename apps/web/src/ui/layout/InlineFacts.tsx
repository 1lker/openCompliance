import { HStack } from "@astryxdesign/core/HStack";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { Text } from "@astryxdesign/core/Text";
import { Children, isValidElement, type ReactNode, type Ref } from "react";
import "../ui.css";
import { keepWholeUnitsInNode, useInWideRegister } from "../wholeUnits";

/**
 * One fact inside `InlineFacts`. Kept alongside `InlineFacts` so callers can pass explicit items
 * or plain children; facts sharing a line are joined by a CSS-generated "·" without ever starting
 * or ending a line with it, and without putting the separator into selections, the clipboard,
 * Find in page, or accessible text.
 */
export function InlineFact({ children }: { children: ReactNode }) {
  const inWideRegister = useInWideRegister();
  return <span className="oc-fact">{inWideRegister ? keepWholeUnitsInNode(children) : children}</span>;
}

export type InlineFactsProps = {
  /** Text step: `"supporting"` (default) for metadata lines, `"body"` for body-size fact lines. */
  tone?: "supporting" | "body";
  /** Separator style: `"dot"` (default) joins items with "·"; `"space"` spaces inline items at `gap={2}`. */
  separator?: "dot" | "space";
  /** Optional array of facts; falsy entries are skipped. */
  items?: readonly (ReactNode | false | null | undefined)[];
  "aria-label"?: string;
  children?: ReactNode;
};

/**
 * Facts sharing one line (LAYOUT-SPEC §1 and §3): `HStack gap={2} wrap`, keeping the dot-join
 * behaviour that never starts or ends a wrapped line with "·" ([structure] type-hierarchy).
 */
export function InlineFacts({
  tone = "supporting",
  separator = "dot",
  items,
  "aria-label": ariaLabel,
  children,
}: InlineFactsProps) {
  const raw = items !== undefined
    ? items.filter((item): item is ReactNode => item !== null && item !== undefined && item !== false && item !== "")
    : Children.toArray(children).filter((child) => child !== "");

  if (raw.length === 0) return null;

  if (separator === "space") {
    // Each fact is its own box: two plain strings side by side would otherwise join into one flex item with no gap.
    return (
      <HStack gap={2} wrap="wrap" vAlign="center" aria-label={ariaLabel}>
        {raw.map((item, index) => (isValidElement(item) ? item : <span key={`fact-${index}`}>{item}</span>))}
      </HStack>
    );
  }

  // The fallback key carries a prefix: a fact keyed by a record's ID ("1") must not meet the position of another.
  const wrapped = raw.flatMap((item, index) => {
    const fact = isValidElement(item) && (item.type === InlineFact)
      ? item
      : <InlineFact key={isValidElement(item) && item.key != null ? item.key : `fact-${index}`}>{item}</InlineFact>;
    return index > 0 ? [" ", fact] : [fact];
  });

  if (tone === "body") {
    return (
      <Text className="oc-facts-line" aria-label={ariaLabel}>
        {wrapped}
      </Text>
    );
  }

  return (
    <Text type="supporting" color="secondary" className="oc-facts-line" aria-label={ariaLabel}>
      {wrapped}
    </Text>
  );
}

/**
 * Tight inline group of elements on one baseline (`HStack gap={2} wrap="wrap" vAlign="center"`):
 * status beside due date, icon beside link, or compact metadata chips (LAYOUT-SPEC §1).
 * Optional `as="span"` keeps valid inline HTML inside phrasing elements; `wrap="nowrap"` keeps
 * paired controls on one line; `fill="start"` / `fill="end"` grows that side with `min-inline-size: 0`.
 */
export function InlineRow({
  as,
  justify = "start",
  vAlign = "center",
  wrap = "wrap",
  fill,
  role,
  tabIndex,
  containerRef,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-describedby": ariaDescribedBy,
  children,
}: {
  as?: "div" | "span";
  justify?: "start" | "between" | "end" | "center";
  vAlign?: "start" | "center" | "end" | "stretch";
  wrap?: "wrap" | "nowrap";
  fill?: "start" | "end";
  role?: "group" | "region" | "status";
  tabIndex?: number;
  containerRef?: Ref<HTMLDivElement>;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  children?: ReactNode;
}) {
  const inWideRegister = useInWideRegister();
  const className = [
    "oc-inline-row",
    wrap === "nowrap" ? "oc-inline-row-nowrap" : undefined,
    fill === "start" ? "oc-inline-row-fill-start" : fill === "end" ? "oc-inline-row-fill-end" : undefined,
  ].filter(Boolean).join(" ");

  return (
    <HStack
      ref={containerRef}
      as={as}
      wrap={wrap}
      vAlign={vAlign}
      justify={justify}
      role={role}
      tabIndex={tabIndex}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      aria-describedby={ariaDescribedBy}
      className={className}
    >
      {inWideRegister ? keepWholeUnitsInNode(children) : children}
    </HStack>
  );
}

/**
 * Horizontal wrapping list of tokens or compact removable chips (`role="list"` / `role="listitem"`)
 * pinned at default (`md`) size even inside compact log rows.
 */
export function TokenList({
  "aria-label": ariaLabel,
  isSpaced = false,
  children,
}: {
  "aria-label"?: string;
  /** For items that carry their own logo: the gap between items is wider than the one between a logo and its name. */
  isSpaced?: boolean;
  children?: ReactNode;
}) {
  const items = Children.toArray(children).filter((child) => child !== "");
  return (
    <SizeProvider value={null}>
      <HStack gap={2} wrap="wrap" vAlign="center" role="list" aria-label={ariaLabel} className={isSpaced ? "oc-token-list-spaced" : undefined}>
        {items.map((child, index) => (
          <div key={isValidElement(child) && child.key != null ? child.key : index} role="listitem">
            {child}
          </div>
        ))}
      </HStack>
    </SizeProvider>
  );
}
