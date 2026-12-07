import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { Children, isValidElement, type ReactNode, type Ref } from "react";
import "../ui.css";

/**
 * One fact inside `InlineFacts`. Kept alongside `InlineFacts` so callers can pass explicit items
 * or plain children; facts sharing a line are joined by "·" without ever starting or ending a line with it.
 */
export function InlineFact({ children }: { children: ReactNode }) {
  return (
    <span className="oc-fact">
      <span className="oc-fact-mark" aria-hidden="true">·</span>
      {children}
    </span>
  );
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
    return (
      <HStack gap={2} wrap="wrap" vAlign="center" aria-label={ariaLabel}>
        {raw}
      </HStack>
    );
  }

  const wrapped = raw.map((item, index) => {
    if (isValidElement(item) && (item.type === InlineFact)) return item;
    return <InlineFact key={index}>{item}</InlineFact>;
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
 */
export function InlineRow({
  justify = "start",
  vAlign = "center",
  role,
  tabIndex,
  containerRef,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-describedby": ariaDescribedBy,
  children,
}: {
  justify?: "start" | "between" | "end" | "center";
  vAlign?: "start" | "center" | "end" | "stretch";
  role?: "group" | "region" | "status";
  tabIndex?: number;
  containerRef?: Ref<HTMLDivElement>;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-describedby"?: string;
  children?: ReactNode;
}) {
  return (
    <HStack
      ref={containerRef}
      wrap="wrap"
      vAlign={vAlign}
      justify={justify}
      role={role}
      tabIndex={tabIndex}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      aria-describedby={ariaDescribedBy}
      className="oc-inline-row"
    >
      {children}
    </HStack>
  );
}
