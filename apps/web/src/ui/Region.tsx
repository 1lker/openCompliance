import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, type ReactNode } from "react";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

/**
 * A headed region of a page (DESIGN.md 4.1 and 4.2): the region's title, one line of supporting text beside it (a
 * count, an "as of" time), the region's own actions at the end of the title row, and an optional sentence under the
 * title. The region itself draws no frame; when its content needs one, that is a single `Panel`.
 */
export function Region({
  title,
  mark,
  headingId,
  level = 2,
  meta,
  description,
  actions,
  isFocusTarget = false,
  className,
  children,
}: {
  title: string;
  /** The framework or connector the region is about: its mark is drawn before the title, at the title's step. A level 2 region only. */
  mark?: MarkRef;
  /** A region that other views link to by fragment keeps a stable heading ID. */
  headingId?: string;
  /** 3 only for a region inside another region. */
  level?: 2 | 3;
  meta?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** Script moves focus to the title to announce the region; the title is never in the Tab order. */
  isFocusTarget?: boolean;
  className?: string;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  const heading = <Heading level={level} id={id} tabIndex={isFocusTarget ? -1 : undefined}>{title}</Heading>;
  return (
    <VStack as="section" gap={2} aria-labelledby={id} className={className ? `oc-region ${className}` : "oc-region"}>
      <VStack gap={1} className="oc-region-header">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap" className="oc-region-title-row">
          {mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading}
          {(meta || actions) && (
            <HStack gap={3} vAlign="center" wrap="wrap" className="oc-region-tools">
              {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
              {actions}
            </HStack>
          )}
        </HStack>
        {description && <Text as="p" type="supporting" color="secondary">{description}</Text>}
      </VStack>
      {children}
    </VStack>
  );
}
