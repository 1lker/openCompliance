import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode, Ref } from "react";
import "./ui.css";

/**
 * The one header every view opens with: the title, an optional one-line
 * description, and the view's actions. A view has one primary action; everything
 * else is a secondary action or sits in a MoreMenu. At 1024 px and wider the
 * actions share the heading's row at the end; below that they stack at full width.
 */
export function PageHeader({
  title,
  description,
  primaryAction,
  secondaryActions,
  headingRef,
}: {
  title: string;
  description?: string;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  /** A record view passes a ref so opening the record can move focus to its heading. */
  headingRef?: Ref<HTMLHeadingElement>;
}) {
  return (
    <header className="oc-page-header">
      <VStack gap={1} className="oc-page-header-text">
        <Heading level={1} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>{title}</Heading>
        {description && <Text type="body" color="secondary">{description}</Text>}
      </VStack>
      {(primaryAction || secondaryActions) && (
        <HStack gap={2} vAlign="center" wrap="wrap" className="oc-page-header-actions">
          {primaryAction && <span className="oc-page-header-primary">{primaryAction}</span>}
          {secondaryActions}
        </HStack>
      )}
    </header>
  );
}
