import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

export type PeekBlockProps = {
  /** Block heading rendered as `Heading level={3} accessibilityLevel={2}` (DESIGN 4.2, LAYOUT-SPEC §3). */
  title?: string;
  /** Optional actions placed at the end of the block heading row. */
  actions?: ReactNode;
  children?: ReactNode;
};

/**
 * One block inside a peek (`InfoDrawer` or `PeekPanel`, LAYOUT-SPEC §1, §2 and §3, [T:incident-console:427, 481]):
 * `VStack gap={2}` binding the `Heading level={3} accessibilityLevel={2}` and its content.
 */
export function PeekBlock({ title, actions, children }: PeekBlockProps) {
  return (
    <VStack gap={2}>
      {title && (
        actions ? (
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Heading level={3} accessibilityLevel={2}>{title}</Heading>
            {actions}
          </HStack>
        ) : (
          <Heading level={3} accessibilityLevel={2}>{title}</Heading>
        )
      )}
      {children}
    </VStack>
  );
}
