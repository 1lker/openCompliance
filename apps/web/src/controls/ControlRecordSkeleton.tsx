import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import { Panel } from "../ui/Panel";

const FACT_SLOTS = ["owner", "applicability", "review", "evidence", "revision"] as const;
const TAB_SLOTS = ["min(18%, 4.5rem)", "min(16%, 4rem)", "min(18%, 5rem)", "min(16%, 4rem)", "min(16%, 4.25rem)"] as const;
const ROW_SLOTS = ["min(65%, 18rem)", "min(55%, 15rem)", "min(60%, 16.5rem)"] as const;

/**
 * Companion skeleton for the control record page (DESIGN.md pattern 1, gate 11):
 * mirrors the breadcrumb, page header, one-row facts strip, tab bar and active tab section.
 */
export function ControlRecordSkeleton() {
  const narrow = useNarrowViewport();
  return (
    <VStack gap={4} aria-busy="true">
      <VisuallyHidden role="status">Loading control detail</VisuallyHidden>
      <VStack gap={4} aria-hidden="true">
        <Skeleton width="min(50%, 14rem)" height="var(--spacing-4)" radius={1} />
        <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={1.5}>
            <Skeleton width="min(75%, 22rem)" height="var(--spacing-7)" radius={1} />
            <Skeleton width="min(55%, 16rem)" height="var(--spacing-4)" radius={1} />
          </VStack>
          <Skeleton width={narrow ? "100%" : "min(100%, 8rem)"} height="var(--spacing-9)" radius={1} />
        </HStack>
        <Panel>
          {narrow ? (
            <VStack gap={3}>
              {FACT_SLOTS.map((slot) => (
                <VStack key={slot} gap={1}>
                  <Skeleton width="min(40%, 5.5rem)" height="var(--spacing-3)" radius={1} />
                  <Skeleton width="min(70%, 10rem)" height="var(--spacing-4)" radius={1} />
                </VStack>
              ))}
            </VStack>
          ) : (
            <HStack gap={6} wrap="wrap">
              {FACT_SLOTS.map((slot) => (
                <VStack key={slot} gap={1}>
                  <Skeleton width="5.5rem" height="var(--spacing-3)" radius={1} />
                  <Skeleton width="8.5rem" height="var(--spacing-4)" radius={1} />
                </VStack>
              ))}
            </HStack>
          )}
        </Panel>
        <VStack gap={2}>
          <HStack gap={4} wrap="wrap">
            {TAB_SLOTS.map((width, index) => (
              <Skeleton key={index} width={width} height="var(--spacing-5)" radius={1} />
            ))}
          </HStack>
          <Divider />
        </VStack>
        <VStack gap={3}>
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Skeleton width="min(45%, 11rem)" height="var(--spacing-5)" radius={1} />
            <Skeleton width="min(30%, 7rem)" height="var(--spacing-8)" radius={1} />
          </HStack>
          <Panel layout="rows">
            {ROW_SLOTS.map((width) => (
              <VStack key={width} gap={1.5}>
                <Skeleton width={width} height="var(--spacing-4)" radius={1} />
                <Skeleton width="min(80%, 24rem)" height="var(--spacing-3)" radius={1} />
              </VStack>
            ))}
          </Panel>
        </VStack>
      </VStack>
    </VStack>
  );
}
