import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { Panel } from "../ui/Panel";

/** Loading skeleton matching the full-width External Findings register layout. */
export function FindingsSkeleton() {
  return (
    <VStack gap={4}>
      <VisuallyHidden role="status">Loading external findings</VisuallyHidden>
      <VStack gap={3} aria-busy="true">
        <HStack aria-hidden="true" gap={2} wrap="wrap">
          <Skeleton width="min(100%, 16rem)" height="var(--spacing-9)" radius={1} />
          <Skeleton width="min(100%, 10rem)" height="var(--spacing-9)" radius={1} />
        </HStack>
        <VStack aria-hidden="true" gap={2}>
          {[0, 1, 2].map((index) => (
            <Skeleton key={index} width="100%" height="var(--spacing-10)" radius={1} />
          ))}
        </VStack>
      </VStack>
    </VStack>
  );
}

/** Loading skeleton matching the full External Finding record page layout. */
export function FindingRecordSkeleton() {
  return (
    <VStack gap={4}>
      <VisuallyHidden role="status">Loading finding details</VisuallyHidden>
      <VStack gap={4} aria-busy="true">
        <VStack aria-hidden="true" gap={2}>
          <Skeleton width="min(50%, 10rem)" height="var(--spacing-4)" radius={1} />
          <Skeleton width="min(75%, 22rem)" height="var(--spacing-7)" radius={1} />
        </VStack>
        <VStack aria-hidden="true" gap={0}>
          <Panel layout="padded">
            <HStack gap={6} wrap="wrap">
              {[0, 1, 2, 3].map((index) => (
                <VStack key={index} gap={1}>
                  <Skeleton width="5rem" height="var(--spacing-3)" radius={1} />
                  <Skeleton width="8rem" height="var(--spacing-4)" radius={1} />
                </VStack>
              ))}
            </HStack>
          </Panel>
        </VStack>
        <VStack aria-hidden="true" gap={2}>
          <Skeleton width="8rem" height="var(--spacing-5)" radius={1} />
          <Skeleton width="95%" height="var(--spacing-4)" radius={1} />
          <Skeleton width="78%" height="var(--spacing-4)" radius={1} />
        </VStack>
      </VStack>
    </VStack>
  );
}

/** Loading skeleton matching the finding peek drawer body. */
export function FindingPeekSkeleton() {
  return (
    <VStack gap={4} aria-busy="true" aria-label="Loading finding details">
      <Skeleton width="8rem" height="var(--spacing-4)" radius={1} />
      <VStack gap={2}>
        {[0, 1, 2, 3].map((index) => (
          <Skeleton key={index} width={index % 2 === 0 ? "80%" : "65%"} height="var(--spacing-4)" radius={1} />
        ))}
      </VStack>
      <VStack gap={2}>
        <Skeleton width="5rem" height="var(--spacing-4)" radius={1} />
        <Skeleton width="95%" height="var(--spacing-4)" radius={1} />
        <Skeleton width="75%" height="var(--spacing-4)" radius={1} />
      </VStack>
    </VStack>
  );
}
