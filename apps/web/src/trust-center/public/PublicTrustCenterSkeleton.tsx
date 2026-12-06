import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { Panel } from "../../ui/Panel";
import { RowWithAction } from "../../ui/RowWithAction";

/** Companion skeleton preserving the public Trust Center's header, facts strip, and document list layout. */
export function PublicTrustCenterSkeleton() {
  return (
    <VStack gap={5} aria-busy="true">
      <VisuallyHidden role="status">Loading Trust Center</VisuallyHidden>
      <VStack gap={5} aria-hidden="true">
        <VStack gap={1}>
          <Skeleton width="min(55%, 16rem)" height="var(--spacing-7)" radius={1} />
          <Skeleton width="min(85%, 28rem)" height="var(--spacing-4)" radius={1} />
        </VStack>

        <Panel>
          <HStack gap={6} wrap="wrap">
            <VStack gap={1}>
              <Skeleton width="7rem" height="var(--spacing-3)" radius={1} />
              <Skeleton width="3rem" height="var(--spacing-5)" radius={1} />
            </VStack>
            <VStack gap={1}>
              <Skeleton width="6rem" height="var(--spacing-3)" radius={1} />
              <Skeleton width="10rem" height="var(--spacing-5)" radius={1} />
            </VStack>
          </HStack>
        </Panel>

        <VStack gap={2}>
          <Skeleton width="min(50%, 12rem)" height="var(--spacing-6)" radius={1} />
          <Panel as="ul" layout="rows">
            {[0, 1, 2].map((index) => (
              <li key={index}>
                <RowWithAction
                  summary={(
                    <VStack gap={1}>
                      <Skeleton width={index % 2 === 0 ? "min(70%, 16rem)" : "min(55%, 13rem)"} height="var(--spacing-5)" radius={1} />
                      <Skeleton width={index % 2 === 0 ? "min(55%, 12rem)" : "min(45%, 10rem)"} height="var(--spacing-4)" radius={1} />
                    </VStack>
                  )}
                  action={<Skeleton width="4.5rem" height="var(--spacing-5)" radius={1} />}
                />
              </li>
            ))}
          </Panel>
        </VStack>
      </VStack>
    </VStack>
  );
}
