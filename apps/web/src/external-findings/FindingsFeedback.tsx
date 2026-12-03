import { Badge } from "@astryxdesign/core/Badge";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon } from "@astryxdesign/core/Icon";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { OUTCOME_DISPLAY } from "./helpers";
import type { ReportOutcome } from "./transport";

/** Render a semantic external-finding outcome badge distinct from checks and auditor dispositions. */
export function ReportOutcomeBadge({ outcome }: { outcome: ReportOutcome }) {
  const spec = OUTCOME_DISPLAY[outcome];
  return (
    <Badge
      className={`finding-outcome-badge ${spec.toneClass}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="finding-outcome-label">{spec.label}</span>}
    />
  );
}

/** Render the loading skeleton matching the master-detail External Findings layout. */
export function FindingsSkeleton() {
  return (
    <div className="findings-workspace">
      <VisuallyHidden role="status">Loading external findings</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="findings-layout">
          <VStack gap={0} className="findings-list-panel">
            <div className="findings-list-header">
              <Skeleton width="min(70%, 8rem)" height={5} radius={1} />
            </div>
            {[0, 1, 2].map((index) => (
              <VStack key={index} gap={0}>
                {index > 0 && <Divider />}
                <div className="findings-feedback-row">
                  <VStack gap={1}>
                    <Skeleton width={index % 2 === 0 ? "min(85%, 14rem)" : "min(70%, 11rem)"} height={4} radius={1} />
                    <Skeleton width="min(55%, 8rem)" height={3} radius={1} />
                  </VStack>
                  <Skeleton width="4.5rem" height={4} radius={1} />
                </div>
              </VStack>
            ))}
          </VStack>
          <VStack gap={5} className="findings-detail-sheet">
            <VStack gap={2}>
              <Skeleton width="min(80%, 18rem)" height={6} radius={1} />
              <Skeleton width="min(60%, 11rem)" height={4} radius={1} />
            </VStack>
            <div className="findings-metadata-panel findings-feedback-meta">
              <VStack gap={1}>
                <Skeleton width="5rem" height={3} radius={1} />
                <Skeleton width="8rem" height={4} radius={1} />
              </VStack>
              <VStack gap={1}>
                <Skeleton width="6rem" height={3} radius={1} />
                <Skeleton width="8rem" height={4} radius={1} />
              </VStack>
            </div>
            <Divider />
            <VStack gap={2}>
              <Skeleton width="6rem" height={5} radius={1} />
              <Skeleton width="95%" height={4} radius={1} />
              <Skeleton width="78%" height={4} radius={1} />
            </VStack>
          </VStack>
        </div>
      </div>
    </div>
  );
}
