import { Divider } from "@astryxdesign/core/Divider";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";

function SkeletonBlock({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      className="workspace-feedback-shape"
      width={width}
      height={`var(--spacing-${height})`}
      radius={radius}
    />
  );
}

export function EngagementsSkeleton({ label = "Loading audit engagements" }: { label?: string }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="evidence-layout">
          <div className="engagements-panel workspace-feedback-panel">
            <div className="engagements-panel-header">
              <SkeletonBlock width="min(70%, 9rem)" height={5} />
            </div>
            <VStack gap={3} padding={4}>
              {[0, 1, 2].map((index) => (
                <VStack key={index} gap={1}>
                  <SkeletonBlock width={index % 2 === 0 ? "82%" : "70%"} />
                  <SkeletonBlock width="55%" height={3} />
                </VStack>
              ))}
            </VStack>
          </div>
          <VStack gap={5} className="engagements-detail-sheet workspace-feedback-sheet">
            <VStack gap={2}>
              <SkeletonBlock width="min(82%, 16rem)" height={6} />
              <SkeletonBlock width="min(60%, 10rem)" height={4} />
            </VStack>
            <SkeletonBlock width="100%" height={10} radius={2} />
            <Divider />
            <SkeletonBlock width="100%" height={10} radius={2} />
          </VStack>
        </div>
      </div>
    </div>
  );
}
