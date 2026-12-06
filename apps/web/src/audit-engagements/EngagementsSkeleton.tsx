import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Divider } from "@astryxdesign/core/Divider";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { workspaceHref } from "../routes/paths";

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

/** Companion skeleton for the full-width audit engagements register list. */
export function EngagementsSkeleton({ label = "Loading audit engagements" }: { label?: string }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <VStack aria-hidden="true" gap={3}>
          {[0, 1, 2, 3].map((index) => (
            <VStack key={index} gap={3}>
              {index > 0 && <Divider />}
              <VStack gap={1.5}>
                <SkeletonBlock width={index % 2 === 0 ? "min(60%, 18rem)" : "min(48%, 14rem)"} height={4} />
                <SkeletonBlock width={index % 2 === 0 ? "min(42%, 12rem)" : "min(36%, 10rem)"} height={3} />
              </VStack>
            </VStack>
          ))}
        </VStack>
      </div>
    </div>
  );
}

/** Companion skeleton for an audit engagement record page: header, facts strip, and sections. */
export function EngagementRecordSkeleton({ label = "Loading engagement details" }: { label?: string }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <VStack aria-hidden="true" gap={5}>
          <VStack gap={2}>
            <SkeletonBlock width="min(70%, 18rem)" height={6} />
            <SkeletonBlock width="min(40%, 10rem)" height={4} />
          </VStack>
          <SkeletonBlock width="100%" height={12} radius={2} />
          <Divider />
          <VStack gap={2}>
            <SkeletonBlock width="min(45%, 10rem)" height={5} />
            <SkeletonBlock width="100%" height={10} radius={2} />
          </VStack>
          <Divider />
          <VStack gap={2}>
            <SkeletonBlock width="min(50%, 12rem)" height={5} />
            <SkeletonBlock width="100%" height={10} radius={2} />
          </VStack>
        </VStack>
      </div>
    </div>
  );
}

/** Record-shaped loading shell (breadcrumbs + record skeleton) while verifying or loading an engagement record. */
export function EngagementRecordPending({
  label = "Loading engagement details",
  title = "Audit engagement",
}: {
  label?: string;
  title?: string;
}) {
  return (
    <VStack gap={4}>
      <Breadcrumbs label="Audit engagement navigation">
        <BreadcrumbItem href={workspaceHref("engagements")}>Audit engagements</BreadcrumbItem>
        <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
      </Breadcrumbs>
      <EngagementRecordSkeleton label={label} />
    </VStack>
  );
}
