import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { workspaceHref } from "../routes/paths";
import { ContentStack } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";

/** Companion skeleton for the full-width audit engagements register list. */
export function EngagementsSkeleton({ label = "Loading audit engagements" }: { label?: string }) {
  return <PageSkeleton kind="register" label={label} rows={4} />;
}

/** Companion skeleton for an audit engagement record page: header, facts strip, and sections. */
export function EngagementRecordSkeleton({ label = "Loading engagement details" }: { label?: string }) {
  return <PageSkeleton kind="record" label={label} />;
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
    <ContentStack>
      <Breadcrumbs label="Audit engagement navigation">
        <BreadcrumbItem href={workspaceHref("engagements")}>Audit engagements</BreadcrumbItem>
        <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
      </Breadcrumbs>
      <EngagementRecordSkeleton label={label} />
    </ContentStack>
  );
}
