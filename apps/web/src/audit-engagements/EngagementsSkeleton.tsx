import { useTranslation } from "react-i18next";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { workspaceHref } from "../routes/paths";
import { ContentStack } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { PageSkeleton } from "../ui/states/PageSkeleton";

/** Companion skeleton for the full-width audit engagements register list. */
export function EngagementsSkeleton({ label }: { label?: string }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return <PageSkeleton kind="register" label={label ?? auditT("loadingAuditEngagements")} rows={4} />;
}

/** Companion skeleton for an audit engagement record page: header, facts strip, and sections. */
export function EngagementRecordSkeleton({ label }: { label?: string }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return <PageSkeleton kind="record" label={label ?? auditT("loadingEngagementDetails")} />;
}

/**
 * Record-shaped loading shell (breadcrumbs + record skeleton) while verifying or loading an engagement record. Its
 * trail is the loaded record's: the areas above the record, never the record itself.
 */
export function EngagementRecordPending({
  label,
  title,
}: {
  label?: string;
  title?: string;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const host = usePageHostContext();
  return (
    <ContentStack>
      <WayfindingBreadcrumbs
        areaBreadcrumbs={host?.areaBreadcrumbs}
        screenBreadcrumbs={(
          <Breadcrumbs label={auditT("auditEngagementNavigation")}>
            <BreadcrumbItem href={workspaceHref("engagements")}>{auditT("auditEngagements")}</BreadcrumbItem>
            <BreadcrumbItem isCurrent>{title ?? auditT("auditEngagement")}</BreadcrumbItem>
          </Breadcrumbs>
        )}
      />
      <EngagementRecordSkeleton label={label} />
    </ContentStack>
  );
}
