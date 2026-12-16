import { auditText } from "../i18n/audit-review";
import type { ReactNode } from "react";
import { engagementHref } from "../audit-engagements/helpers";
import { ArrivalBackLink } from "../ui/layout/ArrivalBackLink";

/**
 * The way back from a record pinned by an audit engagement to that engagement's governance records
 * (DESIGN.md §1.4): a plain link built from the route's `engagementId`, so it works as a link and keeps
 * the person's place without any history call. A record opened outside an engagement has none.
 */
export function engagementBackLink(engagementId: string | null | undefined): ReactNode {
  if (!engagementId) return undefined;
  return <ArrivalBackLink label={auditText("backToAuditEngagement")} href={engagementHref({ engagementId, section: "records" })} />;
}
