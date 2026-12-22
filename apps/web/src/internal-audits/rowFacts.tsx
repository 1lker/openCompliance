import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { StatusMark } from "../ui/status/StatusMark";
import { SEVERITY_LABELS } from "./constants";
import type { InternalAudit, ManagementReview, Nonconformity, Severity } from "./types";

/** A date the server says was missed, in the red every late date has. */
function missed(date: string): ReactNode {
  return <LateFact><Trans ns="audit-review" i18nKey="wasDueOn" components={{ date: <DateText value={date} /> }} /></LateFact>;
}

/** An internal audit row's one date, under its status: when it was held, else when it is planned (missed in red). */
export function auditDateFact(audit: InternalAudit): ReactNode {
  if (audit.auditDate) return <><Trans ns="audit-review" i18nKey="heldOn" components={{ date: <DateText value={audit.auditDate} /> }} /></>;
  if (audit.status !== "completed" && audit.overdue) return missed(audit.plannedDate);
  return <><Trans ns="audit-review" i18nKey="plannedOn" components={{ date: <DateText value={audit.plannedDate} /> }} /></>;
}

/** A management review row's one date, under its status: when the meeting was held, or is due (missed in red). */
export function reviewDateFact(review: ManagementReview): ReactNode {
  if (review.status === "completed") return <><Trans ns="audit-review" i18nKey="heldOn" components={{ date: <DateText value={review.reviewDate} /> }} /></>;
  if (review.overdue) return missed(review.reviewDate);
  return <><Trans ns="audit-review" i18nKey="meetingOn" components={{ date: <DateText value={review.reviewDate} /> }} /></>;
}

/** A corrective action row's one date, under its status: its due date (missed in red while it is open). */
export function correctiveDueFact(nc: Nonconformity): ReactNode {
  if (nc.status !== "closed" && nc.overdue) return <LateFact><Trans ns="incidents-actions-registers" i18nKey="wasDue" components={{ date: <DateText value={nc.dueOn} /> }} /></LateFact>;
  return <><Trans ns="incidents-actions-registers" i18nKey="dueDateText" components={{ date: <DateText value={nc.dueOn} /> }} /></>;
}

/**
 * A corrective action's severity on its row's meta line, ranked as Incidents and Vulnerabilities rank theirs: only
 * Critical keeps a mark, High is primary ink, Medium and Low stay muted. In a column named Severity (`inColumn`) the
 * value stands alone.
 */
export function SeverityFact({ severity, inColumn = false }: { severity: Severity; inColumn?: boolean }) {
  const { t } = useTranslation("incidents-actions-registers");
  const label = inColumn ? SEVERITY_LABELS[severity] : t("severityLevel", { value: SEVERITY_LABELS[severity] });
  if (severity === "critical") return <StatusMark form="attention" label={label} />;
  if (severity === "high") return <Text type="supporting" color="primary">{label}</Text>;
  return <>{label}</>;
}
