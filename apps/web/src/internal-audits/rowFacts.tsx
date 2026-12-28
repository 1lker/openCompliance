import { Trans, useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { LateFact } from "../ui/layout/RowFacts";
import { LevelMark } from "../ui/status/LevelMark";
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
export function correctiveDueFact(nc: Pick<Nonconformity, "status" | "overdue" | "dueOn">): ReactNode {
  if (nc.status !== "closed" && nc.overdue) return <LateFact><Trans ns="incidents-actions-registers" i18nKey="wasDue" components={{ date: <DateText value={nc.dueOn} /> }} /></LateFact>;
  return <><Trans ns="incidents-actions-registers" i18nKey="dueDateText" components={{ date: <DateText value={nc.dueOn} /> }} /></>;
}

/**
 * A corrective action's severity as the level chip of Risks and Vulnerabilities. A row's meta line names it
 * ("Severity: High"); under a label or in a column named Severity (`isLabelled`) the level stands alone.
 */
export function SeverityFact({ severity, isLabelled = false }: { severity: Severity; isLabelled?: boolean }) {
  const { t } = useTranslation("incidents-actions-registers");
  return <LevelMark level={severity} label={isLabelled ? SEVERITY_LABELS[severity] : t("severityLevel", { value: SEVERITY_LABELS[severity] })} />;
}
