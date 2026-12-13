import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import type { InternalAudit, ManagementReview, Nonconformity } from "./types";

/** A date the server says was missed, in primary ink on the muted date line, as Changes and Incidents show theirs. */
function missed(date: string): ReactNode {
  return <Text type="supporting" color="primary">Was due <DateText value={date} /></Text>;
}

/** An internal audit row's one date, under its status: when it was held, else when it is planned (missed in ink). */
export function auditDateFact(audit: InternalAudit): ReactNode {
  if (audit.auditDate) return <>Held <DateText value={audit.auditDate} /></>;
  if (audit.status !== "completed" && audit.overdue) return missed(audit.plannedDate);
  return <>Planned <DateText value={audit.plannedDate} /></>;
}

/** A management review row's one date, under its status: when the meeting was held, or is due (missed in ink). */
export function reviewDateFact(review: ManagementReview): ReactNode {
  if (review.status === "completed") return <>Held <DateText value={review.reviewDate} /></>;
  if (review.overdue) return missed(review.reviewDate);
  return <>Meeting <DateText value={review.reviewDate} /></>;
}

/** A corrective action row's one date, under its status: its due date (missed in ink while it is open). */
export function correctiveDueFact(nc: Nonconformity): ReactNode {
  if (nc.status !== "closed" && nc.overdue) return missed(nc.dueOn);
  return <>Due <DateText value={nc.dueOn} /></>;
}
