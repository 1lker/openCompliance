import { formatDateTime, translate } from "../../i18n/incidents-actions-registers";
import { compareIsoInstants } from "../../ui/DateTimeField";
import { formatPeriod } from "../../ui/format";
import {
  AUTHORITY_REPORTS,
  REPORTING_LAWS,
  type AuthorityReportKind,
  type IncidentAuthorityReport,
  type IncidentBreachSummary,
  type IncidentNextReport,
  type IncidentReportingDuty,
  type ReportingLaw,
  type ReportLimit,
} from "../types";

/** What a reporting drawer is open for: the decision on a law, or one of its reports. */
export type ReportingTarget = { law: ReportingLaw; report?: AuthorityReportKind };

const LAW_NAMES: Record<ReportingLaw, string> = { nis2: "NIS2", dora: "DORA" };

export function lawName(law: ReportingLaw): string {
  return LAW_NAMES[law];
}

/** A report with its law, for places that show it outside the law's own section: "NIS2 early warning". */
export function namedReport(law: ReportingLaw, report: AuthorityReportKind): string {
  return translate(`reporting.named.${report}`, { law: lawName(law) });
}

/** The words of a report in My work, which the server names in English ("NIS2 early warning"). */
export function reportFromWork(detail: string): string {
  for (const law of REPORTING_LAWS) {
    for (const report of AUTHORITY_REPORTS) {
      if (detail === `${lawName(law)} ${report.replaceAll("_", " ")}`) return namedReport(law, report);
    }
  }
  return detail;
}

/** A law is shown once somebody decided on it, or while the workspace works with it and nobody has. */
export function isDutyShown(duty: IncidentReportingDuty): boolean {
  return duty.decision !== null || duty.needsDecision;
}

export function isSent(report: Pick<IncidentAuthorityReport, "submittedAt">): boolean {
  return report.submittedAt !== null;
}

/** The unsent report of a law that is due first. */
export function nextReportOf(duty: IncidentReportingDuty): IncidentAuthorityReport | undefined {
  return duty.reports
    .filter((report) => !isSent(report) && report.dueAt !== null)
    .sort((left, right) => compareIsoInstants(left.dueAt ?? "", right.dueAt ?? ""))[0];
}

/** Whether a law's report comes before the 72-hour notification of a personal data breach. */
export function reportIsDueFirst(
  next: IncidentNextReport,
  breach: Pick<IncidentBreachSummary, "clockState" | "notificationDeadlineAt"> | null,
): boolean {
  const isRunning = breach?.clockState === "pending" || breach?.clockState === "due_soon" || breach?.clockState === "past_deadline";
  return !isRunning || !breach.notificationDeadlineAt || compareIsoInstants(next.dueAt, breach.notificationDeadlineAt) < 0;
}

export function reportSentence(next: IncidentNextReport): string {
  return translate(next.clockState === "past_deadline" ? "reporting.wasDueOn" : "reporting.isDueOn", {
    report: namedReport(next.law, next.report),
    date: formatDateTime(next.dueAt),
  });
}

/** The time limit in words, from the moment it counts: "Within 24 hours of becoming aware". */
export function limitText(limit: ReportLimit): string {
  return translate(`reporting.within.${limit.from}`, {
    period: formatPeriod(limit.amount, limit.unit === "hours" ? "hour" : "month"),
  });
}

/** A limit that had ended before the moment the deadline now counts from: "The 24 hours from becoming aware had already ended". */
export function lapsedLimitText(limit: ReportLimit): string {
  return translate("reporting.lapsed", { period: formatPeriod(limit.amount, limit.unit === "hours" ? "hour" : "month") });
}

/** The provision a deadline comes from, in the reader's language: "Article 23(4)(a)". */
export function articleText(citation: string): string {
  return translate("reporting.article", { number: citation.replace(/^Article /, "") }).replace(" ", "\u00a0");
}
