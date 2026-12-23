import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../../ui/DateText";
import { StatusMark } from "../../ui/status/StatusMark";
import type { IncidentAuthorityReport, IncidentNextReport } from "../types";
import { namedReport } from "./words";

/** Where one report stands against its deadline, as the server worked it out. */
export function ReportClockMark({ report }: {
  report: Pick<IncidentAuthorityReport, "clockState" | "dueAt" | "submittedAt">;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const { clockState, dueAt, submittedAt } = report;
  const due = dueAt ? <DateText value={dueAt} withTime /> : undefined;
  const sent = submittedAt ? <DateText value={submittedAt} withTime /> : undefined;
  switch (clockState) {
    case "past_deadline":
      return <StatusMark form="attention" label={t("pastDeadline")} detail={due} />;
    case "due_soon":
      return <StatusMark form="plain" icon="clock" label={t("dueSoon")} detail={due} />;
    case "pending":
      return dueAt && (
        <StatusMark
          form="plain"
          appearance="plain"
          icon="clock"
          label={<Trans ns="incidents-actions-registers" i18nKey="dueDateText" components={{ date: <DateText value={dueAt} withTime /> }} />}
        />
      );
    case "sent_on_time":
      return <StatusMark form="done" label={t("reporting.sent")} detail={sent} />;
    case "sent_late":
      return <StatusMark form="attention" label={t("reporting.sentLate")} detail={sent} />;
    case "unstarted":
      return <StatusMark form="plain" appearance="plain" icon="clock" label={t("reporting.notCountingYet")} />;
  }
}

/** The next report in a register row's date slot, ranked by ink like the breach clock beside it. */
export function NextReportFact({ next }: { next: IncidentNextReport }) {
  const text = (
    <Trans
      ns="incidents-actions-registers"
      i18nKey={next.clockState === "past_deadline" ? "reporting.wasDueInRow" : "reporting.dueInRow"}
      values={{ report: namedReport(next.law, next.report) }}
      components={{ date: <DateText value={next.dueAt} withTime /> }}
    />
  );
  return next.clockState === "pending" ? text : <Text type="supporting" color="primary">{text}</Text>;
}
