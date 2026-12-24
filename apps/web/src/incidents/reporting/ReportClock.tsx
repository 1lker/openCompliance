import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../../ui/DateText";
import { ShortText } from "../../ui/layout";
import { StatusMark } from "../../ui/status/StatusMark";
import type { IncidentAuthorityReport, IncidentNextReport } from "../types";
import { lawName, reportSentence } from "./words";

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

/**
 * One deadline in a register row, in as few words as its place holds: "NIS2 due 24 Dec 2026, 14:30". The whole sentence
 * is its tooltip and what a screen reader hears. Ranked by ink: one that is near or has passed is darker.
 */
export function RowDeadline({ name, at, isPast, isPending, sentence }: {
  name: string;
  at: string;
  isPast: boolean;
  isPending: boolean;
  sentence: string;
}) {
  const text = (
    <ShortText full={sentence}>
      <Trans
        ns="incidents-actions-registers"
        i18nKey={isPast ? "reporting.wasDueInRow" : "reporting.dueInRow"}
        values={{ name }}
        components={{ date: <DateText value={at} withTime /> }}
      />
    </ShortText>
  );
  return isPending ? text : <Text type="supporting" color="primary">{text}</Text>;
}

/** The next report of a law in a register row. */
export function NextReportFact({ next }: { next: IncidentNextReport }) {
  return (
    <RowDeadline
      name={lawName(next.law)}
      at={next.dueAt}
      isPast={next.clockState === "past_deadline"}
      isPending={next.clockState === "pending"}
      sentence={reportSentence(next)}
    />
  );
}
