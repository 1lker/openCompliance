import { useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import { translate } from "../i18n/people";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { personFact } from "../ui/Person";
import { stepName, type NewHireRecord } from "./newHiresTransport";

/** What was changed after it was given: dates, and an earlier or present removal from the list. Oldest first. */
function changesOf(record: NewHireRecord): { key: string; at: string; title: string; facts: ReactNode[] }[] {
  const nameOf = (key: string) => {
    const step = record.steps.find((item) => item.key === key);
    return step ? stepName(step) : key;
  };
  return [
    ...record.dateChanges.map((change, index) => ({
      key: `date-${index}`,
      at: change.changedAt,
      title: change.stepKey === null ? translate("newHires.startChanged")
        : translate("newHires.dueChanged", { item: nameOf(change.stepKey) }),
      facts: [
        translate("newHires.fromTo", { from: formatDate(change.fromDay), to: formatDate(change.toDay) }),
        change.changedBy ? personFact(change.changedBy) : translate("newHires.bySource"),
      ],
    })),
    ...record.dismissals.map((dismissal) => ({
      key: `dismissal-${dismissal.dismissedAt}`,
      at: dismissal.dismissedAt,
      title: translate("newHires.takenOff"),
      // The source of people corrected the start to one before it was connected.
      facts: dismissal.dismissedBy
        ? [<bdi key="reason">{dismissal.reason}</bdi>, personFact(dismissal.dismissedBy)]
        : [translate("newHires.startedBefore"), translate("newHires.bySource")],
    })),
  ].sort((a, b) => a.at.localeCompare(b.at));
}

/** The changes to a new hire's checklist, in their side panel and on the person's own page. */
export function NewHireChanges({ record }: { record: NewHireRecord }) {
  const { t } = useTranslation("people");
  return (
    <Rows aria-label={t("newHires.changes")}>
      {changesOf(record).map((change) => (
        <ListRow key={change.key} title={<bdi>{change.title}</bdi>} wrapMeta
          meta={<InlineFacts items={change.facts} />} date={<DateText value={change.at} />} />
      ))}
    </Rows>
  );
}
