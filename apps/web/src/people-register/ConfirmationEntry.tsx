import { Text } from "@astryxdesign/core/Text";
import { Trans } from "react-i18next";
import { DateText } from "../ui/DateText";
import { TimelineEntry } from "../ui/layout";
import { personName } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import type { ListConfirmation } from "./sourceTransport";

/** How a confirmation ended, or until when it holds. */
function ConfirmationEnd({ confirmation: { withdrawnAt, withdrawnBy, endsAt } }: { confirmation: ListConfirmation }) {
  if (withdrawnAt && withdrawnBy) {
    return <Trans ns="people" i18nKey="handList.withdrawnBy" values={{ name: personName(withdrawnBy) }}
      components={{ date: <DateText value={withdrawnAt} /> }} />;
  }
  const isPast = Date.parse(endsAt) <= Date.now();
  return <Trans ns="people" i18nKey={isPast ? "handList.ended" : "handList.until"} components={{ date: <DateText value={endsAt} /> }} />;
}

/** Who confirmed the people list kept by hand, when and why, and until when it holds. */
export function ConfirmationEntry({ confirmation, title }: { confirmation: ListConfirmation; title: string }) {
  return (
    <TimelineEntry
      icon="oc:evidenceCurrent"
      title={title}
      at={<DateText value={confirmation.confirmedAt} />}
      by={[personName(confirmation.confirmedBy)]}
    >
      <WrittenText as="p">{confirmation.reason}</WrittenText>
      <Text as="p" color="secondary"><ConfirmationEnd confirmation={confirmation} /></Text>
    </TimelineEntry>
  );
}
