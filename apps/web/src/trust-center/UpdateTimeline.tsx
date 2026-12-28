import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { ProseMeasure, Timeline, TimelineEntry } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import type { TrustCenterUpdate } from "./types";

/** Show the newest announcement in full and let readers expand earlier messages in place. */
export function UpdateTimeline({ updates, label, withTime }: {
  updates: readonly TrustCenterUpdate[];
  label: string;
  withTime?: boolean;
}) {
  const { t } = useTranslation("trust-visitor");
  return (
    <Timeline aria-label={label}>
      {updates.map((update, index) => {
        const body = <ProseMeasure><WrittenText>{update.body}</WrittenText></ProseMeasure>;
        return (
          <TimelineEntry
            key={update.id}
            icon="oc:notifications"
            headingLevel={3}
            title={<WrittenText as="span" type="inherit">{update.title}</WrittenText>}
            at={<DateText value={update.publishedAt} withTime={withTime} />}
            full={index > 0 ? body : undefined}
            fullLabel={t("updates.read")}
          >
            {index === 0 && body}
          </TimelineEntry>
        );
      })}
    </Timeline>
  );
}
