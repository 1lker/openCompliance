import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { Facts } from "../ui/layout";
import { OutcomeSection } from "../ui/layout/OutcomePanel";
import { Person } from "../ui/Person";
import { systemLabel } from "./systems";
import type { AccessReviewDetail } from "./transport";

/**
 * Where a review's accounts came from and when, and its signature, at the end of the page. An open review has no column
 * of facts beside its rows, so who reviews a single system and how often it repeats stand here as well.
 */
export function AboutReview({ id, detail }: { id?: string; detail: AccessReviewDetail }) {
  const { t } = useTranslation("access-reviews");
  const { review, accounts } = detail;
  const isOpen = review.status === "in_review";
  const fetched = [...new Map(accounts.flatMap((account) => (account.provider && account.fetchedAt ? [[account.provider, account.fetchedAt] as const] : [])))];
  return (
    <OutcomeSection id={id} title={t("aboutReview")}>
      <Facts placement="peek">
        {isOpen && review.systemReviewers.map(({ provider, reviewer }) => (
          <MetadataListItem key={provider} label={t("systemReviewer", { system: systemLabel(provider) })}><Person person={reviewer} inline /></MetadataListItem>
        ))}
        <MetadataListItem label={t("source")}>
          {review.source === "connected" ? t("sourceConnected")
            : review.sourceNote ? <bdi>{review.sourceNote}</bdi> : t("workspaceMembers")}
        </MetadataListItem>
        <MetadataListItem label={t("snapshot")}><DateText value={review.asOf} withTime /></MetadataListItem>
        {fetched.map(([provider, at]) => (
          <MetadataListItem key={provider} label={t("providerFetched", { system: systemLabel(provider) })}><DateText value={at} withTime /></MetadataListItem>
        ))}
        {fetched.map(([provider]) => (provider === "google_cloud" || provider === "azure") && (
          <MetadataListItem key={`${provider}-not-read`} label={t("notRead", { system: systemLabel(provider) })}>{t(`notReadFrom.${provider}`)}</MetadataListItem>
        ))}
        {isOpen && review.repeat && <MetadataListItem label={t("repeat")}>{t(`repeats.${review.repeat.interval}`)}</MetadataListItem>}
        {isOpen && review.repeat && <MetadataListItem label={t("nextReview")}><DateText value={review.repeat.nextOn} /></MetadataListItem>}
        {review.signedOffAt && (
          <MetadataListItem label={t("signed")}><DateText value={review.signedOffAt} withTime />. {t("signedLocked")}</MetadataListItem>
        )}
      </Facts>
    </OutcomeSection>
  );
}
