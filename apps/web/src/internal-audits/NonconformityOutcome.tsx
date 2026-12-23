import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatCount, formatDate, translate } from "../i18n/incidents-actions-registers";
import { i18n } from "../i18n";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts } from "../ui/layout";
import { OutcomePanel, OutcomeSection, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personFact } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { EffectivenessOutcomeText } from "./StatusBadges";
import type { EffectivenessReview, Nonconformity } from "./types";

/** The section the recorded steps lead to. */
export const ACTION_DETAILS_ID = "corrective-action-details";

const DAY = 86_400_000;

function latestReview(reviews: readonly EffectivenessReview[]): EffectivenessReview | undefined {
  return [...reviews].sort((a, b) => Date.parse(b.recordedAt) - Date.parse(a.recordedAt))[0];
}

/** Whole days from today to a calendar date, both read in UTC like the server's due dates. */
function daysUntil(date: string): number {
  return Math.round((Date.parse(date) - Date.parse(new Date().toISOString().slice(0, 10))) / DAY);
}

function dueSentence(nc: Nonconformity, isPinned: boolean): string {
  const days = daysUntil(nc.dueOn);
  // A shared revision is read as it was, so it gives the date and not the distance from today.
  if (isPinned) return translate("actionOutcome.dueOn", { date: formatDate(nc.dueOn) });
  if (nc.overdue) {
    return days < 0
      ? translate("actionOutcome.late", { count: -days, value: formatCount(-days) })
      : translate("actionOutcome.overdue");
  }
  return days > 0 ? translate("actionOutcome.due", { count: days, value: formatCount(days) })
    : days === 0 ? translate("actionOutcome.dueToday") : translate("actionOutcome.dueOn", { date: formatDate(nc.dueOn) });
}

/** Where the action stands in one or two sentences: proven, waiting for its review, or late, and what is not recorded. */
function actionSentence(nc: Nonconformity, review: EffectivenessReview | undefined, isPinned: boolean): { lead: string; rest?: string } {
  if (nc.status === "closed") {
    if (review?.outcome !== "effective") {
      return { lead: translate("actionOutcome.closed"), rest: review ? undefined : translate("actionOutcome.noReview") };
    }
    return {
      lead: translate("actionOutcome.effectiveOn", { date: formatDate(review.reviewedOn) }),
      rest: review.reviewer ? translate("actionOutcome.reviewedBy", { person: personFact(review.reviewer) }) : undefined,
    };
  }
  const due = dueSentence(nc, isPinned);
  const isActionDone = nc.status === "action_completed";
  // A review that finds the fix not effective leaves the status as it was, so the review is read before the status.
  if (review?.outcome === "not_effective") {
    return {
      lead: translate("actionOutcome.notEffectiveOn", { date: formatDate(review.reviewedOn) }),
      rest: isActionDone && !nc.overdue ? translate("actionOutcome.closesWhenEffective") : due,
    };
  }
  if (isActionDone) {
    return { lead: translate("actionOutcome.awaitsReview"), rest: nc.overdue ? due : translate("actionOutcome.otherReviews") };
  }
  const missing = [
    !nc.rootCause && translate("actionOutcome.cause"),
    !nc.correctiveAction && translate("actionOutcome.action"),
  ].filter((text): text is string => Boolean(text));
  return {
    lead: due,
    rest: missing.length > 0
      ? translate("actionOutcome.missing", { items: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(missing) })
      : translate("actionOutcome.notDone"),
  };
}

/**
 * A corrective action's answer first (DESIGN.md "The record page"): whether it is late, waits for its review or was
 * proven, and the steps from the finding to the proof. A step still ahead opens the form that records it.
 */
export function NonconformityOutcome({ nc, reviews, isPinned, onRecordCause, onCompleteAction, onReview, onOpenReviews }: {
  nc: Nonconformity;
  reviews: readonly EffectivenessReview[];
  isPinned: boolean;
  /** Each absent when the reader may not do it. */
  onRecordCause?: () => void;
  onCompleteAction?: () => void;
  onReview?: () => void;
  onOpenReviews: () => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const review = latestReview(reviews);
  const { lead, rest } = actionSentence(nc, review, isPinned);
  const details: OutcomeStep["target"] = { sectionId: ACTION_DETAILS_ID };
  const act = (onSelect?: () => void): OutcomeStep["target"] => (onSelect ? { onSelect } : undefined);
  const isOpen = nc.status === "open";
  // A shared revision may have been followed by a later one, so it is never marked late today.
  const isLate = isOpen && nc.overdue && !isPinned;
  const isProven = nc.status === "closed" && review?.outcome === "effective";
  const steps: OutcomeStep[] = [
    { key: "found", label: t("actionOutcome.found"), state: "done", date: nc.discoveredOn, target: details },
    nc.rootCause
      ? { key: "cause", label: t("actionOutcome.causeRecorded"), state: "done", target: details }
      : {
        key: "cause", label: t("actionOutcome.causeRecorded"), state: isOpen ? "now" : "todo",
        note: t("notRecordedYet"), target: act(isOpen ? onRecordCause : undefined),
      },
    {
      key: "action",
      label: t("actionOutcome.actionDone"),
      state: !isOpen ? "done" : isLate ? "late" : nc.rootCause ? "now" : "todo",
      date: isOpen ? nc.dueOn : undefined, isDue: true,
      note: isLate ? t("scheduleOverdue") : undefined,
      target: isOpen ? act(onCompleteAction) : details,
    },
    {
      key: "effect",
      label: t("actionOutcome.effectReviewed"),
      state: isProven ? "done" : nc.status === "action_completed" ? "now" : "todo",
      date: review?.reviewedOn,
      note: review ? t(review.outcome === "effective" ? "effective" : "notEffective")
        : nc.status === "action_completed" ? t("notRecordedYet") : undefined,
      target: nc.status === "action_completed" && onReview ? { onSelect: onReview } : { onSelect: onOpenReviews },
    },
  ];
  return (
    <OutcomePanel lead={lead} rest={rest}>
      <OutcomeSteps label={t("actionOutcome.steps")} steps={steps} />
    </OutcomePanel>
  );
}

/** The newest effectiveness review, which is what shows whether the fix worked; without one it says so. */
export function LatestEffectivenessReview({ reviews, canOpenDocuments }: { reviews: readonly EffectivenessReview[]; canOpenDocuments: boolean }) {
  const { t } = useTranslation("incidents-actions-registers");
  const review = latestReview(reviews);
  return (
    <OutcomeSection title={t("effectivenessReview")}>
      {!review ? <Text color="secondary">{t("actionOutcome.noReview")}</Text> : (
        <ContentStack>
          <InlineFacts items={[
            <EffectivenessOutcomeText key="outcome" outcome={review.outcome} />,
            <DateText key="date" value={review.reviewedOn} />,
            review.reviewer && personFact(review.reviewer),
          ]} />
          <WrittenText as="p">{review.notes}</WrittenText>
          {review.evidenceDocumentId && canOpenDocuments && (
            <Link href={workspaceHref("evidence", { section: "documents", document: review.evidenceDocumentId })}>
              {t("actionOutcome.openDocument")}
            </Link>
          )}
        </ContentStack>
      )}
    </OutcomeSection>
  );
}
