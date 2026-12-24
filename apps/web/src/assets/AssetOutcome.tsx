import { useTranslation } from "react-i18next";
import { todayUtc } from "../shared/reviewDates";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { assetOpening } from "./openingSentence";
import { eventLabel, isManual, type Asset, type AssetEvent } from "./transport";

/** What ended or interrupted an asset, drawn as its last step from the history entry that says when. */
const LAST_EVENTS: readonly string[] = ["not_seen", "removed", "retired"];

/** Where an asset stands, first on its record page: one sentence, then when it was first and last known. */
export function AssetOutcome({ asset, history }: { asset: Asset; history: readonly AssetEvent[] }) {
  const { t } = useTranslation("incidents-actions-registers");
  const { strong, calm } = assetOpening(asset);
  const isRetired = asset.state === "retired";
  const steps: OutcomeStep[] = isManual(asset)
    ? [{ key: "recorded", label: t("recorded"), state: "done", date: asset.firstSeenAt }]
    : [
      { key: "first", label: t("firstListed"), state: "done", date: asset.firstSeenAt },
      { key: "last", label: t("lastListed"), state: "done", date: asset.lastSeenAt },
    ];
  // The history is newest first, so the first match is the one that led to the state of today.
  const ended = LAST_EVENTS.includes(asset.state) ? history.find((event) => event.event === asset.state) : undefined;
  if (ended) {
    steps.push({
      key: "ended", label: asset.state === "not_seen" ? t("assetOpening.stepNotSeen") : eventLabel(ended.event, asset),
      state: isRetired ? "done" : "now", date: ended.at,
    });
  } else if (isManual(asset) && !isRetired) {
    steps.push({
      key: "review", label: t("nextReview"), state: asset.reviewOverdue ? "late" : asset.reviewDueOn === todayUtc() ? "now" : "todo",
      date: asset.reviewDueOn, note: asset.reviewDueOn ? undefined : t("noDate"),
    });
  }
  return (
    <OutcomePanel lead={strong} rest={calm.join(" ") || undefined}>
      <OutcomeSteps label={t("assetOpening.steps")} steps={steps} />
    </OutcomePanel>
  );
}
