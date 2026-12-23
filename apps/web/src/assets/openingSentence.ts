import { formatDate, translate } from "../i18n/incidents-actions-registers";
import { isManual, scopedOnGitHub, sourceLabel, type Asset } from "./transport";

/** The calm half says what waits; more than two reads as a list, which the facts beside it already are. */
const WAITING_MAX = 2;

/**
 * What an asset's record page says first: what is wrong or missing, or else when it was last listed or is next reviewed. It
 * never says only the state, which the badge beside the title already shows.
 */
export type AssetOpening = {
  strong: string;
  calm: string[];
};

const say = (key: string, values: Record<string, string> = {}) => translate(`assetOpening.${key}`, values);

/** The scope as a sentence, or null for an asset the program covers. */
function scopeSentence(asset: Asset): string | null {
  if (asset.scopeEntry) return null;
  if (!scopedOnGitHub(asset)) return say("noScope");
  if (!asset.connectorScope) return say("undecided");
  return asset.connectorScope.decision === "out_of_scope" ? say("outOfScope") : null;
}

export function assetOpening(asset: Asset): AssetOpening {
  const source = sourceLabel(asset) ?? "";
  if (asset.state === "retired") return { strong: say("retired"), calm: [] };
  if (asset.state === "removed" || asset.state === "not_seen") {
    return {
      strong: say(asset.state === "removed" ? "removed" : "notSeen", { source }),
      calm: [say("lastListed", { date: formatDate(asset.lastSeenAt) })],
    };
  }

  const { reviewDueOn } = asset;
  const known = isManual(asset)
    ? reviewDueOn ? say("nextReview", { date: formatDate(reviewDueOn) }) : say("noReview")
    : say("listedOn", { source, date: formatDate(asset.lastSeenAt) });
  const isLate = asset.reviewOverdue && reviewDueOn;
  const [strong, ...calm] = [
    ...(isLate ? [say("reviewLate"), say("wasDue", { date: formatDate(reviewDueOn) })] : []),
    ...[asset.owner ? null : say("noOwner"), scopeSentence(asset)].filter((sentence) => sentence !== null),
    ...(isLate ? [] : [known]),
  ];
  return { strong: strong ?? known, calm: calm.slice(0, WAITING_MAX) };
}
