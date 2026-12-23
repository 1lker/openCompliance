import { formatDate, translate } from "../i18n/incidents-actions-registers";
import { todayUtc } from "../shared/reviewDates";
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

/** What happened to the asset, or null. "Not seen" gives no reason: its source left it out, or its account is no longer read. */
function newsSentence(asset: Asset): string | null {
  if (asset.state === "removed") return say("removed", { source: sourceLabel(asset) ?? "" });
  if (asset.state === "not_seen") return say("notSeen", { date: formatDate(asset.lastSeenAt) });
  if (!asset.reviewDueOn) return null;
  if (asset.reviewOverdue) return say("reviewLate", { date: formatDate(asset.reviewDueOn) });
  return asset.reviewDueOn === todayUtc() ? say("reviewToday") : null;
}

export function assetOpening(asset: Asset): AssetOpening {
  if (asset.state === "retired") return { strong: say("retired"), calm: [] };
  const news = newsSentence(asset);
  const known = !isManual(asset) ? say("listedOn", { source: sourceLabel(asset) ?? "", date: formatDate(asset.lastSeenAt) })
    : asset.reviewDueOn ? say("nextReview", { date: formatDate(asset.reviewDueOn) }) : say("noReview");
  const [strong, ...calm] = [news, asset.owner ? null : say("noOwner"), scopeSentence(asset), news ? null : known]
    .filter((sentence) => sentence !== null);
  return { strong: strong ?? known, calm: calm.slice(0, WAITING_MAX) };
}
