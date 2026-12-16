import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import {
  scoreLevel,
  type RiskLevel,
  type RiskScore,
} from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { AnswerFilter, RatingFilter } from "./route";
import type {
  Safeguard,
  SafeguardAnswer,
  SafeguardStatus,
  Threat,
  ThreatRating,
  VersionState,
  VersionSummary,
} from "./transport";

export function versionText(version: number): string {
  return translate("hipaa.versionNumber", { version: formatInlineCount(version) });
}

export function countText(done: number, total: number): string {
  return translate("hipaa.progress", { done: formatInlineCount(done), total: formatInlineCount(total) });
}

/** A different server version can ship new or revised descriptions. Only translate the wording we know. */
function catalogueText(key: string, original: string): string {
  return i18n.getResource("en", "privacy", key) === original ? translate(key) : original;
}

export function safeguardText(safeguard: Safeguard, field: "standard" | "summary" | "name"): string {
  const prefix = `hipaa.catalogue.safeguards.${safeguard.id.replace(".", "_")}`;
  if (field === "name" && safeguard.specification !== null) {
    return catalogueText(`${prefix}.specification`, safeguard.specification);
  }
  const key = field === "name" ? "standard" : field;
  return catalogueText(`${prefix}.${key}`, safeguard[key]);
}

export function threatText(threat: Threat, field: "title" | "description"): string {
  return catalogueText(`hipaa.catalogue.threats.${threat.key}.${field}`, threat[field]);
}

/** `Required` or `Addressable`: how the Security Rule treats an implementation specification. */
export function requirementText(safeguard: { required: boolean }): string {
  return translate(safeguard.required ? "hipaa.required" : "hipaa.addressable");
}

const BANDS: readonly RiskLevel[] = ["low", "medium", "high"];

/**
 * The band a likelihood and an impact make, the one the risk register gives the risk they record: the higher of the
 * two scores' bands, so a threat reads the same here as its risk does in the register.
 */
export function ratingBand(likelihood: RiskScore, impact: RiskScore): RiskLevel {
  const [byLikelihood, byImpact] = [scoreLevel(likelihood), scoreLevel(impact)];
  return BANDS.indexOf(byLikelihood) > BANDS.indexOf(byImpact) ? byLikelihood : byImpact;
}

/** A threat rated into the high band; one not rated, or that does not apply, has no band. */
export function isHighRisk(rating: ThreatRating | undefined): boolean {
  return rating?.applicable === true && rating.likelihood !== null && rating.impact !== null
    && ratingBand(rating.likelihood, rating.impact) === "high";
}

/** `Likely × Major`: the likelihood and impact a rated threat shows. */
export function ratingText(likelihood: RiskScore, impact: RiskScore): string {
  return translate("hipaa.ratingSummary", {
    likelihood: translate(`hipaa.likelihoodScore.${likelihood}`),
    impact: translate(`hipaa.impactScore.${impact}`),
  });
}

/**
 * A threat's row facts: its rating, its band unless it is high (the row's mark says that), and whether its risk is in
 * the register; or why it has no band.
 */
export function threatFacts(rating: ThreatRating | undefined): ReactNode[] {
  if (rating === undefined) return [translate("hipaa.notRated")];
  if (!rating.applicable || rating.likelihood === null || rating.impact === null) return [translate("hipaa.doesNotApply")];
  const band = ratingBand(rating.likelihood, rating.impact);
  return [
    ratingText(rating.likelihood, rating.impact),
    band !== "high" && translate("hipaa.bandRisk", { level: translate(`hipaa.level.${band}`) }),
    rating.riskId !== null && translate("hipaa.inRegister"),
  ];
}

/** `65 safeguards` with no filter, `12 of 65 safeguards` under one. */
export function matchCountText(matches: number, total: number, isFiltered: boolean, kind: "safeguard" | "threat"): string {
  const key = isFiltered ? `hipaa.${kind}Matches` : `hipaa.${kind}s`;
  return translate(key, { count: total, done: formatInlineCount(matches), total: formatInlineCount(total) });
}

/** How far a version got: `9 of 65 safeguards`, `7 of 31 threats`. */
export function progressFacts(version: VersionSummary): string[] {
  return [
    matchCountText(version.safeguardsAnswered, version.safeguardsTotal, true, "safeguard"),
    matchCountText(version.threatsRated, version.threatsTotal, true, "threat"),
  ];
}

/** The date a version reached its state: `Completed 16 Dec 2026` or `Opened 16 Dec 2026`. */
export function versionDateFact(version: VersionSummary): ReactNode {
  return version.completedAt
    ? <Trans ns="privacy" i18nKey="hipaa.completedAt" components={{ date: <DateText value={version.completedAt} /> }} />
    : <Trans ns="privacy" i18nKey="hipaa.openedAt" components={{ date: <DateText value={version.openedAt} /> }} />;
}

export function matchesAnswer(answer: SafeguardAnswer | undefined, filter: AnswerFilter): boolean {
  if (filter === "unanswered") return answer === undefined;
  if (filter === "gaps") return answer?.status === "partial" || answer?.status === "not_implemented";
  return true;
}

export function matchesRating(rating: ThreatRating | undefined, filter: RatingFilter): boolean {
  if (filter === "unrated") return rating === undefined;
  if (filter === "high") return isHighRisk(rating);
  return true;
}

export function threatByKey(threats: readonly Threat[], key: string): Threat | undefined {
  return threats.find((threat) => threat.key === key);
}

export function VersionStateText({ state, size }: { state: VersionState; size?: StatusTextSize }) {
  const { t } = useTranslation("privacy");
  return state === "open"
    ? <StatusMark form="progress" label={t("hipaa.open")} size={size} />
    : <StatusMark form="done" label={t("hipaa.completed")} size={size} />;
}

/** A threat in the register's high band: the one band a reader must act on. */
export function HighRiskText({ size }: { size?: StatusTextSize }) {
  const { t } = useTranslation("privacy");
  return <StatusMark form="attention" label={t("hipaa.level.high")} size={size} />;
}

/** A threat's band, as the register names it: `High` marked, `Medium` or `Low` as text. */
export function RiskBandText({ band }: { band: RiskLevel }) {
  const { t } = useTranslation("privacy");
  return band === "high" ? <HighRiskText /> : <>{t(`hipaa.level.${band}`)}</>;
}

/**
 * A safeguard's answer. The three implementation answers are states (a badge); a safeguard nobody answered yet, or one
 * that does not apply, is plain text.
 */
export function SafeguardStatusText({ status, size }: { status: SafeguardStatus | null; size?: StatusTextSize }) {
  const { t } = useTranslation("privacy");
  if (status === null) return <StatusMark form="plain" appearance="plain" label={t("hipaa.notAnswered")} size={size} />;
  const label = t(`hipaa.status.${status}`);
  if (status === "implemented") return <StatusMark form="done" label={label} size={size} />;
  if (status === "partial") return <StatusMark form="progress" label={label} size={size} />;
  if (status === "not_implemented") return <StatusMark form="attention" label={label} size={size} />;
  return <StatusMark form="plain" appearance="plain" label={label} size={size} />;
}
