import type { ReactNode } from "react";
import {
  impactScores,
  likelihoodScores,
  riskLevels,
  scoreLevel,
  type RiskLevel,
  type RiskScore,
} from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { AnswerFilter, RatingFilter } from "./route";
import type {
  SafeguardAnswer,
  SafeguardFamily,
  SafeguardStatus,
  Threat,
  ThreatRating,
  ThreatSource,
  VersionState,
  VersionSummary,
} from "./transport";

/** The Security Rule's own headings for its sections (45 CFR 164.308-164.316). */
export const familyLabels: Record<SafeguardFamily, string> = {
  administrative: "Administrative safeguards",
  physical: "Physical safeguards",
  technical: "Technical safeguards",
  organizational: "Organizational requirements",
  documentation: "Policies, procedures and documentation",
};

export const sourceLabels: Record<ThreatSource, string> = {
  "human-unintentional": "Human, unintentional",
  "human-intentional": "Human, intentional",
  technical: "Technical",
  environmental: "Environmental",
};

export const safeguardStatusLabels: Record<SafeguardStatus, string> = {
  implemented: "Implemented",
  partial: "Partly implemented",
  not_implemented: "Not implemented",
  not_applicable: "Not applicable",
};

export function versionText(version: number): string {
  return `Version ${version}`;
}

export function countText(done: number, total: number): string {
  return `${done} of ${total}`;
}

/** `56 safeguards`, `1 threat`. */
export function nounCount(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

export function safeguardName(safeguard: { standard: string; specification: string | null }): string {
  return safeguard.specification ?? safeguard.standard;
}

/** `Required` or `Addressable`: how the Security Rule treats an implementation specification. */
export function requirementText(safeguard: { required: boolean }): string {
  return safeguard.required ? "Required" : "Addressable";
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
  return `${likelihoodScores[likelihood]} × ${impactScores[impact]}`;
}

/**
 * A threat's row facts: its rating, its band unless it is high (the row's mark says that), and whether its risk is in
 * the register; or why it has no band.
 */
export function threatFacts(rating: ThreatRating | undefined): ReactNode[] {
  if (rating === undefined) return ["Not rated"];
  if (!rating.applicable || rating.likelihood === null || rating.impact === null) return ["Does not apply"];
  const band = ratingBand(rating.likelihood, rating.impact);
  return [
    ratingText(rating.likelihood, rating.impact),
    band !== "high" && `${riskLevels[band]} risk`,
    rating.riskId !== null && "In risk register",
  ];
}

/** `65 safeguards` with no filter, `12 of 65 safeguards` under one. */
export function matchCountText(matches: number, total: number, isFiltered: boolean, one: string, many: string): string {
  return isFiltered ? `${countText(matches, total)} ${total === 1 ? one : many}` : nounCount(total, one, many);
}

/** How far a version got: `9 of 65 safeguards`, `7 of 31 threats`. */
export function progressFacts(version: VersionSummary): string[] {
  return [
    `${countText(version.safeguardsAnswered, version.safeguardsTotal)} safeguards`,
    `${countText(version.threatsRated, version.threatsTotal)} threats`,
  ];
}

/** The date a version reached its state: `Completed 16 Dec 2026` or `Opened 16 Dec 2026`. */
export function versionDateFact(version: VersionSummary): ReactNode {
  return version.completedAt
    ? <>Completed <DateText value={version.completedAt} /></>
    : <>Opened <DateText value={version.openedAt} /></>;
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

export const answerFilterOptions: { value: AnswerFilter; label: string }[] = [
  { value: "all", label: "All answers" },
  { value: "unanswered", label: "Not answered" },
  { value: "gaps", label: "Gaps" },
];

export const ratingFilterOptions: { value: RatingFilter; label: string }[] = [
  { value: "all", label: "All ratings" },
  { value: "unrated", label: "Not rated" },
  { value: "high", label: "High" },
];

export function threatByKey(threats: readonly Threat[], key: string): Threat | undefined {
  return threats.find((threat) => threat.key === key);
}

export function VersionStateText({ state, size }: { state: VersionState; size?: StatusTextSize }) {
  return state === "open"
    ? <StatusMark form="progress" label="Open" size={size} />
    : <StatusMark form="done" label="Completed" size={size} />;
}

/** A threat in the register's high band: the one band a reader must act on. */
export function HighRiskText({ size }: { size?: StatusTextSize }) {
  return <StatusMark form="attention" label={riskLevels.high} size={size} />;
}

/** A threat's band, as the register names it: `High` marked, `Medium` or `Low` as text. */
export function RiskBandText({ band }: { band: RiskLevel }) {
  return band === "high" ? <HighRiskText /> : <>{riskLevels[band]}</>;
}

/**
 * A safeguard's answer. The three implementation answers are states (a badge); a safeguard nobody answered yet, or one
 * that does not apply, is plain text.
 */
export function SafeguardStatusText({ status, size }: { status: SafeguardStatus | null; size?: StatusTextSize }) {
  if (status === null) return <StatusMark form="plain" appearance="plain" label="Not answered" size={size} />;
  const label = safeguardStatusLabels[status];
  if (status === "implemented") return <StatusMark form="done" label={label} size={size} />;
  if (status === "partial") return <StatusMark form="progress" label={label} size={size} />;
  if (status === "not_implemented") return <StatusMark form="attention" label={label} size={size} />;
  return <StatusMark form="plain" appearance="plain" label={label} size={size} />;
}
