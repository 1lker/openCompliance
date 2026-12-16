import type { ReactNode } from "react";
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

export const likelihoodLabels: Record<number, string> = {
  1: "Rare",
  2: "Unlikely",
  3: "Possible",
  4: "Likely",
  5: "Almost certain",
};

export const impactLabels: Record<number, string> = {
  1: "Negligible",
  2: "Minor",
  3: "Moderate",
  4: "Major",
  5: "Severe",
};

/** The score from which a threat counts as a high risk: the server's High risks count uses the same rule. */
export const HIGH_RISK_SCORE = 15;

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

export function threatScore(rating: ThreatRating | undefined): number | null {
  if (!rating?.applicable || rating.likelihood === null || rating.impact === null) return null;
  return rating.likelihood * rating.impact;
}

export function isHighScore(score: number | null): boolean {
  return score !== null && score >= HIGH_RISK_SCORE;
}

export function isHighRisk(rating: ThreatRating | undefined): boolean {
  return isHighScore(threatScore(rating));
}

/** `Likely × Major` and the score it makes, the two facts a rated threat shows. */
export function scoreFacts(likelihood: number, impact: number): string[] {
  return [`${likelihoodLabels[likelihood] ?? ""} × ${impactLabels[impact] ?? ""}`, String(likelihood * impact)];
}

/** A threat's row facts: its rating and score and whether its risk is in the register, or why it has no score. */
export function threatFacts(rating: ThreatRating | undefined): ReactNode[] {
  if (rating === undefined) return ["Not rated"];
  if (!rating.applicable || rating.likelihood === null || rating.impact === null) return ["Does not apply"];
  return [...scoreFacts(rating.likelihood, rating.impact), rating.riskId !== null && "In risk register"];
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

/** A threat rated at the high-risk score or above: the one rating a reader must act on. */
export function HighRiskText({ score, size }: { score?: number; size?: StatusTextSize }) {
  return <StatusMark form="attention" label="High" detail={score === undefined ? undefined : String(score)} size={size} />;
}

/** A threat's score, marked High from the high-risk score: `High · 16`, or `8`. */
export function RiskScoreText({ score }: { score: number }) {
  return isHighScore(score) ? <HighRiskText score={score} /> : <>{score}</>;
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
