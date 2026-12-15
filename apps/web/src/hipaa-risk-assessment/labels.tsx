import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";
import type { SafeguardFamily, SafeguardStatus, Threat, ThreatRating, ThreatSource, VersionState } from "./transport";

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

/** `4 · Likely`: the number the score multiplies, then its word. */
export function ratingText(rating: number, labels: Record<number, string>): string {
  return `${rating} · ${labels[rating] ?? ""}`;
}

export function versionText(version: number): string {
  return `Version ${version}`;
}

export function countText(done: number, total: number): string {
  return `${done} of ${total}`;
}

export function safeguardName(safeguard: { standard: string; specification: string | null }): string {
  return safeguard.specification ?? safeguard.standard;
}

export function threatScore(rating: ThreatRating | undefined): number | null {
  if (!rating?.applicable || rating.likelihood === null || rating.impact === null) return null;
  return rating.likelihood * rating.impact;
}

export function scoreText(rating: ThreatRating): string {
  return `${rating.likelihood ?? ""} × ${rating.impact ?? ""} = ${threatScore(rating) ?? ""}`;
}

export function threatByKey(threats: readonly Threat[], key: string): Threat | undefined {
  return threats.find((threat) => threat.key === key);
}

export function VersionStateText({ state, size }: { state: VersionState; size?: StatusTextSize }) {
  return state === "open"
    ? <StatusMark form="progress" label="Open" size={size} />
    : <StatusMark form="done" label="Completed" size={size} />;
}

export function SafeguardStatusText({ status, size }: { status: SafeguardStatus | null; size?: StatusTextSize }) {
  if (status === null) return <StatusMark form="plain" label="Not answered" size={size} />;
  const label = safeguardStatusLabels[status];
  if (status === "implemented") return <StatusMark form="done" label={label} size={size} />;
  if (status === "partial") return <StatusMark form="progress" label={label} size={size} />;
  if (status === "not_implemented") return <StatusMark form="attention" label={label} size={size} />;
  return <StatusMark form="plain" label={label} size={size} />;
}
