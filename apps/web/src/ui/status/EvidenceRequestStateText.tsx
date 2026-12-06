import { StatusMark } from "./StatusMark";

/** Where an evidence request stands in the register; the server computes it with the evidence-freshness rule. */
export type EvidenceRequestState = "collected" | "due_soon" | "overdue" | "stale" | "never_provided";

export const EVIDENCE_REQUEST_STATE_LABELS: Record<EvidenceRequestState, string> = {
  collected: "Collected",
  due_soon: "Due soon",
  overdue: "Overdue",
  stale: "Stale",
  never_provided: "Never provided",
};

/**
 * An evidence request's state: `Collected` and `Never provided` are plain with the freshness marks, `Due soon` is
 * plain with a clock, `Overdue` and `Stale` ask for attention (DESIGN.md 2.2, time state).
 */
export function EvidenceRequestStateText({ state }: { state: EvidenceRequestState }) {
  const label = EVIDENCE_REQUEST_STATE_LABELS[state];
  switch (state) {
    case "collected":
      return <StatusMark form="plain" icon="oc:evidenceCurrent" label={label} />;
    case "due_soon":
      return <StatusMark form="plain" icon="clock" label={label} />;
    case "overdue":
    case "stale":
      return <StatusMark form="attention" label={label} />;
    case "never_provided":
      return <StatusMark form="plain" icon="oc:evidenceNeverProvided" label={label} />;
    default:
      return <StatusMark form="plain" label="Not available" />;
  }
}
