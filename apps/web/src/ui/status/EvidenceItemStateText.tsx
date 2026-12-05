import { DateText } from "../DateText";
import { DueText } from "./DueText";
import { StatusMark } from "./StatusMark";

/** The state of one evidence item; the server computes it against its clock. */
export type EvidenceItemState = "missing" | "current" | "due_soon" | "stale" | "not_applicable";

/**
 * An evidence item's state as a time state: `Missing` (attention when the item is required),
 * `Current · evidence 3 Dec 2026`, `Due 15 Jan 2027`, `Stale · collected 30 Jun 2026`, `Not applicable`.
 */
export function EvidenceItemStateText({ state, required, evidenceOn, dueOn }: {
  state: EvidenceItemState;
  required: boolean;
  evidenceOn: string | null;
  dueOn: string | null;
}) {
  switch (state) {
    case "missing":
      return required
        ? <StatusMark form="attention" label="Missing" />
        : <StatusMark form="plain" icon="oc:evidenceNeverProvided" label="Missing" />;
    case "current":
      return (
        <StatusMark
          form="plain"
          icon="oc:evidenceCurrent"
          label={<>Current{evidenceOn ? <> · evidence <DateText value={evidenceOn} /></> : null}</>}
        />
      );
    case "due_soon":
      return <DueText date={dueOn} state="due_soon" />;
    case "stale":
      return <DueText date={evidenceOn} state="stale" />;
    case "not_applicable":
      return <StatusMark form="plain" label="Not applicable" />;
    default:
      return <StatusMark form="plain" label="Not available" />;
  }
}
