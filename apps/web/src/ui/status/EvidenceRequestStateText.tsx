import { evidenceText } from "../../evidence/messages";
import { useTranslation } from "react-i18next";
import type { components } from "../../generated/schema";
import { DISPOSITION_FORMS } from "./DispositionText";
import { lifecycleEntry } from "./LifecycleText";
import { StatusMark } from "./StatusMark";

/** Where an evidence request stands in the register; the server computes it with the evidence-freshness rule. */
export type EvidenceRequestState = "collected" | "due_soon" | "overdue" | "stale" | "not_accepted" | "never_provided";

export const EVIDENCE_REQUEST_STATE_LABELS: Record<EvidenceRequestState, string> = {
  get collected() { return evidenceText("evidence.collected"); },
  get due_soon() { return evidenceText("evidence.dueSoon"); },
  get overdue() { return evidenceText("evidence.overdue"); },
  get stale() { return evidenceText("evidence.stale"); },
  get not_accepted() { return evidenceText("evidence.notAccepted"); },
  get never_provided() { return evidenceText("evidence.neverProvided"); },
};

/**
 * An evidence request's state: `Collected`, `Not accepted yet` and `Never provided` are plain with the freshness marks, `Due soon` is
 * plain with a clock, `Overdue` is late and red like every missed date, `Stale` asks for attention (DESIGN.md 2.2, time state).
 */
export function EvidenceRequestStateText({ state }: { state: EvidenceRequestState }) {
  const { t } = useTranslation("evidence-connectors");
  const label = EVIDENCE_REQUEST_STATE_LABELS[state];
  switch (state) {
    case "collected":
      return <StatusMark form="done" label={label} />;
    case "due_soon":
      return <StatusMark form="plain" icon="clock" label={label} />;
    case "overdue":
      return <StatusMark form="failure" label={label} />;
    case "stale":
      return <StatusMark form="attention" label={label} />;
    case "not_accepted":
    case "never_provided":
      return <StatusMark form="plain" icon="oc:evidenceNeverProvided" label={label} />;
    default:
      return <StatusMark form="plain" label={t("evidence.notAvailable")} />;
  }
}

/**
 * Where the last submission stands with its reviewer (null while it waits for one), as words on a second line under the
 * request's own state.
 */
export function EvidenceReviewStageText({ decision }: { decision: components["schemas"]["ReviewDecision"] | null }) {
  const { label } = decision === "accepted" || decision === "follow_up_requested"
    ? DISPOSITION_FORMS[decision]
    : lifecycleEntry("evidence_request", decision ?? "awaiting_review");
  return <StatusMark form="plain" appearance="plain" label={label} size="supporting" />;
}
