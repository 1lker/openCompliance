import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { AUDIT_REQUEST_READINESS_FORMS, type AuditRequestReadiness } from "../ui/status/AuditRequestReadinessText";
import { AUDIT_REQUEST_STATE_FORMS, type AuditRequestState } from "../ui/status/AuditRequestStateText";
import { lifecycleEntry, type LifecycleState } from "../ui/status/LifecycleText";
import { POPULATION_COMPLETENESS_FORMS, type PopulationCompleteness, type SampleEvidence } from "../ui/status/PopulationCompletenessText";
import { StatusMark, type StatusTextSize } from "../ui/status/StatusMark";

type Kind = "record" | "policy_acknowledgement" | "follow_up" | "risk_acceptance" | "treatment_item" | "retention" | "finding" | "prowler_verdict";

/** Keep the shared status forms and icons while resolving engagement labels in the active language. */
export function AuditLifecycleText<K extends Kind>({ kind, state, detail, size }: {
  kind: K;
  state: LifecycleState<K>;
  detail?: ReactNode;
  size?: StatusTextSize;
}) {
  const { t } = useTranslation("audit-engagements");
  const entry = lifecycleEntry(kind, state);
  const label = t(`states.${kind}.${state}`, { defaultValue: entry.label });
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} size={size} />
    : <StatusMark form={entry.form} label={label} detail={detail} size={size} />;
}

export function AuditRequestStateText({ state }: { state: AuditRequestState }) {
  const { t } = useTranslation("audit-engagements");
  return <StatusMark form={AUDIT_REQUEST_STATE_FORMS[state].form} label={t(`states.request.${state}`)} />;
}

export function AuditRequestReadinessText({ readiness, size }: { readiness: AuditRequestReadiness; size?: StatusTextSize }) {
  const { t } = useTranslation("audit-engagements");
  return <StatusMark form={AUDIT_REQUEST_READINESS_FORMS[readiness].form} label={t(`states.readiness.${readiness}`)} size={size} />;
}

export function PopulationCompletenessText({ completeness, detail }: { completeness: PopulationCompleteness; detail?: ReactNode }) {
  const { t } = useTranslation("audit-engagements");
  return <StatusMark form={POPULATION_COMPLETENESS_FORMS[completeness].form} label={t(`states.population.${completeness}`)} detail={detail} />;
}

export function SampleEvidenceText({ evidence }: { evidence: SampleEvidence }) {
  const { t } = useTranslation("audit-engagements");
  return <StatusMark form={evidence === "held" ? "done" : "progress"} label={t(`states.sample.${evidence}`)} />;
}
