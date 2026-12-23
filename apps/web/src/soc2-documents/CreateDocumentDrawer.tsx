import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { dayBefore } from "../audit-engagements/helpers";
import type { ApiError } from "../shared/apiError";
import { useServerError } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { kindHints, kindLabels, reportTypeLabels } from "./labels";
import DetailsFields, { detailProblems, detailsFor, EMPTY_DETAILS, type DetailProblems } from "./DetailsFields";
import { soc2AuditsQuery } from "./queries";
import { createSoc2Document, KINDS, type Soc2Document, type Soc2DocumentKind, type Soc2ReportType } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

/** The audit choice that starts a document without one. */
const NO_AUDIT = "none";

function todayIso(): string {
  return new Date().toISOString().slice(0, 10);
}

/**
 * DESIGN.md pattern 2 (create form): what to write, the SOC 2 audit it belongs to, and the report's facts. Choosing
 * the audit fills its period and firm in; whatever stays empty becomes a marked gap in the draft.
 */
export default function CreateDocumentDrawer({ access, onClose, onCreated, onAccessChange }: {
  access: WorkspaceAccess;
  onClose: () => void;
  onCreated: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  const initialDetails = { ...EMPTY_DETAILS, companyName: access.workspaceName ?? null };
  const [kind, setKind] = useState<Soc2DocumentKind>("system_description");
  const [auditId, setAuditId] = useState(NO_AUDIT);
  const [chosenType, setChosenType] = useState<Soc2ReportType>("type2");
  const [details, setDetails] = useState(initialDetails);
  const [touched, setTouched] = useState(false);
  const [problems, setProblems] = useState<DetailProblems>({});
  const audits = useQuery(soc2AuditsQuery(access));
  const write = useDocumentWrite({ onSaved: onCreated, onAccessChange });
  const serverError = useServerError(write.error, problems);

  // A bridge letter follows a report over a period, so only those audits can start one.
  const choices = (audits.data ?? []).filter((audit) => kind !== "bridge_letter" || audit.assuranceType === "soc2_type2");
  const audit = choices.find(({ id }) => id === auditId);
  const reportType: Soc2ReportType = kind === "bridge_letter" ? "type2"
    : audit ? (audit.assuranceType === "soc2_type1" ? "type1" : "type2") : chosenType;

  function chooseAudit(id: string) {
    setAuditId(id);
    setTouched(true);
    setProblems({});
    const chosen = choices.find((item) => item.id === id);
    if (!chosen) return;
    const isPoint = chosen.assuranceType === "soc2_type1";
    setDetails((current) => ({
      ...current,
      auditorFirm: chosen.auditorFirm ?? current.auditorFirm,
      asOf: isPoint ? chosen.asOfOn ?? chosen.periodFrom : null,
      periodFrom: isPoint ? null : chosen.periodFrom,
      periodThrough: isPoint ? null : dayBefore(chosen.periodUntil),
    }));
  }

  function submit() {
    const sent = detailsFor(kind, reportType, details);
    const found = detailProblems(sent, todayIso());
    setProblems(found);
    if (Object.keys(found).length > 0) return;
    serverError.submitted();
    const input = { kind, reportType, engagementId: audit?.id ?? null, details: sent };
    write.run(input, (requestId, signal) => createSoc2Document(access, input, requestId, signal));
  }

  return (
    <FormDrawer
      title={t("create.title")}
      size="wide"
      onClose={() => { if (!write.busy) onClose(); }}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("create.submit")}
      isSubmitting={write.busy}
      isDirty={touched}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title={t("create.document")}>
        <RadioList label={t("create.kind")} value={kind} isDisabled={write.busy}
          onChange={(value) => {
            setKind(value as Soc2DocumentKind);
            setTouched(true);
            setProblems({});
          }}>
          {KINDS.map((item) => (
            <RadioListItem key={item} value={item} label={kindLabels[item]} description={kindHints[item]} align="first-line" />
          ))}
        </RadioList>
        <Selector
          label={t("create.audit")}
          labelTooltip={t("create.auditHint")}
          options={[
            { value: NO_AUDIT, label: audits.isPending ? t("create.auditsLoading") : t("create.noAudit") },
            ...choices.map((item) => ({ value: item.id, label: item.title })),
          ]}
          value={audit?.id ?? NO_AUDIT}
          onChange={(value) => chooseAudit(value ?? NO_AUDIT)}
          isDisabled={write.busy || audits.isPending}
          status={audits.isError ? { type: "warning", message: t("create.auditsFailed") } : undefined}
        />
        {kind !== "bridge_letter" && !audit && (
          <Selector
            label={t("reportType.label")}
            options={(["type1", "type2"] as const).map((value) => ({ value, label: reportTypeLabels[value] }))}
            value={chosenType}
            onChange={(value) => {
              setChosenType(value === "type1" ? "type1" : "type2");
              setTouched(true);
              setProblems({});
            }}
            isDisabled={write.busy}
          />
        )}
      </FormSection>
      <DetailsFields kind={kind} reportType={reportType} details={details} problems={problems} isDisabled={write.busy}
        onChange={(next) => {
          setDetails((current) => ({ ...current, ...next }));
          setTouched(true);
          setProblems({});
        }} />
    </FormDrawer>
  );
}
