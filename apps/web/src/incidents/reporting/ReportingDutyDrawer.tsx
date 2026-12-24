import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import type { SavedField } from "../../shared/savedChanges";
import { DateTimeField, isoToDraft, type UtcDateTimeDraft } from "../../ui/DateTimeField";
import { useMissingInput } from "../../ui/forms/useMissingInput";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { MAX_TEXT_CHARS, trimText } from "../forms/formHelpers";
import { dateValue } from "../forms/savedValues";
import { decideIncidentReporting } from "../transport";
import { REPORTING_DECISIONS, type IncidentDetail, type ReportingDecision, type ReportingLaw } from "../types";
import { isDateProblem, readMoments, useReportingForm } from "./useReportingForm";
import { lawName } from "./words";

type Draft = {
  decision: ReportingDecision | "";
  awareAt: UtcDateTimeDraft;
  classifiedAt: UtcDateTimeDraft;
  handledAt: UtcDateTimeDraft;
  trustService: boolean;
  reason: string;
};

type MomentField = "awareAt" | "classifiedAt" | "handledAt";

function readDraft(incident: IncidentDetail, law: ReportingLaw): Draft {
  const duty = incident.reporting.find((item) => item.law === law);
  // A first decision starts from the awareness already recorded for this incident, where there is one.
  const recorded = incident.reporting.find((item) => item.awareAt)?.awareAt ?? incident.breachAssessment?.awareAt;
  return {
    decision: duty?.decision ?? "",
    awareAt: isoToDraft(duty?.decision ? duty.awareAt : recorded),
    classifiedAt: isoToDraft(duty?.classifiedAt),
    handledAt: isoToDraft(duty?.handledAt),
    trustService: duty?.trustService ?? false,
    reason: duty?.reason ?? "",
  };
}

/** Records a person's decision whether a law's reporting applies to the incident, and the moments its deadlines count from. */
export function ReportingDutyDrawer({ access, incident: current, law, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  incident: IncidentDetail;
  law: ReportingLaw;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const name = lawName(law);
  const fields: SavedField<Draft>[] = [
    { key: "decision", label: t("reporting.doesItApply", { law: name }), show: ({ decision }) => (decision ? t(`reporting.decision.${decision}`) : t("notSet")) },
    { key: "awareAt", label: t("reporting.becameAware"), show: (values) => dateValue(values.awareAt) },
    { key: "classifiedAt", label: t("reporting.classified"), show: (values) => dateValue(values.classifiedAt) },
    { key: "handledAt", label: t("reporting.handled"), show: (values) => dateValue(values.handledAt) },
    { key: "trustService", label: t("reporting.trustService"), show: (values) => t(values.trustService ? "reporting.yes" : "reporting.no") },
    { key: "reason", label: t("reasoning"), show: (values) => values.reason || t("notSet") },
  ];
  const form = useReportingForm<Draft, MomentField>({
    access, current, read: (incident) => readDraft(incident, law), fields, onSaved, onAccessChange,
  });
  const { draft, write } = form;
  const { showMissing, missingStatus } = useMissingInput<"decision">(
    draft.decision ? null : ["decision", t("reporting.chooseFirst", { law: name })],
  );
  const applies = draft.decision === "applies";
  // Only an incident that was still ongoing at its progress report counts from the end of handling.
  const duty = form.incident.reporting.find((item) => item.law === law);
  const isHandledAsked = Boolean(duty?.handledAt) || Boolean(duty?.reports.some((item) => item.report === "progress_report"));

  function submit() {
    if (write.busy || !draft.decision) return;
    const { decision } = draft;
    // The moments count only while the duty applies, so a decision against it saves none.
    const aware = applies
      ? readMoments<MomentField>([{ field: "awareAt", label: t("reporting.becameAware"), draft: draft.awareAt, isRequired: true }])
      : {};
    if (isDateProblem(aware)) return form.refuse(aware);
    const later = applies
      ? readMoments<MomentField>([law === "dora"
        ? { field: "classifiedAt", label: t("reporting.classified"), draft: draft.classifiedAt, isRequired: true, notBefore: aware.awareAt }
        : { field: "handledAt", label: t("reporting.handled"), draft: draft.handledAt, isRequired: false, notBefore: aware.awareAt }])
      : {};
    if (isDateProblem(later)) return form.refuse(later);
    form.save(
      (read, requestId, signal) => decideIncidentReporting(access, read, requestId, law, {
        decision,
        reason: trimText(draft.reason) || null,
        awareAt: aware.awareAt ?? null,
        classifiedAt: later.classifiedAt ?? null,
        handledAt: later.handledAt ?? null,
        trustService: applies && law === "nis2" && draft.trustService,
      }, signal),
      t("reporting.decisionSaved", { law: name }),
    );
  }

  return (
    <FormDrawer
      isOpen
      title={t("reporting.countReports", { law: name })}
      subtitle={`${form.incident.reference} · ${form.incident.title}`}
      cancelLabel={t("cancel")}
      submitLabel={t("reporting.saveDecision")}
      onMissing={showMissing}
      isSubmitting={write.busy}
      isDirty={form.isDirty}
      error={write.error || undefined}
      formRef={form.formRef}
      onClose={onClose}
      onSubmit={submit}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} lastChange={{ by: form.incident.updatedBy }} />}
      <RadioList
        label={t("reporting.doesItApply", { law: name })}
        labelTooltip={t(`reporting.whenItApplies.${law}`)}
        value={draft.decision}
        onChange={(value) => {
          const decision = REPORTING_DECISIONS.find((item) => item === value);
          if (decision) form.patch({ decision });
        }}
        isDisabled={write.busy}
        status={missingStatus("decision")}
      >
        {REPORTING_DECISIONS.map((decision) => (
          <RadioListItem key={decision} value={decision} label={t(`reporting.decision.${decision}`)} />
        ))}
      </RadioList>
      {applies && (
        <DateTimeField
          label={t("reporting.becameAware")}
          description={law === "nis2" ? t("reporting.awareMeans") : undefined}
          value={draft.awareAt}
          onChange={(awareAt) => form.patch({ awareAt })}
          isDisabled={write.busy}
          error={form.dateError("awareAt")}
        />
      )}
      {applies && law === "dora" && (
        <DateTimeField
          label={t("reporting.classified")}
          value={draft.classifiedAt}
          onChange={(classifiedAt) => form.patch({ classifiedAt })}
          isDisabled={write.busy}
          error={form.dateError("classifiedAt")}
        />
      )}
      {applies && law === "nis2" && (
        <>
          <CheckboxInput
            label={t("reporting.trustService")}
            description={t("reporting.trustServiceMeans")}
            value={draft.trustService}
            onChange={(trustService) => form.patch({ trustService })}
            isDisabled={write.busy}
          />
          {isHandledAsked && (
            <DateTimeField
              label={t("reporting.handled")}
              description={t("reporting.handledMeans")}
              value={draft.handledAt}
              onChange={(handledAt) => form.patch({ handledAt })}
              isOptional
              isDisabled={write.busy}
              error={form.dateError("handledAt")}
            />
          )}
        </>
      )}
      {draft.decision && (
        <TextArea
          label={t("reasoning")}
          value={draft.reason}
          onChange={(reason) => form.patch({ reason })}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isOptional
          isDisabled={write.busy}
        />
      )}
    </FormDrawer>
  );
}
