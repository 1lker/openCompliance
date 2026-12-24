import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { formatCount, formatDateTime } from "../../i18n/incidents-actions-registers";
import type { SavedField } from "../../shared/savedChanges";
import {
  compareIsoInstants, DateTimeField, isoToDraft, parseUtcDateTime, type UtcDateTimeDraft,
} from "../../ui/DateTimeField";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { isValidOptionalText, MAX_TEXT_CHARS, MAX_TITLE_CHARS, trimText } from "../forms/formHelpers";
import { dateValue } from "../forms/savedValues";
import { recordAuthorityReport } from "../transport";
import type { AuthorityReportKind, IncidentDetail, IncidentReportingDuty, ReportingLaw } from "../types";
import { isDateProblem, readMoments, useReportingForm } from "./useReportingForm";
import { isSent, lawName, namedReport } from "./words";

type Draft = {
  submittedAt: UtcDateTimeDraft;
  latestUpdateAt: UtcDateTimeDraft;
  reference: string;
  delayReason: string;
};

type MomentField = "submittedAt" | "latestUpdateAt";

const reportOf = (duty: IncidentReportingDuty | undefined, kind: AuthorityReportKind) => duty?.reports.find(({ report }) => report === kind);

/** The moment a report cannot come before: the report it follows, or else the awareness every deadline starts from. */
function earliest(duty: IncidentReportingDuty | undefined, kind: AuthorityReportKind): string | null {
  const before = kind === "intermediate_report" ? "initial_notification"
    : kind === "progress_report" || (kind === "final_report" && duty?.law === "nis2") ? "incident_notification"
      : kind === "final_report" ? "intermediate_report" : null;
  return (before && reportOf(duty, before)?.submittedAt) ?? duty?.awareAt ?? null;
}

/** Records that a report was sent to the authority, or corrects or takes back what was recorded. */
export function AuthorityReportDrawer({ access, incident: current, law, report: kind, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  incident: IncidentDetail;
  law: ReportingLaw;
  report: AuthorityReportKind;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const dutyOf = (incident: IncidentDetail) => incident.reporting.find((item) => item.law === law);
  const text = (value: string) => value || t("notSet");
  const fields: SavedField<Draft>[] = [
    { key: "submittedAt", label: t("reporting.sentAt"), show: (values) => dateValue(values.submittedAt) },
    { key: "latestUpdateAt", label: t("reporting.latestUpdate"), show: (values) => dateValue(values.latestUpdateAt) },
    { key: "reference", label: t("reporting.reference"), show: (values) => text(values.reference) },
    { key: "delayReason", label: t("reasonForDelay"), show: (values) => text(values.delayReason) },
  ];
  const form = useReportingForm<Draft, MomentField>({
    access,
    current,
    read: (incident) => {
      const saved = reportOf(dutyOf(incident), kind);
      return {
        submittedAt: isoToDraft(saved?.submittedAt),
        latestUpdateAt: isoToDraft(saved?.latestUpdateAt),
        reference: saved?.reference ?? "",
        delayReason: saved?.delayReason ?? "",
      };
    },
    fields,
    onSaved,
    onAccessChange,
  });
  const [problem, setProblem] = useState<FieldProblem<"delayReason" | "reference"> | null>(null);
  const { draft, write } = form;
  const duty = dutyOf(form.incident);
  const saved = reportOf(duty, kind);
  const wasSent = saved !== undefined && isSent(saved);
  const name = namedReport(law, kind);
  const sentAt = parseUtcDateTime(draft.submittedAt, "", false);
  const dueAt = saved?.dueAt;
  const isLate = Boolean(dueAt) && sentAt.kind === "valid" && compareIsoInstants(sentAt.iso, dueAt ?? "") > 0;

  function submit() {
    if (write.busy) return;
    const moments = readMoments<MomentField>([
      { field: "submittedAt", label: t("reporting.sentAt"), draft: draft.submittedAt, isRequired: true, notBefore: earliest(duty, kind) },
      {
        field: "latestUpdateAt", label: t("reporting.latestUpdate"), draft: draft.latestUpdateAt, isRequired: false,
        notBefore: sentAt.kind === "valid" ? sentAt.iso : null,
      },
    ]);
    if (isDateProblem(moments)) return form.refuse(moments);
    if (isLate && duty?.delayReasonRequired && !trimText(draft.delayReason)) {
      setProblem({ field: "delayReason", message: t("reporting.delayReasonNeeded", { law: lawName(law) }) });
      return form.refuse(null);
    }
    if (!isValidOptionalText(draft.reference, MAX_TITLE_CHARS)) {
      setProblem({ field: "reference", message: t("useUpToCharacters", { limit: formatCount(MAX_TITLE_CHARS) }) });
      return form.refuse(null);
    }
    form.save(
      (read, requestId, signal) => recordAuthorityReport(access, read, requestId, { law, report: kind }, {
        submittedAt: moments.submittedAt ?? null,
        latestUpdateAt: moments.latestUpdateAt ?? null,
        reference: trimText(draft.reference) || null,
        delayReason: isLate ? trimText(draft.delayReason) || null : null,
      }, signal),
      t("reporting.reportSaved", { report: name }),
    );
  }

  function takeBack() {
    form.save(
      (read, requestId, signal) => recordAuthorityReport(access, read, requestId, { law, report: kind }, { submittedAt: null }, signal),
      t("reporting.reportTakenBack", { report: name }),
    );
  }

  return (
    <FormDrawer
      isOpen
      title={name}
      subtitle={`${form.incident.reference} · ${form.incident.title}`}
      cancelLabel={t("cancel")}
      submitLabel={wasSent ? t("reporting.saveReport") : t("reporting.recordAsSent")}
      secondaryActions={wasSent
        ? <Button label={t("reporting.takeBack")} variant="secondary" isDisabled={write.busy} onClick={takeBack} />
        : undefined}
      isSubmitting={write.busy}
      isDirty={form.isDirty}
      error={write.error || undefined}
      formRef={form.formRef}
      onClose={onClose}
      onSubmit={submit}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} lastChange={{ by: form.incident.updatedBy }} />}
      <DateTimeField
        label={t("reporting.sentAt")}
        description={dueAt ? t("reporting.deadlineIs", { date: formatDateTime(dueAt) }) : undefined}
        value={draft.submittedAt}
        onChange={(submittedAt) => form.patch({ submittedAt })}
        isDisabled={write.busy}
        error={form.dateError("submittedAt")}
      />
      {isLate && (
        <TextArea
          label={t("reasonForDelay")}
          value={draft.delayReason}
          onChange={(delayReason) => { form.patch({ delayReason }); setProblem(null); }}
          rows={3}
          maxLength={MAX_TEXT_CHARS}
          isOptional={!duty?.delayReasonRequired}
          isDisabled={write.busy}
          status={fieldStatus(problem, "delayReason")}
        />
      )}
      <TextInput
        label={t("reporting.reference")}
        labelTooltip={t("reporting.referenceMeans")}
        value={draft.reference}
        onChange={(reference) => { form.patch({ reference }); setProblem(null); }}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "reference")}
      />
      {kind === "intermediate_report" && (
        <DateTimeField
          label={t("reporting.latestUpdate")}
          description={t("reporting.latestUpdateMeans")}
          value={draft.latestUpdateAt}
          onChange={(latestUpdateAt) => form.patch({ latestUpdateAt })}
          isOptional
          isDisabled={write.busy}
          error={form.dateError("latestUpdateAt")}
        />
      )}
    </FormDrawer>
  );
}
