import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { RetryButton } from "../privacy/PrivacyFeedback";
import {
  ActivityPersonPicker,
  DpiaApproverPicker,
  DpiaRisksPicker,
  SecurityMeasureControlsPicker,
  useDpiaApprovers,
} from "../processing-activities/ProcessingActivityLinksPicker";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { MissingNote, useMissingInput, type MissingInput } from "../ui/forms/useMissingInput";
import { FormSection } from "../ui/forms/FormSection";
import { ActionLink, PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { type Fields, type Harm, type Kind, type Version, useOptions, useSaveAssessment } from "./queries";

export const mechanisms = ["adequacy", "scc", "bcr", "derogation"];
const ratings = ["low", "medium", "high"];
const workflows = ["draft", "in_review", "approved", "needs_update"];
/** A harm as it is filled in: its ratings start empty, so that no rating is saved that nobody chose. */
type DraftHarm = Omit<Harm, "likelihood" | "severity"> & {
  likelihood: Harm["likelihood"] | null;
  severity: Harm["severity"] | null;
};
type DraftFields = Omit<Fields, "harms"> & { harms?: DraftHarm[] };
const isRated = (harm: DraftHarm): harm is Harm => harm.likelihood !== null && harm.severity !== null;
const blankHarm = (): DraftHarm => ({
  harm: "",
  likelihood: null,
  severity: null,
  measures: "",
  riskIds: [],
  controlIds: [],
});

type Props = {
  access: WorkspaceAccess;
  kind: Kind;
  previous?: Version;
  /** Opened from the activity as its unfinished DPIA, so the form is named after that. */
  continuesDraft?: boolean;
  close: () => void;
  saved: (id: string) => void;
};

export default function AssessmentForm({ access, kind, previous, continuesDraft, close, saved }: Props) {
  const { t, i18n } = useTranslation("privacy");
  const { onAccessChange } = useWorkspaceRoute();
  const options = useOptions(access, true);
  const save = useSaveAssessment(access, kind);
  const toast = useActionToast();
  const transfer = kind === "transfer";
  const [draft, setDraft] = useState<DraftFields>(() => ({
    description: "",
    ownerId: access.memberId,
    ...previous?.fields,
    status: "draft",
    approvalDate: null,
    singleOperator: false,
    // Whoever edits a version that names them as approver asks somebody else, because nobody approves their own.
    approverId: previous?.fields.approverId === access.memberId ? null : previous?.fields.approverId,
    mechanism: mechanisms.includes(previous?.fields.mechanism ?? "") ? previous?.fields.mechanism : null,
  }));
  const [activities, setActivities] = useState(previous?.activityIds ?? []);
  const [vendor, setVendor] = useState(previous?.vendorId ?? "");
  const [error, setError] = useState("");
  const [dirty, setDirty] = useState(false);
  const retry = useRef({ body: "", id: "" });
  const approvers = useDpiaApprovers(access, true, onAccessChange);
  const solo = approvers.ready && !approvers.hasOtherOperators;
  const signed = draft.status === "approved";
  // In review with an approver: they get it as it is, so it must be complete.
  const sending = draft.status === "in_review" && Boolean(draft.approverId);
  const isComplete = signed || sending;
  const harms = draft.harms ?? [];
  const data = options.data;
  const existingDpia = !transfer && !previous && activities[0] ? data?.primaryDpias[activities[0]] : undefined;
  const countryNames = new Intl.DisplayNames([i18n.language], { type: "region" });
  const choices = (values: string[]) => values.map((value) => ({ value, label: t(`assessment.${value}`) }));
  const names = (values: { id: string; name: string }[]) =>
    values.map(({ id, name }) => ({ value: id, label: name }));
  const patch = (change: Partial<DraftFields>) => {
    setDraft({ ...draft, ...change });
    setDirty(true);
    setError("");
  };
  const update = (index: number, change: Partial<DraftHarm>) =>
    patch({ harms: harms.map((item, i) => (index === i ? { ...item, ...change } : item)) });
  const picker = { access, onAuthFailure: onAccessChange };
  /** The first field, in the order the form shows them, that this version still needs. */
  function missingField(): MissingInput<string> | null {
    const fillIn = (key: string, label = key): MissingInput<string> =>
      [key, t("common:field.fillIn", { name: t(`assessment.${label}`) })];
    const blank = (key: keyof Fields) => !String(draft[key] ?? "").trim();
    // Only a version somebody approves needs the rest of its fields.
    const incomplete = (...keys: (keyof Fields)[]) => (isComplete ? keys.find(blank) : undefined);
    if (blank("description")) return fillIn("description");
    if (!activities.length) return fillIn("activity");
    if (transfer && !vendor) return fillIn("vendor");
    if (!draft.ownerId) return fillIn("owner");
    if (transfer) {
      const party = incomplete("exporter", "importer") ?? (["destination", "mechanism"] as const).find(blank)
        ?? incomplete("categories", "law", "measures", "conclusion");
      if (party) return fillIn(party);
    } else {
      const purpose = incomplete("purposes", "necessity");
      if (purpose) return fillIn(purpose);
      for (const [index, item] of harms.entries()) {
        if (!item.harm.trim()) return fillIn(`harm${index}`, "harm");
        if (!item.likelihood) return fillIn(`likelihood${index}`, "likelihood");
        if (!item.severity) return fillIn(`severity${index}`, "severity");
        if (!item.measures.trim()) return fillIn(`response${index}`, "response");
      }
      if (isComplete && !harms.length) return ["harms", t("assessment.riskRequired")];
      if (incomplete("measures")) return fillIn("measures");
      if (isComplete && draft.priorConsultation == null) return fillIn("priorConsultation");
    }
    const review = incomplete("residualRisk", "outcome");
    if (review) return fillIn(review);
    if (signed && !draft.singleOperator) return ["singleOperator", t("assessment.approveAloneRequired")];
    if (signed && blank("approvalDate")) return fillIn("approvalDate");
    return incomplete("reviewDate") ? fillIn("reviewDate") : null;
  }
  const missing = data && !existingDpia ? missingField() : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  const field = (key: keyof Fields, optional = false, help = false) => {
    const value = String(draft[key] ?? "");
    const props = {
      label: t(`assessment.${key}`),
      isOptional: optional || (!isComplete && key !== "description"),
      description: help ? t(`assessment.${key}Help`) : undefined,
      value,
      onChange: (v: string) => patch({ [key]: v || null }),
      status: missingStatus(key),
    };
    return key === "exporter" || key === "importer" ? <TextInput {...props} /> : <TextArea {...props} rows={3} />;
  };

  async function submit() {
    if (save.isPending || !data || existingDpia || missing) return;
    const fields = {
      ...draft,
      harms: draft.harms?.filter(isRated),
      approverId: signed ? access.memberId : draft.approverId || null,
      approvalDate: signed ? draft.approvalDate || null : null,
      reviewDate: draft.reviewDate || null,
      singleOperator: signed && Boolean(draft.singleOperator),
    };
    const input = {
      fields,
      activityIds: activities,
      vendorId: vendor || null,
      vendorRevision: data.vendors.find((v) => v.id === vendor)?.revision,
      previousId: previous?.id,
    };
    const body = JSON.stringify(input);
    if (body !== retry.current.body) retry.current = { body, id: createRequestId("assessment") };
    try {
      const id = await save.mutateAsync({ ...input, requestId: retry.current.id });
      toast.done(t(sending ? "approval.sent" : "assessment.saved"));
      saved(id);
    } catch (e) {
      if (e instanceof ApiError && e.code === "dpia_already_exists") {
        // Another operator may have started this activity's DPIA while the drawer was open.
        await options.refetch();
        setError(t("assessment.exists"));
        return;
      }
      setError(
        t(
          e instanceof ApiError && e.code === "dpia_not_required"
            ? "assessment.screenFirst"
            : e instanceof ApiError && e.code === "independent_approver_required"
              ? "processing.errors.independent_approver_required"
            : e instanceof ApiError && e.status === 409
              ? "assessment.stale"
              : "assessment.failed",
        ),
      );
    }
  }

  return (
    <FormDrawer
      isOpen
      size="wide"
      title={continuesDraft ? t("processing.continueDpiaDraft") : previous ? t("assessment.edit") : t(`assessment.new_${kind}`)}
      isDirty={dirty}
      isSubmitting={save.isPending}
      isSubmitDisabled={!data || options.isError || Boolean(existingDpia)}
      onClose={close}
      onMissing={showMissing}
      onSubmit={() => void submit()}
      error={existingDpia ? undefined : error || undefined}
      cancelLabel={t("actions.cancel")}
      submitLabel={t(sending ? "approval.send" : "assessment.save")}
    >
      {options.isError ? (
        <PageFailure
          kind="load"
          title={t("assessment.load")}
          action={<RetryButton onClick={() => void options.refetch()} />}
        />
      ) : !data ? (
        <RegionSkeleton label={t("assessment.loading")} rows={4} />
      ) : (
        <>
          <FormSection title={t("assessment.scope")}>
            {field("description", false, true)}
            <Selector
              hasClear
              label={t("assessment.activity")}
              labelTooltip={transfer ? undefined : t("assessment.primaryHelp")}
              status={existingDpia ? { type: "error", message: t("assessment.exists") } : missingStatus("activity")}
              hasSearch
              options={names(data.activities)}
              value={activities[0] ?? null}
              isDisabled={Boolean(previous && !transfer)}
              onChange={(v) => {
                setError("");
                setActivities(v ? [v, ...activities.slice(1).filter((id) => id !== v)] : []);
                setDirty(true);
              }}
            />
            {existingDpia && (
              <ActionLink
                isFlush
                label={t("assessment.openExisting")}
                href={workspaceHref("dpias", { record: existingDpia })}
              />
            )}
            {!transfer ? (
              <MultiSelector
                label={t("assessment.additional")}
                triggerDisplay="labels"
                isOptional
                hasSearch
                options={names(data.activities.filter((a) => a.id !== activities[0]))}
                isDisabled={!activities[0]}
                value={activities.slice(1)}
                onChange={(ids) => {
                  setActivities([...activities.slice(0, 1), ...ids]);
                  setDirty(true);
                }}
              />
            ) : (
              <Selector
                hasClear
                label={t("assessment.vendor")}
                value={vendor || null}
                options={names(data.vendors)}
                hasSearch
                isDisabled={Boolean(previous)}
                status={missingStatus("vendor")}
                onChange={(v) => {
                  setVendor(v ?? "");
                  patch({ importer: data.vendors.find((row) => row.id === v)?.name });
                }}
              />
            )}
            <ActivityPersonPicker
              {...picker}
              label={t("assessment.owner")}
              isRequired
              status={missingStatus("owner")}
              value={draft.ownerId}
              onChange={(ownerId) => patch({ ownerId })}
            />
            <Selector
              label={t("assessment.status")}
              labelTooltip={t("assessment.statusHelp")}
              options={choices(solo ? workflows : workflows.filter((state) => state !== "approved"))}
              value={draft.status}
              onChange={(status) => patch({ status: status as Fields["status"] })}
            />
          </FormSection>
          {transfer ? (
            <>
              <FormSection title={t("assessment.parties")}>
                {field("exporter")}
                {field("importer")}
                <Selector
                  hasClear
                  label={t("assessment.destination")}
                  hasSearch
                  value={draft.destination ?? null}
                  status={missingStatus("destination")}
                  options={data.destinations.map((value) => ({ value, label: countryNames.of(value) ?? value }))}
                  onChange={(destination) => patch({ destination })}
                />
                <Selector
                  hasClear
                  label={t("assessment.mechanism")}
                  options={choices(mechanisms)}
                  value={draft.mechanism ?? null}
                  status={missingStatus("mechanism")}
                  labelTooltip={previous?.legacy ? (previous.fields.mechanism ?? undefined) : undefined}
                  onChange={(mechanism) => patch({ mechanism })}
                />
                {field("categories")}
                {field("law", false, true)}
              </FormSection>
              <FormSection title={t("assessment.supplementary")}>
                {field("technical", true)}
                {field("contractual", true)}
                {field("organisational", true)}
                {field("measures")}
                {field("conclusion")}
              </FormSection>
            </>
          ) : (
            <>
              <FormSection title={t("assessment.processing")}>
                {field("purposes")}
                {field("necessity", false, true)}
                <DpiaRisksPicker
                  {...picker}
                  isOptional
                  value={draft.riskIds ?? []}
                  onChange={(riskIds) => patch({ riskIds })}
                />
              </FormSection>
              {harms.map((h, index) => (
                <FormSection key={index} title={t("assessment.riskNumber", { number: index + 1 })}>
                  <TextArea
                    label={t("assessment.harm")}
                    value={h.harm}
                    status={missingStatus(`harm${index}`)}
                    onChange={(harm) => update(index, { harm })}
                  />
                  {(["likelihood", "severity"] as const).map((key) => (
                    <Selector
                      key={key}
                      label={t(`assessment.${key}`)}
                      options={choices(ratings)}
                      value={h[key] ?? ""}
                      status={missingStatus(`${key}${index}`)}
                      onChange={(value) => update(index, { [key]: value })}
                    />
                  ))}
                  <TextArea
                    label={t("assessment.response")}
                    value={h.measures}
                    status={missingStatus(`response${index}`)}
                    onChange={(measures) => update(index, { measures })}
                  />
                  <DpiaRisksPicker
                    {...picker}
                    isOptional
                    value={h.riskIds}
                    onChange={(riskIds) => update(index, { riskIds })}
                  />
                  <SecurityMeasureControlsPicker
                    {...picker}
                    isOptional
                    value={h.controlIds}
                    onChange={(controlIds) => update(index, { controlIds })}
                  />
                  <Button
                    variant="secondary"
                    label={t("assessment.remove")}
                    onClick={() => patch({ harms: harms.filter((_, i) => i !== index) })}
                  />
                </FormSection>
              ))}
              <FormSection title={t("assessment.mitigation")}>
                <Button
                  variant="secondary"
                  label={t("assessment.add")}
                  onClick={() => patch({ harms: [...harms, blankHarm()] })}
                />
                <MissingNote status={missingStatus("harms")} />
                {field("measures")}
              </FormSection>
              <FormSection title={t("assessment.consultation")}>
                {field("dpoAdvice", true)}
                {field("subjectViews", true)}
                <Selector
                  hasClear
                  label={t("assessment.priorConsultation")}
                  isOptional={!isComplete}
                  status={missingStatus("priorConsultation")}
                  options={choices(["yes", "no"])}
                  value={draft.priorConsultation == null ? null : draft.priorConsultation ? "yes" : "no"}
                  onChange={(v) => patch({ priorConsultation: v == null ? null : v === "yes" })}
                />
              </FormSection>
            </>
          )}
          <FormSection title={t("assessment.review")}>
            {field("residualRisk", false, true)}
            <Selector
              hasClear
              label={t("assessment.outcome")}
              isOptional={!isComplete}
              value={draft.outcome ?? null}
              status={missingStatus("outcome")}
              options={choices(
                transfer
                  ? ["proceed", "suspend"]
                  : ["approved", "approved_with_measures", "consult_authority", "rejected"],
              )}
              onChange={(outcome) => patch({ outcome })}
            />
            {signed ? (
              <CheckboxInput
                label={t("processing.approveAlone")}
                description={t("processing.approveAloneHint")}
                value={draft.singleOperator ?? false}
                status={missingStatus("singleOperator")}
                onChange={(singleOperator) => patch({ singleOperator })}
              />
            ) : (
              <DpiaApproverPicker
                approvers={approvers}
                label={t(sending ? "assessment.approver" : "assessment.proposedApprover")}
                description={draft.status === "in_review" ? t("approval.sendHint") : undefined}
                isOptional
                value={draft.approverId ?? ""}
                onChange={(approverId) => patch({ approverId })}
              />
            )}
            {signed && (
              <DateField
                label={t("assessment.approvalDate")}
                value={toDateValue(draft.approvalDate ?? "")}
                status={missingStatus("approvalDate")}
                onChange={(approvalDate) => patch({ approvalDate })}
              />
            )}
            <DateField
              label={t("assessment.reviewDate")}
              isOptional={!isComplete}
              value={toDateValue(draft.reviewDate ?? "")}
              status={missingStatus("reviewDate")}
              onChange={(reviewDate) => patch({ reviewDate })}
            />
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}
