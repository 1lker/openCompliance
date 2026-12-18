import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  upsertRiskAssessmentMethod,
  type RiskAssessmentMethod,
} from "./transport";
import { Notice } from "../ui/states";

export default function RiskMethodDrawer({
  access,
  existing,
  onSaved,
  onReload,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: RiskAssessmentMethod | null;
  onSaved: (method: RiskAssessmentMethod) => void;
  onReload: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const initialRef = useRef({
    title: existing?.title ?? "",
    likelihoodLow: existing?.likelihoodCriteria.low ?? "",
    likelihoodMedium: existing?.likelihoodCriteria.medium ?? "",
    likelihoodHigh: existing?.likelihoodCriteria.high ?? "",
    impactLow: existing?.impactCriteria.low ?? "",
    impactMedium: existing?.impactCriteria.medium ?? "",
    impactHigh: existing?.impactCriteria.high ?? "",
    ratingMatrixNote: existing?.ratingMatrixNote ?? "",
    acceptanceCriteria: existing?.acceptanceCriteria ?? "",
    reviewCadenceNote: existing?.reviewCadenceNote ?? "",
  });

  const [title, setTitle] = useState(initialRef.current.title);
  const [likelihoodLow, setLikelihoodLow] = useState(initialRef.current.likelihoodLow);
  const [likelihoodMedium, setLikelihoodMedium] = useState(initialRef.current.likelihoodMedium);
  const [likelihoodHigh, setLikelihoodHigh] = useState(initialRef.current.likelihoodHigh);
  const [impactLow, setImpactLow] = useState(initialRef.current.impactLow);
  const [impactMedium, setImpactMedium] = useState(initialRef.current.impactMedium);
  const [impactHigh, setImpactHigh] = useState(initialRef.current.impactHigh);
  const [ratingMatrixNote, setRatingMatrixNote] = useState(initialRef.current.ratingMatrixNote);
  const [acceptanceCriteria, setAcceptanceCriteria] = useState(initialRef.current.acceptanceCriteria);
  const [reviewCadenceNote, setReviewCadenceNote] = useState(initialRef.current.reviewCadenceNote);

  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [revisionConflict, setRevisionConflict] = useState(false);
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const isDirty = title !== initialRef.current.title
    || likelihoodLow !== initialRef.current.likelihoodLow
    || likelihoodMedium !== initialRef.current.likelihoodMedium
    || likelihoodHigh !== initialRef.current.likelihoodHigh
    || impactLow !== initialRef.current.impactLow
    || impactMedium !== initialRef.current.impactMedium
    || impactHigh !== initialRef.current.impactHigh
    || ratingMatrixNote !== initialRef.current.ratingMatrixNote
    || acceptanceCriteria !== initialRef.current.acceptanceCriteria
    || reviewCadenceNote !== initialRef.current.reviewCadenceNote;

  const missingReason = (() => {
    const trimmedTitle = trimProgramText(title);
    if (!trimmedTitle) return t("enterAMethodTitle");
    if (codePointLength(trimmedTitle) > TITLE_MAX) return t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) });
    const requiredText: [string, string][] = [
      [likelihoodLow, t("describeTheLowLikelihoodLevel")],
      [likelihoodMedium, t("describeTheMediumLikelihoodLevel")],
      [likelihoodHigh, t("describeTheHighLikelihoodLevel")],
      [impactLow, t("describeTheLowImpactLevel")],
      [impactMedium, t("describeTheMediumImpactLevel")],
      [impactHigh, t("describeTheHighImpactLevel")],
      [ratingMatrixNote, t("explainHowLikelihoodAndImpactCombine")],
      [acceptanceCriteria, t("documentRiskAcceptanceCriteria")],
      [reviewCadenceNote, t("documentTheReviewCadence")],
    ];
    for (const [value, message] of requiredText) {
      const trimmed = trimProgramText(value);
      if (!trimmed) return message;
      if (codePointLength(trimmed) > TEXT_MAX) return t("keepEveryCriteriaFieldWithinCharacters", { limit: formatCount(TEXT_MAX) });
    }
    return null;
  })();

  async function handleSubmit() {
    setSubmitted(true);
    if (missingReason || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    try {
      const response = await upsertRiskAssessmentMethod(
        access,
        {
          expectedRevision: existing ? existing.revision : 0,
          title: trimProgramText(title),
          likelihoodCriteria: {
            low: trimProgramText(likelihoodLow),
            medium: trimProgramText(likelihoodMedium),
            high: trimProgramText(likelihoodHigh),
          },
          impactCriteria: {
            low: trimProgramText(impactLow),
            medium: trimProgramText(impactMedium),
            high: trimProgramText(impactHigh),
          },
          ratingMatrixNote: trimProgramText(ratingMatrixNote),
          acceptanceCriteria: trimProgramText(acceptanceCriteria),
          reviewCadenceNote: trimProgramText(reviewCadenceNote),
        },
        controller.signal,
      );
      if (controller.signal.aborted) return;
      if (response.method) {
        onSaved(response.method);
      }
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (apiErrorCode(failure) === "revision_changed") {
        setRevisionConflict(true);
        setError(t("theRiskAssessmentMethodChangedSinceYou"));
        return;
      }
      setError(t("couldNotSaveTheRiskAssessmentMethod"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  function fieldError(value: string, label: string, max: number = TEXT_MAX) {
    const trimmed = trimProgramText(value);
    if (submitted && !trimmed) return { type: "error" as const, message: t("isRequired", { label }) };
    if (codePointLength(trimmed) > max) return { type: "error" as const, message: t("maxCharacters", { max: formatCount(max) }) };
    return undefined;
  }

  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={existing ? t("editRiskAssessmentMethod") : t("documentRiskAssessmentMethod")}
      subtitle={existing ? t("savesRevision", { value: formatCount(existing.revision + 1) }) : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("saveMethod")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={submitted && missingReason ? missingReason : undefined}
    >
      {revisionConflict && (
        <Notice
          status="error"
          title={t("methodChangedSinceYouOpenedIt")}
          description={error}
          action={(
            <Button
              label={t("reloadMethod")}
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <FormSection
        title={t("basics")}
        description={existing ? undefined : t("recordsYourOrganisationSISO27001Clause")}
      >
        <TextInput
          label={t("methodTitle")}
          value={title}
          onChange={(value) => { setTitle(value); setError(""); }}
          isDisabled={busy}
          status={fieldError(title, t("methodTitle"), TITLE_MAX)}
        />
      </FormSection>

      <FormSection title={t("likelihoodScale")}>
        <TextArea
          label={t("lowLikelihood")}
          value={likelihoodLow}
          onChange={(value) => { setLikelihoodLow(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodLow, t("lowLikelihood"))}
        />
        <TextArea
          label={t("mediumLikelihood")}
          value={likelihoodMedium}
          onChange={(value) => { setLikelihoodMedium(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodMedium, t("mediumLikelihood"))}
        />
        <TextArea
          label={t("highLikelihood")}
          value={likelihoodHigh}
          onChange={(value) => { setLikelihoodHigh(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodHigh, t("highLikelihood"))}
        />
      </FormSection>

      <FormSection title={t("impactScale")}>
        <TextArea
          label={t("lowImpact")}
          value={impactLow}
          onChange={(value) => { setImpactLow(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactLow, t("lowImpact"))}
        />
        <TextArea
          label={t("mediumImpact")}
          value={impactMedium}
          onChange={(value) => { setImpactMedium(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactMedium, t("mediumImpact"))}
        />
        <TextArea
          label={t("highImpact")}
          value={impactHigh}
          onChange={(value) => { setImpactHigh(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactHigh, t("highImpact"))}
        />
      </FormSection>

      <FormSection title={t("evaluationAcceptanceAndCadence")}>
        <TextArea
          label={t("ratingMatrixAndEvaluationCriteria")}
          labelTooltip={t("howInherentAndResidualLikelihoodAndImpact")}
          value={ratingMatrixNote}
          onChange={(value) => { setRatingMatrixNote(value); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(ratingMatrixNote, t("ratingMatrixNote"))}
        />
        <TextArea
          label={t("riskAcceptanceCriteria")}
          labelTooltip={t("thresholdAndApprovalRuleForAcceptingResidual")}
          value={acceptanceCriteria}
          onChange={(value) => { setAcceptanceCriteria(value); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(acceptanceCriteria, t("acceptanceCriteria"))}
        />
        <TextArea
          label={t("reviewCadence")}
          labelTooltip={t("howOftenRiskAssessmentsAndTreatmentPlans")}
          value={reviewCadenceNote}
          onChange={(value) => { setReviewCadenceNote(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(reviewCadenceNote, t("reviewCadence"))}
        />
      </FormSection>
    </FormDrawer>
  );
}
