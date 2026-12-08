import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  upsertRiskAssessmentMethod,
  type RiskAssessmentMethod,
} from "./transport";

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
    if (!trimmedTitle) return "Enter a method title.";
    if (codePointLength(trimmedTitle) > TITLE_MAX) return `Keep the title within ${TITLE_MAX} characters.`;
    const requiredText: [string, string][] = [
      [likelihoodLow, "Describe the low likelihood level."],
      [likelihoodMedium, "Describe the medium likelihood level."],
      [likelihoodHigh, "Describe the high likelihood level."],
      [impactLow, "Describe the low impact level."],
      [impactMedium, "Describe the medium impact level."],
      [impactHigh, "Describe the high impact level."],
      [ratingMatrixNote, "Explain how likelihood and impact combine."],
      [acceptanceCriteria, "Document risk acceptance criteria."],
      [reviewCadenceNote, "Document the review cadence."],
    ];
    for (const [value, message] of requiredText) {
      const trimmed = trimProgramText(value);
      if (!trimmed) return message;
      if (codePointLength(trimmed) > TEXT_MAX) return `Keep every criteria field within ${TEXT_MAX} characters.`;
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
        setError("The risk assessment method changed since you opened it. Reload before saving again.");
        return;
      }
      setError("Could not save the risk assessment method. Try again.");
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  function fieldError(value: string, label: string, max: number = TEXT_MAX) {
    const trimmed = trimProgramText(value);
    if (submitted && !trimmed) return { type: "error" as const, message: `${label} is required.` };
    if (codePointLength(trimmed) > max) return { type: "error" as const, message: `Keep within ${max} characters.` };
    return undefined;
  }

  return (
    <FormDrawer
      title={existing ? "Edit risk assessment method" : "Document risk assessment method"}
      subtitle={existing
        ? `Saves revision ${existing.revision + 1}`
        : "Records your organisation's ISO 27001 Clause 6.1.2 criteria and scales."}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save method"
      isSubmitting={busy}
      isDirty={isDirty}
      error={revisionConflict ? undefined : error || undefined}
      disabledReason={submitted && missingReason ? missingReason : undefined}
    >
      {revisionConflict && (
        <Banner
          status="error"
          role="alert"
          title="Method changed since you opened it"
          description={error}
          endContent={(
            <Button
              label="Reload method"
              variant="secondary"
              onClick={() => {
                onReload();
                onClose();
              }}
            />
          )}
        />
      )}

      <TextInput
        label="Method title"
        value={title}
        onChange={(value) => { setTitle(value); setError(""); }}
        isDisabled={busy}
        status={fieldError(title, "Method title", TITLE_MAX)}
      />

      <Divider />
      <PeekBlock title="Likelihood scale">
        <TextArea
          label="Low likelihood"
          value={likelihoodLow}
          onChange={(value) => { setLikelihoodLow(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodLow, "Low likelihood")}
        />
        <TextArea
          label="Medium likelihood"
          value={likelihoodMedium}
          onChange={(value) => { setLikelihoodMedium(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodMedium, "Medium likelihood")}
        />
        <TextArea
          label="High likelihood"
          value={likelihoodHigh}
          onChange={(value) => { setLikelihoodHigh(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(likelihoodHigh, "High likelihood")}
        />
      </PeekBlock>

      <Divider />
      <PeekBlock title="Impact scale">
        <TextArea
          label="Low impact"
          value={impactLow}
          onChange={(value) => { setImpactLow(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactLow, "Low impact")}
        />
        <TextArea
          label="Medium impact"
          value={impactMedium}
          onChange={(value) => { setImpactMedium(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactMedium, "Medium impact")}
        />
        <TextArea
          label="High impact"
          value={impactHigh}
          onChange={(value) => { setImpactHigh(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(impactHigh, "High impact")}
        />
      </PeekBlock>

      <Divider />
      <PeekBlock title="Evaluation, acceptance, and cadence">
        <TextArea
          label="Rating matrix and evaluation criteria"
          description="How inherent and residual likelihood and impact combine to prioritise risks."
          value={ratingMatrixNote}
          onChange={(value) => { setRatingMatrixNote(value); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(ratingMatrixNote, "Rating matrix note")}
        />
        <TextArea
          label="Risk acceptance criteria"
          description="Threshold and approval rule for accepting residual risks."
          value={acceptanceCriteria}
          onChange={(value) => { setAcceptanceCriteria(value); setError(""); }}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(acceptanceCriteria, "Acceptance criteria")}
        />
        <TextArea
          label="Review cadence"
          description="How often risk assessments and treatment plans are reviewed."
          value={reviewCadenceNote}
          onChange={(value) => { setReviewCadenceNote(value); setError(""); }}
          rows={2}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={fieldError(reviewCadenceNote, "Review cadence")}
        />
      </PeekBlock>
    </FormDrawer>
  );
}
