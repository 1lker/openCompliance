import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { TEXT_MAX, TITLE_MAX } from "./labels";
import {
  Iso27001ApiError,
  upsertRiskAssessmentMethod,
  type RiskAssessmentMethod,
} from "./transport";

const STARTING_CRITERIA = {
  title: "Information security risk assessment method",
  likelihoodLow: "Unlikely during the next 12 months under existing operational conditions.",
  likelihoodMedium: "Possible during the next 12 months based on known threats or prior incidents.",
  likelihoodHigh: "Likely during the next 12 months without additional technical or procedural controls.",
  impactLow: "Contained operational disruption with negligible impact on confidentiality, integrity, or availability.",
  impactMedium: "Material service disruption or limited disclosure of internal or customer data requiring remediation.",
  impactHigh: "Severe outage, widespread unauthorised data disclosure, or major contractual or legal impact.",
  ratingMatrixNote:
    "Combine inherent likelihood and impact on a 3×3 scale (Low, Medium, High) before treatment, then re-score residual likelihood and impact after planned controls.",
  acceptanceCriteria:
    "Low residual risks may be accepted by the risk owner with documented rationale. Medium and High residual risks require formal risk acceptance approval by an independent approver with a scheduled review date.",
  reviewCadenceNote:
    "Review the risk register and treatment plans at least annually and whenever material architectural, scope, or threat changes occur.",
};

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
    if (!title.trim()) return "Enter a method title.";
    if (title.trim().length > TITLE_MAX) return `Keep the title within ${TITLE_MAX} characters.`;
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
      if (!value.trim()) return message;
      if (value.trim().length > TEXT_MAX) return `Keep every criteria field within ${TEXT_MAX} characters.`;
    }
    return null;
  })();

  function prefillStartingCriteria() {
    setTitle(STARTING_CRITERIA.title);
    setLikelihoodLow(STARTING_CRITERIA.likelihoodLow);
    setLikelihoodMedium(STARTING_CRITERIA.likelihoodMedium);
    setLikelihoodHigh(STARTING_CRITERIA.likelihoodHigh);
    setImpactLow(STARTING_CRITERIA.impactLow);
    setImpactMedium(STARTING_CRITERIA.impactMedium);
    setImpactHigh(STARTING_CRITERIA.impactHigh);
    setRatingMatrixNote(STARTING_CRITERIA.ratingMatrixNote);
    setAcceptanceCriteria(STARTING_CRITERIA.acceptanceCriteria);
    setReviewCadenceNote(STARTING_CRITERIA.reviewCadenceNote);
    setError("");
    setRevisionConflict(false);
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (missingReason || busy) return;
    setBusy(true);
    setError("");
    setRevisionConflict(false);
    const controller = new AbortController();
    try {
      const response = await upsertRiskAssessmentMethod(
        access,
        {
          expectedRevision: existing ? existing.revision : 0,
          title: title.trim(),
          likelihoodCriteria: {
            low: likelihoodLow.trim(),
            medium: likelihoodMedium.trim(),
            high: likelihoodHigh.trim(),
          },
          impactCriteria: {
            low: impactLow.trim(),
            medium: impactMedium.trim(),
            high: impactHigh.trim(),
          },
          ratingMatrixNote: ratingMatrixNote.trim(),
          acceptanceCriteria: acceptanceCriteria.trim(),
          reviewCadenceNote: reviewCadenceNote.trim(),
        },
        controller.signal,
      );
      if (response.method) {
        onSaved(response.method);
      }
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof Iso27001ApiError && failure.code === "revision_changed") {
        setRevisionConflict(true);
        setError("The risk assessment method changed since you opened it. Reload before saving again.");
        return;
      }
      setError("Could not save the risk assessment method. Try again.");
    } finally {
      setBusy(false);
    }
  }

  function fieldError(value: string, label: string, max = TEXT_MAX) {
    if (submitted && !value.trim()) return { type: "error" as const, message: `${label} is required.` };
    if (value.trim().length > max) return { type: "error" as const, message: `Keep within ${max} characters.` };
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
      secondaryActions={!existing ? (
        <Button
          label="Pre-fill starting criteria"
          variant="secondary"
          isDisabled={busy}
          onClick={prefillStartingCriteria}
        />
      ) : undefined}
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
        maxLength={TITLE_MAX}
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
