import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  readRiskAssessmentMethod,
  upsertRiskAssessmentMethod,
  type RiskAssessmentMethod,
} from "./transport";

type MethodDraft = {
  title: string;
  likelihoodLow: string;
  likelihoodMedium: string;
  likelihoodHigh: string;
  impactLow: string;
  impactMedium: string;
  impactHigh: string;
  ratingMatrixNote: string;
  acceptanceCriteria: string;
  reviewCadenceNote: string;
};

/** The form's fields in the order it shows them. */
const METHOD_FIELDS: readonly (keyof MethodDraft)[] = [
  "title", "likelihoodLow", "likelihoodMedium", "likelihoodHigh", "impactLow", "impactMedium", "impactHigh",
  "ratingMatrixNote", "acceptanceCriteria", "reviewCadenceNote",
];

function draftOf(method: RiskAssessmentMethod | null): MethodDraft {
  return {
    title: method?.title ?? "",
    likelihoodLow: method?.likelihoodCriteria.low ?? "",
    likelihoodMedium: method?.likelihoodCriteria.medium ?? "",
    likelihoodHigh: method?.likelihoodCriteria.high ?? "",
    impactLow: method?.impactCriteria.low ?? "",
    impactMedium: method?.impactCriteria.medium ?? "",
    impactHigh: method?.impactCriteria.high ?? "",
    ratingMatrixNote: method?.ratingMatrixNote ?? "",
    acceptanceCriteria: method?.acceptanceCriteria ?? "",
    reviewCadenceNote: method?.reviewCadenceNote ?? "",
  };
}

export default function RiskMethodDrawer({
  access,
  existing: current,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: RiskAssessmentMethod | null;
  onSaved: (method: RiskAssessmentMethod) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // The method as the form opened it, not as a background refresh has it: a save must not write over a change unseen.
  const [existing, setExisting] = useState(current);
  const [opened, setOpened] = useState(() => draftOf(current));
  const [draft, setDraft] = useState(opened);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const isDirty = hasSavedChanges(opened, draft, METHOD_FIELDS);

  const labels: Record<keyof MethodDraft, string> = {
    title: t("methodTitle"),
    likelihoodLow: t("lowLikelihood"),
    likelihoodMedium: t("mediumLikelihood"),
    likelihoodHigh: t("highLikelihood"),
    impactLow: t("lowImpact"),
    impactMedium: t("mediumImpact"),
    impactHigh: t("highImpact"),
    ratingMatrixNote: t("ratingMatrixAndEvaluationCriteria"),
    acceptanceCriteria: t("riskAcceptanceCriteria"),
    reviewCadenceNote: t("reviewCadence"),
  };

  const missingReason = (() => {
    const trimmedTitle = trimProgramText(draft.title);
    if (!trimmedTitle) return t("enterAMethodTitle");
    if (codePointLength(trimmedTitle) > TITLE_MAX) return t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) });
    const requiredText: [string, string][] = [
      [draft.likelihoodLow, t("describeTheLowLikelihoodLevel")],
      [draft.likelihoodMedium, t("describeTheMediumLikelihoodLevel")],
      [draft.likelihoodHigh, t("describeTheHighLikelihoodLevel")],
      [draft.impactLow, t("describeTheLowImpactLevel")],
      [draft.impactMedium, t("describeTheMediumImpactLevel")],
      [draft.impactHigh, t("describeTheHighImpactLevel")],
      [draft.ratingMatrixNote, t("explainHowLikelihoodAndImpactCombine")],
      [draft.acceptanceCriteria, t("documentRiskAcceptanceCriteria")],
      [draft.reviewCadenceNote, t("documentTheReviewCadence")],
    ];
    for (const [value, message] of requiredText) {
      const trimmed = trimProgramText(value);
      if (!trimmed) return message;
      if (codePointLength(trimmed) > TEXT_MAX) return t("keepEveryCriteriaFieldWithinCharacters", { limit: formatCount(TEXT_MAX) });
    }
    return null;
  })();

  /** Brings the form up to date after a refused save: what the person entered stays, and the changes are named. */
  function showSavedChanges(saved: RiskAssessmentMethod | null) {
    const next = draftOf(saved);
    const fields = METHOD_FIELDS.map((key): SavedField<MethodDraft> => ({ key, label: labels[key], show: (values) => values[key] }));
    const merged = mergeSavedChanges(opened, next, draft, fields);
    setExisting(saved);
    setOpened(next);
    setDraft(merged.draft);
    setSavedChanges(merged.changes);
  }

  async function handleSubmit() {
    setSubmitted(true);
    if (missingReason || busy) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setSavedChanges([]);
    try {
      const response = await saveOverRead({
        opened: existing,
        save: (read) => upsertRiskAssessmentMethod(
          access,
          {
            expectedRevision: read?.revision ?? 0,
            title: trimProgramText(draft.title),
            likelihoodCriteria: {
              low: trimProgramText(draft.likelihoodLow),
              medium: trimProgramText(draft.likelihoodMedium),
              high: trimProgramText(draft.likelihoodHigh),
            },
            impactCriteria: {
              low: trimProgramText(draft.impactLow),
              medium: trimProgramText(draft.impactMedium),
              high: trimProgramText(draft.impactHigh),
            },
            ratingMatrixNote: trimProgramText(draft.ratingMatrixNote),
            acceptanceCriteria: trimProgramText(draft.acceptanceCriteria),
            reviewCadenceNote: trimProgramText(draft.reviewCadenceNote),
          },
          controller.signal,
        ),
        reload: async () => (await readRiskAssessmentMethod(access, controller.signal)).method,
        changesForm: (saved) => hasSavedChanges(opened, draftOf(saved), METHOD_FIELDS),
      });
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
      if (failure instanceof RecordChangedError) {
        showSavedChanges(failure.saved as RiskAssessmentMethod | null);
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

  function field(key: keyof MethodDraft, errorLabel = labels[key], max: number = TEXT_MAX) {
    const trimmed = trimProgramText(draft[key]);
    const message = submitted && !trimmed ? t("isRequired", { label: errorLabel })
      : codePointLength(trimmed) > max ? t("maxCharacters", { max: formatCount(max) }) : undefined;
    return {
      label: labels[key],
      value: draft[key],
      isDisabled: busy,
      onChange: (value: string) => { setDraft((previous) => ({ ...previous, [key]: value })); setError(""); },
      status: message ? { type: "error" as const, message } : undefined,
    };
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
      error={error || undefined}
      disabledReason={submitted && missingReason ? missingReason : undefined}
    >
      {existing && savedChanges.length > 0 && (
        <SavedChangesNotice changes={savedChanges} lastChange={{ by: existing.updatedBy, at: existing.updatedAt }} />
      )}

      <FormSection
        title={t("basics")}
        description={existing ? undefined : t("recordsYourOrganisationSISO27001Clause")}
      >
        <TextInput {...field("title", labels.title, TITLE_MAX)} />
      </FormSection>

      <FormSection title={t("likelihoodScale")}>
        <TextArea {...field("likelihoodLow")} rows={2} maxLength={TEXT_MAX} />
        <TextArea {...field("likelihoodMedium")} rows={2} maxLength={TEXT_MAX} />
        <TextArea {...field("likelihoodHigh")} rows={2} maxLength={TEXT_MAX} />
      </FormSection>

      <FormSection title={t("impactScale")}>
        <TextArea {...field("impactLow")} rows={2} maxLength={TEXT_MAX} />
        <TextArea {...field("impactMedium")} rows={2} maxLength={TEXT_MAX} />
        <TextArea {...field("impactHigh")} rows={2} maxLength={TEXT_MAX} />
      </FormSection>

      <FormSection title={t("evaluationAcceptanceAndCadence")}>
        <TextArea {...field("ratingMatrixNote", t("ratingMatrixNote"))} rows={3} maxLength={TEXT_MAX}
          labelTooltip={t("howInherentAndResidualLikelihoodAndImpact")} />
        <TextArea {...field("acceptanceCriteria", t("acceptanceCriteria"))} rows={3} maxLength={TEXT_MAX}
          labelTooltip={t("thresholdAndApprovalRuleForAcceptingResidual")} />
        <TextArea {...field("reviewCadenceNote")} rows={2} maxLength={TEXT_MAX}
          labelTooltip={t("howOftenRiskAssessmentsAndTreatmentPlans")} />
      </FormSection>
    </FormDrawer>
  );
}
