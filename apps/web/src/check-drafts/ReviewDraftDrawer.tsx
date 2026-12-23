import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CitationWarning, DraftSources } from "./DraftSources";
import type { CheckDraft, DraftDecision } from "./transport";
import type { DraftFailure } from "./useCheckDraft";
import { useMissingInput } from "../ui/forms/useMissingInput";

const FAILURE_TEXT: Record<DraftFailure, string> = {
  unavailable: "drafts.saveFailed",
  timed_out: "drafts.saveFailed",
  changed: "drafts.outdated",
  paused: "drafts.saveFailed",
  unverified: "drafts.unmatchedCitation",
  failed: "drafts.saveFailed",
};

export function ReviewDraftDrawer({
  draft,
  isOpen,
  busy,
  failure,
  onDecide,
  onClose,
}: {
  draft: CheckDraft;
  isOpen: boolean;
  busy: DraftDecision | "generate" | null;
  failure: DraftFailure | null;
  onDecide: (decision: DraftDecision, text?: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [text, setText] = useState(draft.text);
  useEffect(() => {
    if (isOpen) setText(draft.text);
  }, [isOpen, draft.text]);

  const trimmed = text.trim();
  const changed = trimmed !== draft.text;
  const cited = draft.citationState === "cited";
  const working = busy !== null;
  const close = () => {
    if (!working) onClose();
  };

  const { showMissing, missingStatus } = useMissingInput(trimmed ? null : ["request", t("drafts.required")], isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={t("drafts.reviewTitle")} size="wide"
      onClose={close} onSubmit={() => onDecide("approve", changed ? trimmed : undefined)} submitLabel={t("drafts.approve")}
      isSubmitting={busy === "approve"} isSecondarySubmitting={busy === "edit" || busy === "dismiss"}
      isDirty={text !== draft.text} isSubmitDisabled={working} onMissing={showMissing} disabledReason={trimmed && !cited ? t("drafts.citationNeeded") : undefined}
      error={failure ? t(FAILURE_TEXT[failure]) : undefined}
      secondaryActions={(
        <>
          <Button label={t("drafts.save")} variant="secondary" isDisabled={!changed || !trimmed || working} isLoading={busy === "edit"}
            onClick={() => onDecide("edit", trimmed)} />
          <Button label={t("drafts.dismiss")} variant="secondary" isDisabled={working} isLoading={busy === "dismiss"}
            onClick={() => onDecide("dismiss")} />
        </>
      )}>
      <FormSection title={t("drafts.requestTitle")} description={t("drafts.reviewNote")}>
        <TextArea label={t("drafts.request")} status={missingStatus("request")} value={text} onChange={setText} rows={6} isDisabled={working}
          labelTooltip={t("drafts.requestHint")} />
        <CitationWarning draft={draft} />
        <DraftSources draft={draft} />
      </FormSection>
    </FormDrawer>
  );
}
