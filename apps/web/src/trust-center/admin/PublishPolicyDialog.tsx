import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { formatCount, formatDate } from "../../ui/format";
import { useMissingInput } from "../../ui/forms/useMissingInput";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { TRUST_CENTER_SUMMARY_MAX_CHARS, type PublishPolicyInput, type TrustCenterPolicy } from "../types";

export type PublishablePolicy = TrustCenterPolicy & { inForceRevision: number };

/**
 * Publishes one policy, or changes how it is published. What happens to later revisions is asked and never chosen in
 * advance: a text nobody has written yet goes public only because somebody said so here.
 */
export function PublishPolicyDialog({ policy, isPageHidden, error, isBusy, onClose, onSubmit }: {
  policy: PublishablePolicy;
  /** Nobody can open the Trust Center now, so publishing shows the policy only once the page is visible. */
  isPageHidden: boolean;
  error?: string;
  isBusy: boolean;
  onClose: () => void;
  onSubmit: (input: PublishPolicyInput) => void;
}) {
  const { t } = useTranslation("trust-center");
  // A withdrawn policy is asked again: the answer ended with its publication.
  const isListed = policy.status !== "not_public";
  const [summary, setSummary] = useState(policy.publicSummary ?? "");
  const [automatic, setAutomatic] = useState(isListed ? policy.automaticUpdates : null);
  const publicSummary = summary.trim() || null;
  const tooLong = publicSummary !== null && [...publicSummary].length > TRUST_CENTER_SUMMARY_MAX_CHARS
    ? t("validation.summaryMax", { max: formatCount(TRUST_CENTER_SUMMARY_MAX_CHARS) })
    : undefined;
  const { showMissing, missingStatus } = useMissingInput<"summary" | "automatic">(
    tooLong ? ["summary", tooLong] : automatic === null ? ["automatic", t("policies.choose")] : null,
  );
  // A revision approved for a later day goes public with this answer too, and its text is already settled.
  const scheduled = policy.scheduledRevision !== null && policy.scheduledOn !== null
    ? t(isPageHidden ? "policies.scheduledHidden" : "policies.scheduledHint", { value: formatCount(policy.scheduledRevision), date: formatDate(policy.scheduledOn) })
    : undefined;
  const isEdit = policy.status === "public";
  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      onClose={onClose}
      title={t(isEdit ? "policies.editTitle" : "policies.publishTitle", { title: policy.title })}
      error={error}
      submitLabel={isEdit ? t("save") : t("policies.publishAction")}
      isSubmitting={isBusy}
      onMissing={showMissing}
      onSubmit={() => { if (!isBusy && automatic !== null) onSubmit({ publicSummary, automaticUpdates: automatic }); }}
    >
      <Text>{t(isPageHidden ? "policies.publishHintHidden" : "policies.publishHint", { value: formatCount(policy.inForceRevision) })}</Text>
      <TextArea
        label={t("document.summary")}
        isOptional
        value={summary}
        onChange={setSummary}
        isDisabled={isBusy}
        rows={2}
        status={tooLong ? { type: "error", message: tooLong } : undefined}
      />
      <RadioList
        label={t("policies.question")}
        status={missingStatus("automatic")}
        value={automatic === null ? "" : automatic ? "automatic" : "manual"}
        onChange={(value) => setAutomatic(value === "automatic")}
        isDisabled={isBusy}
      >
        <RadioListItem value="automatic" label={t("policies.questionAutomatic")} description={scheduled ? `${t("policies.automaticHint")} ${scheduled}` : t("policies.automaticHint")} />
        <RadioListItem value="manual" label={t("policies.questionManual")} description={t("policies.manualHint")} />
      </RadioList>
    </FormDialog>
  );
}
