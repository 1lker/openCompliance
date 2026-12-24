import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog, FormDialog } from "../../ui/overlay/Dialogs";
import type { TrustCenterDocument, TrustCenterFramework, UnprovenStatus } from "../types";
import { groupTrustFrameworks } from "./frameworkGroups";
import { useMissingInput } from "../../ui/forms/useMissingInput";

const CHOICES: readonly UnprovenStatus[] = ["in_progress", "unset", "keep"];

/**
 * Confirms a withdrawal. When frameworks read "Compliant" with this document as their proof, it names them and asks
 * what they read from now on; nothing is chosen in advance, because either answer changes what visitors are told.
 */
export function WithdrawDocumentDialog({ document, frameworks, error, isBusy, onClose, onWithdraw }: {
  document: TrustCenterDocument;
  frameworks: readonly TrustCenterFramework[];
  error?: string;
  isBusy: boolean;
  onClose: () => void;
  onWithdraw: (frameworkStatus?: UnprovenStatus) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [choice, setChoice] = useState<UnprovenStatus>();
  const { showMissing, missingStatus } = useMissingInput(choice ? null : ["choice", t("confirm.proofChoose")]);
  const title = t("confirm.withdraw", { title: document.publicTitle });
  const actionLabel = error ? t("retry") : t("document.withdraw");
  const proven = new Set(frameworks
    .filter((framework) => framework.status === "compliant" && framework.certificateId === document.id)
    .map((framework) => framework.packId));
  const names = groupTrustFrameworks(frameworks)
    .filter((group) => group.packIds.some((id) => proven.has(id)))
    .map((group) => group.name);

  if (names.length === 0) {
    return (
      <ConfirmDialog
        cancelLabel={t("cancel")}
        isOpen
        onClose={onClose}
        title={title}
        error={error}
        description={t("confirm.withdrawHint")}
        actionLabel={actionLabel}
        isBusy={isBusy}
        onConfirm={() => onWithdraw()}
      />
    );
  }
  // Past its last day the page already dropped "Compliant", and the server refuses to bring it back without a proof.
  const choices = document.expired ? CHOICES.filter((value) => value !== "keep") : CHOICES;
  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      onClose={onClose}
      title={title}
      error={error}
      submitLabel={actionLabel}
      submitVariant="destructive"
      autoFocusCancel
      isSubmitting={isBusy}
      onMissing={showMissing}
      onSubmit={() => { if (!isBusy && choice) onWithdraw(choice); }}
    >
      <Text>{t("confirm.withdrawHint")}</Text>
      <RadioList
        label={t("confirm.proofQuestion")} status={missingStatus("choice")}
        description={t("confirm.proofHint", { names: names.join(", ") })}
        value={choice ?? ""}
        onChange={(value) => setChoice(value as UnprovenStatus)}
        isDisabled={isBusy}
      >
        {choices.map((value) => <RadioListItem key={value} value={value} label={t(`confirm.proof_${value}`)} />)}
      </RadioList>
    </FormDialog>
  );
}
