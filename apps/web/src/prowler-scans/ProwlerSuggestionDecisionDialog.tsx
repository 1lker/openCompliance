import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/securityOperations";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Facts, MachineText, PageFailure } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  describeSuggestionDecisionError,
  frameworkDisplayName,
  type ProwlerFrameworkSuggestion,
} from "./prowlerSuggestionsTransport";
import { useConfirmControlChoices } from "./useProwlerFrameworkSuggestions";
import { useMissingInput } from "../ui/forms/useMissingInput";

export type SuggestionDialogTarget =
  | { mode: "confirm"; suggestion: ProwlerFrameworkSuggestion }
  | { mode: "dismiss"; suggestion: ProwlerFrameworkSuggestion };

const DIALOG_CHECK_PREVIEW_LIMIT = 3;

function ChecksPreview({ checkIds }: { checkIds: readonly string[] }) {
  const { t } = useTranslation("security-operations");
  const shown = checkIds.slice(0, DIALOG_CHECK_PREVIEW_LIMIT);
  const remaining = checkIds.length - shown.length;
  return (
    <MachineText>
      {shown.map((checkId, index) => (
        <Fragment key={checkId}>
          {index > 0 && ", "}
          <BreakAtSeparators value={checkId} />
        </Fragment>
      ))}
      {remaining > 0 && t("prowler.more", { value: formatInlineCount(remaining) })}
    </MachineText>
  );
}

function ConfirmSuggestionDialog({
  access,
  suggestion,
  isSubmitting,
  error,
  onClearError,
  onAccessChange,
  onClose,
  onConfirm,
}: {
  access: WorkspaceAccess;
  suggestion: ProwlerFrameworkSuggestion;
  isSubmitting: boolean;
  error: unknown;
  onClearError: () => void;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  onConfirm: (suggestion: ProwlerFrameworkSuggestion, control: Control) => void;
}) {
  const { t } = useTranslation("security-operations");
  const controls = useConfirmControlChoices({ access, enabled: true, onAccessChange });
  const [selectedControlId, setSelectedControlId] = useState<string>();

  useEffect(() => {
    setSelectedControlId(undefined);
  }, [suggestion.id]);

  const frameworkName = frameworkDisplayName(suggestion.framework);
  const selectedControl = controls.state.kind === "ready"
    ? controls.state.controls.find((control) => control.id === selectedControlId)
    : undefined;

  const isRevisionConflict = error instanceof ApiError
    && error.status === 409
    && error.code === "revision_changed";

  const errorMessage = error ? describeSuggestionDecisionError(error, "confirm") : undefined;


  const controlOptions = controls.state.kind === "ready"
    ? controls.state.controls.map((control) => ({
      value: control.id,
      label: control.title,
      description: t("prowler.decision.controlRevision", {
        id: control.id,
        revision: formatInlineCount(control.revision),
      }),
    }))
    : [];

  function handleSubmit() {
    if (!selectedControl) return;
    onConfirm(suggestion, selectedControl);
  }

  const { showMissing, missingStatus } = useMissingInput(selectedControl ? null : ["control", t("prowler.decision.chooseMapping")]);
  return (
    <FormDialog
      isOpen
      title={t("prowler.decision.title")}
      subtitle={t("prowler.requirementLabel", { framework: frameworkName, requirement: suggestion.suggestedRequirementIdentifier })}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel={t("prowler.decision.confirm")}
      submitVariant="primary"
      isSubmitting={isSubmitting}
      isSubmitDisabled={controls.state.kind !== "ready"}
      onMissing={showMissing} disabledReason={controls.state.kind === "empty" ? t("prowler.decision.createControl") : undefined}
      error={errorMessage}
      secondaryActions={isRevisionConflict ? (
        <Button
          label={t("prowler.decision.reload")}
          variant="secondary"
          isDisabled={isSubmitting || controls.isFetching}
          onClick={controls.refetch}
        />
      ) : undefined}
    >
      <Text color="secondary">
        {t("prowler.decision.description")}
      </Text>
      <Facts placement="stack">
        <MetadataListItem label={t("prowler.requirement")}>
          <Mark kind="framework" id={suggestion.suggestedPackFramework} inline>
            <Text>{t("prowler.decision.requirement", {
              framework: frameworkName,
              requirement: suggestion.suggestedRequirementIdentifier,
              edition: suggestion.suggestedPackEdition,
            })}</Text>
          </Mark>
        </MetadataListItem>
        <MetadataListItem label={t("prowler.prowlerChecks")}>
          <ChecksPreview checkIds={suggestion.prowlerCheckIds} />
        </MetadataListItem>
      </Facts>
      {controls.state.kind === "loading" && (
        <RegionSkeleton label={t("prowler.decision.loading")} rows={2} />
      )}
      {controls.state.kind === "authorization" && (
        <PageFailure
          kind="denied"
          title={t("prowler.decision.unavailable")}
          description={t("prowler.accessChanged")}
          action={<Button label={t("prowler.recheckAccess")} variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}
      {controls.state.kind === "error" && (
        <PageFailure
          kind="load"
          title={t("prowler.decision.loadFailed")}
          onRetry={controls.refetch}
        />
      )}
      {controls.state.kind === "empty" && (
        <Text color="secondary">
          {t("prowler.decision.empty")}
        </Text>
      )}
      {controls.state.kind === "ready" && (
        <Selector
          label={t("prowler.control")} status={missingStatus("control")}
          placeholder={t("prowler.decision.choose")}
          hasSearch
          presentation="adaptive"
          options={controlOptions}
          value={selectedControlId}
          isDisabled={isSubmitting}
          labelTooltip={selectedControl
            ? t("prowler.decision.mapsTo", {
              revision: formatInlineCount(selectedControl.revision),
              framework: frameworkName,
              requirement: suggestion.suggestedRequirementIdentifier,
            })
            : t("prowler.decision.chooseHint")}
          onChange={(value) => {
            setSelectedControlId(value ?? undefined);
            onClearError();
          }}
        />
      )}
    </FormDialog>
  );
}

/**
 * Confirm or dismiss a pending Prowler framework tag suggestion (`FormDialog` for confirming
 * to a workspace control; `ConfirmDialog` for irreversible dismissal without extra fields).
 */
export function ProwlerSuggestionDecisionDialog({
  access,
  target,
  isSubmitting,
  error,
  onClearError,
  onAccessChange,
  onClose,
  onConfirm,
  onDismiss,
}: {
  access: WorkspaceAccess;
  target: SuggestionDialogTarget;
  isSubmitting: boolean;
  error: unknown;
  onClearError: () => void;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  onConfirm: (suggestion: ProwlerFrameworkSuggestion, control: Control) => void;
  onDismiss: (suggestion: ProwlerFrameworkSuggestion) => void;
}) {
  const { t } = useTranslation("security-operations");
  if (target.mode === "dismiss") {
    const frameworkName = frameworkDisplayName(target.suggestion.framework);
    const errorMessage = error ? describeSuggestionDecisionError(error, "dismiss") : undefined;
    return (
      <ConfirmDialog
        isOpen
        onClose={onClose}
        title={t("prowler.decision.dismissTitle", {
          framework: frameworkName,
          requirement: target.suggestion.suggestedRequirementIdentifier,
        })}
        description={t("prowler.decision.dismissHint")}
        actionLabel={t("prowler.decision.dismiss")}
        actionVariant="destructive"
        cancelLabel={t("prowler.decision.cancel")}
        isBusy={isSubmitting}
        error={errorMessage}
        onConfirm={() => onDismiss(target.suggestion)}
      />
    );
  }

  return (
    <ConfirmSuggestionDialog
      access={access}
      suggestion={target.suggestion}
      isSubmitting={isSubmitting}
      error={error}
      onClearError={onClearError}
      onAccessChange={onAccessChange}
      onClose={onClose}
      onConfirm={onConfirm}
    />
  );
}
