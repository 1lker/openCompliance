import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Facts, MachineText } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  describeSuggestionDecisionError,
  frameworkDisplayName,
  ProwlerSuggestionsApiError,
  type ProwlerFrameworkSuggestion,
} from "./prowlerSuggestionsTransport";
import { useConfirmControlChoices } from "./useProwlerFrameworkSuggestions";

export type SuggestionDialogTarget =
  | { mode: "confirm"; suggestion: ProwlerFrameworkSuggestion }
  | { mode: "dismiss"; suggestion: ProwlerFrameworkSuggestion };

const DIALOG_CHECK_PREVIEW_LIMIT = 3;

function ChecksPreview({ checkIds }: { checkIds: readonly string[] }) {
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
      {remaining > 0 && ` (+${remaining} more)`}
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
  const controls = useConfirmControlChoices({ access, enabled: true, onAccessChange });
  const [selectedControlId, setSelectedControlId] = useState<string>();

  useEffect(() => {
    setSelectedControlId(undefined);
  }, [suggestion.id]);

  const frameworkName = frameworkDisplayName(suggestion.framework);
  const selectedControl = controls.state.kind === "ready"
    ? controls.state.controls.find((control) => control.id === selectedControlId)
    : undefined;

  const isRevisionConflict = error instanceof ProwlerSuggestionsApiError
    && error.status === 409
    && error.code === "revision_changed";

  const errorMessage = error ? describeSuggestionDecisionError(error, "confirm") : undefined;

  const disabledReason = controls.state.kind === "empty"
    ? "Create a control in Controls before confirming this suggestion."
    : controls.state.kind === "ready" && !selectedControl
      ? "Choose a control to map."
      : undefined;

  const isSubmitDisabled = controls.state.kind !== "ready" || !selectedControl;

  const controlOptions = controls.state.kind === "ready"
    ? controls.state.controls.map((control) => ({
      value: control.id,
      label: control.title,
      description: `Control ${control.id} · Revision ${control.revision}`,
    }))
    : [];

  function handleSubmit() {
    if (!selectedControl) return;
    onConfirm(suggestion, selectedControl);
  }

  return (
    <FormDialog
      isOpen
      title="Confirm framework suggestion"
      subtitle={`${frameworkName} · ${suggestion.suggestedRequirementIdentifier}`}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel="Confirm mapping"
      submitVariant="primary"
      isSubmitting={isSubmitting}
      isSubmitDisabled={isSubmitDisabled}
      disabledReason={disabledReason}
      error={errorMessage}
      secondaryActions={isRevisionConflict ? (
        <Button
          label="Reload controls"
          variant="secondary"
          isDisabled={isSubmitting || controls.isFetching}
          onClick={controls.refetch}
        />
      ) : undefined}
    >
      <Text color="secondary">
        Confirming maps the selected control to this requirement in the active framework pack. This decision stays recorded in scan history and cannot be changed later.
      </Text>
      <Facts placement="peek">
        <MetadataListItem label="Framework">
          <Mark kind="framework" id={suggestion.suggestedPackFramework} inline>
            <Text>{frameworkName} ({suggestion.suggestedPackEdition})</Text>
          </Mark>
        </MetadataListItem>
        <MetadataListItem label="Requirement">
          <Text weight="semibold">{suggestion.suggestedRequirementIdentifier}</Text>
        </MetadataListItem>
        <MetadataListItem label="Prowler checks">
          <ChecksPreview checkIds={suggestion.prowlerCheckIds} />
        </MetadataListItem>
      </Facts>
      {controls.state.kind === "loading" && (
        <RegionSkeleton label="Loading workspace controls" rows={2} />
      )}
      {controls.state.kind === "authorization" && (
        <Banner
          status="error"
          role="alert"
          title="Workspace controls are unavailable for your current session."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      )}
      {controls.state.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load workspace controls."
          endContent={<Button label="Retry" variant="secondary" onClick={controls.refetch} />}
        />
      )}
      {controls.state.kind === "empty" && (
        <Text color="secondary">
          No controls exist in this workspace yet. Create a control in Controls before confirming this suggestion.
        </Text>
      )}
      {controls.state.kind === "ready" && (
        <Selector
          label="Control"
          placeholder="Choose a control"
          hasSearch
          options={controlOptions}
          value={selectedControlId ?? null}
          isDisabled={isSubmitting}
          description={selectedControl
            ? `Maps revision ${selectedControl.revision} to ${frameworkName} ${suggestion.suggestedRequirementIdentifier}.`
            : "Choose the workspace control that covers this requirement."}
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
  if (target.mode === "dismiss") {
    const frameworkName = frameworkDisplayName(target.suggestion.framework);
    const errorMessage = error ? describeSuggestionDecisionError(error, "dismiss") : undefined;
    return (
      <ConfirmDialog
        isOpen
        onClose={onClose}
        title={`Dismiss ${frameworkName} ${target.suggestion.suggestedRequirementIdentifier}?`}
        description="This marks the Prowler compliance tag suggestion as dismissed without mapping a control. Dismissed suggestions remain in scan history and cannot be confirmed later."
        actionLabel="Dismiss suggestion"
        actionVariant="destructive"
        cancelLabel="Cancel"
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
