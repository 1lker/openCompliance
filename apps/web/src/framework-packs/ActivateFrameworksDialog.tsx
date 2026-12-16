import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { useState } from "react";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import type { FamilyPart, FrameworkFamily } from "./frameworkFamilies";

/** What activating a framework does, said before anyone activates one. */
export const ACTIVATION_EXPLAINED =
  "Activating lists a framework's requirements and shows which of them have no control. It creates no controls and changes none. You can deactivate it later; your mappings stay.";

/** What deactivating a framework does, said before anyone deactivates one. */
export const DEACTIVATION_EXPLAINED =
  "Deactivating removes this framework from readiness and active views. Your controls and mappings stay, and you can activate it again later.";

function activationDescription(names: readonly string[], requirementCount?: number, isIso?: boolean) {
  if (names.length > 1) return ACTIVATION_EXPLAINED;
  const countText = requirementCount !== undefined
    ? `${requirementCount} ${requirementCount === 1 ? "requirement" : "requirements"}`
    : "its requirements";
  if (isIso) {
    return `Starts tracking ${countText} and opens the ISO/IEC 27001 ISMS workspace (Statement of Applicability, risk assessment, clauses 4–10, traceability and gaps). No controls are created, and you can deactivate it later without losing mappings.`;
  }
  return `Starts tracking ${countText} and readiness gaps for ${names[0]}. No controls are created, and you can deactivate it later without losing mappings.`;
}

/** The one confirmation before a framework is activated, on the Frameworks list and in the starter controls flow. */
export function ActivateFrameworksDialog({ names, requirementCount, isIso, isBusy, error, onConfirm, onCancel }: {
  /** The frameworks about to be activated. */
  names: readonly string[];
  /** Optional requirement count when confirming a single framework. */
  requirementCount?: number;
  /** True when activating ISO/IEC 27001 so the dialog mentions its ISMS workspace. */
  isIso?: boolean;
  isBusy: boolean;
  /** Why the last attempt failed; the dialog stays open so the person can try again. */
  error?: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const several = names.length > 1;
  return (
    <ConfirmDialog
      isOpen
      onClose={onCancel}
      title={several ? `Activate ${names.length} frameworks?` : `Activate ${names[0]}?`}
      description={activationDescription(names, requirementCount, isIso)}
      error={error}
      actionLabel={error ? "Try again" : several ? `Activate ${names.length} frameworks` : `Activate ${names[0]}`}
      actionVariant="primary"
      isBusy={isBusy}
      onConfirm={onConfirm}
    />
  );
}

/** The destructive confirmation before a framework is deactivated (DESIGN.md 1.8 and pattern 11). */
export function DeactivateFrameworkDialog({ name, description, isBusy, error, onConfirm, onCancel }: {
  name: string;
  /** In place of the general sentence, such as one that names the parts a family turns off. */
  description?: string;
  isBusy: boolean;
  /** Why the last attempt failed; the dialog stays open so the person can try again. */
  error?: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <ConfirmDialog
      isOpen
      onClose={onCancel}
      title={`Deactivate ${name}?`}
      description={description ?? DEACTIVATION_EXPLAINED}
      error={error}
      actionLabel={error ? "Try again" : "Deactivate framework"}
      actionVariant="destructive"
      isBusy={isBusy}
      onConfirm={onConfirm}
    />
  );
}

/**
 * Activating a framework with parts (SOC 2): the required part is always in, and the optional ones are ticked here.
 * One confirmation activates every chosen part.
 */
export function ActivateFamilyDialog({ family, available, isBusy, error, onConfirm, onCancel }: {
  family: FrameworkFamily;
  /** The optional parts a pack is listed for. */
  available: readonly FamilyPart[];
  isBusy: boolean;
  error?: string;
  onConfirm: (optional: string[]) => void;
  onCancel: () => void;
}) {
  const [chosen, setChosen] = useState<string[]>([]);
  return (
    <FormDialog
      title={`Activate ${family.name}?`}
      subtitle={`${family.base.label} is always in scope. Add the other ${family.partsLabel} your report covers; you can change this later.`}
      submitLabel={error ? "Try again" : `Activate ${family.name}`}
      isSubmitting={isBusy}
      error={error}
      isDirty={false}
      onClose={onCancel}
      onSubmit={() => onConfirm(chosen)}
    >
      <CheckboxList label={family.partsLabel} hasDividers isDisabled={isBusy} value={[family.base.framework, ...chosen]}
        onChange={(values) => setChosen(available.map((part) => part.framework).filter((framework) => values.includes(framework)))}>
        <CheckboxListItem value={family.base.framework} label={family.base.label} description={family.base.description} isDisabled />
        {available.map((part) => (
          <CheckboxListItem key={part.framework} value={part.framework} label={part.label} description={part.description} />
        ))}
      </CheckboxList>
    </FormDialog>
  );
}
