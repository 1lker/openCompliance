import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { useState } from "react";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import type { FamilyPart, FrameworkFamily } from "./frameworkFamilies";

function activationDescription(names: readonly string[], requirementCount?: number, isIso?: boolean) {
  if (names.length > 1) return translate("activatingListsAFrameworkSRequirementsAndShows");
  const countText = requirementCount !== undefined
    ? translate("requirementCount", { count: requirementCount, value: formatInlineCount(requirementCount) })
    : translate("itsRequirements");
  if (isIso) {
    return translate("startsTracking1AndOpensTheISOIEC", { value: countText });
  }
  return translate("startsTracking1AndReadinessGapsFor2", { value: countText, second: names[0] });
}

/** The one confirmation before a framework is activated, on the Frameworks list and in the starter controls flow. */
export function ActivateFrameworksDialog({ names, requirementCount, isIso, showSelection, isBusy, error, onConfirm, onCancel }: {
  /** The frameworks about to be activated. */
  names: readonly string[];
  /** Optional requirement count when confirming a single framework. */
  requirementCount?: number;
  /** True when activating ISO/IEC 27001 so the dialog mentions its ISMS workspace. */
  isIso?: boolean;
  /** In Company profile the selection can be above the fold when Continue is pressed. */
  showSelection?: boolean;
  isBusy: boolean;
  /** Why the last attempt failed; the dialog stays open so the person can try again. */
  error?: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { t, i18n } = useTranslation("controls-frameworks");
  const several = names.length > 1;
  const selection = showSelection && several ? new Intl.ListFormat(i18n.language).format(names)
    : showSelection && requirementCount !== undefined
      ? t("requirementCount", { count: requirementCount, value: formatInlineCount(requirementCount) })
      : undefined;
  return (
    <ConfirmDialog
      isOpen
      onClose={onCancel}
      title={several ? t("activate1Frameworks", { value: formatInlineCount(names.length) }) : t("activate1", { value: names[0] })}
      description={selection
        ? t(isIso ? "profileIsoActivationHelp" : "profileActivationHelp", { selection })
        : activationDescription(names, requirementCount, isIso)}
      error={error}
      actionLabel={error ? t("tryAgainText") : several ? t("activate1FrameworksText", { value: formatInlineCount(names.length) }) : t("activate1Text", { value: names[0] })}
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
  const { t } = useTranslation("controls-frameworks");
  return (
    <ConfirmDialog
      isOpen
      onClose={onCancel}
      title={t("deactivate1", { value: name })}
      description={description ?? t("deactivatingRemovesThisFrameworkFromReadinessAndActive")}
      error={error}
      actionLabel={error ? t("tryAgainText") : t("deactivateFramework")}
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
  const { t } = useTranslation("controls-frameworks");
  const [chosen, setChosen] = useState<string[]>([]);
  return (
    <FormDialog
      title={t("activate1", { value: family.name })}
      subtitle={t("mandatoryCategory", { value: family.base.label, second: family.partsLabel })}
      submitLabel={error ? t("tryAgainText") : t("activate1Text", { value: family.name })}
      isSubmitting={isBusy}
      error={error}
      isDirty={false}
      onClose={onCancel}
      onSubmit={() => onConfirm(chosen)}
    >
      <CheckboxList label={family.partsLabel} isDisabled={isBusy} value={[family.base.framework, ...chosen]}
        onChange={(values) => setChosen(available.map((part) => part.framework).filter((framework) => values.includes(framework)))}>
        <CheckboxListItem value={family.base.framework} label={family.base.label} description={family.base.description} isDisabled />
        {available.map((part) => (
          <CheckboxListItem key={part.framework} value={part.framework} label={part.label} description={part.description} />
        ))}
      </CheckboxList>
    </FormDialog>
  );
}
