import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { useCallback, useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ExactControlPicker from "../controls/ExactControlPicker";
import type { Control } from "../controls/transport";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

/** Bridges ExactControlPicker's render-prop selection into FormDrawer's footer submit state. */
function PickerBridge({ selected, locked, onSync }: {
  selected: Control | undefined;
  locked: boolean;
  onSync: (selected: Control | undefined, locked: boolean) => void;
}) {
  useEffect(() => {
    onSync(selected, locked);
  }, [selected, locked, onSync]);
  return null;
}

export default function TreatmentControlForm({ access, riskRevision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess;
  riskRevision: number;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (control: Control) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [choice, setChoice] = useState<{ selected?: Control; locked: boolean }>({ locked: false });
  const syncChoice = useCallback((nextSelected: Control | undefined, nextLocked: boolean) => {
    setChoice((current) => (current.selected === nextSelected && current.locked === nextLocked
      ? current : { selected: nextSelected, locked: nextLocked }));
  }, []);

  const { showMissing, missingStatus } = useMissingInput(choice.selected ? null : ["control", t("risks.chooseControl")]);
  return (
    <FormDrawer
      title={t("risks.addControl")}
      subtitle={t("risks.linkControlHint", { revision: formatInlineCount(riskRevision) })}
      submitLabel={t("risks.linkControl")}
      isSubmitting={busy}
      isSubmitDisabled={choice.locked}
      onMissing={showMissing}
      isDirty={choice.selected !== undefined}
      error={error || undefined}
      onSubmit={() => { if (choice.selected && !choice.locked) save(choice.selected); }}
      onClose={cancel}
    >
      <ExactControlPicker
        access={access}
        disabled={busy}
        onAccessError={onAccessError}
        actions={(selected, locked) => <PickerBridge selected={selected} locked={locked} onSync={syncChoice} />}
      />
      <MissingNote status={missingStatus("control")} />
    </FormDrawer>
  );
}
