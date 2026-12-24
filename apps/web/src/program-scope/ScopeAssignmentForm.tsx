import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WrittenText } from "../ui/WrittenText";
import { ScopeEntryPicker, type ScopeSelectionItem } from "./ScopeEntryPicker";
import type { ScopeEntry } from "./transport";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

function toScopeEntry(item: ScopeSelectionItem | undefined): ScopeEntry | undefined {
  if (!item || item.description === undefined || item.createdAt === undefined || item.createdByMemberId === undefined) {
    return undefined;
  }
  return {
    id: item.id,
    kind: item.kind,
    name: item.name,
    description: item.description,
    createdAt: item.createdAt,
    createdByMemberId: item.createdByMemberId,
  };
}

export default function ScopeAssignmentForm({ access, controlTitle, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess;
  controlTitle: string;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (entries: ScopeEntry[]) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [selection, setSelection] = useState<ScopeSelectionItem[]>([]);
  const selectedEntries = selection.map(toScopeEntry).filter((entry): entry is ScopeEntry => entry !== undefined);
  const singleSelected = selectedEntries.length === 1 ? selectedEntries[0] : undefined;

  function submit() {
    if (!busy && selectedEntries.length > 0) save(selectedEntries);
  }

  const { showMissing, missingStatus } = useMissingInput(selectedEntries.length === 0 ? ["entries", translate("chooseScope")] : null);
  return (
    <FormDrawer
      cancelLabel={t("cancel")}
      title={translate("assignScopeEntry")}
      subtitle={controlTitle}
      size="wide"
      submitLabel={selectedEntries.length > 1 ? translate("assignEntries", { value: formatCount(selectedEntries.length) }) : translate("saveScope")}
      isSubmitting={busy}
      onMissing={showMissing}
      isDirty={selectedEntries.length > 0}
      error={error || undefined}
      onSubmit={submit}
      onClose={cancel}
    >
      <ScopeEntryPicker
        access={access}
        mode="register"
        selected={selection}
        onChange={setSelection}
        limit={20}
        trayPlacement="drawer-footer"
        disabled={busy}
        emptyText={translate("scopeEmpty")}
        onAccessError={onAccessError}
      />
      <MissingNote status={missingStatus("entries")} />
      {singleSelected && (
        <WrittenText as="p" id="selected-scope-description">
          {singleSelected.description}
        </WrittenText>
      )}
    </FormDrawer>
  );
}
