import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { WrittenText } from "../ui/WrittenText";
import { ScopeEntryPicker, type ScopeSelectionItem } from "./ScopeEntryPicker";
import type { ScopeEntry } from "./transport";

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
  const [selection, setSelection] = useState<ScopeSelectionItem[]>([]);
  const selectedEntries = selection.map(toScopeEntry).filter((entry): entry is ScopeEntry => entry !== undefined);
  const singleSelected = selectedEntries.length === 1 ? selectedEntries[0] : undefined;

  function submit() {
    if (!busy && selectedEntries.length > 0) save(selectedEntries);
  }

  return (
    <FormDrawer
      title="Assign scope entry"
      subtitle={controlTitle}
      size="wide"
      submitLabel={selectedEntries.length > 1 ? `Assign ${selectedEntries.length} scope entries` : "Save scope assignment"}
      isSubmitting={busy}
      isSubmitDisabled={selectedEntries.length === 0}
      disabledReason={selectedEntries.length === 0 ? "Choose at least one scope entry." : undefined}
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
        emptyText="No scope entries yet. Add an entry in Program scope."
        onAccessError={onAccessError}
      />
      {singleSelected && (
        <WrittenText as="p" id="selected-scope-description">
          {singleSelected.description}
        </WrittenText>
      )}
    </FormDrawer>
  );
}
