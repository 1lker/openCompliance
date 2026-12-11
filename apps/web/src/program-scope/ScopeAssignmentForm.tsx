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

export default function ScopeAssignmentForm({ access, revision, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess;
  revision: number;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (entry: ScopeEntry) => void;
  cancel: () => void;
}) {
  const [selection, setSelection] = useState<ScopeSelectionItem[]>([]);
  const selected = toScopeEntry(selection[0]);

  function submit() {
    if (!busy && selected) save(selected);
  }

  return (
    <FormDrawer
      title="Assign scope entry"
      subtitle={`Control revision ${revision}`}
      size="wide"
      submitLabel="Save scope assignment"
      isSubmitting={busy}
      isSubmitDisabled={!selected}
      disabledReason={!selected ? "Choose a scope entry." : undefined}
      isDirty={selected !== undefined}
      error={error || undefined}
      onSubmit={submit}
      onClose={cancel}
    >
      <ScopeEntryPicker
        access={access}
        mode="register"
        selected={selection}
        onChange={setSelection}
        limit={1}
        trayPlacement="drawer-footer"
        disabled={busy}
        emptyText="No scope entries yet. Add an entry in Program scope."
        onAccessError={onAccessError}
      />
      {selected && (
        <WrittenText as="p" id="selected-scope-description">
          {selected.description}
        </WrittenText>
      )}
    </FormDrawer>
  );
}
