import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { listOlderControlChoices } from "./controlChoices";
import type { Control } from "./transport";

export default function OlderControlRevisions({ id, access, control, selected, onSelect, onAccessError, disabled }: {
  id: string; access: WorkspaceAccess; control: Control; selected: Control;
  onSelect: (control: Control) => void; onAccessError: (failure: unknown) => void; disabled: boolean;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listOlderControlChoices(access, control, before, signal), [access, control]);
  const history = useScopeRecords(read, onAccessError);
  const cursor = history.page?.nextBefore ?? null;
  const choices = [control, ...(history.page?.items.map(({ snapshot }) => snapshot) ?? [])];

  return (
    <VStack id={id} gap={2}>
      {history.page && (
        <Selector label="Control revision" options={choices.map(({ revision }) => ({
          value: String(revision), label: `Revision ${revision}`,
        }))} value={String(selected.revision)} onChange={(value) => {
          const match = choices.find(({ revision }) => String(revision) === value);
          if (match) onSelect(match);
        }} isDisabled={disabled || history.status === "loading"} width="100%" />
      )}
      {history.page?.items.length === 0 && <Text as="p" color="secondary">No older control revisions found.</Text>}
      <ScopePageActions label="control revisions" status={history.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void history.load(cursor)} />
    </VStack>
  );
}
