import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  cadenceText, ITEM_NEED_LABELS, ITEM_TYPE_LABELS, type EvidenceItemLibraryChange,
} from "./transport";

/**
 * The starter library's evidence items a control does not hold yet, and items a newer library
 * changed. Nothing changes until the operator takes the ones they want. Every offered item starts
 * chosen; what the operator unchecks stays unchecked while the offer is read again.
 */
export function LibraryItemsDrawer({ isOpen, changes, busy, error, onApply, onClose }: {
  isOpen: boolean;
  changes: EvidenceItemLibraryChange[];
  busy: boolean;
  error: string;
  onApply: (libraryItemIds: string[]) => void;
  onClose: () => void;
}) {
  const [skipped, setSkipped] = useState<string[]>([]);
  useEffect(() => { if (isOpen) setSkipped([]); }, [isOpen]);
  const chosen = changes.map((change) => change.libraryItemId).filter((id) => !skipped.includes(id));
  return (
    <FormDrawer
      title="Starter library items"
      subtitle="Choose the items this control should list. The rest stay offered here."
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => onApply(chosen)}
      submitLabel={changes.every((change) => change.change === "added") ? "Add chosen items" : "Apply chosen items"}
      isSubmitting={busy}
      isDirty={skipped.length > 0}
      error={error}
      disabledReason={chosen.length ? undefined : "Choose at least one item."}
    >
      <CheckboxList label="Evidence items" isLabelHidden value={chosen} hasDividers isDisabled={busy}
        onChange={(next) => setSkipped(changes.map((change) => change.libraryItemId).filter((id) => !next.includes(id)))}>
        {changes.map((change) => (
          <CheckboxListItem key={change.libraryItemId} value={change.libraryItemId}
            label={<Text as="span" weight="semibold" dir="auto">{change.shipped.name}</Text>}
            description={(
              <VStack gap={1}>
                <Text type="supporting">
                  {ITEM_TYPE_LABELS[change.shipped.type]} · {cadenceText(change.shipped)} · {change.shipped.providingRole} · {ITEM_NEED_LABELS[change.shipped.need]}
                </Text>
                <Text dir="auto">{change.shipped.description}</Text>
                {change.change === "changed" && (
                  <Text>Updated in the library. Applying it records the new text as a new revision.</Text>
                )}
              </VStack>
            )} />
        ))}
      </CheckboxList>
    </FormDrawer>
  );
}
