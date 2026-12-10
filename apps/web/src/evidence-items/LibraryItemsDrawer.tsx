import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import { InlineFacts, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  cadenceText, ITEM_NEED_LABELS, ITEM_TYPE_LABELS, type EvidenceItemLibraryChange,
} from "./transport";

/**
 * The starter library's evidence items a control does not hold yet, and items a newer library
 * changed. Nothing changes until the operator takes the ones they want. Every offered item starts
 * chosen; what the operator unchecks stays unchecked while it is still offered.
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
  useEffect(() => {
    setSkipped((current) => {
      if (current.length === 0) return current;
      const offeredIds = new Set(changes.map((change) => change.libraryItemId));
      const stillOffered = current.filter((id) => offeredIds.has(id));
      return stillOffered.length === current.length ? current : stillOffered;
    });
  }, [changes]);
  const hasOffers = changes.length > 0;
  const hasUpdates = changes.some((change) => change.change === "changed");
  const chosen = changes.map((change) => change.libraryItemId).filter((id) => !skipped.includes(id));
  const isDirty = chosen.length < changes.length;
  return (
    <FormDrawer
      title="Starter library items"
      subtitle={hasOffers ? "Choose the items this control should list. The rest stay offered here." : undefined}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={hasOffers ? () => onApply(chosen) : undefined}
      submitLabel={hasOffers
        ? (changes.every((change) => change.change === "added") ? "Add chosen items" : "Apply chosen items")
        : undefined}
      cancelLabel={hasOffers ? "Cancel" : "Close"}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error}
      disabledReason={hasOffers && chosen.length === 0 ? "Choose at least one item." : undefined}
    >
      {hasUpdates && (
        <Text as="p" color="secondary">
          Updated in the library. Applying it records the new text as a new revision.
        </Text>
      )}
      {hasOffers ? (
        <CheckboxList label="Evidence items" isLabelHidden value={chosen} hasDividers isDisabled={busy}
          onChange={(next) => setSkipped(changes.map((change) => change.libraryItemId).filter((id) => !next.includes(id)))}>
          {changes.map((change) => (
            <CheckboxListItem key={change.libraryItemId} value={change.libraryItemId} align="first-line"
              label={<Text as="span" weight="semibold" dir="auto">{change.shipped.name}</Text>}
              description={(
                <TightStack>
                  <InlineFacts
                    items={[
                      change.change === "changed" && "Updated",
                      ITEM_TYPE_LABELS[change.shipped.type],
                      cadenceText(change.shipped),
                      change.shipped.providingRole,
                      ITEM_NEED_LABELS[change.shipped.need],
                    ]}
                  />
                  <Text dir="auto">{change.shipped.description}</Text>
                </TightStack>
              )} />
          ))}
        </CheckboxList>
      ) : (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No library items left to review"
          description="All offered items have already been applied or withdrawn. Close this drawer to see the control's current items."
        />
      )}
    </FormDrawer>
  );
}
