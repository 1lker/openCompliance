import { useTranslation } from "react-i18next";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import { EmptyState, InlineFacts, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  cadenceText, ITEM_NEED_LABELS, ITEM_TYPE_LABELS, type EvidenceItemLibraryChange,
} from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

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
  const { t } = useTranslation("evidence-connectors");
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
  const { showMissing, missingStatus } = useMissingInput(hasOffers && chosen.length === 0 ? ["items", t("evidence.chooseAtLeastOneItem")] : null, isOpen);
  return (
    <FormDrawer
      title={t("evidence.starterLibraryItems")}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={hasOffers ? () => onApply(chosen) : undefined}
      submitLabel={hasOffers
        ? (changes.every((change) => change.change === "added") ? t("evidence.addChosenItems") : t("evidence.applyChosenItems"))
        : undefined}
      cancelLabel={hasOffers ? t("evidence.cancel") : t("evidence.close")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error}
      onMissing={showMissing}
    >
      {hasOffers ? (
        <FormSection title={t("evidence.evidenceItems")} description={t("evidence.chooseTheItemsThisControlShouldList")}>
        {hasUpdates && (
          <Text as="p" color="secondary">
            {t("evidence.applyingAnUpdatedItemRecordsItsNewText")}
          </Text>
        )}
        <CheckboxList label={t("evidence.evidenceItems")} status={missingStatus("items")} isLabelHidden value={chosen} isDisabled={busy}
          onChange={(next) => setSkipped(changes.map((change) => change.libraryItemId).filter((id) => !next.includes(id)))}>
          {changes.map((change) => (
            <CheckboxListItem key={change.libraryItemId} value={change.libraryItemId} align="first-line"
              label={<Text as="span" weight="semibold" dir="auto">{change.shipped.name}</Text>}
              description={(
                <TightStack>
                  <InlineFacts
                    items={[
                      change.change === "changed" && t("evidence.updated"),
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
        </FormSection>
      ) : (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("evidence.allOfferedItemsHaveAlreadyBeenApplied")}
        >
          {t("evidence.noLibraryItemsLeftToReview")}
        </EmptyState>
      )}
    </FormDrawer>
  );
}
