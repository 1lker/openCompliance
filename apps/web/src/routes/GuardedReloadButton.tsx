import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useRef, useState } from "react";
import { getUnsavedChanges } from "../shared/unsavedChanges";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";

/**
 * Retry button for a screen whose code failed to load. Reloads the page at the same address
 * right away when no open drawer or form holds unsaved changes; otherwise confirms through the
 * shared `ConfirmDialog` so the member can stay without losing input.
 */
export function GuardedReloadButton({
  label,
  onReload = () => window.location.reload(),
}: {
  label?: string;
  onReload?: () => void;
}) {
  const { t } = useTranslation("shell-home");
  const [pendingLabels, setPendingLabels] = useState<string[] | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  function handleClick() {
    const { dirty, labels } = getUnsavedChanges();
    if (!dirty) {
      onReload();
      return;
    }
    setPendingLabels(labels);
  }

  return (
    <>
      <Button ref={triggerRef} label={label ?? t("shell.retry")} onClick={handleClick} />
      <OverlayPresence value={pendingLabels}>
        {(labels) => (
          <ConfirmDialog
            isOpen
            onClose={() => setPendingLabels(null)}
            title={t("states.reloadTitle")}
            description={labels.length === 1 && labels[0]
              ? t("states.discardForm", { name: labels[0] })
              : t("states.discardAll")}
            actionLabel={t("states.reloadPage")}
            actionVariant="destructive"
            cancelLabel={t("states.edit")}
            returnFocusFallbackRef={triggerRef}
            onConfirm={() => {
              setPendingLabels(null);
              onReload();
            }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
