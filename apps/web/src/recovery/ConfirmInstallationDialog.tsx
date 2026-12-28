import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import type { ConfirmableInstallationMode } from "./transport";
import { useConfirmInstallation } from "./useInstallationIdentity";

/**
 * Asks once more before a restored install is confirmed as production or as a drill copy. The shell holds it, so it
 * stays open while the page under it loads.
 */
export function ConfirmInstallationDialog({
  access,
  mode,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  /** What `AdminInstallationNotice` asked to confirm; the dialog is closed without it. */
  mode: ConfirmableInstallationMode | null;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { confirming, confirm } = useConfirmInstallation(access, onAccessChange);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const isProduction = mode === "production";

  function close() {
    if (confirming) return;
    onClose();
    setError("");
  }

  async function handleConfirm() {
    if (!mode) return;
    setError("");
    const result = await confirm(mode);
    if (!result.ok && result.errorKey) {
      setError(result.errorKey);
      return;
    }
    onClose();
    if (result.ok) {
      toast.done(isProduction ? t("recovery.install.productionConfirmed") : t("recovery.install.drillConfirmed"));
    }
  }

  return (
    <ConfirmDialog
      cancelLabel={t("cancel")}
      isOpen={mode !== null}
      title={isProduction ? t("recovery.install.productionQuestion") : t("recovery.install.drillQuestion")}
      description={isProduction ? t("recovery.install.productionWarning") : t("recovery.install.drillWarning")}
      actionLabel={isProduction ? t("recovery.install.confirmProduction") : t("recovery.install.confirmDrill")}
      actionVariant="primary"
      isBusy={confirming}
      error={error ? t(error) : undefined}
      onClose={close}
      onConfirm={() => { void handleConfirm(); }}
    />
  );
}
