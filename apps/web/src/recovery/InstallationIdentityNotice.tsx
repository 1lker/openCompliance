import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { ApiError, CollectionPauseNotice, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, PageFailure } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { reachesSection } from "../workspace-session/capabilities";
import type { ConfirmableInstallationMode } from "./transport";
import { useInstallationIdentity } from "./useInstallationIdentity";

/**
 * Shell-level restored-install notice for workspace administrators: displays the shared warning
 * `Banner` (and confirmation `ConfirmDialog` while unconfirmed) on every workspace screen, or a
 * retryable `PageFailure` when reading `/api/installation/identity` fails.
 */
export function AdminInstallationNotice({
  access,
  collectionPause,
  showLoadFailure = false,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  collectionPause?: CollectionPauseNotice | null;
  showLoadFailure?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { identity, loadFailed, retrying, retry, confirming, confirm } = useInstallationIdentity(access, onAccessChange);
  const [pendingMode, setPendingMode] = useState<ConfirmableInstallationMode | null>(null);
  const [confirmError, setConfirmError] = useState("");
  const toast = useActionToast();

  if (loadFailed && !identity) {
    if (!collectionPause && !showLoadFailure) return null;
    const knownBackupTime = collectionPause?.restoredFromBackupAt ? (
      <DateText value={collectionPause.restoredFromBackupAt} withTime />
    ) : null;
    const description = collectionPause
      ? collectionPause.mode === "drill"
        ? knownBackupTime
          ? <Trans ns="workspace-admin" i18nKey="recovery.install.drillFailureTime" components={{ date: knownBackupTime }} />
          : t("recovery.install.drillFailure")
        : knownBackupTime
          ? <Trans ns="workspace-admin" i18nKey="recovery.install.restoreFailureTime" components={{ date: knownBackupTime }} />
          : t("recovery.install.restoreFailure")
      : t("recovery.install.pauseUnknown");
    return (
      <PageFailure
        kind="load"
        title={collectionPause ? t("recovery.install.paused") : t("recovery.install.loadFailed")}
        description={description}
        isRetrying={retrying}
        onRetry={retry}
      />
    );
  }

  if (!identity || !identity.collectionPaused) return null;

  function openConfirm(mode: ConfirmableInstallationMode) {
    setConfirmError("");
    setPendingMode(mode);
  }

  function closeConfirm() {
    if (confirming) return;
    setPendingMode(null);
    setConfirmError("");
  }

  async function handleConfirm() {
    if (!pendingMode) return;
    const targetMode = pendingMode;
    setConfirmError("");
    const result = await confirm(targetMode);
    if (result.ok) {
      setPendingMode(null);
      setConfirmError("");
      toast.done(targetMode === "production" ? t("recovery.install.productionConfirmed") : t("recovery.install.drillConfirmed"));
    } else if (result.errorKey) {
      setConfirmError(result.errorKey);
    } else {
      setPendingMode(null);
    }
  }

  const backupTime = identity.restoredFromBackupAt ? (
    <DateText value={identity.restoredFromBackupAt} withTime />
  ) : null;

  if (identity.mode === "drill") {
    return (
      <Banner
        status="warning"
        role="alert"
        collapsible={false}
        title={t("recovery.install.permanent")}
        description={backupTime ? (
          <Trans ns="workspace-admin" i18nKey="recovery.install.drillCopyTime" components={{ date: backupTime }} />
        ) : (
          t("recovery.install.drillCopy")
        )}
      />
    );
  }

  const dialogTitle = pendingMode === "production"
    ? t("recovery.install.productionQuestion")
    : t("recovery.install.drillQuestion");
  const dialogDescription = pendingMode === "production"
    ? t("recovery.install.productionWarning")
    : t("recovery.install.drillWarning");
  const dialogActionLabel = pendingMode === "production" ? t("recovery.install.confirmProduction") : t("recovery.install.confirmDrill");

  return (
    <>
      <Banner
        status="warning"
        role="alert"
        collapsible={false}
        title={t("recovery.install.paused")}
        description={backupTime ? (
          <Trans ns="workspace-admin" i18nKey="recovery.install.confirmCopyTime" components={{ date: backupTime }} />
        ) : (
          t("recovery.install.confirmCopy")
        )}
        endContent={(
          <Actions>
            <Button
              label={t("recovery.install.confirmProduction")}
              variant="secondary"
              onClick={() => openConfirm("production")}
            />
            <Button
              label={t("recovery.install.confirmDrill")}
              variant="secondary"
              onClick={() => openConfirm("drill")}
            />
          </Actions>
        )}
      />
      <ConfirmDialog
        cancelLabel={t("cancel")}
        isOpen={pendingMode !== null}
        title={dialogTitle}
        description={dialogDescription}
        actionLabel={dialogActionLabel}
        actionVariant="primary"
        isBusy={confirming}
        error={confirmError ? t(confirmError) : undefined}
        onClose={closeConfirm}
        onConfirm={() => { void handleConfirm(); }}
      />
    </>
  );
}

/**
 * Quiet read-only pause text for non-administrator internal members on Home. Administrators see
 * `AdminInstallationNotice` in the shared shell banner area instead, and non-administrators never
 * request `/api/installation/identity`.
 */
export function CollectionPausePlainText({
  access,
  collectionPause,
}: {
  access: WorkspaceAccess;
  collectionPause?: CollectionPauseNotice | null;
}) {
  const { t } = useTranslation("workspace-admin");
  if (access.workspaceId === "demo" || reachesSection(access, "installationIdentity") || !collectionPause) {
    return null;
  }

  const backupTime = collectionPause.restoredFromBackupAt ? (
    <DateText value={collectionPause.restoredFromBackupAt} withTime />
  ) : null;

  if (collectionPause.mode === "drill") {
    return (
      <Text color="secondary">
        {backupTime ? (
          <Trans ns="workspace-admin" i18nKey="recovery.install.memberDrillTime" components={{ date: backupTime }} />
        ) : (
          t("recovery.install.memberDrill")
        )}
      </Text>
    );
  }

  return (
    <Text color="secondary">
      {backupTime ? (
        <Trans ns="workspace-admin" i18nKey="recovery.install.memberRestoreTime" components={{ date: backupTime }} />
      ) : (
        t("recovery.install.memberRestore")
      )}
    </Text>
  );
}
