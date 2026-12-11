import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { ApiError, CollectionPauseNotice, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { reachesSection } from "../workspace-session/capabilities";
import type { ConfirmableInstallationMode } from "./transport";
import { useInstallationIdentity } from "./useInstallationIdentity";

function AdminInstallationNotice({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { identity, confirming, confirm } = useInstallationIdentity(access, onAccessChange);
  const [pendingMode, setPendingMode] = useState<ConfirmableInstallationMode | null>(null);
  const [confirmError, setConfirmError] = useState("");
  const toast = useActionToast();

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
      toast.done(targetMode === "production" ? "Confirmed as production" : "Confirmed as restore drill");
    } else if (result.error) {
      setConfirmError(result.error);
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
        title="Collection is permanently paused"
        description={backupTime ? (
          <>
            This copy is confirmed as a restore drill from the backup taken {backupTime}. Scheduled and manual collection stay off.
          </>
        ) : (
          "This copy is confirmed as a restore drill. Scheduled and manual collection stay off."
        )}
      />
    );
  }

  const dialogTitle = pendingMode === "production"
    ? "Confirm as production?"
    : "Confirm as restore drill?";
  const dialogDescription = pendingMode === "production"
    ? "Scheduled and manual collection will resume. Make sure the previous production instance is stopped so only this copy collects."
    : "Collection stays permanently paused on this copy. To run production from this backup later, restore the backup again and confirm it as production.";
  const dialogActionLabel = pendingMode === "production" ? "Confirm production" : "Confirm drill";

  return (
    <>
      <Banner
        status="warning"
        role="alert"
        collapsible={false}
        title="Collection is paused after a restore"
        description={backupTime ? (
          <>
            This database was restored from a backup taken {backupTime}. Confirm whether this is the production instance or a restore drill.
          </>
        ) : (
          "This database was restored from a backup. Confirm whether this is the production instance or a restore drill."
        )}
        endContent={(
          <Actions>
            <Button
              label="Confirm production"
              variant="secondary"
              onClick={() => openConfirm("production")}
            />
            <Button
              label="Confirm drill"
              variant="secondary"
              onClick={() => openConfirm("drill")}
            />
          </Actions>
        )}
      />
      <ConfirmDialog
        isOpen={pendingMode !== null}
        title={dialogTitle}
        description={dialogDescription}
        actionLabel={dialogActionLabel}
        actionVariant="primary"
        isBusy={confirming}
        error={confirmError || undefined}
        onClose={closeConfirm}
        onConfirm={() => { void handleConfirm(); }}
      />
    </>
  );
}

function PausedCollectionPlainText({ collectionPause }: { collectionPause: CollectionPauseNotice }) {
  const backupTime = collectionPause.restoredFromBackupAt ? (
    <DateText value={collectionPause.restoredFromBackupAt} withTime />
  ) : null;

  if (collectionPause.mode === "drill") {
    return (
      <Text color="secondary">
        {backupTime ? (
          <>Collection is paused. This copy is a restore drill from the backup taken {backupTime}.</>
        ) : (
          "Collection is paused because this copy is a restore drill."
        )}
      </Text>
    );
  }

  return (
    <Text color="secondary">
      {backupTime ? (
        <>
          Collection is paused. This database was restored from a backup taken {backupTime}. An administrator must confirm whether this is production or a drill.
        </>
      ) : (
        "Collection is paused after a database restore. An administrator must confirm whether this is production or a drill."
      )}
    </Text>
  );
}

/**
 * Restored-install pause notice placed in `Page`'s `notice` slot on Home and Settings › Workspace.
 * Administrators see the shared warning `Banner` and can confirm production or drill via
 * `ConfirmDialog`; other internal members see the paused state as plain text with no action and
 * never call `/api/installation/identity`.
 */
export function InstallationIdentityNotice({
  access,
  collectionPause,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  collectionPause?: CollectionPauseNotice | null;
  onAccessChange: (error?: ApiError) => void;
}) {
  if (access.workspaceId === "demo") return null;
  if (reachesSection(access, "installationIdentity")) {
    return <AdminInstallationNotice access={access} onAccessChange={onAccessChange} />;
  }
  if (!collectionPause) return null;
  return <PausedCollectionPlainText collectionPause={collectionPause} />;
}
