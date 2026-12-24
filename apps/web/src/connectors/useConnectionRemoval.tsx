import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isRoleRestricted } from "../workspace-session/selectors";
import { ConnectionSetOnServerError, connectorSettingsQueryOptions, readAgainNow, removeConnection } from "./connectorSettings";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

// The settings transaction also clears the active credential and resets inventory
// for these providers. A separate reconnect cannot restore a wiped credential.
const sealed = new Set<ConnectorProvider>([
  "digitalocean", "render", "mongodb_atlas", "azure_devops", "bitbucket", "gitlab", "jumpcloud",
]);

/** The individual connection pages use the same confirmation and removal as ConnectorScreen. */
export function useConnectionRemoval(access: WorkspaceAccess, provider: ConnectorProvider) {
  const { t } = useTranslation("workspace-admin");
  const label = providerDisplay[provider].label;
  const toast = useActionToast();
  const client = useQueryClient();
  const { isExampleWorkspace, settled } = useExampleIdentity(access);
  const enabled = settled && !isExampleWorkspace && !isRoleRestricted(access, "setup-check");
  const settings = useQuery({ ...connectorSettingsQueryOptions(access, provider), enabled });
  const [confirmation, setConfirmation] = useState<{ disconnected: boolean } | null>(null);
  const waiting = useRef<AbortController | null>(null);
  useEffect(() => () => waiting.current?.abort(), []);
  const remove = useMutation({
    mutationFn: (disconnected: boolean) => {
      waiting.current = new AbortController();
      return removeConnection(access, provider, disconnected && !sealed.has(provider), waiting.current.signal);
    },
    onSuccess: (serverConnects) => {
      setConfirmation(null);
      toast.done(t(serverConnects ? "connections.savedRemoved" : "connections.removed", { label }));
      void readAgainNow(client);
    },
  });

  const isSaved = enabled && settings.isSuccess && settings.data.fields.some((field) => field.source === "app");

  const { reset } = remove;
  const ask = useCallback((disconnected: boolean) => {
    reset();
    setConfirmation({ disconnected });
  }, [reset]);

  function items(disconnected: boolean, divider = false): MoreMenuProps["items"] {
    if (!isSaved) return [];
    return [
      ...(divider ? [{ type: "divider" as const }] : []),
      {
        label: t("connections.remove"),
        variant: "destructive",
        isDisabled: remove.isPending,
        onClick: () => ask(disconnected),
      },
    ];
  }

  const dialog = (
    <OverlayPresence value={confirmation}>
      {(current) => (
        <ConfirmDialog
          cancelLabel={t("cancel")}
          onClose={() => setConfirmation(null)}
          title={t("connections.confirmRemove", { label })}
          description={t(settings.data?.serverConnects ? "connections.removeSavedHint"
            : provider === "aws" ? "connections.removeAwsHint" : "connections.removeHint", { label })}
          actionLabel={t("connections.remove")}
          actionVariant="destructive"
          isBusy={remove.isPending}
          error={remove.error && !isAuthError(remove.error)
            ? t(remove.error instanceof ConnectionSetOnServerError ? "connections.removeServerSet" : "connections.removeFailed", { label })
            : undefined}
          onConfirm={() => remove.mutate(current.disconnected)}
        />
      )}
    </OverlayPresence>
  );
  return { items, isSaved, ask, dialog };
}
