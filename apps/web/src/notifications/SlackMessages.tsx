import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SecretField } from "../ui/forms/SecretField";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { Facts, InlineRow } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { notificationChoiceKeys } from "./choicesTransport";
import {
  readSlackMessages, removeSlackMessages, saveSlackMessages, slackMessagesKey, testSlackMessages, type SlackMessages,
} from "./slackMessagesTransport";

const t = i18n.getFixedT(null, "shell-home");

/** How a Slack bot token begins. */
const BOT_TOKEN_PREFIX = "xoxb-";
/** When the log is read again after a test: Slack has usually answered by then. */
const TEST_REFRESH_MS = 2_500;

export function useSlackMessages(access: WorkspaceAccess) {
  return useQuery({
    queryKey: slackMessagesKey(access),
    queryFn: ({ signal }) => readSlackMessages(access, signal),
  });
}

/** Set up, or for a saved app: Edit, Send test and Remove. */
export function SlackMessagesActions({ access, settings, onChanged }: {
  access: WorkspaceAccess;
  settings: SlackMessages;
  /** Reads the page's channels and log again. */
  onChanged: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [removing, setRemoving] = useState(false);
  const cache = useQueryClient();
  const toast = useActionToast();
  const key = slackMessagesKey(access);
  const changed = (result: SlackMessages) => {
    cache.setQueryData(key, result);
    // The member's own choices gain or lose their Slack switch.
    void cache.invalidateQueries({ queryKey: notificationChoiceKeys.mine(access), exact: true });
    onChanged();
  };
  const remove = useMutation({
    mutationFn: () => removeSlackMessages(access),
    onSuccess: (result) => {
      setRemoving(false);
      toast.done(t("notifications.slackMessages.removed"));
      changed(result);
    },
  });
  const test = useMutation({
    mutationFn: () => testSlackMessages(access),
    onSuccess: () => {
      toast.done(t("notifications.testMessageQueued"));
      window.setTimeout(() => {
        void cache.invalidateQueries({ queryKey: key, exact: true });
        onChanged();
      }, TEST_REFRESH_MS);
    },
    onError: (failure) => {
      if (!isAuthError(failure)) toast.failed(t("notifications.testQueueFailure"));
    },
  });
  return (
    <>
      <InlineRow justify="end">
        <Button
          label={settings.connection ? t("notifications.emailSetup.edit") : t("notifications.emailSetup.setUp")}
          aria-label={settings.connection ? t("notifications.slackMessages.edit") : t("notifications.slackMessages.setUp")}
          variant="secondary"
          onClick={() => setEditing(true)}
        />
        {settings.connection && (
          <MoreMenu
            label={t("notifications.slackMessages.actions")}
            alignment="end"
            items={[
              { label: t("notifications.sendTest"), isDisabled: test.isPending, onClick: () => test.mutate() },
              {
                label: t("notifications.emailSetup.remove"),
                variant: "destructive",
                onClick: () => { remove.reset(); setRemoving(true); },
              },
            ]}
          />
        )}
      </InlineRow>
      {removing && (
        <ConfirmDialog
          cancelLabel={t("notifications.emailSetup.cancel")}
          title={t("notifications.slackMessages.confirmRemove")}
          description={t("notifications.slackMessages.removeConsequence")}
          actionLabel={t("notifications.emailSetup.remove")}
          isBusy={remove.isPending}
          onClose={() => setRemoving(false)}
          error={remove.isError ? t("notifications.slackMessages.removeFailed") : undefined}
          onConfirm={() => remove.mutate()}
        />
      )}
      {editing && (
        <SlackMessagesForm
          access={access}
          settings={settings}
          close={() => setEditing(false)}
          onSaved={changed}
        />
      )}
    </>
  );
}

function saveFailure(error: unknown) {
  switch (apiErrorCode(error)) {
    case "slack_token_refused": return t("notifications.slackMessages.tokenRefused");
    case "slack_permission_missing": return t("notifications.slackMessages.permissionMissing");
    case "encryption_not_configured": return t("notifications.slackMessages.encryption");
    default: return t("notifications.slackMessages.saveFailed");
  }
}

function SlackMessagesForm({ access, settings, close, onSaved }: {
  access: WorkspaceAccess;
  settings: SlackMessages;
  close: () => void;
  onSaved: (result: SlackMessages) => void;
}) {
  const [token, setToken] = useState("");
  const toast = useActionToast();
  // Keep the token out of mutation variables, which the query cache retains.
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => saveSlackMessages(access, token.trim()),
    onSuccess: (result) => {
      setToken("");
      close();
      toast.done(t("notifications.slackMessages.saved"));
      onSaved(result);
    },
  });
  const isSaved = settings.connection?.tokenOpens ?? false;
  const { showMissing, missingStatus } = useMissingInput(
    token.trim().startsWith(BOT_TOKEN_PREFIX) ? null : ["token", t("notifications.slackMessages.tokenNeeded")],
  );
  return (
    <FormDrawer
      title={t("notifications.slackMessages.title")}
      cancelLabel={t("notifications.emailSetup.cancel")}
      submitLabel={t("notifications.emailSetup.save")}
      isDirty={!!token}
      isSubmitting={save.isPending}
      disabledReason={!settings.canSaveSecrets ? t("notifications.slackMessages.encryption")
        : isSaved && !token ? t("common:field.changeToSave") : undefined}
      onMissing={showMissing}
      error={save.isError ? saveFailure(save.error) : undefined}
      onClose={close}
      onSubmit={() => save.mutate()}
    >
      <Facts placement="peek" aria-label={t("notifications.slackMessages.permissions")}>
        <MetadataListItem label={t("notifications.slackMessages.reads")}>{t("notifications.slackMessages.readsWhat")}</MetadataListItem>
        <MetadataListItem label={t("notifications.slackMessages.sends")}>{t("notifications.slackMessages.sendsWhat")}</MetadataListItem>
        <MetadataListItem label={t("notifications.slackMessages.never")}>{t("notifications.slackMessages.neverWhat")}</MetadataListItem>
        {!settings.connection && (
          <MetadataListItem label={t("notifications.slackMessages.startsFor")}>{t("notifications.slackMessages.startsForWho")}</MetadataListItem>
        )}
      </Facts>
      <ActionLink href={settings.createAppUrl} isExternal isFlush label={t("notifications.slackMessages.createApp")} />
      <SecretField
        label={t("notifications.slackMessages.token")}
        status={missingStatus("token")}
        isSaved={isSaved}
        hint={t("notifications.slackMessages.tokenHint")}
        placeholder={BOT_TOKEN_PREFIX}
        value={token}
        onChange={setToken}
        isRequired
        isDisabled={save.isPending}
      />
    </FormDrawer>
  );
}
