import { Button } from "@astryxdesign/core/Button";
import { i18n } from "../i18n";
import type { NotificationSettings } from "./transport";
import type { NotificationsController } from "./useNotifications";

const t = i18n.getFixedT(null, "shell-home");

export function testRecipientText(settings: NotificationSettings) {
  if (settings.email && settings.webhook) return t("notifications.yourEmailAndTheWebhook");
  if (settings.email) return t("notifications.yourEmail");
  if (settings.webhook) return t("notifications.theWebhook");
  return t("notifications.configuredChannels");
}

/** The Notifications page header's actions, drawn by the shell. */
export function NotificationsAction({ controller }: { controller: NotificationsController }) {
  const { state, send, sending, refresh } = controller;
  if (state.kind === "unavailable" || state.kind === "error") return null;
  const loaded = state.kind === "ready" ? state.loaded : state.last;
  return (
    <>
      <Button label={t("notifications.refresh")} variant="secondary" isLoading={state.kind === "loading"} onClick={refresh} />
      {loaded?.settings && (
        <Button
          label={t("notifications.sendTest")}
          variant="secondary"
          isLoading={sending}
          tooltip={t("notifications.send", { target: testRecipientText(loaded.settings) })}
          onClick={send}
        />
      )}
    </>
  );
}
