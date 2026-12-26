import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { connectorCount } from "../connectors/connectorText";
import { isAuthError } from "../shared/apiError";
import { formatDateTime } from "../ui/format";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { ToggleCard } from "../ui/layout/SettingRow";
import { views } from "../workspace-nav";
import { setAwsInspectorFeed, type AwsConnection } from "./transport";

/** Whether Amazon Inspector's findings enter the vulnerability register, and what the last run read of them. */
export default function InspectorFeedRegion({ access, feed, onConnection }: {
  access: WorkspaceAccess;
  feed: AwsConnection["inspectorFeed"];
  onConnection: (connection: AwsConnection) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const { mutate, isPending } = useMutation({
    mutationFn: (enabled: boolean) => setAwsInspectorFeed(access, enabled),
    onSuccess: (connection) => {
      onConnection(connection);
      toast.done(connection.inspectorFeed.enabled
        ? t("providers.aws.inspectorFeed.turnedOn")
        : t("providers.aws.inspectorFeed.turnedOff"));
    },
    onError: (error) => {
      if (!isAuthError(error)) toast.failed(t("providers.aws.inspectorFeed.saveFailed"));
    },
  });

  function state(): string | undefined {
    if (!feed.enabled) return undefined;
    if (!feed.readAt) return t("providers.aws.inspectorFeed.nextRun");
    if (feed.readState === "not_scanning") return t("providers.aws.inspectorFeed.notScanning");
    const when = formatDateTime(feed.readAt);
    const read = feed.readState === "partial"
      ? t("providers.aws.inspectorFeed.partlyRead", { when })
      : t("providers.aws.inspectorFeed.read", { when });
    const unrated = feed.unratedCount ?? 0;
    return unrated > 0
      ? `${read} ${t("providers.aws.inspectorFeed.unrated", { count: unrated, amount: connectorCount(unrated) })}`
      : read;
  }

  return (
    <Region
      title={views.vulnerabilities.label}
      actions={feed.enabled && (
        <ActionLink href={views.vulnerabilities.href} label={t("providers.aws.inspectorFeed.open")} />
      )}
    >
      <ToggleCard
        title={t("providers.aws.inspectorFeed.switch")}
        description={state()}
        isDescriptionShown
        checked={feed.enabled}
        disabled={isPending}
        onChange={(enabled) => mutate(enabled)}
      />
    </Region>
  );
}
