import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { isExampleReadOnlyError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SettingRow } from "../ui/layout";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import {
  IDLE_CHOICES,
  MAX_CHOICES,
  saveSessionSettings,
  sessionSettingsKeys,
  sessionSettingsQuery,
  type SessionSettings,
} from "./sessionSettings";
import { useWorkspaceRead } from "./workspaceReads";

/**
 * How long members stay signed in: the time without use after which a session ends, and the longest a session
 * lasts. A choice saves as it changes; the other limit follows when the two would cross.
 */
export function SessionSettingsRows({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(sessionSettingsQuery(access));
  useWorkspaceRead("sessions", {
    failed: query.isError,
    hasResult: !!query.data,
    isRetrying: query.isFetching,
    retry: () => void query.refetch(),
  });
  const save = useMutation({
    mutationFn: saveSessionSettings,
    onSuccess: (next: SessionSettings) => {
      client.setQueryData(sessionSettingsKeys.read(access), next);
      toast.done(t("sessions.saved"));
    },
    onError: (error) => {
      if (!isExampleReadOnlyError(error)) toast.failed(t("sessions.failed"));
    },
  });
  const length = (minutes: number) => minutes % 1440 === 0
    ? t("sessions.days", { count: minutes / 1440 })
    : minutes % 60 === 0
      ? t("sessions.hours", { count: minutes / 60 })
      : t("sessions.minutes", { count: minutes });
  // A limit saved through the API that the pickers do not offer still shows as the current choice.
  const options = (choices: number[], current: number) => [...new Set([...choices, current])]
    .sort((a, b) => a - b)
    .map((minutes) => ({ value: String(minutes), label: length(minutes) }));
  const shown = save.isPending ? save.variables : query.data;
  const picker = (
    label: string,
    choices: number[],
    current: number,
    change: (minutes: number, saved: SessionSettings) => SessionSettings,
  ) => (
    <Selector
      label={label}
      isLabelHidden
      presentation="adaptive"
      value={String(current)}
      options={options(choices, current)}
      isLoading={save.isPending}
      isReadOnly={save.isPending}
      onChange={(value) => {
        const minutes = Number(value);
        if (save.isPending || !query.data || !Number.isInteger(minutes) || minutes === current) return;
        save.mutate(change(minutes, query.data));
      }}
    />
  );
  const value = (row: (settings: SessionSettings) => React.ReactNode) => shown
    ? row(shown)
    : query.isPending
      ? <InlineTextSkeleton label={t("sessions.loading")} />
      : <Text color="secondary">{t("settings.unavailable")}</Text>;

  return (
    <>
      <SettingRow
        keepValueWhole
        label={t("sessions.idle")}
        value={value((settings) => picker(t("sessions.idle"), IDLE_CHOICES, settings.idleMinutes, (idleMinutes, saved) => ({
          idleMinutes,
          maxMinutes: Math.max(saved.maxMinutes, idleMinutes),
        })))}
      />
      <SettingRow
        keepValueWhole
        label={t("sessions.max")}
        value={value((settings) => picker(t("sessions.max"), MAX_CHOICES, settings.maxMinutes, (maxMinutes, saved) => ({
          idleMinutes: Math.min(saved.idleMinutes, maxMinutes),
          maxMinutes,
        })))}
      />
    </>
  );
}
