import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { isExampleReadOnlyError } from "../shared/apiError";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import {
  saveWorkspacePeriods,
  workspacePeriodsKeys,
  workspacePeriodsQuery,
  type WorkspacePeriods,
} from "../shared/workspacePeriods";
import { useActionToast } from "../ui/feedback";
import { SettingRow, SettingRows, SettingsGroup } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { useWorkspaceRead } from "./workspaceReads";

/** The days the pickers offer. The server accepts any value in its range. */
const NOTICE_CHOICES = [7, 14, 30, 60, 90];
const AUDITOR_CHOICES = [30, 90, 180, 365];
const TOKEN_CHOICES = [30, 90, 180, 365];
/** The picker's value for "no limit of the company's own". */
const NO_LIMIT = "none";
/** The longest time to fix the server accepts, in days (ten years). */
const LONGEST_DAYS = 3650;

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
type SeverityDraft = Record<(typeof SEVERITIES)[number], string>;

function draftOf(periods: WorkspacePeriods): SeverityDraft {
  return {
    critical: String(periods.criticalDays),
    high: String(periods.highDays),
    medium: String(periods.mediumDays),
    low: String(periods.lowDays),
  };
}

function validDays(raw: string): boolean {
  const days = Number(raw.trim());
  return /^[0-9]+$/.test(raw.trim()) && days >= 1 && days <= LONGEST_DAYS;
}

/** How long each severity may stay open (DESIGN.md 1.6, form drawer). */
function SeverityPeriodsDrawer({ periods, busy, error, onClose, onSave }: {
  periods: WorkspacePeriods;
  busy: boolean;
  error: string | undefined;
  onClose: () => void;
  onSave: (next: WorkspacePeriods) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const form = useRef<HTMLFormElement>(null);
  const [initial] = useState(() => draftOf(periods));
  const [draft, setDraft] = useState(initial);
  const [submitted, setSubmitted] = useState(false);
  const field = (severity: keyof SeverityDraft) => (
    <TextInput
      label={t(`periods.${severity}`)}
      inputMode="numeric"
      value={draft[severity]}
      isRequired
      isDisabled={busy}
      status={submitted && !validDays(draft[severity])
        ? { type: "error", message: t("periods.range", { max: formatNumber(LONGEST_DAYS) }) }
        : undefined}
      onChange={(value) => setDraft((current) => ({ ...current, [severity]: value }))}
    />
  );
  return (
    <FormDrawer
      title={t("periods.severity")}
      subtitle={t("periods.severityHint")}
      onClose={onClose}
      onSubmit={() => {
        setSubmitted(true);
        if (busy) return;
        if (!SEVERITIES.every((severity) => validDays(draft[severity]))) {
          focusFirstInvalidNextFrame(form.current);
          return;
        }
        onSave({
          ...periods,
          criticalDays: Number(draft.critical),
          highDays: Number(draft.high),
          mediumDays: Number(draft.medium),
          lowDays: Number(draft.low),
        });
      }}
      submitLabel={t("periods.save")}
      isSubmitting={busy}
      isDirty={SEVERITIES.some((severity) => draft[severity].trim() !== initial[severity])}
      error={error}
      formRef={form}
    >
      {field("critical")}
      {field("high")}
      {field("medium")}
      {field("low")}
    </FormDrawer>
  );
}

/**
 * The periods a company chooses for itself: how long a finding may stay open, how early the end of a published
 * document is announced, and the longest an auditor's access and an API token last. A picker saves as it changes.
 */
export function WorkspacePeriodsSettings({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const [editing, setEditing] = useState(false);
  const query = useQuery(workspacePeriodsQuery(access));
  useWorkspaceRead("periods", {
    failed: query.isError,
    hasResult: !!query.data,
    isRetrying: query.isFetching,
    retry: () => void query.refetch(),
  });
  const save = useMutation({
    mutationFn: saveWorkspacePeriods,
    onSuccess: (next: WorkspacePeriods) => {
      client.setQueryData(workspacePeriodsKeys.read(access), next);
      setEditing(false);
      toast.done(t("periods.saved"));
    },
    onError: (error) => {
      // The open drawer shows its own failure.
      if (!editing && !isExampleReadOnlyError(error)) toast.failed(t("periods.failed"));
    },
  });
  const shown = save.isPending ? save.variables : query.data;
  const value = (row: (periods: WorkspacePeriods) => ReactNode) => shown
    ? row(shown)
    : query.isPending
      ? <InlineTextSkeleton label={t("periods.loading")} />
      : <Text color="secondary">{t("settings.unavailable")}</Text>;
  const picker = (
    label: string,
    choices: number[],
    current: number | null,
    limitOptional: boolean,
    change: (days: number | null, saved: WorkspacePeriods) => WorkspacePeriods,
  ) => (
    <Selector
      label={label}
      isLabelHidden
      presentation="adaptive"
      value={current === null ? NO_LIMIT : String(current)}
      // A period saved through the API that the picker does not offer still shows as the current choice.
      options={[
        ...(limitOptional ? [{ value: NO_LIMIT, label: t("periods.noLimit") }] : []),
        ...[...new Set(current === null ? choices : [...choices, current])]
          .sort((a, b) => a - b)
          .map((days) => ({ value: String(days), label: t("sessions.days", { count: days }) })),
      ]}
      isLoading={save.isPending}
      isReadOnly={save.isPending}
      onChange={(next) => {
        const days = next === NO_LIMIT ? null : Number(next);
        if (save.isPending || !query.data || days === current) return;
        save.mutate(change(days, query.data));
      }}
    />
  );

  return (
    <SettingsGroup title={t("periods.title")}>
      <SettingRows aria-label={t("periods.title")}>
        <SettingRow
          label={t("periods.severity")}
          labelTooltip={t("periods.severityHint")}
          description={shown && t("periods.severityValue", {
            critical: formatNumber(shown.criticalDays),
            high: formatNumber(shown.highDays),
            medium: formatNumber(shown.mediumDays),
            low: formatNumber(shown.lowDays),
          })}
          value={value(() => (
            <Button
              label={t("periods.change")}
              variant="secondary"
              isDisabled={save.isPending || !query.data}
              onClick={() => {
                save.reset();
                setEditing(true);
              }}
            />
          ))}
        />
        <SettingRow
          keepValueWhole
          label={t("periods.notice")}
          labelTooltip={t("periods.noticeHint")}
          value={value((periods) => picker(t("periods.notice"), NOTICE_CHOICES, periods.proofNoticeDays, false, (days, saved) => ({
            ...saved,
            proofNoticeDays: days ?? saved.proofNoticeDays,
          })))}
        />
        <SettingRow
          keepValueWhole
          label={t("periods.auditor")}
          labelTooltip={t("periods.auditorHint")}
          value={value((periods) => picker(t("periods.auditor"), AUDITOR_CHOICES, periods.auditorAccessMaxDays, true, (days, saved) => ({
            ...saved,
            auditorAccessMaxDays: days,
          })))}
        />
        <SettingRow
          keepValueWhole
          label={t("periods.token")}
          labelTooltip={t("periods.tokenHint")}
          value={value((periods) => picker(t("periods.token"), TOKEN_CHOICES, periods.apiAccessMaxDays, true, (days, saved) => ({
            ...saved,
            apiAccessMaxDays: days,
          })))}
        />
      </SettingRows>
      {editing && query.data && (
        <SeverityPeriodsDrawer
          periods={query.data}
          busy={save.isPending}
          error={save.isError && !isExampleReadOnlyError(save.error) ? t("periods.failed") : undefined}
          onClose={() => setEditing(false)}
          onSave={(next) => save.mutate(next)}
        />
      )}
    </SettingsGroup>
  );
}
