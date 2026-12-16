import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/incidents-actions-registers";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { ApiError, isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { eventKindLabel, systemActorLabel, VIEWED_EVENT_KIND_SET } from "./eventLabels";
import {
  activityRecordTypeLabel,
  type ActivityQueryFilters,
} from "./filters";
import { exportActivity, type ActivityExportFormat } from "./transport";

function triggerBrowserDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  }
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return translate("bytes", { size: formatCount(bytes) });
  if (bytes < 1024 * 1024) return translate("kib", { value: (bytes / 1024).toFixed(1) });
  return translate("mib", { value: (bytes / (1024 * 1024)).toFixed(2) });
}

function readsLabel(reads: ActivityQueryFilters["reads"], kinds: readonly string[]): string {
  if (reads === "include") return translate("changesAndViewedEvents");
  if (reads === "only") return translate("viewedEventsOnly");
  if (kinds.length > 0) {
    return kinds.some((kind) => VIEWED_EVENT_KIND_SET.has(kind))
      ? translate("selectedEventTypesIncludesViewed")
      : translate("selectedEventTypes");
  }
  return translate("changesOnlyViewedEventsHidden");
}

export function ActivityExportDialog({
  isOpen,
  filters,
  actorLabels,
  recordLabel,
  disabledReason,
  onClose,
  onAccessChange,
}: {
  isOpen: boolean;
  filters: ActivityQueryFilters;
  actorLabels: ReadonlyMap<string, string>;
  recordLabel: string | null;
  disabledReason?: string;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const toast = useActionToast();
  const [format, setFormat] = useState<ActivityExportFormat>("csv");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [lastAttemptFailed, setLastAttemptFailed] = useState(false);
  const [attemptSeq, setAttemptSeq] = useState(0);
  const [receipt, setReceipt] = useState<{
    filename: string;
    byteSize: number;
    contentDigest: string | null;
    exportedAt: string;
  } | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const formRef = useRef<HTMLFormElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);
  const retryButtonRef = useRef<HTMLButtonElement | null>(null);
  const pendingFocusRef = useRef<"done" | "retry" | null>(null);

  useEffect(() => {
    if (!isOpen) {
      abortRef.current?.abort();
      abortRef.current = null;
      pendingFocusRef.current = null;
      setSubmitting(false);
      setError(undefined);
      setLastAttemptFailed(false);
      setReceipt(null);
    }
  }, [isOpen]);

  useEffect(() => () => {
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  useEffect(() => {
    if (!isOpen || submitting || pendingFocusRef.current === null) return;
    const target = pendingFocusRef.current;
    pendingFocusRef.current = null;
    if (target === "done") {
      doneButtonRef.current?.focus();
    } else if (target === "retry") {
      if (retryButtonRef.current && !retryButtonRef.current.disabled) {
        retryButtonRef.current.focus();
      } else {
        formRef.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
      }
    }
  }, [isOpen, submitting, attemptSeq]);

  async function handleExport() {
    if (submitting || Boolean(disabledReason)) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setSubmitting(true);
    setError(undefined);
    try {
      const downloaded = await exportActivity(filters, format, controller.signal);
      if (controller.signal.aborted) return;
      triggerBrowserDownload(downloaded.blob, downloaded.filename);
      setReceipt({
        filename: downloaded.filename,
        byteSize: downloaded.blob.size,
        contentDigest: downloaded.contentDigest,
        exportedAt: new Date().toISOString(),
      });
      setLastAttemptFailed(false);
      pendingFocusRef.current = "done";
      setAttemptSeq((count) => count + 1);
      toast.done(t("activityExportedAs", { value: format.toUpperCase() }));
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onClose();
        onAccessChange(failure);
        return;
      }
      setLastAttemptFailed(true);
      pendingFocusRef.current = "retry";
      setAttemptSeq((count) => count + 1);
      if (failure instanceof ApiError && failure.status === 422) {
        setError(t("thisFilteredRangeExceedsTheExportSize"));
      } else {
        setError(t("activityExportCouldNotBeGeneratedTry"));
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        if (!controller.signal.aborted) setSubmitting(false);
      }
    }
  }

  const periodText = filters.from && filters.to
    ? t("toUTC", { value: formatDate(filters.from), value2: formatDate(filters.to) })
    : filters.from
      ? t("fromUTC", { value: formatDate(filters.from) })
      : filters.to
        ? t("untilUTC", { value: formatDate(filters.to) })
        : t("allRecordedDates");

  const actorsText = filters.actors.length > 0
    ? filters.actors
      .map((id) => actorLabels.get(id) ?? systemActorLabel(id) ?? UNKNOWN_MEMBER_LABEL)
      .join(", ")
    : t("allActors");

  const resolvedRecordLabel = filters.recordId
    ? (recordLabel
      ?? (filters.recordType === "member"
        ? (actorLabels.get(filters.recordId) ?? (filters.recordId === "system" ? t("system") : UNKNOWN_MEMBER_LABEL))
        : filters.recordId))
    : null;

  const recordText = filters.recordType
    ? (resolvedRecordLabel
      ? `${activityRecordTypeLabel(filters.recordType)}: ${resolvedRecordLabel}`
      : activityRecordTypeLabel(filters.recordType))
    : t("allRecords");

  const eventTypesText = filters.kinds.length > 0
    ? filters.kinds.map(eventKindLabel).join(", ")
    : t("allEventTypes");

  const hasNarrowingFilters = Boolean(
    filters.from
    || filters.to
    || filters.actors.length > 0
    || filters.recordType
    || filters.kinds.length > 0
    || filters.q.trim() !== "",
  );

  const downloadLabel = format === "csv" ? t("downloadCSV") : t("downloadJSON");
  const showDonePrimary = Boolean(receipt) && !error && !lastAttemptFailed;

  return (
    <FormDialog
      isOpen={isOpen}
      title={t("exportActivity")}
      onClose={onClose}
      onSubmit={() => {
        if (showDonePrimary) {
          onClose();
        } else {
          void handleExport();
        }
      }}
      submitLabel={downloadLabel}
      cancelLabel={receipt ? t("done") : t("cancel")}
      isSubmitting={submitting}
      disabledReason={disabledReason}
      formRef={formRef}
      useFormLayout={false}
      footer={showDonePrimary ? (
        <>
          <Button
            type="button"
            label={downloadLabel}
            variant="secondary"
            isLoading={submitting}
            isDisabled={submitting || Boolean(disabledReason)}
            onClick={() => { void handleExport(); }}
          />
          <Button
            ref={doneButtonRef}
            type="button"
            label={t("done")}
            variant="primary"
            isDisabled={submitting}
            onClick={onClose}
          />
        </>
      ) : undefined}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title={<Heading level={2}>{t("exportFailed")}</Heading>}
          description={error}
          endContent={(
            <Button
              ref={retryButtonRef}
              type="button"
              label={t("retry")}
              variant="secondary"
              isDisabled={submitting || Boolean(disabledReason)}
              onClick={() => { void handleExport(); }}
            />
          )}
        />
      )}

      <Text color="secondary">
        {t("exportsIncludeRecordedActivityMetadataOnlyAnd")}</Text>

      <TightStack>
        <Text type="label">{t("format")}</Text>
        <SegmentedControl
          label={t("exportFormat")}
          value={format}
          isDisabled={submitting}
          onChange={(value) => {
            if (value === "csv" || value === "json") {
              setFormat(value);
              setError(undefined);
              setLastAttemptFailed(false);
            }
          }}
        >
          <SegmentedControlItem value="csv" label={t("csv")} />
          <SegmentedControlItem value="json" label={t("json")} />
        </SegmentedControl>
      </TightStack>

      <Facts placement="stack">
        <MetadataListItem label={t("scope")}>{readsLabel(filters.reads, filters.kinds)}</MetadataListItem>
        {!hasNarrowingFilters && (
          <MetadataListItem label={t("filters")}>{t("allDatesActorsRecordsAndEventTypes")}</MetadataListItem>
        )}
        {(filters.from || filters.to) && (
          <MetadataListItem label={t("dateRange")}>{periodText}</MetadataListItem>
        )}
        {filters.actors.length > 0 && (
          <MetadataListItem label={t("actor")}>{actorsText}</MetadataListItem>
        )}
        {filters.recordType && (
          <MetadataListItem label={t("record")}>{recordText}</MetadataListItem>
        )}
        {filters.kinds.length > 0 && (
          <MetadataListItem label={t("eventTypes")}>{eventTypesText}</MetadataListItem>
        )}
        {filters.q.trim() !== "" && (
          <MetadataListItem label={t("search")}>{filters.q.trim()}</MetadataListItem>
        )}
      </Facts>

      {receipt && (
        <>
          <Divider />
          <PeekBlock title={t("exportReceipt")}>
            <Facts placement="peek">
              <MetadataListItem label={t("file")}>
                <MachineText>{receipt.filename}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("size")}>
                <Text hasTabularNumbers>{formatByteSize(receipt.byteSize)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("exported")}>
                <DateText value={receipt.exportedAt} withTime />
              </MetadataListItem>
              {receipt.contentDigest && (
                <MetadataListItem label={t("sha256Fingerprint")}>
                  <Identifier value={receipt.contentDigest} label={t("sha256Fingerprint")} />
                </MetadataListItem>
              )}
            </Facts>
            {receipt.contentDigest && (
              <Text type="supporting" color="secondary">
                {t("matchThisSHA256FingerprintToCheck")}</Text>
            )}
          </PeekBlock>
        </>
      )}
    </FormDialog>
  );
}
