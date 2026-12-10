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
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function readsLabel(reads: ActivityQueryFilters["reads"], kinds: readonly string[]): string {
  if (reads === "include") return "Changes and viewed events";
  if (reads === "only") return "Viewed events only";
  if (kinds.length > 0) {
    return kinds.some((kind) => VIEWED_EVENT_KIND_SET.has(kind))
      ? "Selected event types (includes viewed)"
      : "Selected event types";
  }
  return "Changes only (viewed events hidden)";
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
      toast.done(`Activity exported as ${format.toUpperCase()}`);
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
        setError("This filtered range exceeds the export size limit. Narrow the date range or filters and try again.");
      } else {
        setError("Activity export could not be generated. Try again.");
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        if (!controller.signal.aborted) setSubmitting(false);
      }
    }
  }

  const periodText = filters.from && filters.to
    ? `${formatDate(filters.from)} to ${formatDate(filters.to)} (UTC)`
    : filters.from
      ? `From ${formatDate(filters.from)} (UTC)`
      : filters.to
        ? `Until ${formatDate(filters.to)} (UTC)`
        : "All recorded dates";

  const actorsText = filters.actors.length > 0
    ? filters.actors
      .map((id) => actorLabels.get(id) ?? systemActorLabel(id) ?? UNKNOWN_MEMBER_LABEL)
      .join(", ")
    : "All actors";

  const resolvedRecordLabel = filters.recordId
    ? (recordLabel
      ?? (filters.recordType === "member"
        ? (actorLabels.get(filters.recordId) ?? (filters.recordId === "system" ? "System" : UNKNOWN_MEMBER_LABEL))
        : filters.recordId))
    : null;

  const recordText = filters.recordType
    ? (resolvedRecordLabel
      ? `${activityRecordTypeLabel(filters.recordType)}: ${resolvedRecordLabel}`
      : activityRecordTypeLabel(filters.recordType))
    : "All records";

  const eventTypesText = filters.kinds.length > 0
    ? filters.kinds.map(eventKindLabel).join(", ")
    : "All event types";

  const hasNarrowingFilters = Boolean(
    filters.from
    || filters.to
    || filters.actors.length > 0
    || filters.recordType
    || filters.kinds.length > 0
    || filters.q.trim() !== "",
  );

  const downloadLabel = format === "csv" ? "Download CSV" : "Download JSON";
  const showDonePrimary = Boolean(receipt) && !error && !lastAttemptFailed;

  return (
    <FormDialog
      isOpen={isOpen}
      title="Export activity"
      subtitle="Downloads every event matching your current filters, newest first."
      onClose={onClose}
      onSubmit={() => {
        if (showDonePrimary) {
          onClose();
        } else {
          void handleExport();
        }
      }}
      submitLabel={downloadLabel}
      cancelLabel={receipt ? "Done" : "Cancel"}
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
            label="Done"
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
          title={<Heading level={2}>Export failed</Heading>}
          description={error}
          endContent={(
            <Button
              ref={retryButtonRef}
              type="button"
              label="Retry"
              variant="secondary"
              isDisabled={submitting || Boolean(disabledReason)}
              onClick={() => { void handleExport(); }}
            />
          )}
        />
      )}

      <Text color="secondary">
        Exports include recorded activity metadata only and never contain access codes, secrets, or
        document files.
      </Text>

      <TightStack>
        <Text type="label">Format</Text>
        <SegmentedControl
          label="Export format"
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
          <SegmentedControlItem value="csv" label="CSV" />
          <SegmentedControlItem value="json" label="JSON" />
        </SegmentedControl>
      </TightStack>

      <Facts placement="stack">
        <MetadataListItem label="Scope">{readsLabel(filters.reads, filters.kinds)}</MetadataListItem>
        {!hasNarrowingFilters && (
          <MetadataListItem label="Filters">All dates, actors, records and event types</MetadataListItem>
        )}
        {(filters.from || filters.to) && (
          <MetadataListItem label="Date range">{periodText}</MetadataListItem>
        )}
        {filters.actors.length > 0 && (
          <MetadataListItem label="Actor">{actorsText}</MetadataListItem>
        )}
        {filters.recordType && (
          <MetadataListItem label="Record">{recordText}</MetadataListItem>
        )}
        {filters.kinds.length > 0 && (
          <MetadataListItem label="Event types">{eventTypesText}</MetadataListItem>
        )}
        {filters.q.trim() !== "" && (
          <MetadataListItem label="Search">{filters.q.trim()}</MetadataListItem>
        )}
      </Facts>

      {receipt && (
        <>
          <Divider />
          <PeekBlock title="Export receipt">
            <Facts placement="peek">
              <MetadataListItem label="File">
                <MachineText>{receipt.filename}</MachineText>
              </MetadataListItem>
              <MetadataListItem label="Size">
                <Text hasTabularNumbers>{formatByteSize(receipt.byteSize)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Exported">
                <DateText value={receipt.exportedAt} withTime />
              </MetadataListItem>
              {receipt.contentDigest && (
                <MetadataListItem label="SHA-256 fingerprint">
                  <Identifier value={receipt.contentDigest} label="SHA-256 fingerprint" />
                </MetadataListItem>
              )}
            </Facts>
            {receipt.contentDigest && (
              <Text type="supporting" color="secondary">
                Match this SHA-256 fingerprint to check the downloaded file has not changed.
              </Text>
            )}
          </PeekBlock>
        </>
      )}
    </FormDialog>
  );
}
