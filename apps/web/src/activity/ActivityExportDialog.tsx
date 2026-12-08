import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  activityRecordTypeLabel,
  type ActivityFilters,
} from "./filters";
import { eventKindLabel } from "./eventLabels";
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
    URL.revokeObjectURL(url);
  }
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function readsLabel(reads: ActivityFilters["reads"]): string {
  if (reads === "include") return "Changes and viewed events";
  if (reads === "only") return "Viewed events only";
  return "Changes only (viewed events hidden)";
}

export function ActivityExportDialog({
  isOpen,
  filters,
  actorLabels,
  recordLabel,
  onClose,
  onAccessChange,
}: {
  isOpen: boolean;
  filters: Omit<ActivityFilters, "peekId">;
  actorLabels: ReadonlyMap<string, string>;
  recordLabel: string | null;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [format, setFormat] = useState<ActivityExportFormat>("csv");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [receipt, setReceipt] = useState<{
    filename: string;
    byteSize: number;
    contentDigest: string | null;
  } | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      abortRef.current?.abort();
      abortRef.current = null;
      setSubmitting(false);
      setError(undefined);
      setReceipt(null);
    }
  }, [isOpen]);

  async function handleExport() {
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
      });
      toast.done(`Activity exported as ${format.toUpperCase()}`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        setError(
          failure.status === 401
            ? "Your session expired before the export could be generated. Sign in again."
            : "Your role is not permitted to export workspace activity.",
        );
      } else if (failure instanceof ApiError && failure.status === 422) {
        setError("This filtered range exceeds the export size limit. Narrow the date range or filters and try again.");
      } else {
        setError("Activity export could not be generated. Try again.");
      }
    } finally {
      if (!controller.signal.aborted) setSubmitting(false);
    }
  }

  const periodText = filters.from && filters.to
    ? `${filters.from} to ${filters.to} (UTC)`
    : filters.from
      ? `From ${filters.from} (UTC)`
      : filters.to
        ? `Until ${filters.to} (UTC)`
        : "All recorded dates";

  const actorsText = filters.actors.length > 0
    ? filters.actors.map((id) => actorLabels.get(id) ?? id).join(", ")
    : "All actors";

  const recordText = filters.recordType
    ? (filters.recordId
      ? `${activityRecordTypeLabel(filters.recordType)}: ${recordLabel ?? filters.recordId}`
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

  return (
    <FormDialog
      isOpen={isOpen}
      title="Export activity"
      subtitle="Downloads every event matching your current filters, newest first."
      onClose={onClose}
      onSubmit={() => { void handleExport(); }}
      submitLabel={format === "csv" ? "Download CSV" : "Download JSON"}
      cancelLabel={receipt ? "Close" : "Cancel"}
      isSubmitting={submitting}
      error={error}
      useFormLayout={false}
    >
      <Text color="secondary">
        Exports include recorded activity metadata only and never contain access codes, secrets, or
        document files. The certification decision belongs to the independent auditor.
      </Text>

      <TightStack>
        <Text type="label">Format</Text>
        <SegmentedControl
          label="Export format"
          value={format}
          onChange={(value) => {
            if (value === "csv" || value === "json") setFormat(value);
          }}
        >
          <SegmentedControlItem value="csv" label="CSV" />
          <SegmentedControlItem value="json" label="JSON" />
        </SegmentedControl>
      </TightStack>

      <Facts placement="stack">
        <MetadataListItem label="Scope">{readsLabel(filters.reads)}</MetadataListItem>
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
        <Facts placement="stack">
          <MetadataListItem label="File">{receipt.filename}</MetadataListItem>
          <MetadataListItem label="Size">{formatByteSize(receipt.byteSize)}</MetadataListItem>
          {receipt.contentDigest && (
            <MetadataListItem label="SHA-256 digest">
              <Identifier value={receipt.contentDigest} label="export digest" />
            </MetadataListItem>
          )}
        </Facts>
      )}
    </FormDialog>
  );
}
