import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Divider } from "@astryxdesign/core/Divider";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ComponentProps, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listAuditEngagements } from "../audit-engagements/transport";
import { isControlDate } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { bounded } from "../program-scope/useScopeRecords";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { useCreateProcessingExportMutation, useSelectEngagementExportMutation } from "./queries";
import { downloadSavedProcessingExport, exportProcessingActivitiesRegister } from "./transport";
import {
  processingActivityErrorMessage,
  processingRoleArticleLabels,
  type ExportFormat,
  type ProcessingActivityExportSummary,
  type ProcessingRole,
} from "./types";

type DateValue = ComponentProps<typeof DateField>["value"];

const TIME_PATTERN = /^([01][0-9]|2[0-3]):[0-5][0-9](?::[0-5][0-9])?$/;

function triggerBrowserDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function buildAsOfParam(asOfDate: DateValue, asOfTime: string): { value: string | null; error: string } {
  if (!asOfDate) {
    if (asOfTime.trim()) return { value: null, error: "Choose an as-of date before entering a time." };
    return { value: null, error: "" };
  }
  const trimmedTime = asOfTime.trim();
  if (!trimmedTime) return { value: asOfDate, error: "" };
  if (!TIME_PATTERN.test(trimmedTime)) {
    return { value: null, error: "Enter time in 24-hour UTC format (HH:MM or HH:MM:SS)." };
  }
  const normalized = trimmedTime.length === 5 ? `${trimmedTime}:00` : trimmedTime;
  return { value: `${asOfDate}T${normalized}Z`, error: "" };
}

interface ExportReceipt {
  filename: string;
  byteSize: number;
  contentDigest: string | null;
  article: string;
  asOf: string | null;
  activityCount?: number;
  savedExport?: ProcessingActivityExportSummary;
  engagementTitle?: string;
}

/**
 * Pattern 13 export dialog for GDPR Article 30 registers:
 * - Separate Controller (Art. 30(1)) and Processor (Art. 30(2)) views
 * - Deterministic CSV or JSON download at a chosen as-of date/time
 * - Optional saved snapshot and selection in an active audit engagement
 */
export default function ProcessingActivityExportDialog({
  access,
  initialRole = "controller",
  isOpen = true,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  initialRole?: ProcessingRole;
  isOpen?: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [role, setRole] = useState<ProcessingRole>(initialRole);
  const [format, setFormat] = useState<ExportFormat>("csv");
  const [asOfDate, setAsOfDate] = useState<DateValue>(undefined);
  const [dateRejected, setDateRejected] = useState(false);
  const [dateError, setDateError] = useState<string>();
  const [asOfTime, setAsOfTime] = useState("");
  const [engagementId, setEngagementId] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState<ExportReceipt | null>(null);
  const [focusInvalidCount, setFocusInvalidCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const committedDate = useRef<{ value: DateValue; rejected: boolean }>({
    value: undefined,
    rejected: false,
  });
  const active = useRef<AbortController | null>(null);

  useEffect(() => () => active.current?.abort(), []);

  useEffect(() => {
    if (!focusInvalidCount) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalidCount]);

  const engagementsQuery = useQuery({
    queryKey: ["processing-activities", ...sessionScopeKey(access), "engagements-for-export"] as const,
    queryFn: ({ signal }) => listAuditEngagements(undefined, bounded(signal)),
    enabled: isOpen,
  });

  const createSnapshot = useCreateProcessingExportMutation(access, onAccessChange);
  const selectForEngagement = useSelectEngagementExportMutation(access, onAccessChange);

  const openEngagements = (engagementsQuery.data?.engagements ?? []).filter(
    (engagement) =>
      !engagement.revokedAt
      && engagement.state !== "completed"
      && engagement.state !== "access_ended",
  );

  const asOf = buildAsOfParam(asOfDate, asOfTime);
  const close = () => {
    if (!busy) onClose();
  };

  async function runExport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    setError("");
    if (busy) return;

    const currentDate = committedDate.current.value;
    const isDateInvalid =
      committedDate.current.rejected
      || dateRejected
      || (currentDate !== undefined && !isControlDate(currentDate));
    if (isDateInvalid) {
      setDateError("Enter a valid calendar date.");
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    const currentAsOf = buildAsOfParam(currentDate, asOfTime);
    if (currentAsOf.error) {
      setFocusInvalidCount((count) => count + 1);
      return;
    }

    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);

    try {
      if (engagementId) {
        const snapshot = await createSnapshot.mutateAsync({
          input: { role, format, asOf: currentAsOf.value },
          requestId: crypto.randomUUID(),
          signal: controller.signal,
        });
        await selectForEngagement.mutateAsync({
          engagementId,
          exportId: snapshot.id,
          signal: controller.signal,
        });
        const downloaded = await downloadSavedProcessingExport(snapshot, controller.signal);
        if (controller.signal.aborted) return;
        triggerBrowserDownload(downloaded.blob, downloaded.filename);
        const chosenEngagement = openEngagements.find((item) => item.id === engagementId);
        setReceipt({
          filename: downloaded.filename,
          byteSize: snapshot.byteSize,
          contentDigest: snapshot.contentDigest,
          article: snapshot.article,
          asOf: snapshot.asOf,
          activityCount: snapshot.activityCount,
          savedExport: snapshot,
          engagementTitle: chosenEngagement?.title,
        });
        toast.done("Export saved and added to engagement.");
      } else {
        const downloaded = await exportProcessingActivitiesRegister(
          { role, format, asOf: currentAsOf.value },
          controller.signal,
        );
        if (controller.signal.aborted) return;
        triggerBrowserDownload(downloaded.blob, downloaded.filename);
        setReceipt({
          filename: downloaded.filename,
          byteSize: downloaded.blob.size,
          contentDigest: downloaded.contentDigest,
          article: role === "controller" ? "Article 30(1)" : "Article 30(2)",
          asOf: currentAsOf.value,
        });
        toast.done("Export downloaded.");
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(processingActivityErrorMessage(failure, "The export could not be created. Try again."));
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <Dialog isOpen={isOpen} onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={(event) => void runExport(event)}>
        <Layout
          header={(
            <DialogHeader
              title="Export processing register"
              subtitle="Deterministic GDPR Article 30 register view"
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" collapsible={false} title={error} />}
                <FormLayout defaultOptionality="required">
                  <RadioList
                    label="Register view"
                    value={role}
                    isDisabled={busy}
                    onChange={(value) => { setRole(value === "processor" ? "processor" : "controller"); setError(""); }}
                  >
                    <RadioListItem
                      value="controller"
                      label={processingRoleArticleLabels.controller}
                      description="Includes controller activities with legal basis, data categories, recipients, transfers, retention and security measures."
                      align="first-line"
                    />
                    <RadioListItem
                      value="processor"
                      label={processingRoleArticleLabels.processor}
                      description="Includes processor activities only, limited to Article 30(2) fields."
                      align="first-line"
                    />
                  </RadioList>

                  <RadioList
                    label="Format"
                    value={format}
                    orientation="horizontal"
                    isDisabled={busy}
                    onChange={(value) => { setFormat(value === "json" ? "json" : "csv"); setError(""); }}
                  >
                    <RadioListItem value="csv" label="CSV" />
                    <RadioListItem value="json" label="JSON" />
                  </RadioList>

                  <DateField
                    label="As-of date (UTC)"
                    description="Leave empty for the current register state. Earlier dates export the revisions active at that point in time."
                    isOptional
                    value={asOfDate}
                    onChange={(value) => {
                      committedDate.current.value = value;
                      setAsOfDate(value);
                      if (!value) setAsOfTime("");
                      setDateError(undefined);
                      setError("");
                    }}
                    onEntryErrorChange={(entry) => {
                      committedDate.current.rejected = entry !== null;
                      setDateRejected(entry !== null);
                      if (entry === null) setDateError(undefined);
                    }}
                    onBlur={() => {
                      const { value, rejected } = committedDate.current;
                      if (rejected || (value !== undefined && !isControlDate(value))) {
                        setDateError("Enter a valid calendar date.");
                      } else {
                        setDateError(undefined);
                      }
                    }}
                    status={dateError ? { type: "error", message: dateError } : undefined}
                    isDisabled={busy}
                  />

                  {asOfDate && (
                    <TextInput
                      label="As-of time (UTC)"
                      description="Optional 24-hour UTC time (HH:MM or HH:MM:SS). Defaults to end of day UTC."
                      placeholder="23:59:59"
                      isOptional
                      value={asOfTime}
                      onChange={(value) => { setAsOfTime(value); setError(""); }}
                      isDisabled={busy}
                      status={submitted && asOf.error ? { type: "error", message: asOf.error } : undefined}
                      width="100%"
                    />
                  )}

                  {openEngagements.length > 0 && (
                    <Selector
                      label="Audit engagement"
                      description="Saves a snapshot and selects it so the engagement's reviewer can download this export."
                      placeholder="Download only"
                      isOptional
                      hasClear
                      value={engagementId || null}
                      options={openEngagements.map((engagement) => ({
                        value: engagement.id,
                        label: engagement.title,
                      }))}
                      onChange={(value) => { setEngagementId(value ?? ""); setError(""); }}
                      isDisabled={busy}
                      width="100%"
                    />
                  )}
                </FormLayout>

                <Text type="supporting" color="secondary">
                  This export organises recorded processing activities for review and does not determine legal compliance.
                </Text>

                {receipt && (
                  <>
                    <Divider />
                    <MetadataList label={{ position: "top" }}>
                      <MetadataListItem label="File">
                        <Text>{receipt.filename}</Text>
                      </MetadataListItem>
                      <MetadataListItem label="Scope">
                        <Text>
                          {receipt.article}
                          {receipt.activityCount !== undefined ? ` · ${receipt.activityCount} ${receipt.activityCount === 1 ? "activity" : "activities"}` : ""}
                          {receipt.asOf ? <> · As of <DateText value={receipt.asOf} withTime={receipt.asOf.includes("T")} /></> : " · Current state"}
                        </Text>
                      </MetadataListItem>
                      <MetadataListItem label="Size">
                        <Text>{formatBytes(receipt.byteSize)}</Text>
                      </MetadataListItem>
                      {receipt.contentDigest && (
                        <MetadataListItem label="Digest">
                          <Identifier value={receipt.contentDigest} label="export digest" />
                        </MetadataListItem>
                      )}
                      {receipt.engagementTitle && (
                        <MetadataListItem label="Selected in engagement">
                          <Text>{receipt.engagementTitle}</Text>
                        </MetadataListItem>
                      )}
                    </MetadataList>
                  </>
                )}
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button label="Close" variant="ghost" isDisabled={busy} onClick={close} />
                <Button
                  type="submit"
                  label={engagementId ? "Save and select export" : "Download export"}
                  variant="primary"
                  isLoading={busy}
                  isDisabled={busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
