import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import { ApiError, type WorkspaceAccess } from "../api";
import { listAuditEngagements } from "../audit-engagements/transport";
import { isControlDate } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { useCreateProcessingExportMutation, useSelectEngagementExportMutation } from "./queries";
import { downloadSavedProcessingExport, exportProcessingActivitiesRegister } from "./transport";
import {
  processingActivityErrorKey,
  processingRoleKeys,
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
  if (bytes < 1024) return translate("processing.bytes", { number: formatInlineCount(bytes) });
  const kb = bytes < 1024 * 1024;
  const number = formatNumber(bytes / (kb ? 1024 : 1024 * 1024), {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
    useGrouping: false,
  });
  return translate(kb ? "processing.kilobytes" : "processing.megabytes", { number });
}

function buildAsOfParam(asOfDate: DateValue, asOfTime: string): { value: string | null; error: string } {
  if (!asOfDate) {
    if (asOfTime.trim()) return { value: null, error: "processing.chooseAsOfDate" };
    return { value: null, error: "" };
  }
  const trimmedTime = asOfTime.trim();
  if (!trimmedTime) return { value: asOfDate, error: "" };
  if (!TIME_PATTERN.test(trimmedTime)) {
    return { value: null, error: "processing.invalidTime" };
  }
  const normalized = trimmedTime.length === 5 ? `${trimmedTime}:00` : trimmedTime;
  return { value: `${asOfDate}T${normalized}Z`, error: "" };
}

interface ExportReceipt {
  filename: string;
  byteSize: number;
  contentDigest: string | null;
  role: ProcessingRole;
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
  const { t } = useTranslation("privacy");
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
    queryFn: ({ signal }) => listAuditEngagements(undefined, withRequestTimeout(signal)),
    enabled: isOpen,
  });

  const createSnapshot = useCreateProcessingExportMutation(access);
  const selectForEngagement = useSelectEngagementExportMutation(access);

  const openEngagements = (engagementsQuery.data?.engagements ?? []).filter(
    (engagement) =>
      !engagement.revokedAt
      && engagement.state !== "completed"
      && engagement.state !== "access_ended",
  );

  const asOf = buildAsOfParam(asOfDate, asOfTime);

  async function runExport() {
    setSubmitted(true);
    setError("");
    if (busy) return;

    const currentDate = committedDate.current.value;
    const isDateInvalid =
      committedDate.current.rejected
      || dateRejected
      || (currentDate !== undefined && !isControlDate(currentDate));
    if (isDateInvalid) {
      setDateError("processing.calendarDate");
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
          requestId: createRequestId(),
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
          role: snapshot.role,
          asOf: snapshot.asOf,
          activityCount: snapshot.activityCount,
          savedExport: snapshot,
          engagementTitle: chosenEngagement?.title,
        });
        toast.done(t("processing.exportSaved"));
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
          role,
          asOf: currentAsOf.value,
        });
        toast.done(t("processing.exportDownloaded"));
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError(processingActivityErrorKey(failure, "processing.exportFailed"));
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={onClose}
      title={t("processing.exportTitle")}
      subtitle={t("processing.exportSubtitle")}
      onSubmit={() => void runExport()}
      submitLabel={engagementId ? t("processing.saveExport") : t("processing.downloadExport")}
      cancelLabel={t("processing.close")}
      isSubmitting={busy}
      error={error ? t(error) : undefined}
      formRef={formRef}
      useFormLayout={false}
    >
      <FormLayout defaultOptionality="required">
        <RadioList
          label={t("processing.registerView")}
          value={role}
          isDisabled={busy}
          onChange={(value) => { setRole(value === "processor" ? "processor" : "controller"); setError(""); }}
        >
          <RadioListItem
            value="controller"
            label={t(processingRoleKeys.controller)}
            description={t("processing.controllerExportHint")}
            align="first-line"
          />
          <RadioListItem
            value="processor"
            label={t(processingRoleKeys.processor)}
            description={t("processing.processorExportHint")}
            align="first-line"
          />
        </RadioList>

        <RadioList
          label={t("processing.format")}
          value={format}
          orientation="horizontal"
          isDisabled={busy}
          onChange={(value) => { setFormat(value === "json" ? "json" : "csv"); setError(""); }}
        >
          <RadioListItem value="csv" label={t("processing.exportFormat.csv")} />
          <RadioListItem value="json" label={t("processing.exportFormat.json")} />
        </RadioList>

        <DateField
          label={t("processing.asOfDate")}
          labelTooltip={t("processing.asOfDateHint")}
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
              setDateError("processing.calendarDate");
            } else {
              setDateError(undefined);
            }
          }}
          status={dateError ? { type: "error", message: t(dateError) } : undefined}
          isDisabled={busy}
        />

        {asOfDate && (
          <TextInput
            label={t("processing.asOfTime")}
            labelTooltip={t("processing.asOfTimeHint")}
            isOptional
            value={asOfTime}
            onChange={(value) => { setAsOfTime(value); setError(""); }}
            isDisabled={busy}
            status={submitted && asOf.error ? { type: "error", message: t(asOf.error) } : undefined}
          />
        )}

        {openEngagements.length > 0 && (
          <Selector
            label={t("processing.engagement")}
            labelTooltip={t("processing.engagementHint")}
            placeholder={t("processing.downloadOnly")}
            isOptional
            hasClear
            value={engagementId || null}
            options={openEngagements.map((engagement) => ({
              value: engagement.id,
              label: engagement.title,
            }))}
            onChange={(value) => { setEngagementId(value ?? ""); setError(""); }}
            isDisabled={busy}
          />
        )}
      </FormLayout>

      <Text color="secondary">
        {t("processing.exportNotice")}
      </Text>

      {receipt && (
        <Facts placement="peek">
          <MetadataListItem label={t("processing.file")}>
            <Text>{receipt.filename}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("processing.articleLabel")}>
            <Text>{receipt.savedExport ? t(`processing.registerArticle.${receipt.role}`) : t(`processing.article.${receipt.role}`)}</Text>
          </MetadataListItem>
          {receipt.activityCount !== undefined && (
            <MetadataListItem label={t("processing.exportedActivities")}>
              <Text hasTabularNumbers>{formatInlineCount(receipt.activityCount)}</Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("processing.asOf")}>
            {receipt.asOf
              ? <Text><DateText value={receipt.asOf} withTime={receipt.asOf.includes("T")} /></Text>
              : <Text>{t("processing.currentRegister")}</Text>}
          </MetadataListItem>
          <MetadataListItem label={t("processing.size")}>
            <Text>{formatBytes(receipt.byteSize)}</Text>
          </MetadataListItem>
          {receipt.contentDigest && (
            <MetadataListItem label={t("processing.digest")}>
              <Identifier value={receipt.contentDigest} label={t("processing.exportDigest")} />
            </MetadataListItem>
          )}
          {receipt.engagementTitle && (
            <MetadataListItem label={t("processing.selectedInEngagement")}>
              <Text>{receipt.engagementTitle}</Text>
            </MetadataListItem>
          )}
        </Facts>
      )}
    </FormDialog>
  );
}
