import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { ApiError } from "../shared/apiError";
import { saveBlob } from "../shared/download";
import { formatBytes } from "../shared/fileSize";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { DescriptionTip } from "../ui/DescriptionTip";
import { useActionToast } from "../ui/feedback";
import { DateFieldPair } from "../ui/forms/FormSection";
import { Facts, MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { archiveKeys, downloadArchive, readArchiveSummary, type ArchivePeriod, type ArchiveSubject, type ArchiveSummary } from "./transport";

/** The status a refused request answers when the evidence is more than one ZIP holds. */
const TOO_LARGE = 422;

function isTooLarge(error: unknown): boolean {
  return error instanceof ApiError && error.status === TOO_LARGE;
}

/** The server puts a few archives together at a time, so a count can end while it waits for others. */
function isTimeout(error: unknown): boolean {
  return error instanceof DOMException && error.name === "TimeoutError";
}

function isEmpty(summary: ArchiveSummary): boolean {
  return summary.documents + summary.checks + summary.policies + summary.statements + summary.records + summary.tests === 0;
}

/**
 * Downloads the evidence of one framework or one control as a ZIP, for a period or as it stands now. The server says
 * what the ZIP would hold for this member before it is made.
 */
export function EvidenceArchiveDialog({ access, subject, isOpen, onClose }: {
  access: WorkspaceAccess;
  subject: ArchiveSubject;
  isOpen: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const toast = useActionToast();
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [showsMissing, setShowsMissing] = useState(false);
  const running = useRef<AbortController | null>(null);
  const doneButton = useRef<HTMLButtonElement | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  const isHalf = (from === "") !== (to === "");
  const isReversed = from !== "" && to !== "" && to < from;
  const isPeriodUsable = !isHalf && !isReversed;
  const period: ArchivePeriod = isPeriodUsable && from !== "" ? { from, to } : null;

  const summary = useQuery({
    queryKey: archiveKeys.summary(access, subject, period),
    queryFn: ({ signal }) => readArchiveSummary(access, subject, period, signal),
    enabled: isOpen && isPeriodUsable,
  });
  const download = useMutation({
    mutationFn: async () => {
      const controller = new AbortController();
      running.current = controller;
      const file = await downloadArchive(access, subject, period, controller.signal);
      saveBlob(file.blob, file.filename);
      return { filename: file.filename, size: file.blob.size, createdAt: new Date().toISOString() };
    },
    onSuccess: () => toast.done(t("evidenceExported")),
  });
  const receipt = download.data;
  useEffect(() => {
    if (receipt) doneButton.current?.focus();
  }, [receipt]);

  const counts = isPeriodUsable ? summary.data : undefined;
  const failure = download.error ?? (isPeriodUsable ? summary.error : null);
  const figures = (contents: ArchiveSummary) => [
    { label: t("controls"), amount: subject.kind === "framework" ? contents.controls : 0 },
    { label: t("exportCheckResults"), amount: contents.checks },
    { label: t("exportPoliciesInForce"), amount: contents.policies },
    { label: t("exportStatement"), amount: contents.statements },
    { label: t("exportRecordsWithoutFile"), amount: contents.records },
    { label: t("exportTestResults"), amount: contents.tests },
  ];
  const changePeriod = (change: () => void) => {
    download.reset();
    change();
  };

  return (
    <FormDialog
      title={t("exportEvidence")}
      subtitle={subject.name}
      isOpen={isOpen}
      isDirty={false}
      onClose={() => {
        running.current?.abort();
        onClose();
      }}
      onSubmit={() => download.mutate()}
      onMissing={isPeriodUsable ? undefined : () => setShowsMissing(true)}
      submitLabel={t("exportDownloadZip")}
      isSubmitting={download.isPending}
      disabledReason={isPeriodUsable && !counts
        ? (summary.isError ? t("exportContentsUnread") : t("exportCountingEvidence"))
        : counts && isEmpty(counts)
          ? (period ? t("exportNothingInPeriod") : t("exportNothingYet"))
          : undefined}
      footer={receipt ? (
        <Button ref={doneButton} type="button" label={t("exportDone")} variant="primary" onClick={onClose} />
      ) : undefined}
    >
      {failure && (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title={isTooLarge(failure)
            ? t("exportTooLarge")
            : isTimeout(failure) ? t("exportTookTooLong") : download.error ? t("exportNotCreated") : t("exportContentsUnread")}
          endContent={isTooLarge(failure) ? undefined : (
            <Button
              type="button"
              label={t("retry")}
              variant="secondary"
              onClick={() => { if (download.error) download.mutate(); else void summary.refetch(); }}
            />
          )}
        />
      )}
      <Text color="secondary">{t("exportEvidenceNote")}</Text>
      <DateFieldPair>
        <DateField
          label={t("exportFirstDay")}
          isOptional
          labelTooltip={t("exportPeriodHelp")}
          hasClear
          value={toDateValue(from)}
          isDisabled={download.isPending}
          onChange={(value) => changePeriod(() => setFrom(value ?? ""))}
          status={showsMissing && from === "" && to !== "" ? { type: "error", message: t("exportBothDays") } : undefined}
        />
        <DateField
          label={t("exportLastDay")}
          isOptional
          hasClear
          value={toDateValue(to)}
          isDisabled={download.isPending}
          onChange={(value) => changePeriod(() => setTo(value ?? ""))}
          status={isReversed
            ? { type: "error", message: t("exportLastDayBeforeFirst") }
            : showsMissing && to === "" && from !== "" ? { type: "error", message: t("exportBothDays") } : undefined}
        />
      </DateFieldPair>
      {receipt ? (
        <Facts placement="stack" aria-label={t("exportDownloadedFile")}>
          <MetadataListItem label={t("file")}><MachineText>{receipt.filename}</MachineText></MetadataListItem>
          <MetadataListItem label={t("exportSize")}><Text hasTabularNumbers>{formatBytes(receipt.size)}</Text></MetadataListItem>
          <MetadataListItem label={t("exportCreated")}><DateText value={receipt.createdAt} withTime /></MetadataListItem>
        </Facts>
      ) : counts && (subject.kind === "framework" || counts.leftOut > 0 || !isEmpty(counts)) ? (
        <Facts placement="peek" hasFigures aria-label={t("exportContents")}>
          {counts.leftOut > 0 && (
            <MetadataListItem label={t("exportLeftOut")}>
              <Text>
                {t("exportLeftOutDetail", { amount: formatNumber(counts.leftOut) })}
                <DescriptionTip title={t("exportLeftOut")} description={t("exportLeftOutWhy")} inline />
              </Text>
            </MetadataListItem>
          )}
          {counts.documents > 0 && (
            <MetadataListItem label={t("exportFiles")}>
              <Text hasTabularNumbers>
                {t("exportFilesWithSize", { amount: formatNumber(counts.documents), size: formatBytes(counts.documentBytes) })}
              </Text>
            </MetadataListItem>
          )}
          {figures(counts).filter((figure) => figure.amount > 0).map((figure) => (
            <MetadataListItem key={figure.label} label={figure.label}>
              <Text hasTabularNumbers>{formatNumber(figure.amount)}</Text>
            </MetadataListItem>
          ))}
        </Facts>
      ) : isPeriodUsable && summary.isPending ? (
        <RegionSkeleton label={t("exportCountingEvidence")} />
      ) : null}
    </FormDialog>
  );
}
