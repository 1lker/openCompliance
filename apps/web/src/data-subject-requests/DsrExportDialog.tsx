import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { ApiError, type WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { dsrErrorKey, exportDataSubjectRequests } from "./api";
import { currentQuarterUtc, requestCountLabel } from "./format";
import type { DsrPeriodExport } from "./types";
import { Notice } from "../ui/states";

type DateValue = ComponentProps<typeof DateField>["value"];

async function computeSha256(text: string): Promise<string | null> {
  if (typeof crypto === "undefined" || !crypto.subtle) return null;
  try {
    const data = new TextEncoder().encode(text);
    const buffer = await crypto.subtle.digest("SHA-256", data);
    const hex = Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
    return `sha256:${hex}`;
  } catch {
    return null;
  }
}

function triggerJsonDownload(rawJson: string, fileName: string) {
  const blob = new Blob([rawJson], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type DsrExportDialogProps = {
  access: WorkspaceAccess;
  dueSoonConfigured?: boolean;
  isOpen: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * DESIGN.md Pattern 13 (Export and handoff): period export dialog for the pseudonymised
 * data subject request log and quarterly timeliness summary (starter control `data-subject-requests`).
 */
export function DsrExportDialog({
  access,
  dueSoonConfigured = false,
  isOpen,
  onClose,
  onAccessChange,
}: DsrExportDialogProps) {
  return (
    <OverlayPresence value={isOpen}>
      <DsrExportDialogBody
        access={access}
        dueSoonConfigured={dueSoonConfigured}
        onClose={onClose}
        onAccessChange={onAccessChange}
      />
    </OverlayPresence>
  );
}

function DsrExportDialogBody({
  access,
  dueSoonConfigured = false,
  onClose,
  onAccessChange,
}: Omit<DsrExportDialogProps, "isOpen">) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const [defaults] = useState(() => currentQuarterUtc());
  const [periodFrom, setPeriodFrom] = useState<DateValue>(defaults.periodFrom as DateValue);
  const [periodUntil, setPeriodUntil] = useState<DateValue>(defaults.periodUntil as DateValue);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const [result, setResult] = useState<DsrPeriodExport | null>(null);
  const [digest, setDigest] = useState<string | null>(null);
  const inflight = useRef<AbortController | null>(null);

  useEffect(() => () => inflight.current?.abort(), []);

  const fromError = !isControlDate(periodFrom) ? t("dsr.invalidStart") : "";
  const untilError = !isControlDate(periodUntil)
    ? t("dsr.invalidEnd")
    : isControlDate(periodFrom) && periodUntil < periodFrom
      ? t("dsr.dateRangeError")
      : "";

  async function runExport() {
    if (busy || !isControlDate(periodFrom) || !isControlDate(periodUntil) || periodUntil < periodFrom) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    setErrorKey("");
    try {
      const exported = await exportDataSubjectRequests(access, { periodFrom, periodUntil }, controller.signal);
      if (controller.signal.aborted) return;
      const hash = await computeSha256(exported.rawJson);
      if (controller.signal.aborted) return;
      setResult(exported);
      setDigest(hash);
      triggerJsonDownload(exported.rawJson, exported.fileName);
      toast.done(translate("dsr.exported"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onClose();
        onAccessChange(failure);
        return;
      }
      setErrorKey(dsrErrorKey(failure, "dsr.exportFailed"));
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        setBusy(false);
      }
    }
  }

  function handleSubmit() {
    setSubmitted(true);
    if (!fromError && !untilError) {
      void runExport();
    }
  }

  const summary = result?.timelinessSummary;

  return (
    <FormDialog
      onClose={onClose}
      title={t("dsr.exportRequests")}
      subtitle={t("dsr.periodLog")}
      onSubmit={handleSubmit}
      submitLabel={result ? t("dsr.exportAgain") : t("dsr.exportLog")}
      cancelLabel={result ? t("dsr.close") : t("actions.cancel")}
      isSubmitting={busy}
      useFormLayout={false}
      secondaryActions={result ? (
        <Button
          label={t("dsr.downloadJson")}
          variant="secondary"
          isDisabled={busy}
          onClick={() => triggerJsonDownload(result.rawJson, result.fileName)}
        />
      ) : undefined}
    >
      {errorKey && (
        <Notice
          status="error"
          title={<Heading level={2}>{t("dsr.exportError")}</Heading>}
          description={t(errorKey)}
          action={<Button label={t("actions.retry")} variant="secondary" isDisabled={busy} onClick={() => void runExport()} />}
        />
      )}
      <Text color="secondary">
        {t("dsr.exportHint")}
      </Text>
      <FormLayout defaultOptionality="required">
        <DateField
          label={t("dsr.periodStart")}
          presentation="native"
          value={periodFrom}
          onChange={(value) => {
            setPeriodFrom(value);
            setErrorKey("");
          }}
          isDisabled={busy}
          status={submitted && fromError ? { type: "error", message: fromError } : undefined}
        />
        <DateField
          label={t("dsr.periodEnd")}
          presentation="native"
          value={periodUntil}
          onChange={(value) => {
            setPeriodUntil(value);
            setErrorKey("");
          }}
          isDisabled={busy}
          status={submitted && untilError ? { type: "error", message: untilError } : undefined}
        />
      </FormLayout>
      {result && summary && (
        <>
          <Divider />
          <PeekBlock title={t("dsr.ready")}>
            <Facts placement="peek">
              <MetadataListItem label={t("dsr.file")}>
                <MachineText>{result.fileName}</MachineText>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.period")}>
                <Text>
                  <DateText value={result.periodFrom} /> – <DateText value={result.periodUntil} />
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.included")}>
                <Text hasTabularNumbers>{requestCountLabel(result.rows.length)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.timeliness")}>
                <Text hasTabularNumbers>
                  {[
                    t("dsr.closedOnTimeCount", { value: formatInlineCount(summary.closedOnTime) }),
                    t("dsr.closedLateCount", { value: formatInlineCount(summary.closedLate) }),
                    t("dsr.overdueCount", { value: formatInlineCount(summary.openOverdue) }),
                    ...(dueSoonConfigured || summary.openDueSoon > 0
                      ? [t("dsr.dueSoonCount", { value: formatInlineCount(summary.openDueSoon) })]
                      : []),
                    t("dsr.onTrackCount", { value: formatInlineCount(summary.openOnTrack) }),
                  ].join(" · ")}
                </Text>
              </MetadataListItem>
              <MetadataListItem label={t("dsr.exportedAt")}>
                <DateText value={result.exportedAt} withTime />
              </MetadataListItem>
              {digest && (
                <MetadataListItem label={t("dsr.fingerprint")}>
                  <Identifier value={digest} label={t("dsr.fingerprintLabel")} />
                </MetadataListItem>
              )}
            </Facts>
          </PeekBlock>
        </>
      )}
    </FormDialog>
  );
}
