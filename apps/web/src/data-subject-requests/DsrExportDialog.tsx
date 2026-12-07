import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Divider } from "@astryxdesign/core/Divider";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type ComponentProps, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { dsrErrorMessage, exportDataSubjectRequests } from "./api";
import { currentQuarterUtc, requestCountLabel } from "./format";
import type { DsrPeriodExport } from "./types";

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
}: {
  access: WorkspaceAccess;
  dueSoonConfigured?: boolean;
  isOpen: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [defaults] = useState(() => currentQuarterUtc());
  const [periodFrom, setPeriodFrom] = useState<DateValue>(defaults.periodFrom as DateValue);
  const [periodUntil, setPeriodUntil] = useState<DateValue>(defaults.periodUntil as DateValue);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<DsrPeriodExport | null>(null);
  const [digest, setDigest] = useState<string | null>(null);
  const inflight = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      inflight.current?.abort();
      inflight.current = null;
      setBusy(false);
      setError("");
      setSubmitted(false);
      setResult(null);
      setDigest(null);
    }
  }, [isOpen]);

  useEffect(() => () => inflight.current?.abort(), []);

  if (!isOpen) return null;

  const fromError = !isControlDate(periodFrom) ? "Enter a valid UTC start date." : "";
  const untilError = !isControlDate(periodUntil)
    ? "Enter a valid UTC end date."
    : isControlDate(periodFrom) && periodUntil < periodFrom
      ? "End date must be on or after the start date."
      : "";

  async function runExport() {
    if (busy || !isControlDate(periodFrom) || !isControlDate(periodUntil) || periodUntil < periodFrom) return;
    inflight.current?.abort();
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    setError("");
    try {
      const exported = await exportDataSubjectRequests(access, { periodFrom, periodUntil }, controller.signal);
      if (controller.signal.aborted) return;
      const hash = await computeSha256(exported.rawJson);
      if (controller.signal.aborted) return;
      setResult(exported);
      setDigest(hash);
      triggerJsonDownload(exported.rawJson, exported.fileName);
      toast.done("Pseudonymised log exported.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onClose();
        onAccessChange(failure);
        return;
      }
      setError(dsrErrorMessage(failure, "Could not export the data subject request log. Try again."));
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        setBusy(false);
      }
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!fromError && !untilError) {
      void runExport();
    }
  }

  const summary = result?.timelinessSummary;

  return (
    <Dialog
      isOpen={isOpen}
      onOpenChange={(open) => {
        if (!open && !busy) onClose();
      }}
      purpose="form"
      width={480}
    >
      <form noValidate onSubmit={handleSubmit}>
        <Layout
          header={(
            <DialogHeader
              title="Export data subject requests"
              subtitle="Pseudonymised period log and quarterly timeliness summary"
              onOpenChange={(open) => {
                if (!open && !busy) onClose();
              }}
            />
          )}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && (
                  <Banner
                    status="error"
                    role="alert"
                    title={<Heading level={2}>Export failed</Heading>}
                    description={error}
                    endContent={<Button label="Retry" variant="secondary" isDisabled={busy} onClick={() => void runExport()} />}
                  />
                )}
                <VStack gap={1}>
                  <Text>
                    Includes pseudonymous references, right types, statutory and extended deadlines, pause days, outcomes,
                    late indicators, Article 19 notice states, and quarterly timeliness counts for the selected UTC period.
                  </Text>
                  <Text color="secondary">
                    Redacted by default: identifying requester details (names, emails, contact notes) are never included.
                    Exported records provide deadline evidence for independent review.
                  </Text>
                </VStack>
                <FormLayout defaultOptionality="required">
                  <DateField
                    label="Period start (UTC)"
                    presentation="native"
                    value={periodFrom}
                    onChange={(value) => {
                      setPeriodFrom(value);
                      setError("");
                    }}
                    isDisabled={busy}
                    status={submitted && fromError ? { type: "error", message: fromError } : undefined}
                  />
                  <DateField
                    label="Period end (UTC)"
                    presentation="native"
                    value={periodUntil}
                    onChange={(value) => {
                      setPeriodUntil(value);
                      setError("");
                    }}
                    isDisabled={busy}
                    status={submitted && untilError ? { type: "error", message: untilError } : undefined}
                  />
                </FormLayout>
                {result && summary && (
                  <VStack gap={3}>
                    <Divider />
                    <Heading level={3} accessibilityLevel={2}>Ready to download</Heading>
                    <MetadataList label={{ position: "top" }}>
                      <MetadataListItem label="File">
                        <Code size="inherit">{result.fileName}</Code>
                      </MetadataListItem>
                      <MetadataListItem label="Period">
                        <Text>
                          <DateText value={result.periodFrom} /> – <DateText value={result.periodUntil} />
                        </Text>
                      </MetadataListItem>
                      <MetadataListItem label="Requests included">
                        <Text hasTabularNumbers>{requestCountLabel(result.rows.length)}</Text>
                      </MetadataListItem>
                      <MetadataListItem label="Timeliness summary">
                        <Text hasTabularNumbers>
                          {[
                            `${summary.closedOnTime} closed on time`,
                            `${summary.closedLate} closed late`,
                            `${summary.openOverdue} overdue`,
                            ...(dueSoonConfigured || summary.openDueSoon > 0
                              ? [`${summary.openDueSoon} due soon`]
                              : []),
                          ].join(" · ")}
                        </Text>
                      </MetadataListItem>
                      <MetadataListItem label="Exported at">
                        <DateText value={result.exportedAt} withTime />
                      </MetadataListItem>
                      {digest && (
                        <MetadataListItem label="Export fingerprint">
                          <Identifier value={digest} label="export fingerprint" />
                        </MetadataListItem>
                      )}
                    </MetadataList>
                  </VStack>
                )}
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" wrap="wrap">
                <Button label={result ? "Close" : "Cancel"} variant="ghost" isDisabled={busy} onClick={onClose} />
                {result && (
                  <Button
                    label="Download JSON"
                    variant="secondary"
                    isDisabled={busy}
                    onClick={() => triggerJsonDownload(result.rawJson, result.fileName)}
                  />
                )}
                <Button
                  type="submit"
                  label={result ? "Export period again" : "Export pseudonymised log"}
                  variant="primary"
                  isLoading={busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
