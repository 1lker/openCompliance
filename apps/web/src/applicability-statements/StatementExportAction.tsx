import { withRegisterLocale } from "../i18n/RegisterLocale";
import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatBytes } from "../evidence-documents/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { exportStatement } from "./statementExport";
import type { Statement, StatementEntry } from "./transport";
import { Notice } from "../ui/states";
import { TextLink } from "../ui/layout/TextLink";

type ReadyExport = {
  filename: string;
  url: string;
  size: number;
  digest: string | null;
  exportedAt: string;
};

/**
 * DESIGN.md 1.1 & pattern 13: export options open in a Dialog that states what is included,
 * carries the auditor-decision wording, keeps the dialog on failure with Retry, and reports
 * the ready file's name, size and digest after download.
 */
function StatementExportDialog({ access, statement, entries, onAccessError, onClose }: {
  access: WorkspaceAccess;
  statement: Statement;
  entries: readonly StatementEntry[];
  onAccessError: (failure: unknown) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [ready, setReady] = useState<ReadyExport>();
  const toast = useActionToast();
  const active = useRef<AbortController | null>(null);
  const downloadLink = useRef<HTMLAnchorElement>(null);
  const expectedFilename = `applicability-statement-${statement.id}.json`;

  useLayoutEffect(() => () => {
    active.current?.abort();
  }, [access, statement.id]);

  useEffect(() => {
    const url = ready?.url;
    return () => {
      if (url) URL.revokeObjectURL(url);
    };
  }, [ready?.url]);

  useEffect(() => {
    if (ready) downloadLink.current?.focus();
  }, [ready]);

  async function download() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const signal = withRequestTimeout(controller.signal);
    setBusy(true);
    setError("");
    try {
      const { blob, filename, size, digest } = await exportStatement(access, statement, entries, signal);
      signal.throwIfAborted();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.click();
      setReady({ filename, url, size, digest, exportedAt: new Date().toISOString() });
      toast.done(t("downloadStarted"));
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        onClose();
        onAccessError(failure);
      } else {
        setError(t("couldNotExportTheStatement"));
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }

  function close() {
    if (busy) return;
    onClose();
  }

  return withRegisterLocale(
    <InfoDialog
      isOpen
      onClose={close}
      title={t("exportStatement")}
      subtitle={statement.title}
      hasHeaderClose={false}
      footer={ready ? (
        <Button label={t("close")} variant="primary" onClick={close} />
      ) : (
        <>
          <Button label={t("cancel")} variant="ghost" isDisabled={busy} onClick={close} />
          <Button label={t("downloadJSON")} variant="primary" isLoading={busy} isDisabled={busy}
            onClick={() => void download()} />
        </>
      )}
    >
      {error && (
        <Notice
          status="error"
          title={error}
          action={<Button label={t("retry")} variant="secondary" isDisabled={busy} onClick={() => void download()} />}
        />
      )}
      <Facts placement="stack">
        <MetadataListItem label={t("format")}>{t("json")}</MetadataListItem>
        <MetadataListItem label={t("controls")}>
          <Text hasTabularNumbers>
            {t("pinnedControlRevision", { count: statement.entryCount, entryCount: formatCount(statement.entryCount) })}
          </Text>
        </MetadataListItem>
        <MetadataListItem label={t("recorded")}>
          <DateText value={statement.createdAt} withTime />
        </MetadataListItem>
        <MetadataListItem label={t("fileName")}>
          <MachineText>{expectedFilename}</MachineText>
        </MetadataListItem>
      </Facts>
      <Text color="secondary">
        {t("includesTheStatementHeaderEachPinnedControl")}</Text>
      {ready && (
        <>
          <Divider />
          <Facts placement="stack">
            <MetadataListItem label={t("readyFile")}>
              <TextLink ref={downloadLink} href={ready.url} download={ready.filename}>{t("download", { filename: ready.filename })}</TextLink>
            </MetadataListItem>
            <MetadataListItem label={t("size")}>{formatBytes(ready.size)}</MetadataListItem>
            <MetadataListItem label={t("exported")}>
              <DateText value={ready.exportedAt} withTime />
            </MetadataListItem>
            {ready.digest && (
              <MetadataListItem label={t("digest")}>
                <Identifier value={ready.digest} label={t("exportDigest")} />
              </MetadataListItem>
            )}
          </Facts>
        </>
      )}
    </InfoDialog>
  );
}

/**
 * Primary header action on a statement record page (and peek footer) that opens export options in a Dialog.
 */
export default function StatementExportAction({
  access, statement, entries, onAccessError, variant = "primary",
}: {
  access: WorkspaceAccess;
  statement: Statement;
  entries: readonly StatementEntry[];
  onAccessError: (failure: unknown) => void;
  variant?: "primary" | "secondary";
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [open, setOpen] = useState(false);

  useEffect(() => {
    setOpen(false);
  }, [access, statement.id]);

  return (
    <>
      <Button label={t("exportStatement")} variant={variant} onClick={() => setOpen(true)} />
      <OverlayPresence value={open}>
        <StatementExportDialog
          access={access}
          statement={statement}
          entries={entries}
          onAccessError={onAccessError}
          onClose={() => setOpen(false)}
        />
      </OverlayPresence>
    </>
  );
}
