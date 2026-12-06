import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatBytes } from "../evidence-documents/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { exportStatement } from "./statementExport";
import type { Statement, StatementEntry } from "./transport";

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
    const signal = bounded(controller.signal);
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
      toast.done("Download started.");
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        onClose();
        onAccessError(failure);
      } else {
        setError("Could not export the statement.");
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

  return (
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="info">
      <Layout
        header={<DialogHeader title="Export statement" subtitle={statement.title} />}
        content={(
          <LayoutContent>
            <VStack gap={4}>
              {error && (
                <Banner
                  status="error"
                  role="alert"
                  title={error}
                  collapsible={false}
                  endContent={<Button label="Retry" variant="secondary" isDisabled={busy} onClick={() => void download()} />}
                />
              )}
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Format">JSON (format version 1)</MetadataListItem>
                <MetadataListItem label="Controls">
                  <Text hasTabularNumbers>
                    {statement.entryCount} {statement.entryCount === 1 ? "pinned control revision" : "pinned control revisions"}
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="Recorded">
                  <Text className="oc-whole-times"><DateText value={statement.createdAt} withTime /></Text>
                </MetadataListItem>
                <MetadataListItem label="File name">
                  <Text className="oc-machine-text">{expectedFilename}</Text>
                </MetadataListItem>
              </MetadataList>
              <Text type="supporting" color="secondary">
                Includes the statement header, each pinned control revision, its scope, applicability, framework citations,
                rationale and implementation status. This export records your workspace's statement; any compliance or
                certification decision belongs to the independent auditor.
              </Text>
              {ready && (
                <>
                  <Divider />
                  <MetadataList label={{ position: "top" }}>
                    <MetadataListItem label="Ready file">
                      <Link ref={downloadLink} href={ready.url} download={ready.filename} hasUnderline>
                        Download {ready.filename}
                      </Link>
                    </MetadataListItem>
                    <MetadataListItem label="Size">{formatBytes(ready.size)}</MetadataListItem>
                    <MetadataListItem label="Exported">
                      <Text className="oc-whole-times"><DateText value={ready.exportedAt} withTime /></Text>
                    </MetadataListItem>
                    {ready.digest && (
                      <MetadataListItem label="Digest">
                        <Identifier value={ready.digest} label="export digest" />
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
            <HStack gap={2} justify="end" wrap="wrap">
              {ready ? (
                <Button label="Close" variant="primary" onClick={close} />
              ) : (
                <>
                  <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button label="Download JSON" variant="primary" isLoading={busy} isDisabled={busy}
                    onClick={() => void download()} />
                </>
              )}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Dialog>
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
  const [open, setOpen] = useState(false);

  useEffect(() => {
    setOpen(false);
  }, [access, statement.id]);

  return (
    <>
      <Button label="Export statement" variant={variant} onClick={() => setOpen(true)} />
      {open && (
        <StatementExportDialog
          access={access}
          statement={statement}
          entries={entries}
          onAccessError={onAccessError}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}
