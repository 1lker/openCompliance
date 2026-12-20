import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { Actions, InlineFacts, PageFailure } from "../ui/layout";
import { DateText } from "../ui/DateText";
import { DownloadAnchor } from "../ui/layout/NavigationLink";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { PeekBand } from "../ui/overlay/ResultCard";
import {
  FileIdentity,
  FilePreview,
  FilePreviewColumn,
  PreviewPending,
  PreviewUnsupported,
  previewKind,
  previewTypeLabel,
} from "../ui/preview/FilePreview";
import { documentPreviewKeys } from "./queries";
import { downloadHref, formatBytes, readDocumentVersionBytes, type DocumentVersion } from "./transport";

/**
 * How long a version's bytes stay in memory after no preview shows them. A file can be as large as the upload limit,
 * so the bytes are let go after a minute instead of the query client's default five; reopening reads them again.
 */
const PREVIEW_BYTES_KEPT_MS = 60_000;
/**
 * How long a document stays open in the panel before its preview reads the file. Stepping through the list with the
 * arrow keys passes each document for a moment; only the one the reader stops on is read, and logged as read.
 */
const AUTO_PREVIEW_DELAY_MS = 400;

/** The stored bytes of one version, read once per session and shared by the panel and the full-screen preview. */
function useVersionBytes(access: WorkspaceAccess, documentId: string, version: DocumentVersion, enabled: boolean) {
  return useQuery({
    queryKey: documentPreviewKeys.version(access, documentId, version.version),
    queryFn: ({ signal }) => readDocumentVersionBytes(documentId, version.version, signal),
    enabled: enabled && previewKind(version.contentType, version.fileName) !== null,
    staleTime: Infinity,
    gcTime: PREVIEW_BYTES_KEPT_MS,
  });
}

function PreviewBody({ access, documentId, version, extent, isEnabled = true, onOpen }: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  extent: "summary" | "full";
  isEnabled?: boolean;
  onOpen?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const query = useVersionBytes(access, documentId, version, isEnabled);
  if (previewKind(version.contentType, version.fileName) === null) return <PreviewUnsupported />;
  if (query.isPending) return <PreviewPending label={t("evidence.preview.loading", { fileName: version.fileName })} />;
  if (query.isError) {
    return (
      <PageFailure
        kind="load"
        headingLevel={3}
        title={t("evidence.preview.couldNotLoad")}
        description={t("evidence.preview.tryAgainOrDownload")}
        isRetrying={query.isFetching}
        onRetry={() => void query.refetch()}
      />
    );
  }
  return (
    <FilePreview bytes={query.data} contentType={version.contentType} fileName={version.fileName} extent={extent} onOpen={onOpen} />
  );
}

/** The facts that name the file a preview shows: its type, version, size and when it was uploaded. */
function fileFacts(version: DocumentVersion, versionLabel: string) {
  const type = previewTypeLabel(version.contentType, version.fileName);
  return [
    ...(type ? [type] : []),
    versionLabel,
    formatBytes(version.sizeBytes),
    <DateText key="uploaded" value={version.uploadedAt} withTime />,
  ];
}

/** True once `key` has stayed the same for `delay` milliseconds. */
function useSettled(key: string, delay: number): boolean {
  const [settled, setSettled] = useState<string | null>(null);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(key), delay);
    return () => window.clearTimeout(timer);
  }, [key, delay]);
  return settled === key;
}

/**
 * The file itself in the document panel (DESIGN.md "File preview"): the file's name, type and version over the top of
 * its first page, rows or lines, on a stage of fixed height, so the reader sees which file this is and what it says
 * before relying on it. `Full screen` in the band's header, or a click on the file, opens the whole file.
 */
export function DocumentPreviewBand({ access, documentId, version, onOpenFull }: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  onOpenFull: (version: DocumentVersion) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const canPreview = previewKind(version.contentType, version.fileName) !== null;
  const versionKey = `${documentId}:${version.version}`;
  const isSettled = useSettled(versionKey, AUTO_PREVIEW_DELAY_MS);
  const type = previewTypeLabel(version.contentType, version.fileName);
  const openFull = () => onOpenFull(version);
  return (
    <PeekBand
      title={t("evidence.preview.title")}
      actions={canPreview ? (
        <Button
          label={t("evidence.preview.fullScreen")}
          aria-label={t("evidence.preview.fullScreenOf", { fileName: version.fileName })}
          variant="secondary"
          icon={<Icon icon="oc:fullScreen" size="sm" />}
          onClick={openFull}
        />
      ) : undefined}
    >
      <FileIdentity
        fileName={version.fileName}
        facts={[...(type ? [type] : []), t("evidence.version", { version: version.version })]}
      />
      <PreviewBody
        access={access}
        documentId={documentId}
        version={version}
        extent="summary"
        isEnabled={isSettled}
        onOpen={openFull}
      />
    </PeekBand>
  );
}

/**
 * The whole file in a full-screen dialog, named by its file name with its type, version, size and upload time under
 * it, and `Download` beside `Close`, so the reader always knows which file and which version they are reading.
 */
export function DocumentPreviewDialog({ access, documentId, documentTitle, version, isStorageSetUp, onClose }: {
  access: WorkspaceAccess;
  documentId: string;
  documentTitle: string;
  version: DocumentVersion | null;
  isStorageSetUp: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  // Keep the last version while the dialog closes, so its exit shows the same file.
  const lastVersion = useRef(version);
  if (version) lastVersion.current = version;
  const shown = version ?? lastVersion.current;
  if (!shown) return null;
  const versionLabel = t("evidence.version", { version: shown.version });
  return (
    <InfoDialog
      isOpen={version !== null}
      size="fullscreen"
      onClose={onClose}
      title={shown.fileName}
      subtitle={<InlineFacts items={[<bdi key="document">{documentTitle}</bdi>, ...fileFacts(shown, versionLabel)]} />}
      footer={(
        <Actions sharePair>
          {isStorageSetUp && (
            <Button
              as={DownloadAnchor}
              href={downloadHref(documentId, shown.version)}
              variant="secondary"
              icon={<Icon icon="oc:download" size="sm" />}
              label={t("evidence.download")}
              aria-label={t("evidence.downloadVersion", { version: shown.version })}
            />
          )}
          <Button label={t("evidence.preview.close")} variant="secondary" onClick={onClose} />
        </Actions>
      )}
    >
      <FilePreviewColumn>
        <PreviewBody access={access} documentId={documentId} version={shown} extent="full" />
      </FilePreviewColumn>
    </InfoDialog>
  );
}
