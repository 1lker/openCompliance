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
import { OutcomeSection } from "../ui/layout/OutcomePanel";
import { PeekBand } from "../ui/overlay/ResultCard";
import {
  FileIdentity,
  FilePreview,
  FilePreviewColumn,
  type FilePreviewOpener,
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

function PreviewBody({ access, documentId, version, extent, isEnabled = true, open }: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  extent: "summary" | "full";
  isEnabled?: boolean;
  open?: FilePreviewOpener;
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
    // Keyed by document and version, so a failure shown for one file never carries over to the next.
    <FilePreview
      key={`${documentId}:${version.version}`}
      bytes={query.data}
      contentType={version.contentType}
      fileName={version.fileName}
      extent={extent}
      open={open}
    />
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
 * The file itself in the document panel (DESIGN.md "File preview"): the top of its first page, rows or lines, on a stage
 * of fixed height, so the reader sees what it says before relying on it. The panel names the current file once, under
 * Versions; on the document's own page, and for an older version, its name, type and version stand over it. `Full screen` in the stage's corner (shown on hover), or a click on the file, opens the
 * whole file.
 */
export function DocumentPreviewBand({ isPage = false, isCurrent, access, documentId, version, onOpenFull }: {
  /** On the document's own page the file is a section under the page's title. */
  isPage?: boolean;
  /** Whether this is the current version, which a panel names once, under Versions. An older one is named here too. */
  isCurrent: boolean;
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  onOpenFull: (version: DocumentVersion) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const versionKey = `${documentId}:${version.version}`;
  const isSettled = useSettled(versionKey, AUTO_PREVIEW_DELAY_MS);
  const type = previewTypeLabel(version.contentType, version.fileName);
  const title = t("evidence.preview.title");
  const file = (
    <>
      {(isPage || !isCurrent) && (
        <FileIdentity
          fileName={version.fileName}
          facts={[...(type ? [type] : []), t("evidence.version", { version: version.version })]}
        />
      )}
      <PreviewBody
        access={access}
        documentId={documentId}
        version={version}
        extent="summary"
        isEnabled={isSettled}
        open={{
          onOpen: () => onOpenFull(version),
          label: t("evidence.preview.fullScreen"),
          accessibleLabel: t("evidence.preview.fullScreenOf", { fileName: version.fileName }),
        }}
      />
    </>
  );
  return isPage ? <OutcomeSection title={title}>{file}</OutcomeSection> : <PeekBand title={title}>{file}</PeekBand>;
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
