import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useQuery } from "@tanstack/react-query";
import { useRef } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { Actions, InlineFacts, PageFailure } from "../ui/layout";
import { DateText } from "../ui/DateText";
import { DownloadAnchor } from "../ui/layout/NavigationLink";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { PeekBand } from "../ui/overlay/ResultCard";
import {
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

function PreviewBody({ access, documentId, version, extent }: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  extent: "summary" | "full";
}) {
  const { t } = useTranslation("evidence-connectors");
  const query = useVersionBytes(access, documentId, version, true);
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
  return <FilePreview bytes={query.data} contentType={version.contentType} fileName={version.fileName} extent={extent} />;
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

/**
 * The file itself at the top of the document panel (DESIGN.md "File preview"): the first page, rows or lines of the
 * current version, under the file's name, so the reader sees which file this is and what it says before relying on
 * it. `Full screen` opens the whole file.
 */
export function DocumentPreviewBand({ access, documentId, version, onOpenFull }: {
  access: WorkspaceAccess;
  documentId: string;
  version: DocumentVersion;
  onOpenFull: (version: DocumentVersion) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const canPreview = previewKind(version.contentType, version.fileName) !== null;
  const versionLabel = t("evidence.version", { version: version.version });
  return (
    <PeekBand
      title={t("evidence.preview.title")}
      actions={canPreview ? (
        <Button
          label={t("evidence.preview.fullScreen")}
          aria-label={t("evidence.preview.fullScreenOf", { fileName: version.fileName })}
          variant="secondary"
          icon={<Icon icon="oc:fullScreen" size="sm" />}
          onClick={() => onOpenFull(version)}
        />
      ) : undefined}
    >
      <InlineFacts items={[<bdi key="name">{version.fileName}</bdi>, ...fileFacts(version, versionLabel)]} />
      <PreviewBody access={access} documentId={documentId} version={version} extent="summary" />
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
