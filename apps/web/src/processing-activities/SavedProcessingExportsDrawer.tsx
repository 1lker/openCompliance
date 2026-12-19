import { Button } from "@astryxdesign/core/Button";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { ApiError, type WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { Actions, PageFailure, Rows } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { EmptyState } from "../ui/states/EmptyState";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ProcessingExportRow } from "./ProcessingExportRow";
import { useProcessingActivityExportsQuery } from "./queries";
import { downloadSavedProcessingExport } from "./transport";
import type { ProcessingActivityExportSummary } from "./types";
import { saveBlob } from "../shared/download";

/**
 * The register exports saved in this workspace, newest first. An export is saved when it is attached to an audit
 * engagement from the export dialog; here it can be downloaded again, byte for byte.
 */
export default function SavedProcessingExportsDrawer({ access, isOpen = true, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen?: boolean;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const saved = useProcessingActivityExportsQuery(access, isOpen);
  const [downloadingId, setDownloadingId] = useState<string>();
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function download(item: ProcessingActivityExportSummary) {
    if (downloadingId) return;
    const controller = new AbortController();
    active.current = controller;
    setDownloadingId(item.id);
    try {
      const file = await downloadSavedProcessingExport(item, controller.signal);
      if (controller.signal.aborted) return;
      saveBlob(file.blob, file.filename);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed(t("processing.downloadFailed"));
    } finally {
      if (active.current === controller) {
        active.current = null;
        setDownloadingId(undefined);
      }
    }
  }

  const loaded = !saved.isLoading && (!saved.isError || saved.exports.length > 0);
  return (
    <InfoDrawer title={t("processing.savedExports")} isOpen={isOpen} onClose={onClose} isBusy={downloadingId !== undefined}>
      <PeekBlock>
        {saved.isLoading && <RegionSkeleton label={t("processing.loadingExports")} rows={3} />}
        {saved.isError && (
          <PageFailure
            kind={saved.exports.length > 0 ? "refresh" : "load"}
            title={t("processing.exportsFailed")}
            action={<RetryButton onClick={saved.refetch} />}
          />
        )}
        {loaded && saved.exports.length === 0 && (
          <EmptyState variant="first-use" placement="region" hint={t("processing.exportsHint")}>
            {t("processing.noExports")}
          </EmptyState>
        )}
        {saved.exports.length > 0 && (
          <Rows aria-label={t("processing.savedExports")}>
            {saved.exports.map((item) => (
              <ProcessingExportRow key={item.id} item={item} onDownload={() => void download(item)} />
            ))}
          </Rows>
        )}
        {saved.hasMore && (
          <Actions>
            <Button label={t("processing.olderExports")} variant="ghost" isLoading={saved.isFetchingNextPage} onClick={saved.loadMore} />
          </Actions>
        )}
      </PeekBlock>
    </InfoDrawer>
  );
}
