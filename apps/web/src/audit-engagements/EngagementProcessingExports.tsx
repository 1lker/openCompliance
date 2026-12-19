import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { exportTitle, ProcessingExportRow } from "../processing-activities/ProcessingExportRow";
import { useRemoveEngagementExportMutation, type useEngagementProcessingExportsQuery } from "../processing-activities/queries";
import { downloadEngagementProcessingExport } from "../processing-activities/transport";
import {
  processingActivityErrorMessage,
  type ProcessingActivityExportSummary,
} from "../processing-activities/types";
import { useActionToast } from "../ui/feedback";
import { Actions, PageFailure, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { Region } from "../ui/Region";
import { saveBlob } from "../shared/download";

/**
 * The saved records-of-processing exports attached to the engagement. Operators and the engagement's audit team
 * download them; an operator who manages the program can take one out while the engagement is open. The saved
 * export itself stays in Records of processing.
 */
export default function EngagementProcessingExports({ access, engagementId, list, canRemove, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  list: ReturnType<typeof useEngagementProcessingExportsQuery>;
  canRemove: boolean;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const remove = useRemoveEngagementExportMutation(access, engagementId);
  const [downloadingId, setDownloadingId] = useState<string>();
  const [removing, setRemoving] = useState<ProcessingActivityExportSummary>();
  const [removeError, setRemoveError] = useState("");
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function download(item: ProcessingActivityExportSummary) {
    if (downloadingId) return;
    const controller = new AbortController();
    active.current = controller;
    setDownloadingId(item.id);
    try {
      const file = await downloadEngagementProcessingExport(engagementId, item, controller.signal);
      if (controller.signal.aborted) return;
      saveBlob(file.blob, file.filename);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) onAuthFailure(failure);
      else toast.failed(auditT("theExportCouldNotBeDownloadedTryAgain"));
    } finally {
      if (active.current === controller) {
        active.current = null;
        setDownloadingId(undefined);
      }
    }
  }

  function confirmRemove() {
    if (!removing || remove.isPending) return;
    setRemoveError("");
    remove.mutate({ exportId: removing.id }, {
      onSuccess: () => {
        setRemoving(undefined);
        toast.done(auditT("exportRemovedFromTheEngagement"));
      },
      onError: (failure) => {
        if (failure instanceof ApiError && failure.status === 401) {
          onAuthFailure(failure);
          return;
        }
        // Already taken out elsewhere: the list is what changed, so read it again and close.
        if (failure instanceof ApiError && failure.status === 404) {
          setRemoving(undefined);
          list.refetch();
          return;
        }
        setRemoveError(processingActivityErrorMessage(failure, auditT("theExportCouldNotBeRemovedTryAgain")));
      },
    });
  }

  if (list.exports.length === 0 && !list.isError) return null;
  return (
    <Region title={auditT("recordsOfProcessing")} headingId="engagement-processing-exports-heading" level={2}>
      {list.isError && (
        <PageFailure
          kind={list.exports.length > 0 ? "refresh" : "load"}
          title={auditT("recordsOfProcessingExportsCouldNotBeLoaded")}
          onRetry={list.refetch}
        />
      )}
      {list.exports.length > 0 && (
        <Rows aria-label={auditT("recordsOfProcessingExports")}>
          {list.exports.map(({ export: item }) => (
            <ProcessingExportRow
              key={item.id}
              item={item}
              onDownload={() => void download(item)}
              menu={canRemove ? (
                <MoreMenu
                  label={auditT("actionsForValue", { value: exportTitle(item) })}
                  alignment="end"
                  items={[
                    { label: auditT("download"), isDisabled: downloadingId !== undefined, onClick: () => void download(item) },
                    { type: "divider" },
                    {
                      label: auditT("removeFromEngagement"),
                      variant: "destructive",
                      onClick: () => { setRemoveError(""); setRemoving(item); },
                    },
                  ]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
      {list.hasMore && (
        <Actions>
          <Button label={auditT("showOlderExports")} variant="ghost" isLoading={list.isFetchingNextPage} onClick={list.loadMore} />
        </Actions>
      )}
      <ConfirmDialog
        isOpen={removing !== undefined}
        title={auditT("removeThisExportFromTheEngagement")}
        description={auditT("theAuditTeamCanNoLongerDownloadItHere")}
        actionLabel={auditT("removeFromEngagement")}
        actionVariant="destructive"
        isBusy={remove.isPending}
        error={removeError || undefined}
        onClose={() => setRemoving(undefined)}
        onConfirm={confirmRemove}
      />
    </Region>
  );
}
