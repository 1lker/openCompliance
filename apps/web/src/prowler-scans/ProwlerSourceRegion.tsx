import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { formatBytes } from "../evidence-documents/transport";
import { useMemberPeople } from "../people/useMemberPeople";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, MachineText, Region, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { LifecycleText } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import {
  canReadProwlerImports,
  downloadProwlerScanSource,
  ProwlerRecordApiError,
  type ProwlerScanImportSummary,
} from "./prowlerRecordTransport";

type CompletedDownload = {
  fileName: string;
  size: number;
  downloadedAt: string;
  digestMatched: boolean | null;
};

export type ProwlerSourceRegionProps = {
  access: WorkspaceAccess;
  scan: ProwlerScanImportSummary;
  onAccessChange: (error?: ApiError) => void;
};

function triggerBlobDownload(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ProwlerSourceRegion({
  access,
  scan,
  onAccessChange,
}: ProwlerSourceRegionProps) {
  const toast = useActionToast();
  const renderPerson = useMemberPeople(access);
  const canDownload = canReadProwlerImports(access);

  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [storageUnavailable, setStorageUnavailable] = useState(false);
  const [lastDownload, setLastDownload] = useState<CompletedDownload | null>(null);
  const activeControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    activeControllerRef.current?.abort();
    activeControllerRef.current = null;
    setDownloading(false);
    setDownloadError(null);
    setStorageUnavailable(false);
    setLastDownload(null);
    return () => {
      activeControllerRef.current?.abort();
      activeControllerRef.current = null;
    };
  }, [access.workspaceId, access.memberId, access.role, scan.id]);

  const handleDownload = useCallback(async () => {
    if (!canDownload || activeControllerRef.current) return;
    const controller = new AbortController();
    activeControllerRef.current = controller;
    setDownloading(true);
    setDownloadError(null);

    try {
      const result = await downloadProwlerScanSource(
        scan.id,
        scan.sourceDigest,
        scan.fileName,
        controller.signal,
      );
      if (controller.signal.aborted) return;

      if (result.digestMatched === false) {
        setLastDownload(null);
        setDownloadError(
          "The downloaded file's SHA-256 digest did not match the stored report fingerprint. Try again.",
        );
        return;
      }

      triggerBlobDownload(result.blob, result.fileName);
      setLastDownload({
        fileName: result.fileName,
        size: result.size,
        downloadedAt: result.downloadedAt,
        digestMatched: result.digestMatched,
      });
      toast.done("Original report downloaded");
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError) {
        if (error.status === 401 || error.status === 403) {
          onAccessChange(error);
          setDownloadError(
            error.status === 401
              ? "Your session expired before the report could be downloaded. Sign in again."
              : "Your role is not permitted to download the stored Prowler report.",
          );
          return;
        }
        if (
          error.status === 503
          || (error instanceof ProwlerRecordApiError && error.code === "prowler_storage_unavailable")
        ) {
          setStorageUnavailable(true);
          return;
        }
        if (error.status === 404) {
          setDownloadError("The stored Prowler report could not be found in this workspace.");
          return;
        }
        if (error.status === 409) {
          setDownloadError("The stored Prowler report could not be downloaded because the scan state changed. Try again.");
          return;
        }
      }
      setDownloadError("The stored Prowler report could not be downloaded. Try again.");
    } finally {
      if (activeControllerRef.current === controller) {
        activeControllerRef.current = null;
        setDownloading(false);
      }
    }
  }, [canDownload, onAccessChange, scan.fileName, scan.id, scan.sourceDigest, toast]);

  return (
    <Region
      title="Source"
      headingId="prowler-source-heading"
      description="Exact original Prowler AWS JSON-OCSF report retained for offline verification. Downloading the stored report records an access event in workspace activity."
      actions={
        canDownload && !storageUnavailable ? (
          <Button
            label="Download original report"
            variant="secondary"
            isLoading={downloading}
            isDisabled={downloading}
            onClick={() => void handleDownload()}
          />
        ) : undefined
      }
    >
      <ContentStack>
        {!canDownload && (
          <Text color="secondary">
            Read-only view. Downloading the stored original report is only offered to admitted workspace roles.
          </Text>
        )}

        {storageUnavailable && (
          <NotSetUp
            capability="Private evidence storage"
            consequence="The stored Prowler report cannot be downloaded until private evidence storage is configured."
            access={access}
            headingLevel={3}
          />
        )}

        {downloadError && (
          <Banner
            status="error"
            role="alert"
            title="Could not download original report"
            description={downloadError}
            endContent={
              canDownload ? (
                <Button
                  label="Retry"
                  variant="secondary"
                  isDisabled={downloading}
                  onClick={() => void handleDownload()}
                />
              ) : undefined
            }
          />
        )}

        <Facts placement="page" aria-label="Stored Prowler source report details">
          <MetadataListItem label="File name">
            <MachineText>
              <BreakAtSeparators value={scan.fileName} />
            </MachineText>
          </MetadataListItem>
          <MetadataListItem label="File size">
            <Text hasTabularNumbers>{formatBytes(scan.sourceSizeBytes)}</Text>
          </MetadataListItem>
          <MetadataListItem label="SHA-256 digest">
            <Identifier value={scan.sourceDigest} label="stored report SHA-256 digest" />
          </MetadataListItem>
          <MetadataListItem label="Imported">
            <TightStack>
              <Text><DateText value={scan.importedAt} withTime /></Text>
              {renderPerson(scan.importedByMemberId)}
            </TightStack>
          </MetadataListItem>
          {lastDownload && (
            <MetadataListItem label="Last download">
              {lastDownload.digestMatched === true ? (
                <LifecycleText
                  kind="download"
                  state="matched"
                  detail={(
                    <>
                      <DateText value={lastDownload.downloadedAt} withTime />
                      {" · "}
                      {formatBytes(lastDownload.size)}
                    </>
                  )}
                />
              ) : (
                <TightStack>
                  <StatusMark
                    form="attention"
                    label="Downloaded, not verified in browser"
                    detail={(
                      <>
                        <DateText value={lastDownload.downloadedAt} withTime />
                        {" · "}
                        {formatBytes(lastDownload.size)}
                      </>
                    )}
                  />
                  <Text color="secondary">
                    Download finished, but SHA-256 verification did not run in this browser. Verify the file offline
                    with the{" "}
                    <MachineText as="span" color="secondary">
                      open-compliance-api verify-prowler-evidence
                    </MachineText>{" "}
                    command in any finding&apos;s Verify panel.
                  </Text>
                </TightStack>
              )}
            </MetadataListItem>
          )}
        </Facts>
      </ContentStack>
    </Region>
  );
}
