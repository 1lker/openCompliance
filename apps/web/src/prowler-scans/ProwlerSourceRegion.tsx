import { Trans, useTranslation } from "react-i18next";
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
import {
  canReadProwlerImports,
  downloadProwlerScanSource,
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
  const { t } = useTranslation("security-operations");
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
          "prowler.source.mismatch",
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
      toast.done(t("prowler.source.downloaded"));
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError) {
        if (error.status === 401 || error.status === 403) {
          onAccessChange(error);
          setDownloadError(
            error.status === 401
              ? "prowler.source.expired"
              : "prowler.source.denied",
          );
          return;
        }
        if (
          error.status === 503
          || error.code === "prowler_storage_unavailable"
        ) {
          setStorageUnavailable(true);
          return;
        }
        if (error.status === 404) {
          setDownloadError("prowler.source.missing");
          return;
        }
        if (error.status === 409) {
          setDownloadError("prowler.source.conflict");
          return;
        }
      }
      setDownloadError("prowler.source.retryDownload");
    } finally {
      if (activeControllerRef.current === controller) {
        activeControllerRef.current = null;
        setDownloading(false);
      }
    }
  }, [canDownload, onAccessChange, scan.fileName, scan.id, scan.sourceDigest, toast, t]);

  return (
    <Region
      title={t("prowler.source.source")}
      headingId="prowler-source-heading"
      description={t("prowler.source.description")}
      actions={
        canDownload && !storageUnavailable ? (
          <Button
            label={t("prowler.source.download")}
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
            {t("prowler.source.readOnly")}
          </Text>
        )}

        {storageUnavailable && (
          <NotSetUp
            capability={t("prowler.source.storage")}
            consequence={t("prowler.source.setup")}
            access={access}
            headingLevel={3}
          />
        )}

        {downloadError && (
          <Banner
            status="error"
            role="alert"
            title={t("prowler.source.downloadFailed")}
            description={t(downloadError)}
            endContent={
              canDownload ? (
                <Button
                  label={t("prowler.source.retry")}
                  variant="secondary"
                  isDisabled={downloading}
                  onClick={() => void handleDownload()}
                />
              ) : undefined
            }
          />
        )}

        <Facts placement="page" aria-label={t("prowler.source.details")}>
          <MetadataListItem label={t("prowler.source.name")}>
            <MachineText>
              <BreakAtSeparators value={scan.fileName} />
            </MachineText>
          </MetadataListItem>
          <MetadataListItem label={t("prowler.source.size")}>
            <Text hasTabularNumbers>{formatBytes(scan.sourceSizeBytes)}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("prowler.source.digest")}>
            <Identifier value={scan.sourceDigest} label={t("prowler.source.digestLabel")} />
          </MetadataListItem>
          <MetadataListItem label={t("prowler.source.imported")}>
            <TightStack>
              <Text><DateText value={scan.importedAt} withTime /></Text>
              {renderPerson(scan.importedByMemberId)}
            </TightStack>
          </MetadataListItem>
          {lastDownload && (
            <MetadataListItem label={t("prowler.source.lastDownload")}>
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
                  <LifecycleText
                    kind="download"
                    state="unverified"
                    detail={(
                      <>
                        <DateText value={lastDownload.downloadedAt} withTime />
                        {" · "}
                        {formatBytes(lastDownload.size)}
                      </>
                    )}
                  />
                  <Text color="secondary">
                    <Trans ns="security-operations" i18nKey="prowler.source.unverified" components={{
                      command: <MachineText as="span" color="secondary">{t("prowler.source.verifyCommand")}</MachineText>,
                    }} />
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
