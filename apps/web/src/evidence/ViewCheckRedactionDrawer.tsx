import { evidenceText } from "./messages";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { RedactionRecord } from "../evidence-retention/redactionCodec";
import { apiErrorCode, isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, FoldedRows, PageFailure, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import {
  checkRedactionKeys,
  downloadCheckRedactionFile,
  formatRedactedFieldList,
  readCheckRedactionContent,
} from "./redactionTransport";

function stringField(record: Record<string, unknown>, key: string): string | null {
  const value = record[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

type MaskedObservation = {
  id: string;
  label: string;
  detail: string;
  source: string | null;
  recordedAt: string | null;
};

function maskedObservations(record: Record<string, unknown>): MaskedObservation[] {
  if (!Array.isArray(record.observations)) return [];
  const items: MaskedObservation[] = [];
  for (let index = 0; index < record.observations.length; index += 1) {
    const raw = record.observations[index];
    if (!isRecord(raw)) continue;
    items.push({
      id: stringField(raw, "id") ?? `obs-${index}`,
      label: stringField(raw, "label") ?? evidenceText("evidence.observation"),
      detail: stringField(raw, "detail") ?? "",
      source: stringField(raw, "source"),
      recordedAt: stringField(raw, "recordedAt"),
    });
  }
  return items;
}

/** Non-modal side panel displaying a created redacted copy of a check receipt with download and copyable fingerprint. */
export function ViewCheckRedactionDrawer({
  access,
  checkId,
  checkTitle,
  revisionDigest,
  redaction,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  checkTitle: string;
  revisionDigest: string;
  redaction: RedactionRecord | null;
  onClose: () => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const [downloading, setDownloading] = useState(false);
  const downloadController = useRef<AbortController | null>(null);

  useEffect(() => () => downloadController.current?.abort(), []);

  const query = useQuery({
    queryKey: redaction
      ? checkRedactionKeys.content(access, checkId, revisionDigest, redaction.id)
      : (["check-redaction-content", "idle"] as const),
    queryFn: ({ signal }) => readCheckRedactionContent(checkId, revisionDigest, redaction!.id, signal),
    enabled: redaction !== null,
    retry: false,
  });

  useEffect(() => {
    if (query.error && isAuthError(query.error)) {
      onAccessChange?.(query.error);
    }
  }, [query.error, onAccessChange]);

  async function handleDownload() {
    if (!redaction || downloading) return;
    downloadController.current?.abort();
    const current = new AbortController();
    downloadController.current = current;
    setDownloading(true);
    try {
      await downloadCheckRedactionFile(checkId, revisionDigest, redaction.id, current.signal);
      if (!current.signal.aborted) {
        toast.done(evidenceText("evidence.redactedCopyDownloaded"));
      }
    } catch (failure) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
      } else if (apiErrorCode(failure) === "evidence_tombstoned") {
        toast.failed(evidenceText("evidence.thisRedactedCopyWasDeletedUnderRetention"));
      } else {
        toast.failed(evidenceText("evidence.couldNotDownloadThisRedactedCopy"));
      }
    } finally {
      if (downloadController.current === current) downloadController.current = null;
      if (!current.signal.aborted) setDownloading(false);
    }
  }

  const tombstoned = apiErrorCode(query.error) === "evidence_tombstoned";
  const unavailable = query.isError && (isNotFoundError(query.error) || isAuthError(query.error));
  const parsed = query.data?.parsed ?? null;
  const redactedTitle = testTitle((parsed && stringField(parsed, "title")) ?? "");
  const observations = parsed ? maskedObservations(parsed) : [];

  return (
    <InfoDrawer
      isOpen={redaction !== null}
      title={t("evidence.redactedCopy")}
      subtitle={checkTitle}
      wholeTimes
      onClose={onClose}
      footer={redaction && !tombstoned && !unavailable ? (
        <Button
          label={t("evidence.download")}
          variant="secondary"
          isLoading={downloading}
          isDisabled={downloading}
          onClick={() => void handleDownload()}
        />
      ) : undefined}
    >
      {redaction && (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label={t("evidence.created")}>
                <DateText value={redaction.createdAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("evidence.createdBy")}>
                <Person person={redaction.createdBy} inline />
              </MetadataListItem>
              <MetadataListItem label={t("evidence.hiddenFields")}>
                <Text>{formatRedactedFieldList(redaction.redactedFields)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("evidence.reason")}>
                <WrittenText>{redaction.reason}</WrittenText>
              </MetadataListItem>
            </Facts>
          </ContentStack>

          <PeekBlock title={t("evidence.fingerprints")}>
            <Facts placement="peek">
              <MetadataListItem label={t("evidence.copy")}>
                <Identifier value={redaction.redactedDigest} label={t("evidence.redactedCopyFingerprint")} />
              </MetadataListItem>
              <MetadataListItem label={t("evidence.original")}>
                <Identifier value={redaction.originalDigest} label={t("evidence.originalRevisionFingerprint")} />
              </MetadataListItem>
            </Facts>
          </PeekBlock>

          <PeekBlock title={t("evidence.maskedCheck")}>
            {query.isPending ? (
              <RegionSkeleton label={t("evidence.loadingRedactedCopy")} rows={3} />
            ) : tombstoned ? (
              <PageFailure
                kind="denied"
                title={t("evidence.redactedCopyDeleted")}
                description={t("evidence.thisRedactedCopyWasDeletedUnderRetention")}
              />
            ) : unavailable ? (
              <PageFailure
                kind="denied"
                title={t("evidence.redactedCopyUnavailable")}
                description={t("evidence.itMayNoLongerExistInThis")}
              />
            ) : query.isError || !query.data ? (
              <PageFailure
                kind="load"
                title={t("evidence.couldNotLoadRedactedCopy")}
                onRetry={() => void query.refetch()}
              />
            ) : parsed ? (
              <Facts placement="peek">
                {redactedTitle && redactedTitle !== checkTitle && (
                  <MetadataListItem label={t("evidence.title")}>
                    <Text>{redactedTitle}</Text>
                  </MetadataListItem>
                )}
                {stringField(parsed, "repository") && (
                  <MetadataListItem label={t("evidence.subject")}>
                    <Text>{stringField(parsed, "repository")}</Text>
                  </MetadataListItem>
                )}
                {stringField(parsed, "description") && (
                  <MetadataListItem label={t("evidence.summary")}>
                    <WrittenText>{stringField(parsed, "description")}</WrittenText>
                  </MetadataListItem>
                )}
                {stringField(parsed, "rule") && (
                  <MetadataListItem label={t("evidence.rule")}>
                    <WrittenText>{stringField(parsed, "rule")}</WrittenText>
                  </MetadataListItem>
                )}
              </Facts>
            ) : null}
          </PeekBlock>

          {!query.isPending && !tombstoned && !unavailable && !query.isError && query.data && observations.length > 0 && (
            <PeekBlock title={t("evidence.observations")}>
              <Rows kind="log" listStyle="decimal" aria-label={t("evidence.maskedObservations")}>
                {observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    label={<Text type="label" weight="semibold">{observation.label}</Text>}
                    description={(
                      <TightStack as="span">
                        {observation.source && (
                          <Text type="supporting" color="secondary"><bdi>{observation.source}</bdi></Text>
                        )}
                        {observation.recordedAt && (
                          <Text type="supporting" color="secondary" hasTabularNumbers>
                            <DateText value={observation.recordedAt} withTime />
                          </Text>
                        )}
                        <WrittenText>{observation.detail}</WrittenText>
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            </PeekBlock>
          )}

          {!query.isPending && !tombstoned && !unavailable && !query.isError && query.data && (
            <ContentStack>
              <FoldedRows label={t("evidence.redactedJSON")}>
                <CodeBlock
                  title={query.data.fileName}
                  language="json"
                  isWrapped
                  code={query.data.text}
                />
              </FoldedRows>
            </ContentStack>
          )}
        </>
      )}
    </InfoDrawer>
  );
}
