import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Collapsible } from "@astryxdesign/core/Collapsible";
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
import { ContentStack, Facts, InlineFacts, PageFailure, Rows, TightStack } from "../ui/layout";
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
      label: stringField(raw, "label") ?? "Observation",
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
        toast.done("Redacted copy downloaded");
      }
    } catch (failure) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange?.(failure);
      } else if (apiErrorCode(failure) === "evidence_tombstoned") {
        toast.failed("This redacted copy was deleted under retention.");
      } else {
        toast.failed("Could not download this redacted copy.");
      }
    } finally {
      if (downloadController.current === current) downloadController.current = null;
      if (!current.signal.aborted) setDownloading(false);
    }
  }

  const tombstoned = apiErrorCode(query.error) === "evidence_tombstoned";
  const unavailable = query.isError && (isNotFoundError(query.error) || isAuthError(query.error));
  const parsed = query.data?.parsed ?? null;
  const observations = parsed ? maskedObservations(parsed) : [];

  return (
    <InfoDrawer
      isOpen={redaction !== null}
      title="Redacted copy"
      subtitle={checkTitle}
      wholeTimes
      onClose={onClose}
      footer={redaction && !tombstoned && !unavailable ? (
        <Button
          label="Download"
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
              <MetadataListItem label="Created">
                <DateText value={redaction.createdAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Created by">
                <Person person={redaction.createdBy} inline />
              </MetadataListItem>
              <MetadataListItem label="Hidden fields">
                <Text>{formatRedactedFieldList(redaction.redactedFields)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Reason">
                <WrittenText>{redaction.reason}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Copy fingerprint">
                <Identifier value={redaction.redactedDigest} label="redacted copy fingerprint" />
              </MetadataListItem>
              <MetadataListItem label="Original fingerprint">
                <Identifier value={redaction.originalDigest} label="original revision fingerprint" />
              </MetadataListItem>
            </Facts>
          </ContentStack>

          <PeekBlock title="Masked check">
            {query.isPending ? (
              <RegionSkeleton label="Loading redacted copy" rows={3} />
            ) : tombstoned ? (
              <PageFailure
                kind="denied"
                title="Redacted copy deleted"
                description="This redacted copy was deleted under retention."
              />
            ) : unavailable ? (
              <PageFailure
                kind="denied"
                title="Redacted copy unavailable"
                description="It may no longer exist in this workspace, or you may not have access to it."
              />
            ) : query.isError || !query.data ? (
              <PageFailure
                kind="load"
                title="Could not load redacted copy"
                onRetry={() => void query.refetch()}
              />
            ) : (
              <ContentStack>
                {parsed && (
                  <Facts placement="peek">
                    {stringField(parsed, "title") && (
                      <MetadataListItem label="Title">
                        <Text>{stringField(parsed, "title")}</Text>
                      </MetadataListItem>
                    )}
                    {stringField(parsed, "repository") && (
                      <MetadataListItem label="Subject">
                        <Text>{stringField(parsed, "repository")}</Text>
                      </MetadataListItem>
                    )}
                    {stringField(parsed, "description") && (
                      <MetadataListItem label="Summary">
                        <WrittenText>{stringField(parsed, "description")}</WrittenText>
                      </MetadataListItem>
                    )}
                    {stringField(parsed, "rule") && (
                      <MetadataListItem label="Rule">
                        <WrittenText>{stringField(parsed, "rule")}</WrittenText>
                      </MetadataListItem>
                    )}
                  </Facts>
                )}

                {observations.length > 0 && (
                  <ContentStack>
                    <Text type="label">Observations</Text>
                    <Rows kind="log" listStyle="decimal" aria-label="Masked observations">
                      {observations.map((observation) => (
                        <ListItem
                          key={observation.id}
                          label={<Text type="label" weight="semibold">{observation.label}</Text>}
                          description={(
                            <TightStack as="span">
                              {(observation.source || observation.recordedAt) && (
                                <InlineFacts
                                  items={[
                                    observation.source && <bdi key="source">{observation.source}</bdi>,
                                    observation.recordedAt && (
                                      <DateText key="recorded" value={observation.recordedAt} withTime />
                                    ),
                                  ]}
                                />
                              )}
                              <WrittenText>{observation.detail}</WrittenText>
                            </TightStack>
                          )}
                        />
                      ))}
                    </Rows>
                  </ContentStack>
                )}

                <Collapsible
                  defaultIsOpen={false}
                  trigger={<Text as="span" type="label">Redacted JSON</Text>}
                >
                  <CodeBlock
                    title={query.data.fileName}
                    language="json"
                    isWrapped
                    code={query.data.text}
                  />
                </Collapsible>
              </ContentStack>
            )}
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
