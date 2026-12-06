import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { CSSProperties, KeyboardEvent, Ref } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { observationDetail } from "../evidence/observationDetail";
import { ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { MemberPerson } from "../people/useMemberPeople";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { useControlSubsectionLevel } from "./outline";
import type { PinnedReceiptErrorKind, PinnedReceiptState } from "./usePinnedEvidenceReceipt";

const touchTarget: CSSProperties = {
  minBlockSize: "var(--spacing-11)",
  minInlineSize: "var(--spacing-11)",
};

const wrapAnywhere: CSSProperties = {
  overflowWrap: "anywhere",
  wordBreak: "break-word",
};

const preserveLines: CSSProperties = {
  whiteSpace: "pre-wrap",
  unicodeBidi: "plaintext",
  overflowWrap: "anywhere",
  wordBreak: "break-word",
};

export type ControlRevisionContext = {
  isHistoric: boolean;
  summary: string;
  detail?: string;
};

export function describeControlRevisionContext(
  linkRevision: number,
  viewedRevision: number,
  latestRevision: number,
): ControlRevisionContext {
  const effectiveLatest = Math.max(latestRevision, viewedRevision, linkRevision);
  const linkIsHistoric = linkRevision < effectiveLatest;
  const viewIsHistoric = viewedRevision < effectiveLatest;

  if (linkIsHistoric && viewIsHistoric) {
    return {
      isHistoric: true,
      summary: `Historic control revision (opened from revision ${viewedRevision}; current revision ${effectiveLatest})`,
      detail: `Pinned to historic control revision ${linkRevision} (opened from historic control revision ${viewedRevision}; current control is revision ${effectiveLatest}).`,
    };
  }

  if (linkIsHistoric) {
    return {
      isHistoric: true,
      summary: `Historic control revision (current revision ${effectiveLatest})`,
      detail: `Pinned to historic control revision ${linkRevision}. Current control is revision ${effectiveLatest}.`,
    };
  }

  if (viewIsHistoric) {
    return {
      isHistoric: true,
      summary: `Current control revision (opened from historic revision ${viewedRevision})`,
      detail: `Pinned to current control revision ${linkRevision} (opened from historic control revision ${viewedRevision}).`,
    };
  }

  return {
    isHistoric: false,
    summary: "Current control revision",
  };
}

function errorMessage(errorKind: PinnedReceiptErrorKind): { title: string; description: string } {
  if (errorKind === "not_found") {
    return {
      title: "Pinned evidence receipt unavailable.",
      description: "The retained check snapshot could not be found in this workspace scope.",
    };
  }
  if (errorKind === "integrity_mismatch") {
    return {
      title: "Pinned evidence receipt could not be verified.",
      description: "The returned check snapshot did not match the recorded evidence link or workspace digest.",
    };
  }
  return {
    title: "Could not load pinned evidence receipt.",
    description: "Retry loading the retained check snapshot, or close the receipt.",
  };
}

export default function PinnedEvidenceReceiptReader({
  id,
  state,
  viewedControlRevision,
  latestControlRevision,
  headingRef,
  onRetry,
  onClose,
}: {
  id: string;
  state: Exclude<PinnedReceiptState, { kind: "closed" }>;
  viewedControlRevision: number;
  latestControlRevision: number;
  headingRef: Ref<HTMLHeadingElement>;
  onRetry: () => void;
  onClose: () => void;
}) {
  const level = useControlSubsectionLevel();
  const { link } = state;
  const revisionContext = describeControlRevisionContext(
    link.controlRevision,
    viewedControlRevision,
    latestControlRevision,
  );

  function handleKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onClose();
    }
  }

  const failure = state.kind === "error" ? errorMessage(state.errorKind) : undefined;

  return (
    <VStack
      as="section"
      id={id}
      aria-labelledby={`${id}-heading`}
      onKeyDown={handleKeyDown}
      style={wrapAnywhere}
    >
      <Card variant="default" padding={4}>
        <VStack gap={3}>
          <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
            <Heading
              id={`${id}-heading`}
              level={level}
              tabIndex={-1}
              ref={headingRef}
              style={{ scrollMarginBlockStart: "var(--spacing-10)", ...wrapAnywhere }}
            >
              Pinned evidence receipt
            </Heading>
            <Button
              label="Close receipt"
              variant="ghost"
              style={touchTarget}
              onClick={onClose}
            />
          </HStack>

          {state.kind === "loading" && (
            <Spinner label="Loading pinned evidence receipt" />
          )}

          {state.kind === "error" && failure && (
            <Banner
              status="error"
              role="alert"
              title={failure.title}
              description={failure.description}
              endContent={
                <Button
                  label="Retry"
                  variant="secondary"
                  style={touchTarget}
                  onClick={onRetry}
                />
              }
            />
          )}

          {state.kind === "ready" && (
            <VStack gap={3}>
              <VStack gap={1.5}>
                <Text as="p" type="label" weight="semibold" style={wrapAnywhere}>
                  {state.receipt.evidence.title}
                </Text>
                <HStack gap={2} wrap="wrap" vAlign="center">
                  <CheckResultBadge result={link.result} />
                  <Code color="secondary" style={wrapAnywhere}>
                    <bdi>{state.receipt.evidence.id}</bdi>
                  </Code>
                </HStack>
                <Text as="p" color="secondary" style={preserveLines}>
                  {state.receipt.evidence.description}
                </Text>
              </VStack>

              {revisionContext.isHistoric && revisionContext.detail && (
                <Card variant="muted" padding={3}>
                  <Text as="p" type="supporting" color="secondary" style={wrapAnywhere}>
                    {revisionContext.detail}
                  </Text>
                </Card>
              )}

              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Checked">
                  <CheckTimestamp value={link.checkedAt} />
                </MetadataListItem>
                <MetadataListItem label="Linked">
                  <CheckTimestamp value={link.linkedAt} />
                </MetadataListItem>
                <MetadataListItem label="Linked by">
                  <MemberPerson person={link.linkedBy} />
                </MetadataListItem>
                <MetadataListItem label="Control revision">
                  <VStack gap={0.5}>
                    <Text as="span">Control revision {link.controlRevision}</Text>
                    <Text as="span" type="supporting" color="secondary" style={wrapAnywhere}>
                      {revisionContext.summary}
                    </Text>
                  </VStack>
                </MetadataListItem>
                {state.receipt.evidence.selfReported ? (
                  <SelfReportedSubject subject={state.receipt.evidence.repository} source={state.receipt.evidence.selfReported} />
                ) : (
                  <MetadataListItem label="Repository">
                    <Code style={wrapAnywhere}>
                      <bdi>{state.receipt.evidence.repository}</bdi>
                    </Code>
                  </MetadataListItem>
                )}
                <MetadataListItem label="Evidence revision">
                  <Code style={wrapAnywhere}>
                    <bdi>{state.receipt.evidenceRevisionDigest}</bdi>
                  </Code>
                </MetadataListItem>
                {state.receipt.captureDigest && (
                  <MetadataListItem label="Capture digest">
                    <Code style={wrapAnywhere}>
                      <bdi>{state.receipt.captureDigest}</bdi>
                    </Code>
                  </MetadataListItem>
                )}
              </MetadataList>

              <Divider />

              <VStack gap={1}>
                <Text as="p" type="label" weight="semibold">Rule</Text>
                <Text as="p" style={preserveLines}>
                  {state.receipt.evidence.rule}
                </Text>
              </VStack>

              <VStack gap={2}>
                <Text as="p" type="label" weight="semibold">Observations</Text>
                {state.receipt.evidence.observations.length > 0 ? (
                  <List
                    density="compact"
                    hasDividers
                    edge="flush"
                    listStyle="decimal"
                    aria-label="Recorded observations"
                  >
                    {state.receipt.evidence.observations.map((observation) => (
                      <ListItem
                        key={observation.id}
                        align="start"
                        label={
                          <Text as="span" type="label" weight="semibold" style={wrapAnywhere}>
                            {observation.label}
                          </Text>
                        }
                        description={
                          <VStack as="span" gap={1}>
                            <Text as="span" color="secondary" style={preserveLines}>
                              {observationDetail(observation.detail)}
                            </Text>
                            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                              <CheckTimestamp value={observation.recordedAt} />
                            </Text>
                            <Text as="span" type="supporting" style={wrapAnywhere}>
                              <Text as="span" type="supporting" weight="semibold">
                                Source
                              </Text>{" "}
                              <bdi>{observation.source}</bdi>
                            </Text>
                          </VStack>
                        }
                      />
                    ))}
                  </List>
                ) : (
                  <Text as="p" color="secondary">
                    No observations were recorded for this check.
                  </Text>
                )}
              </VStack>

              <ObservationIdentifiers
                observations={state.receipt.evidence.observations}
                title={<Text as="p" type="label" weight="semibold">Details</Text>}
              />
            </VStack>
          )}
        </VStack>
      </Card>
    </VStack>
  );
}
