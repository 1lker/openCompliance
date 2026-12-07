import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems } from "../evidence/observationIdentifiers";
import { MemberPerson } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import type { PinnedReceiptErrorKind, PinnedReceiptState } from "./usePinnedEvidenceReceipt";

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
  state,
  viewedControlRevision,
  latestControlRevision,
  onRetry,
  onClose,
}: {
  state: PinnedReceiptState;
  viewedControlRevision: number;
  latestControlRevision: number;
  onRetry: () => void;
  onClose: () => void;
}) {
  const link = state.kind === "closed" ? undefined : state.link;
  const revisionContext = link
    ? describeControlRevisionContext(link.controlRevision, viewedControlRevision, latestControlRevision)
    : undefined;
  const failure = state.kind === "error" ? errorMessage(state.errorKind) : undefined;
  const subtitle = state.kind === "ready" ? state.receipt.evidence.title : link?.checkTitle;

  return (
    <InfoDrawer
      title="Pinned evidence receipt"
      subtitle={subtitle}
      isOpen={state.kind !== "closed"}
      onClose={onClose}
    >
      {state.kind === "loading" && (
        <ContentStack aria-busy>
          <Text as="p" type="supporting" color="secondary">
            Loading pinned evidence receipt
          </Text>
          <PeekSkeleton label="Loading pinned evidence receipt" />
        </ContentStack>
      )}

      {state.kind === "error" && failure && (
        <Banner
          status="error"
          role="alert"
          title={failure.title}
          description={failure.description}
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      )}

      {state.kind === "ready" && link && revisionContext && (
        <>
          <ContentStack>
            <TightStack>
              <InlineRow>
                <CheckResultBadge result={link.result} />
              </InlineRow>
              <WrittenText as="p" color="secondary">
                {state.receipt.evidence.description}
              </WrittenText>
              {revisionContext.isHistoric && revisionContext.detail && (
                <Text as="p" type="supporting" color="secondary">
                  {revisionContext.detail}
                </Text>
              )}
            </TightStack>

            <Facts placement="peek">
              <MetadataListItem label="Checked">
                <DateText value={link.checkedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Linked">
                <DateText value={link.linkedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Linked by">
                <MemberPerson person={link.linkedBy} inline />
              </MetadataListItem>
              <MetadataListItem label="Control revision">
                <TightStack>
                  <Text as="span">Control revision {link.controlRevision}</Text>
                  <Text as="span" type="supporting" color="secondary">
                    {revisionContext.summary}
                  </Text>
                </TightStack>
              </MetadataListItem>
              {state.receipt.evidence.selfReported ? (
                <SelfReportedSubject
                  subject={state.receipt.evidence.repository}
                  source={state.receipt.evidence.selfReported}
                />
              ) : (
                <MetadataListItem label="Repository">
                  <Code size="inherit">
                    <bdi><BreakAtSeparators value={state.receipt.evidence.repository} /></bdi>
                  </Code>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>

          <ContentStack as="section" aria-labelledby="receipt-rule-heading">
            <Heading id="receipt-rule-heading" level={3} accessibilityLevel={2}>
              Rule
            </Heading>
            <WrittenText as="p">{state.receipt.evidence.rule}</WrittenText>
          </ContentStack>

          <ContentStack as="section" aria-labelledby="receipt-observations-heading">
            <Heading id="receipt-observations-heading" level={3} accessibilityLevel={2}>
              Observations
            </Heading>
            {state.receipt.evidence.observations.length > 0 ? (
              <Rows
                listStyle="decimal"
                aria-label="Recorded observations"
              >
                {state.receipt.evidence.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    align="start"
                    label={<Text as="span" weight="semibold">{observation.label}</Text>}
                    description={(
                      <TightStack as="span">
                        <InlineFacts
                          items={[
                            <DateText key="time" value={observation.recordedAt} withTime />,
                            <>Source <bdi>{observation.source}</bdi></>,
                          ]}
                        />
                        <WrittenText as="span" color="secondary">
                          {observationDetail(observation.detail)}
                        </WrittenText>
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            ) : (
              <Text as="p" color="secondary">
                No observations were recorded for this check.
              </Text>
            )}
          </ContentStack>

          <ContentStack as="section" aria-labelledby="receipt-details-heading">
            <Heading id="receipt-details-heading" level={3} accessibilityLevel={2}>
              Details
            </Heading>
            <Facts placement="peek">
              <MetadataListItem label="Check">
                <Identifier value={state.receipt.evidence.id} label="check" />
              </MetadataListItem>
              <MetadataListItem label="Revision fingerprint">
                <Identifier
                  value={state.receipt.evidenceRevisionDigest}
                  label="revision fingerprint"
                />
              </MetadataListItem>
              {state.receipt.captureDigest && (
                <MetadataListItem label="Capture fingerprint">
                  <Identifier
                    value={state.receipt.captureDigest}
                    label="capture fingerprint"
                  />
                </MetadataListItem>
              )}
              {observationIdentifierItems(state.receipt.evidence.observations)}
            </Facts>
          </ContentStack>
        </>
      )}
    </InfoDrawer>
  );
}
