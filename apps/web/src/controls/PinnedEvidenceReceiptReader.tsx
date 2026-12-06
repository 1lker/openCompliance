import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems } from "../evidence/observationIdentifiers";
import { MemberPerson } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import type { PinnedReceiptErrorKind, PinnedReceiptState } from "./usePinnedEvidenceReceipt";

const NARROW_QUERY = "(width < 40rem)";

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
  const narrow = useMediaQuery(NARROW_QUERY);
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
        <VStack gap={3} aria-busy>
          <Text as="p" type="supporting" color="secondary" role="status">
            Loading pinned evidence receipt
          </Text>
          <Skeleton height="var(--spacing-5)" width="65%" />
          <Skeleton height="var(--spacing-4)" width="90%" />
          <Skeleton height="var(--spacing-10)" width="100%" />
        </VStack>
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
        <VStack gap={4}>
          <VStack gap={2} hAlign="start">
            <CheckResultBadge result={link.result} />
            <WrittenText as="p" color="secondary">
              {state.receipt.evidence.description}
            </WrittenText>
            {revisionContext.isHistoric && revisionContext.detail && (
              <Text as="p" type="supporting" color="secondary">
                {revisionContext.detail}
              </Text>
            )}
          </VStack>

          <MetadataList label={narrow ? { position: "top" } : undefined}>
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
              <VStack gap={0.5}>
                <Text as="span">Control revision {link.controlRevision}</Text>
                <Text as="span" type="supporting" color="secondary">
                  {revisionContext.summary}
                </Text>
              </VStack>
            </MetadataListItem>
            {state.receipt.evidence.selfReported ? (
              <SelfReportedSubject
                subject={state.receipt.evidence.repository}
                source={state.receipt.evidence.selfReported}
              />
            ) : (
              <MetadataListItem label="Repository">
                <Code size="inherit" className="oc-break-at-separators">
                  <bdi><BreakAtSeparators value={state.receipt.evidence.repository} /></bdi>
                </Code>
              </MetadataListItem>
            )}
          </MetadataList>

          <Divider />

          <VStack gap={2} as="section" aria-labelledby="receipt-rule-heading">
            <Heading id="receipt-rule-heading" level={3} accessibilityLevel={2}>
              Rule
            </Heading>
            <WrittenText as="p">{state.receipt.evidence.rule}</WrittenText>
          </VStack>

          <VStack gap={2} as="section" aria-labelledby="receipt-observations-heading">
            <Heading id="receipt-observations-heading" level={3} accessibilityLevel={2}>
              Observations
            </Heading>
            {state.receipt.evidence.observations.length > 0 ? (
              <List
                hasDividers
                edge="flush"
                listStyle="decimal"
                aria-label="Recorded observations"
              >
                {state.receipt.evidence.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    align="start"
                    label={<Text as="span" weight="semibold">{observation.label}</Text>}
                    description={(
                      <VStack as="span" gap={1}>
                        <Text as="span" type="supporting" color="secondary" className="oc-facts-line">
                          <Fact><DateText value={observation.recordedAt} withTime /></Fact>
                          <Fact>Source <bdi>{observation.source}</bdi></Fact>
                        </Text>
                        <WrittenText as="span" color="secondary">
                          {observationDetail(observation.detail)}
                        </WrittenText>
                      </VStack>
                    )}
                  />
                ))}
              </List>
            ) : (
              <Text as="p" color="secondary">
                No observations were recorded for this check.
              </Text>
            )}
          </VStack>

          <Divider />

          <VStack gap={2} as="section" aria-labelledby="receipt-details-heading">
            <Heading id="receipt-details-heading" level={3} accessibilityLevel={2}>
              Details
            </Heading>
            <MetadataList label={narrow ? { position: "top" } : undefined}>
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
            </MetadataList>
          </VStack>
        </VStack>
      )}
    </InfoDrawer>
  );
}
