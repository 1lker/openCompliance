import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState, type Ref } from "react";
import type { ApiError, Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { EvidenceRemediationWorkflow } from "../remediation";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { observationDetail } from "./observationDetail";

export function CheckDetail({
  check,
  checks,
  access,
  confirmedReview404,
  headingRef,
  onBack,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check: Check;
  checks: readonly CheckSummary[];
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  const withIdentifiers = check.observations.filter((observation) => observation.identifiers !== undefined);
  const [shownRevision, setShownRevision] = useState<{ checkId: string; digest: string }>();
  const syncEvidence = useCallback((evidence: Check, digest: string) => {
    setShownRevision({ checkId: evidence.id, digest });
    onEvidenceSynced?.(evidence);
  }, [onEvidenceSynced]);
  return (
    <VStack as="article" id="check-detail" aria-labelledby="selected-check" gap={6} className="evidence-detail-sheet">
      <VStack as="header" gap={2}>
        <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
          {check.title}
        </Heading>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <CheckResultBadge result={check.status} />
        </HStack>
        <Text as="p" color="secondary">{check.description}</Text>
        <Button
          label="Back to checks"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="back-to-checks"
          onClick={onBack}
        />
      </VStack>

      <div className="evidence-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <CheckSourceFacts check={check} />
          <MetadataListItem label="Checked"><DateText value={check.checkedAt} withTime /></MetadataListItem>
        </MetadataList>
      </div>

      <Divider />

      <VStack as="section" gap={2} aria-labelledby="rule-heading">
        <Heading level={3} id="rule-heading">Rule</Heading>
        <Text as="p">{check.rule}</Text>
      </VStack>

      <VStack as="section" gap={2} aria-labelledby="observation-heading">
        <Heading level={3} id="observation-heading">Observations</Heading>
        {check.observations.length ? (
          <List density="compact" hasDividers edge="flush" listStyle="decimal">
            {check.observations.map((observation) => (
              <ListItem
                key={observation.id}
                label={<Text type="label" weight="semibold">{observation.label}</Text>}
                description={
                  <VStack as="span" gap={1}>
                    <Text color="secondary">
                      <span className="observation-detail">{observationDetail(observation.detail)}</span>
                    </Text>
                    <Text type="supporting" color="secondary">
                      <DateText value={observation.recordedAt} withTime />
                    </Text>
                    <Text type="supporting">
                      <Text type="supporting" weight="semibold">Source</Text>{" "}
                      <bdi>{observation.source}</bdi>
                    </Text>
                  </VStack>
                }
              />
            ))}
          </List>
        ) : (
          <Text as="p" color="secondary">No observations were recorded for this check.</Text>
        )}
      </VStack>

      <VStack as="section" gap={2} aria-labelledby="check-details-heading">
        <Heading level={3} id="check-details-heading">Details</Heading>
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Check"><Identifier value={check.id} label="check" /></MetadataListItem>
          {withIdentifiers.map((observation, index) => (
            <MetadataListItem
              key={observation.id}
              label={withIdentifiers.length > 1 ? `${observation.label} ${index + 1}` : observation.label}
            >
              <VStack gap={1}>
                {observation.identifiers?.map(({ label, value }) => (
                  <HStack key={label} gap={2} vAlign="center">
                    <Text type="supporting">{label}</Text>
                    <Identifier value={value} label={label.toLowerCase()} />
                  </HStack>
                ))}
              </VStack>
            </MetadataListItem>
          ))}
          {shownRevision?.checkId === check.id && (
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={shownRevision.digest} label="revision fingerprint" />
            </MetadataListItem>
          )}
        </MetadataList>
      </VStack>

      {access?.role === "operator" && onAccessChange && check.status === "insufficient_evidence" && (
        <>
          <Divider />
          <FollowUpDraft
            key={`${access.workspaceId}:${access.memberId}:${check.id}`}
            access={access}
            checkId={check.id}
            evidenceRevisionDigest={shownRevision?.checkId === check.id ? shownRevision.digest : undefined}
            onAccessChange={onAccessChange}
          />
        </>
      )}

      {access?.role === "operator" && onAccessChange && check.status === "failed"
        && check.source && check.source.provider !== "github" && (
        <ConnectorRemediation
          key={`${access.workspaceId}:${access.memberId}:${check.id}`}
          check={check}
          access={access}
          onAccessChange={onAccessChange}
        />
      )}

      {canReviewCheck && access && onAccessChange && check.status === "failed"
        && (!check.source || check.source.provider === "github") && (
        <EvidenceRemediationWorkflow
          key={JSON.stringify([access.workspaceId, access.memberId, access.role, check.id])}
          check={check}
          checks={checks}
          access={access}
          onAccessChange={onAccessChange}
        />
      )}

      {canReviewCheck && onAccessChange && onEvidenceSynced && onReviewNotFound && (
        <>
          <Divider />
          <AuditorReview
            key={`${access.workspaceId}:${access.memberId}:${access.role}:${check.id}`}
            checkId={check.id}
            access={access}
            confirmed404={confirmedReview404}
            onEvidenceSynced={syncEvidence}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        </>
      )}
    </VStack>
  );
}
