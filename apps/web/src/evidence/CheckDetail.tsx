import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState, type Ref } from "react";
import type { ApiError, Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { sessionScopeKey } from "../shared/access";
import { EvidenceRemediationWorkflow } from "../remediation";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";

export function CheckDetail({
  check,
  checks,
  checksHref,
  access,
  followUpId,
  confirmedReview404,
  headingRef,
  onBack,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check: Check;
  checks: readonly CheckSummary[];
  checksHref: string;
  access?: WorkspaceAccess;
  followUpId?: string | null;
  confirmedReview404?: ConfirmedReview404;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  const [shownRevision, setShownRevision] = useState<{ checkId: string; digest: string }>();
  const syncEvidence = useCallback((evidence: Check, digest: string) => {
    setShownRevision({ checkId: evidence.id, digest });
    onEvidenceSynced?.(evidence);
  }, [onEvidenceSynced]);
  return (
    <ContentStack as="article" id="check-detail" aria-labelledby="selected-check">
      <TightStack as="header">
        <Breadcrumbs label="Check navigation">
          <BreadcrumbItem
            href={checksHref}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onBack();
            }}
          >
            Checks
          </BreadcrumbItem>
          <BreadcrumbItem isCurrent>{check.title}</BreadcrumbItem>
        </Breadcrumbs>
        <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
          {check.title}
        </Heading>
        <InlineRow>
          <CheckResultBadge result={check.status} />
        </InlineRow>
        <Text as="p" color="secondary">{check.description}</Text>
      </TightStack>

      <Facts placement="peek">
        <CheckSourceFacts check={check} access={access} />
        <MetadataListItem label="Checked"><DateText value={check.checkedAt} withTime /></MetadataListItem>
      </Facts>

      <Divider />

      <Region title="Rule" level={3} headingId="rule-heading">
        <Text as="p">{check.rule}</Text>
      </Region>

      <Region title="Observations" level={3} headingId="observation-heading">
        {check.observations.length ? (
          <Rows listStyle="decimal">
            {check.observations.map((observation) => (
              <ListItem
                key={observation.id}
                label={<Text type="label" weight="semibold">{observation.label}</Text>}
                description={(
                  <TightStack as="span">
                    <InlineFacts
                      items={[
                        <bdi key="source">{observation.source}</bdi>,
                        <DateText key="recorded" value={observation.recordedAt} withTime />,
                      ]}
                    />
                    <WrittenText>
                      {observationDetail(observation.detail)}
                    </WrittenText>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        ) : (
          <Text as="p" color="secondary">No observations were recorded for this check.</Text>
        )}
      </Region>

      <Region title="Details" level={3} headingId="check-details-heading">
        <Facts placement="peek">
          <MetadataListItem label="Check"><Identifier value={check.id} label="check" /></MetadataListItem>
          {observationIdentifierItems(check.observations)}
          {shownRevision?.checkId === check.id && (
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={shownRevision.digest} label="revision fingerprint" />
            </MetadataListItem>
          )}
        </Facts>
      </Region>

      {access?.role === "operator" && reachesSection(access, "checkDrafts") && onAccessChange
        && check.status === "insufficient_evidence" && (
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
        && (access.role !== "operator"
          || (reachesSection(access, "githubRemediations") && reachesSection(access, "githubSchedule")))
        && !check.selfReported && (!check.source || check.source.provider === "github") && (
        <EvidenceRemediationWorkflow
          key={JSON.stringify([...sessionScopeKey(access), check.id])}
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
            key={JSON.stringify([...sessionScopeKey(access), check.id])}
            checkId={check.id}
            access={access}
            followUpId={followUpId}
            confirmed404={confirmedReview404}
            onEvidenceSynced={syncEvidence}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        </>
      )}
    </ContentStack>
  );
}
