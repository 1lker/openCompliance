import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type Ref } from "react";
import type { Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import { RetentionScopeError } from "../evidence-retention/transport";
import { formatHolders } from "../evidence-retention/types";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { EvidenceRemediationWorkflow } from "../remediation";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";
import { checkRedactionKeys, readCheckRevisionRedactions } from "./redactionTransport";

function CheckRedactionsRegion({
  access,
  checkId,
  checkTitle,
  revisionDigest,
  canCreate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  checkTitle: string;
  revisionDigest: string;
  canCreate: boolean;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const [creating, setCreating] = useState(false);
  const query = useInfiniteQuery({
    queryKey: checkRedactionKeys.revision(access, checkId, revisionDigest),
    queryFn: ({ pageParam, signal }) =>
      readCheckRevisionRedactions(access, checkId, revisionDigest, signal, pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
  });

  useEffect(() => {
    if (query.error instanceof RetentionScopeError) {
      onAccessChange?.();
    }
  }, [query.error, onAccessChange]);

  const redactions = query.data?.pages.flatMap((page) => page.redactions) ?? [];

  return (
    <>
      <Divider />
      <Region
        title="Redacted derivatives"
        level={3}
        headingId="check-redactions-heading"
        actions={canCreate ? (
          <Button
            label="Create redacted derivative"
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              setCreating(true);
            }}
          />
        ) : undefined}
      >
        {query.isPending ? (
          <RegionSkeleton label="Loading redacted derivatives" rows={2} />
        ) : query.isError && redactions.length === 0 ? (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title="Could not load redacted derivatives"
            description="Try loading redacted derivatives again."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void query.refetch()} />}
          />
        ) : redactions.length > 0 ? (
          <ContentStack>
            <Rows aria-label="Check redacted derivatives">
              {redactions.map((redaction) => (
                <ListItem
                  key={redaction.id}
                  align="first-line"
                  label={(
                    <InlineRow>
                      <LifecycleText kind="retention" state="redacted" />
                      <Text type="supporting" color="secondary">
                        <DateText value={redaction.createdAt} withTime />
                      </Text>
                    </InlineRow>
                  )}
                  description={(
                    <TightStack>
                      <InlineRow>
                        <Text type="supporting" color="secondary">Redacted digest</Text>
                        <Identifier value={redaction.redactedDigest} label="redacted digest" />
                      </InlineRow>
                      <InlineRow>
                        <Text type="supporting" color="secondary">Original digest</Text>
                        <Identifier value={redaction.originalDigest} label="original digest" />
                      </InlineRow>
                      <Text type="supporting" color="secondary">
                        Redacted fields: {redaction.redactedFields.join(", ")}
                      </Text>
                      <Text color="secondary">
                        Reason: {redaction.reason}
                      </Text>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
            {query.isFetchNextPageError && (
              <Banner
                status="error"
                role="alert"
                collapsible={false}
                title="Could not load more redacted derivatives"
                description="Try loading older redacted derivatives again."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void query.fetchNextPage()} />}
              />
            )}
            {query.hasNextPage && (
              <Actions stretchBelow="narrow">
                <Button
                  label="Load more redacted derivatives"
                  variant="secondary"
                  isLoading={query.isFetchingNextPage}
                  onClick={() => void query.fetchNextPage()}
                />
              </Actions>
            )}
          </ContentStack>
        ) : (
          <Text color="secondary">
            No redacted derivatives created for this revision yet. Redacted derivatives mask named fields while keeping the original receipt unchanged.
          </Text>
        )}
      </Region>
      {canCreate && (
        <CreateCheckRedactionDrawer
          isOpen={creating}
          access={access}
          checkId={checkId}
          checkTitle={checkTitle}
          revisionDigest={revisionDigest}
          onClose={() => setCreating(false)}
          onCreated={() => setCreating(false)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}

export function CheckDetail({
  check,
  checks,
  retentionDueAt,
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
  retentionDueAt?: string | null;
  access?: WorkspaceAccess;
  followUpId?: string | null;
  confirmedReview404?: ConfirmedReview404;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const isCompact = useIsCompact();
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  const notDemo = access !== undefined && access.workspaceId !== "demo";
  const canReadRetention = notDemo && reachesSection(access, "recordRetentionStatus");
  const canPlaceLegalHold = notDemo && reachesSection(access, "manageLegalHolds");
  const canReadRedactions = notDemo && meets(access, "contribution:own_controls");
  const canCreateRedactions = notDemo && meets(access, "program_management:workspace");
  const [shownRevision, setShownRevision] = useState<{ checkId: string; digest: string }>();
  const [placingHold, setPlacingHold] = useState(false);

  useEffect(() => {
    setPlacingHold(false);
  }, [check.id]);

  const recordStatus = useRecordRetentionStatus(
    canReadRetention && access ? access : null,
    "connector_receipts",
    canReadRetention ? check.id : null,
  );

  const effectiveRetentionDueAt =
    recordStatus.data?.retentionDueAt
    ?? retentionDueAt
    ?? checks.find((item) => item.id === check.id)?.retentionDueAt
    ?? null;
  const blockers = recordStatus.data?.blockers ?? [];
  const hasLegalHold = blockers.some((blocker) => blocker.kind === "legal_hold");

  const syncEvidence = useCallback((evidence: Check, digest: string) => {
    setShownRevision({ checkId: evidence.id, digest });
    onEvidenceSynced?.(evidence);
  }, [onEvidenceSynced]);

  return (
    <ContentStack as="article" id="check-detail" aria-labelledby="selected-check">
      <TightStack as="header">
        <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
          {check.title}
        </Heading>
        <InlineRow>
          <CheckResultBadge result={check.status} />
          {hasLegalHold && <LifecycleText kind="retention" state="active_hold" />}
        </InlineRow>
        <Text as="p" color="secondary">{check.description}</Text>
        {isCompact && (
          <Actions>
            <Button
              label="Back to checks"
              variant="ghost"
              icon={<Icon icon="chevronLeft" />}
              onClick={onBack}
            />
          </Actions>
        )}
      </TightStack>

      <Facts placement="peek">
        <CheckSourceFacts check={check} access={access} />
        <MetadataListItem label="Checked"><DateText value={check.checkedAt} withTime /></MetadataListItem>
        {notDemo && (
          <MetadataListItem label="Retention due">
            {effectiveRetentionDueAt ? (
              <DateText value={effectiveRetentionDueAt} withTime />
            ) : (
              <LifecycleText kind="retention" state="not_set" />
            )}
          </MetadataListItem>
        )}
        {blockers.length > 0 && (
          <MetadataListItem label="Held by">
            <Text>{formatHolders(blockers)}</Text>
          </MetadataListItem>
        )}
      </Facts>

      <Divider />

      <Region title="Rule" level={3} headingId="rule-heading">
        <Text as="p">{check.rule}</Text>
      </Region>

      <Region title="Observations" level={3} headingId="observation-heading">
        {check.observations.length ? (
          <Rows kind="log" listStyle="decimal">
            {check.observations.map((observation) => (
              <ListItem
                key={observation.id}
                label={<Text type="label" weight="semibold">{observation.label}</Text>}
                description={(
                  <TightStack as="span">
                    <WrittenText color="secondary">
                      {observationDetail(observation.detail)}
                    </WrittenText>
                    <Text type="supporting" color="secondary">
                      <DateText value={observation.recordedAt} withTime />
                    </Text>
                    <Text type="supporting">
                      <Text type="supporting" weight="semibold">Source</Text>{" "}
                      <bdi>{observation.source}</bdi>
                    </Text>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        ) : (
          <Text as="p" color="secondary">No observations were recorded for this check.</Text>
        )}
      </Region>

      <Region
        title="Details"
        level={3}
        headingId="check-details-heading"
        actions={access && canPlaceLegalHold ? (
          <Button
            label="Place legal hold"
            variant="secondary"
            onClick={(event) => {
              event.currentTarget.focus();
              setPlacingHold(true);
            }}
          />
        ) : undefined}
      >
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

      {access && canReadRedactions && shownRevision?.checkId === check.id && (
        <CheckRedactionsRegion
          access={access}
          checkId={check.id}
          checkTitle={check.title}
          revisionDigest={shownRevision.digest}
          canCreate={canCreateRedactions}
          onAccessChange={onAccessChange}
        />
      )}

      {access && canPlaceLegalHold && (
        <PlaceLegalHoldDrawer
          open={placingHold}
          onClose={() => setPlacingHold(false)}
          access={access}
          defaultEvidenceClass="connector_receipts"
          defaultRecordId={check.id}
          onPlaced={() => setPlacingHold(false)}
          onAccessChange={onAccessChange}
        />
      )}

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
