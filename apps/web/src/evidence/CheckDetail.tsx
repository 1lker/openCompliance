import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState, type Ref } from "react";
import type { Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { retentionHolderHref } from "../evidence-documents/holderLinks";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../evidence-retention/formFocus";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { EvidenceRemediationWorkflow } from "../remediation";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, PageFailure, Region, Rows, TightStack, TruncatedMachineValue } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";
import type { CheckDetailData } from "./useCheckDetailData";

function CheckRedactionsRegion({
  query,
  canCreate,
  onOpenCreate,
}: {
  query: CheckDetailData["redactions"];
  canCreate: boolean;
  onOpenCreate: () => void;
}) {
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
              onOpenCreate();
            }}
          />
        ) : undefined}
      >
        {query.isPending ? (
          <RegionSkeleton label="Loading redacted derivatives" rows={2} />
        ) : query.isError && redactions.length === 0 ? (
          <PageFailure
            kind="load"
            title="Could not load redacted derivatives"
            description="Try loading redacted derivatives again."
            onRetry={() => void query.refetch()}
          />
        ) : redactions.length > 0 ? (
          <ContentStack>
            <Rows aria-label="Check redacted derivatives">
              {redactions.map((redaction) => (
                <ListItem
                  key={redaction.id}
                  align="first-line"
                  label={(
                    <Text weight="semibold" hasTabularNumbers>
                      <DateText value={redaction.createdAt} withTime />
                    </Text>
                  )}
                  description={(
                    <TightStack>
                      <InlineFacts
                        items={[
                          <TruncatedMachineValue key="redacted" value={redaction.redactedDigest} as="span" />,
                          `Redacted fields: ${redaction.redactedFields.join(", ")}`,
                        ]}
                      />
                      <Text color="secondary">
                        Reason: {redaction.reason}
                      </Text>
                    </TightStack>
                  )}
                />
              ))}
            </Rows>
            {query.isFetchNextPageError && (
              <PageFailure
                kind="load"
                title="Could not load more redacted derivatives"
                description="Try loading older redacted derivatives again."
                onRetry={() => void query.fetchNextPage()}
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
    </>
  );
}

export function CheckDetail({
  check,
  checks,
  checksHref,
  retentionDueAt,
  access,
  followUpId,
  confirmedReview404,
  detailData,
  headingRef,
  onBack,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check: Check;
  checks: readonly CheckSummary[];
  checksHref: string;
  retentionDueAt?: string | null;
  access?: WorkspaceAccess;
  followUpId?: string | null;
  confirmedReview404?: ConfirmedReview404;
  detailData: CheckDetailData;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const {
    notDemo,
    canPlaceLegalHold,
    canReadRedactions,
    canCreateRedactions,
    showFollowUpDraft,
    showConnectorRemediation,
    showGithubRemediation,
    showAuditorReview,
    recordStatus,
    review,
    resetDraftsRef,
    revisionDigest,
    redactions,
    draft,
    connectorRemediation,
    githubRemediation,
  } = detailData;
  const [placingHold, setPlacingHold] = useState(false);
  const [creatingRedaction, setCreatingRedaction] = useState(false);
  const holdMenuRef = useRef<HTMLButtonElement | null>(null);
  const holdTriggerRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    setPlacingHold(false);
    setCreatingRedaction(false);
    holdTriggerRef.current = null;
  }, [check.id]);

  function openPlaceHold() {
    holdTriggerRef.current = holdMenuRef.current ?? captureExpandedMenuTrigger();
    setPlacingHold(true);
  }

  function closePlaceHold() {
    setPlacingHold(false);
    const trigger = holdTriggerRef.current;
    holdTriggerRef.current = null;
    restoreTriggerFocus(trigger);
  }

  const effectiveRetentionDueAt =
    recordStatus.data?.retentionDueAt
    ?? retentionDueAt
    ?? checks.find((item) => item.id === check.id)?.retentionDueAt
    ?? null;
  const blockers = recordStatus.data?.blockers ?? [];
  const hasLegalHold = blockers.some((blocker) => blocker.kind === "legal_hold");

  return (
    <>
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
        {access && canPlaceLegalHold ? (
          <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
            <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
              {check.title}
            </Heading>
            <MoreMenu
              ref={holdMenuRef}
              label="More check actions"
              alignment="end"
              items={[
                {
                  label: "Place legal hold",
                  onClick: openPlaceHold,
                },
              ]}
            />
          </InlineRow>
        ) : (
          <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
            {check.title}
          </Heading>
        )}
        <InlineRow>
          <CheckResultBadge result={check.status} />
          {hasLegalHold && <LifecycleText kind="retention" state="active_hold" />}
        </InlineRow>
        <Text as="p" color="secondary">{check.description}</Text>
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
          <MetadataListItem label="Active holders">
            {blockers.length === 1 ? (
              (() => {
                const href = retentionHolderHref(blockers[0]!, access);
                return href ? (
                  <Link href={href} hasUnderline>{blockers[0]!.label}</Link>
                ) : (
                  <Text>{blockers[0]!.label}</Text>
                );
              })()
            ) : (
              <Text hasTabularNumbers>{`${blockers.length.toLocaleString()} active holders`}</Text>
            )}
          </MetadataListItem>
        )}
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
          {revisionDigest !== undefined && (
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={revisionDigest} label="revision fingerprint" />
            </MetadataListItem>
          )}
          {blockers.length > 0 && (
            <MetadataListItem label="Active holders">
              <TightStack>
                {blockers.map((blocker) => {
                  const href = retentionHolderHref(blocker, access);
                  return (
                    <Text key={`${blocker.kind}:${blocker.id}`} type="supporting" color="secondary">
                      {href ? <Link href={href} hasUnderline>{blocker.label}</Link> : blocker.label}
                      {blocker.reason ? ` — ${blocker.reason}` : ""}
                    </Text>
                  );
                })}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      </Region>

      {access && canReadRedactions && revisionDigest !== undefined && (
        <CheckRedactionsRegion
          query={redactions}
          canCreate={canCreateRedactions}
          onOpenCreate={() => setCreatingRedaction(true)}
        />
      )}

      {showFollowUpDraft && access && onAccessChange && (
        <>
          <Divider />
          <FollowUpDraft
            key={`${access.workspaceId}:${access.memberId}:${check.id}`}
            access={access}
            checkId={check.id}
            evidenceRevisionDigest={revisionDigest}
            controller={draft}
            onAccessChange={onAccessChange}
          />
        </>
      )}

      {showConnectorRemediation && access && onAccessChange && (
        <ConnectorRemediation
          key={`${access.workspaceId}:${access.memberId}:${check.id}`}
          check={check}
          access={access}
          controller={connectorRemediation}
          onAccessChange={onAccessChange}
        />
      )}

      {showGithubRemediation && access && onAccessChange && (
        <EvidenceRemediationWorkflow
          key={JSON.stringify([...sessionScopeKey(access), check.id])}
          check={check}
          checks={checks}
          access={access}
          controller={githubRemediation}
          onAccessChange={onAccessChange}
        />
      )}

      {showAuditorReview && access && onAccessChange && onEvidenceSynced && onReviewNotFound && (
        <>
          <Divider />
          <AuditorReview
            key={JSON.stringify([...sessionScopeKey(access), check.id])}
            checkId={check.id}
            access={access}
            followUpId={followUpId}
            confirmed404={confirmedReview404}
            controller={review}
            resetDraftsRef={resetDraftsRef}
            onEvidenceSynced={onEvidenceSynced}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        </>
      )}
      </ContentStack>

      {access && canPlaceLegalHold && (
        <PlaceLegalHoldDrawer
          open={placingHold}
          onClose={closePlaceHold}
          access={access}
          defaultEvidenceClass="connector_receipts"
          defaultRecordId={check.id}
          onPlaced={closePlaceHold}
          onAccessChange={onAccessChange}
        />
      )}

      {access && canReadRedactions && canCreateRedactions && revisionDigest !== undefined && (
        <CreateCheckRedactionDrawer
          isOpen={creatingRedaction}
          access={access}
          checkId={check.id}
          checkTitle={check.title}
          revisionDigest={revisionDigest}
          onClose={() => setCreatingRedaction(false)}
          onCreated={() => setCreatingRedaction(false)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}
