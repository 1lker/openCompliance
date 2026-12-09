import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type Ref } from "react";
import type { Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { captureExpandedMenuTrigger, restoreTriggerFocus } from "../evidence-retention/formFocus";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { useRecordRetentionStatus } from "../evidence-retention/queries";
import { RetentionScopeError } from "../evidence-retention/transport";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { EvidenceRemediationWorkflow } from "../remediation";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";
import { checkRedactionKeys, readCheckRevisionRedactions } from "./redactionTransport";

function TruncatedMachineValue({ value, as }: { value: string; as?: "span" }) {
  const display = truncateMiddle(value);
  return (
    <MachineText
      as={as}
      type="supporting"
      color="secondary"
      title={display !== value ? value : undefined}
    >
      {display}
    </MachineText>
  );
}

function CheckRedactionsRegion({
  access,
  checkId,
  revisionDigest,
  canCreate,
  onOpenCreate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  checkId: string;
  revisionDigest: string;
  canCreate: boolean;
  onOpenCreate: () => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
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
              onOpenCreate();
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
    <>
      <ContentStack as="article" id="check-detail" aria-labelledby="selected-check">
      <TightStack as="header">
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
          <MetadataListItem label="Active holders">
            <Text hasTabularNumbers>
              {blockers.length === 1
                ? blockers[0]!.label
                : `${blockers.length.toLocaleString()} active holders`}
            </Text>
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

      <Region title="Details" level={3} headingId="check-details-heading">
        <Facts placement="peek">
          <MetadataListItem label="Check"><Identifier value={check.id} label="check" /></MetadataListItem>
          {observationIdentifierItems(check.observations)}
          {shownRevision?.checkId === check.id && (
            <MetadataListItem label="Revision fingerprint">
              <Identifier value={shownRevision.digest} label="revision fingerprint" />
            </MetadataListItem>
          )}
          {blockers.length > 0 && (
            <MetadataListItem label="Active holders">
              <TightStack>
                {blockers.map((blocker) => (
                  <Text key={`${blocker.kind}:${blocker.id}`} type="supporting" color="secondary">
                    {blocker.label}
                    {blocker.reason ? ` — ${blocker.reason}` : ""}
                  </Text>
                ))}
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      </Region>

      {access && canReadRedactions && shownRevision?.checkId === check.id && (
        <CheckRedactionsRegion
          access={access}
          checkId={check.id}
          revisionDigest={shownRevision.digest}
          canCreate={canCreateRedactions}
          onOpenCreate={() => setCreatingRedaction(true)}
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

      {access && canReadRedactions && canCreateRedactions && shownRevision?.checkId === check.id && (
        <CreateCheckRedactionDrawer
          isOpen={creatingRedaction}
          access={access}
          checkId={check.id}
          checkTitle={check.title}
          revisionDigest={shownRevision.digest}
          onClose={() => setCreatingRedaction(false)}
          onCreated={() => setCreatingRedaction(false)}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );
}
