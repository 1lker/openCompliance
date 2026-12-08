import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState, type Ref } from "react";
import type { ApiError, Check, CheckSummary, WorkspaceAccess } from "../api";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "../AuditorReview";
import { FollowUpDraft } from "../check-drafts/FollowUpDraft";
import ConnectorRemediation from "../connector-remediation/ConnectorRemediation";
import { sessionScopeKey } from "../data/queryClient";
import { PlaceLegalHoldDrawer } from "../evidence-retention/PlaceLegalHoldDrawer";
import { retentionKeys, useRecordRetentionStatus } from "../evidence-retention/queries";
import type { RetentionBlocker } from "../evidence-retention/types";
import { EvidenceRemediationWorkflow } from "../remediation";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts } from "./CheckSourceFacts";
import { CreateCheckRedactionDrawer } from "./CreateCheckRedactionDrawer";
import { observationDetail } from "./observationDetail";
import { observationIdentifierItems } from "./observationIdentifiers";
import { checkRedactionKeys, readCheckRevisionRedactions } from "./redactionTransport";

const READ_RETENTION_REQUIRES =
  "privacy:workspace | legal_hold:workspace | program_management:workspace | workspace_administration:workspace";

function formatHolders(blockers: readonly RetentionBlocker[]): string {
  return blockers
    .map((blocker) => (blocker.reason ? `${blocker.label} (${blocker.reason})` : blocker.label))
    .join(", ");
}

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
  const query = useQuery({
    queryKey: checkRedactionKeys.revision(access, checkId, revisionDigest),
    queryFn: ({ signal }) => readCheckRevisionRedactions(checkId, revisionDigest, signal),
    retry: false,
  });

  const redactions = query.data?.redactions ?? [];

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
            onClick={() => setCreating(true)}
          />
        ) : undefined}
      >
        {redactions.length > 0 ? (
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
                      <MachineText type="supporting">{redaction.redactedDigest}</MachineText>
                    </InlineRow>
                    <InlineRow>
                      <Text type="supporting" color="secondary">Original digest</Text>
                      <MachineText type="supporting">{redaction.originalDigest}</MachineText>
                    </InlineRow>
                    <Text type="supporting" color="secondary">
                      Redacted fields: {redaction.redactedFields.join(", ")}
                    </Text>
                    <Text type="supporting" color="secondary">
                      Reason: {redaction.reason}
                    </Text>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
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
  confirmedReview404?: ConfirmedReview404;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const isCompact = useIsCompact();
  const queryClient = useQueryClient();
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  const canReadRetention = access !== undefined && meets(access, READ_RETENTION_REQUIRES);
  const canPlaceLegalHold = access !== undefined && meets(access, "legal_hold:workspace");
  const canReadRedactions = access !== undefined && meets(access, "contribution:own_controls");
  const canCreateRedactions = access !== undefined && meets(access, "program_management:workspace");
  const [shownRevision, setShownRevision] = useState<{ checkId: string; digest: string }>();
  const [placingHold, setPlacingHold] = useState(false);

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
        <CheckSourceFacts check={check} />
        <MetadataListItem label="Checked"><DateText value={check.checkedAt} withTime /></MetadataListItem>
        {access && (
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
            onClick={() => setPlacingHold(true)}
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

      {access && canPlaceLegalHold && placingHold && (
        <PlaceLegalHoldDrawer
          open={placingHold}
          onClose={() => setPlacingHold(false)}
          access={access}
          defaultEvidenceClass="connector_receipts"
          defaultRecordId={check.id}
          onPlaced={() => {
            setPlacingHold(false);
            void queryClient.invalidateQueries({ queryKey: retentionKeys.all(access) });
          }}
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
