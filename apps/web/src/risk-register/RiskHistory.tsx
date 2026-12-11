import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError } from "../shared/apiError";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { InlineFact, InlineFacts, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { riskRegisterKeys } from "./queries";
import { riskRatingCompact, riskTreatmentLabel } from "./riskStatus";
import { listRiskRevisions, type Risk } from "./transport";

/**
 * One revision entry following DESIGN-GATE check 5 (strictly three layers, at most three concise facts):
 * 1) title with revision number (and acceptance mark when applicable),
 * 2) one supporting line of up to three separated facts (owner, actor/time, acceptance who/when or rating/treatment),
 * 3) single risk statement body. No raw ID chips and no bold run-in headings.
 */
function RevisionEntry({ risk }: { risk: Risk }) {
  const actor = risk.revision > 1
    ? `Reassessed by ${personInSentence(risk.revisedBy ?? risk.revisedByMemberId)}`
    : `Recorded by ${personInSentence(risk.createdBy ?? risk.createdByMemberId)}`;
  const timestamp = risk.revision > 1 ? risk.revisedAt : risk.createdAt;
  const rating = riskRatingCompact(risk);
  const treatment = riskTreatmentLabel(risk);
  const summary = [rating, treatment].filter(Boolean).join(", ");
  const governanceDecision = risk.acceptance && risk.acceptance.riskRevision === risk.revision && risk.acceptance.decision
    ? risk.acceptance.decision
    : null;
  const governanceWithdrawal = risk.acceptance && risk.acceptance.riskRevision === risk.revision && risk.acceptance.withdrawal
    ? risk.acceptance.withdrawal
    : null;
  const ownerAccepted = risk.ownerAcceptance ?? null;

  return (
    <ListItem
      label={(
        <InlineRow>
          <Text type="label">Revision {risk.revision} · {risk.title}</Text>
          {risk.treatment?.strategy === "accept" && (risk.acceptance || ownerAccepted) && (
            <LifecycleText
              kind="risk_acceptance"
              state={risk.acceptance ? risk.acceptance.state : "approved"}
              detail={!risk.acceptance && ownerAccepted ? "owner sign-off" : undefined}
            />
          )}
        </InlineRow>
      )}
      description={(
        <TightStack>
          <InlineFacts>
            <InlineFact>Owner {personInSentence(risk.owner ?? risk.ownerMemberId, risk.ownerActive)}</InlineFact>
            <InlineFact>{actor} <DateText value={timestamp} withTime /></InlineFact>
            {ownerAccepted && (
              <InlineFact>
                Owner sign-off: {personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}{" "}
                <DateText value={ownerAccepted.acceptedAt} withTime />
              </InlineFact>
            )}
            {governanceDecision && (
              <InlineFact>
                {governanceDecision.decision === "approved" ? "Approved by" : "Rejected by"}{" "}
                {personInSentence(governanceDecision.decidedBy ?? governanceDecision.decidedByMemberId)}{" "}
                <DateText value={governanceDecision.decidedAt} withTime />
              </InlineFact>
            )}
            {governanceWithdrawal && (
              <InlineFact>
                Withdrawn by{" "}
                {personInSentence(governanceWithdrawal.withdrawnBy ?? governanceWithdrawal.withdrawnByMemberId)}{" "}
                <DateText value={governanceWithdrawal.withdrawnAt} withTime />
              </InlineFact>
            )}
            {!ownerAccepted && !governanceDecision && !governanceWithdrawal && summary ? (
              <InlineFact>{summary}</InlineFact>
            ) : null}
          </InlineFacts>
          <WrittenText as="p">{risk.riskStatement}</WrittenText>
        </TightStack>
      )}
    />
  );
}

export default function RiskHistory({ current, access, onAccessError }: {
  current: Risk;
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => void;
}) {
  const read = useCallback(async (before: string | null, signal: AbortSignal) => {
    const { revisions, nextBefore } = await listRiskRevisions(access, current, before, signal);
    return { items: revisions.map((risk) => ({ id: String(risk.revision), risk })), nextBefore };
  }, [access, current]);
  const onNonAuthScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);
  const history = usePagedRecordsQuery(riskRegisterKeys.revisions(access, current.id), read, onNonAuthScopeError);
  const cursor = history.page?.nextBefore ?? null;

  return (
    <Region title="Risk history" headingId="risk-history-heading">
      {history.page?.items.length ? (
        <Rows aria-label="Risk revisions">
          {history.page.items.map(({ id, risk }) => <RevisionEntry key={id} risk={risk} />)}
        </Rows>
      ) : history.page && (
        <EmptyState isCompact headingLevel={3} title="No risk revisions recorded"
          description="Reassessing this risk records each revision here." />
      )}
      <ScopePageActions label="risk revisions" status={history.status} hasOlder={cursor !== null}
        load={() => void history.load(cursor)} />
    </Region>
  );
}
