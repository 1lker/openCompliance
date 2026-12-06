import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { riskRegisterKeys } from "./queries";
import { riskRatingSentence, riskTreatmentLabel } from "./riskStatus";
import { listRiskRevisions, type Risk } from "./transport";

/**
 * One revision entry following DESIGN-GATE check 5 (at most three layers):
 * title with revision number (and acceptance status when applicable), one supporting line of separated facts,
 * and the statement/treatment body. No raw ID chips and no bold run-in headings.
 */
function RevisionEntry({ risk }: { risk: Risk }) {
  const actor = risk.revision > 1
    ? `Reassessed by ${personInSentence(risk.revisedBy ?? risk.revisedByMemberId)}`
    : `Recorded by ${personInSentence(risk.createdBy ?? risk.createdByMemberId)}`;
  const timestamp = risk.revision > 1 ? risk.revisedAt : risk.createdAt;
  const rating = riskRatingSentence(risk);
  const treatment = riskTreatmentLabel(risk);
  const scopeSummary = risk.scopeEntries.length > 0
    ? risk.scopeEntries.map((entry) => `${entry.name} (${scopeKinds[entry.kind]})`).join(", ")
    : null;
  const approvedDecision = risk.acceptance?.state === "approved" ? risk.acceptance.decision : null;
  const ownerAccepted = risk.ownerAcceptance ?? null;

  return (
    <ListItem
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Text type="label">Revision {risk.revision} · {risk.title}</Text>
          {risk.treatment?.strategy === "accept" && (risk.acceptance || ownerAccepted) && (
            <LifecycleText kind="risk_acceptance" state={risk.acceptance ? risk.acceptance.state : "approved"} />
          )}
        </HStack>
      )}
      description={(
        <VStack gap={1.5}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>Owner {personInSentence(risk.owner ?? risk.ownerMemberId, risk.ownerActive)}</Fact>
            <Fact>{actor} <DateText value={timestamp} withTime /></Fact>
            {rating && <Fact>{rating}</Fact>}
            {treatment && <Fact>Treatment {treatment}</Fact>}
            {ownerAccepted && (
              <Fact>
                Residual risk accepted by {personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}{" "}
                <DateText value={ownerAccepted.acceptedAt} withTime />
              </Fact>
            )}
            {approvedDecision && (
              <Fact>
                Approved by {personInSentence(approvedDecision.decidedBy ?? approvedDecision.decidedByMemberId)}{" "}
                <DateText value={approvedDecision.decidedAt} withTime />
              </Fact>
            )}
          </Text>
          <WrittenText as="p">{risk.riskStatement}</WrittenText>
          {risk.treatment && (
            <WrittenText as="p" type="supporting" color="secondary">{risk.treatment.rationale}</WrittenText>
          )}
          {scopeSummary && (
            <Text type="supporting" color="secondary">Scope: {scopeSummary}</Text>
          )}
        </VStack>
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
  const history = usePagedRecordsQuery(riskRegisterKeys.revisions(access, current.id), read, onAccessError);
  const cursor = history.page?.nextBefore ?? null;

  return (
    <Region title="Risk history" headingId="risk-history-heading">
      {history.page?.items.length ? (
        <List hasDividers edge="flush" aria-label="Risk revisions">
          {history.page.items.map(({ id, risk }) => <RevisionEntry key={id} risk={risk} />)}
        </List>
      ) : history.page && (
        <EmptyState isCompact headingLevel={3} title="No risk revisions recorded"
          description="Reassessing this risk records each revision here." />
      )}
      <ScopePageActions label="risk revisions" status={history.status} hasOlder={cursor !== null}
        load={() => void history.load(cursor)} />
    </Region>
  );
}
