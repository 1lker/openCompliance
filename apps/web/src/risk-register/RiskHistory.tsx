import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  DividerRows,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { riskRegisterKeys } from "./queries";
import { formatRatingPair, isSelfApprovedAcceptance } from "./riskStatus";
import {
  listRiskRevisions,
  treatmentStrategies,
  type Risk,
  type RiskLifecycleEvent,
} from "./transport";

interface RiskFieldRow {
  key: string;
  label: string;
  read: (risk: Risk) => string | null;
  show: (risk: Risk) => ReactNode;
}

function Absent() {
  return <Text color="secondary">None</Text>;
}

const RISK_HISTORY_FIELDS: readonly RiskFieldRow[] = [
  {
    key: "title",
    label: "Title",
    read: (risk) => risk.title,
    show: (risk) => <Text>{risk.title}</Text>,
  },
  {
    key: "riskStatement",
    label: "Risk statement",
    read: (risk) => risk.riskStatement,
    show: (risk) => <WrittenText>{risk.riskStatement}</WrittenText>,
  },
  {
    key: "owner",
    label: "Owner",
    read: (risk) => `${risk.ownerMemberId}:${risk.ownerActive ? "1" : "0"}`,
    show: (risk) => <MemberPerson person={risk.owner} operator={risk.ownerActive} inline />,
  },
  {
    key: "scopeEntries",
    label: "Scope entries",
    read: (risk) => (risk.scopeEntries.length > 0 ? risk.scopeEntries.map((entry) => entry.id).join(",") : null),
    show: (risk) => (risk.scopeEntries.length > 0
      ? <Text>{risk.scopeEntries.map((entry) => entry.name).join(", ")}</Text>
      : <Absent />),
  },
  {
    key: "inherentRating",
    label: "Inherent rating",
    read: (risk) => formatRatingPair(risk.likelihood, risk.impact),
    show: (risk) => {
      const pair = formatRatingPair(risk.likelihood, risk.impact);
      return pair ? <Text>{pair}</Text> : <Absent />;
    },
  },
  {
    key: "residualRating",
    label: "Residual rating",
    read: (risk) => formatRatingPair(risk.residualLikelihood, risk.residualImpact),
    show: (risk) => {
      const pair = formatRatingPair(risk.residualLikelihood, risk.residualImpact);
      return pair ? <Text>{pair}</Text> : <Absent />;
    },
  },
  {
    key: "treatmentStrategy",
    label: "Treatment strategy",
    read: (risk) => risk.treatment?.strategy ?? null,
    show: (risk) => (risk.treatment ? <Text>{treatmentStrategies[risk.treatment.strategy]}</Text> : <Absent />),
  },
  {
    key: "treatmentRationale",
    label: "Treatment rationale",
    read: (risk) => risk.treatment?.rationale ?? null,
    show: (risk) => (risk.treatment ? <WrittenText>{risk.treatment.rationale}</WrittenText> : <Absent />),
  },
  {
    key: "annexACodes",
    label: "ISO 27001 Annex A codes",
    read: (risk) => ((risk.annexACodes?.length ?? 0) > 0 ? risk.annexACodes!.join(",") : null),
    show: (risk) => ((risk.annexACodes?.length ?? 0) > 0
      ? (
        <Text>
          {risk.annexACodes!.map((code, index) => (
            <Fragment key={code}>{index > 0 && ", "}<RequirementCode>{code}</RequirementCode></Fragment>
          ))}
        </Text>
      )
      : <Absent />),
  },
];

interface RenderedChange {
  key: string;
  label: string;
  before: ReactNode;
  after: ReactNode;
}

function diffRisk(previous: Risk, current: Risk): RenderedChange[] {
  return RISK_HISTORY_FIELDS
    .filter((field) => field.read(previous) !== field.read(current))
    .map((field) => ({
      key: field.key,
      label: field.label,
      before: field.read(previous) === null ? <Absent /> : field.show(previous),
      after: field.read(current) === null ? <Absent /> : field.show(current),
    }));
}

function FullRevisionFacts({ risk }: { risk: Risk }) {
  const populated = RISK_HISTORY_FIELDS.filter((field) => field.read(risk) !== null);
  return (
    <Facts placement="stack" aria-label="Full revision">
      {populated.map((field) => (
        <MetadataListItem key={field.key} label={field.label}>
          {field.show(risk)}
        </MetadataListItem>
      ))}
    </Facts>
  );
}

/**
 * Pattern-1 revision entry (matching ControlHistory):
 * concise header (revision number, acceptance status mark, actor and timestamp),
 * field-level Was/Now diffs against the preceding revision, structured acceptance facts
 * (including "No independent approver" when self-approved), and collapsed full revision snapshot.
 */
function RevisionEntry({ risk, previous, handoverReason }: { risk: Risk; previous?: Risk; handoverReason?: string }) {
  const actor = handoverReason !== undefined
    ? `Handed over by ${personInSentence(risk.revisedBy ?? risk.revisedByMemberId)}`
    : risk.revision > 1
      ? `Reassessed by ${personInSentence(risk.revisedBy ?? risk.revisedByMemberId)}`
      : `Recorded by ${personInSentence(risk.createdBy ?? risk.createdByMemberId)}`;
  const timestamp = risk.revision > 1 ? risk.revisedAt : risk.createdAt;
  const changes = previous ? diffRisk(previous, risk) : [];
  const governanceDecision = risk.acceptance && risk.acceptance.riskRevision === risk.revision && risk.acceptance.decision
    ? risk.acceptance.decision
    : null;
  const governanceWithdrawal = risk.acceptance && risk.acceptance.riskRevision === risk.revision && risk.acceptance.withdrawal
    ? risk.acceptance.withdrawal
    : null;
  const ownerAccepted = risk.ownerAcceptance ?? null;
  const hasAcceptanceFacts = Boolean(ownerAccepted || governanceDecision || governanceWithdrawal);
  const singleOperator = isSelfApprovedAcceptance(
    risk.acceptance && risk.acceptance.riskRevision === risk.revision ? risk.acceptance : null,
  );

  return (
    <ContentStack>
      <TightStack>
        <InlineRow>
          <Text weight="semibold">
            Revision {risk.revision}
            {risk.revision === 1 ? " · Created" : ""}
          </Text>
          {risk.treatment?.strategy === "accept" && (risk.acceptance || ownerAccepted) && (
            <LifecycleText
              kind="risk_acceptance"
              state={risk.acceptance ? risk.acceptance.state : "approved"}
              detail={!risk.acceptance && ownerAccepted ? "owner sign-off" : undefined}
            />
          )}
        </InlineRow>
        <InlineFacts>
          <InlineFact>{actor}</InlineFact>
          <InlineFact><DateText value={timestamp} withTime /></InlineFact>
        </InlineFacts>
      </TightStack>

      {risk.revision > 1 && previous && changes.length > 0 && (
        <Facts placement="stack" aria-label="Changed fields">
          {changes.map((change) => (
            <MetadataListItem key={change.key} label={change.label}>
              <InlineRow vAlign="start">
                {change.before}
                <Text color="secondary">→</Text>
                {change.after}
              </InlineRow>
            </MetadataListItem>
          ))}
        </Facts>
      )}

      {handoverReason !== undefined && <WrittenText as="p">{handoverReason}</WrittenText>}

      {risk.revision > 1 && previous && changes.length === 0 && (
        <Text as="p" color="secondary">No risk fields changed.</Text>
      )}

      {hasAcceptanceFacts && (
        <Facts placement="stack" aria-label="Acceptance activity">
          {ownerAccepted && (
            <MetadataListItem label="Owner sign-off">
              <InlineFacts tone="body">
                <InlineFact>{personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}</InlineFact>
                <InlineFact><DateText value={ownerAccepted.acceptedAt} withTime /></InlineFact>
              </InlineFacts>
            </MetadataListItem>
          )}
          {governanceDecision && (
            <MetadataListItem label={governanceDecision.decision === "approved" ? "Approved by" : "Rejected by"}>
              <TightStack>
                <InlineFacts tone="body">
                  <InlineFact>
                    {personInSentence(governanceDecision.decidedBy ?? governanceDecision.decidedByMemberId)}
                  </InlineFact>
                  <InlineFact><DateText value={governanceDecision.decidedAt} withTime /></InlineFact>
                </InlineFacts>
                {(singleOperator || governanceDecision.singleOperator) && (
                  <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>
                )}
              </TightStack>
            </MetadataListItem>
          )}
          {governanceWithdrawal && (
            <MetadataListItem label="Withdrawn by">
              <InlineFacts tone="body">
                <InlineFact>
                  {personInSentence(governanceWithdrawal.withdrawnBy ?? governanceWithdrawal.withdrawnByMemberId)}
                </InlineFact>
                <InlineFact><DateText value={governanceWithdrawal.withdrawnAt} withTime /></InlineFact>
              </InlineFacts>
            </MetadataListItem>
          )}
        </Facts>
      )}

      <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
        <FullRevisionFacts risk={risk} />
      </Collapsible>
    </ContentStack>
  );
}

function LifecycleEntry({ event }: { event: RiskLifecycleEvent }) {
  const isClosed = event.kind === "closed";
  return (
    <ContentStack>
      <TightStack>
        <InlineRow>
          <Text weight="semibold">{isClosed ? "Risk closed" : "Risk reopened"}</Text>
          {isClosed
            ? <LifecycleText kind="remediation" state="closed" />
            : <LifecycleText kind="record" state="active" />}
        </InlineRow>
        <InlineFacts>
          <InlineFact>
            {isClosed ? "Closed by" : "Reopened by"} {personInSentence(event.recordedBy ?? event.recordedByMemberId)}
          </InlineFact>
          <InlineFact><DateText value={event.recordedAt} withTime /></InlineFact>
          <InlineFact>At revision {event.riskRevision}</InlineFact>
        </InlineFacts>
      </TightStack>
      <WrittenText as="p">{event.reason}</WrittenText>
    </ContentStack>
  );
}

type TimelineItem =
  | { key: string; kind: "revision"; timestamp: string; revision: number; rank: 0; risk: Risk }
  | { key: string; kind: "lifecycle"; timestamp: string; revision: number; rank: 1; event: RiskLifecycleEvent };

export default function RiskHistory({ current, access, onAccessError }: {
  current: Risk;
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => void;
}) {
  const queryKey = riskRegisterKeys.revisions(access, current.id);
  const keyHash = JSON.stringify(queryKey);
  const lifetime = useRef<AbortController | null>(null);
  const [reinstated] = useState(0);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [keyHash, reinstated]);

  const { withdrawn: outOfScope, readByHand } = useScopeWithdrawal({
    queryKey,
    scope: String(reinstated),
    onWithdraw: (failure) => {
      lifetime.current?.abort();
      if (!isAuthError(failure)) onAccessError(failure);
    },
  });

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => listRiskRevisions(access, current, pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore ?? undefined,
    enabled: !outOfScope,
  });

  const data = outOfScope ? undefined : query.data;
  const cursor = data?.pages[data.pages.length - 1]?.nextBefore ?? null;
  const status: "loading" | "ready" | "error" | "unavailable" = outOfScope
    ? "unavailable"
    : query.isFetchingNextPage || (query.isFetching && !data)
      ? "loading"
      : query.isError ? "error" : data ? "ready" : "loading";

  const { revisions, revisionByNumber, handoverReasons, timeline } = useMemo(() => {
    const handoverReasons = new Map<number, string>();
    for (const page of data?.pages ?? []) {
      for (const handover of page.handovers) handoverReasons.set(handover.revision, handover.reason);
    }
    const seenRevs = new Map<number, Risk>();
    for (const page of data?.pages ?? []) {
      for (const rev of page.revisions) {
        if (!seenRevs.has(rev.revision)) seenRevs.set(rev.revision, rev);
      }
    }
    const orderedRevisions = [...seenRevs.values()].sort((left, right) => right.revision - left.revision);
    const oldestLoaded = orderedRevisions.at(-1)?.revision ?? 1;
    const seenEvents = new Map<string, RiskLifecycleEvent>();
    for (const page of data?.pages ?? []) {
      for (const event of page.lifecycleEvents) {
        if (!seenEvents.has(event.id)) seenEvents.set(event.id, event);
      }
    }
    const allEvents = [...seenEvents.values()];
    const visibleEvents = cursor === null
      ? allEvents
      : allEvents.filter((event) => event.riskRevision >= oldestLoaded);

    const combined: TimelineItem[] = [
      ...orderedRevisions.map((risk): TimelineItem => ({
        key: `rev:${risk.revision}`,
        kind: "revision",
        timestamp: risk.revision > 1 ? risk.revisedAt : risk.createdAt,
        revision: risk.revision,
        rank: 0,
        risk,
      })),
      ...visibleEvents.map((event): TimelineItem => ({
        key: `evt:${event.id}`,
        kind: "lifecycle",
        timestamp: event.recordedAt,
        revision: event.riskRevision,
        rank: 1,
        event,
      })),
    ];

    combined.sort((left, right) => {
      if (left.timestamp !== right.timestamp) return right.timestamp.localeCompare(left.timestamp);
      if (left.revision !== right.revision) return right.revision - left.revision;
      if (left.rank !== right.rank) return right.rank - left.rank;
      return right.key.localeCompare(left.key);
    });

    return { revisions: orderedRevisions, revisionByNumber: seenRevs, handoverReasons, timeline: combined };
  }, [cursor, data]);

  return (
    <>
      {timeline.length > 0 ? (
        <DividerRows aria-label="Risk revisions">
          {timeline.map((entry) => (
            entry.kind === "revision" ? (
              <RevisionEntry
                key={entry.key}
                risk={entry.risk}
                previous={revisionByNumber.get(entry.risk.revision - 1)}
                handoverReason={handoverReasons.get(entry.risk.revision)}
              />
            ) : (
              <LifecycleEntry key={entry.key} event={entry.event} />
            )
          ))}
        </DividerRows>
      ) : data && revisions.length === 0 && (
        <EmptyState isCompact headingLevel={2} title="No risk revisions recorded"
          description="Reassessing this risk records each revision here." />
      )}
      <ScopePageActions
        label="risk revisions"
        status={status}
        hasOlder={cursor !== null}
        load={() => {
          if (query.isFetching) return;
          readByHand(() => (cursor === null ? query.refetch() : query.fetchNextPage()));
        }}
      />
    </>
  );
}
