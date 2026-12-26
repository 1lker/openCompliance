import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { i18n } from "../i18n";
import { Scenarios } from "./Scenarios";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { assetHref } from "../assets/route";
import { assetLine } from "../assets/transport";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import {
  Actions,
  PageFailure,
  EmptyState,
  Facts,
  InlineFact,
  InlineFacts,
  RequirementCode,
  TightStack,
  Timeline,
  TimelineEntry,
} from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { riskRegisterKeys } from "./queries";
import { formatRatingPair, isSelfApprovedAcceptance } from "./riskStatus";
import {
  listRiskRevisions,
  treatmentStrategies,
  type Risk,
  type RiskAssetLinkEvent,
  type RiskLifecycleEvent,
  type RiskReviewRecord,
} from "./transport";

interface RiskFieldRow {
  key: string;
  label: string;
  read: (risk: Risk) => string | null;
  show: (risk: Risk) => ReactNode;
  /** Long text: the old and new values take a line each. */
  isProse?: boolean;
}

function Absent() {
  const { t } = useTranslation("policies-risks-checks");
  return <Text color="secondary">{t("risks.none")}</Text>;
}

const RISK_HISTORY_FIELDS: readonly RiskFieldRow[] = [
  {
    key: "title",
    get label() { return translate("risks.title"); },
    read: (risk) => risk.title,
    show: (risk) => <Text>{risk.title}</Text>,
  },
  {
    key: "riskStatement",
    get label() { return translate("risks.statement"); },
    read: (risk) => risk.riskStatement,
    show: (risk) => <WrittenText>{risk.riskStatement}</WrittenText>,
    isProse: true,
  },
  {
    key: "scenarios",
    get label() { return i18n.t("riskHistory.scenarios"); },
    read: (risk) => risk.scenarios.length ? JSON.stringify(risk.scenarios) : null,
    show: (risk) => <Scenarios scenarios={risk.scenarios} />,
    isProse: true,
  },
  {
    key: "owner",
    get label() { return translate("risks.owner"); },
    read: (risk) => `${risk.ownerMemberId}:${risk.ownerActive ? "1" : "0"}`,
    show: (risk) => <MemberPerson person={risk.owner} operator={risk.ownerActive} inline />,
  },
  {
    key: "scopeEntries",
    get label() { return translate("risks.scopeEntries"); },
    read: (risk) => (risk.scopeEntries.length > 0 ? risk.scopeEntries.map((entry) => entry.id).join(",") : null),
    show: (risk) => (risk.scopeEntries.length > 0
      ? <Text>{risk.scopeEntries.map((entry) => entry.name).join(", ")}</Text>
      : <Absent />),
  },
  {
    key: "inherentRating",
    get label() { return translate("risks.inherentRating"); },
    read: (risk) => formatRatingPair(risk),
    show: (risk) => {
      const pair = formatRatingPair(risk);
      return pair ? <Text>{pair}</Text> : <Absent />;
    },
  },
  {
    key: "residualRating",
    get label() { return translate("risks.residualRating"); },
    read: (risk) => formatRatingPair(risk, "residual"),
    show: (risk) => {
      const pair = formatRatingPair(risk, "residual");
      return pair ? <Text>{pair}</Text> : <Absent />;
    },
  },
  {
    key: "treatmentStrategy",
    get label() { return translate("risks.strategy"); },
    read: (risk) => risk.treatment?.strategy ?? null,
    show: (risk) => (risk.treatment ? <Text>{treatmentStrategies[risk.treatment.strategy]}</Text> : <Absent />),
  },
  {
    key: "treatmentRationale",
    get label() { return translate("risks.treatmentRationale"); },
    read: (risk) => risk.treatment?.rationale ?? null,
    show: (risk) => (risk.treatment ? <WrittenText>{risk.treatment.rationale}</WrittenText> : <Absent />),
    isProse: true,
  },
  {
    key: "annexACodes",
    get label() { return translate("risks.annexCodes"); },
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
  isProse?: boolean;
}

function diffRisk(previous: Risk, current: Risk): RenderedChange[] {
  return RISK_HISTORY_FIELDS
    .filter((field) => field.read(previous) !== field.read(current))
    .map((field) => ({
      key: field.key,
      label: field.label,
      before: field.read(previous) === null ? <Absent /> : field.show(previous),
      after: field.read(current) === null ? <Absent /> : field.show(current),
      isProse: field.isProse,
    }));
}

function FullRevisionFacts({ risk }: { risk: Risk }) {
  const { t } = useTranslation("policies-risks-checks");
  const populated = RISK_HISTORY_FIELDS.filter((field) => field.read(risk) !== null);
  return (
    <Facts placement="stack" aria-label={t("risks.fullRevision")}>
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
function RevisionEntry({ risk, previous, handoverReason, review }: {
  risk: Risk;
  previous?: Risk;
  handoverReason?: string;
  /** The review date saved together with this revision. */
  review?: RiskReviewRecord;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const actor = handoverReason !== undefined
    ? t("risks.handedOver", { person: personInSentence(risk.revisedBy ?? risk.revisedByMemberId) })
    : risk.revision > 1
      ? t("risks.reassessed", { person: personInSentence(risk.revisedBy ?? risk.revisedByMemberId) })
      : t("risks.recorded", { person: personInSentence(risk.createdBy ?? risk.createdByMemberId) });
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
    <TimelineEntry
      icon={handoverReason !== undefined ? "oc:factOwner" : risk.revision === 1 ? "oc:add" : "oc:draft"}
      title={t("risks.revisionNumber", { revision: formatInlineCount(risk.revision) })}
      status={risk.treatment?.strategy === "accept" && (risk.acceptance || ownerAccepted) ? (
        <LifecycleText
          kind="risk_acceptance"
          state={risk.acceptance ? risk.acceptance.state : "approved"}
          detail={!risk.acceptance && ownerAccepted ? t("risks.ownerApproval") : undefined}
        />
      ) : undefined}
      at={<DateText value={timestamp} withTime />}
      by={[risk.revision === 1 && t("risks.created"), actor]}
      changes={risk.revision > 1 && previous ? changes : undefined}
      noChanges={risk.revision > 1 && previous ? t("risks.noChanges") : undefined}
      revision={risk.revision}
      full={<FullRevisionFacts risk={risk} />}
    >
      {handoverReason !== undefined && <WrittenText as="p">{handoverReason}</WrittenText>}
      {review?.nextReviewOn && <Text as="p" color="secondary"><NextReview date={review.nextReviewOn} /></Text>}

      {hasAcceptanceFacts && (
        <Facts placement="stack" aria-label={t("risks.acceptanceActivity")}>
          {ownerAccepted && (
            <MetadataListItem label={t("risks.ownerSignOff")}>
              <InlineFacts tone="body">
                <InlineFact>{personInSentence(ownerAccepted.acceptedBy ?? ownerAccepted.acceptedByMemberId)}</InlineFact>
                <InlineFact><DateText value={ownerAccepted.acceptedAt} withTime /></InlineFact>
              </InlineFacts>
            </MetadataListItem>
          )}
          {governanceDecision && (
            <MetadataListItem label={governanceDecision.decision === "approved" ? t("risks.approvedBy") : t("risks.rejectedBy")}>
              <TightStack>
                <InlineFacts tone="body">
                  <InlineFact>
                    {personInSentence(governanceDecision.decidedBy ?? governanceDecision.decidedByMemberId)}
                  </InlineFact>
                  <InlineFact><DateText value={governanceDecision.decidedAt} withTime /></InlineFact>
                </InlineFacts>
                {(singleOperator || governanceDecision.singleOperator) && (
                  <Text type="supporting" color="secondary">{t("exceptions.noIndependentApprover")}</Text>
                )}
              </TightStack>
            </MetadataListItem>
          )}
          {governanceWithdrawal && (
            <MetadataListItem label={t("risks.withdrawnBy")}>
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
    </TimelineEntry>
  );
}

function LifecycleEntry({ event }: { event: RiskLifecycleEvent }) {
  const { t } = useTranslation("policies-risks-checks");
  const person = personInSentence(event.recordedBy ?? event.recordedByMemberId);
  const isClosed = event.kind === "closed";
  return (
    <TimelineEntry
      icon={isClosed ? "oc:statusOn" : "oc:withdrawn"}
      tone={isClosed ? "success" : "warning"}
      title={isClosed ? t("risks.closedEvent") : t("risks.reopenedEvent")}
      status={isClosed
        ? <LifecycleText kind="remediation" state="closed" />
        : <LifecycleText kind="record" state="active" />}
      at={<DateText value={event.recordedAt} withTime />}
      by={[
        isClosed ? t("risks.closedByPerson", { person }) : t("risks.reopened", { person }),
        t("risks.atRevision", { revision: formatInlineCount(event.riskRevision) }),
      ]}
    >
      <WrittenText as="p">{event.reason}</WrittenText>
    </TimelineEntry>
  );
}

function NextReview({ date }: { date: string }) {
  const { t } = useTranslation("policies-risks-checks");
  return <>{t("risks.nextReview")} <DateText value={date} /></>;
}

/** A review recorded on its own, or a change of only the next review's day. */
function ReviewEntry({ review }: { review: RiskReviewRecord }) {
  const { t } = useTranslation("policies-risks-checks");
  const person = personInSentence(review.recordedBy ?? review.recordedByMemberId);
  return (
    <TimelineEntry
      icon={review.kind === "reviewed" ? "oc:inReview" : "oc:factDate"}
      title={review.kind === "reviewed" ? t("risks.reviewedEvent") : t("risks.reviewDateEvent")}
      at={<DateText value={review.recordedAt} withTime />}
      by={[review.kind === "reviewed" ? t("risks.reviewedByPerson", { person }) : t("risks.reviewDateBy", { person })]}
    >
      {review.note && <WrittenText as="p">{review.note}</WrittenText>}
      <Text as="p" color="secondary">
        {review.nextReviewOn ? <NextReview date={review.nextReviewOn} /> : t("risks.noReviewDate")}
      </Text>
    </TimelineEntry>
  );
}

function AssetLinkEntry({ event }: { event: RiskAssetLinkEvent }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <TimelineEntry
      icon="oc:draft"
      title={event.linked ? t("riskAssets.linkedEvent") : t("riskAssets.unlinkedEvent")}
      at={<DateText value={event.recordedAt} withTime />}
      by={[personInSentence(event.recordedBy)]}
    >
      <TextLink href={assetHref(event.assetId, null)}>{event.name}</TextLink>
      <Text as="p" color="secondary">{assetLine(event)}</Text>
    </TimelineEntry>
  );
}

type TimelineItem =
  | { key: string; kind: "revision"; timestamp: string; revision: number; rank: 0; risk: Risk }
  | { key: string; kind: "lifecycle"; timestamp: string; revision: number; rank: 1; event: RiskLifecycleEvent }
  | { key: string; kind: "review"; timestamp: string; revision: number; rank: 1; review: RiskReviewRecord }
  /** A link is made to the risk, not to one of its revisions. */
  | { key: string; kind: "assetLink"; timestamp: string; revision: 0; rank: 1; assetLink: RiskAssetLinkEvent };

export default function RiskHistory({ current, access, onAccessError }: {
  current: Risk;
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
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

  const { revisions, revisionByNumber, handoverReasons, revisionReviews, timeline } = useMemo(() => {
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

    const reviews = [...new Map((data?.pages ?? []).flatMap((page) => page.reviews.map((review) => [review.id, review] as const))).values()]
      .filter((review) => cursor === null || review.riskRevision >= oldestLoaded);
    const revisionReviews = new Map(reviews.filter((review) => review.withRevision).map((review) => [review.riskRevision, review]));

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
      ...reviews.filter((review) => !review.withRevision).map((review): TimelineItem => ({
        key: `review:${review.id}`,
        kind: "review",
        timestamp: review.recordedAt,
        revision: review.riskRevision,
        rank: 1,
        review,
      })),
      ...[...new Map((data?.pages ?? []).flatMap((page) => page.assetLinks.map((link) => [link.id, link] as const))).values()]
        .map((assetLink): TimelineItem => ({
          key: `asset:${assetLink.id}`,
          kind: "assetLink",
          timestamp: assetLink.recordedAt,
          revision: 0,
          rank: 1,
          assetLink,
        })),
    ];

    combined.sort((left, right) => {
      if (left.timestamp !== right.timestamp) return right.timestamp.localeCompare(left.timestamp);
      if (left.revision !== right.revision) return right.revision - left.revision;
      if (left.rank !== right.rank) return right.rank - left.rank;
      return right.key.localeCompare(left.key);
    });

    return { revisions: orderedRevisions, revisionByNumber: seenRevs, handoverReasons, revisionReviews, timeline: combined };
  }, [cursor, data]);

  function load() {
    if (query.isFetching) return;
    readByHand(() => (cursor === null ? query.refetch() : query.fetchNextPage()));
  }

  return (
    <>
      {timeline.length > 0 ? (
        <Timeline aria-label={t("risks.revisions")}>
          {timeline.map((entry) => (
            entry.kind === "revision" ? (
              <RevisionEntry
                key={entry.key}
                risk={entry.risk}
                previous={revisionByNumber.get(entry.risk.revision - 1)}
                handoverReason={handoverReasons.get(entry.risk.revision)}
                review={revisionReviews.get(entry.risk.revision)}
              />
            ) : entry.kind === "review" ? (
              <ReviewEntry key={entry.key} review={entry.review} />
            ) : entry.kind === "assetLink" ? (
              <AssetLinkEntry key={entry.key} event={entry.assetLink} />
            ) : (
              <LifecycleEntry key={entry.key} event={entry.event} />
            )
          ))}
        </Timeline>
      ) : data && revisions.length === 0 && (
        <EmptyState
          headingLevel={2}
          variant="first-use"
          placement="region"
        >
          {t("risks.noRevisions")}
        </EmptyState>
      )}
      {status === "error" ? (
        <PageFailure kind="load" title={cursor === null ? t("risks.revisionsFailed") : t("risks.olderRevisionsFailed")}
          action={<Button type="button" label={t("risks.retry")} variant="secondary" onClick={load} />} />
      ) : status === "loading" ? (
        <RegionSkeleton label={t("risks.loadingRevisions")} rows={2} />
      ) : cursor !== null && (
        <Actions>
          <Button type="button" label={t("risks.loadOlder")} variant="secondary" onClick={load} />
        </Actions>
      )}
    </>
  );
}
