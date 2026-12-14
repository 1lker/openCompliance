import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions, personInSentence } from "../program-scope/ScopeRecords";
import { isScopeFailure, useScopeRecords } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  DividerRows,
  FilterBar,
  InlineFacts,
  InlineRow,
  ListRow,
  MachineText,
  PageFailure,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { truncateMiddle } from "../ui/truncate";
import { WrittenText } from "../ui/WrittenText";
import { defaultPolicyHistoryDates } from "./dates";
import { listPolicyOwnerChanges } from "./governanceTransport";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus from "./PolicyStatus";
import {
  listPolicyRevisions,
  readPolicyTimeline,
  type Policy,
  type PolicyTimelineResponse,
  type PolicyTimelineVersion,
} from "./transport";

type LookupMode = "all" | "as_of" | "period";

function ignoreAccessError() {}

/**
 * Unified version history for a policy (combining full expandable revisions with point-in-time
 * lookup and roster access).
 */
export default function PolicyHistory({
  access,
  policy,
  onOpenRoster,
  onAccessError,
}: {
  access: WorkspaceAccess;
  policy: Policy;
  onOpenRoster?: (revision: number, effectiveFrom: string, initialAsOf?: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [mode, setMode] = useState<LookupMode>("all");
  const [defaultDates] = useState(() => defaultPolicyHistoryDates(policy.effectiveFrom));
  const [asOfDate, setAsOfDate] = useState<ISODateString | undefined>(defaultDates.asOfDate);
  const [fromDate, setFromDate] = useState<ISODateString | undefined>(defaultDates.fromDate);
  const [toDate, setToDate] = useState<ISODateString | undefined>(defaultDates.toDate);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listPolicyRevisions(access, policy.id, before, signal),
    [access, policy.id],
  );
  const records = useScopeRecords(read, onAccessError);
  const cursor = records.page?.nextBefore ?? null;

  const readOwnerChanges = useCallback(
    (before: string | null, signal: AbortSignal) => listPolicyOwnerChanges(access, policy.id, before, signal),
    [access, policy.id],
  );
  // The owner changes add to the revisions: when they cannot be read the record stays, the revisions' own read answers for access.
  const ownerChanges = useScopeRecords(readOwnerChanges, ignoreAccessError);
  const ownerChangeCursor = ownerChanges.page?.nextBefore ?? null;

  const [loadedTimeline, setLoadedTimeline] = useState<{ key: string; data: PolicyTimelineResponse } | null>(null);
  const [timelineStatus, setTimelineStatus] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const timelineAbortRef = useRef<AbortController | null>(null);
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;

  const hasPublished = policy.latestPublishedRevision !== null;
  const invalidPeriod = Boolean(mode === "period" && fromDate && toDate && fromDate > toDate);
  const incompleteQuery =
    (mode === "as_of" && !asOfDate) || (mode === "period" && (!fromDate || !toDate));

  const activeTimelineKey =
    mode === "as_of"
      ? `${policy.id}:as_of:${asOfDate ?? ""}`
      : mode === "period"
        ? `${policy.id}:period:${fromDate ?? ""}:${toDate ?? ""}`
        : "";

  const timeline =
    mode !== "all" && timelineStatus === "ready" && loadedTimeline && loadedTimeline.key === activeTimelineKey
      ? loadedTimeline.data
      : null;

  const loadTimeline = useCallback(() => {
    if (mode === "all" || invalidPeriod || incompleteQuery) return;
    timelineAbortRef.current?.abort();
    const controller = new AbortController();
    timelineAbortRef.current = controller;
    setTimelineStatus("loading");

    const query =
      mode === "as_of" && asOfDate
        ? { asOf: asOfDate }
        : mode === "period" && fromDate && toDate
          ? { from: fromDate, to: toDate }
          : {};
    const requestKey = activeTimelineKey;

    void readPolicyTimeline(access, policy.id, query, withRequestTimeout(controller.signal)).then(
      (data) => {
        if (controller.signal.aborted) return;
        setLoadedTimeline({ key: requestKey, data });
        setTimelineStatus("ready");
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isScopeFailure(failure)) {
          onAccessErrorRef.current(failure);
          return;
        }
        setTimelineStatus("error");
      },
    );
  }, [access, activeTimelineKey, asOfDate, fromDate, incompleteQuery, invalidPeriod, mode, policy.id, toDate]);

  useEffect(() => {
    if (mode === "all") {
      timelineAbortRef.current?.abort();
      return;
    }
    loadTimeline();
    return () => timelineAbortRef.current?.abort();
  }, [loadTimeline, mode]);

  const displayedTimelineVersions = useMemo(() => {
    if (!timeline) return [];
    return timeline.versions.filter((version) => version.inForceForQuery);
  }, [timeline]);

  const timelineCountText = useMemo(() => {
    if (!timeline || invalidPeriod || incompleteQuery) return undefined;
    const count = displayedTimelineVersions.length;
    const noun = count === 1 ? "version" : "versions";
    if (mode === "as_of" && asOfDate) {
      return `${count} ${noun} in force on ${formatDate(asOfDate)}`;
    }
    if (mode === "period" && fromDate && toDate) {
      return `${count} ${noun} in force during period`;
    }
    return undefined;
  }, [asOfDate, displayedTimelineVersions.length, fromDate, incompleteQuery, invalidPeriod, mode, timeline, toDate]);

  const rosterDate =
    mode === "as_of" && asOfDate
      ? asOfDate
      : mode === "period" && toDate
        ? toDate
        : undefined;

  const versionRow = (version: PolicyTimelineVersion) => {
    const { effectiveFrom, approval } = version;
    return (
      <ListRow
        key={version.revision}
        title={`Revision ${version.revision}`}
        status={<PolicyStatus state={version.state} />}
        meta={(
          <InlineFacts
            items={[
              version.change ? (version.change.class === "material" ? "Material change" : "Minor change") : "Initial revision",
              !version.supersededOn && version.state === "in_force" ? "Current" : false,
            ]}
          />
        )}
        body={(
          <InlineFacts
            items={[
              effectiveFrom ? <Fragment key="effective">Effective <DateText value={effectiveFrom} /></Fragment> : false,
              version.supersededOn ? <Fragment key="superseded">Superseded <DateText value={version.supersededOn} /></Fragment> : false,
              approval ? <Fragment key="approval">Approved by <bdi>{personInSentence(approval.reviewedBy)}</bdi></Fragment> : false,
              approval ? <DateText key="approved-on" value={approval.reviewedAt} /> : false,
              approval?.singleOperator ? "Single-operator approval" : false,
              <MachineText key="digest" type="supporting" color="secondary" title={version.revisionDigest}>
                {truncateMiddle(version.revisionDigest)}
              </MachineText>,
            ]}
          />
        )}
        onActivate={effectiveFrom && onOpenRoster ? () => onOpenRoster(version.revision, effectiveFrom, rosterDate) : undefined}
        activateHint="View roster"
      />
    );
  };

  return (
    <Region title="Revision history" headingId="policy-history-heading">
      <ContentStack>
        {hasPublished && (
          <FilterBar label="Filter version history" count={timelineCountText}>
            <SegmentedControl
              label="History lookup mode"
              value={mode}
              onChange={(value) => setMode(value as LookupMode)}
            >
              <SegmentedControlItem value="all" label="All" />
              <SegmentedControlItem value="as_of" label="On date" />
              <SegmentedControlItem value="period" label="In period" />
            </SegmentedControl>
            {mode === "as_of" && (
              <DateField
                label="In force on"
                value={asOfDate}
                onChange={(value) => setAsOfDate(value)}
              />
            )}
            {mode === "period" && (
              <>
                <DateField
                  label="From"
                  value={fromDate}
                  onChange={(value) => setFromDate(value)}
                />
                <DateField
                  label="To"
                  value={toDate}
                  onChange={(value) => setToDate(value)}
                />
              </>
            )}
          </FilterBar>
        )}

        {mode === "all" ? (
          <>
            {records.page?.items.length ? (
              <DividerRows aria-label="Policy revisions">
                {records.page.items.map((revision) => (
                  <Collapsible
                    key={revision.id}
                    defaultIsOpen={false}
                    trigger={
                      <TightStack as="span">
                        <InlineFacts
                          tone="body"
                          items={[
                            <Text key="rev" as="span" weight="semibold" hasTabularNumbers>
                              Revision {revision.revision}
                            </Text>,
                            <PolicyStatus key="status" state={revision.state} />,
                            revision.publication?.effectiveFrom ? (
                              <Text key="eff" as="span" type="supporting" color="secondary">
                                Effective <DateText value={revision.publication.effectiveFrom} />
                              </Text>
                            ) : false,
                          ]}
                        />
                        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                          Drafted by <bdi>{personInSentence(revision.createdBy ?? revision.createdByMemberId)}</bdi> ·{" "}
                          <DateText value={revision.createdAt} withTime />
                        </Text>
                      </TightStack>
                    }
                  >
                    <ContentStack as="section" aria-label={`Policy revision ${revision.revision}`}>
                      <PolicyRevisionView
                        revision={revision}
                        policy={policy}
                        headingLevel={3}
                        headingText={revision.title}
                        showHeading={revision.title !== policy.title}
                        showStatus={false}
                        showDraftLine={false}
                      />
                      {revision.publication && onOpenRoster && (
                        <InlineRow>
                          <Button
                            label="View point-in-time roster"
                            variant="ghost"
                            onClick={() => onOpenRoster(revision.revision, revision.publication!.effectiveFrom)}
                          />
                        </InlineRow>
                      )}
                    </ContentStack>
                  </Collapsible>
                ))}
              </DividerRows>
            ) : (
              records.page && (
                <EmptyState
                  title="No saved revisions"
                  headingLevel={3}
                  isCompact
                  description="Revisions appear here once this policy has been saved."
                />
              )
            )}
            <ScopePageActions
              label="policy revisions"
              status={records.status}
              hasOlder={cursor !== null}
              load={() => void records.load(cursor)}
            />
            {(ownerChanges.page?.items.length || ownerChangeCursor !== null || ownerChanges.status === "error") ? (
              <Region title="Owner changes" headingId="policy-owner-changes-heading" level={3}>
                {ownerChanges.page?.items.length ? (
                  <Rows aria-label="Policy owner changes">
                    {ownerChanges.page.items.map((change) => (
                      <ListRow
                        key={change.id}
                        title="Owner changed"
                        meta={(
                          <InlineFacts
                            items={[
                              <bdi key="by">{personInSentence(change.changedBy)}</bdi>,
                              <DateText key="at" value={change.changedAt} withTime />,
                            ]}
                          />
                        )}
                        body={(
                          <TightStack>
                            <Text type="supporting" color="secondary">
                              {change.handover ? "Handed over from " : "From "}
                              <bdi>{personInSentence(change.previousOwner)}</bdi> to <bdi>{personInSentence(change.owner)}</bdi>
                            </Text>
                            {change.handover && <WrittenText>{change.handover.reason}</WrittenText>}
                          </TightStack>
                        )}
                      />
                    ))}
                  </Rows>
                ) : null}
                <ScopePageActions
                  label="policy owner changes"
                  status={ownerChanges.status}
                  hasOlder={ownerChangeCursor !== null}
                  load={() => void ownerChanges.load(ownerChangeCursor)}
                />
              </Region>
            ) : null}
          </>
        ) : invalidPeriod ? (
          <Banner
            status="error"
            role="alert"
            title="Start date must be on or before the end date."
          />
        ) : incompleteQuery ? (
          <EmptyState
            title="Choose a date to look up"
            headingLevel={3}
            isCompact
            description="Select the date or period to see which revision was in force then."
          />
        ) : timelineStatus === "loading" && !timeline ? (
          <RegionSkeleton label="Loading version history" rows={2} />
        ) : timelineStatus === "error" ? (
          <PageFailure
            kind="load"
            title="Could not load the version history for that date."
            onRetry={loadTimeline}
          />
        ) : displayedTimelineVersions.length === 0 ? (
          <EmptyState
            title="No revision was in force then"
            headingLevel={3}
            isCompact
            description={
              mode === "as_of" && asOfDate
                ? `No revision of this policy was in force on ${formatDate(asOfDate)}.`
                : "No revision of this policy was in force during that period."
            }
          />
        ) : (
          <Rows aria-label="Policy versions in force">
            {displayedTimelineVersions.map(versionRow)}
          </Rows>
        )}
      </ContentStack>
    </Region>
  );
}
