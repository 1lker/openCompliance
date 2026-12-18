import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, formatInlineDate } from "../i18n/policiesRisksChecks";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { personInSentence } from "../program-scope/ScopeRecords";
import { isScopeFailure, useScopeRecords } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  DividerRows,
  EmptyState,
  FilterBar,
  FilterFooter,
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
  const { t } = useTranslation("policies-risks-checks");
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
    if (mode === "as_of" && asOfDate) {
      return t("policies.inForceOnDate", { count, value: formatInlineCount(count), date: formatInlineDate(asOfDate) });
    }
    if (mode === "period" && fromDate && toDate) {
      return t("policies.inForceDuringPeriod", { count, value: formatInlineCount(count) });
    }
    return undefined;
  }, [asOfDate, displayedTimelineVersions.length, fromDate, incompleteQuery, invalidPeriod, mode, timeline, toDate, t]);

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
        title={t("policies.numberedRevision", { value: formatInlineCount(version.revision) })}
        status={<PolicyStatus state={version.state} />}
        meta={(
          <InlineFacts
            items={[
              version.change ? (version.change.class === "material" ? t("policies.materialChange") : t("policies.minorChange")) : t("policies.initialRevision"),
              !version.supersededOn && version.state === "in_force" ? t("policies.current") : false,
            ]}
          />
        )}
        body={(
          <InlineFacts
            items={[
              effectiveFrom ? <Trans key="effective" ns="policies-risks-checks" i18nKey="policies.effectiveOn" components={{ date: <DateText value={effectiveFrom} /> }} /> : false,
              version.supersededOn ? <Trans key="superseded" ns="policies-risks-checks" i18nKey="policies.supersededOn" components={{ date: <DateText value={version.supersededOn} /> }} /> : false,
              approval ? <Trans key="approval" ns="policies-risks-checks" i18nKey="policies.approvalBy" components={{ person: <bdi>{personInSentence(approval.reviewedBy)}</bdi> }} /> : false,
              approval ? <DateText key="approved-on" value={approval.reviewedAt} /> : false,
              approval?.singleOperator ? t("policies.singleOperatorApproval") : false,
              <MachineText key="digest" type="supporting" color="secondary" title={version.revisionDigest}>
                {truncateMiddle(version.revisionDigest)}
              </MachineText>,
            ]}
          />
        )}
        onActivate={effectiveFrom && onOpenRoster ? () => onOpenRoster(version.revision, effectiveFrom, rosterDate) : undefined}
        activateHint={t("policies.viewRoster")}
      />
    );
  };

  return (
    <Region title={t("policies.revisionHistory")} headingId="policy-history-heading">
      <ContentStack>
        {hasPublished && (
          <FilterBar label={t("policies.filterVersionHistory")} count={timelineCountText}>
            <SegmentedControl
              label={t("policies.historyLookupMode")}
              value={mode}
              onChange={(value) => setMode(value as LookupMode)}
            >
              <SegmentedControlItem value="all" label={t("policies.all")} />
              <SegmentedControlItem value="as_of" label={t("policies.onDate")} />
              <SegmentedControlItem value="period" label={t("policies.inPeriod")} />
            </SegmentedControl>
            {mode === "as_of" && (
              <DateField
                label={t("policies.inForceOn")}
                value={asOfDate}
                onChange={(value) => setAsOfDate(value)}
              />
            )}
            {mode === "period" && (
              <>
                <DateField
                  label={t("policies.from")}
                  value={fromDate}
                  onChange={(value) => setFromDate(value)}
                />
                <DateField
                  label={t("policies.to")}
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
              <DividerRows aria-label={t("policies.policyRevisions")}>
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
                              {t("policies.numberedRevision", { value: formatInlineCount(revision.revision) })}
                            </Text>,
                            <PolicyStatus key="status" state={revision.state} />,
                            revision.publication?.effectiveFrom ? (
                              <Text key="eff" as="span" type="supporting" color="secondary">
                                <Trans ns="policies-risks-checks" i18nKey="policies.effectiveOn" components={{ date: <DateText value={revision.publication.effectiveFrom} /> }} />
                              </Text>
                            ) : false,
                          ]}
                        />
                        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                          <Trans ns="policies-risks-checks" i18nKey="policies.draftDetails" components={{
                            person: <bdi>{personInSentence(revision.createdBy ?? revision.createdByMemberId)}</bdi>,
                            date: <DateText value={revision.createdAt} withTime />,
                          }} />
                        </Text>
                      </TightStack>
                    }
                  >
                    <ContentStack as="section" aria-label={t("policies.policyRevision", { value: formatInlineCount(revision.revision) })}>
                      <PolicyRevisionView
                        revision={revision}
                        policy={policy}
                        headingLevel={3}
                        headingText={revision.title}
                        showHeading={revision.title !== policy.title}
                      />
                      {revision.publication && onOpenRoster && (
                        <InlineRow>
                          <Button
                            label={t("policies.viewPointInTimeRoster")}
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
                  variant="first-use"
                  placement="region"
                  hint={t("policies.revisionsHint")}
                >
                  {t("policies.noSavedRevisions")}
                </EmptyState>
              )
            )}
            <HistoryPages
              kind="revisions"
              status={records.status}
              hasOlder={cursor !== null}
              load={() => void records.load(cursor)}
            />
            {(ownerChanges.page?.items.length || ownerChangeCursor !== null || ownerChanges.status === "error") ? (
              <Region title={t("policies.ownerChanges")} headingId="policy-owner-changes-heading" level={3}>
                {ownerChanges.page?.items.length ? (
                  <Rows aria-label={t("policies.policyOwnerChanges")}>
                    {ownerChanges.page.items.map((change) => (
                      <ListRow
                        key={change.id}
                        title={t("policies.ownerChanged")}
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
                              <Trans ns="policies-risks-checks" i18nKey={change.handover ? "policies.handedOver" : "policies.ownerChange"}
                                components={{
                                  previous: <bdi>{personInSentence(change.previousOwner)}</bdi>,
                                  next: <bdi>{personInSentence(change.owner)}</bdi>,
                                }} />
                            </Text>
                            {change.handover && <WrittenText>{change.handover.reason}</WrittenText>}
                          </TightStack>
                        )}
                      />
                    ))}
                  </Rows>
                ) : null}
                <HistoryPages
                  kind="owners"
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
            title={t("policies.dateOrder")}
          />
        ) : incompleteQuery ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("policies.timelineHint")}
          >
            {t("policies.chooseADateToLookUp")}
          </EmptyState>
        ) : timelineStatus === "loading" && !timeline ? (
          <RegionSkeleton label={t("policies.loadingVersionHistory")} rows={2} />
        ) : timelineStatus === "error" ? (
          <PageFailure
            kind="load"
            title={t("policies.historyLoadFailed")}
            onRetry={loadTimeline}
          />
        ) : displayedTimelineVersions.length === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={
              mode === "as_of" && asOfDate
                ? t("policies.noRevisionOnDate", { date: formatInlineDate(asOfDate) })
                : t("policies.nothingInPeriod")
            }
          >
            {t("policies.noRevisionWasInForceThen")}
          </EmptyState>
        ) : (
          <Rows aria-label={t("policies.policyVersionsInForce")}>
            {displayedTimelineVersions.map(versionRow)}
          </Rows>
        )}
        {mode !== "all" && timeline && !incompleteQuery && !invalidPeriod && timelineStatus !== "error" && (
          <FilterFooter total={timeline.versions.length} matching={displayedTimelineVersions.length} onClear={() => setMode("all")} />
        )}
      </ContentStack>
    </Region>
  );
}

function HistoryPages({ kind, status, hasOlder, load }: {
  kind: "revisions" | "owners";
  status: "loading" | "ready" | "error" | "unavailable";
  hasOlder: boolean;
  load: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const revisions = kind === "revisions";
  if (status === "error") {
    const title = revisions
      ? t(hasOlder ? "policies.olderRevisionsFailed" : "policies.revisionsFailed")
      : t(hasOlder ? "policies.olderOwnerChangesFailed" : "policies.ownerChangesFailed");
    return (
      <PageFailure kind="load" title={title}
        action={<Button type="button" label={t("policies.retry")} variant="secondary" onClick={load} />} />
    );
  }
  if (status === "loading") {
    return <RegionSkeleton label={t(revisions ? "policies.loadingRevisions" : "policies.loadingOwnerChanges")} rows={2} />;
  }
  return hasOlder ? (
    <Actions>
      <Button type="button" label={t(revisions ? "policies.loadOlderRevisions" : "policies.loadOlderOwnerChanges")}
        variant="secondary" onClick={load} />
    </Actions>
  ) : null;
}
