import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { truncateMiddle } from "../ui/truncate";
import PolicyStatus from "./PolicyStatus";
import {
  readPolicyTimeline,
  type Policy,
  type PolicyTimelineResponse,
  type PolicyTimelineVersion,
} from "./transport";

type LookupMode = "all" | "as_of" | "period";

function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

export default function PolicyTimeline({
  access,
  policy,
  onOpenRoster,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policy: Policy;
  onOpenRoster: (revision: number, effectiveFrom: string, initialAsOf?: string) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const [mode, setMode] = useState<LookupMode>("all");
  const [asOfDate, setAsOfDate] = useState<ISODateString | undefined>(todayUtcIso());
  const [fromDate, setFromDate] = useState<ISODateString | undefined>(
    (policy.effectiveFrom ?? todayUtcIso()) as ISODateString,
  );
  const [toDate, setToDate] = useState<ISODateString | undefined>(todayUtcIso());
  const [loadedTimeline, setLoadedTimeline] = useState<{ key: string; data: PolicyTimelineResponse } | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const abortRef = useRef<AbortController | null>(null);
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const invalidPeriod = Boolean(mode === "period" && fromDate && toDate && fromDate > toDate);
  const incompleteQuery =
    (mode === "as_of" && !asOfDate) || (mode === "period" && (!fromDate || !toDate));

  const activeQueryKey =
    mode === "as_of"
      ? `${policy.id}:as_of:${asOfDate ?? ""}`
      : mode === "period"
        ? `${policy.id}:period:${fromDate ?? ""}:${toDate ?? ""}`
        : `${policy.id}:all`;

  const timeline =
    status === "ready" && loadedTimeline && loadedTimeline.key === activeQueryKey
      ? loadedTimeline.data
      : null;

  const load = useCallback(() => {
    if (invalidPeriod || incompleteQuery) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setStatus("loading");

    const query =
      mode === "as_of" && asOfDate
        ? { asOf: asOfDate }
        : mode === "period" && fromDate && toDate
          ? { from: fromDate, to: toDate }
          : {};
    const requestKey = activeQueryKey;

    void readPolicyTimeline(access, policy.id, query, withRequestTimeout(controller.signal)).then(
      (data) => {
        if (controller.signal.aborted) return;
        setLoadedTimeline({ key: requestKey, data });
        setStatus("ready");
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          return;
        }
        setStatus("error");
      },
    );
  }, [access, activeQueryKey, asOfDate, fromDate, incompleteQuery, invalidPeriod, mode, policy.id, toDate]);

  useEffect(() => {
    load();
    return () => abortRef.current?.abort();
  }, [load]);

  const displayedVersions = useMemo(() => {
    if (!timeline) return [];
    if (mode === "all") return timeline.versions;
    return timeline.versions.filter((version) => version.inForceForQuery);
  }, [mode, timeline]);

  const countText = useMemo(() => {
    if (!timeline || invalidPeriod || incompleteQuery) return undefined;
    const count = displayedVersions.length;
    const noun = count === 1 ? "version" : "versions";
    if (mode === "as_of" && asOfDate) {
      return `${count} ${noun} in force on ${formatDate(asOfDate)}`;
    }
    if (mode === "period" && fromDate && toDate) {
      return `${count} ${noun} in force during period`;
    }
    return `${count} ${noun}`;
  }, [asOfDate, displayedVersions.length, fromDate, incompleteQuery, invalidPeriod, mode, timeline, toDate]);

  const renderRosterAction = (version: PolicyTimelineVersion) => {
    const effectiveFrom = version.effectiveFrom;
    if (!effectiveFrom) {
      return <Text color="secondary">Draft</Text>;
    }
    const preferredDate =
      mode === "as_of" && asOfDate
        ? asOfDate
        : mode === "period" && toDate
          ? toDate
          : undefined;
    return (
      <Button
        label="View roster"
        variant="ghost"
        onClick={() => onOpenRoster(version.revision, effectiveFrom, preferredDate)}
      />
    );
  };

  const renderApproval = (version: PolicyTimelineVersion) => {
    if (!version.approval) {
      return <Text color="secondary">Not approved</Text>;
    }
    return (
      <ItemLines
        lead={<MemberPerson person={version.approval.reviewedBy} />}
        supporting={
          <InlineFacts
            items={[
              <DateText key="at" value={version.approval.reviewedAt} />,
              version.approval.singleOperator ? "Single-operator approval" : false,
            ]}
          />
        }
      />
    );
  };

  const renderEffective = (version: PolicyTimelineVersion) => {
    if (!version.effectiveFrom) {
      return <Text color="secondary">Not effective yet</Text>;
    }
    return (
      <ItemLines
        lead={<DateText value={version.effectiveFrom} />}
        supporting={
          version.supersededOn ? (
            <Text type="supporting" color="secondary">
              Superseded <DateText value={version.supersededOn} />
            </Text>
          ) : version.state === "in_force" ? (
            "Current"
          ) : undefined
        }
      />
    );
  };

  const wideColumns: TableColumn<PolicyTimelineVersion>[] = [
    {
      key: "version",
      header: "Version",
      width: proportional(1.1, { minWidth: 90 }),
      renderCell: (version) => (
        <ItemLines
          lead={`Revision ${version.revision}`}
          supporting={
            version.change
              ? version.change.class === "material"
                ? "Material change"
                : "Minor change"
              : "Initial revision"
          }
        />
      ),
    },
    {
      key: "state",
      header: "State",
      width: proportional(1.25, { minWidth: 112 }),
      renderCell: (version) => <PolicyStatus state={version.state} />,
    },
    {
      key: "effective",
      header: "Effective / Superseded",
      width: proportional(1.3, { minWidth: 110 }),
      renderCell: renderEffective,
    },
    {
      key: "approval",
      header: "Approval",
      width: proportional(1.35, { minWidth: 116 }),
      renderCell: renderApproval,
    },
    {
      key: "digest",
      header: "Revision fingerprint",
      width: proportional(1.5, { minWidth: 136 }),
      renderCell: (version) => (
        <MachineText type="supporting" color="secondary" title={version.revisionDigest}>
          {truncateMiddle(version.revisionDigest)}
        </MachineText>
      ),
    },
    {
      key: "actions",
      header: "Roster",
      width: pixel(156),
      renderCell: renderRosterAction,
    },
  ];

  const narrowColumns: TableColumn<PolicyTimelineVersion>[] = [
    {
      key: "version",
      header: "Version",
      width: proportional(1),
      renderCell: (version) => (
        <InlineRow justify="between" vAlign="start">
          <ItemLines
            lead={
              <InlineRow>
                <Text weight="semibold">Revision {version.revision}</Text>
                <PolicyStatus state={version.state} />
              </InlineRow>
            }
            supporting={
              <InlineFacts
                items={[
                  version.effectiveFrom ? (
                    <>
                      Effective <DateText value={version.effectiveFrom} />
                    </>
                  ) : "Not effective yet",
                  version.supersededOn ? (
                    <>
                      Superseded <DateText value={version.supersededOn} />
                    </>
                  ) : version.state === "in_force" ? (
                    "Current"
                  ) : false,
                ]}
              />
            }
            body={
              version.approval ? (
                <InlineFacts
                  items={[
                    `Approved by ${version.approval.reviewedBy.displayName}`,
                    <DateText key="at" value={version.approval.reviewedAt} />,
                    version.approval.singleOperator ? "Single-operator approval" : false,
                  ]}
                />
              ) : (
                <Text type="supporting" color="secondary">Not approved</Text>
              )
            }
          />
          {renderRosterAction(version)}
        </InlineRow>
      ),
    },
  ];

  return (
    <Region
      title="Policy timeline"
      headingId="policy-timeline-heading"
      description="Every recorded version with its approval, effective date, superseded date, and point-in-time acknowledgement roster."
    >
      <ContentStack>
        <FilterBar label="Filter policy timeline" count={countText}>
          <SegmentedControl
            label="Timeline lookup mode"
            value={mode}
            onChange={(value) => setMode(value as LookupMode)}
          >
            <SegmentedControlItem value="all" label="All" />
            <SegmentedControlItem value="as_of" label="On date" />
            <SegmentedControlItem value="period" label="Period" />
          </SegmentedControl>
          {mode === "as_of" && (
            <DateField
              label="As of date (UTC)"
              presentation="popover"
              value={asOfDate}
              onChange={setAsOfDate}
            />
          )}
          {mode === "period" && (
            <>
              <DateField
                label="From (UTC)"
                presentation="popover"
                value={fromDate}
                onChange={setFromDate}
              />
              <DateField
                label="To (UTC)"
                presentation="popover"
                value={toDate}
                onChange={setToDate}
              />
            </>
          )}
        </FilterBar>

        {invalidPeriod && (
          <Banner
            status="warning"
            role="status"
            title="Start date must be on or before end date."
          />
        )}

        {!invalidPeriod && status === "loading" && !timeline && (
          <RegionSkeleton label="Loading policy timeline" rows={3} />
        )}

        {!invalidPeriod && status === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not load the policy timeline."
            endContent={<Button label="Retry" variant="secondary" onClick={load} />}
          />
        )}

        {!invalidPeriod && !incompleteQuery && timeline && (
          displayedVersions.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={
                mode === "as_of"
                  ? "No version was in force on this date"
                  : mode === "period"
                    ? "No version was in force during this period"
                    : "No versions recorded"
              }
              description={
                mode === "all"
                  ? "Save and approve a policy revision to build its timeline."
                  : "Choose another date or switch to All to inspect the complete history."
              }
              actions={
                mode !== "all" ? (
                  <Button label="Show all versions" variant="secondary" onClick={() => setMode("all")} />
                ) : undefined
              }
            />
          ) : (
            <RegisterTable
              kind="records"
              aria-label="Policy timeline"
              data={displayedVersions}
              idKey="revision"
              emptyState={false}
              columns={wideColumns}
              narrowColumns={narrowColumns}
            />
          )
        )}
      </ContentStack>
    </Region>
  );
}
