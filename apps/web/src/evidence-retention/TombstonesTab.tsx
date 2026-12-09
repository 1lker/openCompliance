import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import {
  FilterBar,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { truncateMiddle } from "../ui/truncate";
import { retentionKeys, retentionScope, useRetentionScopeGuard } from "./queries";
import { formatTombstonePeekParam, TombstonePeek } from "./TombstonePeek";
import { isRetentionScopeFailure, readRetentionTombstones } from "./transport";
import {
  DELETION_TRIGGER_LABELS,
  EVIDENCE_CLASS_FILTER_OPTIONS,
  EVIDENCE_CLASS_LABELS,
  SYSTEM_RETENTION_ACTOR,
  SYSTEM_RETENTION_ACTOR_LABEL,
  type EvidenceRetentionClass,
  type RetentionTombstone,
} from "./types";

function TombstoneActor({ tombstone, selfMemberId }: { tombstone: RetentionTombstone; selfMemberId: string }) {
  if (tombstone.deletedBy.id === SYSTEM_RETENTION_ACTOR) {
    return <Text type="supporting" color="secondary">{SYSTEM_RETENTION_ACTOR_LABEL}</Text>;
  }
  return (
    <Person
      person={tombstone.deletedBy}
      secondary={tombstone.deletedBy.id === selfMemberId ? "You" : undefined}
      size="supporting"
      inline
    />
  );
}

function tombstonePeekHref(evidenceClass: EvidenceRetentionClass | "all", tombstoneId: string): string {
  return workspaceHref("evidence-retention", {
    tab: "tombstones",
    ...(evidenceClass !== "all" ? { evidenceClass } : {}),
    peek: formatTombstonePeekParam(tombstoneId),
  });
}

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

export function TombstonesTab({
  access,
  evidenceClass,
  peekId,
  onEvidenceClassChange,
  onPeekChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  evidenceClass: EvidenceRetentionClass | "all";
  peekId?: string | null;
  onEvidenceClassChange: (next: EvidenceRetentionClass | "all") => void;
  onPeekChange?: (nextPeekId: string | null, options?: { replace?: boolean; unwindPeek?: boolean }) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { unavailable: scopeUnavailable, rejectScope } = useRetentionScopeGuard(access, onAccessChange);
  const filterScope = `${retentionScope(access)}:${evidenceClass}`;
  const [paging, setPaging] = useState<{ scope: string; cursors: Array<string | null> }>({
    scope: filterScope,
    cursors: [null],
  });
  const [localPeekId, setLocalPeekId] = useState<string | null>(null);

  const cursors = paging.scope === filterScope ? paging.cursors : [null];
  const pageNumber = cursors.length;
  const currentCursor = cursors[pageNumber - 1] ?? null;

  const tombstonesQuery = useQuery({
    queryKey: [...retentionKeys.tombstones(access, evidenceClass), currentCursor ?? "first"],
    queryFn: ({ signal }) => readRetentionTombstones(access, { evidenceClass, before: currentCursor }, signal),
    enabled: !scopeUnavailable,
    placeholderData: keepPreviousData,
  });
  const tombstonesError = tombstonesQuery.error;

  useLayoutEffect(() => {
    if (tombstonesError) rejectScope(tombstonesError);
  }, [tombstonesError, rejectScope]);

  const unavailable = scopeUnavailable || isRetentionScopeFailure(tombstonesError);
  const tombstones = unavailable ? [] : (tombstonesQuery.data?.tombstones ?? []);
  const nextBefore = !unavailable && !tombstonesQuery.isPlaceholderData
    ? (tombstonesQuery.data?.nextBefore ?? null)
    : null;
  const hasMore = nextBefore !== null;
  const activePeekId = onPeekChange ? (peekId ?? null) : localPeekId;

  function openPeek(tombstoneId: string, replace: boolean) {
    if (onPeekChange) {
      onPeekChange(tombstoneId, { replace });
    } else {
      setLocalPeekId(tombstoneId);
    }
  }

  function closePeek() {
    if (onPeekChange) {
      onPeekChange(null, { unwindPeek: true });
    } else {
      setLocalPeekId(null);
    }
  }

  function handlePageChange(target: number) {
    if (tombstonesQuery.isFetching || tombstonesQuery.isPlaceholderData || target < 1 || target === pageNumber) {
      return;
    }
    if (activePeekId !== null) {
      if (onPeekChange) onPeekChange(null, { replace: true });
      else setLocalPeekId(null);
    }
    if (target < pageNumber) {
      setPaging({ scope: filterScope, cursors: cursors.slice(0, Math.max(1, target)) });
    } else if (target > pageNumber && nextBefore !== null) {
      setPaging({ scope: filterScope, cursors: [...cursors, nextBefore] });
    }
  }

  const peekIndex = activePeekId ? tombstones.findIndex((item) => item.id === activePeekId) : -1;
  const peekTombstone = peekIndex >= 0 ? (tombstones[peekIndex] ?? null) : null;
  const previousTombstone = peekIndex > 0 ? tombstones[peekIndex - 1] : undefined;
  const nextTombstone = peekIndex >= 0 && peekIndex < tombstones.length - 1 ? tombstones[peekIndex + 1] : undefined;
  const isSettled = !tombstonesQuery.isPending && !tombstonesQuery.isPlaceholderData && !tombstonesQuery.isError;

  const columns: TableColumn<RetentionTombstone>[] = [
    {
      key: "record",
      header: "Class & record",
      width: proportional(1.3),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={tombstonePeekHref(evidenceClass, row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold">{EVIDENCE_CLASS_LABELS[row.evidenceClass]}</Text>
            </Link>
          )}
          supporting={<TruncatedMachineValue value={row.recordId} />}
        />
      ),
    },
    {
      key: "digest",
      header: "Original digest",
      width: pixel(180),
      renderCell: (row) => <TruncatedMachineValue value={row.originalDigest} />,
    },
    {
      key: "dates",
      header: "Dates",
      width: proportional(1.4),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Text type="supporting" hasTabularNumbers>
              Deleted <DateText value={row.deletedAt} withTime />
            </Text>
          )}
          supporting={(
            <InlineFacts
              items={[
                <>Recorded <DateText value={row.recordedAt} /></>,
                row.retentionDueAt ? <>Due <DateText value={row.retentionDueAt} /></> : false,
              ]}
            />
          )}
        />
      ),
    },
    {
      key: "actor",
      header: "Trigger & actor",
      width: proportional(1.2),
      renderCell: (row) => (
        <TightStack>
          <Text>{DELETION_TRIGGER_LABELS[row.deletionTrigger]}</Text>
          <TombstoneActor tombstone={row} selfMemberId={access.memberId} />
        </TightStack>
      ),
    },
    {
      key: "reason",
      header: "Reason",
      width: proportional(1.3),
      renderCell: (row) => (
        <TightStack>
          <Text>{row.deletionReason}</Text>
          {row.dsrRequestId && (
            <Link
              href={workspaceHref("data-subject-requests", { request: row.dsrRequestId })}
              hasUnderline
            >
              View DSR #{row.dsrRequestId}
            </Link>
          )}
        </TightStack>
      ),
    },
  ];

  const narrowColumns: TableColumn<RetentionTombstone>[] = [
    {
      key: "tombstone",
      header: "Tombstone",
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={(
            <Link
              href={tombstonePeekHref(evidenceClass, row.id)}
              aria-current={activePeekId === row.id ? "true" : undefined}
              onClick={(event) => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                event.currentTarget.focus();
                openPeek(row.id, activePeekId !== null);
              }}
            >
              <Text weight="semibold">{EVIDENCE_CLASS_LABELS[row.evidenceClass]}</Text>
            </Link>
          )}
          supporting={(
            <InlineFacts
              items={[
                <TruncatedMachineValue key="id" value={row.recordId} as="span" />,
                <TruncatedMachineValue key="digest" value={row.originalDigest} as="span" />,
                DELETION_TRIGGER_LABELS[row.deletionTrigger],
                <>Deleted <DateText value={row.deletedAt} withTime /></>,
                row.dsrRequestId ? `DSR #${row.dsrRequestId}` : false,
              ]}
            />
          )}
          body={<Text color="secondary">{row.deletionReason}</Text>}
        />
      ),
    },
  ];

  if (unavailable) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Tombstones unavailable</Heading>}
        description="Could not confirm access to tombstones in this workspace."
        endContent={onAccessChange
          ? <Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />
          : undefined}
      />
    );
  }

  const showPagination = pageNumber > 1 || hasMore;
  const countText = tombstonesQuery.data
    ? `${showPagination ? "Showing " : ""}${tombstones.length.toLocaleString()} ${tombstones.length === 1 ? "tombstone" : "tombstones"}`
    : undefined;

  const pagination = showPagination ? (
    <Pagination
      variant="none"
      label="Tombstone pages"
      page={pageNumber}
      hasMore={hasMore}
      isDisabled={tombstonesQuery.isFetching || tombstonesQuery.isPlaceholderData}
      onChange={handlePageChange}
    />
  ) : undefined;

  return (
    <>
      <FilterBar label="Filter tombstones" count={countText}>
        <Selector
          label="Evidence class"
          isLabelHidden
          value={evidenceClass}
          options={[...EVIDENCE_CLASS_FILTER_OPTIONS]}
          onChange={(value) => {
            if (activePeekId !== null && !onPeekChange) setLocalPeekId(null);
            onEvidenceClassChange((value ?? "all") as EvidenceRetentionClass | "all");
          }}
        />
      </FilterBar>

      {tombstonesQuery.isError && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load tombstones</Heading>}
          description={tombstones.length > 0 ? "Showing the last loaded tombstones." : "Try loading tombstones again."}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void tombstonesQuery.refetch()} />}
        />
      )}

      <Region
        title="Verifiable tombstones"
        description="Immutable digest records written whenever scheduled retention, a manual run, or DSR erasure deletes stored bytes and personal fields."
      >
        {tombstonesQuery.isPending && tombstones.length === 0 ? (
          <RegionSkeleton label="Loading tombstones" rows={4} />
        ) : tombstones.length === 0 && pageNumber > 1 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No tombstones on this page"
            description="Return to the first page to see recorded tombstones."
            actions={<Button label="Go to first page" variant="secondary" onClick={() => handlePageChange(1)} />}
          />
        ) : tombstones.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No tombstones recorded yet"
            description="When expired evidence or DSR erasure removes stored bytes and personal fields, its digest tombstone is preserved here."
          />
        ) : (
          <RegisterTable
            kind="log"
            aria-label="Retention tombstones"
            aria-busy={tombstonesQuery.isFetching}
            data={tombstones}
            idKey="id"
            verticalAlign="top"
            columns={columns}
            narrowColumns={narrowColumns}
            pagination={pagination}
          />
        )}

        <TombstonePeek
          peekId={activePeekId}
          tombstone={peekTombstone}
          isSettled={isSettled}
          selfMemberId={access.memberId}
          onClose={closePeek}
          onPrevious={previousTombstone ? () => openPeek(previousTombstone.id, true) : undefined}
          onNext={nextTombstone ? () => openPeek(nextTombstone.id, true) : undefined}
          hasNavigation={peekIndex >= 0 && tombstones.length > 1}
        />
      </Region>
    </>
  );
}
