import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useMemo } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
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
import { useRetentionScopeGuard, useRetentionTombstones } from "./queries";
import { isRetentionScopeFailure } from "./transport";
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

export function TombstonesTab({
  access,
  evidenceClass,
  onEvidenceClassChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  evidenceClass: EvidenceRetentionClass | "all";
  onEvidenceClassChange: (next: EvidenceRetentionClass | "all") => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { unavailable: scopeUnavailable, rejectScope } = useRetentionScopeGuard(access, onAccessChange);
  const tombstonesQuery = useRetentionTombstones(access, evidenceClass, !scopeUnavailable);
  const tombstonesError = tombstonesQuery.error;

  useLayoutEffect(() => {
    if (tombstonesError) rejectScope(tombstonesError);
  }, [tombstonesError, rejectScope]);

  const unavailable = scopeUnavailable || isRetentionScopeFailure(tombstonesError);

  const tombstones = useMemo(
    () => (unavailable ? [] : tombstonesQuery.data?.pages.flatMap((page) => page.tombstones) ?? []),
    [tombstonesQuery.data, unavailable],
  );

  const columns: TableColumn<RetentionTombstone>[] = [
    {
      key: "record",
      header: "Class & record",
      width: proportional(1.2),
      renderCell: (row) => row.recordId.length > 24 ? (
        <TightStack>
          <Text weight="semibold">{EVIDENCE_CLASS_LABELS[row.evidenceClass]}</Text>
          <Identifier value={row.recordId} label="record ID" />
        </TightStack>
      ) : (
        <ItemLines
          lead={<Text weight="semibold">{EVIDENCE_CLASS_LABELS[row.evidenceClass]}</Text>}
          supporting={<MachineText type="supporting" color="secondary">{row.recordId}</MachineText>}
        />
      ),
    },
    {
      key: "digest",
      header: "Original digest",
      width: pixel(196),
      renderCell: (row) => <Identifier value={row.originalDigest} label="original digest" />,
    },
    {
      key: "dates",
      header: "Dates",
      width: proportional(1.4),
      renderCell: (row) => (
        <TightStack>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            Recorded <DateText value={row.recordedAt} />
          </Text>
          {row.retentionDueAt && (
            <Text type="supporting" color="secondary" hasTabularNumbers>
              Due <DateText value={row.retentionDueAt} />
            </Text>
          )}
          <Text type="supporting" hasTabularNumbers>
            Deleted <DateText value={row.deletedAt} withTime />
          </Text>
        </TightStack>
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
          lead={<Text weight="semibold">{EVIDENCE_CLASS_LABELS[row.evidenceClass]}</Text>}
          supporting={(
            <InlineFacts
              items={[
                <MachineText key="id" as="span" type="supporting" color="secondary">{row.recordId}</MachineText>,
                DELETION_TRIGGER_LABELS[row.deletionTrigger],
                <>Deleted <DateText value={row.deletedAt} withTime /></>,
              ]}
            />
          )}
          body={(
            <TightStack>
              <Identifier value={row.originalDigest} label="original digest" />
              <Text color="secondary">{row.deletionReason}</Text>
              {row.dsrRequestId && (
                <Link
                  href={workspaceHref("data-subject-requests", { request: row.dsrRequestId })}
                  hasUnderline
                >
                  View DSR #{row.dsrRequestId}
                </Link>
              )}
            </TightStack>
          )}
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

  const countText = tombstonesQuery.data
    ? `${tombstones.length.toLocaleString()} ${tombstones.length === 1 ? "tombstone" : "tombstones"}${tombstonesQuery.hasNextPage ? " shown" : ""}`
    : undefined;

  return (
    <ContentStack>
      <FilterBar label="Filter tombstones" count={countText}>
        <Selector
          label="Evidence class"
          isLabelHidden
          value={evidenceClass}
          options={[...EVIDENCE_CLASS_FILTER_OPTIONS]}
          onChange={(value) => onEvidenceClassChange((value ?? "all") as EvidenceRetentionClass | "all")}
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
        ) : tombstones.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No tombstones recorded yet"
            description="When expired evidence or DSR erasure removes stored bytes and personal fields, its digest tombstone is preserved here."
          />
        ) : (
          <ContentStack>
            <RegisterTable
              kind="log"
              aria-label="Retention tombstones"
              aria-busy={tombstonesQuery.isFetching}
              data={tombstones}
              idKey="id"
              verticalAlign="top"
              columns={columns}
              narrowColumns={narrowColumns}
            />
            {tombstonesQuery.hasNextPage && (
              <Actions>
                <Button
                  label="Load more tombstones"
                  variant="secondary"
                  isLoading={tombstonesQuery.isFetchingNextPage}
                  onClick={() => void tombstonesQuery.fetchNextPage()}
                />
              </Actions>
            )}
          </ContentStack>
        )}
      </Region>
    </ContentStack>
  );
}
