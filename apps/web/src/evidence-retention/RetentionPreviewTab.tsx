import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import {
  InlineFacts,
  ItemLines,
  PageFailure,
  Region,
  RegisterTable,
  TruncatedMachineValue,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { memberOfPeopleRecord } from "./peopleRecordSources";
import {
  blockerKindLabel,
  EVIDENCE_CLASS_LABELS,
  type RetentionBlocker,
  type RetentionHeldItem,
  type RetentionPreviewItem,
  type RetentionPreviewResponse,
} from "./types";

/**
 * The record of a preview row. A workspace member's people record reads as that person; the server names a
 * member with no display name and no email by their ID, which is never shown as the name.
 */
function RecordLines({
  item,
  supporting,
  body,
}: {
  item: Pick<RetentionPreviewItem, "evidenceClass" | "recordId" | "label">;
  supporting: ReactNode;
  body?: ReactNode;
}) {
  const memberId = memberOfPeopleRecord(item);
  if (memberId === null) {
    return <ItemLines lead={<Text weight="semibold">{item.label}</Text>} supporting={supporting} body={body} />;
  }
  return (
    <Person
      person={{ id: memberId, displayName: item.label === memberId ? "" : item.label }}
      lines={<ItemLines supporting={supporting} body={body} />}
    />
  );
}

function BlockerList({ blockers }: { blockers: readonly RetentionBlocker[] }) {
  const primary = blockers[0];
  if (!primary) return null;
  const remaining = blockers.length - 1;
  return (
    <ItemLines
      lead={<Text weight="semibold">{blockerKindLabel(primary.kind)}: {primary.label}</Text>}
      supporting={(
        <InlineFacts
          items={[
            primary.reason || false,
            remaining > 0
              ? `+${remaining.toLocaleString()} more ${remaining === 1 ? "holder" : "holders"}`
              : false,
          ]}
        />
      )}
    />
  );
}

function NarrowBlockerSummary({ blockers }: { blockers: readonly RetentionBlocker[] }) {
  const primary = blockers[0];
  if (!primary) return null;
  const remaining = blockers.length - 1;
  return (
    <InlineFacts
      items={[
        `${blockerKindLabel(primary.kind)}: ${primary.label}`,
        remaining > 0
          ? `+${remaining.toLocaleString()} more ${remaining === 1 ? "holder" : "holders"}`
          : primary.reason || false,
      ]}
    />
  );
}

export function RetentionPreviewTab({
  preview,
  isPending,
  isFetching,
  isError,
  onRetry,
}: {
  preview: RetentionPreviewResponse | undefined;
  isPending: boolean;
  isFetching: boolean;
  isError: boolean;
  onRetry: () => void;
}) {
  const eligibleColumns: TableColumn<RetentionPreviewItem>[] = [
    {
      key: "class",
      header: "Class",
      width: proportional(1.2),
      renderCell: (item) => <Text>{EVIDENCE_CLASS_LABELS[item.evidenceClass]}</Text>,
    },
    {
      key: "record",
      header: "Record",
      width: proportional(2),
      renderCell: (item) => <RecordLines item={item} supporting={<TruncatedMachineValue value={item.recordId} />} />,
    },
    {
      key: "digest",
      header: "Original digest",
      width: proportional(1.5),
      renderCell: (item) => <TruncatedMachineValue value={item.originalDigest} />,
    },
    {
      key: "recordedAt",
      header: "Recorded",
      width: proportional(1.1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.recordedAt} /></Text>,
    },
    {
      key: "retentionDueAt",
      header: "Retention due",
      width: proportional(1.1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.retentionDueAt} /></Text>,
    },
  ];

  const eligibleNarrowColumns: TableColumn<RetentionPreviewItem>[] = [
    {
      key: "record",
      header: "Eligible record",
      width: proportional(1),
      renderCell: (item) => (
        <RecordLines
          item={item}
          supporting={(
            <InlineFacts
              items={[
                EVIDENCE_CLASS_LABELS[item.evidenceClass],
                <TruncatedMachineValue key="id" value={item.recordId} as="span" />,
                <>Due <DateText value={item.retentionDueAt} /></>,
              ]}
            />
          )}
          body={(
            <InlineFacts
              items={[
                <TruncatedMachineValue key="digest" value={item.originalDigest} as="span" />,
                <>Recorded <DateText value={item.recordedAt} /></>,
              ]}
            />
          )}
        />
      ),
    },
  ];

  const heldColumns: TableColumn<RetentionHeldItem>[] = [
    {
      key: "class",
      header: "Class",
      width: proportional(1.1),
      renderCell: (item) => <Text>{EVIDENCE_CLASS_LABELS[item.evidenceClass]}</Text>,
    },
    {
      key: "record",
      header: "Record",
      width: proportional(1.8),
      renderCell: (item) => <RecordLines item={item} supporting={<TruncatedMachineValue value={item.recordId} />} />,
    },
    {
      key: "retentionDueAt",
      header: "Retention due",
      width: proportional(1),
      renderCell: (item) => <Text hasTabularNumbers><DateText value={item.retentionDueAt} /></Text>,
    },
    {
      key: "blockers",
      header: "Held by",
      width: proportional(2.4),
      renderCell: (item) => <BlockerList blockers={item.blockers} />,
    },
  ];

  const heldNarrowColumns: TableColumn<RetentionHeldItem>[] = [
    {
      key: "record",
      header: "Held record",
      width: proportional(1),
      renderCell: (item) => (
        <RecordLines
          item={item}
          supporting={(
            <InlineFacts
              items={[
                EVIDENCE_CLASS_LABELS[item.evidenceClass],
                <TruncatedMachineValue key="id" value={item.recordId} as="span" />,
                <>Due <DateText value={item.retentionDueAt} /></>,
              ]}
            />
          )}
          body={<NarrowBlockerSummary blockers={item.blockers} />}
        />
      ),
    },
  ];

  return (
    <>
      {isError && (
        <PageFailure
          kind={preview ? "refresh" : "load"}
          announcement="alert"
          headingLevel={2}
          title="Could not load deletion preview"
          description={preview ? "Showing the last loaded preview." : "Try loading the deletion preview again."}
          onRetry={onRetry}
        />
      )}

      {isPending && !preview ? (
        <RegionSkeleton label="Loading deletion preview" rows={4} />
      ) : preview ? (
        <>
          <Region
            title="Eligible for deletion"
            meta={preview.eligibleCount.toLocaleString()}
          >
            {preview.eligible.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No records eligible for deletion"
                description="Records appear here once past their retention period with no active hold."
              />
            ) : (
              <RegisterTable
                kind="records"
                aria-label="Records eligible for deletion"
                aria-busy={isFetching}
                data={preview.eligible}
                idKey={(item) => `${item.evidenceClass}:${item.recordId}`}
                verticalAlign="top"
                columns={eligibleColumns}
                narrowColumns={eligibleNarrowColumns}
              />
            )}
          </Region>

          <Region
            title="Held records"
            meta={preview.heldCount.toLocaleString()}
          >
            {preview.held.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No held records"
                description="Expired records protected by an active hold appear here."
              />
            ) : (
              <RegisterTable
                kind="records"
                aria-label="Held records"
                aria-busy={isFetching}
                data={preview.held}
                idKey={(item) => `${item.evidenceClass}:${item.recordId}`}
                verticalAlign="top"
                columns={heldColumns}
                narrowColumns={heldNarrowColumns}
              />
            )}
          </Region>
        </>
      ) : null}
    </>
  );
}
