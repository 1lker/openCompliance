import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import {
  InlineFacts,
  ItemLines,
  PageFailure,
  Region,
  RegisterTable,
  TruncatedMachineValue,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  blockerKindLabel,
  EVIDENCE_CLASS_LABELS,
  type RetentionBlocker,
  type RetentionHeldItem,
  type RetentionPreviewItem,
  type RetentionPreviewResponse,
} from "./types";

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
      renderCell: (item) => (
        <ItemLines
          lead={<Text weight="semibold">{item.label}</Text>}
          supporting={<TruncatedMachineValue value={item.recordId} />}
        />
      ),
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
        <ItemLines
          lead={<Text weight="semibold">{item.label}</Text>}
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
      renderCell: (item) => (
        <ItemLines
          lead={<Text weight="semibold">{item.label}</Text>}
          supporting={<TruncatedMachineValue value={item.recordId} />}
        />
      ),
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
        <ItemLines
          lead={<Text weight="semibold">{item.label}</Text>}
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
            description="Removes stored files and personal details while keeping a verifiable deletion receipt."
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
            description="Skipped during deletion while held by a control pin, open audit engagement, open remediation task, Trust Center publication, active member, or legal hold."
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
