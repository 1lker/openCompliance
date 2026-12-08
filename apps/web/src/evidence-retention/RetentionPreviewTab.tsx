import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  FilterBar,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import {
  blockerKindLabel,
  EVIDENCE_CLASS_FILTER_OPTIONS,
  EVIDENCE_CLASS_LABELS,
  type EvidenceRetentionClass,
  type RetentionBlocker,
  type RetentionHeldItem,
  type RetentionPreviewItem,
  type RetentionPreviewResponse,
} from "./types";

function BlockerList({ blockers }: { blockers: readonly RetentionBlocker[] }) {
  return (
    <TightStack>
      {blockers.map((blocker) => (
        <ItemLines
          key={`${blocker.kind}:${blocker.id}`}
          lead={<Text weight="semibold">{blockerKindLabel(blocker.kind)}: {blocker.label}</Text>}
          body={blocker.reason ? <Text color="secondary">{blocker.reason}</Text> : undefined}
        />
      ))}
    </TightStack>
  );
}

export function RetentionPreviewTab({
  evidenceClass,
  onEvidenceClassChange,
  preview,
  isPending,
  isFetching,
  isError,
  onRetry,
}: {
  evidenceClass: EvidenceRetentionClass | "all";
  onEvidenceClassChange: (next: EvidenceRetentionClass | "all") => void;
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
          supporting={<MachineText type="supporting" color="secondary">{item.recordId}</MachineText>}
        />
      ),
    },
    {
      key: "digest",
      header: "Original digest",
      width: proportional(1.5),
      renderCell: (item) => <Identifier value={item.originalDigest} label="original digest" />,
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
                <MachineText key="id" as="span" type="supporting" color="secondary">{item.recordId}</MachineText>,
                <>Due <DateText value={item.retentionDueAt} /></>,
              ]}
            />
          )}
          body={<Identifier value={item.originalDigest} label="original digest" />}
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
          supporting={<MachineText type="supporting" color="secondary">{item.recordId}</MachineText>}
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
                <>Due <DateText value={item.retentionDueAt} /></>,
              ]}
            />
          )}
          body={<BlockerList blockers={item.blockers} />}
        />
      ),
    },
  ];

  const filterCount = preview
    ? `${preview.eligibleCount.toLocaleString()} eligible · ${preview.heldCount.toLocaleString()} held`
    : undefined;

  return (
    <>
      <FilterBar label="Filter deletion preview" count={filterCount}>
        <Selector
          label="Evidence class"
          isLabelHidden
          value={evidenceClass}
          options={[...EVIDENCE_CLASS_FILTER_OPTIONS]}
          onChange={(value) => onEvidenceClassChange((value ?? "all") as EvidenceRetentionClass | "all")}
        />
      </FilterBar>

      {isError && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load deletion preview</Heading>}
          description={preview ? "Showing the last loaded preview." : "Try loading the deletion preview again."}
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
        />
      )}

      {isPending && !preview ? (
        <RegionSkeleton label="Loading deletion preview" rows={4} />
      ) : preview ? (
        <>
          <Region
            title="Eligible for deletion"
            meta={preview.eligibleCount.toLocaleString()}
            description="Records past their scheduled retention date with no active holder. Running retention removes stored bytes and personal fields to an immutable digest tombstone while previously exported handoff packages stay verifiable offline."
          >
            {preview.eligible.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No records eligible for deletion"
                description="Records appear here after their scheduled retention date passes with no control pin, open engagement, active Trust Center publication, or legal hold."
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
            title="Held records — skipped on next run"
            meta={preview.heldCount.toLocaleString()}
            description="Records past their scheduled retention date that cannot be deleted because at least one active holder preserves them."
          >
            {preview.held.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No held records past retention"
                description="Expired records held by a control pin, open audit engagement, active Trust Center publication, active workspace member, or legal hold appear here."
              />
            ) : (
              <RegisterTable
                kind="records"
                aria-label="Held records skipped on next run"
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
